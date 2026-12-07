"""Actual loopback HTTP and read-only boundaries of the operations hub."""
import contextlib
import http.client
import io
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest import mock

from provisioning import operations_hub as hub, operations_hub_ui, web_admin
from provisioning import acceptance, desk_doctor, desk_upgrade_history, managed_readiness, managed_services, managed_maintenance
from provisioning.common import SetupError, write_json


class HubStateTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.state = self.root / "desk"

    def prepare_desk(self):
        write_json(self.state / "instance/instance.json", {"schema": 1, "format": "red-magic-desk-instance-v1",
            "customer_id": "alice", "binding_id": "alice-workspace", "build_complete": True,
            "version": "4.18.0", "port": 17877, "workspace_token": "MUST_NOT_APPEAR", "unknown": "PRIVATE_UNKNOWN"})
        self.state.chmod(0o700)

    def test_selection_is_explicit_and_never_creates_missing_state(self):
        with self.assertRaises(SetupError):
            hub.snapshot()
        result = hub.snapshot(desk_state=self.state)
        self.assertEqual(result["cards"][0]["status"], "not_prepared")
        self.assertFalse(self.state.exists())
        self.assertFalse(result["network_probe_performed"])
        self.assertFalse(result["configuration_modified"])
        self.assertEqual(sum(item["selected"] for item in result["cards"]), 1)

    def test_desk_acceptance_requires_selected_workspace(self):
        with self.assertRaises(SetupError):
            hub.snapshot(desk_acceptance_state=self.root / "acceptance")
        self.assertEqual(list(self.root.iterdir()), [])

    def test_overview_reads_only_installation_metadata_no_credentials_or_network(self):
        self.prepare_desk()
        with mock.patch.object(desk_doctor, "check") as doctor, mock.patch.object(managed_readiness, "check") as health, \
                mock.patch.object(managed_services, "status") as service, mock.patch.object(managed_maintenance, "status") as updates, \
                mock.patch.object(hub, "read_private", wraps=hub.read_private) as read:
            value = hub.snapshot(desk_state=self.state)
        doctor.assert_not_called(); health.assert_not_called(); service.assert_not_called(); updates.assert_not_called()
        self.assertEqual([str(call.args[0]) for call in read.call_args_list], [str(self.state / "instance/instance.json")])
        rendered = json.dumps(value)
        self.assertNotIn("MUST_NOT_APPEAR", rendered)
        self.assertNotIn("PRIVATE_UNKNOWN", rendered)
        self.assertEqual(value["cards"][0]["customer_id"], "alice")
        self.assertEqual(value["cards"][0]["local_url"], "http://127.0.0.1:17877")

    def test_world_readable_or_changed_kind_is_not_silently_adopted(self):
        self.prepare_desk()
        self.state.chmod(0o755)
        self.assertEqual(hub.snapshot(desk_state=self.state)["cards"][0]["status"], "state_invalid")
        self.state.chmod(0o700)
        write_json(self.state / "instance/instance.json", {"schema": 1, "format": "other"})
        self.assertEqual(hub.snapshot(desk_state=self.state)["cards"][0]["status"], "state_invalid")

    def test_symlink_or_terminal_control_directory_rejected(self):
        self.state.symlink_to(self.root, target_is_directory=True)
        for selected in (self.state, str(self.root / "bad\x1bname"), str(self.root / "bad\u202ename")):
            with self.subTest(selected=str(selected)), self.assertRaises(SetupError):
                hub.snapshot(desk_state=selected)

    def test_audit_overview_does_not_open_database_or_admin_connection(self):
        state = self.root / "audit"
        write_json(state / "installation.json", {"schema": 1, "kind": "red-magic-audit-installation-v1",
            "state_dir": str(state), "status": "prepared", "port": 17645, "public_origin": None,
            "admin_token": "NEVER_EXPORT"})
        with mock.patch.object(hub, "read_private", wraps=hub.read_private) as read:
            result = hub.snapshot(audit_state=state)
        self.assertEqual([str(call.args[0]) for call in read.call_args_list], [str(state / "installation.json")])
        self.assertNotIn("NEVER_EXPORT", json.dumps(result))
        self.assertEqual(result["cards"][1]["status"], "selected")

    def test_acceptance_summary_preserves_evidence_type_and_excludes_details(self):
        value = {"result": "pending", "scope": {"project": {"path": "PRIVATE_PROJECT"}},
                 "challenge": {"nonce": "PRIVATE_NONCE"}, "steps": {name: {"status": "passed", "evidence_type": "user_attested" if name in {"model_task", "reconnection"} else "automated", "operator_statement": "PRIVATE_TEXT"} for name in acceptance.STEPS}}
        with mock.patch.object(acceptance, "status", return_value=value):
            result = hub.snapshot(personal_acceptance_state=self.root / "acceptance")
        card = result["cards"][2]
        self.assertEqual(card["steps"][1]["evidence_type"], "user_attested")
        self.assertFalse(card["automated_production_acceptance"])
        for secret in ("PRIVATE_PROJECT", "PRIVATE_NONCE", "PRIVATE_TEXT"):
            self.assertNotIn(secret, json.dumps(result))

    def test_missing_personal_machine_marker_never_calls_repairing_status(self):
        state = self.root / "acceptance"
        write_json(state / "acceptance.json", {"format": acceptance.FORMAT})
        with mock.patch.object(acceptance, "status") as status:
            result = hub.snapshot(personal_acceptance_state=state)
        status.assert_not_called()
        self.assertEqual(result["cards"][2]["status"], "state_invalid")
        self.assertFalse((state / "machine-id").exists())

    def test_command_quotes_selected_path_without_executing(self):
        state = self.root / "customer's project $(touch NEVER)"
        value = hub.snapshot(desk_state=state)
        import shlex
        command = shlex.split(value["cards"][0]["next_command"])
        self.assertEqual(command, ["bash", "./Red-Magic-Setup.run", "--desk", "--state-dir", str(state), "--action", "manage"])
        self.assertFalse(state.exists())


class HubHTTPTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.state = self.root / "desk"
        self.audit = self.root / "audit"
        self.server = hub.create_server(desk_state=self.state, audit_state=self.audit, port=0)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        self.thread.start()
        self.addCleanup(self.close)
        self.cookie = None
        self.csrf = None

    def close(self):
        self.server.shutdown()
        self.thread.join(timeout=3)
        self.server.server_close()

    def request(self, method, url, body=None, *, headers=None, authenticated=True):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=5)
        outgoing = {"Host": self.server.expected_host}
        if method == "POST":
            outgoing.update({"Origin": self.server.origin, "Content-Type": "application/json"})
        if authenticated and self.cookie:
            outgoing["Cookie"] = self.cookie
        if authenticated and method == "POST" and self.csrf:
            outgoing["X-CGK-CSRF"] = self.csrf
        if headers:
            outgoing.update(headers)
        data = None if body is None else json.dumps(body)
        try:
            connection.request(method, url, body=data, headers=outgoing)
            response = connection.getresponse()
            raw = response.read()
            return response.status, dict(response.getheaders()), raw
        finally:
            connection.close()

    def login(self):
        code = self.server.bootstrap_code
        status, headers, body = self.request("POST", "/api/login", {"code": code}, authenticated=False)
        self.assertEqual(status, 200)
        self.cookie = headers["Set-Cookie"].split(";", 1)[0]
        self.csrf = json.loads(body)["csrf"]
        return code

    def wait_job(self, identifier):
        deadline = time.monotonic() + 3
        while time.monotonic() < deadline:
            status, _, raw = self.request("GET", "/api/jobs/" + identifier)
            self.assertEqual(status, 200)
            result = json.loads(raw)
            if result["state"] not in {"queued", "running"}:
                return result
            time.sleep(0.005)
        self.fail("job did not finish")

    def submit(self, operation, arguments):
        status, _, raw = self.request("POST", "/api/jobs", {"operation": operation, "arguments": arguments})
        self.assertEqual(status, 202, raw)
        return self.wait_job(json.loads(raw)["job_id"])

    def test_page_is_hub_and_contains_no_selected_paths_before_login(self):
        status, headers, body = self.request("GET", "/", authenticated=False)
        self.assertEqual(status, 200)
        self.assertIn("运行与验收中心".encode(), body)
        self.assertNotIn(str(self.state).encode(), body)
        self.assertIn("default-src 'none'", headers["Content-Security-Policy"])
        self.assertIn("no-store", headers["Cache-Control"])
        self.assertNotIn(b"__NONCE__", body)
        self.assertEqual(self.server.server_address[0], "127.0.0.1")

    def test_overview_requires_login_and_independent_cookie(self):
        self.assertEqual(self.request("GET", "/api/overview", authenticated=False)[0], 401)
        self.login()
        self.assertTrue(self.cookie.startswith(hub.COOKIE_NAME + "="))
        status, _, raw = self.request("GET", "/api/overview")
        self.assertEqual(status, 200)
        self.assertFalse(json.loads(raw)["network_probe_performed"])
        wrong = "cgk_admin=" + self.cookie.split("=", 1)[1]
        self.assertEqual(self.request("GET", "/api/overview", headers={"Cookie": wrong})[0], 401)
        self.assertFalse(self.state.exists())

    def test_one_time_code_and_logout_do_not_restore_old_session(self):
        code = self.login()
        self.assertEqual(self.request("POST", "/api/login", {"code": code}, authenticated=False)[0], 401)
        status, headers, _ = self.request("POST", "/api/logout", {})
        self.assertEqual(status, 200)
        self.assertIn(hub.COOKIE_NAME + "=;", headers["Set-Cookie"])
        self.assertEqual(self.request("GET", "/api/overview")[0], 401)

    def test_wrong_host_origin_and_csrf_never_run_diagnostics(self):
        self.login()
        body = {"operation": "check", "arguments": {"target": "desk", "offline": False}}
        with mock.patch.object(desk_doctor, "check") as doctor:
            for headers in ({"Host": "evil.example"}, {"Origin": "https://evil.example"}, {"X-CGK-CSRF": "wrong"}, {"Sec-Fetch-Site": "cross-site"}):
                with self.subTest(headers=headers):
                    self.assertEqual(self.request("POST", "/api/jobs", body, headers=headers)[0], 403)
        doctor.assert_not_called()

    def test_get_overview_does_not_run_network_or_change_metadata(self):
        self.login()
        with mock.patch.object(desk_doctor, "check") as doctor, mock.patch.object(managed_readiness, "check") as health:
            for _ in range(3):
                self.assertEqual(self.request("GET", "/api/overview")[0], 200)
                self.assertEqual(self.request("GET", "/api/jobs")[0], 200)
        doctor.assert_not_called(); health.assert_not_called()
        self.assertFalse(self.state.exists()); self.assertFalse(self.audit.exists())

    def test_explicit_desk_offline_and_online_use_fixed_selected_path(self):
        self.login()
        for offline in (True, False):
            with self.subTest(offline=offline), mock.patch.object(desk_doctor, "check", return_value={"status": "attention", "offline": offline, "model_called": False, "arbitrary_secret": "HIDDEN"}) as check:
                result = self.submit("check", {"target": "desk", "offline": offline})
            check.assert_called_once_with(self.state, offline=offline)
            self.assertEqual(result["state"], "complete")
            self.assertFalse(result["result"]["model_called"])
            self.assertNotIn("HIDDEN", json.dumps(result))

    def test_explicit_audit_health_uses_local_health_api(self):
        self.login()
        with mock.patch.object(managed_readiness, "check", return_value={"status": "ready", "application_ready_verified": True, "admin_token": "HIDDEN"}) as check:
            result = self.submit("check", {"target": "audit", "offline": False})
        check.assert_called_once_with(self.audit, "audit")
        self.assertTrue(result["result"]["application_ready_verified"])
        self.assertNotIn("HIDDEN", json.dumps(result))

    def test_browser_cannot_supply_paths_or_arbitrary_commands(self):
        self.login()
        with mock.patch.object(desk_doctor, "check") as check:
            for arguments in ({"target": "desk", "offline": False, "state_dir": "/other"},
                              {"target": "desk", "offline": "false"},
                              {"target": "unknown", "offline": False}):
                with self.subTest(arguments=arguments):
                    self.assertEqual(self.submit("check", arguments)["state"], "failed")
            self.assertEqual(self.request("POST", "/api/jobs", {"operation": "execute", "arguments": {"command": "touch /never"}})[0], 400)
        check.assert_not_called()

    def test_unapproved_mutations_arbitrary_commands_and_downloads_are_refused(self):
        self.login()
        for operation in web_admin.MUTATING_OPERATIONS | {"user_preview", "new_preview", "extension_preview", "connection_download"}:
            with self.subTest(operation=operation):
                self.assertEqual(self.request("POST", "/api/jobs", {"operation": operation, "arguments": {}})[0], 400)
        self.assertEqual(self.request("POST", "/api/job-intents", {"operation": "extension_apply"})[0], 400)
        self.assertEqual(self.request("POST", "/api/extension-download", {"extension": "backup", "id": "backup.gpg"})[0], 400)
        self.assertFalse(self.state.exists())

    def test_service_update_and_upgrade_history_only_call_read_facades(self):
        self.login()
        with mock.patch.object(managed_services, "status", return_value={"status": "stopped", "active": False}) as service, \
                mock.patch.object(managed_services, "start") as start, \
                mock.patch.object(managed_maintenance, "status", return_value={"status": "not_configured"}) as updates, \
                mock.patch.object(managed_maintenance, "run") as update_run, \
                mock.patch.object(desk_upgrade_history, "snapshot", return_value={"status": "not_prepared", "active": []}) as history:
            for section in ("service", "updates", "upgrade-history"):
                self.assertEqual(self.submit("extension_status", {"target": "desk", "section": section})["state"], "complete")
        service.assert_called_once_with(self.state, "desk"); updates.assert_called_once_with(self.state, "desk")
        history.assert_called_once_with(self.state); start.assert_not_called(); update_run.assert_not_called()

    def test_generic_failure_does_not_reveal_paths_or_error_secrets(self):
        self.login()
        with mock.patch.object(desk_doctor, "check", side_effect=RuntimeError("SECRET_KEY and private message")):
            result = self.submit("check", {"target": "desk", "offline": True})
        self.assertEqual(result["state"], "failed")
        self.assertNotIn("SECRET_KEY", json.dumps(result))
        self.assertNotIn("private message", json.dumps(result))

    def test_query_original_job_never_resubmits_check(self):
        self.login()
        with mock.patch.object(desk_doctor, "check", return_value={"status": "ready", "model_called": False}) as check:
            result = self.submit("check", {"target": "desk", "offline": False})
            for _ in range(3):
                self.wait_job(result["id"])
                self.request("GET", "/api/jobs")
        self.assertEqual(check.call_count, 1)

    def test_read_checks_are_serialized_and_second_waits(self):
        self.login()
        entered = threading.Event(); release = threading.Event(); calls = []
        def diagnose(state, *, offline):
            calls.append(offline)
            if len(calls) == 1:
                entered.set(); release.wait(3)
            return {"status": "attention"}
        with mock.patch.object(desk_doctor, "check", side_effect=diagnose):
            try:
                status, _, first = self.request("POST", "/api/jobs", {"operation": "check", "arguments": {"target": "desk", "offline": True}})
                self.assertEqual(status, 202); self.assertTrue(entered.wait(1))
                status, _, second = self.request("POST", "/api/jobs", {"operation": "check", "arguments": {"target": "desk", "offline": False}})
                self.assertEqual(status, 202)
                self.assertEqual(calls, [True])
            finally:
                release.set()
            self.wait_job(json.loads(first)["job_id"]); self.wait_job(json.loads(second)["job_id"])
        self.assertEqual(calls, [True, False])


class HubRendererExtensionTests(unittest.TestCase):
    def test_renderer_refuses_attribute_injection(self):
        with self.assertRaises(ValueError):
            operations_hub_ui.render('" onclick="bad')

    def test_existing_server_defaults_remain_gateway_ui_and_cookie(self):
        application = web_admin.WebApplication({"toolkit_directory": None})
        server = web_admin._Server(("127.0.0.1", 0), application)
        try:
            self.assertIs(server.renderer, web_admin.web_ui.render)
            self.assertEqual(server.cookie_name, "cgk_admin")
        finally:
            server.server_close()

    def test_browser_launch_failure_keeps_manual_entry_and_closes_server(self):
        with tempfile.TemporaryDirectory() as temporary:
            server = hub.create_server(desk_state=Path(temporary) / "desk", port=0)
            output = io.StringIO()
            with mock.patch.object(hub, "create_server", return_value=server), \
                    mock.patch.object(hub.webbrowser, "open", side_effect=OSError("PRIVATE_BROWSER_FAILURE")), \
                    mock.patch.object(server, "serve_forever", side_effect=KeyboardInterrupt) as serve, \
                    contextlib.redirect_stdout(output):
                self.assertEqual(hub.run(desk_state=Path(temporary) / "desk", open_browser=True), 0)
            serve.assert_called_once()
            self.assertIn("请在本机手动访问上方地址", output.getvalue())
            self.assertNotIn("PRIVATE_BROWSER_FAILURE", output.getvalue())
            self.assertTrue(server.app.closed)
            self.assertEqual(server.socket.fileno(), -1)


if __name__ == "__main__":
    unittest.main()
