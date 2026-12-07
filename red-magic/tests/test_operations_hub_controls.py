"""Real loopback HTTP around fixed maintenance dispatch (host actions are fixtures)."""
import contextlib
import http.client
import json
from pathlib import Path
import tempfile
import threading
import time
import types
import unittest
import uuid
from unittest import mock

from provisioning import operations_control as controls, operations_hub as hub
from provisioning.common import SetupError, write_json
from tests import test_operations_control as core_fixtures


class ControlFixture:
    """Only the host-control boundary is replaced; HTTP/session/tickets are real."""
    def __init__(self):
        self.previews = []
        self.applies = []
        self.reads = []
        self.receipts = {}
        self.source_changed = False
        self.outcome = "succeeded"
        self.during_apply = None
        self.raise_apply = None
        self.scopes = {"desk": "original-desk-scope", "audit": "original-audit-scope"}

    def scope_token(self, state, role):
        # Real ownership projection and disk persistence are exercised below
        # with a real Controller; protocol tests can change this private token.
        identity = state.lstat()
        instance = (state / "instance").lstat() if role == "desk" else identity
        return (self.scopes[role], identity.st_dev, identity.st_ino, instance.st_dev, instance.st_ino)

    def check_source(self):
        if self.source_changed:
            raise controls.OperationsControlError("source_changed", 409)

    def preview(self, state, role, action):
        value = types.SimpleNamespace(summary={"role": role, "state_directory": str(state),
            "target_label": "受管工作区" if role == "desk" else "消息记录中心", "action": action,
            "action_label": hub.CONTROL_LABELS[action], "impact": ["停止可能中断活动任务。"],
            "requires_confirmation": True}, opaque_secret="PRIVATE_PREVIEW_DATA", role=role, action=action)
        self.previews.append((state, role, action, value))
        return value

    def apply(self, preview, operation_id, *, toolkit_resolver=None, guard=None):
        if self.during_apply:
            self.during_apply()
        guard()
        if self.raise_apply:
            raise self.raise_apply
        self.applies.append((preview, operation_id))
        if preview.action == "update-enable":
            toolkit_resolver()
        receipt = {"operation_id": operation_id, "role": preview.role, "action": preview.action,
                   "label": hub.CONTROL_LABELS[preview.action], "state": self.outcome,
                   "message": "需看实际结果，不把任务结束当作全部成功。", "result": {},
                   "execution_started": True, "created_at": 1, "started_at": 1,
                   "finished_at": 2, "updated_at": 2, "reason": "test_fixture"}
        self.receipts[operation_id] = receipt
        return receipt

    def history(self, state, role):
        self.reads.append(("history", state, role))
        return {"product": "Red Magic", "role": role, "operations": [r for r in self.receipts.values() if r["role"] == role],
                "configuration_modified": False, "capacity": 10000, "details_capacity": 32,
                "identifiers_retained": len(self.receipts)}

    def lookup(self, state, role, operation_id):
        self.reads.append(("lookup", state, role, operation_id))
        if operation_id not in self.receipts or self.receipts[operation_id]["role"] != role:
            raise controls.OperationsControlError("operation_not_found", 404)
        return self.receipts[operation_id]


class HubControlHTTPTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.desk = self.root / "desk"
        self.audit = self.root / "audit"
        write_json(self.desk / "instance/instance.json", {"schema": 1, "format": "red-magic-desk-instance-v1",
            "customer_id": "alice", "binding_id": "desk-one", "port": 17648, "build_complete": True, "version": "4.18.0"})
        self.desk.chmod(0o700)
        write_json(self.audit / "installation.json", {"schema": 1, "kind": "red-magic-audit-installation-v1",
            "state_dir": str(self.audit), "status": "prepared", "port": 17645})
        self.control = ControlFixture()
        self.constructor = mock.patch.object(controls, "Controller", return_value=self.control)
        self.constructor.start()
        self.addCleanup(self.constructor.stop)
        self.resolver = mock.Mock(return_value=self.root / "persistent-toolkit")
        self.selection_guard = mock.Mock()
        self.server = hub.create_server(desk_state=self.desk, audit_state=self.audit, port=0,
            toolkit_resolver=self.resolver, selection_guard=self.selection_guard)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": .01}, daemon=True)
        self.thread.start()
        self.addCleanup(self.close)
        self.cookie = None
        self.csrf = None
        status, headers, body = self.request("POST", "/api/login", {"code": self.server.bootstrap_code})
        self.assertEqual(status, 200)
        self.cookie = headers["Set-Cookie"].split(";", 1)[0]
        self.csrf = body["csrf"]

    def close(self):
        self.server.shutdown()
        self.thread.join(timeout=3)
        self.server.server_close()

    def request(self, method, url, body=None, *, headers=None, authenticated=True):
        client = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=5)
        actual = {"Host": self.server.expected_host}
        if method == "POST":
            actual.update({"Origin": self.server.origin, "Content-Type": "application/json"})
        if authenticated and self.cookie:
            actual["Cookie"] = self.cookie
        if authenticated and method == "POST" and self.csrf:
            actual["X-CGK-CSRF"] = self.csrf
        actual.update(headers or {})
        try:
            client.request(method, url, body=None if body is None else json.dumps(body), headers=actual)
            response = client.getresponse()
            raw = response.read()
            return response.status, dict(response.getheaders()), json.loads(raw)
        finally:
            client.close()

    def job(self, operation, arguments, intent=None):
        value = {"operation": operation, "arguments": arguments}
        if intent:
            value["intent_id"] = intent
        status, _, body = self.request("POST", "/api/jobs", value)
        self.assertEqual(status, 202, body)
        for _ in range(100):
            _, _, result = self.request("GET", "/api/jobs/" + body["job_id"])
            if result["state"] not in {"queued", "running"}:
                return result
            time.sleep(.005)
        self.fail("fixture worker did not finish")

    def preview(self, action="service-stop", target="desk"):
        job = self.job("extension_preview", {"target": target, "action": action})
        self.assertEqual(job["state"], "complete", job)
        return job["result"]

    def intent(self):
        status, _, body = self.request("POST", "/api/job-intents", {"operation": "extension_apply"})
        self.assertEqual(status, 201, body)
        return body["job_id"]

    def arguments(self, preview, **changes):
        return {"confirmation_id": preview["confirmation_id"], "operation_id": preview["operation_id"],
                "confirmed": True, **changes}

    def test_preview_is_read_only_and_returns_summary_not_private_object(self):
        before = sorted(str(x.relative_to(self.root)) for x in self.root.rglob("*"))
        preview = self.preview()
        self.assertEqual(uuid.UUID(preview["operation_id"]).version, 4)
        self.assertIn("停止", preview["summary"]["impact"][0])
        self.assertNotIn("PRIVATE_PREVIEW_DATA", json.dumps(preview))
        self.assertEqual(before, sorted(str(x.relative_to(self.root)) for x in self.root.rglob("*")))
        self.resolver.assert_not_called()
        self.assertEqual(self.control.applies, [])

    def test_confirmed_action_passes_private_preview_and_fixed_target(self):
        preview = self.preview()
        result = self.job("extension_apply", self.arguments(preview), self.intent())
        self.assertEqual(result["state"], "complete")
        self.assertEqual(result["result"]["state"], "succeeded")
        self.assertIs(self.control.applies[0][0], self.control.previews[0][3])
        self.assertEqual(self.control.applies[0][1], preview["operation_id"])
        self.assertEqual(self.control.previews[0][:3], (self.desk, "desk", "service-stop"))

    def test_all_six_actions_use_the_same_preview_and_confirmation_path(self):
        for action in hub.CONTROL_LABELS:
            with self.subTest(action=action):
                preview = self.preview(action, "audit")
                result = self.job("extension_apply", self.arguments(preview), self.intent())
                self.assertEqual(result["result"]["action"], action)
                self.assertEqual(result["result"]["role"], "audit")
        self.resolver.assert_called_once_with()

    def test_real_source_resolution_waits_for_confirmed_enable_action(self):
        preview = self.preview("update-enable")
        self.request("GET", "/api/maintenance/desk")
        intent = self.intent()
        self.resolver.assert_not_called()
        self.job("extension_apply", self.arguments(preview), intent)
        self.resolver.assert_called_once_with()

    def test_unchecked_confirmation_and_extra_path_are_refused_before_dispatch(self):
        preview = self.preview()
        intent = self.intent()
        for args in (self.arguments(preview, confirmed=False), self.arguments(preview, path="/another/customer"),
                     self.arguments(preview, toolkit_directory="/evil"), self.arguments(preview, confirmed=1)):
            self.assertEqual(self.request("POST", "/api/jobs", {"operation": "extension_apply", "intent_id": intent, "arguments": args})[0], 400)
        self.assertEqual(self.control.applies, [])

    def test_intent_requires_a_live_preview_and_cannot_reserve_other_operations(self):
        for operation in ("extension_apply", "user_apply", "new_apply", "service-stop"):
            self.assertEqual(self.request("POST", "/api/job-intents", {"operation": operation})[0], 400)

    def test_unknown_action_or_target_or_browser_path_is_refused(self):
        for args in ({"target": "desk", "action": "service-install"}, {"target": "desk", "action": "runtime-repair"},
                     {"target": "desk", "action": "bash anything"}, {"target": "personal_acceptance", "action": "service-start"},
                     {"target": "desk", "action": "service-stop", "state_dir": str(self.audit)}):
            self.assertEqual(self.request("POST", "/api/jobs", {"operation": "extension_preview", "arguments": args})[0], 400)
        self.assertEqual(self.control.previews, [])

    def test_csrf_and_origin_protect_preview_apply_and_cancel(self):
        preview = self.preview()
        for endpoint, body in (("/api/jobs", {"operation": "extension_preview", "arguments": {"target": "desk", "action": "service-stop"}}),
                               ("/api/job-intents", {"operation": "extension_apply"}),
                               ("/api/maintenance-cancel", {"confirmation_id": preview["confirmation_id"]})):
            self.assertEqual(self.request("POST", endpoint, body, headers={"X-CGK-CSRF": "wrong"})[0], 403)
            self.assertEqual(self.request("POST", endpoint, body, headers={"Origin": "https://other.example"})[0], 403)
        self.assertEqual(self.control.applies, [])

    def test_cancel_removes_server_authority_and_old_ticket_cannot_execute(self):
        preview = self.preview()
        intent = self.intent()
        status, _, body = self.request("POST", "/api/maintenance-cancel", {"confirmation_id": preview["confirmation_id"]})
        self.assertEqual(status, 200)
        self.assertTrue(body["canceled"])
        result = self.job("extension_apply", self.arguments(preview), intent)
        self.assertEqual(result["state"], "failed")
        self.assertEqual(result["error"]["reason"], "confirmation_expired")
        self.assertEqual(self.control.applies, [])

    def test_expired_confirmation_cannot_execute(self):
        preview = self.preview()
        intent = self.intent()
        for ticket in self.server.app.tickets.values():
            ticket["expires"] = self.server.app.clock() - 1
        result = self.job("extension_apply", self.arguments(preview), intent)
        self.assertEqual(result["error"]["reason"], "confirmation_expired")
        self.assertEqual(self.control.applies, [])

    def test_ticket_is_bound_to_server_generated_operation_id(self):
        preview = self.preview()
        result = self.job("extension_apply", self.arguments(preview, operation_id=str(uuid.uuid4())), self.intent())
        self.assertEqual(result["state"], "failed")
        self.assertEqual(self.control.applies, [])

    def test_duplicate_submission_never_calls_control_twice(self):
        preview = self.preview()
        intent = self.intent()
        self.job("extension_apply", self.arguments(preview), intent)
        code, _, _ = self.request("POST", "/api/jobs", {"operation": "extension_apply", "intent_id": intent,
            "arguments": self.arguments(preview)})
        self.assertEqual(code, 400)
        self.assertEqual(len(self.control.applies), 1)

    def test_logout_invalidates_confirmation_and_history_access(self):
        self.preview()
        self.assertEqual(self.request("POST", "/api/logout", {})[0], 200)
        self.assertEqual(self.server.app.tickets, {})
        self.assertEqual(self.request("GET", "/api/maintenance/desk")[0], 401)
        self.assertEqual(self.control.applies, [])

    def test_selection_change_blocks_write_and_hides_exception_text(self):
        preview = self.preview()
        self.selection_guard.side_effect = SetupError("PRIVATE_CHANGED_SELECTION")
        code, _, body = self.request("POST", "/api/job-intents", {"operation": "extension_apply"})
        self.assertEqual(code, 400)
        self.assertEqual(body["error"]["reason"], "restart_required")
        self.assertNotIn("PRIVATE_CHANGED_SELECTION", json.dumps(body))
        self.assertEqual(self.control.applies, [])

    def test_source_change_blocks_write_but_keeps_history_readable(self):
        self.preview()
        self.control.source_changed = True
        code, _, body = self.request("POST", "/api/job-intents", {"operation": "extension_apply"})
        self.assertEqual(code, 409)
        self.assertEqual(body["error"]["reason"], "restart_required")
        self.assertEqual(self.request("GET", "/api/maintenance/desk")[0], 200)

    def test_identical_metadata_in_replaced_instance_directory_is_not_adopted(self):
        original = self.desk / "instance"
        raw = (original / "instance.json").read_bytes()
        original.rename(self.desk / "previous-instance")
        original.mkdir(mode=0o700)
        (original / "instance.json").write_bytes(raw)
        (original / "instance.json").chmod(0o600)
        result = self.job("extension_preview", {"target": "desk", "action": "service-stop"})
        self.assertEqual(result["error"]["reason"], "restart_required")
        self.assertEqual(self.control.previews, [])
        self.assertEqual(self.request("GET", "/api/maintenance/desk")[0], 400)

    def test_guard_is_rechecked_inside_control_before_effect(self):
        preview = self.preview()
        def change_customer():
            data = json.loads((self.desk / "instance/instance.json").read_text())
            data["customer_id"] = "different-customer"
            write_json(self.desk / "instance/instance.json", data)
        self.control.during_apply = change_customer
        result = self.job("extension_apply", self.arguments(preview), self.intent())
        self.assertEqual(result["error"]["reason"], "restart_required")
        self.assertEqual(self.control.applies, [])

    def test_missing_at_start_cannot_be_adopted_later_without_reopening(self):
        self.server.app.anchors["desk"] = None
        result = self.job("extension_preview", {"target": "desk", "action": "service-stop"})
        self.assertEqual(result["state"], "failed")
        self.assertEqual(self.control.previews, [])

    def test_read_history_and_lookup_never_prepare_or_execute(self):
        before = sorted(str(x.relative_to(self.root)) for x in self.root.rglob("*"))
        code, _, value = self.request("GET", "/api/maintenance/desk")
        self.assertEqual(code, 200)
        self.assertFalse(value["configuration_modified"])
        self.assertEqual(self.request("GET", "/api/maintenance/desk/" + str(uuid.uuid4()))[0], 404)
        self.assertEqual(self.control.applies, [])
        self.assertEqual(self.control.previews, [])
        self.resolver.assert_not_called()
        self.assertEqual(before, sorted(str(x.relative_to(self.root)) for x in self.root.rglob("*")))

    def test_partial_or_unknown_receipt_is_not_relabelled_success_by_finished_job(self):
        for state in ("partial", "failed", "unknown"):
            with self.subTest(state=state):
                self.control.outcome = state
                preview = self.preview()
                result = self.job("extension_apply", self.arguments(preview), self.intent())
                self.assertEqual(result["state"], "complete")
                self.assertEqual(result["result"]["state"], state)
                _, _, receipt = self.request("GET", "/api/maintenance/desk/" + preview["operation_id"])
                self.assertEqual(receipt["state"], state)

    def test_arbitrary_control_exception_is_not_echoed_to_browser(self):
        self.control.raise_apply = RuntimeError("PRIVATE_API_TOKEN full internal exception")
        preview = self.preview()
        result = self.job("extension_apply", self.arguments(preview), self.intent())
        self.assertEqual(result["state"], "failed")
        self.assertNotIn("PRIVATE_API_TOKEN", json.dumps(result))

    def test_history_read_survives_same_installation_metadata_version_update(self):
        data = json.loads((self.desk / "instance/instance.json").read_text())
        data["version"] = "later-version"
        write_json(self.desk / "instance/instance.json", data)
        self.assertEqual(self.request("GET", "/api/maintenance/desk")[0], 200)
        result = self.job("extension_preview", {"target": "desk", "action": "service-stop"})
        self.assertEqual(result["error"]["reason"], "restart_required")

    def test_startup_scope_change_blocks_first_preview_and_history(self):
        self.control.scopes["desk"] = "different-center-scope"
        result = self.job("extension_preview", {"target": "desk", "action": "service-stop"})
        self.assertEqual(result["error"]["reason"], "restart_required")
        self.assertEqual(self.control.previews, [])
        self.assertEqual(self.request("GET", "/api/maintenance/desk")[0], 400)
        _, _, overview = self.request("GET", "/api/overview")
        desk = next(card for card in overview["cards"] if card["id"] == "desk")
        self.assertFalse(desk["maintenance_ready"])
        self.assertFalse(desk["history_ready"])

    def test_unselected_history_route_and_query_or_invalid_uuid_are_refused(self):
        self.server.app.selected["audit"] = None
        for url in ("/api/maintenance/audit", "/api/maintenance/desk?path=/other",
                    "/api/maintenance/desk/../../other", "/api/maintenance/desk/00000000-0000-0000-0000-000000000000"):
            self.assertIn(self.request("GET", url)[0], (400, 404))


class HubControlPersistenceHTTPTests(core_fixtures.Fixture):
    """Real HTTP -> Controller -> native planner -> private on-disk receipt.

    The inherited fixture replaces OS systemd transport. Controller logic,
    source checks, tickets, native planner, locks, fsync and journal are real.
    """
    request = HubControlHTTPTests.request
    job = HubControlHTTPTests.job
    preview = HubControlHTTPTests.preview
    intent = HubControlHTTPTests.intent
    arguments = HubControlHTTPTests.arguments

    def setUp(self):
        super().setUp()
        self.install()
        self.servers = []
        self.addCleanup(self.close_servers)

    def close_servers(self):
        for server, thread in self.servers:
            server.shutdown()
            thread.join(timeout=3)
            server.server_close()
        self.servers.clear()

    def start_server(self, role="audit"):
        real_controller = controls.Controller
        # Inject only the isolated source location, keeping the real class.
        with mock.patch.object(controls, "Controller", side_effect=lambda **kwargs: real_controller(self.toolkit, **kwargs)):
            self.server = hub.create_server(**{role + "_state": self.state}, port=0)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": .01}, daemon=True)
        self.thread.start()
        self.servers.append((self.server, self.thread))
        self.cookie = self.csrf = None
        code, headers, result = self.request("POST", "/api/login", {"code": self.server.bootstrap_code})
        self.assertEqual(code, 200, result)
        self.cookie = headers["Set-Cookie"].split(";", 1)[0]
        self.csrf = result["csrf"]

    def test_real_controller_receipt_survives_server_restart_and_original_id_is_read_only(self):
        self.start_server()
        before = core_fixtures.disk_snapshot(self.root)
        _, _, overview = self.request("GET", "/api/overview")
        audit = next(card for card in overview["cards"] if card["id"] == "audit")
        self.assertTrue(audit["history_ready"])
        self.assertTrue(audit["maintenance_ready"])
        self.assertEqual(self.request("GET", "/api/maintenance/audit")[2]["operations"], [])
        preview = self.preview(target="audit")
        self.assertEqual(before, core_fixtures.disk_snapshot(self.root))
        self.assertFalse((self.state / "operations-control").exists())
        result = self.job("extension_apply", self.arguments(preview), self.intent())
        self.assertEqual(result["state"], "complete", result)
        self.assertEqual(result["result"]["state"], "succeeded", result)
        identifier = preview["operation_id"]
        self.assertEqual(result["result"]["operation_id"], identifier)
        self.assertEqual(sum("stop" in call for call in self.manager.calls), 1)
        original_journal = (self.state / "operations-control/operations.json").read_bytes()
        old_cookie = self.cookie
        self.close_servers()

        # Same installation, newer metadata: original history remains readable.
        write_json(self.state / "installation.json", {**self.installation, "version": "fixture-two"})
        self.start_server()
        self.assertEqual(self.request("GET", "/api/maintenance/audit", headers={"Cookie": old_cookie})[0], 401)
        code, _, found = self.request("GET", "/api/maintenance/audit/" + identifier)
        self.assertEqual(code, 200, found)
        self.assertEqual(found["state"], "succeeded")
        self.assertEqual(found["operation_id"], identifier)
        self.assertEqual(len(self.request("GET", "/api/maintenance/audit")[2]["operations"]), 1)
        self.assertEqual(self.request("GET", "/api/jobs")[2]["jobs"], [])
        self.assertEqual(sum("stop" in call for call in self.manager.calls), 1)
        self.assertEqual((self.state / "operations-control/operations.json").read_bytes(), original_journal)

    def test_live_hub_does_not_adopt_different_center_before_first_preview(self):
        write_json(self.state / "instance/instance.json", {"schema": 1, "format": "red-magic-desk-instance-v1",
            "customer_id": "alice", "binding_id": "desk-one", "port": 18082, "build_complete": True})
        connection = {"customer_id": "alice", "binding_id": "desk-one", "audit_url": "https://audit.example.test",
                      "token": "PRIVATE-COLLECTION-TEST-CREDENTIAL"}
        write_json(self.state / "instance/secrets/audit.json", connection)
        self.start_server(role="desk")
        write_json(self.state / "instance/secrets/audit.json", {**connection, "audit_url": "https://different.example.test"})
        _, _, overview = self.request("GET", "/api/overview")
        desk = next(card for card in overview["cards"] if card["id"] == "desk")
        self.assertFalse(desk["history_ready"])
        self.assertFalse(desk["maintenance_ready"])
        self.assertNotIn("PRIVATE-COLLECTION-TEST-CREDENTIAL", json.dumps(overview))
        self.assertEqual(self.request("GET", "/api/maintenance/desk")[0], 400)
        result = self.job("extension_preview", {"target": "desk", "action": "service-stop"})
        self.assertEqual(result["error"]["reason"], "restart_required")
        self.assertEqual(sum("stop" in call for call in self.manager.calls), 0)
        self.assertFalse((self.state / "operations-control").exists())


if __name__ == "__main__":
    unittest.main()
