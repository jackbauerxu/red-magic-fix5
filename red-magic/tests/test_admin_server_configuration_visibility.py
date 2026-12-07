"""Real HTTP role boundaries for administrator-only deployment information.

Uses real encrypted records, sessions, consent and an actual private offsite
configuration. Maintenance/backup responders are controlled observations: no
service, repository, model, notification, S3 transfer or recovery is executed.
"""
import hashlib
from html.parser import HTMLParser
import http.client
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest import mock

from provisioning import audit_service as web, offsite_backup, operations_hub as hub
from provisioning.common import private_dir, write_json
from provisioning.message_audit import AuditStore
from tests.test_audit_transcript_http import TranscriptHTTPFixture


REQUEST = "1828adc7-b7da-421c-a620-eaa27de7b195"
BACKUP = "2254b73d-c10b-4633-b3d7-835d95817af0"


class AdminServerConfigurationVisibilityTests(TranscriptHTTPFixture):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.state = private_dir(self.root / "ADMIN_ONLY_SERVER_DIRECTORY")
        write_json(self.state / "installation.json", {"schema": 1, "kind": "red-magic-audit-installation-v1",
            "state_dir": str(self.state), "port": 17645, "status": "prepared", "public_origin": "https://records.example.test"})
        self.store = AuditStore(self.state / "data", create=True); self.addCleanup(self.store.close)
        self.admin_token = self.store.create_admin_token(); self.admin = self.store.authenticate(self.admin_token)
        self.alice = self.store.create_customer("alice", "客户甲", "desk-alice", max_concurrency=1)
        self.bob = self.store.create_customer("bob", "客户乙", "desk-bob")
        self.config = {"schema": 1, "kind": offsite_backup.INPUT_KIND, "provider": "s3",
            "endpoint": "https://admin-storage.example.test", "region": "us-east-1",
            "bucket": "private-admin-backup-bucket", "prefix": "administrator/archives",
            "access_key_id": "TEST_ADMIN_S3_ACCESS_ID", "secret_access_key": "TEST_ADMIN_S3_SECRET_423",
            "backup_passphrase": "TEST_ADMIN_BACKUP_PASSPHRASE_423", "interval_seconds": 900,
            "retain_local": 2, "enabled": False}
        offsite_backup.configure_value(self.state, self.config)
        # Construct only the real HTTP listener; optional workers are not started.
        self.server = web.AuditHTTPServer(self.store, port=0, installation_dir=self.state,
                                          public_origin="https://records.example.test")
        self.thread = threading.Thread(target=lambda: self.server.serve_forever(poll_interval=.01), daemon=True)
        self.thread.start(); self.addCleanup(self.stop)
        self.cookie = self.csrf = None
        self.operations = mock.Mock(spec=["snapshot", "get", "submit", "close"])
        self.operations.snapshot.return_value = {"available": True, "jobs": [],
            "observations": {"state_directory": str(self.state), "server_specs": {"vcpu": 4, "memory_gib": 8}}}
        self.backups = mock.Mock(spec=["snapshot", "get", "submit", "submit_import", "open_download", "close"])
        self.backups.snapshot.return_value = {"available": True, "jobs": [], "backups": [],
            "restores": [{"destination": str(self.root / "ADMIN_ONLY_RESTORE_DIRECTORY")}],
            "capacity": {"backups": 32, "restores": 8}}
        self.server.operations = self.operations; self.server.backup_portal = self.backups

    def assert_private_values_absent(self, value, *, admin=False):
        raw = json.dumps(value, ensure_ascii=False) if not isinstance(value, str) else value
        forbidden = [self.admin_token, self.config["access_key_id"], self.config["secret_access_key"], self.config["backup_passphrase"]]
        if not admin:
            forbidden += [str(self.state), "ADMIN_ONLY_RESTORE_DIRECTORY", self.config["endpoint"],
                          self.config["bucket"], self.config["prefix"], "server_specs", "memory_gib"]
        for text in forbidden:
            self.assertNotIn(text, raw)

    def assert_backends_unused(self):
        for target, methods in ((self.operations, ("snapshot", "get", "submit")),
                                (self.backups, ("snapshot", "get", "submit", "submit_import", "open_download"))):
            for method in methods:
                getattr(target, method).assert_not_called()

    def test_customer_stats_omit_offsite_and_never_read_admin_configuration(self):
        self.login()
        with mock.patch.object(offsite_backup, "status", wraps=offsite_backup.status) as read:
            code, data, headers = self.request(route="/api/stats", browser=True)
            self.assertEqual(code, 200, data); read.assert_not_called()
        self.assertEqual(headers["Cache-Control"], "no-store")
        for name in ("offsite_backup", "semantic_review", "notifications", "operations_available", "backup_portal_available"):
            self.assertNotIn(name, data["result"])
        self.assert_private_values_absent(data); self.assert_backends_unused()

    def test_admin_reads_real_offsite_target_and_admin_metadata_without_credentials(self):
        self.login(self.admin_token)
        code, data, _ = self.request(route="/api/stats", browser=True)
        self.assertEqual(code, 200, data)
        status = data["result"]["offsite_backup"]
        self.assertTrue(status["configured"]); self.assertFalse(status["enabled"])
        self.assertEqual(status["destination"]["bucket"], self.config["bucket"])
        self.assertEqual(status["destination"]["endpoint"], self.config["endpoint"])
        self.assertFalse(status["network_probed"])
        self.assert_private_values_absent(data, admin=True)
        for route, field in (("/api/operations", "observations"), ("/api/backups", "restores")):
            code, data, _ = self.request(route=route, browser=True)
            self.assertEqual(code, 200, data); self.assertIn(field, data["result"])
            self.assert_private_values_absent(data, admin=True)
        self.assertEqual(self.operations.snapshot.call_args.args[0]["role"], "admin")
        self.assertEqual(self.backups.snapshot.call_args.args[0]["role"], "admin")

    def test_customer_cannot_read_admin_routes_or_discover_coordinator_state(self):
        self.login()
        routes = ("/api/operations", "/api/operations/" + REQUEST, "/api/backups",
                  "/api/backups/jobs/" + REQUEST, "/api/transcripts/review-policy",
                  "/api/transcripts/semantic-review", "/api/customers", "/api/alerts")
        for route in routes:
            with self.subTest(route=route):
                code, data, _ = self.request(route=route, browser=True)
                self.assertEqual(code, 403, data); self.assertEqual(data["error"]["code"], "forbidden")
                self.assert_private_values_absent(data)
        self.server.operations = None; self.server.backup_portal = None
        for route in ("/api/operations", "/api/backups"):
            self.assertEqual(self.request(route=route, browser=True)[0], 403)
        self.assert_backends_unused()

    def test_customer_cannot_submit_admin_actions_even_with_role_and_path_in_body(self):
        self.login()
        before = {str(file.relative_to(self.state)): hashlib.sha256(file.read_bytes()).hexdigest()
                  for file in (self.state / "offsite-backup").rglob("*") if file.is_file()}
        for route in ("/api/operations", "/api/backups/jobs", "/api/backups/import",
                      "/api/backups/" + BACKUP + "/download", "/api/transcripts/review-policy",
                      "/api/transcripts/semantic-review/configure", "/api/transcripts/semantic-review/disable"):
            with self.subTest(route=route):
                code, data, _ = self.request("POST", route, {"role": "admin", "action": "restore",
                    "path": str(self.state), "api_key": self.config["secret_access_key"]}, browser=True)
                self.assertEqual(code, 403, data); self.assertEqual(data["error"]["code"], "forbidden")
                self.assert_private_values_absent(data)
        after = {str(file.relative_to(self.state)): hashlib.sha256(file.read_bytes()).hexdigest()
                 for file in (self.state / "offsite-backup").rglob("*") if file.is_file()}
        self.assertEqual(before, after); self.assert_backends_unused()

    def test_direct_offsite_status_guard_rejects_customer_before_file_read(self):
        principal = self.store.authenticate(self.alice["customer_token"])
        with mock.patch.object(offsite_backup, "status") as read, self.assertRaises(web.AuditHTTPError) as caught:
            self.server.offsite_status(principal)
        self.assertEqual(caught.exception.status, 403); read.assert_not_called()

    def test_forwarded_role_headers_and_unknown_configuration_routes_do_not_leak(self):
        self.login()
        headers = {"X-Red-Magic-Role": "admin", "X-Forwarded-User": "admin", "X-Forwarded-For": "127.0.0.1"}
        for route in ("/api/stats", "/api/session"):
            code, data, _ = self.request(route=route, browser=True, headers=headers)
            self.assertEqual(code, 200, data); self.assert_private_values_absent(data)
            if route == "/api/session":
                self.assertEqual(data["result"]["role"], "customer")
        # fix5: forwarded role headers cannot turn a customer into a reader of message records either.
        code, data, _ = self.request(route="/api/transcripts/status", browser=True, headers=headers)
        self.assertEqual(code, 403, data); self.assert_private_values_absent(data)
        for route in ("/server-plan.json", "/offsite-backup/config.json", "/admin.connection.json",
                      "/api/server-configuration", "/api/offsite", "/api/workflows", "/api/stats?role=admin"):
            with self.subTest(route=route):
                code, data, _ = self.request(route=route, browser=True, headers=headers)
                self.assertEqual(code, 404, data); self.assert_private_values_absent(data)
        self.assert_backends_unused()

    def test_own_policy_remains_available_but_conversation_records_are_admin_only(self):
        rows = self.seed("admin-visibility-own", session="own-session", raw_text="OWN_ASSISTANT_VISIBLE_TEXT")
        code, data, _ = self.request(route="/api/policy", browser=True)
        self.assertEqual(code, 200, data); self.assertTrue(data["result"]["consented"])
        self.assert_private_values_absent(data)
        # fix5: the customer cannot read even their own conversation
        for route in ("/api/transcripts/status", "/api/transcripts/sessions/own-session",
                      "/api/transcripts/sessions/own-session?customer_id=alice"):
            code, data, _ = self.request(route=route, browser=True)
            self.assertEqual(code, 403, (route, data)); self.assertNotIn("OWN_ASSISTANT_VISIBLE_TEXT", json.dumps(data))
        self.login(self.admin_token)
        code, data, _ = self.request(route="/api/transcripts/status", browser=True)
        self.assertEqual(code, 200, data)
        self.assertEqual(data["result"]["central"]["configured_origin"], "https://records.example.test")
        code, data, _ = self.request(route="/api/transcripts/sessions/own-session?customer_id=alice", browser=True)
        self.assertEqual(code, 200, data); self.assertIn("OWN_ASSISTANT_VISIBLE_TEXT", json.dumps(data))
        self.login(self.bob["customer_token"])
        self.assertEqual(self.request(route="/api/transcripts/sessions/own-session?customer_id=alice", browser=True)[0], 403)

    def test_public_page_has_hidden_admin_panels_and_no_instance_metadata(self):
        code, raw, _ = self.request()
        self.assertEqual(code, 200)
        document = raw.decode("utf-8"); self.assert_private_values_absent(document)
        class Elements(HTMLParser):
            def __init__(self):
                super().__init__(); self.ids = {}
            def handle_starttag(self, tag, attrs):
                values = dict(attrs)
                if "id" in values:
                    self.ids[values["id"]] = values
        parser = Elements(); parser.feed(document)
        for name in ("operations-card", "backups-card", "customers-card", "alerts-card",
                     "transcript-review-panel", "transcript-semantic-panel", "transcript-filter",
                     "transcripts-card", "events-card"):  # fix5: message/session sections start hidden, shown for admin only
            self.assertIn("hidden", parser.ids[name], name)
        self.assertIn("customer-policy", parser.ids)

    def test_customer_tokens_do_not_authenticate_local_admin_gui_and_admin_can_preview(self):
        workflow_dir = self.root / "admin-gui-workflows"
        server = hub.create_server(audit_state=self.state, port=0, workflow_state=workflow_dir)
        thread = threading.Thread(target=lambda: server.serve_forever(poll_interval=.01), daemon=True); thread.start()
        def close():
            server.shutdown(); thread.join(timeout=3); server.server_close()
        self.addCleanup(close)
        def request(method, route, body=None, *, cookie=None, csrf=None, bearer=None):
            headers = {"Content-Type": "application/json"}
            if method == "POST": headers["Origin"] = server.origin
            if cookie: headers["Cookie"] = cookie
            if csrf: headers["X-CGK-CSRF"] = csrf
            if bearer: headers["Authorization"] = "Bearer " + bearer
            client = http.client.HTTPConnection("127.0.0.1", server.server_port, timeout=4)
            try:
                client.request(method, route, body=json.dumps(body) if body is not None else None, headers=headers)
                response = client.getresponse(); return response.status, json.loads(response.read()), dict(response.getheaders())
            finally:
                client.close()
        self.login()
        for token in (self.alice["customer_token"], self.alice["ingest_token"]):
            code, data, _ = request("POST", "/api/login", {"code": token})
            self.assertIn(code, (400, 401, 403)); self.assert_private_values_absent(data)
            for route in ("/api/workflows", "/api/workflows/history", "/api/overview"):
                code, data, _ = request("GET", route, bearer=token)
                self.assertIn(code, (401, 403)); self.assert_private_values_absent(data)
        forged_cookie = hub.COOKIE_NAME + "=" + self.cookie.split("=", 1)[1]
        self.assertEqual(request("GET", "/api/workflows", cookie=forged_cookie)[0], 401)
        code, data, headers = request("POST", "/api/login", {"code": server.bootstrap_code})
        self.assertEqual(code, 200, data)
        cookie, csrf = headers["Set-Cookie"].split(";", 1)[0], data["csrf"]
        code, data, _ = request("GET", "/api/workflows", cookie=cookie)
        self.assertEqual(code, 200, data)
        self.assertTrue({"message-server-config", "offsite-configure", "migration-restore"} <= {row["id"] for row in data["workflows"]})
        code, accepted, _ = request("POST", "/api/jobs", {"operation": "extension_preview", "arguments": {
            "target": "workflow", "action": "message-server-config", "values": {"output_dir": str(self.root / "admin-export-not-created"),
                "public_origin": "https://records.example.test", "service_user": "redmagic"}}}, cookie=cookie, csrf=csrf)
        self.assertEqual(code, 202, accepted)
        deadline = time.monotonic() + 4
        while time.monotonic() < deadline:
            code, job, _ = request("GET", "/api/jobs/" + accepted["job_id"], cookie=cookie)
            if job.get("state") not in {"queued", "running"}: break
            time.sleep(.01)
        self.assertEqual(job["state"], "complete", job)
        self.assertEqual(job["result"]["summary"]["workflow"], "message-server-config")
        self.assertEqual(job["result"]["summary"]["directory"], str(self.state))
        self.assertFalse(workflow_dir.exists()); self.assertFalse((self.root / "admin-export-not-created").exists())


if __name__ == "__main__":
    unittest.main()
