"""Real loopback HTTP, authentication, tickets and child execution for workflows.

Only the trusted executable selection is a locally generated fixture. Selection
files, guards, workflow journals, HTTP checks and process execution are real.
"""
import http.client
import json
from pathlib import Path
import tempfile
import threading
import time
import unittest
import uuid
from unittest import mock

from provisioning import operations_cli, operations_control, operations_hub as hub
from provisioning import operations_workflows as workflows
from provisioning.common import write_json
from tests.test_operations_workflows import make_toolkit, observations, strings


class OperationsWorkflowHTTPTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.audit = self.root / "audit-not-created"
        self.desk = self.root / "desk-not-created"
        self.state = self.root / "operations"
        self.journal = self.state / "workflows"
        self.toolkit, self.capture, self.policy = make_toolkit(self.root)
        selected = {"audit_state": str(self.audit), "desk_state": str(self.desk)}
        self._write_selection(selected)
        self.writer = mock.Mock(side_effect=self._write_selection)
        self.resolver = mock.Mock(return_value=self.toolkit)
        # Observe a stable, independently hashed executable source while root
        # develops the rest of this shared checkout in parallel.
        control = operations_control.Controller(self.toolkit)
        with mock.patch.object(operations_control, "Controller", return_value=control):
            self.server = hub.create_server(audit_state=self.audit, desk_state=self.desk, port=0,
                toolkit_resolver=self.resolver,
                selection_guard=operations_cli._selection_guard(self.state, selected),
                selection_writer=self.writer, workflow_state=self.journal)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": .01}, daemon=True)
        self.thread.start()
        self.addCleanup(self.close)
        self.cookie = self.csrf = None
        status, headers, body = self.request("POST", "/api/login", {"code": self.server.bootstrap_code})
        self.assertEqual(status, 200, body)
        self.cookie = headers["Set-Cookie"].split(";", 1)[0]
        self.csrf = body["csrf"]

    def _write_selection(self, values):
        write_json(self.state / "selection.json", {"schema": 1, "product": "Red Magic",
                                                   "kind": "operations-selection", "targets": values})
        return operations_cli._selection_guard(self.state, values)

    def close(self):
        self.server.shutdown()
        self.thread.join(timeout=3)
        self.server.server_close()

    def headers(self, method, authenticated=True):
        values = {"Host": self.server.expected_host}
        if method == "POST":
            values.update({"Origin": self.server.origin, "Content-Type": "application/json"})
        if authenticated and self.cookie:
            values["Cookie"] = self.cookie
        if authenticated and method == "POST" and self.csrf:
            values["X-CGK-CSRF"] = self.csrf
        return values

    def request(self, method, url, body=None, *, headers=None, authenticated=True, duplicates=()):
        client = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=5)
        actual = self.headers(method, authenticated)
        for key, value in (headers or {}).items():
            if value is None:
                actual.pop(key, None)
            else:
                actual[key] = value
        raw = None if body is None else json.dumps(body).encode()
        try:
            client.putrequest(method, url, skip_host=True)
            for key, value in actual.items():
                client.putheader(key, value)
            for key, value in duplicates:
                client.putheader(key, value)
            if raw is not None:
                client.putheader("Content-Length", str(len(raw)))
            client.endheaders(raw)
            response = client.getresponse()
            content = response.read()
            return response.status, dict(response.getheaders()), json.loads(content)
        finally:
            client.close()

    def wait_job(self, identifier):
        deadline = time.monotonic() + 6
        while time.monotonic() < deadline:
            status, _, result = self.request("GET", "/api/jobs/" + identifier)
            self.assertEqual(status, 200, result)
            if result["state"] not in {"queued", "running"}:
                return result
            time.sleep(.01)
        self.fail("workflow fixture did not finish within bound")

    def preview(self, action="audit-status", values=None):
        status, _, response = self.request("POST", "/api/jobs", {"operation": "extension_preview",
            "arguments": {"target": "workflow", "action": action, "values": values or {}}})
        self.assertEqual(status, 202, response)
        job = self.wait_job(response["job_id"])
        self.assertEqual(job["state"], "complete", job)
        return job["result"]

    def intent(self):
        status, _, body = self.request("POST", "/api/job-intents", {"operation": "extension_apply"})
        self.assertEqual(status, 201, body)
        return body["job_id"]

    def apply_body(self, preview, intent):
        return {"operation": "extension_apply", "intent_id": intent,
                "arguments": {"confirmation_id": preview["confirmation_id"],
                              "operation_id": preview["operation_id"], "confirmed": True}}

    def test_all_workflow_gets_and_preview_leave_unprepared_targets_uncreated(self):
        before = {str(p.relative_to(self.root)): p.read_bytes() for p in self.root.rglob("*") if p.is_file()}
        for endpoint in ("/api/workflows", "/api/workflows/history", "/api/overview", "/api/jobs", "/api/session"):
            status, headers, body = self.request("GET", endpoint)
            self.assertEqual(status, 200, body)
            self.assertIn("no-store", headers["Cache-Control"])
        preview = self.preview()
        self.assertEqual(uuid.UUID(preview["operation_id"]).version, 4)
        self.assertEqual(preview["target"], "workflow")
        self.assertEqual(before, {str(p.relative_to(self.root)): p.read_bytes() for p in self.root.rglob("*") if p.is_file()})
        self.assertFalse(self.audit.exists())
        self.assertFalse(self.desk.exists())
        self.assertFalse(self.journal.exists())
        self.resolver.assert_not_called()
        self.writer.assert_not_called()

    def test_secret_preview_uses_real_child_without_persisting_or_returning_inputs(self):
        secret, token = "SYNTHETIC-API-KEY-HTTP-12345", "SYNTHETIC-CONNECTION-HTTP-98765"
        document = json.dumps({"credential": {"token": token}, "kind": "fixture"})
        preview = self.preview("desk-prepare", {"api_key": secret, "connection": document})
        for value in (secret, token, document):
            self.assertFalse(any(value in text for text in strings(preview)))
        intent = self.intent()
        status, _, result = self.request("POST", "/api/jobs", self.apply_body(preview, intent))
        self.assertEqual(status, 202, result)
        job = self.wait_job(intent)
        self.assertEqual(job["result"]["state"], "succeeded", job)
        self.assertEqual(job["result"]["operation_id"], preview["operation_id"])
        status, _, receipt = self.request("GET", "/api/workflows/" + preview["operation_id"])
        self.assertEqual(status, 200, receipt)
        self.assertEqual(receipt["state"], "succeeded")
        record, = observations(self.capture)
        for value in (secret, token, document):
            self.assertFalse(any(value in text for text in strings(record)))
            self.assertFalse(any(value in text for text in strings(job)))
            self.assertFalse(any(value in text for text in strings(receipt)))
            for file in self.journal.glob("*.json"):
                self.assertFalse(any(value in text for text in strings(json.loads(file.read_text()))))
        self.assertFalse(list(self.journal.glob(".workflow-input-*")))

    def test_origin_host_csrf_and_duplicate_headers_are_enforced_before_writes(self):
        body = {"operation": "extension_preview", "arguments": {"target": "workflow", "action": "audit-status", "values": {}}}
        cases = [({"Host": "evil.example"}, ()), ({"Origin": "https://evil.example"}, ()),
                 ({"Origin": None}, ()), ({"X-CGK-CSRF": None}, ()), ({"X-CGK-CSRF": "wrong"}, ()),
                 ({"Sec-Fetch-Site": "cross-site"}, ()), ({}, (("Host", self.server.expected_host),)),
                 ({}, (("X-CGK-CSRF", self.csrf),)), ({}, (("Origin", self.server.origin),))]
        for headers, duplicates in cases:
            with self.subTest(headers=list(headers), duplicate=duplicates[0][0] if duplicates else None):
                status, _, _ = self.request("POST", "/api/jobs", body, headers=headers, duplicates=duplicates)
                self.assertEqual(status, 403)
                status, _, _ = self.request("POST", "/api/selection", {
                    "targets": {"audit_state": str(self.root / "other-audit")}, "confirmed": True},
                    headers=headers, duplicates=duplicates)
                self.assertEqual(status, 403)
        self.assertEqual(self.server.app.jobs, {})
        self.assertFalse(self.journal.exists())
        self.writer.assert_not_called()
        self.resolver.assert_not_called()

    def test_anonymous_or_cross_origin_workflow_reads_are_denied(self):
        for endpoint in ("/api/workflows", "/api/workflows/history", "/api/workflows/" + str(uuid.uuid4())):
            self.assertEqual(self.request("GET", endpoint, authenticated=False)[0], 401)
            self.assertEqual(self.request("GET", endpoint, headers={"Origin": "https://evil.example"})[0], 403)
            self.assertEqual(self.request("GET", endpoint, headers={"Host": "localhost:12345"})[0], 403)
        self.assertFalse(self.journal.exists())

    def test_scope_change_revokes_previous_preview_and_prepared_intent(self):
        previous = self.preview()
        intent = self.intent()
        alternate = self.root / "alternate-audit"
        status, _, body = self.request("POST", "/api/selection", {
            "targets": {"audit_state": str(alternate)}, "confirmed": True})
        self.assertEqual(status, 200, body)
        self.assertTrue(body["old_previews_revoked"])
        self.assertFalse(alternate.exists())
        self.assertEqual(self.server.app.jobs[intent]["state"], "canceled")
        self.assertNotIn(previous["confirmation_id"], self.server.app.tickets)
        status, _, rejected = self.request("POST", "/api/jobs", self.apply_body(previous, intent))
        self.assertEqual(status, 400)
        self.assertEqual(rejected["error"]["reason"], "submission_closed")
        self.assertFalse(self.capture.exists())
        current = self.preview()
        self.assertEqual(current["summary"]["directory"], str(alternate))
        current_intent = self.intent()
        self.assertEqual(self.request("POST", "/api/jobs", self.apply_body(current, current_intent))[0], 202)
        self.assertEqual(self.wait_job(current_intent)["result"]["state"], "succeeded")
        record, = observations(self.capture)
        self.assertIn(str(alternate), record["argv"])
        self.assertNotIn(str(self.audit), record["argv"])

    def test_lost_execution_body_is_reconciled_by_original_intent_without_repeat(self):
        preview, intent = self.preview(), self.intent()
        client = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=5)
        try:
            client.request("POST", "/api/jobs", body=json.dumps(self.apply_body(preview, intent)), headers=self.headers("POST"))
            response = client.getresponse()
            self.assertEqual(response.status, 202)
            # Discard the acceptance body: only the already known intent and
            # operation identifiers are used to recover the result.
            response.close()
        finally:
            client.close()
        job = self.wait_job(intent)
        self.assertEqual(job["result"]["operation_id"], preview["operation_id"])
        self.assertEqual(job["result"]["state"], "succeeded")
        status, _, rejected = self.request("POST", "/api/jobs", self.apply_body(preview, intent))
        self.assertEqual(status, 400)
        self.assertEqual(rejected["error"]["reason"], "submission_closed")
        self.assertEqual(len(observations(self.capture)), 1)

    def test_logout_revokes_private_preview_and_old_cookie(self):
        preview = self.preview("audit-backup", {"backup_file": str(self.root / "new.rma"),
                                                "passphrase": "SYNTHETIC-HTTP-PASSWORD-12345"})
        intent = self.intent()
        self.assertEqual(self.request("POST", "/api/logout", {})[0], 200)
        self.assertEqual(self.server.app.tickets, {})
        self.assertEqual(self.request("GET", "/api/workflows")[0], 401)
        self.assertEqual(self.request("POST", "/api/jobs", self.apply_body(preview, intent))[0], 401)
        self.assertFalse(self.capture.exists())
        self.assertFalse(self.journal.exists())

    def test_scope_cannot_change_while_actual_child_is_running(self):
        write_json(self.policy, {"kind": "sleep"})
        preview, intent = self.preview(), self.intent()
        with mock.patch.object(workflows, "TIMEOUT", .5):
            self.assertEqual(self.request("POST", "/api/jobs", self.apply_body(preview, intent))[0], 202)
            deadline = time.monotonic() + 2
            while not self.capture.exists() and time.monotonic() < deadline:
                time.sleep(.005)
            self.assertTrue(self.capture.exists())
            status, _, _ = self.request("POST", "/api/selection", {
                "targets": {"audit_state": str(self.root / "another-audit")}, "confirmed": True})
            self.assertEqual(status, 429)
            job = self.wait_job(intent)
        self.assertEqual(job["result"]["reason"], "timeout")
        self.writer.assert_not_called()


if __name__ == "__main__":
    unittest.main()
