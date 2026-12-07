"""Real HTTP/session boundaries and encrypted streaming; no live deployment."""
from __future__ import annotations

import hashlib
import http.client
import json
from pathlib import Path
import sys
import threading
import types
import unittest
from unittest import mock

from provisioning import audit_service as web
from provisioning.common import write_private
from provisioning.message_audit import AuditError, AuditStore
from tests.test_audit_service import AuditFixture
from tests.test_audit_recovery import AuditBackupFixture


REQUEST_ID = "1828adc7-b7da-421c-a620-eaa27de7b195"
BACKUP_ID = "2254b73d-c10b-4633-b3d7-835d95817af0"
PREVIEW_ID = "3797c844-1e57-43a0-b932-d69f766d911d"
RESTORE_ID = "441ca1b3-59f7-4c6a-bbfa-9c8f06fab93d"
PASSWORD = "Red-Magic-test-passphrase-only-901"
CREATE = {"action": "create", "request_id": REQUEST_ID, "parameters": {}, "passphrase": PASSWORD}


class TrackedStream:
    def __init__(self, stream, *, fail_after=None, after_read=None):
        self.stream, self.fail_after, self.after_read = stream, fail_after, after_read
        self.reads = []
        self.closed_event = threading.Event()
    def fileno(self):
        return self.stream.fileno()
    def seek(self, offset):
        return self.stream.seek(offset)
    def read(self, count):
        if self.fail_after is not None and len(self.reads) >= self.fail_after:
            raise OSError("PRIVATE_READ_EXCEPTION_PASSWORD")
        self.reads.append(count)
        data = self.stream.read(count)
        if self.after_read is not None:
            callback, self.after_read = self.after_read, None
            callback()
        return data
    def close(self):
        self.stream.close()
        self.closed_event.set()
    @property
    def closed(self):
        return self.stream.closed


class AuditBackupHTTPTests(AuditFixture):
    def setUp(self):
        super().setUp()
        self.portal = mock.Mock(spec=["snapshot", "get", "submit", "open_download", "close"])
        self.job = {"request_id": REQUEST_ID, "action": "create", "status": "queued"}
        self.portal.submit.return_value = self.job
        self.portal.get.return_value = self.job
        self.portal.snapshot.return_value = {"available": True, "writes_allowed": True,
            "jobs": [], "backups": [], "restores": [], "active_request_id": None}
        self.server.backup_portal = self.portal

    def endpoints(self):
        return [("GET", "/api/backups", None),
                ("GET", "/api/backups/jobs/" + REQUEST_ID, None),
                ("POST", "/api/backups/jobs", CREATE),
                ("POST", "/api/backups/" + BACKUP_ID + "/download", {})]

    def assert_unused(self):
        for method in ("snapshot", "get", "submit", "open_download"):
            getattr(self.portal, method).assert_not_called()

    def download(self, data=None, **stream_options):
        data = data if data is not None else b"RED-MAGIC-CIPHERTEXT\0" * 8000
        self.download_count = getattr(self, "download_count", 0) + 1
        self.file = Path(self.temp.name) / ("download-" + str(self.download_count) + ".rma")
        write_private(self.file, data)
        self.stream = TrackedStream(self.file.open("rb"), **stream_options)
        self.addCleanup(self.stream.close)
        value = {"stream": self.stream, "filename": "Red-Magic-Audit-" + BACKUP_ID + ".rma",
                 "size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        self.portal.open_download.return_value = value
        return data, value

    def assert_download_closed(self):
        # Receiving Content-Length bytes can finish before the server thread
        # returns from its final socket write and exits contextlib.closing.
        # Wait for the actual close; a leaked descriptor still fails boundedly.
        self.assertTrue(self.stream.closed_event.wait(timeout=1), "download descriptor was not closed")
        self.assertTrue(self.stream.closed)

    def test_admin_lists_submits_and_gets_with_server_derived_session_identity(self):
        self.login(self.admin_token)
        key = self.cookie.split("=", 1)[1]
        session_id = hashlib.sha256(key.encode()).hexdigest()
        for method, route, body in self.endpoints()[:3]:
            code, result, headers = self.request(method, route, body, browser=True)
            self.assertEqual(code, 202 if method == "POST" else 200, result)
            self.assertTrue(result["ok"])
            self.assertEqual(headers["Cache-Control"], "no-store")
            self.assertNotIn(PASSWORD, json.dumps(result))
            self.assertNotIn(key, json.dumps(result))
        for name in ("snapshot", "get", "submit"):
            call = getattr(self.portal, name).call_args
            self.assertEqual(call.args[0]["token_id"], self.admin["token_id"])
            self.assertEqual(call.kwargs["session_id"], session_id)
        self.assertEqual(self.portal.submit.call_args.args[1:], ("create", REQUEST_ID))
        self.assertEqual(self.portal.submit.call_args.kwargs["parameters"], {})
        self.assertEqual(self.portal.submit.call_args.kwargs["passphrase"], PASSWORD)

    def test_restore_and_preview_parameters_are_explicit_and_pathless(self):
        self.login(self.admin_token)
        for action, parameters in (("preview", {"backup_id": BACKUP_ID}),
                                   ("restore", {"preview_id": PREVIEW_ID, "confirmed": True})):
            body = {**CREATE, "action": action, "parameters": parameters}
            code, result, _ = self.request("POST", "/api/backups/jobs", body, browser=True)
            self.assertEqual(code, 202, result)
            self.assertEqual(self.portal.submit.call_args.args[1], action)
            self.assertEqual(self.portal.submit.call_args.kwargs["parameters"], parameters)

    def test_customer_is_forbidden_before_backend_or_body_processing(self):
        self.login()
        for method, route, body in self.endpoints():
            code, result, _ = self.request(method, route, body, browser=True)
            self.assertEqual(code, 403, result)
            self.assertEqual(result["error"]["code"], "forbidden")
        code, _, _ = self.request("POST", "/api/backups/jobs", {"role": "admin", "path": "/private"}, browser=True)
        self.assertEqual(code, 403)
        self.server.backup_portal = None
        self.assertEqual(self.request(route="/api/backups", browser=True)[0], 403)
        self.assert_unused()

    def test_no_session_and_bearer_cannot_access_browser_backups(self):
        for method, route, body in self.endpoints():
            code, result, _ = self.request(method, route, body)
            self.assertEqual(code, 401, result)
        for token in (self.admin_token, self.alice["ingest_token"]):
            code, _, _ = self.request("POST", "/api/backups/jobs", CREATE, bearer=token,
                headers={"X-Forwarded-User": "admin", "X-Forwarded-For": "127.0.0.1"})
            self.assertEqual(code, 403)
        self.assert_unused()

    def test_mutations_and_downloads_require_origin_csrf_host_and_fetch_site(self):
        self.login(self.admin_token)
        for route, body in (("/api/backups/jobs", CREATE), ("/api/backups/" + BACKUP_ID + "/download", {})):
            for headers in ({"Origin": "https://unrelated.invalid"}, {web.CSRF_HEADER: "wrong"},
                            {"Sec-Fetch-Site": "cross-site"}, {"Host": "unrelated.invalid"}):
                with self.subTest(route=route, headers=headers):
                    self.assertEqual(self.request("POST", route, body, browser=True, headers=headers)[0], 403)
            self.assertEqual(self.request("POST", route, body, browser=True, origin=False)[0], 400)
        self.csrf = None
        self.assertEqual(self.request("POST", "/api/backups/jobs", CREATE, browser=True)[0], 400)
        self.assert_unused()

    def test_strict_top_level_body_and_no_client_chosen_session(self):
        self.login(self.admin_token)
        for body in ({}, [], {k: v for k, v in CREATE.items() if k != "passphrase"},
                     {**CREATE, "role": "admin"}, {**CREATE, "session_id": "f" * 64},
                     {**CREATE, "path": "/private"}, {**CREATE, "state_dir": "/private"}):
            with self.subTest(body=body):
                code, result, _ = self.request("POST", "/api/backups/jobs", body, browser=True)
                self.assertEqual(code, 400, result)
                self.assertNotIn(PASSWORD, json.dumps(result))
        raw = json.dumps(CREATE)[:-1] + ',"passphrase":"different-passphrase"}'
        self.assertEqual(self.request("POST", "/api/backups/jobs", raw=raw.encode(), browser=True)[0], 400)
        self.assert_unused()

    def test_exact_actions_parameters_and_uuid4_are_required(self):
        self.login(self.admin_token)
        candidates = [{**CREATE, "action": "delete"}, {**CREATE, "action": []},
            {**CREATE, "request_id": "../unrelated"}, {**CREATE, "request_id": REQUEST_ID.upper()},
            {**CREATE, "parameters": {"path": "/private"}}, {**CREATE, "parameters": []},
            {**CREATE, "action": "preview", "parameters": {"backup_id": BACKUP_ID, "path": "/private"}},
            {**CREATE, "action": "preview", "parameters": {"backup_id": "wrong"}},
            {**CREATE, "action": "restore", "parameters": {"preview_id": PREVIEW_ID, "confirmed": False}},
            {**CREATE, "action": "restore", "parameters": {"preview_id": PREVIEW_ID, "confirmed": 1}},
            {**CREATE, "action": "restore", "parameters": {"preview_id": PREVIEW_ID, "confirmed": True, "destination": "/private"}}]
        for body in candidates:
            with self.subTest(body=body):
                self.assertEqual(self.request("POST", "/api/backups/jobs", body, browser=True)[0], 400)
        self.assert_unused()

    def test_invalid_passphrase_is_rejected_without_echo(self):
        self.login(self.admin_token)
        for secret in (None, 123, "short", "x" * 1025, "x" * 20 + "\n", "x" * 20 + "\0"):
            code, result, _ = self.request("POST", "/api/backups/jobs", {**CREATE, "passphrase": secret}, browser=True)
            self.assertEqual(code, 400, result)
            self.assertEqual(result["error"]["code"], "invalid_passphrase")
        self.assert_unused()

    def test_queries_wrong_ids_and_download_body_are_not_forwarded(self):
        self.login(self.admin_token)
        for method, route, body in self.endpoints():
            self.assertEqual(self.request(method, route + "?path=/private", body, browser=True)[0], 400 if method == "POST" else 404)
        for route in ("/api/backups/jobs/wrong", "/api/backups/jobs/" + REQUEST_ID + "/extra"):
            self.assertEqual(self.request(route=route, browser=True)[0], 400)
        for body in ({"path": "/private"}, {"backup_id": BACKUP_ID}):
            self.assertEqual(self.request("POST", "/api/backups/" + BACKUP_ID + "/download", body, browser=True)[0], 400)
        self.assertEqual(self.request("POST", "/api/backups/wrong/download", {}, browser=True)[0], 400)
        self.assert_unused()

    def test_missing_portal_and_availability_are_admin_only(self):
        self.login()
        self.assertNotIn("backup_portal_available", self.request(route="/api/stats", browser=True)[1]["result"])
        self.login(self.admin_token)
        self.assertIs(self.request(route="/api/stats", browser=True)[1]["result"]["backup_portal_available"], True)
        for missing in (True, False):
            self.server.backup_portal = None if missing else self.portal
            self.server.backup_error = None if missing else "PRIVATE_STARTUP_PATH"
            self.assertIs(self.request(route="/api/stats", browser=True)[1]["result"]["backup_portal_available"], False)
            for method, route, body in self.endpoints():
                code, result, headers = self.request(method, route, body, browser=True)
                self.assertEqual(code, 503, result)
                self.assertEqual(result["error"]["code"], "backup_portal_unavailable")
                self.assertNotIn("PRIVATE", json.dumps(result))
                self.assertEqual(headers["Retry-After"], "5")
        self.assert_unused()

    def test_error_reason_is_safe_but_raw_secrets_are_never_returned(self):
        self.login(self.admin_token)
        for error in (RuntimeError(PASSWORD + " PRIVATE_PATH"), web.AuditHTTPError("preview_expired", 409)):
            error.args = (PASSWORD + " PRIVATE_PATH",)
            self.portal.submit.side_effect = error
            code, result, _ = self.request("POST", "/api/backups/jobs", CREATE, browser=True)
            self.assertEqual(code, 409 if isinstance(error, web.AuditHTTPError) else 503)
            self.assertNotIn(PASSWORD, json.dumps(result))
            self.assertNotIn("PRIVATE_PATH", json.dumps(result))

    def test_download_streams_exact_ciphertext_in_bounded_chunks_and_closes_fd(self):
        data, value = self.download()
        self.login(self.admin_token)
        code, result, headers = self.request("POST", "/api/backups/" + BACKUP_ID + "/download", {}, browser=True)
        self.assertEqual(code, 200)
        self.assertEqual(result, data)
        self.assertEqual(headers["Content-Type"], "application/octet-stream")
        self.assertEqual(headers["Content-Length"], str(len(data)))
        self.assertEqual(headers["Content-Disposition"], 'attachment; filename="' + value["filename"] + '"')
        self.assertEqual(headers["X-Red-Magic-SHA256"], value["sha256"])
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assert_download_closed()
        self.assertGreater(len(self.stream.reads), 1)
        self.assertLessEqual(max(self.stream.reads), 65536)
        self.portal.open_download.assert_called_once()

    def test_get_and_head_never_open_download_or_submit(self):
        self.login(self.admin_token)
        for method in ("GET", "HEAD"):
            self.assertEqual(self.request(method, "/api/backups/" + BACKUP_ID + "/download", browser=True)[0], 404)
        self.assert_unused()

    def test_download_descriptor_validation_fails_before_binary_headers(self):
        self.login(self.admin_token)
        for key, bad in (("filename", '../secret.rma'), ("filename", 'safe\r\nInjected: yes'),
                         ("size", True), ("size", 0), ("size", 10**12), ("sha256", 'x' * 64)):
            _, value = self.download()
            value[key] = bad
            code, result, _ = self.request("POST", "/api/backups/" + BACKUP_ID + "/download", {}, browser=True)
            self.assertEqual(code, 503, result)
            self.assertEqual(result["error"]["code"], "backup_download_invalid")
            self.assert_download_closed()

    def test_non_private_and_wrong_size_files_cannot_be_downloaded(self):
        self.login(self.admin_token)
        for change in ("permissions", "size"):
            _, value = self.download()
            if change == "permissions":
                self.file.chmod(0o644)
            else:
                value["size"] += 1
            code, result, _ = self.request("POST", "/api/backups/" + BACKUP_ID + "/download", {}, browser=True)
            self.assertEqual(code, 503, result)
            self.assert_download_closed()

    def test_mid_download_read_failure_truncates_and_never_appends_json(self):
        self.download(fail_after=1)
        self.login(self.admin_token)
        with self.assertRaises(http.client.IncompleteRead) as caught:
            self.request("POST", "/api/backups/" + BACKUP_ID + "/download", {}, browser=True)
        self.assertEqual(len(caught.exception.partial), 65536)
        self.assertNotIn(b'"ok":false', caught.exception.partial)
        self.assertNotIn(b"PRIVATE_READ_EXCEPTION", caught.exception.partial)
        self.assert_download_closed()

    def test_mismatched_hash_withholds_final_chunk(self):
        self.login(self.admin_token)
        _, value = self.download()
        value["sha256"] = "0" * 64
        with self.assertRaises(http.client.IncompleteRead) as caught:
            self.request("POST", "/api/backups/" + BACKUP_ID + "/download", {}, browser=True)
        self.assertLess(len(caught.exception.partial), value["size"])
        self.assertNotIn(b'"error"', caught.exception.partial)
        self.assert_download_closed()

    def test_in_place_change_during_stream_withholds_final_chunk(self):
        self.login(self.admin_token)
        def mutate():
            with self.file.open("r+b") as stream:
                stream.seek(0)
                stream.write(b"X")
        self.download(after_read=mutate)
        with self.assertRaises(http.client.IncompleteRead) as caught:
            self.request("POST", "/api/backups/" + BACKUP_ID + "/download", {}, browser=True)
        self.assertLess(len(caught.exception.partial), self.file.stat().st_size)
        self.assert_download_closed()

    def test_disconnected_download_closes_file_and_does_not_send_json(self):
        _, value = self.download()
        handler = web.AuditHandler.__new__(web.AuditHandler)
        handler._response_started = False
        handler.send_response = mock.Mock()
        handler.send_header = mock.Mock()
        handler.end_headers = mock.Mock()
        handler.wfile = mock.Mock()
        handler.wfile.write.side_effect = BrokenPipeError("connection closed")
        with self.assertRaises(BrokenPipeError) as caught:
            handler._send_backup(value)
        self.assert_download_closed()
        with mock.patch.object(handler, "_json") as json_reply:
            handler._fail(caught.exception)
        json_reply.assert_not_called()
        self.assertTrue(handler.close_connection)

    def test_optional_portal_startup_failure_does_not_break_recording(self):
        fake = types.ModuleType("provisioning.audit_backup_portal")
        fake.Coordinator = mock.Mock(side_effect=RuntimeError(PASSWORD + " PRIVATE_SETUP_PATH"))
        self.server.backup_portal = None
        self.server.installation_dir = Path(self.temp.name)
        with mock.patch.dict(sys.modules, {"provisioning.audit_backup_portal": fake}):
            self.server.start_backup_portal()
        self.assertEqual(self.server.backup_error, "backup_portal_unavailable")
        self.assertEqual(self.ingest()[0], 428)
        self.login(self.admin_token)
        self.assertEqual(self.request(route="/api/stats", browser=True)[0], 200)

    def test_shutdown_closes_portal_before_store_is_closed(self):
        checked = []
        def close():
            checked.append(self.store.stats(self.admin)["events"])
        self.portal.close.side_effect = close
        self.server.server_close()
        self.assertEqual(checked, [0])
        self.assertTrue(self.server.closed)


class AuditBackupHTTPRoundtripTests(AuditBackupFixture):
    request = AuditFixture.request
    login = AuditFixture.login
    stop = AuditFixture.stop

    def setUp(self):
        super().setUp()
        self.alice = self.user
        self.cookie = self.csrf = None
        self.server = web.create_server(self.store, port=0, installation_dir=self.state)
        self.thread = threading.Thread(target=lambda: self.server.serve_forever(poll_interval=.01), daemon=True)
        self.thread.start()
        self.addCleanup(self.stop)
        self.assertIsNotNone(self.server.backup_portal)
        self.login(self.admin_token)

    def finish_job(self, identifier):
        worker = self.server.backup_portal.worker
        if worker is not None:
            worker.join(timeout=15)
            self.assertFalse(worker.is_alive(), "fixture backup job did not complete")
        code, data, _ = self.request(route="/api/backups/jobs/" + identifier, browser=True)
        self.assertEqual(code, 200, data)
        self.assertEqual(data["result"]["status"], "succeeded", data)
        return data["result"]

    def submit(self, action, identifier, parameters):
        body = {"action": action, "request_id": identifier, "parameters": parameters, "passphrase": PASSWORD}
        code, data, _ = self.request("POST", "/api/backups/jobs", body, browser=True)
        self.assertEqual(code, 202, data)
        return body

    def test_real_encrypted_browser_backup_preview_download_and_stopped_restore(self):
        self.store.begin_execution(self.ingest, self.event["event_id"])
        body = self.submit("create", REQUEST_ID, {})
        created = self.finish_job(REQUEST_ID)
        self.assertEqual(created["result"]["backup_id"], REQUEST_ID)
        _, snapshot, _ = self.request(route="/api/backups", browser=True)
        self.assertEqual(len(snapshot["result"]["backups"]), 1)
        code, raw, headers = self.request("POST", "/api/backups/" + REQUEST_ID + "/download", {}, browser=True)
        self.assertEqual(code, 200)
        self.assertEqual(hashlib.sha256(raw).hexdigest(), created["result"]["sha256"])
        self.assertEqual(headers["X-Red-Magic-SHA256"], created["result"]["sha256"])
        for secret in (PASSWORD, self.admin_token, self.user["customer_token"], self.event["text"]):
            self.assertNotIn(secret.encode(), raw)
        # Same original operation ID is a read of the accepted receipt, not a
        # request to write another backup after a lost response.
        self.assertEqual(self.request("POST", "/api/backups/jobs", body, browser=True)[0], 202)
        self.assertEqual(len(list((self.state / "backups").glob("*.rma"))), 1)
        self.submit("preview", PREVIEW_ID, {"backup_id": REQUEST_ID})
        preview = self.finish_job(PREVIEW_ID)
        self.assertIs(preview["confirmation_available"], True)
        target = Path(preview["result"]["destination"])
        self.assertEqual(target, self.state / "restores" / PREVIEW_ID)
        self.assertFalse(target.exists())
        self.assertNotIn("archive", preview["result"])
        self.assertNotIn(PASSWORD, json.dumps(preview))
        first_cookie, first_csrf = self.cookie, self.csrf
        # A second login with the same admin token has different preview
        # authority; an HTTP session cannot supply a caller-chosen session ID.
        self.login(self.admin_token)
        _, alternate, _ = self.request(route="/api/backups/jobs/" + PREVIEW_ID, browser=True)
        self.assertIs(alternate["result"]["confirmation_available"], False)
        restore = {"action": "restore", "request_id": RESTORE_ID,
            "parameters": {"preview_id": PREVIEW_ID, "confirmed": True}, "passphrase": PASSWORD}
        code, rejected, _ = self.request("POST", "/api/backups/jobs", restore, browser=True)
        self.assertEqual(code, 409, rejected)
        self.assertEqual(rejected["error"]["code"], "preview_required")
        self.assertFalse(target.exists())
        self.cookie, self.csrf = first_cookie, first_csrf
        self.assertEqual(self.request("POST", "/api/backups/jobs", restore, browser=True)[0], 202)
        restored = self.finish_job(RESTORE_ID)
        self.assertEqual(restored["result"]["status"], "restored_stopped")
        self.assertFalse(restored["result"]["service_started"])
        self.assertFalse(restored["result"]["upstream_requests_sent"])
        self.assertEqual(restored["result"]["unknown_executions"], 1)
        admin_record = json.loads((target / "admin.connection.json").read_text())
        self.assertNotIn(admin_record["token"], json.dumps(restored))
        with AuditStore(target / "data") as recovered:
            admin = recovered.authenticate(admin_record["token"])
            customer = recovered.list_customers(admin)[0]
            self.assertFalse(customer["active"])
            self.assertFalse(customer["consented"])
            for token in (self.admin_token, self.user["customer_token"], self.user["ingest_token"]):
                with self.assertRaises(AuditError):
                    recovered.authenticate(token)
        self.assertEqual(self.store.get_event(self.admin, self.event["event_id"], customer_id="alice")["status"], "executing")
        self.assertEqual(self.request("POST", "/api/backups/jobs", restore, browser=True)[0], 202)
        self.assertEqual(len(list((self.state / "restores").iterdir())), 1)
        _, snapshot, _ = self.request(route="/api/backups", browser=True)
        self.assertEqual(len(snapshot["result"]["restores"]), 1)
        self.assertNotIn(PASSWORD, (self.state / "browser-backups/portal.json").read_text())


if __name__ == "__main__":
    unittest.main()
