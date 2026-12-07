"""Authenticated, bounded external backup uploads over real loopback HTTP."""
from __future__ import annotations

import hashlib
import http.client
import json
from pathlib import Path
import socket
import threading
import unittest
from unittest import mock

from provisioning import audit_recovery as recovery
from provisioning import audit_service as web
from provisioning.common import private_dir, write_json
from provisioning.message_audit import AuditError, AuditStore
from tests.test_audit_recovery import AuditBackupFixture, PASSWORD
from tests.test_audit_service import AuditFixture


IMPORT_ID = "5b4a7246-5e8c-4379-8f59-d27b47cbe225"
PREVIEW_ID = "c6b5adc2-c8dc-4740-8ced-9179ce70a0f0"
RESTORE_ID = "8a271b30-720b-4cad-884a-71fb8019b61c"
ACTION_ID = "d05636cd-dcd4-4020-9d62-9e1a195db9fb"
MEDIA = "application/vnd.red-magic.backup-upload-v1"
ROUTE = "/api/backups/import"


def prefix(size, *, metadata=None, raw=None):
    if raw is None:
        raw = json.dumps(metadata if metadata is not None else {
            "request_id": IMPORT_ID, "size": size, "passphrase": PASSWORD,
        }, ensure_ascii=True, separators=(",", ":")).encode("utf-8")
    return len(raw).to_bytes(4, "big") + raw


class ImportRequests:
    def upload(self, payload=b"encrypted-fixture", *, metadata=None, raw_prefix=None,
               route=ROUTE, browser=True, headers=None):
        wire = prefix(len(payload), metadata=metadata, raw=raw_prefix) + payload
        return self.request("POST", route, raw=wire, browser=browser,
                            headers={"Content-Type": MEDIA, **(headers or {})})

    def partial_request(self, *, route=ROUTE, method="POST", length=100,
                        send=b"", browser=True, headers=None, eof=False,
                        duplicate_headers=()):
        """Leave bytes unsent to prove early errors do not await any body."""
        selected = {"Content-Type": MEDIA, "Content-Length": str(length), "Origin": self.server.origin}
        if browser:
            if self.cookie:
                selected["Cookie"] = self.cookie
            if self.csrf:
                selected[web.CSRF_HEADER] = self.csrf
        selected.update(headers or {})
        client = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=1)
        try:
            client.putrequest(method, route, skip_host="Host" in selected)
            for key, value in selected.items():
                if value is not None:
                    client.putheader(key, value)
            for key, value in duplicate_headers:
                client.putheader(key, value)
            client.endheaders()
            if send:
                client.send(send)
            if eof:
                client.sock.shutdown(socket.SHUT_WR)
            response = client.getresponse()
            raw = response.read()
            return response.status, json.loads(raw) if raw else None, dict(response.getheaders())
        finally:
            client.close()


class AuditBackupImportHTTPTests(ImportRequests, AuditFixture):
    def setUp(self):
        super().setUp()
        self.portal = mock.Mock(spec=["submit_import", "submit", "close"])
        self.portal.submit_import.side_effect = self.receive
        self.portal.submit.return_value = {"request_id": ACTION_ID, "status": "queued"}
        self.server.backup_portal = self.portal
        self.received = []
        self.read_sizes = []
        self.login(self.admin_token)

    def receive(self, principal, request_id, stream, *, size, passphrase, session_id):
        digest = hashlib.sha256()
        count = 0
        while True:
            # A consumer cannot accidentally turn the transport into an
            # unbounded in-memory read, even if it asks for the whole file.
            chunk = stream.read(2**31)
            if not chunk:
                break
            self.read_sizes.append(len(chunk))
            count += len(chunk)
            digest.update(chunk)
        self.assertEqual(count, size)
        self.received.append({"principal": principal, "request_id": request_id,
                              "size": size, "passphrase": passphrase, "session_id": session_id,
                              "sha256": digest.hexdigest()})
        return {"request_id": request_id, "action": "import", "status": "succeeded",
                "parameters": {"size": size}, "result": {"backup_id": request_id,
                "filename": "Red-Magic-Audit-" + request_id + ".rma", "size": size,
                "sha256": digest.hexdigest(), "created_at": 1795330000, "files": 5}}

    def assert_error(self, code, reason, result):
        status, document, headers = result
        self.assertEqual(status, code, document)
        self.assertEqual(document["error"]["code"], reason)
        self.assertEqual(headers["Connection"], "close")
        self.assertNotIn(PASSWORD, json.dumps(document))
        self.assertNotIn(self.admin_token, json.dumps(document))

    def test_admin_streams_a_file_larger_than_json_limit_in_bounded_chunks(self):
        payload = b"ciphertext\0" * (web.BODY_LIMIT // 11 + 100)
        self.assertGreater(len(payload), web.BODY_LIMIT)
        status, result, headers = self.upload(payload)
        self.assertEqual(status, 202, result)
        self.assertTrue(result["ok"])
        self.assertEqual(result["result"]["action"], "import")
        self.assertEqual(headers["Connection"], "close")
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertLessEqual(max(self.read_sizes), 64 * 1024)
        received = self.received[0]
        self.assertEqual(received["sha256"], hashlib.sha256(payload).hexdigest())
        self.assertEqual(received["principal"]["token_id"], self.admin["token_id"])
        self.assertEqual(received["session_id"], hashlib.sha256(self.cookie.split("=", 1)[1].encode()).hexdigest())
        self.assertEqual(received["passphrase"], PASSWORD)
        self.assertNotIn(PASSWORD, json.dumps(result))

    def test_authentication_precedes_any_prefix_read(self):
        self.assert_error(401, "not_authenticated", self.partial_request(browser=False))
        self.assert_error(403, "forbidden", self.partial_request(browser=False,
                          headers={"Authorization": "Bearer " + self.admin_token}))
        self.login()
        self.assert_error(403, "forbidden", self.partial_request())
        self.portal.submit_import.assert_not_called()

    def test_write_origin_csrf_and_host_are_checked_before_reading_prefix(self):
        for headers, status, reason in (({"Origin": "https://wrong.invalid"}, 403, "origin_invalid"),
                ({web.CSRF_HEADER: "wrong"}, 403, "forbidden"),
                ({web.CSRF_HEADER: None}, 400, "invalid_request"),
                ({"Origin": None}, 400, "invalid_request"),
                ({"Sec-Fetch-Site": "cross-site"}, 403, "origin_invalid"),
                ({"Host": "wrong.invalid"}, 403, "origin_invalid")):
            with self.subTest(headers=headers):
                self.assert_error(status, reason, self.partial_request(headers=headers))
        self.portal.submit_import.assert_not_called()

    def test_unavailable_backend_is_rejected_before_prefix_read(self):
        self.server.backup_portal = None
        self.assert_error(503, "backup_portal_unavailable", self.partial_request())
        self.portal.submit_import.assert_not_called()

    def test_queries_and_transfer_encoding_are_rejected_without_reading(self):
        for route in (ROUTE + "?x=1", ROUTE + "?path=%2Fprivate", ROUTE + "?x=1&x=2"):
            self.assert_error(400, "invalid_request", self.partial_request(route=route))
        for encoding in ("chunked", "identity", "gzip, chunked"):
            self.assert_error(400, "invalid_request", self.partial_request(headers={"Transfer-Encoding": encoding}))
        self.portal.submit_import.assert_not_called()

    def test_get_and_head_do_not_import(self):
        for method in ("GET", "HEAD"):
            status, _, headers = self.request(method, ROUTE, browser=True)
            self.assertEqual(status, 404)
            self.assertEqual(headers["Connection"], "close")
        self.portal.submit_import.assert_not_called()

    def test_content_length_is_required_unique_and_bounded(self):
        for value in (None, "", "0", "-1", "+100", "0100", "1e2", "100, 100", "999999999999"):
            with self.subTest(value=value):
                self.assert_error(400, "invalid_request", self.partial_request(headers={"Content-Length": value}))
        self.assert_error(400, "invalid_request", self.partial_request(
            duplicate_headers=(("Content-Length", "100"),)))
        self.assert_error(413, "backup_upload_too_large", self.partial_request(
            length=recovery.MAX_ENCRYPTED + 8192 + 5))
        self.portal.submit_import.assert_not_called()

    def test_media_type_is_fixed_not_multipart_or_generic_json(self):
        for media in (None, "application/json", "application/octet-stream", "multipart/form-data; boundary=x",
                      MEDIA + "; charset=utf-8", "text/plain"):
            with self.subTest(media=media):
                self.assert_error(400, "invalid_request", self.partial_request(headers={"Content-Type": media}))
        self.portal.submit_import.assert_not_called()

    def test_prefix_length_is_bounded_before_allocation_or_ciphertext(self):
        for size in (0, 8193, 2**32 - 1):
            self.assert_error(400, "invalid_request", self.partial_request(length=9000, send=size.to_bytes(4, "big")))
        # A prefix cannot consume the whole body: ciphertext must be nonempty.
        self.assert_error(400, "invalid_request", self.partial_request(length=100, send=(96).to_bytes(4, "big")))
        self.portal.submit_import.assert_not_called()

    def test_maximum_valid_prefix_accepts_only_the_declared_ciphertext(self):
        raw = json.dumps({"request_id": IMPORT_ID, "size": 3, "passphrase": PASSWORD}).encode()
        raw = raw + b" " * (8192 - len(raw))
        status, result, _ = self.upload(b"abc", raw_prefix=raw)
        self.assertEqual(status, 202, result)
        self.assertEqual(self.received[0]["sha256"], hashlib.sha256(b"abc").hexdigest())

    def test_prefix_json_rejects_duplicates_non_utf8_non_objects_and_bad_types(self):
        base = {"request_id": IMPORT_ID, "size": 3, "passphrase": PASSWORD}
        variants = [[], None, {"request_id": IMPORT_ID, "size": 3}, {**base, "path": "/private"},
            {**base, "session_id": "e" * 64}, {**base, "request_id": IMPORT_ID.upper()},
            {**base, "request_id": "../private"}, {**base, "size": True}, {**base, "size": 3.0},
            {**base, "size": "3"}, {**base, "size": 0}, {**base, "size": -3}]
        for value in variants:
            with self.subTest(value=value):
                raw = json.dumps(value).encode()
                self.assert_error(400, "invalid_request", self.upload(b"abc", raw_prefix=raw))
        invalid = [b"\xffinvalid", b'{"request_id":"' + IMPORT_ID.encode() + b'","request_id":"other"}',
                   b'{"request_id":NaN}', b'{"size":1,"size":3}', b'{"passphrase":Infinity}',
                   ("[" * 2000 + "]" * 2000).encode(), json.dumps(base).encode("utf-16")]
        for raw in invalid:
            self.assert_error(400, "invalid_request", self.upload(b"abc", raw_prefix=raw))
        self.portal.submit_import.assert_not_called()

    def test_invalid_passwords_are_rejected_and_never_echoed(self):
        for secret in (None, 12, "short", "x" * 1025, "x" * 20 + "\n", "x" * 20 + "\0", "\ud800" * 20):
            metadata = {"request_id": IMPORT_ID, "size": 3, "passphrase": secret}
            self.assert_error(400, "invalid_passphrase", self.upload(b"abc", metadata=metadata))
        self.portal.submit_import.assert_not_called()

    def test_metadata_size_and_http_length_must_match(self):
        head = prefix(100)
        self.assert_error(400, "invalid_request", self.partial_request(length=len(head) + 99, send=head))
        self.assert_error(400, "invalid_request", self.partial_request(length=len(head) + 101, send=head))
        self.assert_error(413, "backup_upload_too_large", self.upload(b"abc", metadata={
            "request_id": IMPORT_ID, "size": recovery.MAX_ENCRYPTED + 1, "passphrase": PASSWORD}))
        self.portal.submit_import.assert_not_called()

    def test_short_prefix_and_short_ciphertext_fail_closed(self):
        self.assert_error(400, "backup_upload_incomplete", self.partial_request(send=b"\0\0", eof=True))
        self.assert_error(400, "backup_upload_incomplete", self.partial_request(
            length=100, send=(20).to_bytes(4, "big") + b"{}", eof=True))
        self.portal.submit_import.assert_not_called()
        head = prefix(100)
        self.assert_error(400, "backup_upload_incomplete", self.partial_request(
            length=len(head) + 100, send=head + b"short", eof=True))
        self.portal.submit_import.assert_called_once()

    def test_idle_and_total_deadlines_have_safe_errors(self):
        self.server.backup_upload_idle = .03
        self.assert_error(408, "backup_upload_timeout", self.partial_request())
        self.portal.submit_import.assert_not_called()
        self.server.backup_upload_idle = 15
        ticks = iter((0, 1, 2, 901))
        self.server.backup_upload_clock = lambda: next(ticks)
        self.assert_error(408, "backup_upload_timeout", self.upload())
        self.portal.submit_import.assert_not_called()

    def test_a_known_request_can_return_before_any_ciphertext_and_closes_connection(self):
        job = {"request_id": IMPORT_ID, "action": "import", "status": "succeeded"}
        self.portal.submit_import.side_effect = lambda *args, **kwargs: job
        head = prefix(500000)
        status, result, headers = self.partial_request(length=len(head) + 500000, send=head)
        self.assertEqual(status, 202, result)
        self.assertEqual(result["result"], job)
        self.assertEqual(headers["Connection"], "close")
        stream = self.portal.submit_import.call_args.args[2]
        self.assertEqual(stream.remaining, 500000)
        self.assertEqual(self.received, [])

    def test_ciphertext_end_never_becomes_a_second_request(self):
        wire = prefix(3) + b"abc"
        # Trailing pipelined bytes are deliberately outside Content-Length.
        status, result, headers = self.partial_request(length=len(wire), send=wire +
            b"POST /api/backups/import HTTP/1.1\r\nHost: invalid\r\nContent-Length: 0\r\n\r\n")
        self.assertEqual(status, 202, result)
        self.assertEqual(headers["Connection"], "close")
        self.portal.submit_import.assert_called_once()
        self.assertEqual(self.received[0]["size"], 3)

    def test_backend_exception_text_and_upload_password_do_not_escape(self):
        self.portal.submit_import.side_effect = RuntimeError("PRIVATE_IMPORT_ERROR " + PASSWORD)
        with mock.patch.object(web.AuditHandler, "log_message") as log:
            self.assert_error(503, "audit_unavailable", self.upload())
        # The logger receives only status/route boilerplate, never exception or body.
        self.assertNotIn(PASSWORD, repr(log.call_args_list))
        self.assertNotIn("PRIVATE_IMPORT_ERROR", repr(log.call_args_list))

    def test_normal_json_limit_and_import_action_rejection_are_unchanged(self):
        self.assert_error(413, "body_too_large", self.partial_request(route="/api/backups/jobs",
            length=web.BODY_LIMIT + 1, headers={"Content-Type": "application/json"}))
        status, result, _ = self.request("POST", "/api/backups/jobs", {
            "action": "import", "request_id": IMPORT_ID, "parameters": {"size": 3},
            "passphrase": PASSWORD}, browser=True)
        self.assertEqual(status, 400, result)
        self.portal.submit.assert_not_called()
        self.assertEqual(web.BODY_LIMIT, 1024 * 1024)
        self.assertEqual(web.MAX_CONNECTIONS, 48)

    def test_inventory_actions_require_explicit_digest_confirmation_and_null_password(self):
        parameters = {"backup_id": IMPORT_ID, "sha256": "a" * 64, "confirmed": True}
        for action in ("archive", "unarchive", "delete", "reconcile"):
            body = {"action": action, "request_id": ACTION_ID, "parameters": parameters, "passphrase": None}
            status, result, _ = self.request("POST", "/api/backups/jobs", body, browser=True)
            self.assertEqual(status, 202, result)
            self.assertEqual(self.portal.submit.call_args.args[1:], (action, ACTION_ID))
            self.assertEqual(self.portal.submit.call_args.kwargs["parameters"], parameters)
            self.assertIsNone(self.portal.submit.call_args.kwargs["passphrase"])
        self.portal.submit.reset_mock()
        for change in ({"sha256": "A" * 64}, {"sha256": "wrong"}, {"sha256": []},
                       {"confirmed": False}, {"confirmed": 1}, {"backup_id": IMPORT_ID.upper()},
                       {"path": "/private"}):
            body = {"action": "delete", "request_id": ACTION_ID,
                    "parameters": {**parameters, **change}, "passphrase": None}
            self.assertEqual(self.request("POST", "/api/backups/jobs", body, browser=True)[0], 400)
        for secret in ("", PASSWORD, False):
            body = {"action": "archive", "request_id": ACTION_ID, "parameters": parameters, "passphrase": secret}
            self.assertEqual(self.request("POST", "/api/backups/jobs", body, browser=True)[0], 400)
        self.portal.submit.assert_not_called()


class AuditBackupImportRoundtripTests(ImportRequests, AuditBackupFixture):
    request = AuditFixture.request
    login = AuditFixture.login
    stop = AuditFixture.stop

    def setUp(self):
        super().setUp()
        self.source_state, self.source_store, self.source_admin_token = self.state, self.store, self.admin_token
        self.source_store.begin_execution(self.ingest, self.event["event_id"])
        recovery.create_backup(self.source_state, self.output, PASSWORD)
        self.state = private_dir(self.root / "receiver")
        write_json(self.state / "installation.json", {**self.config, "state_dir": str(self.state)})
        self.store = AuditStore(self.state / "data", create=True)
        self.addCleanup(self.store.close)
        self.admin_token = self.store.create_admin_token()
        self.admin = self.store.authenticate(self.admin_token)
        write_json(self.state / "admin.connection.json", {"schema": 1, "kind": "red-magic-audit-admin", "token": self.admin_token})
        self.alice = self.user
        self.cookie = self.csrf = None
        self.server = web.create_server(self.store, port=0, installation_dir=self.state)
        self.thread = threading.Thread(target=lambda: self.server.serve_forever(poll_interval=.01), daemon=True)
        self.thread.start()
        self.addCleanup(self.stop)
        self.assertIsNotNone(self.server.backup_portal)
        self.login(self.admin_token)

    def finish(self, identifier):
        worker = self.server.backup_portal.worker
        if worker is not None:
            worker.join(timeout=15)
            self.assertFalse(worker.is_alive())
        status, result, _ = self.request(route="/api/backups/jobs/" + identifier, browser=True)
        self.assertEqual(status, 200, result)
        self.assertEqual(result["result"]["status"], "succeeded", result)
        return result["result"]

    def test_foreign_encrypted_import_preview_and_stopped_restore(self):
        encrypted = self.output.read_bytes()
        status, response, headers = self.upload(encrypted)
        self.assertEqual(status, 202, response)
        self.assertEqual(response["result"]["status"], "succeeded", response)
        imported = response["result"]
        self.assertEqual(imported["action"], "import")
        self.assertEqual(imported["parameters"], {"size": len(encrypted)})
        self.assertEqual(imported["result"]["sha256"], hashlib.sha256(encrypted).hexdigest())
        self.assertEqual(headers["Connection"], "close")
        saved = self.state / "backups" / ("Red-Magic-Audit-" + IMPORT_ID + ".rma")
        self.assertEqual(saved.read_bytes(), encrypted)
        self.assertEqual(saved.stat().st_mode & 0o777, 0o600)
        before = saved.stat()
        # A duplicate can return its old receipt with *no* ciphertext sent.
        head = prefix(len(encrypted))
        status, duplicate, _ = self.partial_request(length=len(head) + len(encrypted), send=head)
        self.assertEqual(status, 202, duplicate)
        self.assertEqual(duplicate["result"]["request_id"], IMPORT_ID)
        self.assertEqual(saved.stat().st_mtime_ns, before.st_mtime_ns)
        body = {"action": "preview", "request_id": PREVIEW_ID,
                "parameters": {"backup_id": IMPORT_ID}, "passphrase": PASSWORD}
        self.assertEqual(self.request("POST", "/api/backups/jobs", body, browser=True)[0], 202)
        preview = self.finish(PREVIEW_ID)
        self.assertTrue(preview["confirmation_available"])
        destination = Path(preview["result"]["destination"])
        self.assertEqual(destination, self.state / "restores" / PREVIEW_ID)
        self.assertFalse(destination.exists())
        body = {"action": "restore", "request_id": RESTORE_ID,
                "parameters": {"preview_id": PREVIEW_ID, "confirmed": True}, "passphrase": PASSWORD}
        self.assertEqual(self.request("POST", "/api/backups/jobs", body, browser=True)[0], 202)
        restored = self.finish(RESTORE_ID)
        self.assertFalse(restored["result"]["service_started"])
        self.assertFalse(restored["result"]["upstream_requests_sent"])
        self.assertEqual(restored["result"]["unknown_executions"], 1)
        connection = json.loads((destination / "admin.connection.json").read_text())
        with AuditStore(destination / "data") as target:
            administrator = target.authenticate(connection["token"])
            event = target.get_event(administrator, self.event["event_id"], customer_id="alice")
            self.assertEqual(event["text"], self.event["text"])
            self.assertEqual(event["status"], "unknown")
            customer = target.list_customers(administrator)[0]
            self.assertFalse(customer["active"])
            self.assertFalse(customer["consented"])
            for token in (self.source_admin_token, self.user["customer_token"], self.user["ingest_token"]):
                with self.assertRaises(AuditError):
                    target.authenticate(token)
        self.assertEqual(self.source_store.get_event(self.source_store.authenticate(self.source_admin_token), self.event["event_id"], customer_id="alice")["status"], "executing")
        self.assertEqual(self.store.stats(self.admin)["events"], 0)
        receipts = (self.state / "browser-backups/portal.json").read_text()
        for secret in (PASSWORD, self.source_admin_token, self.admin_token, connection["token"], self.event["text"]):
            self.assertNotIn(secret, receipts)
            self.assertNotIn(secret, json.dumps(imported))
            self.assertNotIn(secret, json.dumps(restored))

    def test_short_received_upload_has_failed_receipt_and_is_never_replayed(self):
        encrypted = self.output.read_bytes()
        head = prefix(len(encrypted))
        status, response, headers = self.partial_request(length=len(head) + len(encrypted),
            send=head + encrypted[:len(encrypted) // 2], eof=True)
        self.assertEqual(status, 202, response)
        self.assertEqual(response["result"]["status"], "failed")
        self.assertEqual(response["result"]["reason"], "import_incomplete")
        self.assertEqual(headers["Connection"], "close")
        self.assertEqual(list((self.state / "backups").glob("*.rma")), [])
        status, duplicate, _ = self.partial_request(length=len(head) + len(encrypted), send=head)
        self.assertEqual(status, 202, duplicate)
        self.assertEqual(duplicate["result"]["status"], "failed")
        self.assertEqual(duplicate["result"]["reason"], "import_incomplete")
        _, snapshot, _ = self.request(route="/api/backups", browser=True)
        self.assertEqual(snapshot["result"]["backups"], [])
        self.assertEqual(len(snapshot["result"]["jobs"]), 1)
        self.assertNotIn(PASSWORD, json.dumps(response))

    def test_accepted_upload_timeout_returns_safe_failed_receipt(self):
        encrypted = self.output.read_bytes()
        head = prefix(len(encrypted))
        self.server.backup_upload_idle = .03
        status, response, headers = self.partial_request(length=len(head) + len(encrypted), send=head)
        self.assertEqual(status, 202, response)
        self.assertEqual(response["result"]["status"], "failed")
        self.assertEqual(response["result"]["reason"], "import_timeout")
        self.assertEqual(headers["Connection"], "close")
        self.assertEqual(list((self.state / "backups").glob("*.rma")), [])
        self.assertNotIn(PASSWORD, (self.state / "browser-backups/portal.json").read_text())

    def test_wrong_password_and_changed_ciphertext_are_not_published(self):
        encrypted = self.output.read_bytes()
        damaged = encrypted[:-1] + bytes([encrypted[-1] ^ 1])
        for identifier, payload, password in ((IMPORT_ID, encrypted, "not-the-correct-backup-password"),
                                                (ACTION_ID, damaged, PASSWORD)):
            status, response, _ = self.upload(payload, metadata={
                "request_id": identifier, "size": len(payload), "passphrase": password})
            self.assertEqual(status, 202, response)
            self.assertEqual(response["result"]["status"], "failed", response)
            self.assertIn(response["result"]["reason"], {"decryption_failed", "invalid_archive"})
            self.assertNotIn(password, json.dumps(response))
        self.assertEqual(list((self.state / "backups").glob("*.rma")), [])
        _, snapshot, _ = self.request(route="/api/backups", browser=True)
        self.assertEqual(snapshot["result"]["backups"], [])


if __name__ == "__main__":
    unittest.main()
