"""Real loopback HTTP, authorization and fail-closed audit protocol tests."""
from __future__ import annotations

import contextlib
import errno
import http.client
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

from provisioning import audit_service as web
from provisioning import audit_ui
from provisioning.message_audit import AuditStore


class AuditFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.store = AuditStore(Path(self.temp.name) / "audit", create=True)
        self.addCleanup(self.store.close)
        self.admin_token = self.store.create_admin_token()
        self.admin = self.store.authenticate(self.admin_token)
        self.alice = self.store.create_customer("alice", "客户甲", "desk-alice", max_concurrency=1)
        self.bob = self.store.create_customer("bob", "客户乙", "desk-bob")
        self.server = web.create_server(self.store, port=0)
        self.thread = threading.Thread(target=lambda: self.server.serve_forever(poll_interval=.01), daemon=True)
        self.thread.start()
        self.addCleanup(self.stop)
        self.cookie = None
        self.csrf = None

    def stop(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

    def request(self, method="GET", route="/", body=None, *, bearer=None, browser=False,
                headers=None, raw=None, origin=True):
        selected = {}
        if body is not None or raw is not None:
            selected["Content-Type"] = "application/json"
        if bearer:
            selected["Authorization"] = "Bearer " + bearer
        if browser:
            if self.cookie:
                selected["Cookie"] = self.cookie
            if self.csrf and method == "POST":
                selected[web.CSRF_HEADER] = self.csrf
        if method == "POST" and not bearer and origin:
            selected["Origin"] = self.server.origin
        selected.update(headers or {})
        client = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=4)
        try:
            payload = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
            client.request(method, route, body=payload, headers=selected)
            response = client.getresponse()
            data = response.read()
            try:
                data = json.loads(data)
            except (UnicodeDecodeError, ValueError):
                pass
            return response.status, data, dict(response.getheaders())
        finally:
            client.close()

    def login(self, token=None, headers=None):
        status, result, response_headers = self.request("POST", "/api/login", {"token": token or self.alice["customer_token"]}, headers=headers)
        self.assertEqual(status, 200, result)
        self.cookie = response_headers["Set-Cookie"].split(";", 1)[0]
        self.csrf = result["result"]["csrf"]
        return result, response_headers

    def agree(self):
        status, result, _ = self.request(route="/api/policy", browser=True)
        self.assertEqual(status, 200, result)
        self.assertFalse(result["result"]["consented"])
        status, result, _ = self.request("POST", "/api/consent", {
            "policy_hash": result["result"]["policy_hash"], "accepted": True}, browser=True)
        self.assertEqual(status, 200, result)

    def event(self, identifier="event-1", **fields):
        return {"event_id": identifier, "session_id": "session-1", "binding_id": "desk-alice",
                "kind": "message", "text": "请帮我解释这个项目。",
                "capture_protocol": "red-magic-visible-transcript-v1", **fields}

    def ingest(self, event=None):
        return self.request("POST", "/v1/events", event or self.event(), bearer=self.alice["ingest_token"])


class AuditProtocolTests(AuditFixture):
    def test_notification_status_is_admin_only_and_customer_cannot_trigger_delivery(self):
        self.server.notifications = types.SimpleNamespace(
            status=lambda: {"enabled": True, "destination_host": "alerts.example.com", "last_result": "idle"},
            close=lambda: None)
        self.login()
        code, data, _ = self.request(route="/api/stats", browser=True)
        self.assertEqual(code, 200)
        self.assertNotIn("notifications", data["result"])
        code, _, _ = self.request("POST", "/api/notifications/send", {}, browser=True)
        self.assertEqual(code, 404)
        self.login(self.admin_token)
        code, data, _ = self.request(route="/api/stats", browser=True)
        self.assertEqual(code, 200)
        self.assertEqual(data["result"]["notifications"]["destination_host"], "alerts.example.com")

    def test_notification_worker_failure_does_not_disable_audit_boundary(self):
        with mock.patch("provisioning.audit_notifications.NotificationWorker", side_effect=RuntimeError("private webhook URL")):
            self.server.start_notifications(Path(self.temp.name))
        self.login(self.admin_token)
        code, data, _ = self.request(route="/api/stats", browser=True)
        self.assertEqual(code, 200)
        self.assertEqual(data["result"]["notifications"]["status"], "unavailable")
        self.assertNotIn("private webhook", json.dumps(data))
        code, data, _ = self.ingest()
        self.assertEqual(code, 428)
        self.assertEqual(data["error"]["code"], "consent_required")

    def test_consent_record_begin_finish_and_no_automatic_reexecution(self):
        status, result, _ = self.ingest()
        self.assertEqual(status, 428, result)
        self.assertEqual(result["error"]["code"], "consent_required")
        self.login()
        self.agree()
        status, result, _ = self.ingest()
        self.assertEqual(status, 200, result)
        self.assertEqual(result["result"]["status"], "recorded")
        self.assertFalse(result["result"]["duplicate"])
        status, result, _ = self.ingest()
        self.assertEqual(status, 200, result)
        self.assertTrue(result["result"]["duplicate"])
        bearer = self.alice["ingest_token"]
        status, result, _ = self.request("POST", "/v1/events/event-1/begin", {}, bearer=bearer)
        self.assertEqual(status, 200, result)
        self.assertEqual(result["result"]["status"], "executing")
        self.assertEqual(self.request("POST", "/v1/events/event-1/begin", {}, bearer=bearer)[0], 409)
        status, result, _ = self.request("POST", "/v1/events/event-1/finish", {"status": "completed"}, bearer=bearer)
        self.assertEqual(status, 200, result)
        self.assertEqual(result["result"]["status"], "completed")
        self.assertEqual(self.request("POST", "/v1/events/event-1/begin", {}, bearer=bearer)[0], 409)
        self.assertTrue(self.request("POST", "/v1/events/event-1/finish", {"status": "completed"}, bearer=bearer)[1]["result"]["duplicate"])

    def test_customer_identity_comes_from_token_and_binding_violation_alerts(self):
        self.login()
        self.agree()
        status, result, _ = self.ingest(self.event(customer_id="bob"))
        self.assertEqual(status, 403, result)
        status, result, _ = self.ingest(self.event(binding_id="desk-bob"))
        self.assertEqual(status, 403, result)
        self.login(self.admin_token)
        status, result, _ = self.request(route="/api/alerts", browser=True)
        self.assertEqual(status, 200, result)
        alert = result["result"][0]
        self.assertEqual(alert["rule"], "binding_mismatch")
        self.assertEqual(alert["count"], 2)
        status, result, _ = self.request("POST", "/api/alerts/" + str(alert["id"]) + "/ack", {}, browser=True)
        self.assertEqual(status, 200, result)
        self.assertEqual(result["result"]["status"], "acknowledged")

    def test_message_body_only_read_after_explicit_authorized_request(self):
        self.login()
        self.agree()
        self.assertEqual(self.ingest()[0], 200)
        # fix5: customers (even the owner) cannot read message records at all.
        for route in ("/api/events", "/api/events/event-1", "/api/events/event-1?customer_id=alice"):
            self.assertEqual(self.request(route=route, browser=True)[0], 403, route)
        self.login(self.admin_token)
        status, result, _ = self.request(route="/api/events", browser=True)
        self.assertEqual(status, 200, result)
        self.assertNotIn("text", result["result"][0])
        status, result, _ = self.request(route="/api/events/event-1?customer_id=alice", browser=True)
        self.assertEqual(status, 200, result)
        self.assertEqual(result["result"]["text"], self.event()["text"])
        self.login(self.bob["customer_token"])
        self.assertEqual(self.request(route="/api/events/event-1?customer_id=alice", browser=True)[0], 403)
        self.assertEqual(self.request(route="/api/events", browser=True)[0], 403)
        self.assertEqual(self.request(route="/api/customers", browser=True)[0], 403)
        self.assertEqual(self.request(route="/api/alerts", browser=True)[0], 403)

    def test_ingest_credential_cannot_login_view_or_consent(self):
        status, result, _ = self.request("POST", "/api/login", {"token": self.alice["ingest_token"]})
        self.assertEqual(status, 403, result)
        self.assertEqual(self.request(route="/api/events", bearer=self.alice["ingest_token"])[0], 403)
        self.assertEqual(self.request(route="/v1/policy", bearer=self.alice["ingest_token"])[0], 403)
        self.assertEqual(self.request("POST", "/api/consent", {"accepted": True, "policy_hash": "x"}, bearer=self.alice["ingest_token"])[0], 403)

    def test_administrator_cannot_consent_on_customers_behalf(self):
        self.login(self.admin_token)
        status, result, _ = self.request(route="/api/policy", browser=True)
        self.assertEqual(status, 200, result)
        status, result, _ = self.request("POST", "/api/consent", {"policy_hash": result["result"]["policy_hash"], "accepted": True}, browser=True)
        self.assertEqual(status, 403, result)
        self.assertEqual(self.ingest()[0], 428)

    def test_revocation_invalidates_existing_cookie_and_ingest_token(self):
        self.login()
        self.agree()
        self.store.revoke_customer(self.admin, "alice")
        self.assertEqual(self.request(route="/api/session", browser=True)[0], 401)
        self.assertEqual(self.ingest()[0], 401)

    def test_consent_withdrawal_prevents_begin_of_previously_recorded_message(self):
        self.login()
        self.agree()
        self.assertEqual(self.ingest()[0], 200)
        result = self.request(route="/api/policy", browser=True)[1]["result"]
        self.assertEqual(self.request("POST", "/api/consent", {"policy_hash": result["policy_hash"], "accepted": False}, browser=True)[0], 200)
        self.assertEqual(self.request("POST", "/v1/events/event-1/begin", {}, bearer=self.alice["ingest_token"])[0], 428)

    def test_unavailable_store_does_not_issue_success_receipt_or_leak_error(self):
        self.login()
        self.agree()
        with mock.patch.object(self.store, "ingest", side_effect=RuntimeError("secret-provider-key-private-prompt")):
            status, result, _ = self.ingest()
        self.assertEqual(status, 503)
        self.assertNotIn("secret-provider", json.dumps(result))
        self.assertEqual(result["error"]["code"], "audit_unavailable")
        self.assertEqual(self.store.stats(self.admin)["events"], 0)

    def test_concurrency_admission_holds_entire_execution_and_releases_at_finish(self):
        self.login()
        self.agree()
        self.ingest()
        self.ingest(self.event("event-2"))
        bearer = self.alice["ingest_token"]
        self.assertEqual(self.request("POST", "/v1/events/event-1/begin", {}, bearer=bearer)[0], 200)
        self.assertEqual(self.request("POST", "/v1/events/event-2/begin", {}, bearer=bearer)[0], 429)
        self.assertEqual(self.request("POST", "/v1/events/event-1/finish", {"status": "unknown"}, bearer=bearer)[0], 200)
        self.assertEqual(self.request("POST", "/v1/events/event-2/begin", {}, bearer=bearer)[0], 200)
        self.assertEqual(self.request("POST", "/v1/events/event-1/begin", {}, bearer=bearer)[0], 409)

    def test_retention_failure_is_reported_without_claiming_success(self):
        self.login(self.admin_token)
        with mock.patch.object(self.store, "purge_expired", side_effect=OSError("private-storage-path")):
            self.assertFalse(self.server.check_retention())
        status, result, _ = self.request(route="/api/stats", browser=True)
        self.assertEqual(status, 200, result)
        self.assertFalse(result["result"]["maintenance"]["retention_ok"])
        self.assertNotIn("private-storage-path", json.dumps(result))
        self.assertTrue(self.server.check_retention())
        self.assertTrue(self.request(route="/api/stats", browser=True)[1]["result"]["maintenance"]["retention_ok"])


class AuditHTTPSecurityTests(AuditFixture):
    def test_page_no_secrets_remote_assets_or_implicit_consent(self):
        status, body, headers = self.request()
        self.assertEqual(status, 200)
        html = body.decode()
        for secret in (self.admin_token, self.alice["customer_token"], self.alice["ingest_token"]):
            self.assertNotIn(secret, html)
        self.assertIn("script-src 'nonce-", headers["Content-Security-Policy"])
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertNotIn("localStorage", html)
        self.assertNotIn("sessionStorage", html)
        self.assertNotIn('type="checkbox" checked', html)
        self.assertNotIn('<script src=', html)
        self.assertIn("type=\"password\"", html)

    def test_cookie_flags_and_principal_proof_never_sent(self):
        result, headers = self.login()
        self.assertIn("HttpOnly", headers["Set-Cookie"])
        self.assertIn("SameSite=Strict", headers["Set-Cookie"])
        self.assertNotIn("_proof", result["result"])
        self.assertNotIn("token_id", result["result"])
        self.assertNotIn(self.alice["customer_token"], json.dumps(result))

    def test_unknown_host_origin_and_forwarded_header_do_not_authorize(self):
        self.assertEqual(self.request(headers={"Host": "evil.invalid"})[0], 403)
        self.assertEqual(self.request("POST", "/api/login", {"token": self.admin_token}, headers={"Origin": "https://evil.invalid"})[0], 403)
        status, _, _ = self.request("POST", "/api/login", {"token": self.admin_token}, headers={"Host": "evil.invalid", "X-Forwarded-Host": self.server.origin.removeprefix("http://"), "X-Forwarded-Proto": "https"})
        self.assertEqual(status, 403)
        self.assertEqual(self.request(route="/api/stats", headers={"X-Red-Magic-User": "admin", "X-Forwarded-For": "127.0.0.1"})[0], 401)

    def test_post_requires_origin_and_csrf(self):
        self.login()
        self.assertEqual(self.request("POST", "/api/logout", {}, browser=True, origin=False)[0], 400)
        self.assertEqual(self.request("POST", "/api/logout", {}, browser=True, headers={web.CSRF_HEADER: "wrong"})[0], 403)
        status, result, _ = self.request("POST", "/api/logout", {}, browser=True)
        self.assertEqual(status, 200, result)
        self.assertEqual(self.request(route="/api/session", browser=True)[0], 401)

    def test_duplicate_json_keys_and_ambiguous_framing_rejected(self):
        token = self.alice["customer_token"]
        raw = ('{"token":"' + token + '","token":"' + token + '"}').encode()
        self.assertEqual(self.request("POST", "/api/login", raw=raw)[0], 400)
        self.assertEqual(self.request("POST", "/api/login", {"token": token}, headers={"Transfer-Encoding": "chunked"})[0], 400)
        self.assertEqual(self.request("POST", "/api/login", {"token": token}, headers={"Content-Type": "text/plain"})[0], 400)
        self.assertEqual(self.request("POST", "/api/login", {"token": token}, headers={"Content-Length": str(web.BODY_LIMIT + 1)})[0], 413)

    def test_duplicate_authorization_headers_rejected(self):
        client = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=4)
        try:
            client.putrequest("GET", "/v1/policy")
            client.putheader("Authorization", "Bearer " + self.alice["customer_token"])
            client.putheader("Authorization", "Bearer " + self.bob["customer_token"])
            client.endheaders()
            response = client.getresponse()
            self.assertEqual(response.status, 400)
            response.read()
        finally:
            client.close()

    def test_ingest_rejects_cookie_auth_and_query_key(self):
        self.login()
        self.assertEqual(self.request("POST", "/v1/events", self.event(), bearer=self.alice["ingest_token"], headers={"Cookie": self.cookie})[0], 403)
        self.assertEqual(self.request("POST", "/v1/events?key=x", self.event(), bearer=self.alice["ingest_token"])[0], 400)
        self.assertEqual(self.request(route="/api/events?limit=50&limit=100", browser=True)[0], 400)
        self.assertEqual(self.request(route="/api/events?text=1", browser=True)[0], 400)

    def test_no_broad_bind_or_insecure_public_origin(self):
        for options in ({"host": "0.0.0.0"}, {"public_origin": "http://audit.example.com"},
                        {"public_origin": "https://audit.example.com/path"},
                        {"public_origin": "https://user:pass@audit.example.com"},
                        {"public_origin": "https://audit.example.com/?key=value"}):
            with self.subTest(options=options), self.assertRaises(web.AuditHTTPError):
                web.create_server(self.store, port=0, **options)

    def test_public_https_origin_has_secure_cookie_and_host_bound_session(self):
        self.stop()
        self.server = web.create_server(self.store, port=0, public_origin="https://audit.example.com")
        self.thread = threading.Thread(target=lambda: self.server.serve_forever(poll_interval=.01), daemon=True)
        self.thread.start()
        result, headers = self.login(headers={"Host": "audit.example.com", "Origin": "https://audit.example.com"})
        self.assertIn("; Secure", headers["Set-Cookie"])
        self.assertEqual(self.request(route="/api/session", browser=True)[0], 403)
        status, result, _ = self.request(route="/api/session", browser=True, headers={"Host": "audit.example.com"})
        self.assertEqual(status, 200, result)

    def test_bearer_customer_policy_does_not_grant_admin_access(self):
        status, result, _ = self.request(route="/v1/policy", bearer=self.alice["customer_token"])
        self.assertEqual(status, 200, result)
        self.assertFalse(result["result"]["consented"])
        self.assertEqual(self.request("POST", "/v1/events", self.event(), bearer=self.alice["customer_token"])[0], 403)


@unittest.skipUnless(os.name == "posix", "POSIX address-reuse semantics required")
class AuditSocketRestartTests(AuditFixture):
    def test_active_listener_still_excludes_a_second_instance(self):
        port = self.server.server_address[1]
        if hasattr(socket, "SO_REUSEPORT"):
            self.assertEqual(self.server.socket.getsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT), 0)
        with self.assertRaises(OSError) as caught:
            web.create_server(self.store, port=port)
        self.assertEqual(caught.exception.errno, errno.EADDRINUSE)
        # The rejected constructor must not disturb the existing listener/store.
        self.login()
        self.assertEqual(self.request(route="/api/session", browser=True)[0], 200)

    def test_real_http_close_allows_immediate_same_port_restart(self):
        port = self.server.server_address[1]
        with socket.create_connection(("127.0.0.1", port), timeout=4) as client:
            client.sendall(("GET /api/session HTTP/1.1\r\nHost: 127.0.0.1:" + str(port)
                            + "\r\nConnection: close\r\n\r\n").encode("ascii"))
            reply = bytearray()
            while data := client.recv(4096):
                reply.extend(data)
                self.assertLess(len(reply), 65536)
            # Read through the server's FIN before closing the client. This puts
            # the server side in TIME_WAIT, rather than relying on a close race.
            self.assertIn(b" 401 ", bytes(reply).split(b"\r\n", 1)[0])
        self.stop()
        started = time.monotonic()
        try:
            # Exactly one bind attempt: no retry/sleep can hide TIME_WAIT delays.
            self.server = web.create_server(self.store, port=port)
        finally:
            self.rebind_elapsed_seconds = time.monotonic() - started
        self.thread = threading.Thread(target=lambda: self.server.serve_forever(poll_interval=.01), daemon=True)
        self.thread.start()
        self.assertLess(self.rebind_elapsed_seconds, 2.0)
        self.assertEqual(self.server.server_address, ("127.0.0.1", port))
        self.assertEqual(self.request(headers={"Host": "evil.invalid"})[0], 403)
        self.assertEqual(self.request(route="/api/session")[0], 401)
        self.login()
        self.assertEqual(self.request(route="/api/session", browser=True)[0], 200)


if __name__ == "__main__":
    unittest.main()
