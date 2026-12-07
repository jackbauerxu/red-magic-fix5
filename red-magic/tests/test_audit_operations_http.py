"""Browser maintenance HTTP authorization, shape and error boundaries.

The real HTTP handler, sessions and store are used. A fake coordinator keeps
these tests from running system services, repository jobs or any model task.
"""
from __future__ import annotations

import http.client
import json
import unittest
from unittest import mock

from provisioning import audit_service as web
from provisioning.audit_operations import OperationsError
from tests.test_audit_service import AuditFixture


REQUEST_ID = "2caab1a4-2135-4451-a7ab-e34ecba652b0"
ACTION = {"action": "check-health", "request_id": REQUEST_ID}


class AuditOperationsHTTPTests(AuditFixture):
    def setUp(self):
        super().setUp()
        self.coordinator = mock.Mock(spec=["snapshot", "get", "submit", "close"])
        self.coordinator.snapshot.return_value = {
            "available": True, "jobs": [], "observations": {}, "remote_checked_on_read": False,
        }
        self.job = {**ACTION, "status": "queued"}
        self.coordinator.submit.return_value = self.job
        self.coordinator.get.return_value = self.job
        self.server.operations = self.coordinator

    def assert_not_called(self):
        for name in ("snapshot", "get", "submit"):
            getattr(self.coordinator, name).assert_not_called()

    def endpoints(self):
        return [("GET", "/api/operations", None),
                ("POST", "/api/operations", ACTION),
                ("GET", "/api/operations/" + REQUEST_ID, None)]

    def test_admin_can_list_submit_and_read_one_operation(self):
        self.login(self.admin_token)
        expected = [self.coordinator.snapshot.return_value, self.job, self.job]
        for (method, route, body), value, status in zip(self.endpoints(), expected, (200, 202, 200)):
            code, result, headers = self.request(method, route, body, browser=True)
            self.assertEqual((code, result), (status, {"ok": True, "result": value}))
            self.assertEqual(headers["Cache-Control"], "no-store")
        for name in ("snapshot", "submit", "get"):
            called = getattr(self.coordinator, name)
            called.assert_called_once()
            principal = called.call_args.args[0]
            self.assertEqual(principal["role"], "admin")
            self.assertEqual(principal["token_id"], self.admin["token_id"])
            self.assertEqual(self.store.stats(principal)["events"], 0)
        self.assertEqual(self.coordinator.submit.call_args.args[1:], ("check-health", REQUEST_ID))
        self.assertEqual(self.coordinator.get.call_args.args[1:], (REQUEST_ID,))

    def test_customer_is_forbidden_before_any_backend_call(self):
        self.login()
        for method, route, body in self.endpoints():
            code, result, _ = self.request(method, route, body, browser=True)
            self.assertEqual(code, 403, result)
            self.assertEqual(result["error"]["code"], "forbidden")
        # Role escalation in the body is also stopped at authorization, before
        # either backend invocation or the admin-only body parser.
        code, _, _ = self.request("POST", "/api/operations", {**ACTION, "role": "admin"}, browser=True)
        self.assertEqual(code, 403)
        self.assert_not_called()

    def test_customer_cannot_discover_missing_coordinator(self):
        self.login()
        self.server.operations = None
        for method, route, body in self.endpoints():
            code, result, _ = self.request(method, route, body, browser=True)
            self.assertEqual(code, 403, result)
            self.assertEqual(result["error"]["code"], "forbidden")
        self.assert_not_called()

    def test_unauthenticated_requests_are_rejected_before_backend(self):
        for method, route, body in self.endpoints():
            code, result, _ = self.request(method, route, body)
            self.assertEqual(code, 401, result)
            self.assertEqual(result["error"]["code"], "not_authenticated")
        self.assert_not_called()

    def test_bearer_and_forwarded_role_headers_cannot_replace_browser_login(self):
        for token in (self.admin_token, self.alice["ingest_token"]):
            code, result, _ = self.request("POST", "/api/operations", ACTION, bearer=token,
                headers={"X-Red-Magic-User": "admin", "X-Forwarded-For": "127.0.0.1"})
            self.assertEqual(code, 403, result)
        self.assert_not_called()

    def test_wrong_origin_csrf_fetch_site_and_host_block_submission(self):
        self.login(self.admin_token)
        for headers in ({"Origin": "https://unrelated.invalid"}, {web.CSRF_HEADER: "wrong"},
                        {"Sec-Fetch-Site": "cross-site"},
                        {"Host": "unrelated.invalid", "X-Forwarded-Host": self.server.origin[7:]}):
            with self.subTest(headers=headers):
                code, result, _ = self.request("POST", "/api/operations", ACTION, browser=True, headers=headers)
                self.assertEqual(code, 403, result)
        self.assert_not_called()

    def test_missing_origin_or_csrf_also_cannot_submit(self):
        self.login(self.admin_token)
        code, _, _ = self.request("POST", "/api/operations", ACTION, browser=True, origin=False)
        self.assertEqual(code, 400)
        self.csrf = None
        code, _, _ = self.request("POST", "/api/operations", ACTION, browser=True)
        self.assertEqual(code, 400)
        self.assert_not_called()

    def test_post_body_only_accepts_action_and_request_identifier_fields(self):
        self.login(self.admin_token)
        bodies = [{}, {"action": "check-health"}, {"request_id": REQUEST_ID}, [],
                  {**ACTION, "role": "admin"}, {**ACTION, "path": "/tmp/unrelated"},
                  {**ACTION, "state_dir": "/tmp/unrelated"}, {**ACTION, "extra": True}]
        for body in bodies:
            with self.subTest(body=body):
                code, result, _ = self.request("POST", "/api/operations", body, browser=True)
                self.assertEqual(code, 400, result)
                self.assertEqual(result["error"]["code"], "invalid_request")
        duplicated = '{"action":"check-health","action":"enable-checks","request_id":"' + REQUEST_ID + '"}'
        code, _, _ = self.request("POST", "/api/operations", raw=duplicated.encode(), browser=True)
        self.assertEqual(code, 400)
        self.assert_not_called()

    def test_query_parameters_are_not_forwarded_to_coordinator(self):
        self.login(self.admin_token)
        for method, route, body in self.endpoints():
            for query in ("?role=admin", "?path=/tmp/unrelated", "?action=enable-checks"):
                code, result, _ = self.request(method, route + query, body, browser=True)
                self.assertEqual(code, 400 if method == "POST" else 404, result)
        self.assert_not_called()

    def test_missing_or_failed_coordinator_returns_fixed_safe_503(self):
        self.login(self.admin_token)
        for missing in (True, False):
            self.server.operations = None if missing else self.coordinator
            self.server.operation_error = None if missing else "private startup path /tmp/not-for-clients"
            for method, route, body in self.endpoints():
                code, result, headers = self.request(method, route, body, browser=True)
                self.assertEqual(code, 503, result)
                self.assertEqual(result["error"], {"code": "operations_unavailable",
                    "message": web.ERROR_MESSAGES["operations_unavailable"]})
                self.assertEqual(headers["Retry-After"], "5")
                self.assertNotIn("private startup", json.dumps(result))
        self.assert_not_called()

    def test_operations_availability_is_only_exposed_to_admin(self):
        self.login()
        for missing in (False, True):
            self.server.operations = None if missing else self.coordinator
            code, result, _ = self.request(route="/api/stats", browser=True)
            self.assertEqual(code, 200, result)
            self.assertNotIn("operations_available", result["result"])
        self.login(self.admin_token)
        for coordinator, error, available in ((self.coordinator, None, True), (None, None, False),
                                               (self.coordinator, "private failure", False)):
            self.server.operations, self.server.operation_error = coordinator, error
            code, result, _ = self.request(route="/api/stats", browser=True)
            self.assertEqual(code, 200, result)
            self.assertIs(result["result"]["operations_available"], available)
            self.assertNotIn("private failure", json.dumps(result))
        self.assert_not_called()

    def test_known_coordinator_errors_preserve_code_without_exception_text(self):
        self.login(self.admin_token)
        secret = "private exception /tmp/private-config?key=never-expose-this"
        for reason, status in (("operation_busy", 409), ("operation_conflict", 409),
                               ("operation_capacity", 429), ("state_invalid", 503)):
            error = OperationsError(reason, status)
            error.args = (secret,)
            self.coordinator.submit.side_effect = error
            code, result, headers = self.request("POST", "/api/operations", ACTION, browser=True)
            self.assertEqual(code, status, result)
            self.assertEqual(result["error"]["code"], reason)
            self.assertNotIn(secret, json.dumps(result))
            self.assertNotIn("private-config", json.dumps(result))
            if reason in web.ERROR_MESSAGES:
                self.assertEqual(result["error"]["message"], web.ERROR_MESSAGES[reason])
            if status in {429, 503}:
                self.assertEqual(headers["Retry-After"], "5")
        self.coordinator.get.side_effect = OperationsError("operation_not_found", 404)
        code, result, _ = self.request(route="/api/operations/" + REQUEST_ID, browser=True)
        self.assertEqual(code, 404, result)
        self.assertEqual(result["error"]["code"], "operation_not_found")

    def test_unexpected_coordinator_errors_do_not_echo_secrets_or_bad_status(self):
        self.login(self.admin_token)
        for error in (RuntimeError("sensitive key and local path"), RuntimeError("another private traceback")):
            if "another" in str(error):
                error.reason = "https://private.invalid/?key=secret"
                error.status = 302
            self.coordinator.snapshot.side_effect = error
            code, result, headers = self.request(route="/api/operations", browser=True)
            self.assertEqual(code, 503, result)
            self.assertEqual(result["error"], {"code": "audit_unavailable",
                "message": web.ERROR_MESSAGES["audit_unavailable"]})
            self.assertNotIn("sensitive", json.dumps(result))
            self.assertNotIn("private", json.dumps(result))
            self.assertEqual(headers["Retry-After"], "5")


class AuditHealthHeaderBoundaryTests(AuditFixture):
    def raw_headers(self, headers):
        client = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=3)
        try:
            client.putrequest("GET", "/v1/health")
            for name, value in headers:
                client.putheader(name, value)
            client.endheaders()
            response = client.getresponse()
            return response.status, json.loads(response.read())
        finally:
            client.close()

    def test_health_requires_exact_lowercase_hex_probe_before_storage_read(self):
        for nonce in (None, "", "a" * 31, "a" * 33, "A" * 32, "g" * 32, "a" * 32 + " ", "a" * 32 + "," + "b" * 32):
            with self.subTest(nonce=nonce), mock.patch.object(self.store, "stats", wraps=self.store.stats) as stats:
                code, result, _ = self.request(route="/v1/health", bearer=self.admin_token,
                    headers={} if nonce is None else {"X-Red-Magic-Probe": nonce})
                self.assertEqual(code, 400, result)
                self.assertEqual(result["error"]["code"], "invalid_request")
                stats.assert_not_called()

    def test_health_rejects_duplicate_probe_and_authorization_headers(self):
        auth, probe = ("Authorization", "Bearer " + self.admin_token), ("X-Red-Magic-Probe", "a" * 32)
        for headers in ([auth, probe, probe], [auth, auth, probe],
                        [auth, probe, ("x-red-magic-probe", "b" * 32)]):
            with mock.patch.object(self.store, "stats", wraps=self.store.stats) as stats:
                code, result = self.raw_headers(headers)
                self.assertEqual(code, 400, result)
                self.assertEqual(result["error"]["code"], "invalid_request")
                stats.assert_not_called()

    def test_health_rejects_query_body_and_mixed_cookie_auth_before_storage_read(self):
        self.login(self.admin_token)
        probe = {"X-Red-Magic-Probe": "a" * 32}
        with mock.patch.object(self.store, "stats", wraps=self.store.stats) as stats:
            code, result, _ = self.request(route="/v1/health?role=admin", bearer=self.admin_token, headers=probe)
            self.assertEqual(code, 400, result)
            code, result, _ = self.request(route="/v1/health", bearer=self.admin_token, raw=b"{}", headers=probe)
            self.assertEqual(code, 400, result)
            code, result, _ = self.request(route="/v1/health", bearer=self.admin_token, browser=True, headers=probe)
            self.assertEqual(code, 403, result)
            stats.assert_not_called()


if __name__ == "__main__":
    unittest.main()
