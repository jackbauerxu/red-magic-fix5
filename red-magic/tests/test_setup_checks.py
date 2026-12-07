"""Read-only setup checks: no VM, live credential, cloud change or inference."""
import base64
import copy
import io
import json
import socket
import ssl
import subprocess
import unittest
import urllib.error
from unittest import mock

from provisioning import setup_checks as checks
from provisioning.common import ActionRequired


BINDING = {"cage_bin": "/private/Cage/cage", "config": "/private/Cage/config.json"}
CF_SECRET = "cfut_" + "q" * 45
API_SECRET = "sk-ant-api03-" + "z" * 45
ZID, AID = "a" * 32, "b" * 32
REQUEST = {"domain": "api.example.com", "cloudflare": "api",
           "cloudflare_api": CF_SECRET, "anthropic_api": API_SECRET}
ZONE = {"id": ZID, "account": {"id": AID}, "name": "example.com", "status": "active", "type": "full"}
MODELS = {"data": [{"id": "claude-sonnet-fixture", "type": "model", "display_name": "Do not return this"}],
          "has_more": False}


def guest_namespace():
    namespace = {"__name__": "test_setup_checks_guest"}
    exec(compile(checks.GUEST_SOURCE, "red-magic-checks-guest", "exec"), namespace)
    return namespace


def tunnel_token(**changes):
    value = {"a": AID, "t": "12345678-1234-1234-1234-123456789abc",
             "s": base64.b64encode(b"s" * 32).decode()}
    value.update(changes)
    return base64.b64encode(json.dumps(value).encode()).decode()


def envelope(result, **extra):
    return {"success": True, "result": result, **extra}


class RoutedClient:
    def __init__(self, guest, override=None):
        self.guest = guest
        self.override = override
        self.calls = []

    def get(self, provider, path, query=None):
        self.calls.append((provider, path, query))
        if self.override:
            answer = self.override(provider, path, query)
            if answer is not None:
                if isinstance(answer, BaseException):
                    raise answer
                return copy.deepcopy(answer)
        if provider == "anthropic" and path == "/v1/models":
            return copy.deepcopy(MODELS)
        if path.endswith("/tokens/verify"):
            return envelope({"id": "c" * 32, "status": "active"})
        if path == "/zones":
            return envelope([copy.deepcopy(ZONE)] if query["name"] == "example.com" else [])
        if path == "/zones/" + ZID:
            return envelope(copy.deepcopy(ZONE))
        if path.endswith("/dns_records"):
            return envelope([])
        raise AssertionError("Unexpected fixed endpoint")


class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.guest = guest_namespace()
        self.request = {"schema": 1, **REQUEST}

    def run_checks(self, override=None, request=None):
        client = RoutedClient(self.guest, override)
        result = self.guest["run_checks"](request or self.request, client)
        return result, client.calls

    def test_complete_read_only_success_has_strictly_limited_claims(self):
        result, calls = self.run_checks()
        self.assertEqual(result["status"], "ready")
        self.assertEqual([r["code"] for r in result["checks"]],
                         ["token_active", "zone_active", "dns_available", "models_listed"])
        self.assertEqual(result["checks"][1]["account_id"], AID)
        self.assertEqual(result["checks"][3]["model_ids"], ["claude-sonnet-fixture"])
        self.assertTrue(all(result[key] is False for key in checks.PROOF_FLAGS))
        self.assertNotIn("/v1/messages", str(calls))
        for private in (CF_SECRET, API_SECRET, "display_name", "Do not return this"):
            self.assertNotIn(private, json.dumps(result))
        self.assertEqual(checks._reply(result, self.request), result)

    def test_account_token_uses_zone_account_for_verification(self):
        def override(provider, path, query):
            if path == "/user/tokens/verify":
                return self.guest["Failure"]("permission_denied", "needs_input")
        result, calls = self.run_checks(override)
        self.assertEqual(result["status"], "ready")
        self.assertIn(("cloudflare", "/accounts/" + AID + "/tokens/verify", None), calls)

    def test_read_scope_without_introspection_is_explicitly_incomplete(self):
        def override(provider, path, query):
            if path.endswith("/tokens/verify"):
                return self.guest["Failure"]("permission_denied", "needs_input")
        result, _ = self.run_checks(override)
        self.assertEqual(result["status"], "ready")
        self.assertEqual(result["checks"][0]["code"], "api_access_verified")
        self.assertEqual(result["checks"][0]["verification"], "incomplete")

    def test_disabled_token_does_not_query_cloudflare_resources(self):
        def override(provider, path, query):
            if path.endswith("/tokens/verify"):
                return envelope({"status": "disabled"})
        result, calls = self.run_checks(override)
        self.assertEqual(result["status"], "needs_input")
        self.assertEqual(result["checks"][0]["code"], "token_inactive")
        self.assertFalse(any(path.startswith("/zones") for _, path, _ in calls))
        self.assertEqual(result["checks"][3]["code"], "models_listed")

    def test_zone_discovery_does_not_require_dns_to_exist(self):
        result, calls = self.run_checks()
        self.assertEqual(result["checks"][2]["code"], "dns_available")
        queried = [query["name"] for _, path, query in calls if path == "/zones"]
        self.assertEqual(queried, ["api.example.com", "example.com"])

    def test_explicit_zone_must_match_domain_account_and_status(self):
        request = {**self.request, "zone_id": ZID}
        cases = [({"name": "another.example.com"}, "zone_domain_mismatch"),
                 ({"status": "pending"}, "zone_inactive"), ({"type": "partial"}, "zone_unsupported"),
                 ({"id": "d" * 32}, "zone_domain_mismatch"), ({"account": {"id": "secret"}}, "invalid_response")]
        for change, expected in cases:
            def override(provider, path, query):
                if path == "/zones/" + ZID:
                    return envelope({**ZONE, **change})
            with self.subTest(expected=expected):
                result, _ = self.run_checks(override, request)
                self.assertNotEqual(result["status"], "ready")
                self.assertEqual(result["checks"][1]["code"], expected)

    def test_zone_root_and_same_named_multiple_zones_are_rejected(self):
        def override(provider, path, query):
            if path == "/zones":
                return envelope([ZONE, ZONE])
        result, _ = self.run_checks(override, {**self.request, "domain": "example.com"})
        self.assertEqual(result["checks"][1]["code"], "zone_ambiguous")
        result, _ = self.run_checks(request={**self.request, "domain": "example.com", "zone_id": ZID})
        self.assertEqual(result["checks"][1]["code"], "zone_domain_mismatch")

    def test_missing_zone_returns_actionable_result(self):
        def override(provider, path, query):
            if path == "/zones":
                return envelope([])
        result, _ = self.run_checks(override)
        self.assertEqual(result["checks"][1]["code"], "zone_not_found")
        self.assertEqual(result["status"], "needs_input")

    def test_malformed_zone_pagination_and_record_filters_fail_closed(self):
        variants = [envelope([ZONE], result_info={"total_pages": "1"}),
                    envelope([ZONE], result_info={"page": 2}),
                    envelope([ZONE], result_info={"count": 0}),
                    envelope([{**ZONE, "name": None}])]
        for response in variants:
            with self.subTest(response=response):
                def override(provider, path, query):
                    if path == "/zones":
                        return response
                result, _ = self.run_checks(override)
                self.assertEqual(result["checks"][1]["code"], "invalid_response")
        def bad_dns(provider, path, query):
            if path.endswith("/dns_records"):
                return envelope([{"name": "other.example.com", "type": "A"}])
        result, _ = self.run_checks(bad_dns)
        self.assertEqual(result["checks"][2]["code"], "invalid_response")

    def test_any_existing_dns_record_blocks_without_overwrite(self):
        def override(provider, path, query):
            if path.endswith("/dns_records"):
                return envelope([{"name": "api.example.com", "type": "TXT", "content": CF_SECRET}])
        result, _ = self.run_checks(override)
        self.assertEqual(result["status"], "needs_input")
        self.assertEqual(result["checks"][2]["code"], "dns_occupied")
        self.assertNotIn(CF_SECRET, json.dumps(result))

    def test_ancestor_ns_delegation_blocks_wrong_authoritative_zone(self):
        def override(provider, path, query):
            if path.endswith("/dns_records") and query["name.exact"] == "team.example.com":
                return envelope([{"name": "team.example.com", "type": "NS"}])
        result, _ = self.run_checks(override, {**self.request, "domain": "api.team.example.com"})
        self.assertEqual(result["checks"][2]["code"], "dns_delegated")

    def test_tunnel_mode_does_not_claim_live_cloudflare_checks(self):
        request = {"schema": 1, "domain": "api.example.com", "cloudflare": "token",
                   "tunnel_token": tunnel_token(), "anthropic_api": API_SECRET}
        result, calls = self.run_checks(request=request)
        self.assertEqual(result["status"], "ready")
        self.assertEqual([c[0] for c in calls], ["anthropic"])
        self.assertEqual(result["checks"][0]["code"], "structure_only")
        self.assertTrue(all(c["verification"] == "incomplete" for c in result["checks"][:3]))
        self.assertEqual(checks._reply(result, request), result)

    def test_tunnel_format_rejects_corruption_and_custom_endpoint(self):
        cases = [("eyJinvalid", "tunnel_token_format"), (tunnel_token(a="wrong"), "tunnel_token_format"),
                 (tunnel_token(t="wrong"), "tunnel_token_format"), (tunnel_token(s="bad"), "tunnel_token_format"),
                 (tunnel_token(e="https://untrusted.invalid"), "tunnel_endpoint_unsupported")]
        for token, expected in cases:
            request = {"schema": 1, "domain": "api.example.com", "cloudflare": "token",
                       "tunnel_token": token, "anthropic_api": API_SECRET}
            with self.subTest(expected=expected):
                result, calls = self.run_checks(request=request)
                self.assertEqual(result["checks"][0]["code"], expected)
                self.assertEqual(result["status"], "needs_input")
                self.assertFalse(any(c[0] == "cloudflare" for c in calls))

    def test_anthropic_pagination_is_truthfully_partial(self):
        result, _ = self.run_checks(lambda p, path, q: {**MODELS, "has_more": True} if p == "anthropic" else None)
        self.assertEqual(result["status"], "ready")
        self.assertFalse(result["checks"][3]["models_complete"])

    def test_invalid_empty_duplicate_or_secret_models_do_not_pass(self):
        cases = [("empty", {"data": [], "has_more": False}, "no_models"),
                 ("secret", {"data": [{"id": API_SECRET, "type": "model"}], "has_more": False}, "invalid_response"),
                 ("duplicate", {"data": MODELS["data"] * 2, "has_more": False}, "invalid_response"),
                 ("missing_page", {"data": MODELS["data"]}, "invalid_response")]
        for name, models, expected in cases:
            with self.subTest(name=name):
                result, _ = self.run_checks(lambda p, path, q: models if p == "anthropic" else None)
                self.assertEqual(result["checks"][3]["code"], expected)
                self.assertNotIn(API_SECRET, json.dumps(result))

    def test_input_shapes_are_checked_before_any_credential_request(self):
        result, calls = self.run_checks(request={**self.request, "cloudflare_api": "bad\nheader", "anthropic_api": "sk-ant-oat-not-api"})
        self.assertEqual(calls, [])
        self.assertEqual(result["status"], "needs_input")
        self.assertEqual(result["checks"][0]["code"], "token_format")
        self.assertEqual(result["checks"][3]["code"], "key_format")


class Response:
    def __init__(self, value=None, *, raw=None, status=200, url=None, headers=None):
        self.raw = json.dumps(value or MODELS).encode() if raw is None else raw
        self.status = status
        self.url = url
        self.headers = headers or {"Content-Type": "application/json"}

    def __enter__(self):
        return self

    def __exit__(self, *_):
        return False

    def geturl(self):
        return self.url

    def read(self, amount):
        return self.raw[:amount]


class HTTPBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.guest = guest_namespace()
        self.opener = mock.Mock()
        self.client = self.guest["Client"]({"schema": 1, **REQUEST}, self.opener)
        self.url = "https://api.anthropic.com/v1/models?limit=100"

    def get(self):
        return self.client.get("anthropic", "/v1/models", {"limit": 100})

    def test_headers_get_and_origins_are_fixed_credentials_never_cross(self):
        self.opener.open.return_value = Response(url=self.url)
        self.get()
        request = self.opener.open.call_args.args[0]
        self.assertEqual(request.full_url, self.url)
        self.assertEqual(request.get_method(), "GET")
        self.assertIsNone(request.data)
        self.assertEqual(request.get_header("X-api-key"), API_SECRET)
        self.assertEqual(request.get_header("Anthropic-version"), "2023-06-01")
        self.assertIsNone(request.get_header("Authorization"))
        self.assertEqual(self.opener.open.call_args.kwargs["timeout"], 8)
        url = "https://api.cloudflare.com/client/v4/user/tokens/verify"
        self.opener.open.return_value = Response(value=envelope({"status": "active"}), url=url)
        self.client.get("cloudflare", "/user/tokens/verify")
        request = self.opener.open.call_args.args[0]
        self.assertEqual(request.get_header("Authorization"), "Bearer " + CF_SECRET)
        self.assertIsNone(request.get_header("X-api-key"))

    def test_cannot_select_arbitrary_endpoint_or_paid_inference(self):
        for provider, path in (("anthropic", "/v1/messages"), ("cloudflare", "https://evil.invalid/"),
                               ("cloudflare", "//evil.invalid/"), ("cloudflare", "/zones/../tokens"),
                               ("other", "/v1/models")):
            with self.subTest(provider=provider, path=path), self.assertRaises(self.guest["Failure"]):
                self.client.get(provider, path)
        self.opener.open.assert_not_called()

    def test_trusted_tls_context_ignores_environment_proxy_settings(self):
        context = mock.Mock()
        with mock.patch("ssl.create_default_context", return_value=context) as create, \
                mock.patch("urllib.request.build_opener") as build:
            self.guest["Client"]({"schema": 1, **REQUEST})
        create.assert_called_once_with(cafile="/etc/ssl/certs/ca-certificates.crt")
        self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)
        self.assertEqual(build.call_args.args[0].proxies, {})
        self.assertIsInstance(build.call_args.args[1], self.guest["NoRedirect"])

    def test_redirects_are_not_followed_or_accepted(self):
        handler = self.guest["NoRedirect"]()
        self.assertIsNone(handler.redirect_request(None, None, 302, "secret", {}, "https://evil.invalid"))
        self.opener.open.return_value = Response(url="https://evil.invalid")
        with self.assertRaises(self.guest["Failure"]) as raised:
            self.get()
        self.assertEqual(raised.exception.code, "redirect_blocked")

    def test_http_error_classification_never_reads_or_returns_error_body(self):
        cases = [(400, "request_rejected", "needs_input"), (401, "authentication_rejected", "needs_input"),
                 (402, "billing_rejected", "needs_input"), (403, "permission_denied", "needs_input"),
                 (404, "endpoint_unavailable", "needs_input"), (429, "rate_limited", "retryable"),
                 (500, "service_unavailable", "retryable"), (529, "service_unavailable", "retryable"),
                 (504, "network_timeout", "retryable"), (302, "redirect_blocked", "error")]
        for status, code, state in cases:
            with self.subTest(status=status):
                error = urllib.error.HTTPError(self.url, status, API_SECRET, {}, io.BytesIO(API_SECRET.encode()))
                error.read = mock.Mock()
                self.opener.open.side_effect = error
                with self.assertRaises(self.guest["Failure"]) as raised:
                    self.get()
                self.assertEqual((raised.exception.code, raised.exception.status), (code, state))
                self.assertNotIn(API_SECRET, str(raised.exception))
                error.read.assert_not_called()

    def test_network_timeouts_tls_and_dns_errors_remain_distinct(self):
        cases = [(socket.timeout(API_SECRET), "network_timeout"),
                 (urllib.error.URLError(socket.timeout(API_SECRET)), "network_timeout"),
                 (ssl.SSLCertVerificationError(API_SECRET), "tls_error"),
                 (urllib.error.URLError(ssl.SSLCertVerificationError(API_SECRET)), "tls_error"),
                 (urllib.error.URLError(API_SECRET), "network_error")]
        for error, expected in cases:
            with self.subTest(expected=expected):
                self.opener.open.side_effect = error
                with self.assertRaises(self.guest["Failure"]) as raised:
                    self.get()
                self.assertEqual(raised.exception.code, expected)
                self.assertNotIn(API_SECRET, str(raised.exception))

    def test_invalid_oversized_or_compressed_responses_fail_closed(self):
        responses = [Response(raw=b'{"data":[],"data":[],"has_more":false}', url=self.url),
                     Response(raw=b'{"data":NaN}', url=self.url),
                     Response(raw=b"x" * (self.guest["MAX_RESPONSE"] + 1), url=self.url),
                     Response(url=self.url, headers={"Content-Type": "text/html"}),
                     Response(url=self.url, headers={"Content-Type": "application/json", "Content-Encoding": "gzip"})]
        for response in responses:
            self.opener.open.return_value = response
            with self.assertRaises(self.guest["Failure"]) as raised:
                self.get()
            self.assertEqual(raised.exception.code, "invalid_response")


class HostBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.guest = guest_namespace()
        self.request = {"schema": 1, **REQUEST}
        self.reply = self.guest["run_checks"](self.request, RoutedClient(self.guest))
        self.probe = mock.patch.object(checks.cage, "probe", return_value={"ready": True}).start()
        self.env = mock.patch.object(checks.cage, "_env", return_value={"PATH": "/usr/bin"}).start()
        self.run = mock.patch.object(checks.subprocess, "run").start()
        self.addCleanup(mock.patch.stopall)

    def response(self, value=None, *, stdout=None, returncode=0):
        if stdout is None:
            stdout = (checks.MARKER + json.dumps(value or self.reply) + "\n").encode()
        self.run.return_value = subprocess.CompletedProcess([], returncode, stdout, API_SECRET.encode())

    def test_guest_only_stdin_transport_no_sudo_or_credential_arguments(self):
        self.response()
        with mock.patch("urllib.request.urlopen", side_effect=AssertionError("host network prohibited")), \
                mock.patch("urllib.request.build_opener", side_effect=AssertionError("host network prohibited")):
            result = checks.check_credentials(BINDING, REQUEST)
        self.assertEqual(result, self.reply)
        self.probe.assert_called_once_with(BINDING, ready=True)
        argv = self.run.call_args.args[0]
        self.assertEqual(argv[:5], [BINDING["cage_bin"], "run", "python3", "-I", "-c"])
        self.assertEqual(argv[5], checks.GUEST_SOURCE)
        self.assertNotIn(CF_SECRET, str(argv))
        self.assertNotIn(API_SECRET, str(argv))
        self.assertNotIn("sudo", argv)
        self.assertEqual(json.loads(self.run.call_args.kwargs["input"]), self.request)
        self.assertNotIn(CF_SECRET, str(self.run.call_args.kwargs["env"]))
        self.assertEqual(self.run.call_args.kwargs["timeout"], 60)

    def test_network_gate_failure_has_no_host_fallback(self):
        self.probe.side_effect = checks.cage.CageError("Cage network gate closed")
        with self.assertRaises(checks.cage.CageError):
            checks.check_credentials(BINDING, REQUEST)
        self.run.assert_not_called()

    def test_bad_request_blocks_before_any_guest_execution(self):
        cases = [{**REQUEST, "endpoint": "https://evil.invalid"}, {**REQUEST, "tunnel_token": tunnel_token()},
                 {**REQUEST, "zone_id": "../../unsafe"}, {**REQUEST, "domain": "https://example.com/path"},
                 {**REQUEST, "domain": "api.example.com:443"}, {**REQUEST, "domain": "127.0.0.1"},
                 {**REQUEST, "cloudflare": []}]
        for request in cases:
            with self.assertRaises(checks.SetupCheckError):
                checks.check_credentials(BINDING, request)
        self.run.assert_not_called()
        self.probe.assert_not_called()

    def test_domain_is_idna_normalized_without_dns_lookup(self):
        value, _ = checks._request({**REQUEST, "domain": "API.Example.COM"})
        self.assertEqual(value["domain"], "api.example.com")
        value, _ = checks._request({**REQUEST, "domain": "api.例子.com"})
        self.assertEqual(value["domain"], "api.xn--fsqu00a.com")

    def test_timeout_and_failed_guest_outputs_never_leak_secrets(self):
        errors = [subprocess.TimeoutExpired([API_SECRET], 60, output=API_SECRET, stderr=CF_SECRET),
                  OSError(API_SECRET)]
        for error in errors:
            self.run.side_effect = error
            with self.assertRaises(ActionRequired) as raised:
                checks.check_credentials(BINDING, REQUEST)
            self.assertNotIn(API_SECRET, str(raised.exception))
            self.assertNotIn(CF_SECRET, str(raised.exception))
        self.run.side_effect = None
        self.response(stdout=API_SECRET.encode(), returncode=1)
        with self.assertRaises(ActionRequired) as raised:
            checks.check_credentials(BINDING, REQUEST)
        self.assertNotIn(API_SECRET, str(raised.exception))

    def test_malformed_duplicate_or_huge_guest_receipts_are_rejected(self):
        good = (checks.MARKER + json.dumps(self.reply) + "\n").encode()
        for stdout in (good + good, b"unmarked output", checks.MARKER.encode() + b"{}", b"x" * (checks.MAX_REPLY + 1)):
            self.response(stdout=stdout)
            with self.assertRaises(checks.SetupCheckError):
                checks.check_credentials(BINDING, REQUEST)

    def test_false_proof_flags_or_unchecked_success_are_rejected(self):
        for key in checks.PROOF_FLAGS:
            reply = copy.deepcopy(self.reply)
            reply[key] = True
            with self.assertRaises(checks.SetupCheckError):
                checks._reply(reply, self.request)
        reply = copy.deepcopy(self.reply)
        reply["checks"][2].update(code="blocked_by_zone", verification="incomplete")
        with self.assertRaises(checks.SetupCheckError):
            checks._reply(reply, self.request)

    def test_provider_messages_extra_fields_and_unknown_codes_are_rejected(self):
        changes = [{"message": API_SECRET}, {"code": "unknown_" + API_SECRET}, {"model_ids": [API_SECRET]},
                   {"code": []}, {"verification": []}]
        for change in changes:
            reply = copy.deepcopy(self.reply)
            reply["checks"][0].update(change)
            with self.assertRaises(checks.SetupCheckError) as raised:
                checks._reply(reply, self.request)
            self.assertNotIn(API_SECRET, str(raised.exception))
        self.assertEqual(checks.describe_check({"code": "unknown", "message": API_SECRET}), checks.MESSAGES["check_failed"])
        self.assertEqual(checks.describe_check({"code": []}), checks.MESSAGES["check_failed"])

    def test_guest_main_redacts_invalid_json_without_traceback(self):
        stream = io.StringIO()
        fake_stdin = mock.Mock(buffer=io.BytesIO(API_SECRET.encode()))
        with mock.patch.object(self.guest["sys"], "stdin", fake_stdin), \
                mock.patch.object(self.guest["sys"], "stdout", stream), \
                mock.patch.object(self.guest["signal"], "signal"), mock.patch.object(self.guest["signal"], "alarm"):
            self.guest["main"]()
        self.assertTrue(stream.getvalue().startswith(checks.MARKER))
        self.assertNotIn(API_SECRET, stream.getvalue())
        self.assertNotIn("Traceback", stream.getvalue())


if __name__ == "__main__":
    unittest.main()
