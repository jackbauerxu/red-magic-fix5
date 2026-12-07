"""Cloudflare API contracts and create-only recovery; no Cloudflare account used."""
from __future__ import annotations

import copy
import datetime as dt
import fcntl
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock
import urllib.error

from provisioning import cloudflare as cf


ACCOUNT = "a" * 32
ZONE = "b" * 32
DNS_ID = "c" * 32
TUNNEL = "12345678-1234-4234-8234-123456789abc"
API_TOKEN = "private-cloudflare-api-token-test-only"
TUNNEL_TOKEN = "private-tunnel-token-test-only"


class FakeCloudflare:
    def __init__(self):
        self.zone = {"id": ZONE, "name": "example.com", "status": "active", "type": "full",
                     "account": {"id": ACCOUNT}}
        self.tunnels = {}
        self.config = {}
        self.records = []
        self.calls = []
        self.fail_before = None
        self.fail_after = None
        self.after_tunnel = None

    @property
    def writes(self):
        return [c for c in self.calls if c[0] != "GET"]

    def call(self, method, path, *, query=None, body=None):
        self.calls.append((method, path, copy.deepcopy(query), copy.deepcopy(body)))
        key = (method, path)
        if self.fail_before and self.fail_before[0] == key:
            error = self.fail_before[1]
            self.fail_before = None
            raise error
        if path == "/zones" and method == "GET":
            result = [self.zone] if query["name"] == self.zone["name"] else []
        elif path == "/zones/" + ZONE and method == "GET":
            result = self.zone
        elif path == "/accounts/" + ACCOUNT + "/cfd_tunnel":
            if method == "GET":
                result = [v for v in self.tunnels.values() if v["name"] == query["name"]]
            elif method == "POST":
                result = {"id": TUNNEL, "name": body["name"], "config_src": body["config_src"],
                          "account_tag": ACCOUNT, "deleted_at": None, "tun_type": "cfd_tunnel",
                          "created_at": dt.datetime.now(dt.timezone.utc).isoformat()}
                self.tunnels[TUNNEL] = result
                if self.after_tunnel:
                    self.after_tunnel()
            else:
                raise AssertionError(key)
        elif path == "/accounts/" + ACCOUNT + "/cfd_tunnel/" + TUNNEL:
            result = self.tunnels.get(TUNNEL)
            if result is None:
                raise cf.CloudflareAPIError(404)
        elif path == "/accounts/" + ACCOUNT + "/cfd_tunnel/" + TUNNEL + "/configurations":
            if method == "PUT":
                self.config = copy.deepcopy(body["config"])
            result = {"account_id": ACCOUNT, "tunnel_id": TUNNEL, "source": "cloudflare",
                      "config": copy.deepcopy(self.config)}
        elif path == "/zones/" + ZONE + "/dns_records":
            if method == "GET":
                result = [r for r in self.records if r["name"] == query["name.exact"]]
            elif method == "POST":
                result = {"id": DNS_ID, **copy.deepcopy(body)}
                self.records.append(result)
            else:
                raise AssertionError(key)
        elif path == "/accounts/" + ACCOUNT + "/cfd_tunnel/" + TUNNEL + "/token" and method == "GET":
            result = TUNNEL_TOKEN
        else:
            raise AssertionError(key)
        if self.fail_after and self.fail_after[0] == key:
            error = self.fail_after[1]
            self.fail_after = None
            raise error
        envelope = {"success": True, "result": copy.deepcopy(result)}
        if isinstance(result, list):
            envelope["result_info"] = {"page": query.get("page", 1), "per_page": 50}
        return envelope


class ProvisioningTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.state = self.base / "installer"
        self.root = self.base / "gateway"
        self.receipt = self.state / "cloudflare.json"
        self.api = FakeCloudflare()

    def provision(self, **kwargs):
        options = dict(zone_id=ZONE, client=self.api)
        options.update(kwargs)
        return cf.provision(self.receipt, self.root, "api.example.com", API_TOKEN, **options)

    def record(self):
        return json.loads(self.receipt.read_text())

    def test_create_full_owned_route_without_persisting_credentials(self):
        result = self.provision()
        self.assertEqual(result.token, TUNNEL_TOKEN)
        self.assertEqual([w[0] for w in self.api.writes], ["POST", "PUT", "POST"])
        self.assertEqual(self.api.config, cf._desired("api.example.com"))
        dns = self.api.records[0]
        self.assertEqual(dns["content"], TUNNEL + ".cfargotunnel.com")
        self.assertTrue(dns["proxied"])
        self.assertEqual(dns["ttl"], 1)
        self.assertEqual(dns["comment"], "claude-gateway-kit:" + self.record()["deployment_id"])
        for text in (repr(result), json.dumps(result.public()), self.receipt.read_text()):
            self.assertNotIn(API_TOKEN, text)
            self.assertNotIn(TUNNEL_TOKEN, text)
        self.assertEqual(stat.S_IMODE(self.receipt.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), 0o700)
        self.assertFalse(self.root.exists())

    def test_repeat_is_read_only_and_keeps_identity(self):
        first = self.provision()
        writes = list(self.api.writes)
        before = self.receipt.read_bytes()
        second = self.provision()
        self.assertEqual(first.public(), second.public())
        self.assertEqual(writes, self.api.writes)
        self.assertEqual(before, self.receipt.read_bytes())

    def test_zone_is_discovered_from_exact_domain_suffix(self):
        result = self.provision(zone_id=None)
        queries = [c[2]["name"] for c in self.api.calls if c[1] == "/zones"]
        self.assertEqual(queries, ["api.example.com", "example.com"])
        self.assertEqual(result.account_id, ACCOUNT)

    def test_changed_hostname_or_root_refuses_before_api(self):
        self.provision()
        self.api.calls.clear()
        for root, hostname in ((self.root, "other.example.com"), (self.base / "other", "api.example.com")):
            with self.subTest(root=root, hostname=hostname), self.assertRaises(cf.CloudflareError):
                cf.provision(self.receipt, root, hostname, API_TOKEN, client=self.api)
        self.assertEqual(self.api.calls, [])

    def test_changed_account_or_zone_is_not_rebound(self):
        self.provision()
        self.api.calls.clear()
        for options in ({"account_id": "d" * 32}, {"zone_id": "d" * 32}):
            with self.subTest(options=options), self.assertRaises(cf.CloudflareError):
                self.provision(**options)
        self.assertEqual(self.api.calls, [])

    def test_existing_dns_is_never_adopted_or_deleted(self):
        for kind in ("A", "CNAME", "TXT"):
            with self.subTest(kind=kind):
                self.api.records = [{"id": DNS_ID, "name": "api.example.com", "type": kind,
                                     "content": TUNNEL + ".cfargotunnel.com", "proxied": True}]
                with self.assertRaises(cf.CloudflareError):
                    self.provision()
                self.assertEqual(self.api.writes, [])
                self.assertFalse(self.receipt.exists())

    def test_preexisting_tunnel_name_collision_is_not_adopted(self):
        self.api.tunnels[TUNNEL] = {"id": TUNNEL, "name": "cgk-" + "f" * 32,
                                   "config_src": "cloudflare"}
        with mock.patch.object(cf.secrets, "token_hex", return_value="f" * 32):
            with self.assertRaises(cf.CloudflareError):
                self.provision()
        self.assertEqual(self.api.writes, [])

    def test_tunnel_lost_response_reconciles_without_second_post(self):
        path = "/accounts/" + ACCOUNT + "/cfd_tunnel"
        self.api.fail_after = (("POST", path), cf.CloudflareAPIError(503, uncertain=True))
        with self.assertRaises(cf.CloudflareAPIError):
            self.provision()
        self.assertEqual(self.record()["tunnel_stage"], "pending")
        self.provision()
        self.assertEqual(sum(c[0] == "POST" and c[1] == path for c in self.api.calls), 1)

    def test_tunnel_unknown_result_without_match_does_not_repost(self):
        path = "/accounts/" + ACCOUNT + "/cfd_tunnel"
        self.api.fail_before = (("POST", path), cf.CloudflareAPIError(None, uncertain=True))
        with self.assertRaises(cf.CloudflareAPIError):
            self.provision()
        with self.assertRaises(cf.CloudflareError):
            self.provision()
        self.assertEqual(sum(c[0] == "POST" for c in self.api.calls), 1)

    def test_definite_tunnel_permission_denial_can_retry_after_fix(self):
        path = "/accounts/" + ACCOUNT + "/cfd_tunnel"
        self.api.fail_before = (("POST", path), cf.CloudflareAPIError(403, uncertain=False))
        with self.assertRaises(cf.CloudflareAPIError):
            self.provision()
        self.assertEqual(self.record()["tunnel_stage"], "new")
        self.provision()

    def test_receipt_write_failure_after_creation_recovers_from_intent(self):
        original = cf._atomic
        def fail_created(path, raw, expected):
            if json.loads(raw)["tunnel_stage"] == "created":
                raise OSError("simulated disk failure")
            return original(path, raw, expected)
        with mock.patch.object(cf, "_atomic", side_effect=fail_created):
            with self.assertRaises(OSError):
                self.provision()
        self.assertEqual(self.record()["tunnel_stage"], "pending")
        self.provision()
        tunnel_path = "/accounts/" + ACCOUNT + "/cfd_tunnel"
        self.assertEqual(sum(c[0] == "POST" and c[1] == tunnel_path for c in self.api.calls), 1)

    def test_pending_tunnel_with_old_timestamp_not_adopted(self):
        path = "/accounts/" + ACCOUNT + "/cfd_tunnel"
        self.api.fail_after = (("POST", path), cf.CloudflareAPIError(503, uncertain=True))
        with self.assertRaises(cf.CloudflareAPIError): self.provision()
        self.api.tunnels[TUNNEL]["created_at"] = "2000-01-01T00:00:00+00:00"
        with self.assertRaises(cf.CloudflareError): self.provision()

    def test_tunnel_account_drift_is_refused(self):
        self.provision()
        self.api.tunnels[TUNNEL]["account_tag"] = "d" * 32
        before = len(self.api.writes)
        with self.assertRaises(cf.CloudflareError): self.provision()
        self.assertEqual(len(self.api.writes), before)

    def test_foreign_config_added_to_new_tunnel_not_overwritten(self):
        self.api.after_tunnel = lambda: self.api.config.update({"ingress": [{"service": "http://other:1234"}]})
        with self.assertRaises(cf.CloudflareError): self.provision()
        self.assertEqual([c[0] for c in self.api.writes], ["POST"])

    def test_config_lost_response_reads_back_without_repeat_put(self):
        path = "/accounts/" + ACCOUNT + "/cfd_tunnel/" + TUNNEL + "/configurations"
        self.api.fail_after = (("PUT", path), cf.CloudflareAPIError(504, uncertain=True))
        with self.assertRaises(cf.CloudflareAPIError): self.provision()
        self.assertEqual(self.record()["config_stage"], "pending")
        self.provision()
        self.assertEqual(sum(c[0] == "PUT" for c in self.api.calls), 1)

    def test_config_drift_after_install_is_not_repaired_silently(self):
        self.provision()
        self.api.config["ingress"][0]["service"] = "http://admin:3430"
        before = len(self.api.writes)
        with self.assertRaises(cf.CloudflareError): self.provision()
        self.assertEqual(len(self.api.writes), before)

    def test_extra_origin_or_warp_behavior_is_not_overwritten(self):
        for extra in ({"originRequest": {"noTLSVerify": True}}, {"warp-routing": {"enabled": True}}, {"other": True}):
            with self.subTest(extra=extra):
                self.api.config = {**cf._desired("api.example.com"), **extra}
                data = {"account_id": ACCOUNT, "tunnel_id": TUNNEL}
                with self.assertRaises(cf.CloudflareError):
                    cf._canonical_config({"config": self.api.config}, data)

    def test_dns_lost_response_reconciles_without_repeat_post(self):
        path = "/zones/" + ZONE + "/dns_records"
        self.api.fail_after = (("POST", path), cf.CloudflareAPIError(503, uncertain=True))
        with self.assertRaises(cf.CloudflareAPIError): self.provision()
        self.assertEqual(self.record()["dns_stage"], "pending")
        self.provision()
        self.assertEqual(sum(c[0] == "POST" and c[1] == path for c in self.api.calls), 1)

    def test_dns_unknown_result_with_no_record_never_reposts(self):
        path = "/zones/" + ZONE + "/dns_records"
        self.api.fail_before = (("POST", path), cf.CloudflareAPIError(None, uncertain=True))
        with self.assertRaises(cf.CloudflareAPIError): self.provision()
        with self.assertRaises(cf.CloudflareError): self.provision()
        self.assertEqual(sum(c[0] == "POST" and c[1] == path for c in self.api.calls), 1)

    def test_dns_definite_permission_denial_can_resume(self):
        path = "/zones/" + ZONE + "/dns_records"
        self.api.fail_before = (("POST", path), cf.CloudflareAPIError(403, uncertain=False))
        with self.assertRaises(cf.CloudflareAPIError): self.provision()
        self.assertEqual(self.record()["dns_stage"], "new")
        self.provision()

    def test_completed_dns_deleted_or_modified_is_not_recreated(self):
        self.provision()
        self.api.records[0]["comment"] = "another-owner"
        before = len(self.api.writes)
        with self.assertRaises(cf.CloudflareError): self.provision()
        self.api.records = []
        with self.assertRaises(cf.CloudflareError): self.provision()
        self.assertEqual(len(self.api.writes), before)

    def test_ns_delegation_refuses_before_creating_tunnel(self):
        self.api.records = [{"id": DNS_ID, "name": "dev.example.com", "type": "NS", "content": "ns.other.com"}]
        with self.assertRaises(cf.CloudflareError):
            cf.provision(self.receipt, self.root, "api.dev.example.com", API_TOKEN,
                         zone_id=ZONE, client=self.api)
        self.assertEqual(self.api.writes, [])

    def test_apex_inactive_and_wrong_account_are_refused(self):
        with self.assertRaises(cf.CloudflareError):
            cf.provision(self.receipt, self.root, "example.com", API_TOKEN, zone_id=ZONE, client=self.api)
        self.api.zone["status"] = "pending"
        with self.assertRaises(cf.CloudflareError): self.provision()
        self.api.zone["status"] = "active"
        with self.assertRaises(cf.CloudflareError): self.provision(account_id="d" * 32)
        self.assertEqual(self.api.writes, [])

    def test_receipt_schema_is_strict_and_does_not_echo_contents(self):
        self.provision()
        data = self.record()
        data["schema"] = True
        data["secret"] = API_TOKEN
        self.receipt.write_text(json.dumps(data))
        with self.assertRaises(cf.CloudflareError) as cm: self.provision()
        self.assertNotIn(API_TOKEN, str(cm.exception))

    def test_receipt_world_readable_and_hardlink_are_refused(self):
        self.provision()
        self.receipt.chmod(0o644)
        with self.assertRaises(cf.CloudflareError): self.provision()
        self.receipt.chmod(0o600)
        os.link(self.receipt, self.state / "alias")
        with self.assertRaises(cf.CloudflareError): self.provision()

    def test_symlink_and_fifo_receipts_are_rejected(self):
        self.state.mkdir(mode=0o700)
        target = self.state / "target"
        target.write_text("{}")
        target.chmod(0o600)
        self.receipt.symlink_to(target)
        with self.assertRaises(cf.CloudflareError): self.provision()
        self.receipt.unlink()
        os.mkfifo(self.receipt, 0o600)
        with self.assertRaises(cf.CloudflareError): self.provision()

    def test_state_directory_permissions_and_lock_are_checked(self):
        self.state.mkdir(mode=0o755)
        with self.assertRaises(cf.CloudflareError): self.provision()
        self.state.chmod(0o700)
        path = self.receipt.with_name(self.receipt.name + ".lock")
        fd = os.open(path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            with self.assertRaises(cf.CloudflareError): self.provision()
        finally:
            os.close(fd)

    def test_receipt_inside_deployment_root_is_refused(self):
        with self.assertRaises(cf.CloudflareError):
            cf.provision(self.root / "receipt.json", self.root, "api.example.com", API_TOKEN,
                         zone_id=ZONE, client=self.api)
        self.assertEqual(self.api.calls, [])

    def test_status_is_local_and_excludes_credentials(self):
        self.assertEqual(cf.read_status(self.receipt, self.root, "api.example.com"), {"status": "not_started"})
        self.provision()
        before = len(self.api.calls)
        status = cf.read_status(self.receipt, self.root, "api.example.com")
        self.assertEqual(status["dns_stage"], "created")
        self.assertEqual(len(self.api.calls), before)
        self.assertNotIn("token", json.dumps(status).lower())

    def test_hostname_and_tokens_reject_injection(self):
        for value in ("https://api.example.com", "*.example.com", "api.example.com/path", "127.0.0.1", "api.example.com\n", "api.example.com."):
            with self.subTest(value=value), self.assertRaises(cf.CloudflareError): cf.normalize_hostname(value)
        for token in ("short", "abc\r\nAuthorization: evil", API_TOKEN + " "):
            with self.subTest(token=token), self.assertRaises(cf.CloudflareError): cf.CloudflareClient(token)


class Response:
    def __init__(self, payload, status=200):
        self.raw = payload if isinstance(payload, bytes) else json.dumps(payload).encode()
        self.status = status
    def __enter__(self): return self
    def __exit__(self, *args): pass
    def read(self, limit): return self.raw[:limit]


class Opener:
    def __init__(self, responses):
        self.responses = list(responses)
        self.requests = []
    def open(self, request, **kwargs):
        self.requests.append(request)
        response = self.responses.pop(0)
        if isinstance(response, Exception): raise response
        return response


def http_error(status, message=API_TOKEN):
    raw = json.dumps({"success": False, "errors": [{"code": 10000, "message": message}]}).encode()
    return urllib.error.HTTPError("https://api.cloudflare.com/client/v4/zones", status, "error", {}, io.BytesIO(raw))


class TransportTests(unittest.TestCase):
    def test_get_retries_transient_status_only(self):
        opener = Opener([http_error(503), http_error(429), Response({"success": True, "result": []})])
        sleep = mock.Mock()
        client = cf.CloudflareClient(API_TOKEN, opener=opener, sleeper=sleep)
        self.assertEqual(client.call("GET", "/zones")["result"], [])
        self.assertEqual(len(opener.requests), 3)
        self.assertEqual(sleep.call_args_list, [mock.call(1), mock.call(2)])

    def test_post_network_failure_is_not_retried(self):
        opener = Opener([urllib.error.URLError(API_TOKEN)])
        client = cf.CloudflareClient(API_TOKEN, opener=opener)
        with self.assertRaises(cf.CloudflareAPIError) as cm:
            client.call("POST", "/accounts/" + ACCOUNT + "/cfd_tunnel", body={"name": "x"})
        self.assertTrue(cm.exception.uncertain)
        self.assertEqual(len(opener.requests), 1)
        self.assertNotIn(API_TOKEN, str(cm.exception))

    def test_definite_auth_error_is_sanitized(self):
        client = cf.CloudflareClient(API_TOKEN, opener=Opener([http_error(403)]))
        with self.assertRaises(cf.CloudflareAPIError) as cm: client.call("POST", "/zones")
        self.assertFalse(cm.exception.uncertain)
        self.assertEqual(cm.exception.codes, (10000,))
        self.assertNotIn(API_TOKEN, str(cm.exception))

    def test_credential_only_in_authorization_header(self):
        opener = Opener([Response({"success": True, "result": []})])
        client = cf.CloudflareClient(API_TOKEN, opener=opener)
        client.call("GET", "/zones", query={"name": "example.com"})
        req = opener.requests[0]
        self.assertEqual(req.get_header("Authorization"), "Bearer " + API_TOKEN)
        self.assertNotIn(API_TOKEN, req.full_url)
        self.assertNotIn(API_TOKEN, repr(client))
        self.assertTrue(req.full_url.startswith(cf.API_ORIGIN + "/zones?"))

    def test_malformed_duplicate_or_large_response_fails_closed(self):
        payloads = [b'{"success":true,"success":true,"result":[]}', b"not-json " + API_TOKEN.encode(),
                    b"x" * (cf.MAX_RESPONSE + 1), b'{"success":1,"result":[]}']
        for payload in payloads:
            with self.subTest(size=len(payload)):
                client = cf.CloudflareClient(API_TOKEN, opener=Opener([Response(payload)]))
                with self.assertRaises(cf.CloudflareAPIError) as cm: client.call("PUT", "/zones")
                self.assertTrue(cm.exception.uncertain)
                self.assertNotIn(API_TOKEN, str(cm.exception))

    def test_redirect_and_delete_are_never_allowed(self):
        handler = cf._NoRedirect()
        self.assertIsNone(handler.redirect_request(None, None, 302, "", {}, "https://other.example/"))
        client = cf.CloudflareClient(API_TOKEN, opener=Opener([http_error(302)]))
        with self.assertRaises(cf.CloudflareAPIError): client.call("GET", "/zones")
        for method, path in (("DELETE", "/zones"), ("GET", "https://other.example/"), ("GET", "/zones?token=bad")):
            with self.subTest(method=method, path=path), self.assertRaises(cf.CloudflareError):
                client.call(method, path)

    def test_pagination_repeats_and_wrong_page_refused(self):
        client = mock.Mock()
        rows = [{"id": str(i)} for i in range(50)]
        client.call.side_effect = [
            {"success": True, "result": rows, "result_info": {"page": 1}},
            {"success": True, "result": rows, "result_info": {"page": 2}},
        ]
        with self.assertRaises(cf.CloudflareError): cf._pages(client, "/zones")
        client.call.side_effect = None
        client.call.return_value = {"success": True, "result": [], "result_info": {"page": True}}
        with self.assertRaises(cf.CloudflareError): cf._pages(client, "/zones")


if __name__ == "__main__":
    unittest.main()
