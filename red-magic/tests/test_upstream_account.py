import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
import urllib.error
from unittest import mock

from provisioning import upstream_account as account


KEY = "sk-ant-api03-" + "a" * 90
OTHER_KEY = "sk-ant-api03-" + "b" * 90


class FakeGateway:
    def __init__(self, root):
        self.root = root
        self.c = {"admin_port": 3430}
    def require_initialized(self):
        pass


class FakeAdmin:
    def __init__(self, gateway):
        self.gateway = gateway
        self.calls = []
        self.after_write = None
        self.fail_before_write = False
        self.fail_after_write = False
    @property
    def path(self):
        return self.gateway.root / "state" / "magpie" / "magpie" / "providers.json"
    def native(self):
        return json.loads(self.path.read_text())["providers"] if self.path.exists() else []
    def write(self, providers):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps({"providers": providers}))
        self.path.chmod(0o600)
    def response(self):
        providers = []
        for native in self.native():
            value = {k: v for k, v in native.items() if k != "key"}
            value["keyList"] = [{"id": hashlib.sha256(native["key"].encode()).hexdigest()[:10],
                                 "active": True, "on": True}]
            value["models"] = [{"id": "claude-test", "on": True}, {"id": "not-exposed", "on": False}]
            providers.append(value)
        return {"providers": providers, "presets": [{"id": "anthropic"}]}
    def request(self, method, path, body=None):
        self.calls.append((method, path, body))
        if method == "POST":
            if self.fail_before_write:
                raise TimeoutError(KEY)
            value = {k: v for k, v in body.items() if k != "new"}
            value["anthropic"] = account.ANTHROPIC_URL
            self.write(self.native() + [value])
            if self.after_write:
                self.after_write()
            if self.fail_after_write:
                raise TimeoutError(KEY)
        return self.response()


class UpstreamAccountTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        (self.root / "secrets").mkdir(mode=0o700)
        secret = self.root / "secrets" / "magpie_web_key"
        secret.write_text("e" * 64 + "\n")
        secret.chmod(0o600)
        self.g = FakeGateway(self.root)
        self.api = FakeAdmin(self.g)
    @property
    def receipt_path(self):
        return self.root / "secrets" / "upstream-provisioning" / "alice.json"
    def ensure(self, key=KEY, name="alice"):
        return account.ensure_anthropic(self.g, name, key, client=self.api)
    def test_create_via_api_has_one_key_and_fixed_return_binding(self):
        result = self.ensure()
        self.assertEqual(result["status"], "created")
        self.assertEqual(result["account"], result["provider_id"] + "/" + hashlib.sha256(KEY.encode()).hexdigest()[:10])
        self.assertEqual(result["models"], result["provider_id"] + "/*")
        self.assertEqual(result["model_ids"], [result["provider_id"] + "/claude-test"])
        post = [c for c in self.api.calls if c[0] == "POST"]
        self.assertEqual(len(post), 1)
        self.assertTrue(post[0][2]["new"])
        self.assertEqual(post[0][1], "/api/provider/save")
        self.assertEqual(post[0][2]["key"], KEY)
    def test_receipt_has_no_secret_and_private_permissions(self):
        result = self.ensure()
        self.assertNotIn(KEY, self.receipt_path.read_text())
        self.assertNotIn(KEY, repr(result))
        self.assertEqual(stat.S_IMODE(self.receipt_path.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(self.receipt_path.parent.stat().st_mode), 0o700)
    def test_resume_needs_no_credential_and_never_reposts(self):
        before = self.ensure()
        after = self.ensure(None)
        self.assertEqual(after["account"], before["account"])
        self.assertEqual(after["status"], "verified")
        self.assertEqual(sum(c[0] == "POST" for c in self.api.calls), 1)
    def test_missing_credential_is_distinct_and_no_http(self):
        with self.assertRaises(account.MissingCredential):
            self.ensure(None)
        self.assertEqual(self.api.calls, [])
    def test_existing_api_key_without_ownership_is_not_adopted(self):
        self.api.write([{"id": "existing", "name": "Existing", "key": KEY}])
        with self.assertRaises(account.AccountProvisionError):
            self.ensure()
        self.assertFalse(self.receipt_path.exists())
        self.assertEqual(sum(c[0] == "POST" for c in self.api.calls), 0)
    def test_existing_secondary_key_is_not_adopted(self):
        self.api.write([{"id": "existing", "name": "Existing", "key": OTHER_KEY, "keys": [{"key": KEY}]}])
        with self.assertRaises(account.AccountProvisionError):
            self.ensure()
        self.assertFalse(self.receipt_path.exists())
    def test_key_change_cannot_rebind_same_user(self):
        self.ensure()
        before = self.api.path.read_bytes()
        with self.assertRaises(account.AccountProvisionError):
            self.ensure(OTHER_KEY)
        self.assertEqual(before, self.api.path.read_bytes())
    def test_native_key_change_is_detected_without_credential(self):
        self.ensure()
        data = self.api.native()
        data[0]["key"] = OTHER_KEY
        self.api.write(data)
        with self.assertRaises(account.AccountProvisionError):
            self.ensure(None)
    def test_mutated_endpoint_and_fallback_and_extra_key_fail(self):
        self.ensure()
        original = self.api.native()
        for field, value in [("anthropic", "https://example.invalid"), ("keys", [{"key": OTHER_KEY}]),
                             ("fallback", ["other/model"]), ("headers", {"Authorization": "secret"}),
                             ("insecureTLS", True), ("off", True), ("passErrors", False)]:
            with self.subTest(field=field):
                changed = json.loads(json.dumps(original))
                changed[0][field] = value
                self.api.write(changed)
                with self.assertRaises(account.AccountProvisionError):
                    self.ensure(None)
        self.api.write(original)
    def test_ambiguous_http_success_recovers_from_native_readback(self):
        self.api.fail_after_write = True
        result = self.ensure()
        self.assertEqual(result["status"], "created")
        self.assertEqual(sum(c[0] == "POST" for c in self.api.calls), 1)
        self.assertEqual(json.loads(self.receipt_path.read_text())["status"], "complete")
    def test_uncommitted_request_is_not_retried_automatically(self):
        self.api.fail_before_write = True
        with self.assertRaises(account.AccountProvisionError) as e:
            self.ensure()
        self.assertNotIn(KEY, str(e.exception))
        self.assertEqual(json.loads(self.receipt_path.read_text())["status"], "submitted")
        for key in (KEY, None):
            with self.assertRaises(account.AccountProvisionError):
                self.ensure(key)
        self.assertEqual(sum(c[0] == "POST" for c in self.api.calls), 1)
    def test_post_committed_but_receipt_failed_recovers_without_secret(self):
        save = account._save
        def fail_complete(path, value):
            if value["status"] == "complete":
                raise OSError("simulated filesystem failure")
            return save(path, value)
        with mock.patch.object(account, "_save", side_effect=fail_complete):
            with self.assertRaises(OSError):
                self.ensure()
        self.assertEqual(self.ensure(None)["status"], "verified")
        self.assertEqual(sum(c[0] == "POST" for c in self.api.calls), 1)
    def test_deleted_completed_provider_is_not_recreated(self):
        self.ensure()
        self.api.write([])
        with self.assertRaises(account.AccountProvisionError):
            self.ensure()
        self.assertEqual(sum(c[0] == "POST" for c in self.api.calls), 1)
    def test_prepared_collision_is_not_adopted(self):
        self.ensure()
        receipt = json.loads(self.receipt_path.read_text())
        receipt["status"] = "prepared"
        self.receipt_path.write_text(json.dumps(receipt))
        with self.assertRaises(account.AccountProvisionError):
            self.ensure()
    def test_bad_schema_duplicate_keys_and_boolean_schema_fail(self):
        self.ensure()
        initial = self.receipt_path.read_text()
        receipt = json.loads(initial)
        receipt["schema"] = True
        self.receipt_path.write_text(json.dumps(receipt))
        with self.assertRaises(account.AccountProvisionError):
            self.ensure(None)
        self.receipt_path.write_text(initial[:-1] + ',"schema":1}')
        with self.assertRaises(account.AccountProvisionError):
            self.ensure(None)
    def test_symlink_and_fifo_files_are_rejected(self):
        directory = self.receipt_path.parent
        directory.mkdir(mode=0o700)
        target = self.root / "target"
        target.write_text("{}")
        target.chmod(0o600)
        self.receipt_path.symlink_to(target)
        with self.assertRaises(account.AccountProvisionError):
            self.ensure()
        self.receipt_path.unlink()
        os.mkfifo(self.receipt_path, 0o600)
        with self.assertRaises(account.AccountProvisionError):
            self.ensure()
    def test_public_capability_shape_failures_do_not_write(self):
        for value in ({}, {"providers": [], "presets": []},
                      {"providers": [], "presets": [{"id": "anthropic"}], "fileError": "bad"}):
            with self.subTest(value=value), mock.patch.object(self.api, "request", return_value=value):
                with self.assertRaises(account.AccountProvisionError):
                    self.ensure()
                self.assertFalse(self.receipt_path.exists())
    def test_public_key_id_or_active_state_mismatch_blocks_completion(self):
        self.ensure()
        response = self.api.response()
        response["providers"][0]["keyList"][0]["id"] = "wrong"
        with mock.patch.object(self.api, "request", return_value=response):
            with self.assertRaises(account.AccountProvisionError):
                self.ensure(None)
    def test_subscription_token_and_invalid_name_are_rejected_before_io(self):
        for value in ("sk-ant-oat01-" + "x" * 90, "", KEY + "\n", "anything", 1):
            with self.subTest(value=type(value).__name__):
                with self.assertRaises(account.AccountProvisionError):
                    self.ensure(value)
        with self.assertRaises(account.AccountProvisionError):
            self.ensure(KEY, "../../alice")
        self.assertEqual(self.api.calls, [])
    def test_private_state_directory_required(self):
        self.receipt_path.parent.mkdir(mode=0o755)
        with self.assertRaises(account.AccountProvisionError):
            self.ensure()
    def test_controller_lock_is_exclusive(self):
        with account._lock(self.receipt_path.parent):
            with self.assertRaises(account.AccountProvisionError):
                self.ensure()
    def test_local_admin_fixed_origin_cookie_and_json_body(self):
        self.g.c["admin_port"] = 13430
        client = account.LocalAdmin(self.g)
        response = mock.MagicMock()
        response.__enter__.return_value = response
        response.status = 200
        response.geturl.return_value = "http://127.0.0.1:13430/api/provider/save"
        response.headers = {"Content-Type": "application/json; charset=utf-8"}
        response.read.return_value = b'{"providers":[],"presets":[]}'
        with mock.patch.object(client.opener, "open", return_value=response) as opening:
            client.request("POST", "/api/provider/save", {"key": KEY})
        request = opening.call_args.args[0]
        self.assertEqual(request.full_url, "http://127.0.0.1:13430/api/provider/save")
        self.assertEqual(request.get_header("Cookie"), "magpie_web_3430=" + "e" * 64)
        self.assertNotIn(KEY, request.full_url)
        self.assertNotIn(KEY, repr(request.headers))
        self.assertEqual(json.loads(request.data)["key"], KEY)
        self.assertEqual(opening.call_args.kwargs["timeout"], 30)
    def test_real_gateway_secret_mode_0440_is_supported_only_for_admin_secret(self):
        path = self.root / "secrets" / "magpie_web_key"
        path.chmod(0o440)
        client = account.LocalAdmin(self.g)
        self.assertEqual(client.cookie, "magpie_web_3430=" + "e" * 64)
        with self.assertRaises(account.AccountProvisionError):
            account._read(path)
        for mode in (0o444, 0o460):
            path.chmod(mode)
            with self.assertRaises(account.AccountProvisionError):
                account.LocalAdmin(self.g)
    def test_admin_path_allowlist_and_redirection_are_closed(self):
        client = account.LocalAdmin(self.g)
        with self.assertRaises(account.AccountProvisionError):
            client.request("POST", "https://example.com/steal", {"key": KEY})
        redirect = account._NoRedirect()
        self.assertIsNone(redirect.redirect_request(None, None, 302, "", {}, "https://example.com"))
    def test_admin_transport_error_hides_body_and_secret(self):
        client = account.LocalAdmin(self.g)
        body = io.BytesIO(KEY.encode())
        error = urllib.error.HTTPError("http://127.0.0.1:3430/api/providers", 401, KEY, {}, body)
        with mock.patch.object(client.opener, "open", side_effect=error):
            with self.assertRaises(account.AccountProvisionError) as e:
                client.request("GET", "/api/providers")
        self.assertNotIn(KEY, str(e.exception))
        self.assertTrue(body.closed)


if __name__ == "__main__":
    unittest.main()
