"""Meaningful offline tests for client configuration and credential handling."""

import base64
from contextlib import redirect_stdout, redirect_stderr
import importlib.util
import io
import json
import os
from pathlib import Path
import stat
import tempfile
import threading
import unittest
from unittest import mock
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


SCRIPT = Path(__file__).resolve().parents[1] / "clients" / "configure_client.py"
SPEC = importlib.util.spec_from_file_location("configure_client", SCRIPT)
client = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(client)

KEY = "sk-magpie-key-test-secret-do-not-print"
MODEL = "claude/example-model"


class ConfigTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.settings = self.root / "claude" / "settings.json"
        self.env = mock.patch.dict(os.environ, {}, clear=True)
        self.env.start()

    def tearDown(self):
        self.env.stop()
        self.temporary.cleanup()

    def write(self, data):
        self.settings.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.settings.write_bytes(data)

    def apply(self):
        return client.apply_settings(self.settings, "https://api.example.com/", MODEL, KEY)

    def test_merge_preserves_unknown_settings_and_removes_conflicts(self):
        original = {
            "permissions": {"deny": ["Read(.env)"]},
            "env": {"CUSTOM_VAR": "preserved", "ANTHROPIC_API_KEY": "old", "CLAUDE_CODE_USE_VERTEX": "1"},
            "theme": "dark",
        }
        self.write(json.dumps(original).encode())
        backup, removed, warnings = self.apply()
        updated = json.loads(self.settings.read_bytes())
        self.assertEqual(updated["permissions"], original["permissions"])
        self.assertEqual(updated["theme"], "dark")
        self.assertEqual(updated["env"]["CUSTOM_VAR"], "preserved")
        self.assertEqual(updated["env"]["ANTHROPIC_BASE_URL"], "https://api.example.com")
        self.assertEqual(updated["env"]["ANTHROPIC_AUTH_TOKEN"], KEY)
        self.assertEqual(updated["env"]["ANTHROPIC_MODEL"], MODEL)
        self.assertNotIn("ANTHROPIC_API_KEY", updated["env"])
        self.assertNotIn("CLAUDE_CODE_USE_VERTEX", updated["env"])
        self.assertEqual(set(removed), {"ANTHROPIC_API_KEY", "CLAUDE_CODE_USE_VERTEX"})
        self.assertEqual(warnings, [])
        self.assertTrue(backup.is_file())
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(backup.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(self.settings.stat().st_mode), 0o600)

    def test_backup_and_restore_preserve_original_exact_bytes(self):
        raw = b'{"some": "value", "env": {}}\n\n'
        self.write(raw)
        backup, _, _ = self.apply()
        envelope = json.loads(backup.read_bytes())
        self.assertEqual(base64.b64decode(envelope["original_data_b64"]), raw)
        recovery = client.restore_settings(self.settings, backup)
        self.assertEqual(self.settings.read_bytes(), raw)
        self.assertTrue(recovery.is_file())

    def test_restore_removes_file_that_did_not_previously_exist(self):
        backup, _, _ = self.apply()
        client.restore_settings(self.settings, backup)
        self.assertFalse(self.settings.exists())

    def test_invalid_existing_configuration_is_never_overwritten(self):
        for raw in (b"not JSON", b"[]", b'{"env": "wrong type"}',
                    b'{"env": {}, "env": {}}', b'{"number": NaN}'):
            with self.subTest(raw=raw):
                self.write(raw)
                with self.assertRaises(client.ClientError):
                    self.apply()
                self.assertEqual(self.settings.read_bytes(), raw)
                self.assertEqual(list(self.settings.parent.glob("*.gateway-backup-*")), [])

    def test_restore_conflict_requires_replace(self):
        original = b'{"before":true}'
        self.write(original)
        backup, _, _ = self.apply()
        edited = b'{"edited": true}'
        self.settings.write_bytes(edited)
        with self.assertRaisesRegex(client.ClientError, "--replace"):
            client.restore_settings(self.settings, backup)
        self.assertEqual(self.settings.read_bytes(), edited)
        recovery = client.restore_settings(self.settings, backup, replace=True)
        self.assertEqual(recovery.read_bytes(), edited)
        self.assertEqual(self.settings.read_bytes(), original)

    def test_restore_to_different_target_requires_replace(self):
        backup, _, _ = self.apply()
        target = self.root / "different.json"
        with self.assertRaisesRegex(client.ClientError, "另一配置路径"):
            client.restore_settings(target, backup)
        self.assertFalse(target.exists())

    @unittest.skipIf(os.name == "nt", "symlink privileges differ on Windows")
    def test_settings_and_parent_symlinks_are_rejected(self):
        real = self.root / "real.json"
        real.write_text("{}")
        self.settings.parent.mkdir(mode=0o700)
        self.settings.symlink_to(real)
        with self.assertRaises(client.ClientError):
            self.apply()
        self.assertEqual(real.read_text(), "{}")
        self.settings.unlink()
        self.settings.parent.rmdir()
        realdir = self.root / "real_directory"
        realdir.mkdir()
        self.settings.parent.symlink_to(realdir, target_is_directory=True)
        with self.assertRaises(client.ClientError):
            self.apply()
        self.assertFalse((realdir / "settings.json").exists())

    @unittest.skipIf(os.name == "nt", "POSIX directory permissions")
    def test_group_writable_config_directory_is_rejected(self):
        self.settings.parent.mkdir(mode=0o700)
        self.settings.parent.chmod(0o770)
        with self.assertRaises(client.ClientError):
            self.apply()
        self.assertFalse(self.settings.exists())

    def test_atomic_write_detects_concurrent_change(self):
        self.write(b"{}")
        with self.assertRaisesRegex(client.ClientError, "发生变化"):
            client.atomic_write(self.settings, b'{"new": true}', expected_sha256="0" * 64)
        self.assertEqual(self.settings.read_bytes(), b"{}")
        self.assertEqual(list(self.settings.parent.glob(".gateway-tmp-*")), [])

    def test_shell_conflict_warnings_do_not_print_values(self):
        secret = "another-secret-that-must-not-print"
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": secret, "ANTHROPIC_BASE_URL": "https://old.example.com"}):
            _, _, warnings = self.apply()
        output = io.StringIO()
        with redirect_stderr(output):
            client.print_warnings(warnings)
        self.assertIn("ANTHROPIC_API_KEY", output.getvalue())
        self.assertIn("unset", output.getvalue())
        self.assertIn("Remove-Item", output.getvalue())
        self.assertNotIn(secret, output.getvalue())
        self.assertNotIn("https://old.example.com", output.getvalue())

    def test_cli_apply_never_prints_secret(self):
        keyfile = self.root / "device.key"
        keyfile.write_text(KEY + "\n")
        output = io.StringIO()
        with redirect_stdout(output), redirect_stderr(output):
            result = client.main(["apply", "--url", "https://api.example.com", "--model", MODEL,
                                  "--key-file", str(keyfile), "--settings", str(self.settings)])
        self.assertEqual(result, 0)
        self.assertNotIn(KEY, output.getvalue())
        self.assertIn("恢复备份", output.getvalue())

    def test_key_file_single_newline_allowed_but_multiline_rejected(self):
        keyfile = self.root / "device.key"
        keyfile.write_text(KEY + "\r\n", newline="")
        self.assertEqual(client.load_key(str(keyfile)), KEY)
        keyfile.write_text(KEY + "\nsecond")
        with self.assertRaises(client.ClientError):
            client.load_key(str(keyfile))

    def test_noninteractive_secret_input_never_falls_back_to_echo(self):
        with mock.patch.object(client.sys.stdin, "isatty", return_value=False):
            with mock.patch.object(client.getpass, "getpass") as prompt:
                with self.assertRaisesRegex(client.ClientError, "--key-file"):
                    client.load_key(None)
                prompt.assert_not_called()

    @unittest.skipIf(os.name == "nt", "symlink privileges differ on Windows")
    def test_key_file_symlink_rejected(self):
        actual = self.root / "actual.key"
        actual.write_text(KEY)
        link = self.root / "link.key"
        link.symlink_to(actual)
        with self.assertRaises(client.ClientError):
            client.load_key(str(link))


class InputTests(unittest.TestCase):
    def test_https_and_loopback_urls(self):
        self.assertEqual(client.normalize_url("https://API.EXAMPLE.COM/"), "https://api.example.com")
        self.assertEqual(client.normalize_url("http://127.0.0.1:8080"), "http://127.0.0.1:8080")
        self.assertEqual(client.normalize_url("http://localhost:8080/"), "http://localhost:8080")
        self.assertEqual(client.normalize_url("http://[::1]:8080"), "http://[::1]:8080")

    def test_untrusted_or_malformed_urls_rejected(self):
        urls = ["http://api.example.com", "http://192.168.1.1", "https://user:pass@api.example.com",
                "https://api.example.com/v1", "https://api.example.com/?key=secret",
                "https://api.example.com/#secret", "file:///tmp/key", "https://api.example.com:0",
                "https://api.example.com:99999", "https://api.example.com\n", "https://api.example.com /", ""]
        for url in urls:
            with self.subTest(url=url), self.assertRaises(client.ClientError):
                client.normalize_url(url)

    def test_invalid_model_and_key_rejected(self):
        for value in ("", "name\nsecond", "name with space", "name\x00"):
            with self.subTest(value=value):
                with self.assertRaises(client.ClientError):
                    client.validate_model(value)
                with self.assertRaises(client.ClientError):
                    client.validate_key(value)


class ProbeTests(unittest.TestCase):
    def setUp(self):
        self.requests = []
        self.status = 200
        self.body = json.dumps({"data": [{"id": MODEL}]}).encode()
        self.location = None
        owner = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self):
                owner.requests.append((self.path, self.headers.get("Authorization")))
                self.send_response(owner.status)
                self.send_header("Content-Type", "application/json")
                if owner.location:
                    self.send_header("Location", owner.location)
                self.end_headers()
                self.wfile.write(owner.body)

            def log_message(self, *args):
                pass

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_port}"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)

    def test_probe_uses_auth_header_and_models_path(self):
        self.assertEqual(client.probe_models(self.url, KEY), [MODEL])
        self.assertEqual(self.requests, [("/v1/models", "Bearer " + KEY)])

    def test_http_error_body_is_not_exposed(self):
        self.status = 401
        self.body = ("echoed secret " + KEY).encode()
        with self.assertRaises(client.ClientError) as caught:
            client.probe_models(self.url, KEY)
        self.assertNotIn(KEY, str(caught.exception))
        self.assertIn("401", str(caught.exception))

    def test_redirect_not_followed(self):
        self.status = 302
        self.location = "http://127.0.0.1:1/exfiltrate"
        with self.assertRaisesRegex(client.ClientError, "重定向"):
            client.probe_models(self.url, KEY)
        self.assertEqual(len(self.requests), 1)

    def test_invalid_json_does_not_leak_secret(self):
        self.body = ("invalid " + KEY).encode()
        with self.assertRaises(client.ClientError) as caught:
            client.probe_models(self.url, KEY)
        self.assertNotIn(KEY, str(caught.exception))

    def test_secret_echoed_as_model_id_is_redacted(self):
        self.body = json.dumps({"data": [{"id": KEY}]}).encode()
        self.assertEqual(client.probe_models(self.url, KEY), ["[已隐藏密钥]"])


if __name__ == "__main__":
    unittest.main()
