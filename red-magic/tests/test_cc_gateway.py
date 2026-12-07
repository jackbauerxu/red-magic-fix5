"""Native ccg launcher integration tests; only loopback/fake Claude is used."""
from contextlib import redirect_stderr, redirect_stdout
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import io
import json
import os
from pathlib import Path
import shutil
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from unittest import mock

from integrations import cc_gateway as ccg
from provisioning.common import SetupError, json_object, read_private, write_json
from clients.configure_client import ClientError


KEY = "cg_" + "A" * 48
KEY2 = "cg_" + "B" * 48
MODEL = "owned-provider/claude-test"
MODEL2 = "owned-provider/claude-second"


class GatewayServer:
    def __init__(self, *, tls=None):
        self.requests = []
        self.keys = {KEY, KEY2}
        self.models = [MODEL, MODEL2]
        self.response = None
        owner = self
        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_):
                pass
            def do_GET(self):
                owner.requests.append((self.command, self.path, self.headers.get("Authorization")))
                if owner.response is not None:
                    code, body, headers = owner.response
                elif self.headers.get("Authorization") not in {"Bearer " + key for key in owner.keys}:
                    code, body, headers = 401, b"private error not echoed", {}
                else:
                    code = 200
                    body = json.dumps({"data": [{"id": item} for item in owner.models]}).encode()
                    headers = {"Content-Type": "application/json"}
                self.send_response(code)
                for key, value in headers.items():
                    self.send_header(key, value)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        if tls:
            self.server.socket = tls.wrap_socket(self.server.socket, server_side=True)
        self.url = ("https" if tls else "http") + "://127.0.0.1:" + str(self.server.server_port)
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.thread.join(timeout=3)
        self.server.server_close()


class CCGatewayTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.state = self.base / "private state"
        self.bin = self.base / "user bin"
        self.claude = self.base / "real claude"
        self.capture = self.base / "captured.json"
        self.claude.write_text("#!" + sys.executable + "\n" + '''import json,os,sys
from pathlib import Path
keys=('ANTHROPIC_BASE_URL','ANTHROPIC_AUTH_TOKEN','ANTHROPIC_MODEL','ANTHROPIC_API_KEY',
'CLAUDE_CONFIG_DIR','CLAUDE_CODE_OAUTH_TOKEN','CLAUDE_CODE_USE_BEDROCK','NODE_TLS_REJECT_UNAUTHORIZED',
'NODE_EXTRA_CA_CERTS','NODE_OPTIONS','BUN_OPTIONS','GIT_SSL_NO_VERIFY','DISABLE_TELEMETRY',
'DISABLE_ERROR_REPORTING','CLAUDE_CODE_ATTRIBUTION_HEADER','CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC',
'DISABLE_AUTOUPDATER','CUSTOM_PRESERVED')
if os.environ.get('CCG_CAPTURE'):
 p=Path(os.environ['CCG_CAPTURE']); p.write_text(json.dumps({'argv':sys.argv,'env':{k:os.environ[k] for k in keys if k in os.environ},'cwd':os.getcwd()})); p.chmod(0o600)
if '--version' in sys.argv: print('2.1.0 (Claude Code)')
raise SystemExit(int(os.environ.get('CCG_EXIT','0')))
''')
        self.claude.chmod(0o700)
        self.server = GatewayServer()
        self.addCleanup(self.server.close)
        self.env = dict(os.environ)
        for key in list(self.env):
            if key.lower().endswith("_proxy"):
                self.env.pop(key)
        self.env.update(CCG_CAPTURE=str(self.capture), CUSTOM_PRESERVED="keep")
        patch = mock.patch.dict(os.environ, self.env, clear=True)
        patch.start()
        self.addCleanup(patch.stop)

    def install(self, name="alice", **changes):
        values = dict(url=self.server.url, key=KEY, model=MODEL, claude_binary=self.claude,
                      bin_dir=self.bin)
        values.update(changes)
        return ccg.install(self.state, name, **values)

    def registry(self):
        return json_object(read_private(self.state / ccg.REGISTRY))

    def profile(self, name="alice"):
        return ccg._generation(self.state, self.registry(), name)[0]

    def invoke(self, *arguments, **env):
        values = dict(self.env, **env)
        return subprocess.run([str(self.bin / "ccg"), *arguments], cwd=self.base,
                              env=values, capture_output=True, text=True, timeout=15)

    def test_private_install_and_registry_never_contains_key(self):
        result = self.install()
        self.assertEqual(result["status"], "installed")
        self.assertEqual(result["default_profile"], "alice")
        self.assertNotIn(KEY, json.dumps(result))
        self.assertNotIn(KEY, (self.state / ccg.REGISTRY).read_text())
        self.assertNotIn(KEY, (self.bin / "ccg").read_text())
        self.assertEqual(stat.S_IMODE((self.bin / "ccg").stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), 0o700)
        for item in self.state.rglob("*.json"):
            self.assertEqual(stat.S_IMODE(item.stat().st_mode), 0o600)
        self.assertEqual(self.server.requests, [("GET", "/v1/models", "Bearer " + KEY)])

    def test_repeat_is_idempotent_and_preserves_generation(self):
        self.install()
        before = self.registry()["profiles"]["alice"]["active"]
        result = self.install()
        self.assertEqual(result["status"], "verified")
        self.assertEqual(self.registry()["profiles"]["alice"]["active"], before)

    def test_compare_and_swap_refuses_stale_generation_before_authentication(self):
        self.install()
        original = self.registry()["profiles"]["alice"]["active"]
        self.install(key=KEY2)
        changed = self.registry()
        count = len(self.server.requests)
        with self.assertRaises(ccg.CCGatewayError):
            self.install(expected_generation=original)
        self.assertEqual(self.registry(), changed)
        self.assertEqual(len(self.server.requests), count)
        self.assertEqual(self.profile()["key"], KEY2)

    def test_compare_and_swap_accepts_exact_generation(self):
        self.install()
        original = self.registry()["profiles"]["alice"]["active"]
        self.install(expected_generation=original, privacy="strict")
        self.assertNotEqual(self.registry()["profiles"]["alice"]["active"], original)
        self.assertEqual(self.profile()["privacy"], "strict")

    def test_compare_and_swap_does_not_reactivate_uninstalled_profile(self):
        self.install()
        original = self.registry()["profiles"]["alice"]["active"]
        ccg.uninstall(self.state, "alice")
        before = self.registry()
        with self.assertRaises(ccg.CCGatewayError):
            self.install(expected_generation=original, privacy="strict")
        self.assertEqual(self.registry(), before)
        self.assertFalse((self.bin / "ccg").exists())

    def test_automatic_generation_update_does_not_choose_an_unset_default(self):
        self.install()
        self.install("bob", key=KEY2)
        ccg.use(self.state, "bob")
        ccg.uninstall(self.state, "bob")
        self.assertIsNone(self.registry()["default"])
        original = self.registry()["profiles"]["alice"]["active"]
        self.install(expected_generation=original, privacy="strict")
        self.assertIsNone(self.registry()["default"])

    def test_multi_profile_does_not_switch_default_implicitly(self):
        self.install()
        result = self.install("bob", key=KEY2)
        self.assertEqual(result["default_profile"], "alice")
        self.assertFalse(result["is_default"])
        ccg.use(self.state, "bob")
        self.assertEqual(self.registry()["default"], "bob")
        self.assertEqual(ccg.profiles(self.state)["default_profile"], "bob")

    def test_accidental_rebind_rejected_before_key_transmission(self):
        self.install()
        other = GatewayServer()
        self.addCleanup(other.close)
        with self.assertRaises(ccg.CCGatewayError):
            self.install(url=other.url)
        self.assertEqual(other.requests, [])
        self.assertEqual(self.profile()["url"], self.server.url)

    def test_unauthorized_key_and_model_never_activate(self):
        for changes in ({"key": "cg_invalid"}, {"model": "other/model"}):
            with self.subTest(changes=changes), self.assertRaises((ccg.CCGatewayError, ClientError)):
                self.install(**changes)
        self.assertEqual(self.registry()["profiles"], {})
        self.assertFalse((self.bin / "ccg").exists())

    def test_wrong_target_launcher_is_preserved_without_probe(self):
        self.bin.mkdir()
        target = self.bin / "ccg"
        target.write_text("#!/bin/sh\n# user command\n")
        target.chmod(0o700)
        with self.assertRaises(ccg.CCGatewayError):
            self.install()
        self.assertIn("user command", target.read_text())
        self.assertEqual(self.server.requests, [])

    def test_tampered_own_launcher_is_not_overwritten_or_removed(self):
        self.install()
        target = self.bin / "ccg"
        target.write_text("#!/bin/sh\n# foreign edit\n")
        for operation in (lambda: self.install(), lambda: ccg.uninstall(self.state, "alice")):
            with self.assertRaises(ccg.CCGatewayError):
                operation()
        self.assertIn("foreign edit", target.read_text())

    def test_state_symlink_and_foreign_directory_are_rejected(self):
        foreign = self.base / "foreign"
        foreign.mkdir(mode=0o700)
        (foreign / "unrelated").write_text("keep")
        with self.assertRaises(ccg.CCGatewayError):
            ccg.install(foreign, "alice", self.server.url, KEY, MODEL, self.claude, bin_dir=self.bin)
        self.state.symlink_to(foreign, target_is_directory=True)
        with self.assertRaises(SetupError):
            self.install()
        self.assertEqual((foreign / "unrelated").read_text(), "keep")

    def test_profile_owner_and_settings_tampering_refused(self):
        self.install()
        profile, settings, _ = ccg._generation(self.state, self.registry(), "alice")
        write_json(settings, {"env": {"ANTHROPIC_BASE_URL": "https://other.example"}})
        with self.assertRaises(ccg.CCGatewayError):
            ccg.status(self.state, "alice")
        self.assertEqual(profile["key"], KEY)

    def test_key_rotation_keeps_previous_and_rollback_verifies_credential(self):
        self.install()
        first = self.registry()["profiles"]["alice"]["active"]
        ccg.update_key(self.state, "alice", KEY2)
        self.assertEqual(self.profile()["key"], KEY2)
        self.assertEqual(self.registry()["profiles"]["alice"]["previous"], first)
        result = ccg.rollback(self.state, "alice")
        self.assertEqual(result["status"], "rolled_back")
        self.assertEqual(self.profile()["key"], KEY)

    def test_revoked_previous_key_cannot_be_restored(self):
        self.install()
        ccg.update_key(self.state, "alice", KEY2)
        before = self.registry()["profiles"]["alice"]["active"]
        self.server.keys.remove(KEY)
        with self.assertRaises(ClientError):
            ccg.rollback(self.state, "alice")
        self.assertEqual(self.registry()["profiles"]["alice"]["active"], before)

    def test_failed_key_update_preserves_current_generation(self):
        self.install()
        before = (self.state / ccg.REGISTRY).read_bytes()
        with self.assertRaises(ClientError):
            ccg.update_key(self.state, "alice", "cg_wrong")
        self.assertEqual((self.state / ccg.REGISTRY).read_bytes(), before)

    def test_first_activation_crash_recovers_own_written_wrapper(self):
        original = ccg.write_json
        def interrupted(target, value):
            if Path(target).name == ccg.REGISTRY and value.get("profiles", {}).get("alice", {}).get("enabled"):
                raise OSError("simulated final commit failure")
            return original(target, value)
        with mock.patch.object(ccg, "write_json", side_effect=interrupted):
            with self.assertRaises(OSError):
                self.install()
        self.assertTrue((self.bin / "ccg").exists())
        self.assertIsNotNone(self.registry()["pending_launcher"])
        self.assertFalse(self.registry()["profiles"]["alice"]["enabled"])
        self.install()
        self.assertEqual(ccg.status(self.state)["status"], "ready")
        self.assertIsNone(self.registry()["pending_launcher"])

    def test_interrupted_rotation_keeps_old_active_then_resumes(self):
        self.install()
        before = self.registry()["profiles"]["alice"]["active"]
        original = ccg.write_json
        def interrupted(target, value):
            candidate = value.get("profiles", {}).get("alice", {}).get("active") if isinstance(value, dict) else None
            if Path(target).name == ccg.REGISTRY and candidate is not None and candidate != before:
                raise OSError("simulated rotation commit failure")
            return original(target, value)
        with mock.patch.object(ccg, "write_json", side_effect=interrupted):
            with self.assertRaises(OSError):
                self.install(key=KEY2)
        self.assertEqual(self.profile()["key"], KEY)
        self.install(key=KEY2)
        self.assertEqual(self.profile()["key"], KEY2)

    def test_incomplete_first_install_can_remove_its_owned_pending_launcher(self):
        original = ccg.write_json
        def interrupted(target, value):
            if Path(target).name == ccg.REGISTRY and value.get("profiles", {}).get("alice", {}).get("enabled"):
                raise OSError("simulated final commit failure")
            return original(target, value)
        with mock.patch.object(ccg, "write_json", side_effect=interrupted):
            with self.assertRaises(OSError):
                self.install()
        self.assertIsNone(self.registry()["launcher"])
        self.assertTrue((self.bin / "ccg").exists())
        result = ccg.uninstall(self.state, "alice")
        self.assertTrue(result["launcher_removed"])
        self.assertFalse((self.bin / "ccg").exists())
        self.assertTrue((self.state / "profiles/alice").is_dir())
        self.install()
        self.assertEqual(ccg.status(self.state)["status"], "ready")

    def test_persisted_source_upgrade_survives_interrupted_registry_commit(self):
        self.install()
        before = self.registry()["profiles"]["alice"]["active"]
        persistent = self.base / "stable application source"
        source = Path(ccg.__file__).resolve().parents[1]
        for relative in ("integrations/cc_gateway.py", "integrations/cc_privacy.py",
                         "clients/configure_client.py", "provisioning/common.py"):
            target = persistent / relative
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source / relative, target)
        original = ccg.write_json
        def interrupted(target, value):
            candidate = value.get("profiles", {}).get("alice", {}).get("active") if isinstance(value, dict) else None
            if Path(target).name == ccg.REGISTRY and candidate is not None and candidate != before:
                raise OSError("simulated source upgrade commit failure")
            return original(target, value)
        with mock.patch.object(ccg, "write_json", side_effect=interrupted):
            with self.assertRaises(OSError):
                self.install(toolkit_directory=persistent, key=KEY2)
        self.assertIn(str(persistent), (self.bin / "ccg").read_text())
        self.assertEqual(self.invoke("--version").returncode, 0)
        self.assertEqual(json.loads(self.capture.read_text())["env"]["ANTHROPIC_AUTH_TOKEN"], KEY)
        self.install(toolkit_directory=persistent, key=KEY2)
        self.assertIsNone(self.registry()["pending_launcher"])
        self.assertEqual(self.invoke("--version").returncode, 0)
        self.assertEqual(json.loads(self.capture.read_text())["env"]["ANTHROPIC_AUTH_TOKEN"], KEY2)

    def test_status_authenticates_and_offline_never_claims_ready(self):
        self.install()
        result = ccg.status(self.state)
        self.assertEqual(result["status"], "ready")
        self.assertTrue(result["gateway_authenticated"])
        self.assertFalse(result["inference_tested"])
        self.server.keys.clear()
        with self.assertRaises(ClientError):
            ccg.status(self.state)
        result = ccg.status(self.state, probe=False)
        self.assertEqual(result["status"], "configured")
        self.assertFalse(result["gateway_authenticated"])

    def test_redirect_never_leaks_key_to_second_origin(self):
        other = GatewayServer()
        self.addCleanup(other.close)
        self.server.response = (302, b"", {"Location": other.url + "/v1/models"})
        with self.assertRaises(ClientError):
            self.install()
        self.assertEqual(other.requests, [])

    def test_real_launcher_preserves_args_cwd_and_limits_key_to_process(self):
        self.install()
        prompt = "a prompt with spaces\nand 中文 $() `literal`"
        result = self.invoke("--print", prompt, "--resume", "session-id")
        self.assertEqual(result.returncode, 0, result.stderr)
        captured = json.loads(self.capture.read_text())
        self.assertEqual(captured["argv"][-4:], ["--print", prompt, "--resume", "session-id"])
        self.assertEqual(captured["argv"][1:3], ["--setting-sources", "user"])
        self.assertEqual(captured["cwd"], str(self.base))
        self.assertNotIn(KEY, " ".join(captured["argv"]))
        self.assertEqual(captured["env"]["ANTHROPIC_AUTH_TOKEN"], KEY)
        self.assertEqual(captured["env"]["ANTHROPIC_BASE_URL"], self.server.url)
        self.assertEqual(captured["env"]["CUSTOM_PRESERVED"], "keep")
        self.assertNotIn(KEY, result.stdout + result.stderr)

    def test_runtime_clears_other_auth_and_tls_bypasses_preserves_custom_ca(self):
        self.install()
        result = self.invoke("--version", ANTHROPIC_API_KEY="other-key", CLAUDE_CODE_OAUTH_TOKEN="oauth",
            CLAUDE_CODE_USE_BEDROCK="1", NODE_TLS_REJECT_UNAUTHORIZED="0", NODE_OPTIONS="--insecure-http-parser",
            BUN_OPTIONS="--bad", GIT_SSL_NO_VERIFY="true", NODE_EXTRA_CA_CERTS="/custom/trusted-ca.pem")
        self.assertEqual(result.returncode, 0, result.stderr)
        env = json.loads(self.capture.read_text())["env"]
        for name in ("ANTHROPIC_API_KEY", "CLAUDE_CODE_OAUTH_TOKEN", "CLAUDE_CODE_USE_BEDROCK", "NODE_OPTIONS", "BUN_OPTIONS", "GIT_SSL_NO_VERIFY"):
            self.assertNotIn(name, env)
        self.assertEqual(env["NODE_TLS_REJECT_UNAUTHORIZED"], "1")
        self.assertEqual(env["NODE_EXTRA_CA_CERTS"], "/custom/trusted-ca.pem")

    def test_privacy_modes_and_managed_cli_are_process_local(self):
        for mode, managed in (("minimal", False), ("strict", False), ("off", False), ("off", True)):
            with self.subTest(mode=mode, managed=managed):
                self.install(privacy=mode, managed_cli=managed)
                result = self.invoke("--version")
                self.assertEqual(result.returncode, 0, result.stderr)
                env = json.loads(self.capture.read_text())["env"]
                if mode == "off":
                    self.assertNotIn("DISABLE_TELEMETRY", env)
                    self.assertNotIn("CLAUDE_CODE_ATTRIBUTION_HEADER", env)
                else:
                    self.assertEqual(env["DISABLE_TELEMETRY"], "1")
                    self.assertEqual(env["CLAUDE_CODE_ATTRIBUTION_HEADER"], "0")
                self.assertEqual(env.get("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC"), "1" if mode == "strict" else None)
                self.assertEqual(env.get("DISABLE_AUTOUPDATER"), "1" if managed else None)
        self.assertNotIn("ANTHROPIC_AUTH_TOKEN", os.environ)

    def test_explicit_profile_switch_uses_only_that_profile_key(self):
        self.install()
        self.install("bob", key=KEY2)
        result = self.invoke("--ccg-profile", "bob", "--version")
        self.assertEqual(result.returncode, 0, result.stderr)
        captured = json.loads(self.capture.read_text())
        self.assertEqual(captured["env"]["ANTHROPIC_AUTH_TOKEN"], KEY2)
        self.assertEqual(self.registry()["default"], "alice")
        self.assertIn("/bob/claude", captured["env"]["CLAUDE_CONFIG_DIR"])

    def test_configuration_override_arguments_refused_without_starting_claude(self):
        self.install()
        for arguments in (("--settings", "other.json"), ("--model=other/model",), ("--setting-sources", "project"), ("-m", "other"), ("-mother",)):
            with self.subTest(arguments=arguments):
                result = self.invoke(*arguments)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(self.capture.exists())

    def test_cli_exit_code_is_preserved(self):
        self.install()
        result = self.invoke("--version", CCG_EXIT="23")
        self.assertEqual(result.returncode, 23)

    def test_exact_version_works_without_network_but_normal_run_requires_auth(self):
        self.install()
        self.server.keys.clear()
        self.assertEqual(self.invoke("--version").returncode, 0)
        self.capture.unlink()
        self.assertNotEqual(self.invoke("--print", "hello").returncode, 0)
        self.assertFalse(self.capture.exists())

    def test_local_policy_conflict_is_preserved_and_refused(self):
        self.install()
        config = self.state / "profiles/alice/claude/settings.json"
        write_json(config, {"permissions": {"deny": ["Read(.env)"]}, "env": {"ANTHROPIC_BASE_URL": "https://other.example"}})
        before = config.read_bytes()
        result = self.invoke("--version")
        self.assertNotEqual(result.returncode, 0)
        with self.assertRaises(ccg.CCGatewayError):
            ccg.status(self.state)
        self.assertEqual(config.read_bytes(), before)
        self.assertFalse(self.capture.exists())

    def test_policy_conflict_prevents_activation_selection_and_rollback(self):
        self.install()
        self.install("bob", key=KEY2)
        ccg.update_key(self.state, "bob", KEY)
        config = self.state / "profiles/bob/claude/settings.json"
        write_json(config, {"forceLoginMethod": "claudeai"})
        before = (self.state / ccg.REGISTRY).read_bytes()
        probes = len(self.server.requests)
        operations = (lambda: self.install("bob", key=KEY2),
                      lambda: ccg.use(self.state, "bob"),
                      lambda: ccg.rollback(self.state, "bob"))
        for operation in operations:
            with self.assertRaises(ccg.CCGatewayError):
                operation()
            self.assertEqual((self.state / ccg.REGISTRY).read_bytes(), before)
            self.assertEqual(len(self.server.requests), probes)
        self.assertEqual(self.registry()["default"], "alice")

    def test_policy_cannot_reinject_tls_bypass_or_host_provider(self):
        self.install()
        config = self.state / "profiles/alice/claude/settings.json"
        for values in ({"GIT_SSL_NO_VERIFY": "true"}, {"PYTHONHTTPSVERIFY": "0"},
                       {"CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST": "1"}):
            with self.subTest(values=values):
                write_json(config, {"env": values})
                with self.assertRaises(ccg.CCGatewayError):
                    ccg.status(self.state, probe=False)
                self.assertNotEqual(self.invoke("--version").returncode, 0)
                self.assertFalse(self.capture.exists())

    def test_non_connection_policy_is_preserved(self):
        self.install()
        config = self.state / "profiles/alice/claude/settings.json"
        write_json(config, {"permissions": {"deny": ["Read(.env)"]}})
        before = config.read_bytes()
        self.assertEqual(self.invoke("--version").returncode, 0)
        self.assertEqual(config.read_bytes(), before)

    def test_binary_path_change_requires_explicit_selection(self):
        self.install()
        other = self.base / "second-cli"
        shutil.copyfile(self.claude, other)
        other.chmod(0o700)
        with self.assertRaises(ccg.CCGatewayError):
            self.install(claude_binary=other)
        self.install(claude_binary=other, replace_binary=True)
        self.assertEqual(self.profile()["binary"], str(other))

    def test_existing_official_style_symlink_can_update_target(self):
        link = self.base / "claude-link"
        link.symlink_to(self.claude)
        self.install(claude_binary=link)
        other = self.base / "claude-new-version"
        shutil.copyfile(self.claude, other)
        other.chmod(0o700)
        link.unlink()
        link.symlink_to(other)
        self.assertEqual(self.invoke("--version").returncode, 0)
        self.assertEqual(self.profile()["binary"], str(link))

    def test_group_writable_binary_is_refused(self):
        self.claude.chmod(0o770)
        with self.assertRaises(ccg.CCGatewayError):
            self.install()
        self.assertEqual(self.server.requests, [])

    def test_uninstall_retains_sessions_and_does_not_revoke_server_key(self):
        self.install()
        session = self.state / "profiles/alice/claude/session.txt"
        session.write_text("user conversation")
        result = ccg.uninstall(self.state, "alice")
        self.assertFalse((self.bin / "ccg").exists())
        self.assertEqual(session.read_text(), "user conversation")
        self.assertFalse(result["server_key_revoked"])
        self.assertFalse(self.registry()["profiles"]["alice"]["enabled"])
        self.install()
        self.assertEqual(ccg.status(self.state)["status"], "ready")

    def test_uninstall_one_profile_preserves_other_profile_and_command(self):
        self.install()
        self.install("bob", key=KEY2)
        result = ccg.uninstall(self.state, "alice")
        self.assertFalse(result["launcher_removed"])
        self.assertTrue((self.bin / "ccg").exists())
        self.assertIsNone(self.registry()["default"])
        self.assertEqual(ccg.status(self.state, "bob")["status"], "ready")

    def test_status_and_help_output_do_not_contain_credentials(self):
        self.install()
        for args in (("status",), ("profiles",), ("--help",)):
            result = self.invoke(*args)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotIn(KEY, result.stdout + result.stderr)

    def test_private_key_inputs_refuse_world_readable_or_fifo(self):
        key = self.base / "key.txt"
        key.write_text(KEY)
        key.chmod(0o644)
        with self.assertRaises(SetupError):
            ccg._read_key(key)
        key.unlink()
        os.mkfifo(key, 0o600)
        with self.assertRaises(SetupError):
            ccg._read_key(key)

    def test_public_http_url_is_refused(self):
        with self.assertRaises(ClientError):
            self.install(url="http://public.example.com")
        self.assertEqual(self.server.requests, [])

    @unittest.skipUnless(shutil.which("openssl"), "requires openssl for a real untrusted local TLS server")
    def test_real_tls_certificate_failure_is_not_bypassed_by_environment(self):
        cert, key = self.base / "cert.pem", self.base / "server.key"
        result = subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
            "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
            "-keyout", str(key), "-out", str(cert)], capture_output=True)
        self.assertEqual(result.returncode, 0)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert, key)
        server = GatewayServer(tls=context)
        self.addCleanup(server.close)
        with mock.patch.dict(os.environ, {"NODE_TLS_REJECT_UNAUTHORIZED": "0", "PYTHONHTTPSVERIFY": "0"}):
            with self.assertRaises(ClientError):
                self.install(url=server.url)
        self.assertEqual(server.requests, [])
        self.assertFalse((self.bin / "ccg").exists())

    def test_root_is_refused_before_writes_or_network(self):
        with mock.patch.object(ccg.os, "geteuid", return_value=0):
            with self.assertRaises(ccg.CCGatewayError):
                self.install()
        self.assertFalse(self.state.exists())
        self.assertEqual(self.server.requests, [])

    def test_main_errors_hide_remote_body_and_key(self):
        self.install()
        self.server.response = (500, ("remote-secret " + KEY).encode(), {})
        output, error = io.StringIO(), io.StringIO()
        with redirect_stdout(output), redirect_stderr(error):
            status = ccg.main(["--state-dir", str(self.state), "status", "alice"])
        self.assertEqual(status, 1)
        self.assertNotIn(KEY, output.getvalue() + error.getvalue())
        self.assertNotIn("remote-secret", output.getvalue() + error.getvalue())


if __name__ == "__main__":
    unittest.main()
