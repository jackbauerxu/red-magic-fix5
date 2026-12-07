"""Local first-install input contracts; no VM, browser, or provider requests."""
import argparse
import contextlib
import io
import json
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

from provisioning import setup_wizard as wizard
from provisioning.common import ActionRequired, SetupError, read_private, write_json, write_private


CF_TOKEN = "cfut_private-test-cloudflare-token-123456"
API_KEY = "sk-ant-api03-" + "private-test-upstream-" * 3
NEXT_KEY = "sk-ant-api03-" + "replacement-upstream-" * 3
YAML = "proxies:\n  - {name: Office, type: socks5, server: 192.0.2.10, port: 443}\n"


class Inputs:
    def __init__(self, answers=(), secrets=()):
        self.answers = list(answers)
        self.secrets = list(secrets)
        self.prompts = []

    def ask(self, prompt, default=None, **_):
        self.prompts.append(prompt)
        if not self.answers:
            raise AssertionError("Unexpected additional wizard prompt")
        value = self.answers.pop(0)
        if isinstance(value, BaseException):
            raise value
        return value or default or ""

    def credential(self, file, label, **_):
        if file:
            return read_private(file).decode("ascii").strip()
        if not self.secrets:
            raise AssertionError("Unexpected credential request")
        value = self.secrets.pop(0)
        if isinstance(value, BaseException):
            raise value
        return value


def args(**values):
    fields = dict(no_prompt=False, domain=None, cloudflare=None, zone_id=None,
                  cloudflare_api_token_file=None, tunnel_token_file=None,
                  anthropic_api_key_file=None, proxy_file=None, user="alice")
    fields.update(values)
    return argparse.Namespace(**fields)


class DomainTests(unittest.TestCase):
    def test_pasted_https_and_root_default(self):
        self.assertEqual(wizard.normalize_domain(" HTTPS://Makerworks.dev/ ", mode="root"), "api.makerworks.dev")
        self.assertEqual(wizard.normalize_domain("https://gateway.makerworks.dev/"), "gateway.makerworks.dev")
        self.assertEqual(wizard.normalize_domain("makerworks.dev/", mode="root"), "api.makerworks.dev")

    def test_rejects_examples_nonpublic_names_and_url_extras(self):
        for value in ("example.com", "api.example.org", "yourdomain.com", "sample.test", "sample.invalid",
                      "localhost", "127.0.0.1", "a.local", "https://real.dev/path", "real.dev?",
                      "real.dev#fragment", "https://name:secret@real.dev", "https://real.dev:443/",
                      "http://real.dev", "ftp://real.dev", "real.dev.", "https://real.dev//",
                      "real.dev-",
                      "real.dev suffix", "https://real.dev/\npath", "", "https://real.dev\\attacker.dev"):
            with self.subTest(value=value), self.assertRaises(SetupError):
                wizard.normalize_domain(value)


class WizardTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.state = self.root / "install"
        self.output = io.StringIO()
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        stack.enter_context(contextlib.redirect_stdout(self.output))
        stack.enter_context(mock.patch.object(wizard.sys.stdin, "isatty", return_value=True))
        self.browser = stack.enter_context(mock.patch.object(wizard.webbrowser, "open", return_value=True))
        self.proxy = stack.enter_context(mock.patch.object(wizard.setup_inputs, "collect_proxy", side_effect=self.collect_proxy))

    def collect_proxy(self, destination, *, ask, no_prompt, supplied_path=None):
        write_private(destination, read_private(supplied_path) if supplied_path else YAML)
        return destination

    def finish(self, *, final="start"):
        inputs = Inputs(["1", "makerworks.dev", "1", "1", "1", final], [CF_TOKEN, API_KEY])
        result = wizard.prepare(args(), self.state, inputs)
        self.assertEqual(inputs.answers, [])
        self.assertEqual(inputs.secrets, [])
        return result

    def draft(self):
        return json.loads((self.state / "setup" / "draft.json").read_text())

    def test_collects_four_inputs_privately_and_retains_original_arguments(self):
        initial = args()
        result = wizard.prepare(initial, self.state,
            Inputs(["1", "makerworks.dev", "1", "1", "1", "start"], [CF_TOKEN, API_KEY]))
        self.assertIsNone(initial.domain)
        self.assertIsNone(initial.anthropic_api_key_file)
        self.assertEqual(result.domain, "api.makerworks.dev")
        self.assertEqual(result.cloudflare, "api")
        self.assertEqual(result.user, "alice")
        self.assertTrue(all(self.draft()["complete"].values()))
        self.assertEqual(self.draft()["status"], "pending_guest_validation")
        self.assertEqual(read_private(result.anthropic_api_key_file).decode().strip(), API_KEY)
        for field in ("cloudflare_api_token_file", "anthropic_api_key_file", "proxy_file"):
            self.assertEqual(stat.S_IMODE(getattr(result, field).stat().st_mode), 0o600)
        for target in (self.state, self.state / "setup", self.state / "setup" / "secrets"):
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o700)
        visible = self.output.getvalue() + json.dumps(self.draft())
        for private in (CF_TOKEN, API_KEY, YAML):
            self.assertNotIn(private, visible)
        self.assertIn("待连接验证", visible)
        self.browser.assert_not_called()
        self.assertFalse((self.state / "installer.json").exists())

    def test_resume_reuses_only_completed_private_inputs(self):
        first = self.finish()
        self.proxy.reset_mock()
        resumed = wizard.prepare(args(), self.state, Inputs(["start"]))
        self.assertEqual(vars(resumed), vars(first))
        self.proxy.assert_not_called()

    def test_quit_preserves_completed_steps_and_does_not_install(self):
        with self.assertRaises(ActionRequired):
            wizard.prepare(args(), self.state,
                Inputs(["1", "makerworks.dev", "1", "1", "0"], [CF_TOKEN]))
        self.assertEqual(self.draft()["complete"], dict(domain=True, cloudflare=True, anthropic=False, proxy=False))
        self.assertFalse((self.state / "installer.json").exists())
        resumed = wizard.prepare(args(), self.state, Inputs(["1", "start"], [API_KEY]))
        self.assertEqual(resumed.domain, "api.makerworks.dev")

    def test_eof_or_interrupt_preserves_domain(self):
        for exception in (EOFError(), KeyboardInterrupt()):
            state = self.root / type(exception).__name__
            with self.subTest(exception=type(exception).__name__), self.assertRaises(ActionRequired):
                wizard.prepare(args(), state, Inputs(["1", "makerworks.dev", exception]))
            data = json.loads((state / "setup" / "draft.json").read_text())
            self.assertEqual(data["domain"], "api.makerworks.dev")
            self.assertFalse(data["complete"]["cloudflare"])

    def test_invalid_domain_and_secret_retry_locally(self):
        invalid_key = "sk-ant-oat-private-login-token-that-is-not-api"
        result = wizard.prepare(args(), self.state,
            Inputs(["1", "example.com", "2", "https://gateway.makerworks.dev/", "1", "1", "1", "1", "start"],
                   [CF_TOKEN, invalid_key, API_KEY]))
        self.assertEqual(result.domain, "gateway.makerworks.dev")
        self.assertEqual(read_private(result.anthropic_api_key_file).decode().strip(), API_KEY)
        self.assertNotIn(invalid_key, self.output.getvalue())

    def test_final_summary_can_edit_domain(self):
        result = wizard.prepare(args(), self.state,
            Inputs(["1", "makerworks.dev", "1", "1", "1", "1", "2", "gateway.makerworks.dev", "start"],
                   [CF_TOKEN, API_KEY]))
        self.assertEqual(result.domain, "gateway.makerworks.dev")
        self.assertEqual(self.draft()["domain"], result.domain)

    def test_cancelled_key_edit_keeps_last_valid_secret(self):
        self.finish()
        before = read_private(self.state / "setup" / "secrets" / "anthropic-api-key")
        with self.assertRaises(ActionRequired):
            wizard.prepare(args(), self.state, Inputs(["3", "1", "0"], ["bad-key"]))
        self.assertEqual(read_private(self.state / "setup" / "secrets" / "anthropic-api-key"), before)

    def test_fixed_official_browser_pages_open_only_when_selected(self):
        wizard.prepare(args(), self.state,
            Inputs(["3", "1", "makerworks.dev", "1", "3", "1", "3", "1", "start"], [CF_TOKEN, API_KEY]))
        self.assertEqual(self.browser.call_args_list,
                         [mock.call(wizard.CF_DOMAIN_HELP_URL), mock.call(wizard.CF_TOKENS_URL),
                          mock.call(wizard.ANTHROPIC_KEYS_URL)])

    def test_explicit_arguments_are_copied_and_respected(self):
        cf = self.root / "cf-token"
        api = self.root / "upstream-token"
        proxy = self.root / "input.yaml"
        for target, content in ((cf, CF_TOKEN), (api, API_KEY), (proxy, YAML)):
            write_private(target, content)
        # Selected credential file may be broadly readable; only the new private
        # copy belongs to the installer. The source must never be chmodded.
        cf.chmod(0o644)
        original = args(domain="https://fixed.makerworks.dev/", cloudflare="api", zone_id="a" * 32,
                        cloudflare_api_token_file=cf, anthropic_api_key_file=api, proxy_file=proxy)
        result = wizard.prepare(original, self.state, Inputs(["start"]))
        self.assertEqual(result.domain, "fixed.makerworks.dev")
        self.assertEqual(original.domain, "https://fixed.makerworks.dev/")
        self.assertEqual(result.zone_id, "a" * 32)
        self.assertEqual(original.cloudflare_api_token_file, cf)
        self.assertNotEqual(result.cloudflare_api_token_file, cf)
        self.assertEqual(stat.S_IMODE(cf.stat().st_mode), 0o644)
        self.assertEqual(stat.S_IMODE(result.cloudflare_api_token_file.stat().st_mode), 0o600)

    def test_existing_tunnel_mode_is_explicit_and_does_not_claim_dns_setup(self):
        result = wizard.prepare(args(), self.state,
            Inputs(["2", "gateway.makerworks.dev", "2", "3", "1", "1", "start"], [CF_TOKEN, API_KEY]))
        self.assertEqual(result.cloudflare, "token")
        self.assertIsNone(result.cloudflare_api_token_file)
        self.assertIsNotNone(result.tunnel_token_file)
        self.assertIn("不会自动创建 Tunnel 或 DNS", self.output.getvalue())
        self.browser.assert_called_once_with(wizard.CF_TUNNEL_HELP_URL)

    def test_failed_import_never_deletes_an_unsafe_staging_file(self):
        self.finish()
        pending = self.state / "setup" / "secrets" / ".import-anthropic-api-key"
        pending.write_text("unattributed existing data")
        pending.chmod(0o644)
        selected = self.root / "replacement-key"
        write_private(selected, NEXT_KEY)
        collector = wizard._Wizard(args(), self.state, Inputs())
        target = self.state / "setup" / "secrets" / "anthropic-api-key"
        original = read_private(target)
        with self.assertRaises(SetupError):
            collector.import_secret(selected, target, "anthropic")
        self.assertEqual(pending.read_text(), "unattributed existing data")
        self.assertEqual(read_private(target), original)

    def test_existing_installation_is_not_modified(self):
        self.finish()
        journal = self.state / "installer.json"
        write_json(journal, {"sentinel": "unchanged"})
        old = (self.state / "setup" / "draft.json").read_bytes()
        with self.assertRaises(ActionRequired):
            wizard.prepare(args(), self.state, Inputs())
        self.assertEqual((self.state / "setup" / "draft.json").read_bytes(), old)
        self.assertEqual(json.loads(journal.read_text()), {"sentinel": "unchanged"})

    def test_no_prompt_and_non_tty_are_side_effect_free(self):
        original = args(no_prompt=True)
        self.assertEqual(vars(wizard.prepare(original, self.state, Inputs())), vars(original))
        with mock.patch.object(wizard.sys.stdin, "isatty", return_value=False):
            self.assertEqual(vars(wizard.prepare(args(), self.state, Inputs())), vars(args()))
        self.assertFalse(self.state.exists())

    def test_restore_only_adds_missing_files_and_never_rewrites_plan_or_draft(self):
        self.finish()
        original = args(domain="fixed.other-domain.dev", user="bob", cloudflare="api", zone_id="b" * 32)
        before = (self.state / "setup" / "draft.json").read_bytes()
        result = wizard.restore(original, self.state)
        for field in ("domain", "cloudflare", "user", "zone_id"):
            self.assertEqual(getattr(result, field), getattr(original, field))
        self.assertIsNone(original.anthropic_api_key_file)
        self.assertIsNotNone(result.anthropic_api_key_file)
        self.assertEqual((self.state / "setup" / "draft.json").read_bytes(), before)

    def test_restore_does_not_mix_cloudflare_modes(self):
        self.finish()
        selected = self.root / "other-tunnel-token"
        result = wizard.restore(args(tunnel_token_file=selected), self.state)
        self.assertIsNone(result.cloudflare_api_token_file)
        self.assertEqual(result.tunnel_token_file, selected)

    def test_selected_restore_does_not_open_unrequested_secrets(self):
        self.finish()
        for name in ("cloudflare-api-token", "anthropic-api-key"):
            target = self.state / "setup" / "secrets" / name
            target.unlink()
            target.symlink_to(self.root / "forbidden-other-secret")
        restored = wizard.restore(args(), self.state, fields={"proxy_file"})
        self.assertIsNotNone(restored.proxy_file)
        self.assertIsNone(restored.anthropic_api_key_file)
        self.assertIsNone(restored.cloudflare_api_token_file)
        with mock.patch.object(wizard, "_load", side_effect=AssertionError("No draft read allowed")):
            self.assertEqual(vars(wizard.restore(args(), self.state, fields=set())), vars(args()))

    def test_foreign_draft_unknown_paths_or_wrong_permissions_are_rejected(self):
        self.finish()
        original = self.draft()
        for modification in ({"installation": "/another-installation"}, {"key_path": "/foreign-secret"},
                             {"cloudflare": []}, {"schema": True}):
            with self.subTest(modification=modification):
                changed = dict(original, **modification)
                write_json(self.state / "setup" / "draft.json", changed)
                with self.assertRaises(SetupError):
                    wizard.restore(args(), self.state)
        write_json(self.state / "setup" / "draft.json", original)
        (self.state / "setup" / "secrets").chmod(0o755)
        with self.assertRaises(SetupError):
            wizard.restore(args(), self.state)

    def test_secret_symlink_is_never_restored(self):
        self.finish()
        target = self.state / "setup" / "secrets" / "anthropic-api-key"
        target.unlink()
        target.symlink_to(self.root / "other-secret")
        with self.assertRaises(SetupError):
            wizard.restore(args(), self.state)

    def test_repair_requires_absent_guest_contract_and_never_changes_journal(self):
        previous = self.finish()
        journal = self.state / "installer.json"
        write_json(journal, {"sentinel": "unchanged"})
        with self.assertRaises(ActionRequired):
            wizard.repair(previous, self.state, Inputs(), step=3)
        replacement = wizard.repair(previous, self.state, Inputs(["1"], [NEXT_KEY]),
                                    step=3, allow_existing_empty=True)
        self.assertEqual(read_private(replacement.anthropic_api_key_file).decode().strip(), NEXT_KEY)
        self.assertEqual(replacement.domain, previous.domain)
        self.assertEqual(json.loads(journal.read_text()), {"sentinel": "unchanged"})

    def test_repair_domain_returns_new_plan_input_only(self):
        previous = self.finish()
        updated = wizard.repair(previous, self.state, Inputs(["2", "new.makerworks.dev"]), step=1)
        self.assertEqual(updated.domain, "new.makerworks.dev")
        self.assertEqual(previous.domain, "api.makerworks.dev")

    def test_existing_gateway_credential_repair_preserves_mode_plan_and_other_arguments(self):
        previous = self.finish()
        journal = self.state / "installer.json"
        write_json(journal, {"schema": 1, "role": "local-server", "identity": str(self.state),
                             "plan": {"domain": previous.domain, "cloudflare": "api", "user": "alice"}})
        before = journal.read_bytes()
        updated = wizard.repair_credentials(previous, self.state, Inputs(["1"], [CF_TOKEN + "replacement"]), step=2)
        self.assertEqual(vars(updated), vars(previous))
        self.assertEqual(read_private(updated.cloudflare_api_token_file).decode().strip(), CF_TOKEN + "replacement")
        self.assertEqual(journal.read_bytes(), before)
        self.assertIsNone(updated.tunnel_token_file)
        with self.assertRaises(SetupError):
            wizard.repair_credentials(args(domain=previous.domain, cloudflare="token"), self.state, Inputs(), step=2)
        with self.assertRaises(SetupError):
            wizard.repair_credentials(args(domain="different.makerworks.dev", cloudflare="api"), self.state, Inputs(), step=3)
        with self.assertRaises(SetupError):
            wizard.repair_credentials(previous, self.state, Inputs(), step=1)
        self.assertEqual(journal.read_bytes(), before)

    def test_credential_repair_replaces_corrupt_old_content_without_validating_it(self):
        previous = self.finish()
        journal = self.state / "installer.json"
        write_json(journal, {"schema": 1, "role": "local-server", "identity": str(self.state),
                             "plan": {"domain": previous.domain, "cloudflare": "api"}})
        write_private(previous.anthropic_api_key_file, b"\xff\x00old damaged contents")
        updated = wizard.repair_credentials(args(domain=previous.domain, cloudflare="api"),
                    self.state, Inputs(["1"], [NEXT_KEY]), step=3)
        self.assertEqual(read_private(updated.anthropic_api_key_file).decode().strip(), NEXT_KEY)
        self.assertIsNone(updated.cloudflare_api_token_file)

    def test_legacy_gateway_credential_repair_initializes_private_draft_from_existing_plan(self):
        self.state.mkdir(mode=0o700)
        journal = self.state / "installer.json"
        document = {"schema": 1, "role": "local-server", "identity": str(self.state),
                    "plan": {"domain": "api.example.com", "cloudflare": "token"}}
        write_json(journal, document)
        original = args(domain="api.example.com", cloudflare="token", user="old-user")
        updated = wizard.repair_credentials(original, self.state, Inputs(["1"], [NEXT_KEY]), step=3)
        self.assertEqual(updated.domain, original.domain)
        self.assertEqual(updated.cloudflare, "token")
        self.assertEqual(updated.user, "old-user")
        self.assertEqual(read_private(updated.anthropic_api_key_file).decode().strip(), NEXT_KEY)
        self.assertEqual(self.draft()["domain"], original.domain)
        self.assertEqual(self.draft()["cloudflare"], "token")
        self.assertEqual(json.loads(journal.read_text()), document)
        self.assertEqual(wizard.restore(original, self.state).anthropic_api_key_file, updated.anthropic_api_key_file)


if __name__ == "__main__":
    unittest.main()
