"""Offline client wizard identity, exact password and resume regression tests."""
import hashlib
import json
from pathlib import Path
import stat
import tempfile
import unittest
from unittest import mock

import oneclick
from provisioning import cage_setup
from provisioning.common import ActionRequired, Journal, SetupError, read_private, write_private


PASSWORD = "  local vault password  "
UNICODE_PASSWORD = "  合法密码完整保留空格  "
READY = {"status": "ready", "gateway_configured": False}


class ClientFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.state = self.root / "installer"
        self.config = self.root / "profile/config.json"
        self.binding = self.root / "binding"
        self.args = oneclick.parser().parse_args([
            "client", "--no-prompt", "--cage-config", str(self.config),
            "--binding-state-dir", str(self.binding),
        ])
        self.connection = {"name": "alice", "url": "https://api.example.com",
                           "model": "anthropic/claude-example", "key": "test-key-not-for-logs"}
        self.application = {"binary": str(self.root / "cage")}

    def tearDown(self):
        self.temp.cleanup()

    def journal(self, *, new=True, completed=False):
        if not new:
            self.config.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            self.config.write_text("{}")
            self.config.chmod(0o600)
        plan = oneclick.client_plan(self.args, self.connection, self.state)
        journal = Journal(self.state, "client", self.connection["name"], plan)
        if completed:
            journal.data["client_was_completed"] = True
            journal.save()
        return journal

    def secret(self, name, content):
        target = self.root / name
        target.write_bytes(content.encode("utf-8") if isinstance(content, str) else content)
        target.chmod(0o600)
        return target

    def vault_file(self, journal):
        return journal.directory / "secrets/cage-vault-password"

    def proxy_file(self):
        return self.secret("nodes.yaml", "proxies: [{name: Office, type: socks5, server: proxy.example, port: 443}]\n")

    def prepare(self, journal, account=None, proxy=None, result=None):
        account = account or {"username": journal.plan["vault_username"], "password": PASSWORD}
        with mock.patch.object(cage_setup, "prepare_profile", return_value=READY if result is None else result) as prepare:
            value = oneclick.prepare_client_profile(journal, self.application, account, proxy, self.args)
        return value, prepare


class ClientIdentityTests(ClientFixture):
    def test_official_style_executable_symlink_is_resolved_without_relaxing_profile_paths(self):
        binary = self.root / "cage-real"
        binary.write_text("#!/bin/sh\nexit 0\n")
        binary.chmod(0o700)
        alias = self.root / "claude-cage"
        alias.symlink_to(binary)
        self.args.cage_bin = str(alias)
        journal = self.journal()
        self.assertEqual(journal.plan["requested_binary"], str(binary))
        self.assertEqual(oneclick.client_plan(self.args, self.connection, self.state)["requested_binary"], str(binary))
        self.config.parent.mkdir(mode=0o700, parents=True)
        profile_alias = self.root / "profile-alias"
        profile_alias.symlink_to(self.config.parent, target_is_directory=True)
        self.args.cage_config = str(profile_alias / "config.json")
        with self.assertRaises(SetupError):
            oneclick.client_plan(self.args, self.connection, self.state)

    def test_new_vault_name_is_stable_short_and_macos_compatible(self):
        self.connection["name"] = "a" * 32
        journal = self.journal()
        expected = "cgk_" + hashlib.sha256(self.connection["name"].encode()).hexdigest()[:20]
        self.assertEqual(journal.plan["vault_username"], expected)
        self.assertRegex(expected, r"^[a-z][a-z0-9_]{0,30}$")
        self.assertEqual(oneclick.client_plan(self.args, self.connection, self.state)["vault_username"], expected)
        self.assertEqual(json.loads(journal.file.read_text())["plan"]["vault_username"], expected)

    def test_existing_saved_vault_name_is_preserved(self):
        journal = self.journal(new=False)
        journal.plan["vault_username"] = "existing_vault_name"
        journal.save()
        self.args.cage_password_file = self.secret("password", PASSWORD)
        account, _, _ = oneclick.client_inputs(self.args, journal)
        self.assertEqual(account["username"], "existing_vault_name")
        self.assertEqual(journal.plan["vault_username"], "existing_vault_name")

    def test_older_plan_gains_only_deterministic_creation_name(self):
        journal = self.journal(new=False)
        del journal.plan["vault_username"]
        journal.save()
        before = self.config.read_bytes()
        self.args.cage_password_file = self.secret("password", PASSWORD)
        account, _, _ = oneclick.client_inputs(self.args, journal)
        self.assertEqual(account["username"], "cgk_" + hashlib.sha256(b"alice").hexdigest()[:20])
        self.assertEqual(self.config.read_bytes(), before)
        self.assertEqual(json.loads(journal.file.read_text())["plan"]["vault_username"], account["username"])


class VaultPasswordTests(ClientFixture):
    def test_new_linux_password_file_preserves_unicode_spaces_and_newline_exactly(self):
        journal = self.journal()
        password = UNICODE_PASSWORD + "\n"
        self.args.cage_password_file = self.secret("password", password)
        self.args.proxy_file = self.proxy_file()
        with mock.patch.object(oneclick.platform, "system", return_value="Linux"):
            account, _, filename = oneclick.client_inputs(self.args, journal)
        self.assertEqual(account["password"], password)
        self.assertEqual(Path(filename).read_bytes(), password.encode("utf-8"))
        self.assertEqual(stat.S_IMODE(Path(filename).stat().st_mode), 0o600)
        self.assertNotIn(password, journal.file.read_text())

    def test_saved_unicode_password_is_read_without_stripping(self):
        journal = self.journal(new=False)
        password = "\t" + UNICODE_PASSWORD + "\n"
        write_private(self.vault_file(journal), password)
        account, _, _ = oneclick.client_inputs(self.args, journal)
        self.assertEqual(account["password"], password)

    def test_hidden_input_preserves_spaces_and_is_not_saved_before_verification(self):
        journal = self.journal(new=False)
        self.args.no_prompt = False
        with mock.patch.object(oneclick.sys.stdin, "isatty", return_value=True), \
             mock.patch.object(oneclick.getpass, "getpass", return_value=UNICODE_PASSWORD):
            account, _, _ = oneclick.client_inputs(self.args, journal)
        self.assertEqual(account["password"], UNICODE_PASSWORD)
        self.assertFalse(self.vault_file(journal).exists())

    def test_failed_hidden_input_never_falls_back_to_echo(self):
        self.args.no_prompt = False
        with mock.patch.object(oneclick.sys.stdin, "isatty", return_value=True), \
             mock.patch.object(oneclick.getpass, "getpass", side_effect=oneclick.getpass.GetPassWarning), \
             self.assertRaises(ActionRequired):
            oneclick.vault_password()

    def test_generic_password_limits_count_utf8_bytes_and_keep_spaces(self):
        for password in (" " * 8, "密" * 341, UNICODE_PASSWORD):
            self.assertEqual(oneclick.validate_vault_password(password), password)
        for password in ("short", "密" * 342, "password\0private", "\ud800" * 8):
            with self.subTest(size=len(password)), self.assertRaises(SetupError):
                oneclick.validate_vault_password(password)

    def test_new_macos_password_allows_spaces_but_obeys_upstream_keyboard_constraint(self):
        with mock.patch.object(oneclick.platform, "system", return_value="Darwin"), \
             mock.patch.object(oneclick.platform, "machine", return_value="arm64"):
            self.assertEqual(oneclick.validate_vault_password(PASSWORD, creating=True), PASSWORD)
            self.assertEqual(oneclick.validate_vault_password(" " * 8, creating=True), " " * 8)
            for password in (UNICODE_PASSWORD, "a" * 257, "password\n"):
                with self.subTest(password_length=len(password)), self.assertRaises(SetupError):
                    oneclick.validate_vault_password(password, creating=True)
            # Older existing vaults retain their existing valid Unicode password.
            self.assertEqual(oneclick.validate_vault_password(UNICODE_PASSWORD), UNICODE_PASSWORD)

    def test_invalid_utf8_file_is_rejected_without_echoing_contents(self):
        target = self.secret("password", b"private-\xff-secret")
        with self.assertRaises(SetupError) as error:
            oneclick.vault_password(target, no_prompt=True)
        self.assertNotIn("private", str(error.exception))

    def test_new_generated_password_is_durable_before_cage_is_called(self):
        journal = self.journal()
        self.args.proxy_file = self.proxy_file()
        with mock.patch.object(oneclick.secrets, "token_urlsafe", return_value=PASSWORD), \
             mock.patch.object(cage_setup, "prepare_profile") as prepare:
            account, _, _ = oneclick.client_inputs(self.args, journal)
        prepare.assert_not_called()
        self.assertEqual(read_private(self.vault_file(journal)), PASSWORD.encode())
        self.assertEqual(account["password"], PASSWORD)

    def test_unfinished_new_profile_does_not_switch_saved_creation_password(self):
        journal = self.journal()
        write_private(self.vault_file(journal), PASSWORD)
        self.args.cage_password_file = self.secret("different-password", "different password")
        with self.assertRaisesRegex(SetupError, "首次开户密码"):
            oneclick.client_inputs(self.args, journal)
        self.assertEqual(read_private(self.vault_file(journal)), PASSWORD.encode())

    def test_wrong_existing_password_is_not_cached_and_can_be_corrected(self):
        journal = self.journal(new=False)
        self.args.cage_password_file = self.secret("wrong-password", "wrong password")
        account, proxy, _ = oneclick.client_inputs(self.args, journal)
        with self.assertRaises(ActionRequired):
            self.prepare(journal, account, proxy, {"status": "action_required", "reason": "cage_request_rejected"})
        self.assertFalse(self.vault_file(journal).exists())
        self.args.cage_password_file = self.secret("correct-password", UNICODE_PASSWORD)
        account, proxy, _ = oneclick.client_inputs(self.args, journal)
        self.prepare(journal, account, proxy)
        self.assertEqual(read_private(self.vault_file(journal)), UNICODE_PASSWORD.encode())

    def test_existing_cached_password_is_replaced_only_after_verified_ready(self):
        journal = self.journal(new=False)
        write_private(self.vault_file(journal), "cached incorrect password")
        self.args.cage_password_file = self.secret("correct-password", UNICODE_PASSWORD)
        account, proxy, _ = oneclick.client_inputs(self.args, journal)
        self.assertEqual(read_private(self.vault_file(journal)), b"cached incorrect password")
        with self.assertRaises(ActionRequired):
            self.prepare(journal, account, proxy, {"status": "action_required", "reason": "cage_request_rejected"})
        self.assertEqual(read_private(self.vault_file(journal)), b"cached incorrect password")
        self.prepare(journal, account, proxy)
        self.assertEqual(read_private(self.vault_file(journal)), UNICODE_PASSWORD.encode())

    def test_completed_historically_new_profile_can_correct_existing_password(self):
        journal = self.journal(completed=True)
        write_private(self.vault_file(journal), PASSWORD)
        self.args.cage_password_file = self.secret("correct-password", UNICODE_PASSWORD)
        account, proxy, _ = oneclick.client_inputs(self.args, journal)
        self.assertEqual(account["password"], UNICODE_PASSWORD)
        self.assertIsNone(proxy)
        self.prepare(journal, account, proxy)
        self.assertEqual(read_private(self.vault_file(journal)), UNICODE_PASSWORD.encode())

    def test_completed_profile_missing_saved_secret_does_not_generate_new_password(self):
        journal = self.journal(completed=True)
        with mock.patch.object(oneclick.secrets, "token_urlsafe") as random_password:
            with self.assertRaises(ActionRequired):
                oneclick.client_inputs(self.args, journal)
        random_password.assert_not_called()
        self.assertFalse(self.vault_file(journal).exists())


class ClientResumeTests(ClientFixture):
    def test_only_unfinished_new_profile_can_create_environment(self):
        journal = self.journal()
        for new, completed in ((True, False), (True, True), (False, False), (False, True)):
            with self.subTest(new=new, completed=completed):
                journal.plan["new_profile"] = new
                journal.data["client_was_completed"] = completed
                _, prepare = self.prepare(journal)
                self.assertIs(prepare.call_args.kwargs["create_environment"], new and not completed)
                self.assertIs(prepare.call_args.kwargs["start_existing"], False)
                self.assertIs(prepare.call_args.kwargs["reopen_network"], False)

    def test_completed_missing_vm_requires_recovery_even_with_resume_switch(self):
        journal = self.journal(completed=True)
        self.args.resume_workspace = True
        with mock.patch.object(cage_setup, "prepare_profile", return_value={
            "status": "action_required", "reason": "new_cage_guest_installation_not_selected"
        }) as prepare, self.assertRaises(ActionRequired):
            oneclick.prepare_client_profile(journal, self.application, {"password": PASSWORD}, None, self.args)
        self.assertIs(prepare.call_args.kwargs["create_environment"], False)
        self.assertIs(prepare.call_args.kwargs["start_existing"], True)
        self.assertIs(prepare.call_args.kwargs["reopen_network"], True)

    def test_completed_profile_does_not_reapply_saved_node_or_proxy(self):
        journal = self.journal(completed=True)
        journal.data["selected_node_id"] = "old-node"
        _, prepare = self.prepare(journal, proxy={"content": "old proxy"})
        self.assertIsNone(prepare.call_args.kwargs["selected_node_id"])
        self.assertIsNone(prepare.call_args.kwargs["proxy"])

    def test_explicit_node_and_proxy_remain_authorized_on_resume(self):
        journal = self.journal(completed=True)
        journal.data["selected_node_id"] = "old-node"
        self.args.proxy_file = self.proxy_file()
        self.args.node_name = "Office"
        proxy = {"content": "explicit new proxy"}
        _, prepare = self.prepare(journal, proxy=proxy)
        self.assertEqual(prepare.call_args.kwargs["selected_node_name"], "Office")
        self.assertIsNone(prepare.call_args.kwargs["selected_node_id"])
        self.assertEqual(prepare.call_args.kwargs["proxy"], proxy)

    def test_partial_setup_reuses_selected_node_and_wait_budget(self):
        journal = self.journal()
        journal.data["selected_node_id"] = "chosen-node"
        self.args.wait_seconds = 20
        _, prepare = self.prepare(journal, proxy={"content": "same proxy"})
        self.assertEqual(prepare.call_args.kwargs["selected_node_id"], "chosen-node")
        self.assertEqual(prepare.call_args.kwargs["wait_seconds"], 20)

    def test_single_imported_node_selection_is_saved_and_retried_once(self):
        journal = self.journal()
        results = [{"status": "action_required", "reason": "cage_proxy_node_selection_required",
                    "nodes": [{"id": "chosen-node", "name": "Office"}]}, READY]
        with mock.patch.object(cage_setup, "prepare_profile", side_effect=results) as prepare:
            result = oneclick.prepare_client_profile(journal, self.application, {"password": PASSWORD}, None, self.args)
        self.assertEqual(result["status"], "ready")
        self.assertEqual(prepare.call_count, 2)
        self.assertEqual(prepare.call_args.kwargs["selected_node_id"], "chosen-node")
        self.assertEqual(journal.data["selected_node_id"], "chosen-node")

    def test_multiple_nodes_in_noninteractive_mode_do_not_pick_first(self):
        journal = self.journal()
        result = {"status": "action_required", "reason": "cage_proxy_node_selection_required",
                  "nodes": [{"id": "first", "name": "Office"}, {"id": "second", "name": "Home"}]}
        with mock.patch.object(cage_setup, "prepare_profile", return_value=result) as prepare, self.assertRaises(ActionRequired):
            oneclick.prepare_client_profile(journal, self.application, {"password": PASSWORD}, None, self.args)
        self.assertEqual(prepare.call_count, 1)
        self.assertNotIn("selected_node_id", journal.data)

    def test_waiting_job_is_not_reported_as_ready_or_recreated(self):
        journal = self.journal()
        result = {"status": "action_required", "reason": "cage_job_still_running", "job_id": "b" * 12}
        with mock.patch.object(cage_setup, "prepare_profile", return_value=result) as prepare, self.assertRaises(ActionRequired):
            oneclick.prepare_client_profile(journal, self.application, {"password": PASSWORD}, None, self.args)
        self.assertEqual(prepare.call_count, 1)
        self.assertNotIn("client_was_completed", journal.data)


if __name__ == "__main__":
    unittest.main()
