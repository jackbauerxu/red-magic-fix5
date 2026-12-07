"""Maintenance entry boundaries: explicit scope, preview and private secrets."""
import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import types
import unittest
from unittest import mock

import oneclick
from provisioning import audit_cli, audit_runtime, desk_cli, desk_doctor, desk_maintenance_ui as ui
from provisioning import desk_recovery, desk_upgrade_history, managed_operations, managed_services
from provisioning.common import ActionRequired, SetupError, write_private


class MaintenanceEntryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.state = self.root / "workspace"
        self.output = io.StringIO()
        self.installer = mock.Mock()
        self.transaction = "a" * 32
        self.preview = {"transaction_id": self.transaction, "phase": "complete", "location": "active",
                        "ticket": "PRIVATE_CONFIRMATION_TOKEN", "from_version": "4.15.0", "to_version": "4.16.0"}
        self.backup_preview = {"customer_id": "client_a", "binding_id": "environment_a",
                              "counts": {"sessions": 1, "events": 3, "usage": 1, "native_files": 0},
                              "archive": {"sha256": "b" * 64, "size": 100, "identity": [1, 2, 3]}}
        self.passphrase = self.root / "password.txt"
        write_private(self.passphrase, "a private history password\n")

    def args(self, action, *options, interactive=False):
        return oneclick.parser().parse_args(["desk", "--state-dir", str(self.state), "--action", action,
                                           *([] if interactive else ["--no-prompt"]), *options])

    def invoke(self, args):
        with contextlib.redirect_stdout(self.output):
            return desk_cli.run(args, self.installer)

    def test_missing_doctor_is_read_only_and_json_has_non_success_exit(self):
        with mock.patch.object(audit_runtime, "ensure_runtime") as crypto, \
                mock.patch.object(managed_services, "install") as service:
            code = self.invoke(self.args("doctor", "--offline", "--json"))
        self.assertEqual(code, 10)
        result = json.loads(self.output.getvalue())
        self.assertEqual(result["status"], "not_prepared")
        self.assertFalse(result["model_called"])
        self.assertFalse(self.state.exists())
        crypto.assert_not_called(); service.assert_not_called()

    def test_missing_full_transcript_status_is_inert_and_cannot_claim_empty(self):
        with mock.patch.object(audit_runtime, "ensure_runtime") as crypto, \
                mock.patch.object(managed_services, "install") as service:
            code = self.invoke(self.args("transcript-status", "--json", "--offline"))
        result = json.loads(self.output.getvalue())
        self.assertEqual(code, 10)
        self.assertEqual((result["status"], result["reason"]), ("attention", "not_prepared"))
        self.assertFalse(result["queue_snapshot_complete"])
        self.assertFalse(result["central_delivery_verified"])
        self.assertFalse(result["network_probed"])
        self.assertFalse(self.state.exists())
        crypto.assert_not_called(); service.assert_not_called()

    def test_doctor_human_output_sanitizes_remote_text_and_never_executes_advice(self):
        result = {"status": "blocked", "checks": [{"id": "source", "status": "blocked",
                  "message": "\x1b[2Jbad\u202etext", "next_action": "$(touch /unexpected)\x1b[0m"}]}
        with mock.patch.object(desk_doctor, "check", return_value=result) as doctor, \
                mock.patch.object(ui.subprocess, "run") as execute:
            self.assertEqual(self.invoke(self.args("doctor")), 10)
        doctor.assert_called_once_with(self.state, offline=False)
        execute.assert_not_called()
        self.assertNotIn("\x1b", self.output.getvalue())
        self.assertNotIn("\u202e", self.output.getvalue())
        self.assertIn("--action upgrade-status", self.output.getvalue())

    def test_ready_doctor_only_succeeds_for_ready_status(self):
        for status, expected in (("ready", 0), ("attention", 10), ("blocked", 10)):
            with self.subTest(status=status), mock.patch.object(desk_doctor, "check", return_value={"status": status, "checks": []}):
                self.assertEqual(self.invoke(self.args("doctor", "--json")), expected)

    def test_unused_new_options_are_rejected_before_existing_actions(self):
        choices = [("status", ["--offline"]), ("use", ["--json"]), ("doctor", ["--transaction", self.transaction]),
                   ("history-preview", ["--confirm"]), ("doctor", ["--backup-file", "/file"]),
                   ("upgrade-history", ["--passphrase-file", str(self.passphrase)])]
        for action, flags in choices:
            with self.subTest(action=action, flags=flags), mock.patch.object(desk_doctor, "check") as doctor, \
                    self.assertRaises(SetupError):
                self.invoke(self.args(action, *flags))
            doctor.assert_not_called()
        self.assertFalse(self.state.exists())

    def test_maintenance_does_not_silently_accept_setup_mutations(self):
        for action in ui.ACTIONS:
            for flag, value in (("--connection", "/customer"), ("--api-key-file", "/key"),
                                ("--source-archive", "/source"), ("--port", "23456"),
                                ("--public-origin", "https://other.example"), ("--claude-path", "/engine")):
                with self.subTest(action=action, flag=flag), self.assertRaises(SetupError):
                    self.invoke(self.args(action, flag, value))
        self.assertFalse(self.state.exists())

    def test_empty_upgrade_history_never_creates_state(self):
        self.assertEqual(self.invoke(self.args("upgrade-history", "--json")), 0)
        self.assertEqual(json.loads(self.output.getvalue())["active"], [])
        self.assertFalse(self.state.exists())

    def test_archive_requires_exact_identifier_without_auto_selection(self):
        with mock.patch.object(desk_upgrade_history, "archive") as archive, self.assertRaises(ActionRequired):
            self.invoke(self.args("upgrade-archive", "--confirm"))
        archive.assert_not_called()

    def test_archive_without_confirmation_displays_safe_preview_and_never_mutates(self):
        with mock.patch.object(desk_upgrade_history, "preview", return_value=self.preview), \
                mock.patch.object(desk_upgrade_history, "archive") as archive, self.assertRaises(ActionRequired):
            self.invoke(self.args("upgrade-archive", "--transaction", self.transaction))
        archive.assert_not_called()
        self.assertIn(self.transaction, self.output.getvalue())
        self.assertNotIn(self.preview["ticket"], self.output.getvalue())

    def test_archive_reuses_exact_preview_and_handles_already_archived(self):
        for status in ("archived", "already_archived"):
            result = {"status": status, "transaction_id": self.transaction, "archive_path": "/private/archive"}
            with self.subTest(status=status), mock.patch.object(desk_upgrade_history, "preview", return_value=self.preview), \
                    mock.patch.object(desk_upgrade_history, "archive", return_value=result) as archive, \
                    mock.patch.object(managed_services, "start") as start:
                self.assertEqual(self.invoke(self.args("upgrade-archive", "--transaction", self.transaction, "--confirm")), 0)
            archive.assert_called_once_with(self.state, self.preview, confirmed=True)
            start.assert_not_called()

    def test_archive_interactive_confirmation_defaults_to_cancel(self):
        with mock.patch.object(desk_upgrade_history, "preview", return_value=self.preview), \
                mock.patch.object(desk_upgrade_history, "archive") as archive, \
                mock.patch("sys.stdin.isatty", return_value=True), mock.patch("easy.choose", return_value="0") as choose:
            self.assertEqual(self.invoke(self.args("upgrade-archive", "--transaction", self.transaction, interactive=True)), 0)
        self.assertEqual(choose.call_args.kwargs["default"], "0")
        archive.assert_not_called()

    def test_archive_uncertain_outcome_is_not_retried(self):
        with mock.patch.object(desk_upgrade_history, "preview", return_value=self.preview), \
                mock.patch.object(desk_upgrade_history, "archive", side_effect=SetupError("uncertain")) as archive, \
                self.assertRaises(SetupError):
            self.invoke(self.args("upgrade-archive", "--transaction", self.transaction, "--confirm"))
        self.assertEqual(archive.call_count, 1)

    def test_backup_and_restore_preflight_before_dependency_or_password(self):
        for action in ("history-backup", "history-restore"):
            with self.subTest(action=action), mock.patch.object(desk_recovery, "preflight", side_effect=SetupError("running")), \
                    mock.patch.object(ui, "_reexecute_history") as runtime, mock.patch.object(audit_cli, "_passphrase") as password, \
                    self.assertRaises(SetupError):
                self.invoke(self.args(action))
            runtime.assert_not_called(); password.assert_not_called()
        self.assertFalse(self.state.exists())

    def test_restore_no_prompt_requires_confirm_before_dependencies(self):
        with mock.patch.object(desk_recovery, "preflight"), mock.patch.object(ui, "_reexecute_history") as runtime, \
                mock.patch.object(desk_recovery, "restore_backup") as restore, self.assertRaises(ActionRequired):
            self.invoke(self.args("history-restore", "--backup-file", "/file", "--passphrase-file", str(self.passphrase)))
        runtime.assert_not_called(); restore.assert_not_called()

    def test_automation_requires_private_password_file_before_runtime(self):
        with mock.patch.object(desk_recovery, "preflight"), mock.patch.object(ui, "_reexecute_history") as runtime, \
                self.assertRaises(ActionRequired):
            self.invoke(self.args("history-backup"))
        runtime.assert_not_called()

    def test_non_tty_without_explicit_no_prompt_rejects_before_runtime(self):
        for action, options in (("history-backup", []), ("history-restore", ["--backup-file", "/file", "--passphrase-file", str(self.passphrase)])):
            with self.subTest(action=action), mock.patch.object(desk_recovery, "preflight"), \
                    mock.patch("sys.stdin.isatty", return_value=False), mock.patch.object(ui, "_reexecute_history") as runtime, \
                    self.assertRaises(ActionRequired):
                self.invoke(self.args(action, *options, interactive=True))
            runtime.assert_not_called()

    def test_preview_does_not_require_existing_workspace_or_confirmation(self):
        with mock.patch.object(ui, "_reexecute_history", return_value=None), \
                mock.patch.object(desk_recovery, "preflight") as preflight, \
                mock.patch.object(desk_recovery, "inspect_backup", return_value=self.backup_preview) as inspect, \
                mock.patch.object(desk_recovery, "restore_backup") as restore:
            self.assertEqual(self.invoke(self.args("history-preview", "--backup-file", str(self.root / "backup.rmh"),
                                                  "--passphrase-file", str(self.passphrase))), 0)
        preflight.assert_not_called(); restore.assert_not_called()
        self.assertEqual(inspect.call_args.args[1], "a private history password")
        self.assertNotIn("a private history password", self.output.getvalue())
        self.assertFalse(self.state.exists())

    def test_backup_uses_unique_private_default_after_password_check(self):
        def create(state, target, password):
            self.assertEqual(state, self.state)
            self.assertEqual(target.parent, self.state / "history-backups")
            self.assertEqual(target.parent.stat().st_mode & 0o777, 0o700)
            self.assertTrue(target.name.startswith("Red-Magic-Desk-History-"))
            self.assertEqual(target.suffix, ".rmh")
            return {**self.backup_preview, "backup_file": str(target)}
        with mock.patch.object(desk_recovery, "preflight"), mock.patch.object(ui, "_reexecute_history", return_value=None), \
                mock.patch.object(desk_recovery, "create_backup", side_effect=create) as backup, \
                mock.patch.object(managed_services, "start") as start:
            self.assertEqual(self.invoke(self.args("history-backup", "--passphrase-file", str(self.passphrase))), 0)
        self.assertEqual(backup.call_count, 1)
        start.assert_not_called()

    def test_restore_passes_verified_ciphertext_identity_and_does_not_start_or_replay(self):
        backup = self.root / "backup.rmh"
        result = {"status": "restored_read_only", "index_file": "/private/history/index.html"}
        with mock.patch.object(desk_recovery, "preflight"), mock.patch.object(ui, "_reexecute_history", return_value=None), \
                mock.patch.object(desk_recovery, "inspect_backup", return_value=self.backup_preview), \
                mock.patch.object(desk_recovery, "restore_backup", return_value=result) as restore, \
                mock.patch.object(managed_services, "start") as start:
            self.assertEqual(self.invoke(self.args("history-restore", "--backup-file", str(backup),
                "--passphrase-file", str(self.passphrase), "--confirm")), 0)
        restore.assert_called_once_with(self.state, backup, "a private history password", expected_archive=self.backup_preview["archive"])
        start.assert_not_called()
        self.assertIn("不会续跑或重放", self.output.getvalue())

    def test_restore_cancel_after_concrete_preview_does_not_write(self):
        with mock.patch.object(desk_recovery, "preflight"), mock.patch.object(ui, "_reexecute_history", return_value=None), \
                mock.patch.object(desk_recovery, "inspect_backup", return_value=self.backup_preview), \
                mock.patch.object(desk_recovery, "restore_backup") as restore, \
                mock.patch("sys.stdin.isatty", return_value=True), mock.patch("easy.choose", return_value="0"):
            self.assertEqual(self.invoke(self.args("history-restore", "--backup-file", "/backup.rmh",
                "--passphrase-file", str(self.passphrase), interactive=True)), 0)
        self.assertIn("client_a", self.output.getvalue())
        restore.assert_not_called()

    def test_failed_preview_never_reaches_restore(self):
        with mock.patch.object(desk_recovery, "preflight"), mock.patch.object(ui, "_reexecute_history", return_value=None), \
                mock.patch.object(desk_recovery, "inspect_backup", side_effect=SetupError("corrupt")), \
                mock.patch.object(desk_recovery, "restore_backup") as restore, self.assertRaises(SetupError):
            self.invoke(self.args("history-restore", "--backup-file", "/backup.rmh",
                "--passphrase-file", str(self.passphrase), "--confirm"))
        restore.assert_not_called()

    def test_invalid_utf8_password_has_safe_error_and_no_backup(self):
        write_private(self.passphrase, b"\xff\xfe")
        with mock.patch.object(desk_recovery, "preflight"), mock.patch.object(ui, "_reexecute_history", return_value=None), \
                mock.patch.object(desk_recovery, "create_backup") as backup, self.assertRaisesRegex(SetupError, "UTF-8"):
            self.invoke(self.args("history-backup", "--passphrase-file", str(self.passphrase)))
        backup.assert_not_called()
        self.assertFalse(self.state.exists())

    def test_verified_runtime_child_receives_paths_and_scrubbed_environment_only(self):
        tool = self.root / "history-tools"
        binary = tool / "runtime/venv/bin/python"
        args = self.args("history-restore", "--backup-file", str(self.root / "backup.rmh"),
                         "--passphrase-file", str(self.passphrase), "--confirm")
        with mock.patch.object(ui, "_crypto_state", return_value=tool), \
                mock.patch.object(audit_runtime, "in_managed_runtime", return_value=False), \
                mock.patch.object(audit_runtime, "ensure_runtime", return_value=binary) as ensure, \
                mock.patch.object(ui.subprocess, "run", return_value=types.SimpleNamespace(returncode=10)) as execute, \
                mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "NEVER_LEAK", "PYTHONPATH": "/untrusted", "PIP_INDEX_URL": "https://untrusted"}):
            self.assertEqual(ui._reexecute_history(args, self.state), 10)
        ensure.assert_called_once_with(tool, no_prompt=True)
        command = execute.call_args.args[0]
        self.assertEqual(command[:3], [str(binary), "-E", "-s"])
        self.assertIn("--confirm", command)
        self.assertIn(str(self.passphrase), command)
        self.assertNotIn("a private history password", " ".join(command))
        self.assertNotIn("ANTHROPIC_API_KEY", execute.call_args.kwargs["env"])
        self.assertNotIn("PYTHONPATH", execute.call_args.kwargs["env"])
        self.assertNotIn("PIP_INDEX_URL", execute.call_args.kwargs["env"])

    def test_managed_runtime_does_not_recurse_or_download(self):
        with mock.patch.object(audit_runtime, "in_managed_runtime", return_value=True), \
                mock.patch.object(audit_runtime, "ensure_runtime") as ensure, mock.patch.object(ui.subprocess, "run") as run:
            self.assertIsNone(ui._reexecute_history(self.args("history-preview"), self.state))
        ensure.assert_not_called(); run.assert_not_called()

    def test_runtime_error_never_leaks_internal_or_credential_text(self):
        with mock.patch.object(audit_runtime, "in_managed_runtime", return_value=False), \
                mock.patch.object(audit_runtime, "ensure_runtime", side_effect=SetupError("SECRET-runtime-repair")), \
                mock.patch.object(ui.subprocess, "run") as run, self.assertRaises(ActionRequired) as caught:
            ui._reexecute_history(self.args("history-preview"), self.state)
        self.assertNotIn("SECRET", str(caught.exception))
        self.assertNotIn("runtime-repair", str(caught.exception))
        run.assert_not_called()

    def test_maintenance_menu_routes_without_implicit_confirmation(self):
        args = self.args("manage", interactive=True)
        with mock.patch("sys.stdin.isatty", return_value=True), mock.patch("easy.choose", side_effect=["3", "0"]):
            ui.menu(args, self.installer)
        self.installer.main.assert_called_once_with(["desk", "--state-dir", str(self.state), "--action", "history-restore"])

    def test_main_maintenance_menu_has_one_shot_check_and_nested_history(self):
        args = self.args("manage", interactive=True)
        with mock.patch("sys.stdin.isatty", return_value=True), mock.patch("easy.choose", side_effect=["d", "b", "0"]), \
                mock.patch.object(ui, "menu") as history:
            managed_operations.menu(args, self.installer, "desk")
        self.installer.main.assert_called_once_with(["desk", "--state-dir", str(self.state), "--action", "doctor"])
        history.assert_called_once_with(args, self.installer)


if __name__ == "__main__":
    unittest.main()
