"""Existing --desk/menu routing for result receipts, with explicit inert recovery."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import oneclick
from provisioning import audit_cli, audit_runtime, desk_cli, desk_maintenance_ui as ui, desk_outbox, managed_services
from provisioning.common import ActionRequired, SetupError, write_private


class OutboxEntryTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.state = self.root / "workspace"
        self.backup = self.root / "receipts.rmo"
        self.password = self.root / "backup-password"
        write_private(self.password, "private result receipts password\n")
        self.output = io.StringIO()
        self.installer = mock.Mock()
        self.preview = {"customer_id": "alice", "binding_id": "alice-env", "receipt_count": 1,
                        "counts": {"completed": 1, "failed": 0, "unknown": 0},
                        "archive": {"sha256": "a" * 64, "size": 100, "identity": [1, 2, 3]}}

    def args(self, action, *options, interactive=False):
        return oneclick.parser().parse_args(["desk", "--state-dir", str(self.state), "--action", action,
                                             *([] if interactive else ["--no-prompt"]), *options])

    def invoke(self, args):
        with contextlib.redirect_stdout(self.output):
            return desk_cli.run(args, self.installer)

    def crypto_options(self):
        return ("--backup-file", str(self.backup), "--passphrase-file", str(self.password))

    def test_status_is_available_without_dependency_install_or_state_creation(self):
        with mock.patch.object(audit_runtime, "ensure_runtime") as crypto, mock.patch.object(managed_services, "start") as start:
            self.assertEqual(self.invoke(self.args("outbox-status", "--json")), 10)
        result = json.loads(self.output.getvalue())
        self.assertEqual(result["reason"], "not_prepared")
        self.assertFalse(result["central_delivery_verified"])
        self.assertFalse(self.state.exists())
        crypto.assert_not_called(); start.assert_not_called()

    def test_status_exit_distinguishes_clear_from_pending_attention_and_changing(self):
        for state, expected in (("clear", 0), ("pending", 10), ("attention", 10), ("changing", 10)):
            with self.subTest(state=state), mock.patch.object(desk_outbox, "status", return_value={"status": state}) as status:
                self.assertEqual(self.invoke(self.args("outbox-status", "--json")), expected)
            status.assert_called_once_with(self.state)

    def test_conflicting_flags_and_setup_options_are_rejected_before_actions(self):
        variants = [("outbox-status", ["--backup-file", str(self.backup)]),
                    ("outbox-status", ["--passphrase-file", str(self.password)]),
                    ("outbox-preview", ["--confirm"]), ("outbox-verify", ["--json"]),
                    ("outbox-backup", ["--transaction", "a" * 32]),
                    ("outbox-restore", ["--source-archive", "/source"]),
                    ("outbox-preview", ["--connection", "/connection"])]
        for action, flags in variants:
            with self.subTest(action=action), mock.patch.object(ui, "_reexecute_history") as runtime, self.assertRaises(SetupError):
                self.invoke(self.args(action, *flags))
            runtime.assert_not_called()

    def test_stopped_snapshot_preflight_precedes_password_runtime_and_output(self):
        for action in ("outbox-backup", "outbox-restore"):
            with self.subTest(action=action), mock.patch.object(desk_outbox, "preflight", side_effect=SetupError("running")) as preflight, \
                    mock.patch.object(ui, "_reexecute_history") as runtime, mock.patch.object(audit_cli, "_passphrase") as password, \
                    self.assertRaises(SetupError):
                self.invoke(self.args(action))
            preflight.assert_called_once_with(self.state, require_receipts=action == "outbox-backup")
            runtime.assert_not_called(); password.assert_not_called()
        self.assertFalse(self.state.exists())

    def test_explicit_instance_output_is_rejected_before_runtime_password_or_output_directory(self):
        target = self.state / "instance/secrets/accidental.rmo"
        with mock.patch.object(desk_outbox, "preflight", side_effect=desk_outbox.OutboxError("unsafe_destination")) as preflight, \
                mock.patch.object(ui, "_reexecute_history") as runtime, mock.patch.object(audit_cli, "_passphrase") as password, \
                mock.patch.object(ui, "private_dir") as directory, mock.patch.object(desk_outbox, "create_backup") as create, \
                self.assertRaises(desk_outbox.OutboxError) as caught:
            self.invoke(self.args("outbox-backup", "--backup-file", str(target), "--passphrase-file", str(self.password)))
        self.assertEqual(caught.exception.reason, "unsafe_destination")
        preflight.assert_called_once_with(self.state, require_receipts=True, output_file=target)
        runtime.assert_not_called(); password.assert_not_called(); directory.assert_not_called(); create.assert_not_called()
        self.assertFalse(self.state.exists())

    def test_noninteractive_restore_requires_confirmation_before_runtime(self):
        with mock.patch.object(desk_outbox, "preflight"), mock.patch.object(ui, "_reexecute_history") as runtime, \
                mock.patch.object(desk_outbox, "restore_backup") as restore, self.assertRaises(ActionRequired):
            self.invoke(self.args("outbox-restore", *self.crypto_options()))
        runtime.assert_not_called(); restore.assert_not_called()

    def test_noninteractive_actions_require_private_password_file(self):
        for action in ("outbox-backup", "outbox-preview", "outbox-restore", "outbox-verify"):
            with self.subTest(action=action), mock.patch.object(desk_outbox, "preflight"), \
                    mock.patch.object(ui, "_reexecute_history") as runtime, self.assertRaises(ActionRequired):
                self.invoke(self.args(action, "--backup-file", str(self.backup)))
            runtime.assert_not_called()

    def test_preview_is_workspace_independent_and_does_not_restore(self):
        with mock.patch.object(ui, "_reexecute_history", return_value=None), \
                mock.patch.object(desk_outbox, "preflight") as preflight, \
                mock.patch.object(desk_outbox, "inspect_backup", return_value=self.preview) as inspect, \
                mock.patch.object(desk_outbox, "restore_backup") as restore:
            self.assertEqual(self.invoke(self.args("outbox-preview", *self.crypto_options())), 0)
        preflight.assert_not_called(); restore.assert_not_called()
        inspect.assert_called_once_with(self.backup, "private result receipts password")
        self.assertFalse(self.state.exists())
        self.assertNotIn("private result receipts password", self.output.getvalue())
        self.assertIn("不是完整会话备份", self.output.getvalue())

    def test_default_backup_is_unique_owner_only_and_leaves_service_stopped(self):
        def create(state, target, secret):
            self.assertEqual(state, self.state)
            self.assertEqual(target.parent, self.state / "outbox-backups")
            self.assertEqual(target.parent.stat().st_mode & 0o777, 0o700)
            self.assertEqual(target.suffix, ".rmo")
            self.assertEqual(secret, "private result receipts password")
            return {**self.preview, "backup_file": str(target)}
        with mock.patch.object(desk_outbox, "preflight"), mock.patch.object(ui, "_reexecute_history", return_value=None), \
                mock.patch.object(desk_outbox, "create_backup", side_effect=create) as create, \
                mock.patch.object(managed_services, "start") as start:
            self.assertEqual(self.invoke(self.args("outbox-backup", "--passphrase-file", str(self.password))), 0)
        self.assertEqual(create.call_count, 1)
        start.assert_not_called()

    def test_restore_uses_exact_authenticated_preview_and_never_starts_or_requeues(self):
        with mock.patch.object(desk_outbox, "preflight"), mock.patch.object(ui, "_reexecute_history", return_value=None), \
                mock.patch.object(desk_outbox, "inspect_backup", return_value=self.preview), \
                mock.patch.object(desk_outbox, "restore_backup", return_value={"status": "restored_inert", "archive_dir": "/private/archive"}) as restore, \
                mock.patch.object(managed_services, "start") as start:
            self.assertEqual(self.invoke(self.args("outbox-restore", *self.crypto_options(), "--confirm")), 0)
        restore.assert_called_once_with(self.state, self.backup, "private result receipts password", expected_archive=self.preview["archive"])
        start.assert_not_called()
        self.assertIn("勿把 JSONL 拷回 outbox", self.output.getvalue())

    def test_cancel_and_failed_preview_never_reach_restore(self):
        with mock.patch.object(desk_outbox, "preflight"), mock.patch.object(ui, "_reexecute_history", return_value=None), \
                mock.patch.object(desk_outbox, "inspect_backup", return_value=self.preview), \
                mock.patch.object(desk_outbox, "restore_backup") as restore, \
                mock.patch("sys.stdin.isatty", return_value=True), mock.patch("easy.choose", return_value="0") as choose:
            self.assertEqual(self.invoke(self.args("outbox-restore", *self.crypto_options(), interactive=True)), 0)
        self.assertEqual(choose.call_args.kwargs["default"], "0")
        restore.assert_not_called()
        with mock.patch.object(desk_outbox, "preflight"), mock.patch.object(ui, "_reexecute_history", return_value=None), \
                mock.patch.object(desk_outbox, "inspect_backup", side_effect=SetupError("corrupt")), \
                mock.patch.object(desk_outbox, "restore_backup") as restore, self.assertRaises(SetupError):
            self.invoke(self.args("outbox-restore", *self.crypto_options(), "--confirm"))
        restore.assert_not_called()

    def test_verify_authenticates_original_without_requiring_stopped_service_or_confirmation(self):
        result = {**self.preview, "status": "verified_inert", "archive_dir": "/private/archive"}
        with mock.patch.object(desk_outbox, "preflight") as preflight, mock.patch.object(ui, "_reexecute_history", return_value=None), \
                mock.patch.object(desk_outbox, "verify_restore", return_value=result) as verify, \
                mock.patch.object(desk_outbox, "restore_backup") as restore:
            self.assertEqual(self.invoke(self.args("outbox-verify", *self.crypto_options())), 0)
        preflight.assert_called_once_with(self.state, require_stopped=False)
        verify.assert_called_once_with(self.state, self.backup, "private result receipts password")
        restore.assert_not_called()

    def test_existing_menu_reaches_outbox_submenu_and_all_actions_without_confirmation(self):
        args = self.args("manage", interactive=True)
        with mock.patch("sys.stdin.isatty", return_value=True), \
                mock.patch("easy.choose", side_effect=["6", "1", "2", "3", "4", "5", "0", "0"]):
            ui.menu(args, self.installer)
        actions = [call.args[0][-1] for call in self.installer.main.call_args_list]
        self.assertEqual(actions, ["outbox-status", "outbox-backup", "outbox-preview", "outbox-restore", "outbox-verify"])
        self.assertFalse(any("--confirm" in call.args[0] for call in self.installer.main.call_args_list))


if __name__ == "__main__":
    unittest.main()
