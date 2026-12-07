"""User confirmations and routing for the 4.5 operator interfaces."""
import contextlib
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import easy
import updates
from provisioning import operator_ui as ui, recovery, toolkit_release, web_extensions
from provisioning import easy_state
from provisioning.common import ActionRequired


class OperatorTests(unittest.TestCase):
    def setUp(self):
        self.record = {"role": "server", "state_dir": "/fixture/installer", "identity": "/fixture/gateway"}
        self.capture = io.StringIO()
        out = contextlib.redirect_stdout(self.capture)
        out.__enter__()
        self.addCleanup(out.__exit__, None, None, None)
        self.options = {"choose": easy.choose, "visible": easy.visible}

    def test_backup_cancel_never_reads_password_or_creates_snapshot(self):
        with mock.patch.object(recovery, "status", return_value={"status": "idle"}), \
                mock.patch.object(recovery, "prepare_backup", return_value={"files": 5}), \
                mock.patch.object(recovery, "create_backup") as create, mock.patch.object(ui, "_password") as password, \
                mock.patch("builtins.input", side_effect=["1", "", "0"]):
            ui.backup_menu(self.record, **self.options)
        create.assert_not_called()
        password.assert_not_called()

    def test_restore_cancel_decrypts_for_preview_but_never_overwrites(self):
        row = {"backup_id": "original", "created_at": "2026-11-14", "filename": "original.gpg"}
        with mock.patch.object(recovery, "status", return_value={"status": "idle"}), \
                mock.patch.object(recovery, "list_backups", return_value=[row]), \
                mock.patch.object(recovery, "preview_restore", return_value={"summary": {"影响": "恢复旧凭证"}}) as preview, \
                mock.patch.object(recovery, "apply_restore") as restore, \
                mock.patch.object(ui, "_password", return_value="SECRET_SENTINEL_PASSWORD"), \
                mock.patch("builtins.input", side_effect=["2", "1", "", "0"]):
            ui.backup_menu(self.record, **self.options)
        preview.assert_called_once_with(self.record, "original", "SECRET_SENTINEL_PASSWORD")
        restore.assert_not_called()
        self.assertNotIn("SECRET_SENTINEL", self.capture.getvalue())

    def test_review_menu_keeps_confirmation_separate_from_opening_ingress(self):
        for confirm in ("", "1"):
            with self.subTest(confirm=confirm), \
                    mock.patch.object(recovery, "status", return_value={"status": "restored_stopped", "transaction_id": "tx-reviewed"}), \
                    mock.patch.object(recovery, "prepare_review", return_value={"status": "review_ready"}) as prepare, \
                    mock.patch.object(recovery, "activate_restored") as activate, \
                    mock.patch("builtins.input", side_effect=["7", confirm, "0"]):
                ui.backup_menu(self.record, **self.options)
            if confirm:
                prepare.assert_called_once_with(self.record, expected_transaction_id="tx-reviewed")
            else:
                prepare.assert_not_called()
            activate.assert_not_called()

    def test_release_update_cancel_does_not_switch_program(self):
        with mock.patch.object(toolkit_release, "apply") as change, mock.patch("builtins.input", side_effect=[""]):
            self.assertIsNone(ui._apply_checked(self.record,
                {"status": "available", "check_id": "checked", "version": "4.5.1"}, easy.choose, easy.visible))
        change.assert_not_called()

    def test_batch_deferred_is_never_offered_as_force_apply(self):
        choose = mock.Mock()
        with mock.patch.object(toolkit_release, "apply") as change:
            ui._apply_checked(self.record, {"status": "deferred", "message": "等待批次。"}, choose, easy.visible)
        choose.assert_not_called()
        change.assert_not_called()

    def test_successful_program_switch_exits_old_menu(self):
        with mock.patch.object(toolkit_release, "apply", return_value={"status": "updated", "restart_required": True}), \
                mock.patch("builtins.input", side_effect=["1"]):
            self.assertEqual(ui._apply_checked(self.record,
                {"status": "available", "check_id": "checked"}, easy.choose, easy.visible), "restart")

    def test_hidden_password_failure_never_falls_back_to_plain_input(self):
        with mock.patch.object(ui.sys.stdin, "isatty", return_value=True), \
                mock.patch.object(ui.getpass, "getpass", side_effect=ui.getpass.GetPassWarning), \
                mock.patch("builtins.input") as plain, self.assertRaises(ActionRequired):
            ui._password(confirm=True)
        plain.assert_not_called()

    def test_large_backup_import_protects_file_without_full_memory_read(self):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "backup with spaces.gpg"
            file.write_bytes(b"encrypted-fixture")
            file.chmod(0o644)
            with mock.patch.object(easy, "read_private", side_effect=AssertionError("must not read whole backup")):
                self.assertEqual(ui._private_large_input(str(file)), file)
            self.assertEqual(file.stat().st_mode & 0o777, 0o600)
            hard = Path(directory) / "hard.gpg"
            os.link(file, hard)
            with self.assertRaises(ActionRequired):
                ui._private_large_input(str(file))

    def test_client_cannot_start_server_browser(self):
        with self.assertRaises(ActionRequired):
            ui.browser({"role": "native-client"})

    def test_old_schedule_adoption_requires_confirmation_and_preserves_settings(self):
        current = {**self.record, "status": "complete", "updates_state_dir": "/fixture/installer/updates",
                   "target": {"gateway_root": self.record["identity"]}}
        with mock.patch.object(easy_state, "_fresh", return_value=current), \
                mock.patch.object(updates, "initialize_from_installer", return_value={"status": "disabled"}) as adopt:
            with mock.patch("builtins.input", side_effect=[""]):
                ui._adopt_maintenance(self.record, easy.choose, easy.visible)
            adopt.assert_not_called()
            with mock.patch("builtins.input", side_effect=["1"]):
                ui._adopt_maintenance(self.record, easy.choose, easy.visible)
            adopt.assert_called_once_with(current["updates_state_dir"], current["state_dir"],
                expected_installation={key: current[key] for key in ("role", "identity", "target")})


class ExtensionTests(unittest.TestCase):
    record = {"role": "server"}

    def test_wrong_confirmation_password_cannot_create_backup(self):
        with mock.patch.object(recovery, "create_backup") as create, self.assertRaises(ActionRequired):
            web_extensions._create_apply(self.record, {"kind": "create-backup"},
                {"passphrase": "A sufficiently long password", "passphrase_confirm": "A different long password"})
        create.assert_not_called()

    def test_restore_passphrase_is_not_retained_in_web_confirmation(self):
        ticket = {"summary": {"影响": "恢复旧凭证"}, "signature": "signed-preview"}
        secret = "PRIVATE_PASSWORD_SENTINEL"
        with mock.patch.object(recovery, "preview_restore", return_value=ticket) as preview:
            result = web_extensions._restore_preview(self.record, {"backup_id": "owned"}, {"passphrase": secret})
        preview.assert_called_once_with(self.record, "owned", secret)
        self.assertEqual(result["ticket"], ticket)
        self.assertNotIn(secret, repr(result))

    def test_activation_carries_the_reviewed_transaction_identity(self):
        for state in ("restored_stopped", "rolled_back_stopped", "activation_failed", "review_ready"):
            with self.subTest(state=state), \
                    mock.patch.object(recovery, "status", return_value={"status": state, "transaction_id": "tx-123"}), \
                    mock.patch.object(recovery, "activate_restored", return_value={"status": "activated"}) as activate:
                preview = web_extensions._activation_preview(self.record, {}, {})
                web_extensions._activation_apply(self.record, preview["ticket"], {})
            activate.assert_called_once_with(self.record, acknowledge_old_credentials=True, expected_transaction_id="tx-123")

    def test_review_retry_binds_transaction_and_cannot_activate_ingress(self):
        for state in ("restored_stopped", "rolled_back_stopped", "activation_failed", "review_failed", "review_ready"):
            with self.subTest(state=state), \
                    mock.patch.object(recovery, "status", return_value={"status": state, "transaction_id": "tx-456"}), \
                    mock.patch.object(recovery, "prepare_review", return_value={"status": "review_ready"}) as prepare, \
                    mock.patch.object(recovery, "activate_restored") as activate:
                preview = web_extensions._review_preview(self.record, {}, {})
                web_extensions._review_apply(self.record, preview["ticket"], {})
            prepare.assert_called_once_with(self.record, expected_transaction_id="tx-456")
            activate.assert_not_called()
        with mock.patch.object(recovery, "status", return_value={"status": "activated", "transaction_id": "tx-456"}), \
                self.assertRaises(ActionRequired):
            web_extensions._review_preview(self.record, {}, {})

    def test_large_backup_history_is_bounded_and_older_registered_file_remains_restorable(self):
        from provisioning.web_admin import _fields, _values
        rows = [{"backup_id": f"b-{i:04}", "filename": f"b-{i:04}.tar.gz.gpg", "bytes": 64,
                 "created_at": "2026-11-14T00:00:00Z"} for i in range(1000, 0, -1)]
        with mock.patch.object(recovery, "list_backups", return_value=rows), \
                mock.patch.object(recovery, "status", return_value={"status": "idle"}), \
                mock.patch.object(recovery, "preview_restore", return_value={"summary": {"备份": rows[-1]["filename"]}}) as preview:
            state = web_extensions._backup_status(self.record)
            fields = _fields(web_extensions._backup_choices, self.record)
            self.assertEqual(state["已有备份数"], 1000)
            self.assertEqual(len(state["downloads"]), 100)
            self.assertEqual(len(state["备份列表"]), 100)
            self.assertEqual(len(fields[0]["options"]), 100)
            values = _values({"backup_id": rows[0]["backup_id"], "backup_filename": rows[-1]["filename"]}, fields)
            web_extensions._restore_preview(self.record, values, {"passphrase": "a long fixture password"})
            preview.assert_called_once_with(self.record, rows[-1]["backup_id"], "a long fixture password")

    def test_older_backup_lookup_rejects_paths_and_ambiguous_or_missing_names(self):
        for filename, rows in (("../private.gpg", []), ("unknown.gpg", []),
                               ("same.gpg", [{"backup_id": "a", "filename": "same.gpg"}, {"backup_id": "b", "filename": "same.gpg"}])):
            with self.subTest(filename=filename), mock.patch.object(recovery, "list_backups", return_value=rows), \
                    mock.patch.object(recovery, "preview_restore") as preview, self.assertRaises(ActionRequired):
                web_extensions._restore_preview(self.record, {"backup_id": "fallback", "backup_filename": filename},
                                                {"passphrase": "a long fixture password"})
            preview.assert_not_called()

    def test_private_signing_key_is_rejected_before_configuration(self):
        value = {"public_key": "-----BEGIN PGP PRIVATE KEY BLOCK-----", "fingerprint": "A" * 40,
                 "manifest_url": "https://example.com/release.json", "mode": "check"}
        with mock.patch.object(toolkit_release, "configure") as configure, self.assertRaises(ActionRequired):
            web_extensions._configure_apply(self.record, value, {})
        configure.assert_not_called()

    def test_publisher_key_is_only_passed_as_private_temporary_file(self):
        value = {"public_key": "-----BEGIN PGP PUBLIC KEY BLOCK-----\nPUBLIC_FIXTURE\n", "fingerprint": "A" * 40,
                 "manifest_url": "https://example.com/release.json", "mode": "check"}
        seen = []
        def configured(record, **kwargs):
            filename = kwargs["public_key_path"]
            seen.append(filename)
            self.assertEqual(filename.stat().st_mode & 0o777, 0o600)
            self.assertEqual(filename.read_text(), value["public_key"])
            self.assertNotIn("public_key", kwargs)
            self.assertEqual(kwargs["mode"], "check")
            return {"status": "configured"}
        with mock.patch.object(toolkit_release, "configure", side_effect=configured):
            web_extensions._configure_apply(self.record, value, {})
        self.assertFalse(seen[0].exists())

    def test_release_cannot_get_apply_ticket_before_eligibility(self):
        with mock.patch.object(toolkit_release, "check", return_value={"status": "deferred", "message": "尚未进入批次。"}), \
                self.assertRaises(ActionRequired):
            web_extensions._update_preview(self.record, {}, {})

    def test_rollback_uses_backend_confirmation_ticket(self):
        ticket = {"signature": "signed", "current_version": "4.5.1", "previous_toolkit": "/fixture/previous"}
        with mock.patch.object(toolkit_release, "preview_rollback", return_value=ticket), \
                mock.patch.object(toolkit_release, "rollback", return_value={"status": "rolled_back"}) as rollback:
            result = web_extensions._rollback_preview(self.record, {}, {})
            self.assertNotIn("signature", result["summary"])
            web_extensions._rollback_apply(self.record, result["ticket"], {})
        rollback.assert_called_once_with(self.record, ticket)


if __name__ == "__main__":
    unittest.main()
