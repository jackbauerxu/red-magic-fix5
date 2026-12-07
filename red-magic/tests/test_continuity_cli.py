"""CLI/runtime boundaries for the GUI's migration and backup entries."""
import argparse
import contextlib
import io
import json
from pathlib import Path
import tempfile
import types
import unittest
from unittest import mock

from provisioning import continuity_cli as cli, migration_bundle, offsite_backup, audit_runtime
from provisioning.common import ActionRequired, write_private


class ContinuityCLITests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        parser = argparse.ArgumentParser()
        cli.add_parsers(parser.add_subparsers(dest="role", required=True))
        self.parse = parser.parse_args
        self.secret = self.root / "passphrase"
        write_private(self.secret, "independent recovery password\n")

    def invoke(self, args):
        with contextlib.redirect_stdout(io.StringIO()) as output:
            value = cli.run(args, None)
        return value, output.getvalue()

    def test_status_does_not_prepare_crypto_or_contact_storage(self):
        args = self.parse(["offsite", "--action", "status", "--state-dir", str(self.root / "missing")])
        with mock.patch.object(audit_runtime, "ensure_runtime") as runtime:
            code, output = self.invoke(args)
        self.assertEqual(code, 0)
        self.assertFalse(json.loads(output)["configured"])
        runtime.assert_not_called()
        self.assertFalse((self.root / "missing").exists())

    def test_restore_passes_content_identity_from_verified_portable_archive(self):
        args = self.parse(["migration", "--action", "restore", "--backup-file", str(self.root / "source.rmm"),
                           "--restore-dir", str(self.root / "new"), "--passphrase-file", str(self.secret), "--confirm"])
        identity = {"size": 8192, "sha256": "a" * 64}
        with mock.patch.object(cli, "_reexecute_crypto", return_value=None), \
             mock.patch.object(migration_bundle, "inspect_bundle", return_value={"archive": identity}) as preview, \
             mock.patch.object(migration_bundle, "restore_bundle", return_value={"status": "restored"}) as restore:
            code, _ = self.invoke(args)
        self.assertEqual(code, 0)
        self.assertEqual(preview.call_count, 1)
        self.assertEqual(restore.call_args.kwargs["expected_archive"], identity)
        self.assertEqual(restore.call_args.args[2], "independent recovery password")

    def test_unconfirmed_restore_cannot_read_or_write_archive(self):
        args = self.parse(["migration", "--action", "restore", "--backup-file", str(self.root / "source.rmm"),
                           "--restore-dir", str(self.root / "new"), "--passphrase-file", str(self.secret)])
        with mock.patch.object(cli, "_reexecute_crypto", return_value=None), \
             mock.patch.object(migration_bundle, "inspect_bundle") as preview, \
             mock.patch.object(migration_bundle, "restore_bundle") as restore:
            with self.assertRaises(ActionRequired):
                self.invoke(args)
        preview.assert_not_called()
        restore.assert_not_called()

    def test_crypto_child_uses_file_arguments_and_clean_environment(self):
        args = self.parse(["migration", "--action", "preview", "--backup-file", str(self.root / "copy.rmm"),
                           "--passphrase-file", str(self.secret), "--no-prompt"])
        with mock.patch.object(audit_runtime, "in_managed_runtime", return_value=False), \
             mock.patch.object(audit_runtime, "ensure_runtime", return_value=self.root / "private-python"), \
             mock.patch.dict("os.environ", {"ANTHROPIC_API_KEY": "never-forward-provider-key", "PYTHONPATH": "/untrusted"}), \
             mock.patch.object(cli.subprocess, "run", return_value=types.SimpleNamespace(returncode=10)) as child:
            code = cli._reexecute_crypto(args)
        self.assertEqual(code, 10)
        command = child.call_args.args[0]
        self.assertIn(str(self.secret), command)
        self.assertNotIn("independent recovery password", " ".join(command))
        self.assertNotIn("shell", child.call_args.kwargs)
        self.assertNotIn("ANTHROPIC_API_KEY", child.call_args.kwargs["env"])
        self.assertNotIn("PYTHONPATH", child.call_args.kwargs["env"])

    def test_incomplete_offsite_result_is_not_success(self):
        args = self.parse(["offsite", "--action", "run", "--state-dir", str(self.root)])
        with mock.patch.object(cli, "_reexecute_crypto", return_value=None), \
             mock.patch.object(offsite_backup, "run_due", return_value={"status": "retry", "job_id": "original"}) as run:
            with contextlib.redirect_stdout(io.StringIO()) as output, self.assertRaises(ActionRequired):
                cli.run(args, None)
        self.assertEqual(run.call_count, 1)
        self.assertEqual(json.loads(output.getvalue())["job_id"], "original")

    def test_cutover_apply_binds_preview_and_preserves_partial_operation_id(self):
        from provisioning import migration_cutover
        op = "cutover-" + "a" * 32
        preview = "b" * 64
        args = self.parse(["migration-cutover", "--action", "apply", "--state-dir", str(self.root),
                           "--confirm", "--expected-preview", preview, "--no-prompt"])
        with mock.patch.object(cli, "_reexecute_crypto", return_value=None), \
             mock.patch.object(migration_cutover, "apply", return_value={"status": "pending", "operation_id": op}) as apply:
            code, output = self.invoke(args)
        self.assertEqual(code, 10)
        self.assertEqual(json.loads(output)["operation_id"], op)
        apply.assert_called_once_with(self.root, confirm=True, expected_preview=preview)

    def test_cutover_current_status_is_read_only_and_finds_original_id_without_reexecution(self):
        from provisioning import migration_cutover
        op = "cutover-" + "c" * 32
        args = self.parse(["migration-cutover", "--action", "status", "--state-dir", str(self.root)])
        with mock.patch.object(cli, "_reexecute_crypto") as runtime, \
             mock.patch.object(migration_cutover, "status", return_value={"status": "needs_attention", "operation_id": op}) as status:
            code, output = self.invoke(args)
        self.assertEqual(code, 10)
        self.assertEqual(json.loads(output)["operation_id"], op)
        status.assert_called_once_with(self.root, None)
        runtime.assert_not_called()

    def test_cutover_rejects_cross_action_flags_without_mutating(self):
        from provisioning import migration_cutover
        args = self.parse(["migration-cutover", "--action", "status", "--state-dir", str(self.root), "--confirm"])
        with mock.patch.object(migration_cutover, "status") as status:
            with self.assertRaises(Exception):
                self.invoke(args)
        status.assert_not_called()

    def test_cutover_resume_requires_original_id_and_crypto_reexecution_preserves_it(self):
        op = "cutover-" + "d" * 32
        args = self.parse(["migration-cutover", "--action", "resume", "--state-dir", str(self.root),
                           "--operation-id", op, "--no-prompt"])
        with mock.patch.object(audit_runtime, "in_managed_runtime", return_value=False), \
             mock.patch.object(audit_runtime, "ensure_runtime", return_value=self.root / "private-python"), \
             mock.patch.object(cli.subprocess, "run", return_value=types.SimpleNamespace(returncode=10)) as child:
            code = cli._reexecute_crypto(args)
        self.assertEqual(code, 10)
        self.assertIn(op, child.call_args.args[0])
        self.assertIn("--operation-id", child.call_args.args[0])
        self.assertNotIn("--backup-file", child.call_args.args[0])

    def test_export_is_a_real_reviewable_directory_without_deployment(self):
        target = self.root / "configuration"
        args = self.parse(["message-server-config", "--output-dir", str(target), "--public-origin", "https://audit.example.com"])
        code, _ = self.invoke(args)
        self.assertEqual(code, 0)
        self.assertTrue((target / "SHA256SUMS").is_file())
        self.assertEqual(len(list(target.iterdir())), 7)
        self.assertEqual((target / "prepare-server.sh").stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
