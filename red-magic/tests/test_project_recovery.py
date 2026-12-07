"""Real local project/GPG recovery, bounded inputs and non-overwrite behavior.

These tests use disposable directories and local GnuPG only. They are not
evidence of an installed user account, external model task or remote VPS.
"""
import argparse
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import struct
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from provisioning import project_recovery as recovery
from provisioning.common import ActionRequired, SetupError, private_dir, write_private, write_json


PASSWORD = "disposable-project-backup-passphrase-123456"


class ProjectFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.project = private_dir(self.root / "project ' 中文 $name")
        self.state = self.root / "recovery"
        (self.project / "main.py").write_text("print('preserved source')\n")
        (self.project / "sub").mkdir(mode=0o700)
        (self.project / "sub" / "empty").mkdir(mode=0o700)
        (self.project / "sub" / "run.sh").write_text("#!/bin/sh\nexit 0\n")
        (self.project / "sub" / "run.sh").chmod(0o700)

    def build_manifest(self, entries=None, excluded=None):
        return {"schema": 1, "format": recovery.FORMAT, "created_at": recovery._now(),
                "project_name": "project", "policy": recovery.POLICY,
                "entries": [] if entries is None else entries, "excluded": [] if excluded is None else excluded}

    def plain_file(self, manifest, payload=b""):
        filename = self.root / ("malformed-" + str(len(list(self.root.iterdir()))) + ".data")
        metadata = recovery._canonical(manifest)
        write_private(filename, recovery.MAGIC + struct.pack(">Q", len(metadata)) + metadata + payload)
        return filename

    def file_row(self, name="main.py", data=b"a"):
        return {"path": name, "type": "file", "size": len(data),
                "sha256": hashlib.sha256(data).hexdigest(), "executable": False}


class ProjectInputTests(ProjectFixture):
    def test_source_symlink_is_never_followed(self):
        outside = self.root / "private.txt"
        outside.write_text("must not read")
        (self.project / "linked").symlink_to(outside)
        with self.assertRaises(SetupError):
            recovery._capture(self.project)
        self.assertEqual(outside.read_text(), "must not read")

    def test_directory_symlink_is_rejected(self):
        (self.project / "linked-directory").symlink_to(self.root, target_is_directory=True)
        with self.assertRaises(SetupError):
            recovery._capture(self.project)

    def test_hardlinked_source_is_rejected(self):
        os.link(self.project / "main.py", self.project / "copy.py")
        with self.assertRaises(SetupError):
            recovery._capture(self.project)

    def test_fifo_is_rejected_without_blocking(self):
        os.mkfifo(self.project / "pipe")
        with self.assertRaises(SetupError):
            recovery._capture(self.project)

    def test_state_inside_project_is_rejected_before_creation(self):
        target = self.project / "backup-state"
        with self.assertRaises(SetupError):
            recovery.create_backup(self.project, target, PASSWORD)
        self.assertFalse(target.exists())

    def test_whole_home_and_root_are_not_projects(self):
        for candidate in (Path.home(), Path("/")):
            with self.subTest(candidate=candidate), self.assertRaises(SetupError):
                recovery.project_path(candidate)

    def test_project_path_cannot_inject_terminal_controls(self):
        folder = self.root / "project\x1b[2J"
        folder.mkdir()
        with self.assertRaises(SetupError):
            recovery.project_path(folder)

    def test_size_limit_fails_before_encrypting(self):
        with mock.patch.object(recovery, "MAX_FILE", 1), mock.patch.object(recovery, "_crypt") as crypt:
            with self.assertRaises(SetupError):
                recovery.create_backup(self.project, self.state, PASSWORD)
        crypt.assert_not_called()

    def test_entry_count_limit_is_bounded(self):
        with mock.patch.object(recovery, "MAX_FILES", 1):
            with self.assertRaises(SetupError):
                recovery._capture(self.project)

    def test_parent_directory_swap_during_walk_fails(self):
        original = recovery.os.stat
        changed = False
        def stat_with_swap(name, *args, **kwargs):
            nonlocal changed
            result = original(name, *args, **kwargs)
            if name == "main.py" and kwargs.get("dir_fd") is not None and not changed:
                changed = True
                original_path = self.project / "main.py"
                original_path.unlink()
                original_path.symlink_to(self.root / "not-read")
            return result
        with mock.patch.object(recovery.os, "stat", side_effect=stat_with_swap):
            with self.assertRaises((SetupError, OSError)):
                recovery._capture(self.project)

    def test_secret_names_and_caches_are_recorded_without_following(self):
        (self.project / ".env.production").write_text("PRIVATE")
        (self.project / "private.pem").write_text("PRIVATE")
        (self.project / "node_modules").symlink_to(self.root, target_is_directory=True)
        entries, excluded, _, _ = recovery._capture(self.project)
        self.assertEqual(set(excluded), {".env.production", "node_modules", "private.pem"})
        self.assertEqual(sum(e["type"] == "file" for e in entries), 2)

    def test_passphrase_not_allowed_as_clear_cli_parameter(self):
        parser = argparse.ArgumentParser()
        recovery.add_parser(parser.add_subparsers(dest="role"))
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            parser.parse_args(["project-recovery", "--password", PASSWORD])

    def test_noninteractive_missing_password_fails(self):
        with self.assertRaises(ActionRequired):
            recovery.ask_password(SimpleNamespace(no_prompt=True))

    def test_hidden_passphrase_rejects_insecure_file(self):
        secret = self.root / "password.txt"
        secret.write_text(PASSWORD)
        secret.chmod(0o644)
        with self.assertRaises(SetupError):
            recovery.ask_password(SimpleNamespace(passphrase_file=str(secret)))


class ArchiveValidationTests(ProjectFixture):
    def test_traversal_absolute_and_link_types_are_rejected(self):
        for name in ("../escape", "/escape", "a/../../escape", "a\\escape", "a//escape", "./escape"):
            with self.subTest(name=name), self.assertRaises(SetupError):
                recovery._verify_plain(self.plain_file(self.build_manifest([self.file_row(name)]), b"a"))
        with self.assertRaises(SetupError):
            recovery._verify_plain(self.plain_file(self.build_manifest([{"path": "symlink", "type": "symlink"}])))

    def test_duplicate_and_missing_parent_paths_are_rejected(self):
        for rows in ([self.file_row(), self.file_row()], [self.file_row("missing/child")]):
            with self.subTest(rows=rows), self.assertRaises(SetupError):
                recovery._verify_plain(self.plain_file(self.build_manifest(rows), b"aa"))

    def test_manifest_overrides_cannot_reintroduce_credentials(self):
        for name in (".env", "private.key", "credentials.json"):
            with self.subTest(name=name), self.assertRaises(SetupError):
                recovery._verify_plain(self.plain_file(self.build_manifest([self.file_row(name)]), b"a"))

    def test_invalid_checksum_truncation_and_trailing_bytes(self):
        for payload in (b"", b"b", b"aextra"):
            with self.subTest(payload=payload), self.assertRaises(SetupError):
                recovery._verify_plain(self.plain_file(self.build_manifest([self.file_row()]), payload))

    def test_unbounded_manifest_length_is_rejected_before_body_read(self):
        filename = self.root / "oversized.data"
        write_private(filename, recovery.MAGIC + struct.pack(">Q", recovery.MAX_MANIFEST + 1))
        with self.assertRaises(SetupError):
            recovery._verify_plain(filename)

    def test_existing_destination_is_never_overwritten_even_when_empty(self):
        for name in ("empty-target", "existing-project"):
            destination = self.root / name
            destination.mkdir(mode=0o700)
            if name == "existing-project":
                (destination / "important").write_text("preserve")
            with self.subTest(name=name), self.assertRaises(SetupError):
                recovery.restore_backup(self.root / "absent.gpg", destination, PASSWORD)
            self.assertTrue(destination.is_dir())
        self.assertEqual((self.root / "existing-project" / "important").read_text(), "preserve")

    def test_symlink_restore_parent_is_rejected(self):
        link = self.root / "alias"
        link.symlink_to(self.project, target_is_directory=True)
        with self.assertRaises(SetupError):
            recovery.restore_backup(self.root / "absent.gpg", link / "target", PASSWORD)

    def test_restoration_does_not_follow_a_parent_swapped_to_symlink(self):
        destination = self.root / "race-target"
        outside = private_dir(self.root / "outside")
        (outside / "protected").write_text("unchanged")
        manifest = self.build_manifest([{"path": "sub", "type": "directory"}, self.file_row("sub/new.txt")])
        plain = self.plain_file(manifest, b"a")
        original_open = recovery.os.open
        changed = False
        def opening(name, flags, *args, **kwargs):
            nonlocal changed
            if name == "new.txt" and kwargs.get("dir_fd") is not None and not changed:
                changed = True
                (destination / "sub").rename(destination / "sub-original")
                (destination / "sub").symlink_to(outside, target_is_directory=True)
            return original_open(name, flags, *args, **kwargs)
        with mock.patch.object(recovery.os, "open", side_effect=opening), self.assertRaises(SetupError):
            recovery._write_restored(plain, destination, manifest)
        self.assertFalse((outside / "new.txt").exists())
        self.assertEqual((outside / "protected").read_text(), "unchanged")


@unittest.skipUnless(shutil.which("gpg"), "local GnuPG unavailable; no encryption roundtrip asserted")
class RealGpgRecoveryTests(ProjectFixture):
    def test_actual_encrypted_backup_restore_preserves_source_and_mode(self):
        (self.project / ".env").write_text("SECRET_TO_EXCLUDE")
        before = (self.project / "main.py").read_bytes()
        result = recovery.recovery_drill(self.project, self.state, PASSWORD)
        restored = Path(result["restore"]["destination"])
        self.assertEqual((restored / "main.py").read_bytes(), before)
        self.assertEqual((self.project / "main.py").read_bytes(), before)
        self.assertTrue((restored / "sub" / "empty").is_dir())
        self.assertTrue((restored / "sub" / "run.sh").stat().st_mode & 0o100)
        self.assertFalse((restored / ".env").exists())
        self.assertEqual(result["restore"]["excluded"], [".env"])
        self.assertFalse(result["inference_tested"])
        self.assertFalse(result["remote_reconnection_tested"])
        encrypted = Path(result["backup"]["file"])
        self.assertNotIn(before, encrypted.read_bytes())
        self.assertEqual(encrypted.stat().st_mode & 0o777, 0o600)
        self.assertEqual(len(recovery.list_backups(self.state)), 1)

    def test_wrong_password_creates_no_restore_tree(self):
        backup = recovery.create_backup(self.project, self.state, PASSWORD)
        target = self.root / "wrong-password-target"
        with self.assertRaises(SetupError):
            recovery.restore_backup(backup["file"], target, PASSWORD + "wrong")
        self.assertFalse(target.exists())

    def test_tampered_ciphertext_creates_no_restore_tree(self):
        backup = recovery.create_backup(self.project, self.state, PASSWORD)
        file = Path(backup["file"])
        content = bytearray(file.read_bytes())
        content[-10] ^= 1
        file.write_bytes(content)
        target = self.root / "tampered-target"
        with self.assertRaises(SetupError):
            recovery.restore_backup(file, target, PASSWORD)
        self.assertFalse(target.exists())

    def test_valid_encryption_does_not_make_malicious_manifest_safe(self):
        plain = self.plain_file(self.build_manifest([self.file_row("../escape")]), b"a")
        cipher = self.root / "malicious.project.gpg"
        recovery._crypt(plain, cipher, PASSWORD)
        with self.assertRaises(SetupError):
            recovery.restore_backup(cipher, self.root / "malicious-target", PASSWORD)
        self.assertFalse((self.root / "escape").exists())
        self.assertFalse((self.root / "malicious-target").exists())

    def test_source_change_during_encryption_prevents_publication(self):
        original = recovery._crypt
        def changing(*args, **kwargs):
            original(*args, **kwargs)
            (self.project / "main.py").write_text("changed after capture")
        with mock.patch.object(recovery, "_crypt", side_effect=changing), self.assertRaises(SetupError):
            recovery.create_backup(self.project, self.state, PASSWORD)
        self.assertEqual(list((self.state / "backups").iterdir()), [])

    def test_password_only_travels_on_stdin_not_argv_or_environment(self):
        original = recovery.subprocess.run
        captured = []
        def capture(*args, **kwargs):
            captured.append((args, kwargs))
            return original(*args, **kwargs)
        with mock.patch.object(recovery.subprocess, "run", side_effect=capture):
            recovery.create_backup(self.project, self.state, PASSWORD)
        gpg_calls = [call for call in captured if "--passphrase-fd" in call[0][0]]
        self.assertEqual(len(gpg_calls), 1)
        self.assertEqual(gpg_calls[0][1]["input"], (PASSWORD + "\n").encode())
        self.assertNotIn(PASSWORD, repr(gpg_calls[0][0]))
        self.assertNotIn(PASSWORD, repr(gpg_calls[0][1].get("env")))

    def test_interactive_restore_can_choose_registered_backup(self):
        record = recovery.create_backup(self.project, self.state, PASSWORD)
        parser = argparse.ArgumentParser()
        recovery.add_parser(parser.add_subparsers(dest="role"))
        args = parser.parse_args(["project-recovery", "--action", "restore", "--state-dir", str(self.state), "--simple"])
        target = self.root / "interactive-restore"
        installer = SimpleNamespace(ask=mock.Mock(side_effect=["1", str(target)]))
        with mock.patch.object(recovery.sys.stdin, "isatty", return_value=True), \
                mock.patch.object(recovery, "ask_password", return_value=PASSWORD), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(recovery.run(args, installer), 0)
        self.assertEqual((target / "main.py").read_bytes(), (self.project / "main.py").read_bytes())
        self.assertTrue(Path(record["file"]).exists())


if __name__ == "__main__":
    unittest.main()
