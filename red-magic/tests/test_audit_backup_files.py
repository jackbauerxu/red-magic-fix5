"""Real encrypted imports and conservative registered-file lifecycle changes."""
import hashlib
import io
import os
from pathlib import Path
import stat
import types
import unittest
import uuid
from unittest import mock

from provisioning import audit_backup_files as files, audit_recovery
from provisioning.common import private_dir, write_json, write_private
from tests.test_audit_recovery import AuditBackupFixture, PASSWORD


class BackupFilesTests(AuditBackupFixture):
    def setUp(self):
        super().setUp()
        self.original = self.backup()
        self.ciphertext = self.output.read_bytes()
        self.identifier = str(uuid.uuid4())
        self.filename = "Red-Magic-Audit-" + self.identifier + ".rma"
        self.active = self.state / files.ACTIVE / self.filename
        self.archived = self.state / files.ARCHIVED / self.filename
        self.digest = hashlib.sha256(self.ciphertext).hexdigest()

    def imported(self, *, password=PASSWORD, stream=None, size=None):
        return files.import_backup(self.state, self.identifier,
            stream if stream is not None else io.BytesIO(self.ciphertext),
            size=len(self.ciphertext) if size is None else size, passphrase=password)

    def move(self, source="active", **overrides):
        return files.move_backup(self.state, self.identifier, source=source,
            expected_size=overrides.get("size", len(self.ciphertext)),
            expected_sha256=overrides.get("sha256", self.digest))

    def delete(self, **overrides):
        return files.delete_backup(self.state, self.identifier,
            expected_size=overrides.get("size", len(self.ciphertext)),
            expected_sha256=overrides.get("sha256", self.digest), missing_ok=overrides.get("missing_ok", False))

    def status(self, verify=False):
        return files.storage_status(self.state, self.identifier,
            expected_size=len(self.ciphertext), expected_sha256=self.digest, verify_hash=verify)

    def assert_file_error(self, reason, function, *args, mutated=False, **kwargs):
        with self.assertRaises(files.BackupFileError) as caught:
            function(*args, **kwargs)
        self.assertEqual(caught.exception.reason, reason)
        self.assertEqual(caught.exception.mutation_started, mutated)
        self.assertNotIn(PASSWORD, str(caught.exception))
        self.assertNotIn(self.admin_token, str(caught.exception))
        return caught.exception

    def test_real_import_validates_ciphertext_and_keeps_original_installation(self):
        config = (self.state / "installation.json").read_bytes()
        with mock.patch.object(audit_recovery, "_extract", side_effect=AssertionError("no plaintext extraction")), \
                mock.patch.object(audit_recovery, "_check_sqlite", side_effect=AssertionError("preview is not restore")):
            result = self.imported()
        self.assertEqual(set(result), {"backup_id", "filename", "size", "sha256", "files", "created_at"})
        self.assertEqual(result["backup_id"], self.identifier)
        self.assertEqual(result["sha256"], self.digest)
        self.assertEqual(result["files"], self.original["files"])
        self.assertEqual(result["created_at"], self.original["created_at"])
        self.assertEqual(self.active.read_bytes(), self.ciphertext)
        self.assertEqual(self.active.stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.active.stat().st_nlink, 1)
        self.assertEqual(list(self.active.parent.iterdir()), [self.active])
        self.assertNotIn(self.event["text"].encode(), self.active.read_bytes())
        self.assertEqual(config, (self.state / "installation.json").read_bytes())
        self.assertEqual(self.store.get_event(self.admin, self.event["event_id"], customer_id="alice")["text"], self.event["text"])

    def test_stream_is_read_in_bounded_chunks_without_consuming_another_body(self):
        calls = []
        payload = io.BytesIO(self.ciphertext + b"NEXT-HTTP-BODY")
        class Reader:
            def read(inner, count):
                calls.append(count)
                return payload.read(min(count, 117))
        self.imported(stream=Reader())
        self.assertTrue(all(0 < count <= files.CHUNK for count in calls))
        self.assertEqual(payload.read(), b"NEXT-HTTP-BODY")

    def test_wrong_password_and_corrupt_ciphertext_leave_no_upload_file(self):
        self.assert_file_error("decryption_failed", self.imported, password="wrong-passphrase-12345")
        self.assertEqual(list(self.active.parent.iterdir()), [])
        corrupted = bytearray(self.ciphertext); corrupted[-1] ^= 1
        self.assert_file_error("decryption_failed", self.imported, stream=io.BytesIO(corrupted))
        self.assertEqual(list(self.active.parent.iterdir()), [])

    def test_authenticated_bad_manifest_is_not_registered(self):
        modified = self.root / "bad-manifest.rma"
        self.edit_manifest(lambda value: value["entries"][0].update(sha256="0" * 64), modified)
        data = modified.read_bytes()
        self.assert_file_error("invalid_archive", self.imported, stream=io.BytesIO(data), size=len(data))
        self.assertEqual(list(self.active.parent.iterdir()), [])

    def test_invalid_ids_sizes_and_passwords_never_read_stream(self):
        stream = mock.Mock()
        for identifier in ("../outside", None, str(uuid.uuid1()), self.identifier.upper()):
            self.assert_file_error("invalid_request", files.import_backup, self.state, identifier,
                stream, size=len(self.ciphertext), passphrase=PASSWORD)
        for size in (None, 0, -1, True):
            self.assert_file_error("invalid_request", self.imported, stream=stream, size=size if size is not None else 0)
        self.assert_file_error("import_too_large", self.imported, stream=stream, size=files.MAX_ENCRYPTED + 1)
        for password in ("short", PASSWORD + "\n", "x" * 1025, "\ud800" * 20):
            self.assert_file_error("invalid_passphrase", self.imported, stream=stream, password=password)
        stream.read.assert_not_called()
        self.assertFalse(self.active.parent.exists())

    def test_short_stream_is_cleaned_without_publishing(self):
        self.assert_file_error("import_incomplete", self.imported, stream=io.BytesIO(self.ciphertext[:-5]))
        self.assertEqual(list(self.active.parent.iterdir()), [])

    def test_stream_that_returns_more_than_requested_is_rejected(self):
        class Oversized:
            def read(inner, count):
                return b"x" * (count + 1)
        self.assert_file_error("import_too_large", self.imported, stream=Oversized())
        self.assertEqual(list(self.active.parent.iterdir()), [])

    def test_stream_timeouts_and_errors_are_fixed_and_do_not_leak_details(self):
        class UploadFailure(Exception):
            reason = "backup_upload_timeout"
        stream = mock.Mock()
        for exception, reason in ((TimeoutError(PASSWORD), "import_timeout"),
                                  (UploadFailure(self.admin_token), "import_timeout"),
                                  (OSError(PASSWORD), "backup_failed")):
            stream.read.side_effect = exception
            self.assert_file_error(reason, self.imported, stream=stream)
            self.assertEqual(list(self.active.parent.iterdir()), [])
        UploadFailure.reason = "backup_upload_incomplete"
        stream.read.side_effect = UploadFailure(PASSWORD)
        self.assert_file_error("import_incomplete", self.imported, stream=stream)

    def test_declared_space_plus_reserve_is_checked_before_read(self):
        stream = mock.Mock()
        with mock.patch.object(files.shutil, "disk_usage", return_value=types.SimpleNamespace(free=len(self.ciphertext) + files.RESERVE - 1)):
            self.assert_file_error("insufficient_space", self.imported, stream=stream)
        stream.read.assert_not_called()
        self.assertEqual(list(self.active.parent.iterdir()), [])
        self.assertEqual(self.output.read_bytes(), self.ciphertext)

    def test_unmeasurable_space_is_not_treated_as_unlimited(self):
        with mock.patch.object(files.shutil, "disk_usage", side_effect=OSError(PASSWORD)):
            self.assert_file_error("space_unavailable", self.imported)
        for free in (-1, None, True):
            with mock.patch.object(files.shutil, "disk_usage", return_value=types.SimpleNamespace(free=free)):
                self.assert_file_error("space_unavailable", self.imported)
        self.assertEqual(list(self.active.parent.iterdir()), [])

    def test_existing_active_or_archived_target_is_never_overwritten(self):
        self.imported()
        stream = mock.Mock()
        self.assert_file_error("output_exists", self.imported, stream=stream)
        self.move()
        self.assert_file_error("output_exists", self.imported, stream=stream)
        stream.read.assert_not_called()
        self.assertEqual(self.archived.read_bytes(), self.ciphertext)

    def test_import_after_publication_fsync_failure_is_unknown_and_keeps_ciphertext(self):
        original_sync = files.os.fsync
        fault = {"done": False}
        def fail_once(fd):
            if self.active.exists() and not fault["done"]:
                fault["done"] = True
                raise OSError(PASSWORD)
            return original_sync(fd)
        with mock.patch.object(files.os, "fsync", side_effect=fail_once):
            self.assert_file_error("operation_result_unknown", self.imported, mutated=True)
        self.assertTrue(fault["done"])
        self.assertEqual(self.active.read_bytes(), self.ciphertext)
        self.assertEqual(self.active.stat().st_nlink, 1)

    def close_failure(self, action, *, directory=False):
        if action != "import":
            self.imported()
        if action == "delete":
            self.move()
        original_close = files.os.close
        injected = {"done": False}
        def fail_after_close(fd):
            info = os.fstat(fd)
            published = (self.active.exists() if action == "import" else self.archived.exists()
                         if action == "move" else not self.archived.exists() and not self.active.exists())
            matches_kind = stat.S_ISDIR(info.st_mode) if directory else stat.S_ISREG(info.st_mode)
            original_close(fd)
            if matches_kind and published and not injected["done"]:
                injected["done"] = True
                raise OSError(PASSWORD)
        operation = {"import": self.imported, "move": self.move, "delete": self.delete}[action]
        with mock.patch.object(files.os, "close", side_effect=fail_after_close):
            self.assert_file_error("operation_result_unknown", operation, mutated=True)
        self.assertTrue(injected["done"])
        if action == "import":
            self.assertEqual(self.active.read_bytes(), self.ciphertext)
        elif action == "move":
            self.assertEqual(self.archived.read_bytes(), self.ciphertext)
            self.assertFalse(self.active.exists())
        else:
            self.assertFalse(self.active.exists()); self.assertFalse(self.archived.exists())

    def test_import_final_file_close_failure_is_unknown(self):
        self.close_failure("import")

    def test_move_final_file_close_failure_is_unknown(self):
        self.close_failure("move")

    def test_delete_final_file_close_failure_is_unknown(self):
        self.close_failure("delete")

    def test_import_final_directory_close_failure_is_unknown(self):
        self.close_failure("import", directory=True)

    def test_import_detects_temporary_inode_replacement_and_keeps_foreign_file(self):
        original_inspect = audit_recovery.inspect_backup
        replacement = b"FOREIGN-FILE-DO-NOT-DELETE"
        def exchange(filename, password):
            result = original_inspect(filename, password)
            original = Path(filename)
            original.rename(self.root / "held-original.rma")
            write_private(original, replacement)
            return result
        with mock.patch.object(audit_recovery, "inspect_backup", side_effect=exchange):
            self.assert_file_error("operation_result_unknown", self.imported, mutated=True)
        self.assertFalse(self.active.exists())
        self.assertEqual([item.read_bytes() for item in self.active.parent.iterdir()], [replacement])
        self.assertEqual((self.root / "held-original.rma").read_bytes(), self.ciphertext)

    def test_import_rejects_in_place_change_after_inspect_even_if_mtime_restored(self):
        original_inspect = audit_recovery.inspect_backup
        def change_after_inspect(filename, password):
            result = original_inspect(filename, password)
            before = Path(filename).stat()
            changed = bytearray(Path(filename).read_bytes()); changed[-1] ^= 1
            Path(filename).write_bytes(changed)
            os.utime(filename, ns=(before.st_atime_ns, before.st_mtime_ns))
            return result
        with mock.patch.object(audit_recovery, "inspect_backup", side_effect=change_after_inspect):
            self.assert_file_error("backup_unavailable", self.imported)
        self.assertFalse(self.active.exists())
        self.assertEqual(list(self.active.parent.iterdir()), [])

    def test_installation_path_and_directory_ownership_are_checked(self):
        other = private_dir(self.root / "other-installation")
        write_json(other / "installation.json", self.config)
        self.assert_file_error("state_invalid", files.import_backup, other, self.identifier,
            io.BytesIO(self.ciphertext), size=len(self.ciphertext), passphrase=PASSWORD)
        self.state.chmod(0o755)
        try:
            self.assert_file_error("state_invalid", self.imported)
        finally:
            self.state.chmod(0o700)
        self.assertFalse((other / files.ACTIVE).exists())

    def test_storage_directories_and_installation_may_not_be_symlinks(self):
        outside = private_dir(self.root / "outside")
        self.active.parent.symlink_to(outside, target_is_directory=True)
        self.assert_file_error("state_invalid", self.imported)
        self.active.parent.unlink()
        self.archived.parent.symlink_to(outside, target_is_directory=True)
        self.assert_file_error("state_invalid", self.imported)
        self.archived.parent.unlink()
        alias = self.root / "alias"
        alias.symlink_to(self.state, target_is_directory=True)
        self.assert_file_error("state_invalid", files.storage_status, alias, self.identifier,
            expected_size=len(self.ciphertext), expected_sha256=self.digest)
        self.assertEqual(list(outside.iterdir()), [])

    def test_directory_replacement_during_upload_does_not_publish_elsewhere(self):
        original = io.BytesIO(self.ciphertext)
        moved = self.state / "moved-private-backups"
        class Reader:
            def read(inner, count):
                if not moved.exists():
                    self.active.parent.rename(moved)
                    private_dir(self.active.parent)
                return original.read(count)
        self.assert_file_error("state_invalid", self.imported, stream=Reader())
        self.assertEqual(list(self.active.parent.iterdir()), [])
        self.assertEqual(list(moved.iterdir()), [])

    def test_archive_unarchive_roundtrip_keeps_ciphertext_and_other_files(self):
        record = self.imported()
        other = self.active.parent / "unrelated-private-file"
        write_private(other, b"preserve")
        archived = self.move()
        self.assertEqual(archived["storage"], "archived")
        self.assertFalse(self.active.exists())
        self.assertEqual(self.archived.read_bytes(), self.ciphertext)
        self.assertEqual(self.archived.stat().st_nlink, 1)
        active = self.move("archived")
        self.assertEqual(active["storage"], "active")
        self.assertEqual(active["sha256"], record["sha256"])
        self.assertFalse(self.archived.exists())
        self.assertEqual(self.active.read_bytes(), self.ciphertext)
        self.assertEqual(other.read_bytes(), b"preserve")
        self.assertFalse(any(name.name.startswith(".red-magic-transfer-") for name in self.active.parent.iterdir()))

    def test_archive_and_delete_require_registered_size_and_hash(self):
        self.imported()
        self.assert_file_error("backup_unavailable", self.move, sha256="0" * 64)
        self.assert_file_error("backup_unavailable", self.move, size=len(self.ciphertext) + 1)
        self.assertTrue(self.active.exists())
        self.move()
        self.assert_file_error("backup_unavailable", self.delete, sha256="0" * 64)
        self.assert_file_error("backup_unavailable", self.delete, size=len(self.ciphertext) + 1)
        self.assertEqual(self.archived.read_bytes(), self.ciphertext)

    def test_same_bytes_inode_replacement_while_hashing_is_rejected(self):
        self.imported()
        original_hash = files._hash_fd
        changed = {"done": False}
        def swap(fd, *args, **kwargs):
            original_hash(fd, *args, **kwargs)
            if not changed["done"]:
                changed["done"] = True
                self.active.rename(self.root / "before-exchange.rma")
                write_private(self.active, self.ciphertext)
        with mock.patch.object(files, "_hash_fd", side_effect=swap):
            self.assert_file_error("backup_unavailable", self.move)
        self.assertEqual(self.active.read_bytes(), self.ciphertext)
        self.assertFalse(self.archived.exists())

    def test_move_rejects_in_place_change_after_hash_even_if_mtime_restored(self):
        self.imported()
        original_hash = files._hash_fd
        def change_after_hash(fd, *args, **kwargs):
            original_hash(fd, *args, **kwargs)
            before = self.active.stat()
            changed = bytearray(self.active.read_bytes()); changed[-1] ^= 1
            self.active.write_bytes(changed)
            os.utime(self.active, ns=(before.st_atime_ns, before.st_mtime_ns))
        with mock.patch.object(files, "_hash_fd", side_effect=change_after_hash):
            self.assert_file_error("backup_unavailable", self.move)
        self.assertTrue(self.active.exists())
        self.assertFalse(self.archived.exists())

    def test_source_replacement_at_claim_is_preserved_instead_of_deleted(self):
        self.imported(); self.move()
        original_rename = files.os.rename
        foreign = b"FOREIGN-ARCHIVED-CONTENT"
        changed = {"done": False}
        def swap_then_claim(src, dst, *args, **kwargs):
            if src == self.filename and kwargs.get("src_dir_fd") is not None and not changed["done"]:
                changed["done"] = True
                original_rename(self.archived, self.root / "original-before-claim.rma")
                write_private(self.archived, foreign)
            return original_rename(src, dst, *args, **kwargs)
        with mock.patch.object(files.os, "rename", side_effect=swap_then_claim):
            self.assert_file_error("operation_result_unknown", self.delete, mutated=True)
        preserved = list(self.archived.parent.glob(".red-magic-transfer-*/*"))
        self.assertEqual([item.read_bytes() for item in preserved], [foreign])
        self.assertEqual((self.root / "original-before-claim.rma").read_bytes(), self.ciphertext)
        self.assertEqual(self.status()["storage"], "ambiguous")
        self.assert_file_error("backup_unavailable", self.delete, missing_ok=True)

    def test_target_racing_with_move_publication_is_not_overwritten(self):
        self.imported()
        original_link = files.os.link
        foreign = b"ALREADY-EXISTING-TARGET"
        def race(src, dst, *args, **kwargs):
            write_private(self.archived, foreign)
            return original_link(src, dst, *args, **kwargs)
        with mock.patch.object(files.os, "link", side_effect=race):
            self.assert_file_error("operation_result_unknown", self.move, mutated=True)
        self.assertEqual(self.archived.read_bytes(), foreign)
        held = list(self.active.parent.glob(".red-magic-transfer-*/*"))
        self.assertEqual([item.read_bytes() for item in held], [self.ciphertext])
        self.assertEqual(self.status()["storage"], "ambiguous")

    def test_symlink_hardlink_directory_and_public_mode_cannot_move_or_delete(self):
        self.imported()
        external = self.root / "other-link.rma"
        os.link(self.active, external)
        self.assert_file_error("backup_unavailable", self.move)
        external.unlink()
        self.active.chmod(0o644)
        self.assert_file_error("backup_unavailable", self.move)
        self.active.chmod(0o600)
        self.active.rename(external)
        self.active.symlink_to(external)
        self.assert_file_error("backup_unavailable", self.move)
        self.active.unlink(); private_dir(self.active)
        self.assert_file_error("backup_unavailable", self.move)
        self.active.rmdir(); external.rename(self.active)
        self.move()
        os.link(self.archived, external)
        self.assert_file_error("backup_unavailable", self.delete)
        external.unlink(); self.archived.rename(external); self.archived.symlink_to(external)
        self.assert_file_error("backup_unavailable", self.delete)
        self.assertEqual(external.read_bytes(), self.ciphertext)

    def test_move_postpublication_fsync_failure_is_unknown_with_ciphertext_kept(self):
        self.imported()
        original_sync = files.os.fsync
        def fail_after_publication(fd):
            if self.archived.exists():
                raise OSError(PASSWORD)
            return original_sync(fd)
        with mock.patch.object(files.os, "fsync", side_effect=fail_after_publication):
            self.assert_file_error("operation_result_unknown", self.move, mutated=True)
        self.assertEqual(self.archived.read_bytes(), self.ciphertext)
        self.assertEqual(self.status()["storage"], "ambiguous")

    def test_delete_only_archived_ciphertext_and_report_already_missing(self):
        self.imported()
        self.assert_file_error("backup_unavailable", self.delete, missing_ok=True)
        self.move()
        other = self.archived.parent / "someone-else.rma"
        write_private(other, b"not-registered")
        result = self.delete()
        self.assertEqual(result, {"backup_id": self.identifier, "filename": self.filename,
                                  "status": "deleted", "already_missing": False})
        self.assertFalse(self.archived.exists())
        self.assertEqual(other.read_bytes(), b"not-registered")
        self.assert_file_error("backup_not_found", self.delete)
        self.assertTrue(self.delete(missing_ok=True)["already_missing"])
        self.assertEqual(self.output.read_bytes(), self.ciphertext)

    def test_delete_postunlink_sync_failure_is_unknown_not_rolled_back(self):
        self.imported(); self.move()
        original_sync, original_unlink = files.os.fsync, files.os.unlink
        deleted = {"done": False}
        def remove(*args, **kwargs):
            result = original_unlink(*args, **kwargs)
            if args[0] == self.filename:
                deleted["done"] = True
            return result
        def fail_after_unlink(fd):
            if deleted["done"]:
                raise OSError(PASSWORD)
            return original_sync(fd)
        with mock.patch.object(files.os, "unlink", side_effect=remove), \
                mock.patch.object(files.os, "fsync", side_effect=fail_after_unlink):
            self.assert_file_error("operation_result_unknown", self.delete, mutated=True)
        self.assertTrue(deleted["done"])
        self.assertFalse(self.archived.exists())
        self.assertEqual(self.status()["storage"], "ambiguous")

    def test_missing_status_is_read_only_and_missing_delete_does_not_create_folders(self):
        initial = set(self.state.iterdir())
        self.assertEqual(self.status(), {"storage": "missing", "active_exists": False,
                                        "archived_exists": False, "integrity_verified": False})
        self.assertTrue(self.delete(missing_ok=True)["already_missing"])
        self.assertEqual(set(self.state.iterdir()), initial)

    def test_listing_does_not_hash_but_explicit_reconciliation_does(self):
        self.imported()
        with mock.patch.object(files, "_hash_fd", side_effect=AssertionError("listing must not hash")):
            result = self.status()
        self.assertEqual(result["storage"], "active")
        self.assertFalse(result["integrity_verified"])
        verified = self.status(True)
        self.assertTrue(verified["integrity_verified"])
        changed = bytearray(self.ciphertext); changed[-1] ^= 1
        self.active.write_bytes(changed)
        self.assertEqual(self.status()["storage"], "active")
        self.assertEqual(self.status(True)["storage"], "ambiguous")

    def test_dual_locations_and_interrupted_transfer_are_ambiguous(self):
        self.imported()
        private_dir(self.archived.parent); write_private(self.archived, self.ciphertext)
        result = self.status(True)
        self.assertEqual(result["storage"], "ambiguous")
        self.assertFalse(result["integrity_verified"])
        self.assert_file_error("output_exists", self.move)
        self.assert_file_error("backup_unavailable", self.delete)
        self.active.unlink(); self.archived.unlink()
        private_dir(self.active.parent / (".red-magic-transfer-" + self.identifier + "-interrupted"))
        self.assertEqual(self.status()["storage"], "ambiguous")
        self.assert_file_error("backup_unavailable", self.delete, missing_ok=True)

    def test_missing_expected_file_never_selects_another_backup(self):
        self.imported()
        another = str(uuid.uuid4())
        self.assert_file_error("backup_not_found", files.move_backup, self.state, another, source="active",
            expected_size=len(self.ciphertext), expected_sha256=self.digest)
        self.assert_file_error("backup_not_found", files.delete_backup, self.state, another,
            expected_size=len(self.ciphertext), expected_sha256=self.digest)
        self.assertEqual(self.active.read_bytes(), self.ciphertext)


if __name__ == "__main__":
    unittest.main()
