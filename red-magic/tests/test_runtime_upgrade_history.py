"""Real preserved-history directories, native locks and fail-closed archives.

Only synthetic records are used. The audit fixture runs real SQLite staging
migrations. Desk publisher, service-manager and sandbox checks remain explicit
test doubles; this suite is not production signing or target-host acceptance.
"""
import argparse
from contextlib import contextmanager, redirect_stdout
import ctypes
import errno
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
from unittest import mock

from provisioning import compatibility_cli, desk_engine_upgrade as engine, desk_isolation
from provisioning import managed_runtime_updates as updates, managed_services, runtime_repair
from provisioning import runtime_upgrade_history as history
from provisioning.common import SetupError, lock, private_dir, read_private, write_json, write_private
from tests import test_desk_engine_upgrade as engine_tests
from tests import test_managed_runtime_updates as audit_tests


class Interrupted(BaseException):
    pass


class RuntimeHistoryFixture:
    def setUp(self):
        fixture_class = audit_tests.Fixture if self.role == "audit" else engine_tests.DeskEngineTests
        self.fixture = fixture_class("runTest")
        self.fixture.setUp(); self.addCleanup(self.fixture.doCleanups)
        self.state = self.fixture.state
        # Production engine dispatch is always inside this managed policy root.
        updates.configure(self.state, self.role)
        self.folder = self.state / "runtime-updates"
        if self.role == "desk":
            self.folder /= "desk-engine"
        self.active = self.folder / ("schema-transactions" if self.role == "audit" else "transactions")
        self.archived = self.folder / ("schema-archived-transactions" if self.role == "audit" else "archived-transactions")
        self.pointer = self.folder / ("schema.json" if self.role == "audit" else "pending.json")
        self.installation = self.state / ("installation.json" if self.role == "audit" else "instance/instance.json")
        history._tickets.clear(); self.addCleanup(history._tickets.clear)
        binding = mock.patch.object(desk_isolation, "check_instance", return_value={"status": "bound"})
        self.binding = binding.start(); self.addCleanup(binding.stop)
        self.version = 330

    def make_history(self, count=2):
        identifiers = []
        for _ in range(count):
            if self.role == "audit":
                if self.fixture.schema() != "1":
                    self.fixture.legacy()
                result = updates.run(self.state, "audit")
                self.assertEqual(result["status"], "completed", result)
                record = updates._schema_record(self.state)
            else:
                with mock.patch.object(engine.claude_setup, "_small", return_value=f"2.1.{self.version}".encode()):
                    result = engine.run(self.state)
                self.assertEqual(result["status"], "updated", result)
                record = engine._record(self.state)
                self.version += 1
            identifiers.append(record["transaction"])
        return identifiers

    def contents(self, folder):
        return {str(file.relative_to(folder)): file.read_bytes()
                for file in folder.rglob("*") if file.is_file()}

    def preview(self, identifier):
        return history.preview(self.state, self.role, identifier)

    def archive(self, confirmation, **kwargs):
        return history.archive(self.state, self.role, confirmation, confirmed=True, **kwargs)

    def assert_error(self, reason, operation, *args, **kwargs):
        with self.assertRaises(history.HistoryError) as caught:
            operation(*args, **kwargs)
        self.assertEqual(caught.exception.reason, reason)
        return caught.exception

    def selected_payload(self, transaction):
        return (self.active / transaction / "previous/encryption.key" if self.role == "audit"
                else self.active / transaction / "previous-instance.json")


class RuntimeHistoryCases(RuntimeHistoryFixture):
    def test_missing_and_empty_installation_read_only(self):
        missing = self.state.parent / "not-created"
        self.assertEqual(history.snapshot(missing, self.role)["status"], "not_prepared")
        self.assertFalse(missing.exists())
        before = self.contents(self.state)
        result = history.snapshot(self.state, self.role)
        self.assertEqual(result["active_count"], 0)
        self.assertEqual(result["capacities"], {"active": 8, "archived": 128})
        self.assertEqual(before, self.contents(self.state))
        self.assertFalse(self.active.exists()); self.assertFalse(self.archived.exists())
        self.assert_error("not_prepared", self.preview, "a" * 32)

    def test_snapshot_reads_metadata_but_does_not_hash_or_read_database_or_keys(self):
        old, latest = self.make_history()
        before = self.contents(self.state)
        original = history._hash_file
        def metadata(file, maximum, *, contents):
            self.assertFalse(contents)
            return original(file, maximum, contents=contents)
        original_read = history.read_private
        def safe_read(file, **kwargs):
            self.assertNotIn(Path(file).name, {"encryption.key", "audit.sqlite3"})
            self.assertNotIn("secrets", Path(file).parts)
            return original_read(file, **kwargs)
        with mock.patch.object(history, "_hash_file", side_effect=metadata), \
             mock.patch.object(history, "read_private", side_effect=safe_read):
            result = history.snapshot(self.state, self.role)
        self.assertEqual(before, self.contents(self.state))
        rows = {row["transaction_id"]: row for row in result["active"]}
        self.assertTrue(rows[old]["can_archive"]); self.assertFalse(rows[latest]["can_archive"])
        self.assertTrue(all(row["record_verified"] for row in rows.values()))
        self.assertFalse(self.archived.exists()); self.binding.assert_not_called()

    def test_archive_preserves_original_bytes_inode_current_configuration_and_latest(self):
        old, latest = self.make_history()
        previous = self.contents(self.active / old)
        inode = (self.active / old).stat().st_ino
        current = self.contents(self.state / ("data" if self.role == "audit" else "instance"))
        installation, pointer = read_private(self.installation), read_private(self.pointer)
        confirmation = self.preview(old)
        result = self.archive(confirmation, expected_preview=confirmation["preview_digest"])
        self.assertEqual(result["status"], "archived")
        self.assertEqual(result["active_count"], 1); self.assertEqual(result["archived_count"], 1)
        self.assertTrue(result["durability_reverified"])
        self.assertEqual(result["storage_reclaimed_bytes"], 0)
        for field in ("customer_data_modified", "service_started", "requests_replayed", "runtime_applied"):
            self.assertFalse(result[field])
        self.assertFalse((self.active / old).exists()); self.assertTrue((self.active / latest).is_dir())
        self.assertEqual((self.archived / old).stat().st_ino, inode)
        self.assertEqual(previous, self.contents(self.archived / old))
        self.assertEqual(current, self.contents(self.state / ("data" if self.role == "audit" else "instance")))
        self.assertEqual(installation, read_private(self.installation)); self.assertEqual(pointer, read_private(self.pointer))
        if self.role == "desk":
            self.fixture.preserved()
        self.assertEqual(self.archive(confirmation)["status"], "already_archived")

    def test_archive_frees_one_of_eight_slots_for_real_next_upgrade(self):
        identifiers = self.make_history(8)
        before = history.snapshot(self.state, self.role)
        self.assertEqual(before["available_active_slots"], 0)
        if self.role == "audit":
            self.fixture.legacy()
            blocked = updates.run(self.state, "audit")
            self.assertEqual(blocked["components"][-1]["reason"], "audit_migration_history_full")
        else:
            with mock.patch.object(engine.claude_setup, "_small", return_value=f"2.1.{self.version}".encode()):
                with self.assertRaisesRegex(engine.EngineUpgradeError, "desk_engine_history_full"):
                    engine.run(self.state)
        preserved = self.contents(self.active / identifiers[0])
        self.archive(self.preview(identifiers[0]))
        self.assertEqual(history.snapshot(self.state, self.role)["available_active_slots"], 1)
        newest = self.make_history(1)[0]
        after = history.snapshot(self.state, self.role)
        self.assertEqual(after["active_count"], 8); self.assertEqual(after["archived_count"], 1)
        self.assertEqual(after["latest_transaction_id"], newest)
        self.assertEqual(preserved, self.contents(self.archived / identifiers[0]))

    def test_stateless_preview_is_stable_without_exhausting_tickets(self):
        old, _ = self.make_history()
        expected = history.inspect_preview(self.state, self.role, old)
        for _ in range(history.MAX_PREVIEWS + 2):
            self.assertEqual(expected, history.inspect_preview(self.state, self.role, old))
        self.assertEqual(history._tickets, {})
        self.assertNotIn("ticket", expected); self.assertNotIn("expires_at", expected)
        first, second = self.preview(old), self.preview(old)
        self.assertEqual(first["preview_digest"], expected["preview_digest"])
        self.assertEqual(first["preview_digest"], second["preview_digest"])
        self.assertNotEqual(first["ticket"], second["ticket"])

    def test_latest_and_unfinished_transactions_remain_protected(self):
        old, latest = self.make_history()
        self.assert_error("latest_protected", self.preview, latest)
        record = json.loads(read_private(self.active / old / "transaction.json"))
        write_json(self.active / old / "transaction.json", {**record, "phase": "prepared"})
        self.assert_error("unfinished_protected", self.preview, old)
        row = next(row for row in history.snapshot(self.state, self.role)["active"] if row["transaction_id"] == old)
        self.assertFalse(row["can_archive"])
        write_json(self.active / old / "transaction.json", record)
        pending = json.loads(read_private(self.pointer))
        pending["phase"] = "prepared"
        write_json(self.pointer, pending); write_json(self.active / latest / "transaction.json", pending)
        self.assert_error("unfinished_protected", self.preview, old)

    def test_confirmation_role_scope_and_digest_are_required_and_not_permissions(self):
        old, _ = self.make_history()
        confirmation = self.preview(old)
        self.assert_error("preview_required", history.archive, self.state, self.role, confirmation)
        self.assert_error("preview_required", history.archive, self.state, self.role,
                          {"preview_digest": confirmation["preview_digest"]}, confirmed=True)
        self.assert_error("preview_changed", self.archive, confirmation, expected_preview="0" * 64)
        self.assert_error("preview_changed", history.archive, self.state, "desk" if self.role == "audit" else "audit",
                          confirmation, confirmed=True)
        forged = {**confirmation, "phase": "failed"}
        self.assert_error("preview_changed", self.archive, forged)
        history._tickets.clear()
        self.assert_error("preview_expired", self.archive, confirmation)
        self.assertTrue((self.active / old).exists()); self.assertFalse(self.archived.exists())

    def test_new_generation_and_identical_latest_journal_replacement_invalidate_preview(self):
        old, latest = self.make_history()
        for file in (self.installation, self.pointer, self.active / latest / "transaction.json"):
            with self.subTest(file=file.name):
                confirmation = self.preview(old)
                write_private(file, read_private(file))
                self.assert_error("preview_changed", self.archive, confirmation)
        confirmation = self.preview(old)
        self.make_history(1)
        self.assert_error("preview_changed", self.archive, confirmation)
        self.assertTrue((self.active / old).exists())

    def test_identical_selected_file_and_directory_replacements_invalidate_preview(self):
        old, _ = self.make_history()
        file = self.selected_payload(old)
        confirmation = self.preview(old)
        write_private(file, read_private(file))
        self.assert_error("preview_changed", self.archive, confirmation)
        confirmation = self.preview(old)
        directory = self.active / old
        temporary = self.state / "retained-original"
        directory.rename(temporary)
        shutil.copytree(temporary, directory)
        self.assert_error("preview_changed", self.archive, confirmation)
        self.assertEqual(self.contents(directory), self.contents(temporary))

    def test_real_maintenance_locks_and_running_service_block_archive(self):
        old, _ = self.make_history()
        confirmation = self.preview(old)
        context = history._context(self.state, self.role)
        for folder in history._locks(context):
            with self.subTest(lock=folder.name), lock(folder):
                self.assert_error("operation_busy", self.archive, confirmation)
        with mock.patch.object(managed_services, "status", return_value={"status": "running", "active": True,
                "process_id": os.getpid() + 1, "runtime_verified": True}), mock.patch.object(managed_services, "stop") as stop:
            self.assert_error("operation_busy", self.archive, confirmation)
        stop.assert_not_called(); self.assertFalse(self.archived.exists())

    def test_service_and_contents_are_rechecked_under_actual_locks(self):
        old, _ = self.make_history()
        confirmation = self.preview(old)
        stopped = runtime_repair._stopped
        calls = []
        def changed_service(state, role):
            calls.append(1)
            if len(calls) == 2:
                raise runtime_repair.RuntimeRepairError("service_running")
            return stopped(state, role)
        with mock.patch.object(runtime_repair, "_stopped", side_effect=changed_service):
            self.assert_error("operation_busy", self.archive, confirmation)
        self.assertEqual(len(calls), 2)
        selected = self.selected_payload(old)
        original_lock = history.lock
        triggered = []
        @contextmanager
        def replace_inside_lock(directory):
            with original_lock(directory):
                if not triggered:
                    write_private(selected, read_private(selected)); triggered.append(True)
                yield
        with mock.patch.object(history, "lock", side_effect=replace_inside_lock):
            self.assert_error("preview_changed", self.archive, self.preview(old))
        self.assertTrue((self.active / old).exists())

    def test_selected_payload_links_permissions_special_files_and_escape_fail_closed(self):
        old, _ = self.make_history()
        file = self.selected_payload(old)
        raw = read_private(file)
        external = self.state / "external-private-copy"
        write_private(external, raw)
        for kind in ("symlink", "hardlink", "public", "fifo"):
            with self.subTest(kind=kind):
                file.unlink()
                if kind == "symlink":
                    file.symlink_to(external)
                elif kind == "hardlink":
                    os.link(external, file)
                elif kind == "fifo":
                    os.mkfifo(file, 0o600)
                else:
                    write_private(file, raw); file.chmod(0o644)
                self.assert_error("state_invalid", self.preview, old)
                file.unlink(); write_private(file, raw)
        folder = self.active / old
        folder.chmod(0o755)
        self.assert_error("state_invalid", self.preview, old)
        folder.chmod(0o700)
        self.assert_error("state_invalid", self.preview, "../" + old)
        self.assertEqual(read_private(external), raw)

    def test_foreign_identity_and_unknown_extra_payload_are_not_archived(self):
        old, _ = self.make_history()
        journal = self.active / old / "transaction.json"
        value = json.loads(read_private(journal))
        write_json(journal, {**value, "identity": "f" * 64})
        self.assert_error("state_invalid", self.preview, old)
        write_json(journal, value)
        write_private(self.active / old / "unexpected-secret", "synthetic sentinel")
        self.assert_error("state_invalid", self.preview, old)
        self.assertFalse(self.archived.exists())

    def test_archive_full_and_duplicate_ids_do_not_delete_or_overwrite(self):
        old, _ = self.make_history()
        private_dir(self.archived)
        for number in range(history.MAX_ARCHIVED):
            private_dir(self.archived / f"{number:032x}")
        before = self.contents(self.active / old)
        self.assert_error("archive_full", self.preview, old)
        self.assertEqual(before, self.contents(self.active / old))
        private_dir(self.archived / old)
        self.assert_error("archive_conflict", self.preview, old)
        self.assertTrue((self.active / old).is_dir())

    def test_native_collision_and_unsupported_rename_keep_original(self):
        old, _ = self.make_history()
        confirmation = self.preview(old)
        original = history._rename_noreplace
        def collision(source_fd, target_fd, name):
            os.mkdir(name, mode=0o700, dir_fd=target_fd)
            return original(source_fd, target_fd, name)
        with mock.patch.object(history, "_rename_noreplace", side_effect=collision):
            error = self.assert_error("archive_conflict", self.archive, confirmation)
        self.assertFalse(error.mutation_started); self.assertTrue((self.active / old).is_dir())
        (self.archived / old).rmdir()
        confirmation = self.preview(old)
        with mock.patch.object(history.ctypes, "CDLL", side_effect=OSError("not supported")):
            error = self.assert_error("atomic_move_unavailable", self.archive, confirmation)
        self.assertFalse(error.mutation_started); self.assertTrue((self.active / old).is_dir())

    def test_failed_sync_after_move_queries_original_id_without_second_move(self):
        old, _ = self.make_history()
        previous = self.contents(self.active / old)
        confirmation = self.preview(old)
        with mock.patch.object(history.os, "fsync", side_effect=OSError("synthetic sync failure")):
            error = self.assert_error("archive_result_unknown", self.archive, confirmation)
        self.assertTrue(error.mutation_started)
        self.assertFalse((self.active / old).exists())
        self.assertEqual(previous, self.contents(self.archived / old))
        history._tickets.clear()
        with mock.patch.object(history, "_rename_noreplace", side_effect=AssertionError("do not move again")):
            observed = history.archive_status(self.state, self.role, old)
            self.assertEqual(observed["status"], "archived_observed")
            self.assertFalse(observed["moved_now"]); self.assertFalse(observed["durability_reverified"])
            confirmed = self.archive(self.preview(old))
            self.assertEqual(confirmed["status"], "already_archived")
            self.assertTrue(confirmed["durability_reverified"])

    def test_hard_interruption_after_rename_keeps_original_id_queryable(self):
        old, _ = self.make_history()
        confirmation = self.preview(old)
        original = history._rename_noreplace
        def interrupted(*args):
            original(*args)
            raise Interrupted()
        with mock.patch.object(history, "_rename_noreplace", side_effect=interrupted), self.assertRaises(Interrupted):
            self.archive(confirmation)
        history._tickets.clear()
        self.assertEqual(history.archive_status(self.state, self.role, old)["status"], "archived_observed")
        self.assertEqual(self.archive(self.preview(old))["status"], "already_archived")

    def test_unknown_native_return_and_lock_release_reconcile_same_preview(self):
        first, second, _ = self.make_history(3)
        confirmation = self.preview(first)
        original_rename = history._rename_noreplace
        def uncertain_move(*args):
            original_rename(*args)
            raise OSError("synthetic unknown native response")
        with mock.patch.object(history, "_rename_noreplace", side_effect=uncertain_move):
            error = self.assert_error("archive_result_unknown", self.archive, confirmation)
        self.assertTrue(error.mutation_started)
        with mock.patch.object(history, "_rename_noreplace", side_effect=AssertionError("never move twice")):
            result = self.archive(confirmation, expected_preview=confirmation["preview_digest"])
        self.assertEqual(result["status"], "already_archived")
        confirmation = self.preview(second)
        original_lock = history.lock
        @contextmanager
        def uncertain_release(folder):
            with original_lock(folder):
                yield
            if folder == self.folder:
                raise OSError("synthetic unknown lock-release response")
        with mock.patch.object(history, "lock", side_effect=uncertain_release):
            error = self.assert_error("archive_result_unknown", self.archive, confirmation)
        self.assertTrue(error.mutation_started)
        self.assertEqual(self.archive(confirmation)["status"], "already_archived")

    def test_close_failure_after_rename_does_not_claim_success(self):
        old, _ = self.make_history()
        confirmation = self.preview(old)
        original, failed = os.close, []
        def after_close(fd):
            info = os.fstat(fd)
            fail = self.archived.exists() and info.st_ino == self.archived.stat().st_ino and not failed
            original(fd)
            if fail:
                failed.append(fd)
                raise OSError("synthetic unknown close response")
        with mock.patch.object(history.os, "close", side_effect=after_close):
            error = self.assert_error("archive_result_unknown", self.archive, confirmation)
        self.assertTrue(error.mutation_started); self.assertEqual(len(failed), 1)
        self.assertEqual(self.archive(confirmation)["status"], "already_archived")

    def test_full_archive_still_allows_original_id_verification(self):
        first, second, _ = self.make_history(3)
        with mock.patch.object(history, "MAX_ARCHIVED", 1):
            self.archive(self.preview(first))
            self.assert_error("archive_full", self.preview, second)
            self.assertEqual(history.archive_status(self.state, self.role, first)["status"], "archived_observed")
            self.assertEqual(self.archive(self.preview(first))["status"], "already_archived")
        self.assertTrue((self.active / second).is_dir())

    def test_archive_directory_inode_swap_and_latest_directory_swap_invalidate(self):
        old, latest = self.make_history()
        private_dir(self.archived)
        confirmation = self.preview(old)
        self.archived.rename(self.state / "retained-archive")
        private_dir(self.archived)
        self.assert_error("preview_changed", self.archive, confirmation)
        confirmation = self.preview(old)
        target = self.active / latest
        target.rename(self.state / "retained-latest")
        shutil.copytree(self.state / "retained-latest", target)
        self.assert_error("preview_changed", self.archive, confirmation)

    def test_fresh_process_reads_archived_original_id_and_same_preview_digest(self):
        old, _ = self.make_history()
        before = history.inspect_preview(self.state, self.role, old)["preview_digest"]
        script = ("import json,sys;from provisioning import runtime_upgrade_history as h;"
                  "print(json.dumps(h.inspect_preview(sys.argv[1],sys.argv[2],sys.argv[3])))")
        result = subprocess.run([sys.executable, "-c", script, str(self.state), self.role, old],
                                cwd=updates.ROOT, check=True, capture_output=True, text=True)
        self.assertEqual(json.loads(result.stdout)["preview_digest"], before)
        self.archive(self.preview(old))
        script = script.replace("inspect_preview", "archive_status")
        result = subprocess.run([sys.executable, "-c", script, str(self.state), self.role, old],
                                cwd=updates.ROOT, check=True, capture_output=True, text=True)
        value = json.loads(result.stdout)
        self.assertEqual(value["status"], "archived_observed"); self.assertFalse(value["moved_now"])


class AuditRuntimeHistoryTests(RuntimeHistoryCases, unittest.TestCase):
    role = "audit"

    def test_failed_partial_candidate_and_rolled_back_database_are_retained(self):
        self.fixture.legacy()
        with mock.patch.object(updates, "_probe_audit", side_effect=updates.ManagedUpdateError("audit_migration_probe_failed")):
            self.assertEqual(updates.run(self.state, "audit")["status"], "partial")
        failed = updates._schema_record(self.state)["transaction"]
        self.assertEqual(updates._schema_record(self.state)["phase"], "failed")
        self.make_history(1)
        retained = self.contents(self.active / failed)
        self.assertEqual(self.archive(self.preview(failed))["phase"], "failed")
        self.assertEqual(retained, self.contents(self.archived / failed))
        self.fixture.legacy()
        original_probe = updates._probe_audit
        calls = []
        def fail_after_activation(*args):
            calls.append(1)
            if len(calls) == 3:
                raise updates.ManagedUpdateError("audit_migration_probe_failed")
            return original_probe(*args)
        with mock.patch.object(updates, "_probe_audit", side_effect=fail_after_activation):
            self.assertEqual(updates.run(self.state, "audit")["status"], "partial")
        rolled_back = updates._schema_record(self.state)["transaction"]
        self.assertEqual(updates._schema_record(self.state)["phase"], "rolled_back")
        self.make_history(1)
        retained = self.contents(self.active / rolled_back)
        self.assertEqual(self.archive(self.preview(rolled_back))["phase"], "rolled_back")
        self.assertEqual(retained, self.contents(self.archived / rolled_back))

    def test_database_content_change_and_live_data_directory_swap_invalidate(self):
        old, _ = self.make_history()
        confirmation = self.preview(old)
        database = self.active / old / "previous/audit.sqlite3"
        raw = database.read_bytes()
        with database.open("r+b") as handle:
            handle.seek(len(raw) - 1); handle.write(bytes([raw[-1] ^ 1]))
        self.assert_error("preview_changed", self.archive, confirmation)
        write_private(database, raw)
        confirmation = self.preview(old)
        (self.state / "data").rename(self.state / "retained-data")
        shutil.copytree(self.state / "retained-data", self.state / "data")
        self.assert_error("preview_changed", self.archive, confirmation)

    def test_database_filename_cannot_hide_nested_directory_payload(self):
        old, _ = self.make_history()
        database = self.active / old / "previous/audit.sqlite3"
        database.rename(self.state / "retained-database")
        private_dir(database)
        write_private(database / "unknown-payload", "synthetic extra")
        self.assert_error("state_invalid", self.preview, old)
        self.assertFalse(self.archived.exists())


class DeskRuntimeHistoryTests(RuntimeHistoryCases, unittest.TestCase):
    role = "desk"

    def test_unbound_customer_never_creates_binding_or_moves_history(self):
        old, _ = self.make_history()
        self.binding.return_value = {"status": "different_customer"}
        with mock.patch.object(desk_isolation, "ensure_binding") as register:
            self.assert_error("unbound", self.archive, self.preview(old))
        register.assert_not_called(); self.assertFalse(self.archived.exists())
        self.fixture.preserved()

    def test_failed_and_rolled_back_engine_preserve_all_application_files(self):
        self.fixture.probe.side_effect = [None, SetupError("synthetic failed health")]
        self.assertEqual(engine.run(self.state)["status"], "rolled_back")
        rolled_back = engine._record(self.state)["transaction"]
        self.fixture.probe.side_effect = None
        self.version += 1
        self.make_history(1)
        applications = self.contents(self.folder / "applications")
        retained = self.contents(self.active / rolled_back)
        self.assertEqual(self.archive(self.preview(rolled_back))["phase"], "rolled_back")
        self.assertEqual(applications, self.contents(self.folder / "applications"))
        self.assertEqual(retained, self.contents(self.archived / rolled_back))
        self.fixture.preserved()

    def test_failed_preparation_record_archives_without_activating_candidate(self):
        with mock.patch.object(engine.claude_setup, "ensure_application", side_effect=SetupError("synthetic unsigned download")), \
             self.assertRaises(SetupError):
            engine.run(self.state)
        failed = engine._record(self.state)["transaction"]
        self.assertEqual(engine._record(self.state)["phase"], "failed")
        self.make_history(1)
        retained = self.contents(self.active / failed)
        with mock.patch.object(engine, "run", side_effect=AssertionError("never activate history")):
            result = self.archive(self.preview(failed))
        self.assertEqual(result["phase"], "failed")
        self.assertEqual(retained, self.contents(self.archived / failed)); self.fixture.preserved()

    def test_configured_boundary_sidecar_preserved_without_reexecution(self):
        old, _ = self.make_history()
        folder = self.active / old / "boundary-migration"
        value = json.loads(read_private(folder / "snapshot.json"))
        value.update(configured=True, phase="applied")
        for which in ("previous", "candidate"):
            policy = json.dumps({"synthetic historical policy": which}).encode()
            launcher = ("#!/bin/sh\n# retained " + which + " launcher\nexit 99\n").encode()
            write_private(folder / (which + "-policy.json"), policy)
            write_private(folder / (which + "-executor"), launcher)
            value[which + "_policy_sha256"] = hashlib.sha256(policy).hexdigest()
            value[which + "_launcher_sha256"] = hashlib.sha256(launcher).hexdigest()
        write_json(folder / "snapshot.json", value)
        retained = self.contents(self.active / old)
        with mock.patch.object(engine.managed_boundary_migration, "apply", side_effect=AssertionError("do not activate")), \
             mock.patch.object(engine.managed_boundary_migration, "rollback", side_effect=AssertionError("do not restore")):
            result = self.archive(self.preview(old))
        self.assertEqual(result["status"], "archived")
        self.assertEqual(retained, self.contents(self.archived / old))
        self.assertNotIn("synthetic historical policy", json.dumps(result))


class RuntimeHistoryCLITests(RuntimeHistoryFixture, unittest.TestCase):
    role = "audit"
    def arguments(self, *extra):
        parser = argparse.ArgumentParser()
        compatibility_cli.add_parser(parser.add_subparsers(dest="command", required=True))
        return parser.parse_args(["compatibility", "--state-dir", str(self.state), "--scope", self.role, *extra])

    def cli(self, *extra):
        output = io.StringIO()
        with redirect_stdout(output):
            code = compatibility_cli.run(self.arguments(*extra))
        return code, json.loads(output.getvalue())

    def test_cli_stateless_preview_bound_archive_status_and_original_id(self):
        old, _ = self.make_history()
        code, value = self.cli("--action", "runtime-history")
        self.assertEqual(code, 0); self.assertEqual(value["active_count"], 2)
        code, preview = self.cli("--action", "runtime-archive-preview", "--transaction", old)
        self.assertEqual(code, 0); self.assertEqual(preview["status"], "previewed")
        self.assertNotIn("ticket", preview); self.assertEqual(history._tickets, {})
        code, missing = self.cli("--action", "runtime-archive", "--transaction", old)
        self.assertEqual(code, 10); self.assertEqual(missing["reason"], "preview_required")
        code, result = self.cli("--action", "runtime-archive", "--transaction", old,
                                "--expected-preview", preview["preview_digest"], "--confirm")
        self.assertEqual(code, 0); self.assertEqual(result["status"], "archived")
        history._tickets.clear()
        code, observed = self.cli("--action", "runtime-archive-status", "--transaction", old)
        self.assertEqual(code, 0); self.assertEqual(observed["status"], "archived_observed")
        self.assertFalse(observed["moved_now"])

    def test_cli_stale_digest_and_unrelated_flags_block_without_mutation(self):
        old, _ = self.make_history()
        _, preview = self.cli("--action", "runtime-archive-preview", "--transaction", old)
        write_private(self.pointer, read_private(self.pointer))
        code, result = self.cli("--action", "runtime-archive", "--transaction", old,
                                "--expected-preview", preview["preview_digest"], "--confirm")
        self.assertEqual(code, 10); self.assertEqual(result["reason"], "preview_changed")
        self.assertFalse(result["mutation_started"]); self.assertFalse(self.archived.exists())
        for flags in (("--action", "status", "--transaction", old),
                      ("--action", "runtime-history", "--confirm"),
                      ("--action", "runtime-archive-status", "--transaction", old, "--expected-preview", "f" * 64),
                      ("--action", "runtime-archive-preview", "--transaction", old, "--sync"),
                      ("--action", "runtime-history", "--component", "cc_desk")):
            with self.subTest(flags=flags):
                self.assertEqual(self.cli(*flags)[0], 10)

    def test_cli_unknown_result_retains_transaction_for_independent_query(self):
        old, _ = self.make_history()
        with mock.patch.object(history.os, "fsync", side_effect=OSError("synthetic failure")):
            code, result = self.cli("--action", "runtime-archive", "--transaction", old, "--confirm")
        self.assertEqual(code, 10); self.assertEqual(result["reason"], "archive_result_unknown")
        self.assertTrue(result["mutation_started"]); self.assertEqual(result["transaction_id"], old)
        self.assertEqual(result["query_action"], "runtime-archive-status")
        code, observed = self.cli("--action", result["query_action"], "--transaction", old)
        self.assertEqual(code, 0); self.assertEqual(observed["status"], "archived_observed")


class NativeRenameContractTests(unittest.TestCase):
    def test_darwin_exclusive_flag_and_linux_exclusive_flag(self):
        for system, symbol, flag in (("Darwin", "renameatx_np", 4), ("Linux", "renameat2", 1)):
            function = mock.Mock(return_value=0)
            library = mock.Mock(**{symbol: function})
            with self.subTest(system=system), mock.patch.object(history.platform, "system", return_value=system), \
                 mock.patch.object(history.ctypes, "CDLL", return_value=library):
                history._rename_noreplace(10, 20, "a" * 32)
                function.assert_called_once_with(10, b"a" * 32, 20, b"a" * 32, flag)

    def test_unsupported_filesystem_never_falls_back_to_overwrite(self):
        function = mock.Mock(return_value=-1)
        for error, reason in ((errno.EEXIST, "archive_conflict"), (errno.EXDEV, "atomic_move_unavailable"),
                              (errno.ENOSYS, "atomic_move_unavailable"), (errno.EIO, None)):
            with self.subTest(errno=error), mock.patch.object(history.platform, "system", return_value="Linux"), \
                 mock.patch.object(history.ctypes, "CDLL", return_value=mock.Mock(renameat2=function)), \
                 mock.patch.object(history.ctypes, "get_errno", return_value=error):
                with self.assertRaises(history.HistoryError if reason else OSError) as caught:
                    history._rename_noreplace(10, 20, "a" * 32)
                if reason:
                    self.assertEqual(caught.exception.reason, reason)


if __name__ == "__main__":
    unittest.main()
