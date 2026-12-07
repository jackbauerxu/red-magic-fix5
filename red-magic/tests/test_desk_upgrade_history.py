"""Preservation-only history operations on real private directories and locks."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import shutil
import unittest
from unittest import mock

from provisioning import desk_isolation, desk_source_upgrade as upgrade, desk_upgrade_history as history
from provisioning.common import SetupError, lock, private_dir, read_private, write_json, write_private
from tests import test_desk_source_upgrade as upgrade_tests


class Interrupted(BaseException):
    pass


class DeskUpgradeHistoryTests(unittest.TestCase):
    def setUp(self):
        # Compose the real source-upgrade fixture instead of inheriting its tests.
        self.fixture = upgrade_tests.DeskSourceUpgradeTests("runTest")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        self.state, self.instance = self.fixture.state, self.fixture.instance
        self.folder = self.instance / "source-upgrades"
        self.active = self.folder / "transactions"
        self.archived = self.folder / history.ARCHIVES
        history._tickets.clear()
        self.addCleanup(history._tickets.clear)
        self.binding_patch = mock.patch.object(desk_isolation, "check_instance", return_value={"status": "bound"})
        self.binding = self.binding_patch.start()
        self.addCleanup(self.binding_patch.stop)

    def history(self, count=2):
        identifiers = []
        for _ in range(count):
            value = json.loads(read_private(self.instance / "instance.json"))
            value["source_adapter"] = "0" * 64
            write_json(self.instance / "instance.json", value)
            self.assertEqual(upgrade.upgrade(self.state)["status"], "upgraded")
            identifiers.append(upgrade._read(self.instance)["transaction"])
        return identifiers

    def assert_error(self, reason, operation, *args, **kwargs):
        with self.assertRaises(history.HistoryError) as caught:
            operation(*args, **kwargs)
        self.assertEqual(caught.exception.reason, reason)
        return caught.exception

    def contents(self, folder):
        return {str(file.relative_to(folder)): file.read_bytes()
                for file in folder.rglob("*") if file.is_file()}

    def configured_boundary_snapshot(self, transaction, *, phase="applied"):
        folder = self.active / transaction / "boundary-migration"
        value = json.loads(read_private(folder / "snapshot.json"))
        value.update(configured=True, phase=phase)
        # Historical policies and launchers are hash-bound saved bytes. History
        # management must preserve them, never interpret or execute them.
        for which in ("previous", "candidate"):
            policy = json.dumps({"historical_policy": which}).encode()
            launcher = ("#!/bin/sh\n# historical " + which + " launcher\nexit 99\n").encode()
            write_private(folder / (which + "-policy.json"), policy)
            write_private(folder / (which + "-executor"), launcher)
            value[which + "_policy_sha256"] = hashlib.sha256(policy).hexdigest()
            value[which + "_launcher_sha256"] = hashlib.sha256(launcher).hexdigest()
        write_json(folder / "snapshot.json", value)
        return folder

    def test_missing_and_prepared_without_history_are_read_only(self):
        missing = self.fixture.root / "missing"
        self.assertEqual(history.snapshot(missing)["status"], "not_prepared")
        self.assertFalse(missing.exists())
        before = self.contents(self.state)
        result = history.snapshot(self.state)
        self.assertEqual(result["active_count"], 0)
        self.assertEqual(result["available_active_slots"], upgrade.MAX_TRANSACTIONS)
        self.assertEqual(before, self.contents(self.state))
        self.assertFalse(self.folder.exists())
        self.assert_error("not_prepared", history.preview, self.state, "a" * 32)
        self.assertFalse(self.folder.exists())

    def test_snapshot_does_not_read_customer_secrets_or_create_files(self):
        old, latest = self.history()
        original = history.read_private
        before = self.contents(self.state)
        def no_customer_files(file, **kwargs):
            self.assertNotIn("secrets", Path(file).parts)
            self.assertNotIn("home", Path(file).parts)
            return original(file, **kwargs)
        with mock.patch.object(history, "read_private", side_effect=no_customer_files):
            result = history.snapshot(self.state)
        self.assertEqual(before, self.contents(self.state))
        self.assertEqual(result["active_count"], 2)
        self.assertEqual(result["archived_count"], 0)
        self.assertEqual(result["latest_transaction_id"], latest)
        rows = {row["transaction_id"]: row for row in result["active"]}
        self.assertTrue(rows[old]["can_archive"])
        self.assertFalse(rows[latest]["can_archive"])
        self.assertFalse(rows[old]["source_cache_verified"])
        self.assertFalse(self.archived.exists())
        history.preview(self.state, old)
        self.binding.assert_not_called()

    def test_archive_preserves_every_byte_latest_current_and_customer_data(self):
        old, latest = self.history()
        old_folder = self.active / old
        boundary = json.loads(read_private(old_folder / "boundary-migration/snapshot.json"))
        self.assertIs(boundary["configured"], False)
        self.assertEqual(boundary["phase"], "applied")
        retained = self.contents(old_folder)
        old_inode = old_folder.stat().st_ino
        current = read_private(self.instance / "instance.json")
        latest_bytes = read_private(self.folder / "upgrade.json")
        source_inode = (self.instance / "source").stat().st_ino
        preview = history.preview(self.state, old)
        result = history.archive(self.state, preview, confirmed=True)
        self.assertEqual(result["status"], "archived")
        self.assertEqual(result["transaction_id"], old)
        self.assertEqual(result["active_count"], 1)
        self.assertEqual(result["archived_count"], 1)
        self.assertEqual(result["storage_reclaimed_bytes"], 0)
        self.assertFalse(result["customer_data_modified"])
        self.assertFalse(result["service_started"])
        self.assertFalse(result["requests_replayed"])
        self.assertFalse(old_folder.exists())
        self.assertEqual((self.archived / old).stat().st_ino, old_inode)
        self.assertEqual(retained, self.contents(self.archived / old))
        self.assertEqual(current, read_private(self.instance / "instance.json"))
        self.assertEqual(latest_bytes, read_private(self.folder / "upgrade.json"))
        self.assertTrue((self.active / latest).is_dir())
        self.assertEqual((self.instance / "source").stat().st_ino, source_inode)
        self.fixture.preserved()
        self.assertEqual(history.archive(self.state, preview, confirmed=True)["status"], "already_archived")

    def test_legacy_history_without_boundary_sidecar_remains_archivable(self):
        old, _ = self.history()
        shutil.rmtree(self.active / old / "boundary-migration")
        retained = self.contents(self.active / old)
        row = next(row for row in history.snapshot(self.state)["active"] if row["transaction_id"] == old)
        self.assertTrue(row["record_verified"])
        self.assertTrue(row["can_archive"])
        result = history.archive(self.state, history.preview(self.state, old), confirmed=True)
        self.assertEqual(result["status"], "archived")
        self.assertEqual(retained, self.contents(self.archived / old))
        history._tickets.clear()
        self.assertEqual(history.archive(self.state, history.preview(self.state, old), confirmed=True)["status"], "already_archived")

    def test_configured_boundary_sidecar_is_preserved_and_reverified_after_archive(self):
        identifiers = self.history(4)
        for transaction, phase in zip(identifiers, ("prepared", "applied", "restored")):
            with self.subTest(phase=phase):
                self.configured_boundary_snapshot(transaction, phase=phase)
                retained = self.contents(self.active / transaction)
                with mock.patch.object(upgrade.managed_boundary_migration, "apply", side_effect=AssertionError("must not activate")), \
                     mock.patch.object(upgrade.managed_boundary_migration, "rollback", side_effect=AssertionError("must not restore")):
                    result = history.archive(self.state, history.preview(self.state, transaction), confirmed=True)
                self.assertEqual(result["status"], "archived")
                self.assertEqual(retained, self.contents(self.archived / transaction))
                history._tickets.clear()
                self.assertEqual(history.archive(self.state, history.preview(self.state, transaction), confirmed=True)["status"], "already_archived")
        result = history.snapshot(self.state)
        self.assertEqual(result["archived_count"], 3)
        self.assertTrue(all(row["record_verified"] for row in result["archived"]))
        self.assertNotIn("historical_policy", json.dumps(result))
        self.fixture.preserved()

    def test_replacing_each_boundary_file_invalidates_preview_even_with_same_contents(self):
        old, _ = self.history()
        folder = self.configured_boundary_snapshot(old)
        for file in sorted(folder.iterdir()):
            with self.subTest(file=file.name):
                preview = history.preview(self.state, old)
                write_private(file, read_private(file))
                self.assert_error("preview_changed", history.archive, self.state, preview, confirmed=True)
                self.assertTrue((self.active / old).is_dir())
        self.assertFalse(self.archived.exists())

    def test_boundary_content_addition_and_removal_invalidate_preview(self):
        old, _ = self.history()
        folder = self.configured_boundary_snapshot(old)
        preview = history.preview(self.state, old)
        value = json.loads(read_private(folder / "snapshot.json"))
        value["phase"] = "restored"
        write_json(folder / "snapshot.json", value)
        self.assert_error("preview_changed", history.archive, self.state, preview, confirmed=True)
        preview = history.preview(self.state, old)
        saved = self.fixture.root / "saved-boundary"
        folder.rename(saved)
        self.assert_error("preview_changed", history.archive, self.state, preview, confirmed=True)
        legacy_preview = history.preview(self.state, old)
        saved.rename(folder)
        self.assert_error("preview_changed", history.archive, self.state, legacy_preview, confirmed=True)
        self.assertTrue((self.active / old).is_dir())
        self.assertFalse(self.archived.exists())

    def test_corrupt_boundary_snapshots_and_unexpected_files_are_refused(self):
        old, _ = self.history()
        folder = self.configured_boundary_snapshot(old)
        retained = self.contents(folder)
        changes = (("schema", 2), ("kind", "unknown-format"), ("configured", 1),
                   ("phase", "unverified"), ("instance_dir", str(self.fixture.root / "other")),
                   ("resources_sha256", "invalid"), ("candidate_policy_sha256", None),
                   ("previous_launcher_sha256", "0" * 64), ("unexpected", True))
        for key, value in changes:
            with self.subTest(field=key):
                snapshot = json.loads(retained["snapshot.json"])
                snapshot[key] = value
                write_json(folder / "snapshot.json", snapshot)
                self.assert_error("state_invalid", history.preview, self.state, old)
        write_private(folder / "snapshot.json", retained["snapshot.json"])
        for name in ("previous-policy.json", "candidate-executor"):
            with self.subTest(corrupt=name):
                write_private(folder / name, b"changed saved bytes")
                self.assert_error("state_invalid", history.preview, self.state, old)
                write_private(folder / name, retained[name])
        (folder / "candidate-executor").unlink()
        self.assert_error("state_invalid", history.preview, self.state, old)
        write_private(folder / "candidate-executor", retained["candidate-executor"])
        write_private(folder / "unexpected.key", "must not be adopted")
        self.assert_error("state_invalid", history.preview, self.state, old)
        row = next(row for row in history.snapshot(self.state)["active"] if row["transaction_id"] == old)
        self.assertFalse(row["record_verified"])
        self.assertFalse(row["can_archive"])
        self.assertFalse(self.archived.exists())

    def test_unconfigured_sidecar_cannot_claim_hashes_or_carry_saved_policy(self):
        old, _ = self.history()
        folder = self.active / old / "boundary-migration"
        original = read_private(folder / "snapshot.json")
        value = json.loads(original)
        value["previous_policy_sha256"] = "0" * 64
        write_json(folder / "snapshot.json", value)
        self.assert_error("state_invalid", history.preview, self.state, old)
        write_private(folder / "snapshot.json", original)
        write_private(folder / "previous-policy.json", "unexpected policy")
        self.assert_error("state_invalid", history.preview, self.state, old)
        self.assertFalse(self.archived.exists())

    def test_boundary_links_fifo_and_public_files_or_directory_are_refused(self):
        old, _ = self.history()
        folder = self.configured_boundary_snapshot(old)
        for name in ("snapshot.json", "candidate-executor"):
            for kind in ("symlink", "hardlink", "fifo", "public"):
                with self.subTest(file=name, kind=kind):
                    file = folder / name
                    saved = self.fixture.root / "saved-metadata"
                    file.rename(saved)
                    try:
                        if kind == "symlink": file.symlink_to(saved)
                        if kind == "hardlink": os.link(saved, file)
                        if kind == "fifo": os.mkfifo(file, 0o600)
                        if kind == "public":
                            shutil.copyfile(saved, file); file.chmod(0o644)
                        self.assert_error("state_invalid", history.preview, self.state, old)
                    finally:
                        file.unlink()
                        saved.rename(file)
        saved_folder = self.fixture.root / "saved-sidecar"
        folder.rename(saved_folder)
        folder.symlink_to(saved_folder, target_is_directory=True)
        self.assert_error("state_invalid", history.preview, self.state, old)
        folder.unlink()
        saved_folder.rename(folder)
        folder.chmod(0o755)
        self.assert_error("state_invalid", history.preview, self.state, old)
        self.assertTrue((self.active / old).is_dir())
        self.assertFalse(self.archived.exists())

    def test_archiving_one_terminal_record_releases_a_full_upgrade_slot(self):
        identifiers = self.history(upgrade.MAX_TRANSACTIONS)
        value = json.loads(read_private(self.instance / "instance.json"))
        value["source_adapter"] = "0" * 64
        write_json(self.instance / "instance.json", value)
        with self.assertRaises(upgrade.DeskSourceUpgradeError) as caught:
            upgrade.upgrade(self.state)
        self.assertEqual(caught.exception.reason, "history_full")
        self.assertEqual(history.snapshot(self.state)["available_active_slots"], 0)
        history.archive(self.state, history.preview(self.state, identifiers[0]), confirmed=True)
        self.assertEqual(history.snapshot(self.state)["available_active_slots"], 1)
        self.assertEqual(upgrade.upgrade(self.state)["status"], "upgraded")
        self.assertTrue((self.archived / identifiers[0]).is_dir())
        self.assertEqual(history.snapshot(self.state)["active_count"], upgrade.MAX_TRANSACTIONS)

    def test_latest_and_unfinished_latest_cannot_be_archived(self):
        old, latest = self.history()
        self.assert_error("latest_protected", history.preview, self.state, latest)
        raw = json.loads(read_private(self.folder / "upgrade.json"))
        raw["phase"] = "record_written"
        write_json(self.folder / "upgrade.json", raw)
        self.assert_error("unfinished_protected", history.preview, self.state, old)
        self.assertEqual(history.snapshot(self.state)["status"], "recovery_required")
        self.assertFalse(self.archived.exists())

    def test_unfinished_older_record_is_listed_for_review_and_preserved(self):
        old, _ = self.history()
        file = self.active / old / "transaction.json"
        value = json.loads(read_private(file)); value["phase"] = "prepared"
        write_json(file, value)
        result = history.snapshot(self.state)
        row = next(row for row in result["active"] if row["transaction_id"] == old)
        self.assertEqual(row["phase"], "needs_review")
        self.assertFalse(row["can_archive"])
        self.assert_error("unfinished_protected", history.preview, self.state, old)
        self.assertTrue((self.active / old).exists())

    def test_failed_historical_build_can_be_preserved_in_archive(self):
        self.fixture.builder.side_effect = SetupError("controlled offline build failure")
        with self.assertRaises(upgrade.DeskSourceUpgradeError):
            upgrade.upgrade(self.state)
        old = upgrade._read(self.instance)["transaction"]
        self.fixture.builder.side_effect = self.fixture.build_candidate
        upgrade.upgrade(self.state)
        preview = history.preview(self.state, old)
        self.assertEqual(preview["phase"], "failed")
        self.assertEqual(history.archive(self.state, preview, confirmed=True)["status"], "archived")

    def test_rolled_back_historical_upgrade_can_be_preserved(self):
        original, moves = upgrade._move, []
        def fail_after_move(*args):
            original(*args); moves.append(args)
            if len(moves) == 2:
                raise OSError("controlled failure after source move")
        with mock.patch.object(upgrade, "_move", side_effect=fail_after_move):
            self.assertEqual(upgrade.upgrade(self.state)["status"], "rolled_back")
        old = upgrade._read(self.instance)["transaction"]
        upgrade.upgrade(self.state)
        preview = history.preview(self.state, old)
        self.assertEqual(preview["phase"], "rolled_back")
        self.assertEqual(history.archive(self.state, preview, confirmed=True)["status"], "archived")

    def test_new_process_can_verify_archived_identifier_without_repeating_move(self):
        old, _ = self.history()
        history.archive(self.state, history.preview(self.state, old), confirmed=True)
        history._tickets.clear()
        preview = history.preview(self.state, old)
        self.assertEqual(preview["effect"], "verify_preserved_archive")
        self.assertEqual(preview["location"], "archived")
        with mock.patch.object(history, "_rename_noreplace", side_effect=AssertionError("must not move again")):
            result = history.archive(self.state, preview, confirmed=True)
        self.assertEqual(result["status"], "already_archived")

    def test_explicit_confirmation_and_original_in_memory_ticket_are_required(self):
        old, _ = self.history()
        preview = history.preview(self.state, old)
        self.assert_error("preview_required", history.archive, self.state, preview)
        self.assert_error("preview_required", history.archive, self.state, preview, confirmed=1)
        tampered = {**preview, "effect": "forged"}
        self.assert_error("preview_changed", history.archive, self.state, tampered, confirmed=True)
        forged = {**preview, "ticket": "foreign-process-token"}
        self.assert_error("preview_expired", history.archive, self.state, forged, confirmed=True)
        self.assertFalse(self.archived.exists())

    def test_expired_tickets_are_refused_and_preview_cache_is_bounded(self):
        old, _ = self.history()
        with mock.patch.object(history, "MAX_PREVIEWS", 2):
            preview = history.preview(self.state, old)
            history.preview(self.state, old)
            self.assert_error("preview_limit", history.preview, self.state, old)
            deadline = history._tickets[preview["ticket"]]["deadline"]
            with mock.patch.object(history.time, "monotonic", return_value=deadline + 1):
                self.assert_error("preview_expired", history.archive, self.state, preview, confirmed=True)
                self.assertIn("ticket", history.preview(self.state, old))
        self.assertFalse(self.archived.exists())

    def test_preview_is_bound_to_installation_and_uid(self):
        old, _ = self.history()
        preview = history.preview(self.state, old)
        self.assert_error("preview_changed", history.archive, self.fixture.root / "different", preview, confirmed=True)
        with mock.patch.object(history, "_uid", return_value=os.geteuid() + 1):
            self.assert_error("preview_changed", history.archive, self.state, preview, confirmed=True)
        self.assertFalse(self.archived.exists())

    def test_replacing_current_or_latest_metadata_invalidates_original_preview(self):
        old, _ = self.history()
        for file in (self.instance / "instance.json", self.folder / "upgrade.json"):
            with self.subTest(file=file.name):
                preview = history.preview(self.state, old)
                write_private(file, read_private(file))
                self.assert_error("preview_changed", history.archive, self.state, preview, confirmed=True)
                self.assertTrue((self.active / old).exists())

    def test_replacing_same_contents_transaction_directory_invalidates_preview(self):
        old, _ = self.history()
        preview = history.preview(self.state, old)
        original = self.active / old
        saved = self.fixture.root / "original-history"
        original.rename(saved)
        shutil.copytree(saved, original)
        self.assert_error("preview_changed", history.archive, self.state, preview, confirmed=True)
        self.assertTrue(original.is_dir()); self.assertTrue(saved.is_dir())

    def test_changed_journal_after_preview_is_preserved_for_review(self):
        old, _ = self.history()
        preview = history.preview(self.state, old)
        file = self.active / old / "transaction.json"
        value = json.loads(read_private(file)); value["updated_at"] += 1
        write_json(file, value)
        self.assert_error("preview_changed", history.archive, self.state, preview, confirmed=True)
        self.assertTrue((self.active / old).is_dir())

    def test_forged_customer_binding_even_with_recomputed_hash_is_rejected(self):
        old, _ = self.history()
        folder = self.active / old
        previous = json.loads(read_private(folder / "previous-instance.json"))
        previous["customer_id"] = "someone-else"
        write_json(folder / "previous-instance.json", previous)
        record = json.loads(read_private(folder / "transaction.json"))
        record["previous_record_sha256"] = hashlib.sha256(read_private(folder / "previous-instance.json")).hexdigest()
        write_json(folder / "transaction.json", record)
        self.assert_error("state_invalid", history.preview, self.state, old)
        row = next(row for row in history.snapshot(self.state)["active"] if row["transaction_id"] == old)
        self.assertFalse(row["record_verified"])

    def test_invalid_record_duplicate_json_and_unknown_children_are_never_archived(self):
        identifiers = self.history(4)
        write_private(self.active / identifiers[0] / "transaction.json", '{"schema":1,"schema":1}')
        write_private(self.active / identifiers[1] / "previous-instance.json", "not metadata")
        write_private(self.active / identifiers[2] / "unexpected.key", "not read as a credential")
        result = history.snapshot(self.state)
        for row in result["active"]:
            if row["transaction_id"] != identifiers[-1]:
                self.assertFalse(row["can_archive"])
                self.assertEqual(row["phase"], "needs_review")
        for identifier in identifiers[:-1]:
            self.assert_error("state_invalid", history.preview, self.state, identifier)
        self.assertFalse(self.archived.exists())

    def test_links_fifo_and_public_metadata_permissions_are_rejected(self):
        identifiers = self.history(5)
        for index, kind in enumerate(("symlink", "hardlink", "fifo", "public")):
            file = self.active / identifiers[index] / "previous-instance.json"
            saved = self.fixture.root / (kind + ".json")
            file.rename(saved)
            if kind == "symlink": file.symlink_to(saved)
            if kind == "hardlink": os.link(saved, file)
            if kind == "fifo": os.mkfifo(file, 0o600)
            if kind == "public":
                shutil.copyfile(saved, file); file.chmod(0o644)
            self.assert_error("state_invalid", history.preview, self.state, identifiers[index])
        self.assertFalse(self.archived.exists())

    def test_service_must_be_stopped_and_all_three_management_locks_are_respected(self):
        old, _ = self.history()
        preview = history.preview(self.state, old)
        for service in ({"status": "running", "active": True, "process_id": 12},
                        {"status": "stopped", "active": False, "process_id": 0, "runtime_verified": False}):
            with self.subTest(service=service), mock.patch.object(upgrade.managed_services, "status", return_value=service):
                self.assert_error("operation_busy", history.archive, self.state, preview, confirmed=True)
        for folder in (self.state / "services/desk", self.instance, self.folder):
            with self.subTest(folder=folder.name), lock(folder):
                self.assert_error("operation_busy", history.archive, self.state, preview, confirmed=True)
        self.assertTrue((self.active / old).exists()); self.assertFalse(self.archived.exists())

    def test_unbound_or_other_customer_or_center_is_refused_without_adoption(self):
        old, _ = self.history()
        self.binding_patch.stop()
        write_json(self.instance / "secrets/audit.json", {"customer_id": "alice", "binding_id": "alice-env",
                   "audit_url": "https://audit.example.test"})
        for customer, origin, name in ((None, None, "unbound"),
                                       ("bob", "https://audit.example.test", "other-customer"),
                                       ("alice", "https://other.example.test", "other-center")):
            with self.subTest(name=name):
                account = private_dir(self.fixture.root / name)
                with mock.patch.object(desk_isolation, "_home", return_value=account):
                    if customer is not None:
                        desk_isolation.ensure_binding(customer, audit_url=origin)
                    before = self.contents(account)
                    preview = history.preview(self.state, old)
                    self.assert_error("unbound", history.archive, self.state, preview, confirmed=True)
                    self.assertEqual(self.contents(account), before)
                    if customer is None:
                        self.assertEqual(list(account.iterdir()), [])
        self.assertFalse(self.archived.exists())
        self.assertTrue((self.active / old).is_dir())

    def test_customer_reservation_is_rechecked_under_management_locks(self):
        old, _ = self.history()
        preview = history.preview(self.state, old)
        self.binding.side_effect = [{"status": "bound"}, {"status": "different_customer"}]
        self.assert_error("unbound", history.archive, self.state, preview, confirmed=True)
        self.assertEqual(self.binding.call_count, 2)
        self.assertFalse(self.archived.exists())

    def test_real_existing_customer_reservation_allows_archive(self):
        old, _ = self.history()
        self.binding_patch.stop()
        account = private_dir(self.fixture.root / "bound-account")
        write_json(self.instance / "secrets/audit.json", {"customer_id": "alice", "binding_id": "alice-env",
                   "audit_url": "https://audit.example.test"})
        with mock.patch.object(desk_isolation, "_home", return_value=account):
            desk_isolation.ensure_binding("alice", audit_url="https://audit.example.test")
            before = self.contents(account)
            result = history.archive(self.state, history.preview(self.state, old), confirmed=True)
            self.assertEqual(result["status"], "archived")
            self.assertEqual(self.contents(account), before)

    def test_pending_runtime_repair_and_modified_current_source_block_archive(self):
        old, _ = self.history()
        preview = history.preview(self.state, old)
        with mock.patch.object(history.runtime_repair, "assert_start_allowed", side_effect=SetupError("pending repair")):
            self.assert_error("state_invalid", history.archive, self.state, preview, confirmed=True)
        write_private(self.instance / "source/server.py", "unexpected current source")
        self.assert_error("state_invalid", history.archive, self.state, preview, confirmed=True)
        self.assertFalse(self.archived.exists())

    def test_archive_limit_blocks_new_move_but_allows_existing_identifier_verification(self):
        first, second, _ = self.history(3)
        with mock.patch.object(history, "MAX_ARCHIVED", 1):
            history.archive(self.state, history.preview(self.state, first), confirmed=True)
            self.assert_error("archive_full", history.preview, self.state, second)
            checked = history.archive(self.state, history.preview(self.state, first), confirmed=True)
            self.assertEqual(checked["status"], "already_archived")
        self.assertTrue((self.active / second).exists())

    def test_duplicate_active_archived_identifier_does_not_overwrite_or_delete(self):
        old, _ = self.history()
        preview = history.preview(self.state, old)
        private_dir(self.archived)
        destination = private_dir(self.archived / old)
        self.assert_error("archive_conflict", history.archive, self.state, preview, confirmed=True)
        self.assert_error("archive_conflict", history.preview, self.state, old)
        self.assert_error("archive_conflict", history.snapshot, self.state)
        self.assertTrue(destination.is_dir()); self.assertTrue((self.active / old).is_dir())

    def test_kernel_noreplace_refuses_even_empty_destination_created_during_rename(self):
        old, _ = self.history()
        preview = history.preview(self.state, old)
        original = history._rename_noreplace
        def race(source_fd, target_fd, name):
            os.mkdir(name, 0o700, dir_fd=target_fd)
            return original(source_fd, target_fd, name)
        with mock.patch.object(history, "_rename_noreplace", side_effect=race):
            error = self.assert_error("archive_conflict", history.archive, self.state, preview, confirmed=True)
        self.assertFalse(error.mutation_started)
        self.assertTrue((self.active / old).is_dir())
        self.assertEqual(list((self.archived / old).iterdir()), [])

    def test_no_unsafe_fallback_when_atomic_noreplace_is_unavailable(self):
        old, _ = self.history()
        preview = history.preview(self.state, old)
        with mock.patch.object(history.ctypes, "CDLL", side_effect=AttributeError("no renameat2")):
            error = self.assert_error("atomic_move_unavailable", history.archive, self.state, preview, confirmed=True)
        self.assertFalse(error.mutation_started)
        self.assertTrue((self.active / old).is_dir())
        self.assertFalse((self.archived / old).exists())

    def test_unknown_error_after_successful_move_can_be_reconciled_with_same_preview(self):
        old, _ = self.history()
        preview = history.preview(self.state, old)
        original = history._rename_noreplace
        def after_move(*args):
            original(*args)
            raise OSError("unknown storage response")
        with mock.patch.object(history, "_rename_noreplace", side_effect=after_move):
            error = self.assert_error("archive_result_unknown", history.archive, self.state, preview, confirmed=True)
        self.assertTrue(error.mutation_started)
        self.assertTrue((self.archived / old).is_dir()); self.assertFalse((self.active / old).exists())
        self.assertEqual(history.archive(self.state, preview, confirmed=True)["status"], "already_archived")

    def test_sync_failure_after_move_preserves_data_and_fresh_process_verification(self):
        old, _ = self.history()
        preview = history.preview(self.state, old)
        retained = self.contents(self.active / old)
        with mock.patch.object(history.os, "fsync", side_effect=OSError("sync unavailable")):
            error = self.assert_error("archive_result_unknown", history.archive, self.state, preview, confirmed=True)
        self.assertTrue(error.mutation_started)
        self.assertEqual(retained, self.contents(self.archived / old))
        history._tickets.clear()
        result = history.archive(self.state, history.preview(self.state, old), confirmed=True)
        self.assertEqual(result["status"], "already_archived")

    def test_close_failure_after_move_is_unknown_and_all_other_descriptors_close(self):
        old, _ = self.history()
        preview = history.preview(self.state, old)
        original, failed = os.close, []
        def after_close(descriptor):
            info = os.fstat(descriptor)
            fail = self.archived.exists() and info.st_ino == self.archived.stat().st_ino and not failed
            original(descriptor)
            if fail:
                failed.append(descriptor)
                raise OSError("close response unavailable")
        with mock.patch.object(history.os, "close", side_effect=after_close):
            error = self.assert_error("archive_result_unknown", history.archive, self.state, preview, confirmed=True)
        self.assertTrue(error.mutation_started); self.assertEqual(len(failed), 1)
        self.assertEqual(history.archive(self.state, preview, confirmed=True)["status"], "already_archived")

    def test_management_lock_release_failure_after_move_remains_retryable(self):
        old, _ = self.history()
        preview = history.preview(self.state, old)
        original = history.lock
        @contextmanager
        def fail_on_release(folder):
            with original(folder):
                yield
            if folder == self.folder:
                raise OSError("lock release response unavailable")
        with mock.patch.object(history, "lock", side_effect=fail_on_release):
            self.assert_error("archive_result_unknown", history.archive, self.state, preview, confirmed=True)
        self.assertEqual(history.archive(self.state, preview, confirmed=True)["status"], "already_archived")

    def test_cancellation_after_move_reconciles_without_a_second_rename(self):
        old, _ = self.history()
        preview = history.preview(self.state, old)
        original = history._rename_noreplace
        def interrupt(*args):
            original(*args)
            raise Interrupted()
        with mock.patch.object(history, "_rename_noreplace", side_effect=interrupt), self.assertRaises(Interrupted):
            history.archive(self.state, preview, confirmed=True)
        self.assertEqual(history.snapshot(self.state)["archived_count"], 1)
        history._tickets.clear()
        with mock.patch.object(history, "_rename_noreplace", side_effect=AssertionError("must not move")):
            self.assertEqual(history.archive(self.state, history.preview(self.state, old), confirmed=True)["status"], "already_archived")

    def test_cancellation_before_move_keeps_original_record(self):
        old, _ = self.history()
        preview = history.preview(self.state, old)
        with mock.patch.object(history, "_rename_noreplace", side_effect=Interrupted()), self.assertRaises(Interrupted):
            history.archive(self.state, preview, confirmed=True)
        self.assertTrue((self.active / old).is_dir())
        self.assertFalse((self.archived / old).exists())
        self.assertEqual(history.archive(self.state, preview, confirmed=True)["status"], "archived")

    def test_archived_verification_preview_cannot_move_a_manually_returned_directory(self):
        old, _ = self.history()
        history.archive(self.state, history.preview(self.state, old), confirmed=True)
        preview = history.preview(self.state, old)
        (self.archived / old).rename(self.active / old)
        self.assert_error("preview_changed", history.archive, self.state, preview, confirmed=True)
        self.assertTrue((self.active / old).is_dir())

    def test_success_syncs_both_locations_and_archive_parent(self):
        old, _ = self.history()
        preview = history.preview(self.state, old)
        synced, original = [], os.fsync
        def sync(descriptor):
            synced.append(os.fstat(descriptor).st_ino)
            return original(descriptor)
        with mock.patch.object(history.os, "fsync", side_effect=sync):
            history.archive(self.state, preview, confirmed=True)
        for folder in (self.active, self.archived, self.folder):
            self.assertIn(folder.stat().st_ino, synced)


if __name__ == "__main__":
    unittest.main()
