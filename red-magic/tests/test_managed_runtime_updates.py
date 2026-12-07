"""Real SQLite staging/rename/recovery with explicit fake runtime boundaries.

These tests do not attest a production service manager, downloaded artifact or
publisher. The migration probe runs the real AuditStore against private copies;
service ownership and fixed-runtime availability are controlled fixtures.
"""
from contextlib import closing
import contextlib
import json
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest import mock

from provisioning import managed_runtime_updates as update
from provisioning import audit_runtime, audit_transcripts, managed_services, runtime_repair, desk_source_upgrade
from provisioning import desk_engine_upgrade
from provisioning.common import SetupError, private_dir, read_private, write_json
from provisioning.message_audit import AuditStore


class Interrupted(BaseException):
    pass


class Fixture(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.state = private_dir(Path(self.temporary.name) / "audit")
        write_json(self.state / "installation.json", {"schema": 1, "kind": "red-magic-audit-installation-v1",
            "state_dir": str(self.state), "status": "prepared"})
        with AuditStore(self.state / "data", create=True) as store:
            store.create_admin_token()
            store._db.execute("INSERT INTO customers(customer_id,display_name,binding_id,rpm,max_concurrency,retention_days,created_at,consent_hash,consent_at) VALUES('alice','Synthetic','binding',10,1,14,1,'old-consent',1)")
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(mock.patch.object(managed_services, "_toolkit", return_value=str(update.ROOT)))
        self.service = self.stack.enter_context(mock.patch.object(managed_services, "status", return_value={"status": "not_installed"}))
        self.runtime_check = self.stack.enter_context(mock.patch.object(runtime_repair, "check", return_value={
            "status": "ready", "runtime_ready": True, "managed": True}))
        self.stack.enter_context(mock.patch.object(audit_runtime, "runtime_python", return_value=Path(sys.executable)))
        self.request = self.stack.enter_context(mock.patch("provisioning.startup_jobs.request", return_value={
            "status": "scheduled", "kind": "managed_runtime_check", "blocking": False,
            "runtime_applied": False}))
        update._attempted.clear()
        self.addCleanup(update._attempted.clear)

    def legacy(self):
        with closing(sqlite3.connect(self.state / "data/audit.sqlite3")) as database:
            database.execute("PRAGMA foreign_keys=OFF")
            for table in audit_transcripts.TABLES:
                database.execute('DROP TABLE "' + table + '"')
            database.execute("UPDATE metadata SET value='1' WHERE name='schema'")
            database.commit()

    def schema(self, folder=None):
        with closing(sqlite3.connect((folder or self.state / "data") / "audit.sqlite3")) as database:
            return database.execute("SELECT value FROM metadata WHERE name='schema'").fetchone()[0]

    def test_status_missing_policy_is_read_only(self):
        before = sorted(str(p.relative_to(self.state)) for p in self.state.rglob('*'))
        self.assertEqual(update.status(self.state, "audit")["status"], "not_configured")
        self.assertEqual(before, sorted(str(p.relative_to(self.state)) for p in self.state.rglob('*')))

    def test_off_policy_is_preserved_and_never_probes_runtime(self):
        update.configure(self.state, "audit", mode="off")
        result = update.before_start(self.state, "audit", progress=lambda _: None)
        self.assertEqual(result["status"], "disabled")
        self.assertFalse(result["runtime_applied"])
        self.runtime_check.assert_not_called()
        self.request.assert_not_called()

    def test_disable_without_source_timer_prevents_future_startup_upgrade(self):
        self.assertEqual(update.disable(self.state, "audit")["status"], "disabled")
        self.assertEqual(update.policy(self.state, "audit")["mode"], "off")
        (self.state / "installation.json").unlink()
        self.assertEqual(update.disable(self.state, "audit")["status"], "disabled")
        self.assertEqual(update.status(self.state, "audit")["policy"]["mode"], "off")

    def test_check_mode_leaves_legacy_schema_and_key_unchanged(self):
        self.legacy()
        before = read_private(self.state / "data/encryption.key")
        inode = (self.state / "data").stat().st_ino
        update.configure(self.state, "audit", mode="check")
        result = update.run(self.state, "audit")
        self.assertEqual(result["status"], "completed")
        self.assertEqual(result["components"][-1]["status"], "available")
        self.assertEqual(self.schema(), "1")
        self.assertEqual((self.state / "data").stat().st_ino, inode)
        self.assertEqual(read_private(self.state / "data/encryption.key"), before)

    def test_cutover_fence_blocks_legacy_schema_swap_and_preserves_live_data(self):
        from provisioning import migration_cutover
        self.legacy()
        before = {p.name: p.read_bytes() for p in (self.state / "data").iterdir() if p.is_file()}
        inode = (self.state / "data").stat().st_ino
        migration_cutover._set_fence(self.state, "cutover-" + "a" * 32, "source", "b" * 32)
        with mock.patch.object(update, "_probe_audit") as probe:
            result = update.run(self.state, "audit")
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["components"][-1]["reason"], "fenced")
        self.assertFalse(result["runtime_applied"])
        probe.assert_not_called()
        self.assertEqual(self.schema(), "1")
        self.assertEqual((self.state / "data").stat().st_ino, inode)
        self.assertEqual(before, {p.name: p.read_bytes() for p in (self.state / "data").iterdir() if p.is_file()})
        self.assertFalse((self.state / "runtime-updates/schema-transactions").exists())

    def test_cutover_fence_blocks_current_schema_probe_but_allows_read_only_check(self):
        from provisioning import migration_cutover
        migration_cutover._set_fence(self.state, "cutover-" + "a" * 32, "source", "b" * 32)
        with mock.patch.object(update, "_probe_audit") as probe:
            checked = update._audit_schema(self.state, False)
            self.assertEqual(checked["status"], "unchanged")
            with self.assertRaises(migration_cutover.CutoverError) as error:
                update._audit_schema(self.state, True)
        self.assertEqual(error.exception.reason, "fenced")
        probe.assert_not_called()

    def test_fenced_restored_schema_two_target_keeps_startup_eligible_without_schema_write(self):
        from provisioning import migration_cutover
        migration_cutover._set_fence(self.state, "cutover-" + "a" * 32, "target", "b" * 32,
                                     start=True, admit=False)
        with mock.patch.object(update, "_probe_audit") as probe:
            result = update.before_start(self.state, "audit", progress=lambda _: None)
        self.assertEqual(result["status"], "scheduled")
        self.assertTrue(result["check_only"])
        self.assertFalse(result["runtime_applied"])
        self.assertEqual(self.schema(), "2")
        migration_cutover.assert_start_allowed(self.state)
        probe.assert_not_called()
        self.runtime_check.assert_not_called()

    def test_failed_staged_migration_cannot_fall_through_to_live_database_migration(self):
        self.legacy()
        with mock.patch.object(update, "_probe_audit", side_effect=update.ManagedUpdateError("audit_migration_probe_failed")):
            # Migration remains available only as explicit controlled
            # maintenance. A failed attempt must still fence later startup.
            result = update.run(self.state, "audit")
            self.assertEqual(result["status"], "partial")
            with self.assertRaisesRegex(update.ManagedUpdateError, "audit_schema_upgrade_required"):
                update.before_start(self.state, "audit", progress=lambda _: None)
        self.assertEqual(self.schema(), "1")
        self.assertEqual(update._schema_record(self.state)["phase"], "failed")
        with self.assertRaisesRegex(update.ManagedUpdateError, "audit_schema_upgrade_required"):
            update.before_start(self.state, "audit", progress=lambda _: None)
        self.request.assert_not_called()

    def test_legacy_schema_start_blocks_without_attempting_network_or_migration(self):
        self.legacy()
        before_key = read_private(self.state / "data/encryption.key")
        with mock.patch.object(update, "run") as run, mock.patch.object(update, "_probe_audit") as probe, \
                self.assertRaisesRegex(update.ManagedUpdateError, "audit_schema_upgrade_required"):
            update.before_start(self.state, "audit", progress=lambda _: None)
        self.assertEqual(self.schema(), "1")
        self.assertEqual(read_private(self.state / "data/encryption.key"), before_key)
        self.assertFalse((self.state / "runtime-updates").exists())
        self.request.assert_not_called()
        self.runtime_check.assert_not_called()
        run.assert_not_called()
        probe.assert_not_called()

    def test_check_or_off_does_not_permit_new_server_to_migrate_legacy_data_in_place(self):
        self.legacy()
        for mode in ("check", "off"):
            update._attempted.clear()
            update.configure(self.state, "audit", mode=mode)
            with self.subTest(mode=mode), self.assertRaisesRegex(update.ManagedUpdateError, "audit_schema_upgrade_required"):
                update.before_start(self.state, "audit", progress=lambda _: None)
            self.assertEqual(self.schema(), "1")

    def test_real_snapshot_migration_retains_original_and_reauthenticates_key(self):
        self.legacy()
        before_key = read_private(self.state / "data/encryption.key")
        old_inode = (self.state / "data").stat().st_ino
        result = update.run(self.state, "audit")
        self.assertEqual(result["status"], "completed")
        self.assertTrue(result["runtime_applied"])
        self.assertTrue(result["runtime_validation_passed"])
        self.assertFalse(result["requests_replayed"])
        self.assertFalse(result["all_runtimes_latest"])
        self.assertEqual(self.schema(), "2")
        journal = update._schema_record(self.state)
        places = update._schema_places(self.state, journal)
        self.assertEqual(places["previous"].stat().st_ino, old_inode)
        self.assertEqual(self.schema(places["previous"]), "1")
        self.assertEqual(read_private(self.state / "data/encryption.key"), before_key)
        with closing(sqlite3.connect(self.state / "data/audit.sqlite3")) as database:
            self.assertEqual(database.execute("SELECT consent_hash,consent_at FROM customers").fetchall(), [(None, None)])
            self.assertEqual(database.execute("SELECT COUNT(*) FROM tokens").fetchone()[0], 1)

    def test_crash_after_each_directory_move_resumes_without_duplicate_migration(self):
        for number in (1, 2):
            with self.subTest(move=number), tempfile.TemporaryDirectory() as sub:
                # Fresh installation for each crash position.
                previous_state = self.state
                self.state = private_dir(Path(sub) / "audit")
                write_json(self.state / "installation.json", {"schema": 1, "kind": "red-magic-audit-installation-v1", "state_dir": str(self.state), "status": "prepared"})
                with AuditStore(self.state / "data", create=True):
                    pass
                self.legacy()
                original_move = runtime_repair._move
                calls = []
                def move(*args):
                    original_move(*args)
                    calls.append(args)
                    if len(calls) == number:
                        raise Interrupted()
                with mock.patch.object(runtime_repair, "_move", side_effect=move), self.assertRaises(Interrupted):
                    update.run(self.state, "audit")
                self.assertEqual(update.status(self.state, "audit")["last_run"]["status"], "running")
                result = update.run(self.state, "audit")
                self.assertEqual(result["status"], "completed")
                self.assertEqual(self.schema(), "2")
                self.assertEqual(len(list((self.state / "runtime-updates/schema-transactions").iterdir())), 1)
                self.state = previous_state

    def test_health_failure_after_activation_restores_old_directory(self):
        self.legacy()
        old_inode = (self.state / "data").stat().st_ino
        original = update._probe_audit
        calls = []
        def probe(*args):
            calls.append(args)
            if len(calls) == 3:
                raise update.ManagedUpdateError("audit_migration_probe_failed")
            return original(*args)
        with mock.patch.object(update, "_probe_audit", side_effect=probe):
            result = update.run(self.state, "audit")
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["components"][-1]["status"], "rolled_back")
        self.assertEqual((self.state / "data").stat().st_ino, old_inode)
        self.assertEqual(self.schema(), "1")

    def test_bad_encryption_key_never_replaces_live_database(self):
        self.legacy()
        before = (self.state / "data").stat().st_ino
        (self.state / "data/encryption.key").write_bytes(b"x" * 32)
        result = update.run(self.state, "audit")
        self.assertEqual(result["status"], "partial")
        self.assertEqual(result["components"][-1]["reason"], "audit_migration_preparation_failed")
        self.assertEqual((self.state / "data").stat().st_ino, before)
        self.assertEqual(self.schema(), "1")

    def test_unknown_schema_blocks_without_invoking_migration(self):
        with closing(sqlite3.connect(self.state / "data/audit.sqlite3")) as database:
            database.execute("UPDATE metadata SET value='999' WHERE name='schema'")
            database.commit()
        with mock.patch.object(update, "_probe_audit") as probe:
            result = update.run(self.state, "audit")
        self.assertEqual(result["components"][-1]["reason"], "audit_schema_needs_adapter")
        probe.assert_not_called()
        self.assertFalse((self.state / "runtime-updates/schema-transactions").exists())

    def test_other_running_process_is_not_stopped_or_modified(self):
        self.service.return_value = {"status": "running", "active": True, "process_id": os.getpid() + 100, "runtime_verified": True}
        with mock.patch.object(managed_services, "stop") as stopped, self.assertRaises(SetupError):
            update.run(self.state, "audit", startup=True)
        stopped.assert_not_called()
        self.runtime_check.assert_not_called()

    def test_only_verified_current_service_pid_is_a_startup_owner(self):
        self.service.return_value = {"status": "running", "active": True, "process_id": os.getpid(), "runtime_verified": True}
        with self.assertRaises(runtime_repair.RuntimeRepairError):
            runtime_repair._stopped(self.state, "audit")
        with runtime_repair.startup_owner(self.state, "audit"):
            runtime_repair._stopped(self.state, "audit")
            with self.assertRaises(runtime_repair.RuntimeRepairError):
                runtime_repair._stopped(self.state, "desk")
        with self.assertRaises(runtime_repair.RuntimeRepairError):
            runtime_repair._stopped(self.state, "audit")
        self.service.return_value["runtime_verified"] = False
        with runtime_repair.startup_owner(self.state, "audit"), self.assertRaises(runtime_repair.RuntimeRepairError):
            runtime_repair._stopped(self.state, "audit")

    def test_source_integrity_failure_happens_before_any_runtime_mutation(self):
        with mock.patch.object(managed_services, "_toolkit", side_effect=SetupError("bad source")), self.assertRaises(SetupError):
            update.run(self.state, "audit")
        self.runtime_check.assert_not_called()

    def test_explicit_startup_off_never_creates_policy(self):
        self.assertEqual(update.before_start(self.state, "audit", startup_mode="off")["status"], "disabled")
        self.assertFalse((self.state / "runtime-updates").exists())
        self.request.assert_not_called()

    def test_startup_queues_once_per_process_and_status_never_replays(self):
        first = update.before_start(self.state, "audit", progress=lambda _: None)
        self.assertEqual(first["status"], "scheduled")
        self.assertFalse(first["blocking"])
        self.assertTrue(first["check_only"])
        second = update.before_start(self.state, "audit", progress=lambda _: None)
        self.assertEqual(second["status"], "already_attempted_this_process")
        update.status(self.state, "audit")
        self.assertFalse((self.state / "runtime-updates").exists())
        self.runtime_check.assert_not_called()
        self.request.assert_called_once_with("managed_runtime_check", target=self.state, role="audit")

    def test_existing_check_policy_is_preserved_when_scheduling(self):
        update.configure(self.state, "audit", mode="check")
        before = read_private(self.state / "runtime-updates/policy.json")
        result = update.before_start(self.state, "audit", progress=lambda _: None)
        self.assertEqual(result["status"], "scheduled")
        self.assertEqual(read_private(self.state / "runtime-updates/policy.json"), before)
        self.runtime_check.assert_not_called()
        self.request.assert_called_once_with("managed_runtime_check", target=self.state, role="audit")

    def test_missing_installation_never_queues_or_claims_readiness(self):
        (self.state / "installation.json").unlink()
        result = update.before_start(self.state, "audit", progress=lambda _: None)
        self.assertEqual(result["status"], "not_prepared")
        self.assertFalse(result["runtime_applied"])
        self.assertFalse((self.state / "runtime-updates").exists())
        self.request.assert_not_called()

    def test_scheduling_failure_does_not_invoke_foreground_upgrade(self):
        self.request.side_effect = SetupError("scheduler unavailable")
        with mock.patch.object(update, "run") as run:
            result = update.before_start(self.state, "audit", progress=lambda _: None)
        self.assertEqual(result["status"], "deferred")
        self.assertFalse(result["blocking"])
        self.assertFalse(result["runtime_applied"])
        run.assert_not_called()
        self.runtime_check.assert_not_called()

    def test_desk_dispatch_uses_staged_transaction_and_reports_actual_applied(self):
        desk = private_dir(Path(self.temporary.name) / "desk")
        write_json(desk / "instance/instance.json", {"schema": 1, "format": "red-magic-desk-instance-v1",
                   "customer_id": "alice", "binding_id": "binding", "build_complete": True})
        with mock.patch.object(desk_source_upgrade, "check", return_value={"status": "upgrade_available"}), \
                mock.patch.object(desk_source_upgrade, "upgrade", return_value={"status": "upgraded", "source_verified": True}) as upgraded, \
                mock.patch.object(desk_engine_upgrade, "run", return_value={"status": "external_managed", "component": "desk_claude_engine"}):
            result = update.run(desk, "desk")
        self.assertEqual(result["status"], "completed")
        self.assertTrue(result["runtime_applied"])
        upgraded.assert_called_once_with(desk, no_prompt=True)

    def test_desk_policy_cannot_be_rebound_to_another_customer(self):
        desk = private_dir(Path(self.temporary.name) / "desk")
        record = {"schema": 1, "format": "red-magic-desk-instance-v1", "customer_id": "alice", "binding_id": "binding"}
        write_json(desk / "instance/instance.json", record)
        update.configure(desk, "desk")
        write_json(desk / "instance/instance.json", {**record, "customer_id": "bob"})
        with self.assertRaisesRegex(update.ManagedUpdateError, "identity_changed"):
            update.run(desk, "desk")

    def test_desk_identity_accepts_real_default_and_existing_binding_contract(self):
        bindings = ("rm-" + "a" * 32, "Production-Environment-01", "A" * 128)
        from integrations import cc_desk
        for index, binding in enumerate(bindings):
            desk = private_dir(Path(self.temporary.name) / ("desk-binding-" + str(index)))
            write_json(desk / "instance/instance.json", {"schema": 1, "format": cc_desk.FORMAT,
                       "customer_id": "alice", "binding_id": binding, "build_complete": True})
            with self.subTest(binding=binding):
                self.assertTrue(cc_desk.NAME.fullmatch(binding))
                created = update.configure(desk, "desk")
                self.assertEqual(created["mode"], "auto")
                self.assertEqual(update.policy(desk, "desk")["identity"], created["identity"])

    def test_desk_identity_does_not_widen_customer_or_binding_contract(self):
        cases = (("Alice", "rm-" + "a" * 32), ("alice", "A" * 129), ("alice", "../other"))
        for index, (customer, binding) in enumerate(cases):
            desk = private_dir(Path(self.temporary.name) / ("invalid-binding-" + str(index)))
            write_json(desk / "instance/instance.json", {"schema": 1, "format": "red-magic-desk-instance-v1",
                       "customer_id": customer, "binding_id": binding, "build_complete": True})
            with self.subTest(customer=customer, binding=binding), self.assertRaises(update.ManagedUpdateError):
                update.configure(desk, "desk")
            self.assertFalse((desk / "runtime-updates").exists())


class ReleaseChannelTests(unittest.TestCase):
    def test_prerelease_name_is_rejected_even_when_github_marks_release_stable(self):
        from provisioning import update_sources
        for tag in ("v27.0.0-alpha.0.1.1", "v1.2.3-beta1", "v45.0.0-rc.1", "bun-v1.4.0-canary", "v2.1.0-preview"):
            with self.subTest(tag=tag), mock.patch.object(update_sources, "_metadata", return_value={"draft": False, "prerelease": False, "tag_name": tag}) as fetched:
                with self.assertRaisesRegex(update_sources.SourceUpdateError, "source_release_not_stable"):
                    # Node uses its complete official distribution index. The
                    # generic GitHub latest-release contract still applies to
                    # cloudflared and must reject mislabeled prereleases.
                    update_sources._discover("cloudflared", Path("/unused"))
                self.assertEqual(fetched.call_count, 1)
