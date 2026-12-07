"""Real flock, private snapshots and policy CAS; namespace health is a fixture."""
import hashlib
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

from provisioning import managed_boundary_migration as migration, tenant_boundary as boundary
from provisioning.common import lock, private_dir, read_private, write_json, write_private


class Interrupted(BaseException):
    pass


class BoundaryMigrationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        self.root = private_dir(Path(temporary.name) / "desk")
        self.instance = private_dir(self.root / "instance")
        self.transaction = private_dir(self.instance / "source-upgrades/transactions" / ("a" * 32))
        self.old_cli = self.root / "old-cli"
        self.new_cli = self.root / "new-cli"
        for item in (self.old_cli, self.new_cli):
            shutil.copyfile('/usr/bin/true', item); item.chmod(0o700)
        with self.new_cli.open('ab') as file:
            file.write(b'new fixture version')
        write_json(self.instance / "instance.json", {"schema": 1, "format": "red-magic-desk-instance-v1",
            "customer_id": "alice", "binding_id": "binding", "claude_path": str(self.old_cli)})
        with mock.patch.object(boundary, "_tools", side_effect=boundary.BoundaryError("system_tool_untrusted")):
            boundary.configure(self.instance)
        self.policy_file = self.instance / "tenant-boundary/policy.json"
        self.launcher_file = self.instance / "tenant-boundary/executor"
        write_private(self.launcher_file, boundary._launcher(self.instance, toolkit='/previous/red-magic-toolkit'))
        self.launcher_file.chmod(0o700)
        self.old_policy = read_private(self.policy_file)
        self.old_launcher = read_private(self.launcher_file)
        patch = mock.patch.object(boundary, "probe", return_value={"status": "ready", "runtime_verified": True})
        self.probe = patch.start(); self.addCleanup(patch.stop)

    def prepare(self):
        return migration.prepare(self.instance, self.transaction, claude_path=str(self.new_cli))

    def test_private_snapshot_precedes_write_and_policy_retains_identity(self):
        with lock(self.instance):
            self.prepare()
            self.assertEqual(read_private(self.policy_file), self.old_policy)
            self.assertEqual(read_private(self.launcher_file), self.old_launcher)
            self.probe.assert_not_called()
            result = migration.apply(self.instance, self.transaction)
        self.assertTrue(result["runtime_verified"])
        self.assertFalse(result["strong_isolation_verified"])
        current = json.loads(read_private(self.policy_file)); previous = json.loads(self.old_policy)
        self.assertEqual(current["identity"], previous["identity"])
        self.assertEqual(current["resources_sha256"], previous["resources_sha256"])
        self.assertEqual(current["cli"]["path"], str(self.new_cli))
        self.assertEqual(current["created_at"], previous["created_at"])
        folder, record = migration._read(self.instance, self.transaction)
        self.assertEqual(record["phase"], "applied")
        self.assertEqual(migration._bytes(folder, record, 'previous'), (self.old_policy, self.old_launcher))

    def test_failed_actual_probe_can_restore_both_original_files(self):
        self.probe.return_value = {"status": "blocked", "runtime_verified": False}
        with lock(self.instance):
            self.prepare()
            with self.assertRaisesRegex(migration.BoundaryMigrationError, "boundary_migration_probe_failed"):
                migration.apply(self.instance, self.transaction)
            migration.rollback(self.instance, self.transaction)
        self.assertEqual(read_private(self.policy_file), self.old_policy)
        self.assertEqual(read_private(self.launcher_file), self.old_launcher)

    def test_crash_between_policy_and_launcher_writes_recovers_only_saved_candidate(self):
        original = boundary.write_private
        def write(file, raw):
            original(file, raw)
            if file == self.policy_file:
                raise Interrupted()
        with lock(self.instance):
            self.prepare()
            with mock.patch.object(boundary, "write_private", side_effect=write), self.assertRaises(Interrupted):
                migration.apply(self.instance, self.transaction)
            self.assertNotEqual(read_private(self.policy_file), self.old_policy)
            self.assertEqual(read_private(self.launcher_file), self.old_launcher)
            self.assertEqual(migration._read(self.instance, self.transaction)[1]["phase"], "prepared")
            migration.apply(self.instance, self.transaction)
        self.assertEqual(migration._read(self.instance, self.transaction)[1]["phase"], "applied")

    def test_changed_admin_policy_is_never_replaced_by_resume_or_rollback(self):
        with lock(self.instance):
            self.prepare()
            modified = json.loads(self.old_policy); modified['created_at'] += 1
            write_json(self.policy_file, modified)
            current = read_private(self.policy_file)
            for call in (migration.apply, migration.rollback):
                with self.assertRaisesRegex(migration.BoundaryMigrationError, 'boundary_policy_changed'):
                    call(self.instance, self.transaction)
                self.assertEqual(read_private(self.policy_file), current)

    def test_helper_changes_after_preview_are_not_silently_adopted(self):
        with lock(self.instance):
            self.prepare()
            with mock.patch.object(boundary, '_helpers', return_value={key:'f'*64 for key in boundary.HELPERS}), \
                    self.assertRaises(boundary.BoundaryError):
                migration.apply(self.instance, self.transaction)
        self.assertEqual(read_private(self.policy_file), self.old_policy)
        self.assertEqual(read_private(self.launcher_file), self.old_launcher)

    def test_unconfigured_snapshot_cannot_erase_a_newly_registered_boundary(self):
        self.policy_file.unlink(); self.launcher_file.unlink()
        with lock(self.instance):
            self.prepare()
            write_private(self.policy_file, self.old_policy)
            write_private(self.launcher_file, self.old_launcher)
            with self.assertRaisesRegex(migration.BoundaryMigrationError, 'boundary_policy_changed'):
                migration.rollback(self.instance, self.transaction)
        self.assertEqual(read_private(self.policy_file), self.old_policy)

    def test_lock_or_transaction_location_cannot_be_faked(self):
        with self.assertRaises(boundary.BoundaryError):
            self.prepare()
        with lock(self.instance), self.assertRaisesRegex(migration.BoundaryMigrationError, 'boundary_snapshot_location_invalid'):
            migration.prepare(self.instance, self.root / 'unrelated', claude_path=str(self.new_cli))


if __name__ == '__main__':
    unittest.main()
