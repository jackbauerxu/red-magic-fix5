"""Real private directories/locks/renames, with a controlled offline builder."""
import hashlib
import json
import os
from pathlib import Path
import tempfile
import types
import unittest
from unittest import mock

from integrations import cc_desk
from provisioning import desk_isolation, desk_source_upgrade as upgrade
from provisioning.common import SetupError, lock, private_dir, read_private, write_json, write_private


class Interrupted(BaseException):
    pass


class DeskSourceUpgradeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.state = private_dir(self.root / "install")
        self.instance = private_dir(self.state / "instance")
        self.source = private_dir(self.instance / "source")
        write_private(self.source / "server.py", "original fixed server\n")
        write_private(self.source / "apps/server/web/index.html", "original browser\n")
        self.previous = {"schema": 1, "format": cc_desk.FORMAT, "version": "4.15.0", "commit": cc_desk.COMMIT,
                         "customer_id": "alice", "binding_id": "alice-env", "port": 17877, "public_host": "",
                         "claude_path": "/trusted/claude", "build_complete": True, "real_model_tested": False,
                         "source_hashes": self.hashes(self.source), "custom_preserved": "same"}
        write_json(self.instance / "instance.json", self.previous)
        self.original_bytes = read_private(self.instance / "instance.json")
        self.original_inode = self.source.stat().st_ino
        self.protected = {}
        for name in ("secrets/anthropic.key", "secrets/workspace.key", "secrets/audit.json", "Red-Magic.desk.json",
                     "home/project.txt", "data/history.db", "claude-config/history.txt", "outbox/result.json"):
            write_private(self.instance / name, "preserve " + name)
            self.protected[name] = (self.instance / name).read_bytes()
        patches = [mock.patch.object(upgrade.managed_services, "status", return_value={"status": "not_installed"}),
                   mock.patch.object(cc_desk, "_assert_isolation", return_value={"status": "bound"}),
                   mock.patch.object(desk_isolation, "assert_instance", return_value={"status": "bound"}),
                   mock.patch.object(upgrade.platform, "system", return_value="Linux")]
        for patch in patches:
            patch.start(); self.addCleanup(patch.stop)
        patch = mock.patch.object(upgrade, "_build_candidate", side_effect=self.build_candidate)
        self.builder = patch.start(); self.addCleanup(patch.stop)

    @staticmethod
    def hashes(source):
        return {str(file.relative_to(source)): hashlib.sha256(file.read_bytes()).hexdigest()
                for file in sorted(source.rglob("*")) if file.is_file()}

    def build_candidate(self, state, places, previous, *, source_archive, expected):
        self.assertEqual(state, self.state)
        candidate = private_dir(places["candidate"])
        write_private(candidate / "server.py", "new fixed server\n")
        write_private(candidate / "apps/server/web/index.html", "new browser\n")
        write_private(candidate / "apps/server/web/assets/ui.js", "new javascript\n")
        result = {**previous, "version": expected["version"], "commit": expected["commit"],
                  "source_adapter": expected["adapter_sha256"],
                  "source_hashes": self.hashes(candidate), "node_version": "v24.22.3", "build_complete": True}
        write_json(places["candidate_record"], result)
        return result

    def preserved(self):
        for name, expected in self.protected.items():
            self.assertEqual((self.instance / name).read_bytes(), expected, name)

    def interrupt_move(self, number, *, after=True):
        original, calls = upgrade._move, []
        def move(*args):
            calls.append(args)
            if len(calls) == number and not after:
                raise Interrupted()
            original(*args)
            if len(calls) == number and after:
                raise Interrupted()
        return mock.patch.object(upgrade, "_move", side_effect=move)

    def test_check_missing_is_read_only_and_guard_does_not_create(self):
        missing = self.root / "absent"
        self.assertEqual(upgrade.check(missing)["status"], "not_prepared")
        self.assertTrue(upgrade.assert_start_allowed(missing))
        self.assertTrue(upgrade.assert_instance_start_allowed(missing / "arbitrary-instance"))
        self.assertFalse(missing.exists()); self.builder.assert_not_called()

    def test_old_install_status_is_available_without_mutation(self):
        before = sorted(str(path.relative_to(self.state)) for path in self.state.rglob("*"))
        result = upgrade.check(self.state)
        self.assertEqual(result["status"], "upgrade_available"); self.assertTrue(result["source_verified"])
        self.assertEqual(before, sorted(str(path.relative_to(self.state)) for path in self.state.rglob("*")))
        self.builder.assert_not_called()

    def test_known_previous_commit_migrates_to_reviewed_commit_and_retains_old_record(self):
        previous = {**self.previous, "commit": "e5386a8f4e105a0c13a4ba1ff791e99c7ede17b7"}
        write_json(self.instance / "instance.json", previous)
        original = read_private(self.instance / "instance.json")
        self.assertEqual(upgrade.check(self.state)["status"], "upgrade_available")
        self.assertEqual(upgrade.upgrade(self.state, no_prompt=True)["status"], "upgraded")
        current = json.loads(read_private(self.instance / "instance.json"))
        self.assertEqual(current["commit"], cc_desk.COMMIT)
        record = upgrade._read(self.instance)
        self.assertEqual(read_private(upgrade._locations(self.instance, record)["previous_record"]), original)
        self.preserved()

    def test_unreviewed_previous_commit_is_not_migrated_by_guessing(self):
        write_json(self.instance / "instance.json", {**self.previous, "commit": "f" * 40})
        self.assertEqual(upgrade.check(self.state)["status"], "state_invalid")
        with self.assertRaises(upgrade.DeskSourceUpgradeError):
            upgrade.upgrade(self.state, no_prompt=True)
        self.builder.assert_not_called()

    def test_upgrade_preserves_source_record_and_all_customer_data(self):
        result = upgrade.upgrade(self.state, no_prompt=True)
        self.assertEqual(result["status"], "upgraded"); self.assertTrue(result["service_restart_required"])
        self.assertFalse(result["service_started"]); self.assertFalse(result["requests_replayed"])
        self.assertFalse(result["customer_data_modified"])
        retained = Path(result["retained_previous_path"])
        self.assertEqual(retained.stat().st_ino, self.original_inode)
        self.assertEqual((retained / "server.py").read_text(), "original fixed server\n")
        record = upgrade._read(self.instance); places = upgrade._locations(self.instance, record)
        self.assertEqual(read_private(places["previous_record"]), self.original_bytes)
        current = json.loads(read_private(self.instance / "instance.json"))
        self.assertEqual(current["version"], upgrade._expected()["version"])
        self.assertIn("apps/server/web/assets/ui.js", current["source_hashes"])
        self.assertEqual(upgrade.check(self.state)["status"], "current")
        self.assertTrue(upgrade.assert_start_allowed(self.state)); self.preserved()

    def test_already_current_does_not_check_service_or_build(self):
        upgrade.upgrade(self.state)
        with mock.patch.object(upgrade.managed_services, "status", side_effect=AssertionError("no service action")):
            result = upgrade.upgrade(self.state)
        self.assertEqual(result["status"], "already_current"); self.assertEqual(self.builder.call_count, 1)
        self.assertFalse(result["service_restart_required"])

    def test_prepared_current_adapter_is_not_a_completed_interface(self):
        value = {**self.previous, "version": upgrade._expected()["version"],
                 "source_adapter": upgrade.adapter_identity(), "build_complete": False}
        write_json(self.instance / "instance.json", value)
        self.assertEqual(upgrade.check(self.state)["status"], "upgrade_available")
        self.assertEqual(upgrade.upgrade(self.state)["status"], "upgraded")

    def test_current_marker_without_bound_browser_output_is_not_current(self):
        value = {**self.previous, "version": upgrade._expected()["version"], "source_adapter": upgrade.adapter_identity(),
                 "source_hashes": {"server.py": self.previous["source_hashes"]["server.py"]}}
        write_json(self.instance / "instance.json", value)
        self.assertEqual(upgrade.check(self.state)["status"], "upgrade_available")

    def test_missing_service_registration_keeps_private_service_parents(self):
        old_umask = os.umask(0o022)
        try:
            upgrade.upgrade(self.state)
        finally:
            os.umask(old_umask)
        self.assertEqual((self.state / "services").stat().st_mode & 0o777, 0o700)
        self.assertEqual((self.state / "services/desk").stat().st_mode & 0o777, 0o700)
        # This is the same private directory gate used by later service install.
        self.assertEqual(private_dir(self.state / "services"), self.state / "services")
        self.assertEqual(private_dir(self.state / "services/desk"), self.state / "services/desk")

    def test_running_service_rejected_before_staging_or_build(self):
        with mock.patch.object(upgrade.managed_services, "status", return_value={"status": "running", "active": True, "process_id": 10}):
            with self.assertRaises(upgrade.DeskSourceUpgradeError) as caught:
                upgrade.upgrade(self.state)
        self.assertEqual(caught.exception.reason, "service_running")
        self.assertFalse((self.instance / "source-upgrades").exists()); self.builder.assert_not_called()

    def test_unknown_service_is_not_assumed_stopped(self):
        with mock.patch.object(upgrade.managed_services, "status", return_value={"status": "stopped", "active": False, "process_id": 0, "runtime_verified": False}):
            with self.assertRaises(upgrade.DeskSourceUpgradeError) as caught:
                upgrade.upgrade(self.state)
        self.assertEqual(caught.exception.reason, "service_unknown"); self.builder.assert_not_called()

    def test_foreground_instance_lock_prevents_upgrade(self):
        with lock(self.instance), self.assertRaises(upgrade.DeskSourceUpgradeError) as caught:
            upgrade.upgrade(self.state)
        self.assertEqual(caught.exception.reason, "operation_busy"); self.builder.assert_not_called(); self.preserved()

    def test_service_management_lock_prevents_upgrade(self):
        private_dir(self.state / "services")
        with lock(self.state / "services/desk"), self.assertRaises(upgrade.DeskSourceUpgradeError) as caught:
            upgrade.upgrade(self.state)
        self.assertEqual(caught.exception.reason, "operation_busy"); self.builder.assert_not_called()

    def test_failed_build_retains_original_and_does_not_start(self):
        self.builder.side_effect = SetupError("private credential must not escape")
        with self.assertRaises(upgrade.DeskSourceUpgradeError) as caught:
            upgrade.upgrade(self.state)
        self.assertEqual(caught.exception.reason, "preparation_failed")
        self.assertNotIn("private credential", str(caught.exception))
        self.assertEqual(self.source.stat().st_ino, self.original_inode)
        self.assertEqual(read_private(self.instance / "instance.json"), self.original_bytes)
        self.assertEqual(upgrade._read(self.instance)["phase"], "failed")
        self.assertTrue(upgrade.assert_start_allowed(self.state)); self.preserved()

    def test_failed_build_can_be_explicitly_retried_with_new_transaction(self):
        self.builder.side_effect = SetupError("build failed")
        with self.assertRaises(upgrade.DeskSourceUpgradeError): upgrade.upgrade(self.state)
        first = upgrade._read(self.instance)["transaction"]
        self.builder.side_effect = self.build_candidate
        self.assertEqual(upgrade.upgrade(self.state)["status"], "upgraded")
        self.assertNotEqual(upgrade._read(self.instance)["transaction"], first)

    def test_interrupted_preparation_keeps_old_source_and_rebuilds_new_attempt(self):
        self.builder.side_effect = Interrupted()
        with self.assertRaises(Interrupted): upgrade.upgrade(self.state)
        first = upgrade._read(self.instance)["transaction"]
        with self.assertRaises(upgrade.DeskSourceUpgradeError): upgrade.assert_start_allowed(self.state)
        self.builder.side_effect = self.build_candidate
        self.assertEqual(upgrade.upgrade(self.state)["status"], "upgraded")
        self.assertNotEqual(upgrade._read(self.instance)["transaction"], first)
        self.assertEqual(self.builder.call_count, 2); self.preserved()

    def test_crash_after_old_source_move_recovers_without_rebuilding(self):
        with self.interrupt_move(1), self.assertRaises(Interrupted): upgrade.upgrade(self.state)
        self.assertFalse(self.source.exists())
        self.assertEqual(upgrade.check(self.state)["status"], "recovery_required")
        with self.assertRaises(upgrade.DeskSourceUpgradeError): upgrade.assert_instance_start_allowed(self.instance)
        result = upgrade.upgrade(self.state)
        self.assertEqual(result["status"], "recovered"); self.assertEqual(self.builder.call_count, 1); self.preserved()

    def test_crash_after_new_source_move_recovers_metadata_without_rebuild(self):
        with self.interrupt_move(2), self.assertRaises(Interrupted): upgrade.upgrade(self.state)
        self.assertEqual((self.source / "server.py").read_text(), "new fixed server\n")
        self.assertEqual(read_private(self.instance / "instance.json"), self.original_bytes)
        self.assertEqual(upgrade.upgrade(self.state)["status"], "recovered")
        self.assertEqual(self.builder.call_count, 1); self.preserved()

    def test_crash_after_instance_metadata_write_is_reconciled(self):
        original = upgrade._write_instance
        def interrupt(*args):
            original(*args); raise Interrupted()
        with mock.patch.object(upgrade, "_write_instance", side_effect=interrupt), self.assertRaises(Interrupted):
            upgrade.upgrade(self.state)
        self.assertNotEqual(read_private(self.instance / "instance.json"), self.original_bytes)
        self.assertEqual(upgrade.upgrade(self.state)["status"], "recovered")
        self.assertEqual(self.builder.call_count, 1); self.preserved()

    def test_crash_before_completion_receipt_resumes_existing_candidate(self):
        original = upgrade._save
        def interrupt(instance, record, phase=None):
            if phase == "complete": raise Interrupted()
            return original(instance, record, phase)
        with mock.patch.object(upgrade, "_save", side_effect=interrupt), self.assertRaises(Interrupted):
            upgrade.upgrade(self.state)
        self.assertEqual(upgrade._read(self.instance)["phase"], "record_written")
        self.assertEqual(upgrade.upgrade(self.state)["status"], "recovered")
        self.assertEqual(self.builder.call_count, 1)

    def test_lost_completion_reply_does_not_repeat_upgrade(self):
        original = upgrade._save
        def interrupt(instance, record, phase=None):
            original(instance, record, phase)
            if phase == "complete": raise Interrupted()
        with mock.patch.object(upgrade, "_save", side_effect=interrupt), self.assertRaises(Interrupted):
            upgrade.upgrade(self.state)
        self.assertEqual(upgrade.upgrade(self.state)["status"], "already_current")
        self.assertEqual(self.builder.call_count, 1)

    def test_rename_error_rolls_back_and_retains_candidate(self):
        original, calls = upgrade._move, []
        def fail(*args):
            original(*args); calls.append(args)
            if len(calls) == 2: raise OSError("after new rename")
        with mock.patch.object(upgrade, "_move", side_effect=fail):
            result = upgrade.upgrade(self.state)
        self.assertEqual(result["status"], "rolled_back")
        self.assertEqual(self.source.stat().st_ino, self.original_inode)
        self.assertEqual(read_private(self.instance / "instance.json"), self.original_bytes)
        record = upgrade._read(self.instance)
        self.assertTrue(upgrade._locations(self.instance, record)["rejected"].is_dir()); self.preserved()

    def test_tampered_candidate_after_crash_rolls_back_without_using_it(self):
        with self.interrupt_move(1, after=False), self.assertRaises(Interrupted): upgrade.upgrade(self.state)
        record = upgrade._read(self.instance); places = upgrade._locations(self.instance, record)
        write_private(places["candidate"] / "server.py", "changed candidate")
        self.assertEqual(upgrade.upgrade(self.state)["status"], "rolled_back")
        self.assertEqual(self.source.stat().st_ino, self.original_inode)
        self.assertEqual(read_private(self.instance / "instance.json"), self.original_bytes); self.preserved()

    def test_unrelated_instance_metadata_is_never_overwritten(self):
        with self.interrupt_move(2), self.assertRaises(Interrupted): upgrade.upgrade(self.state)
        changed = {**self.previous, "port": 18000}; write_json(self.instance / "instance.json", changed)
        changed_bytes = read_private(self.instance / "instance.json")
        with self.assertRaises(upgrade.DeskSourceUpgradeError): upgrade.upgrade(self.state)
        self.assertEqual(read_private(self.instance / "instance.json"), changed_bytes)
        with self.assertRaises(upgrade.DeskSourceUpgradeError): upgrade.assert_start_allowed(self.state)

    def test_replaced_source_inode_is_not_adopted_or_overwritten(self):
        with self.interrupt_move(1), self.assertRaises(Interrupted): upgrade.upgrade(self.state)
        private_dir(self.source); write_private(self.source / "foreign.txt", "unrelated")
        inode = self.source.stat().st_ino
        with self.assertRaises(upgrade.DeskSourceUpgradeError): upgrade.upgrade(self.state)
        self.assertEqual(self.source.stat().st_ino, inode)
        self.assertEqual((self.source / "foreign.txt").read_text(), "unrelated")

    def test_pending_transaction_requires_same_adapter_implementation(self):
        with self.interrupt_move(1), self.assertRaises(Interrupted): upgrade.upgrade(self.state)
        journal = read_private(self.instance / "source-upgrades/upgrade.json")
        with mock.patch.object(upgrade, "adapter_identity", return_value="f" * 64):
            with self.assertRaises(upgrade.DeskSourceUpgradeError): upgrade.upgrade(self.state)
            with self.assertRaises(upgrade.DeskSourceUpgradeError): upgrade.assert_start_allowed(self.state)
        self.assertEqual(read_private(self.instance / "source-upgrades/upgrade.json"), journal)

    def test_completed_history_does_not_pin_future_adapter(self):
        upgrade.upgrade(self.state)
        with mock.patch.object(upgrade, "adapter_identity", return_value="f" * 64):
            self.assertTrue(upgrade.assert_start_allowed(self.state))
            self.assertEqual(upgrade.check(self.state)["status"], "upgrade_available")
            self.assertEqual(upgrade.upgrade(self.state)["status"], "upgraded")
        self.assertEqual(self.builder.call_count, 2)

    def test_eight_retained_attempts_block_further_downloads(self):
        self.builder.side_effect = SetupError("controlled build failure")
        for unused in range(8):
            with self.assertRaises(upgrade.DeskSourceUpgradeError): upgrade.upgrade(self.state)
        with self.assertRaises(upgrade.DeskSourceUpgradeError) as caught: upgrade.upgrade(self.state)
        self.assertEqual(caught.exception.reason, "history_full"); self.assertEqual(self.builder.call_count, 8)
        self.preserved()

    def test_journal_symlink_and_duplicate_json_fail_closed(self):
        upgrade.upgrade(self.state)
        journal = self.instance / "source-upgrades/upgrade.json"
        raw = read_private(journal); external = self.root / "external.json"; write_private(external, raw)
        journal.unlink(); journal.symlink_to(external)
        with self.assertRaises(SetupError): upgrade.assert_start_allowed(self.state)
        journal.unlink(); write_private(journal, b'{"schema":1,' + raw[1:])
        with self.assertRaises(SetupError): upgrade.assert_start_allowed(self.state)

    def test_changed_original_during_preparation_remains_blocked(self):
        def change(*args, **kwargs):
            result = self.build_candidate(*args, **kwargs)
            value = {**self.previous, "port": 18000}; write_json(self.instance / "instance.json", value)
            return result
        self.builder.side_effect = change
        with self.assertRaises(upgrade.DeskSourceUpgradeError): upgrade.upgrade(self.state)
        self.assertEqual(upgrade._read(self.instance)["phase"], "preparing")
        with self.assertRaises(upgrade.DeskSourceUpgradeError): upgrade.assert_start_allowed(self.state)
        self.preserved()

    def test_service_started_during_build_prevents_switch(self):
        states = [{"status": "not_installed"}] * 2 + [{"status": "running", "active": True, "process_id": 42}]
        with mock.patch.object(upgrade.managed_services, "status", side_effect=states):
            with self.assertRaises(upgrade.DeskSourceUpgradeError): upgrade.upgrade(self.state)
        self.assertEqual(self.source.stat().st_ino, self.original_inode)
        self.assertEqual(read_private(self.instance / "instance.json"), self.original_bytes); self.preserved()

    def test_forged_candidate_cannot_change_customer_binding(self):
        def change(*args, **kwargs):
            result = self.build_candidate(*args, **kwargs)
            result["customer_id"] = "bob"; write_json(args[1]["candidate_record"], result)
            return result
        self.builder.side_effect = change
        with self.assertRaises(upgrade.DeskSourceUpgradeError): upgrade.upgrade(self.state)
        self.assertEqual(read_private(self.instance / "instance.json"), self.original_bytes)
        self.assertEqual(self.source.stat().st_ino, self.original_inode)

    def test_interrupted_rollback_recovers_old_source_and_metadata(self):
        original, calls = upgrade._move, []
        def fail(*args):
            original(*args); calls.append(args)
            if len(calls) == 2: raise OSError("candidate activation failed")
            if len(calls) == 3: raise Interrupted()
        with mock.patch.object(upgrade, "_move", side_effect=fail), self.assertRaises(Interrupted):
            upgrade.upgrade(self.state)
        self.assertEqual(upgrade._read(self.instance)["phase"], "rolling_back")
        self.assertEqual(upgrade.upgrade(self.state)["status"], "rolled_back")
        self.assertEqual(self.source.stat().st_ino, self.original_inode)
        self.assertEqual(read_private(self.instance / "instance.json"), self.original_bytes)
        self.assertEqual(self.builder.call_count, 1); self.preserved()

    def test_secondary_completion_receipt_failure_does_not_hide_transaction(self):
        original, failed = upgrade.write_json, []
        def fail(file, value):
            if Path(file).name == "transaction.json" and value.get("phase") == "complete" and not failed:
                failed.append(True); raise OSError("history fsync failed")
            return original(file, value)
        with mock.patch.object(upgrade, "write_json", side_effect=fail):
            result = upgrade.upgrade(self.state)
        self.assertEqual(result["status"], "rolled_back")
        self.assertEqual(upgrade._read(self.instance)["phase"], "rolled_back")
        self.assertEqual(self.source.stat().st_ino, self.original_inode)
        self.assertEqual(read_private(self.instance / "instance.json"), self.original_bytes)

    def test_original_source_changed_during_build_remains_blocked(self):
        def change(*args, **kwargs):
            result = self.build_candidate(*args, **kwargs)
            write_private(self.source / "server.py", "unverified external change")
            return result
        self.builder.side_effect = change
        with self.assertRaises(upgrade.DeskSourceUpgradeError): upgrade.upgrade(self.state)
        with self.assertRaises(upgrade.DeskSourceUpgradeError): upgrade.assert_start_allowed(self.state)
        self.assertEqual((self.source / "server.py").read_text(), "unverified external change")
        self.preserved()


class DeskSourceBuildTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.instance = private_dir(self.root / "instance")
        self.source = private_dir(self.instance / "source")
        private_dir(self.instance / "home"); private_dir(self.instance / "outbox")
        write_private(self.source / "server.py", "fixed source")
        write_private(self.source / "apps/server/web/index.html", "old browser")
        record = {"schema": 1, "format": cc_desk.FORMAT, "version": "4.15.0", "commit": cc_desk.COMMIT,
                  "customer_id": "alice", "binding_id": "alice-env", "port": 17877, "public_host": "",
                  "claude_path": "/trusted/claude", "build_complete": True, "real_model_tested": False,
                  "source_hashes": DeskSourceUpgradeTests.hashes(self.source)}
        write_json(self.instance / "instance.json", record)
        patch = mock.patch.object(cc_desk, "_assert_isolation", return_value={"status": "bound"})
        patch.start(); self.addCleanup(patch.stop)

    def test_normal_build_registers_browser_output_and_rejects_tampering(self):
        def build(source, home, **kwargs):
            write_private(source / "apps/server/web/index.html", "new browser")
            write_private(source / "apps/server/web/new.js", "new code")
            return "v24.22.3"
        with mock.patch.object(cc_desk, "_build_source", side_effect=build):
            self.assertTrue(cc_desk.build(self.instance)["build_complete"])
        record = json.loads(read_private(self.instance / "instance.json"))
        self.assertIn("apps/server/web/new.js", record["source_hashes"])
        write_private(self.source / "apps/server/web/new.js", "changed browser")
        with self.assertRaises(cc_desk.DeskError): cc_desk.status(self.instance)

    def test_failed_normal_build_can_retry_without_stale_browser_hashes(self):
        def fail(source, home, **kwargs):
            write_private(source / "apps/server/web/index.html", "partial build")
            raise cc_desk.DeskError("controlled build failed")
        with mock.patch.object(cc_desk, "_build_source", side_effect=fail), self.assertRaises(cc_desk.DeskError):
            cc_desk.build(self.instance)
        partial = json.loads(read_private(self.instance / "instance.json"))
        self.assertFalse(partial["build_complete"])
        self.assertNotIn("apps/server/web/index.html", partial["source_hashes"])
        with mock.patch.object(cc_desk, "_build_source", return_value="v24.22.3"):
            self.assertTrue(cc_desk.build(self.instance)["build_complete"])

    def test_build_that_changes_immutable_source_is_not_accepted(self):
        def build(source, home, **kwargs):
            write_private(source / "server.py", "unreviewed source")
            return "v24.22.3"
        with mock.patch.object(cc_desk, "_build_source", side_effect=build), self.assertRaises(cc_desk.DeskError):
            cc_desk.build(self.instance)
        self.assertFalse(json.loads(read_private(self.instance / "instance.json"))["build_complete"])

    def test_build_helper_uses_explicit_home_and_no_lifecycle_or_api_environment(self):
        calls = []
        def run(command, **kwargs):
            calls.append((command, kwargs))
            if len(calls) == 3:
                write_private(self.source / "apps/server/web/index.html", "new browser")
            return types.SimpleNamespace(returncode=0)
        with mock.patch.object(cc_desk, "_runtime", return_value="/trusted/node"), \
                mock.patch.object(cc_desk.shutil, "which", return_value="/trusted/npm"), \
                mock.patch.object(cc_desk.subprocess, "run", side_effect=run), \
                mock.patch.object(cc_desk.subprocess, "check_output", return_value="v24.22.3\n"), \
                mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "fixture-secret", "NODE_OPTIONS": "--require fixture-preload"}):
            self.assertEqual(cc_desk._build_source(self.source, self.instance / "home"), "v24.22.3")
        self.assertEqual(len(calls), 3)
        self.assertIn("--ignore-scripts", calls[0][0]); self.assertEqual(calls[0][0][1], "ci")
        for command, options in calls:
            self.assertEqual(options["cwd"], self.source)
            self.assertEqual(options["env"]["HOME"], str(self.instance / "home"))
            self.assertEqual(options["env"]["ELECTRON_SKIP_BINARY_DOWNLOAD"], "1")
            self.assertNotIn("ANTHROPIC_API_KEY", options["env"])
            self.assertNotIn("NODE_OPTIONS", options["env"])
            self.assertFalse(options.get("shell", False))

    def test_web_output_links_are_not_registered(self):
        output = self.source / "apps/server/web/linked.js"
        output.symlink_to(self.source / "server.py")
        with self.assertRaises(SetupError):
            cc_desk._built_source_hashes(self.source, {"server.py": hashlib.sha256(b"fixed source").hexdigest()})


if __name__ == "__main__":
    unittest.main()
