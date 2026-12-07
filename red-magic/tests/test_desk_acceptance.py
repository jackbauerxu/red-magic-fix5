"""Scoped desk acceptance: real files/locks, explicit health/service fixtures.

No model, network disconnect or machine reboot is performed by these tests.
The recorded statements always remain human attestations. One complete round
uses real GnuPG project backup/recovery; isolated ordering tests use a marked
recovery fixture and never count as a live customer acceptance.
"""
import contextlib
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest import mock

from integrations import cc_desk
from provisioning import desk_acceptance as acceptance, desk_isolation, desk_recovery, project_recovery
from provisioning.common import ActionRequired, SetupError, lock, private_dir, read_private, write_json, write_private


PASSWORD = "disposable desk acceptance recovery phrase 418"


class DeskAcceptanceTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(); self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.home = private_dir(self.root / "account")
        patch = mock.patch.object(desk_isolation, "_home", return_value=self.home)
        patch.start(); self.addCleanup(patch.stop)
        desk_isolation.ensure_binding("alice", audit_url="https://audit.example.test")
        self.desk = private_dir(self.root / "desk")
        self.instance = private_dir(self.desk / "instance")
        self.state = self.desk / "acceptance"
        self.project = private_dir(self.root / "project")
        (self.project / "main.py").write_text("print('real project file')\n")
        self.recovery = self.desk / "project-recovery"
        for directory in ("source", "secrets", "data", "home", "claude-config", "outbox"):
            private_dir(self.instance / directory)
        write_private(self.instance / "source/server.py", "fixed adapter fixture\n")
        write_json(self.instance / "instance.json", {
            "schema": 1, "format": cc_desk.FORMAT, "version": "4.17.0", "commit": cc_desk.COMMIT,
            "customer_id": "alice", "binding_id": "alice-desk", "port": 17877, "public_host": "",
            "claude_path": "/trusted/claude", "build_complete": True, "real_model_tested": False,
            "source_adapter": "c" * 64,
            "source_hashes": {"server.py": hashlib.sha256(b"fixed adapter fixture\n").hexdigest()}})
        write_json(self.instance / "secrets/audit.json", {
            "schema": 1, "customer_id": "alice", "binding_id": "alice-desk",
            "audit_url": "https://audit.example.test", "ingest_token": "rm_ingest_" + "x" * 43})
        write_private(self.instance / "secrets/anthropic.key", "TEST_KEY_MUST_NOT_BE_READ")
        self.running = {"status": "running", "active": True, "enabled": True, "runtime_verified": True,
                        "backend": "systemd-user", "service_name": "red-magic-desk-fixture.service",
                        "startup": "user_login", "process_id": 12345}
        self.stopped = {**self.running, "status": "stopped", "active": False, "process_id": 0}
        patch = mock.patch.object(acceptance.managed_services, "status", return_value=copy.deepcopy(self.running))
        self.service = patch.start(); self.addCleanup(patch.stop)
        self.ready = {"status": "ready", "local_application_ready": True, "audit_ingress_ready": True,
                      "model_called": False, "provider_verified": False, "public_workspace_verified": False,
                      "checked_at": 1234, "offline": False, "checks": [], "next_actions": [],
                      "scope": "synthetic_test_diagnostic", "elapsed_seconds": 0}
        patch = mock.patch.object(acceptance.desk_doctor, "check", return_value=copy.deepcopy(self.ready))
        self.doctor = patch.start(); self.addCleanup(patch.stop)

    def begin(self):
        return acceptance.begin(self.desk, self.project, self.state)

    def marker(self, value):
        file = self.project / value["challenge"]["filename"]
        file.write_text(value["challenge"]["nonce"] + "\n")
        return file

    def task(self):
        value = self.begin(); self.marker(value)
        return acceptance.record_task(self.desk, self.state, confirmed=True)

    def reconnect(self):
        self.task()
        return acceptance.record_reconnect(self.desk, self.state, confirmed=True)

    def mock_drill(self):
        return {"backup": {"file": str(self.root / "fixture.project.gpg"), "sha256": "a" * 64,
                           "manifest_sha256": "b" * 64, "excluded_count": 1},
                "restore": {"destination": str(self.root / "fixture-restored"), "files": 1}}

    def prior_steps(self):
        self.reconnect()
        self.service.return_value = copy.deepcopy(self.stopped)
        with mock.patch.object(project_recovery, "recovery_drill", return_value=self.mock_drill()):
            result = acceptance.recovery_drill(self.desk, self.state, self.recovery, PASSWORD)
        self.service.return_value = copy.deepcopy(self.running)
        return result

    def read(self):
        return json.loads(read_private(self.state / "acceptance.json"))

    def contents(self, root):
        return {str(file.relative_to(root)): file.read_bytes() for file in root.rglob("*") if file.is_file()}

    def change_record(self, **changes):
        value = json.loads(read_private(self.instance / "instance.json")); value.update(changes)
        write_json(self.instance / "instance.json", value)

    def test_missing_status_does_not_create_any_state_or_probe_network(self):
        before = self.contents(self.desk)
        result = acceptance.status(self.desk, self.state)
        self.assertEqual(result["result"], "not_started")
        self.assertEqual(set(result["steps"]), set(acceptance.STEPS))
        self.assertFalse(self.state.exists())
        self.assertEqual(before, self.contents(self.desk))
        self.doctor.assert_not_called()

    def test_missing_desk_begin_does_not_create_acceptance(self):
        with self.assertRaises(SetupError):
            acceptance.begin(self.root / "absent", self.project, self.state)
        self.assertFalse(self.state.exists()); self.doctor.assert_not_called()

    def test_begin_records_observed_conditions_not_model_or_reboot_acceptance(self):
        result = self.begin()
        self.doctor.assert_called_once_with(self.desk, offline=False)
        self.assertEqual(result["steps"]["installation"]["status"], "passed")
        self.assertEqual(result["result"], "pending")
        for step in acceptance.STEPS[1:]:
            self.assertEqual(result["steps"][step], {"status": "not_run", "evidence_type": "not_run"})
        for name in acceptance.FALSE_FLAGS:
            self.assertIs(result[name], False)
        self.assertFalse((self.project / result["challenge"]["filename"]).exists())

    def test_blocked_doctor_keeps_begin_pending(self):
        self.doctor.return_value = {**self.ready, "status": "blocked", "audit_ingress_ready": False}
        result = self.begin()
        self.assertEqual(result["steps"]["installation"]["status"], "failed")
        self.assertEqual(result["result"], "pending")

    def test_interrupted_initial_diagnostic_preserves_a_resumable_pending_round(self):
        self.doctor.side_effect = KeyboardInterrupt()
        with self.assertRaises(KeyboardInterrupt):
            self.begin()
        before = self.read()
        self.assertEqual(before["result"], "pending")
        self.assertEqual(before["steps"]["installation"]["status"], "not_run")
        self.doctor.side_effect = None
        after = self.begin()
        self.assertEqual(after["acceptance_id"], before["acceptance_id"])
        self.assertEqual(after["challenge"], before["challenge"])
        self.assertEqual(after["steps"]["installation"]["status"], "passed")

    def test_ready_label_without_authenticated_conditions_is_not_pass(self):
        for field in ("local_application_ready", "audit_ingress_ready"):
            with self.subTest(field=field):
                self.doctor.return_value = {**self.ready, field: False}
                result = self.begin()
                self.assertEqual(result["steps"]["installation"]["status"], "failed")

    def test_acceptance_state_cannot_overlap_instance_or_project(self):
        for target in (self.desk, self.root, self.instance / "acceptance", self.project / "acceptance"):
            with self.subTest(target=target), self.assertRaises(SetupError):
                acceptance.begin(self.desk, self.project, target)
        self.assertFalse(self.state.exists())

    def test_another_project_cannot_replace_the_current_round(self):
        self.begin(); before = self.read()
        other = private_dir(self.root / "other-project")
        with self.assertRaises(ActionRequired):
            acceptance.begin(self.desk, other, self.state)
        self.assertEqual(before, self.read())

    def test_unpaired_marker_is_not_silently_adopted(self):
        private_dir(self.state)
        write_private(self.state / "machine-id", "a" * 32 + "\n")
        with self.assertRaises(ActionRequired):
            self.begin()
        self.assertFalse((self.state / "acceptance.json").exists())

    def test_status_does_not_probe_or_rewrite_time_or_locks(self):
        self.begin(); self.doctor.reset_mock()
        before = self.contents(self.state)
        with mock.patch.object(acceptance, "lock", side_effect=AssertionError("status tried to lock")):
            result = acceptance.status(self.desk, self.state)
        self.assertEqual(result["updated_at"], self.read()["updated_at"])
        self.assertEqual(before, self.contents(self.state))
        self.doctor.assert_not_called()

    def test_missing_marker_keeps_existing_state_unchanged(self):
        self.begin(); (self.state / "machine-id").unlink()
        before = self.contents(self.state)
        for operation in (lambda: acceptance.status(self.desk, self.state), self.begin):
            with self.assertRaises(ActionRequired):
                operation()
        self.assertEqual(before, self.contents(self.state))

    def test_non_ascii_marker_fails_safely_without_replacing_it(self):
        self.begin(); write_private(self.state / "machine-id", b"\xff\xfe\x00")
        before = self.contents(self.state)
        with self.assertRaises(SetupError):
            acceptance.status(self.desk, self.state)
        self.assertEqual(before, self.contents(self.state))

    def test_instance_record_change_makes_the_old_record_stale(self):
        self.task(); before = self.read()
        self.change_record(version="future-version")
        with self.assertRaises(ActionRequired):
            acceptance.status(self.desk, self.state)
        self.assertEqual(before, self.read())

    def test_instance_inode_replacement_is_not_the_same_environment(self):
        self.begin(); old = self.desk / "old-instance"
        self.instance.rename(old); shutil.copytree(old, self.instance)
        with self.assertRaises(ActionRequired):
            acceptance.status(self.desk, self.state)

    def test_project_inode_replacement_invalidates_old_acceptance(self):
        self.begin(); self.project.rename(self.root / "old-project"); self.project.mkdir(mode=0o700)
        with self.assertRaises(ActionRequired):
            acceptance.status(self.desk, self.state)

    def test_machine_identity_change_cannot_reuse_old_acceptance(self):
        self.begin()
        with mock.patch.object(acceptance.acceptance.socket, "gethostname", return_value="other-machine"):
            with self.assertRaises(ActionRequired):
                acceptance.status(self.desk, self.state)

    def test_source_tamper_blocks_status_without_adopting_or_rewriting(self):
        self.begin(); before = self.read()
        write_private(self.instance / "source/server.py", "changed source\n")
        with self.assertRaises(SetupError):
            acceptance.status(self.desk, self.state)
        self.assertEqual(before, self.read())

    def test_customer_binding_change_is_refused(self):
        self.begin(); before = self.read()
        self.change_record(customer_id="bob")
        value = json.loads(read_private(self.instance / "secrets/audit.json")); value["customer_id"] = "bob"
        write_json(self.instance / "secrets/audit.json", value)
        with self.assertRaises(SetupError):
            acceptance.status(self.desk, self.state)
        self.assertEqual(before, self.read())

    def test_status_does_not_read_upstream_api_key(self):
        self.begin()
        original = desk_recovery.read_private
        def read(file, **kwargs):
            self.assertNotEqual(Path(file).name, "anthropic.key")
            return original(file, **kwargs)
        with mock.patch.object(desk_recovery, "read_private", side_effect=read):
            acceptance.status(self.desk, self.state)

    def test_task_requires_human_confirmation_and_exact_marker(self):
        result = self.begin()
        with self.assertRaises(ActionRequired):
            acceptance.record_task(self.desk, self.state, confirmed=True)
        self.marker(result)
        with self.assertRaises(ActionRequired):
            acceptance.record_task(self.desk, self.state)
        recorded = acceptance.record_task(self.desk, self.state, confirmed=True)
        self.assertEqual(recorded["steps"]["model_task"]["evidence_type"], "user_attested")
        self.assertFalse(recorded["actual_model_provider_verified"])

    def test_symlink_and_wrong_marker_cannot_pass(self):
        result = self.begin(); marker = self.marker(result)
        marker.write_text("wrong")
        with self.assertRaises(ActionRequired):
            acceptance.record_task(self.desk, self.state, confirmed=True)
        marker.unlink(); outside = self.root / "marker"; outside.write_text(result["challenge"]["nonce"])
        marker.symlink_to(outside)
        with self.assertRaises(SetupError):
            acceptance.record_task(self.desk, self.state, confirmed=True)

    def test_task_diagnostic_failure_is_saved_and_never_promoted(self):
        result = self.begin(); self.marker(result)
        self.doctor.return_value = {**self.ready, "status": "blocked"}
        with self.assertRaises(ActionRequired):
            acceptance.record_task(self.desk, self.state, confirmed=True)
        saved = self.read()
        self.assertEqual(saved["steps"]["installation"]["status"], "failed")
        self.assertEqual(saved["steps"]["model_task"]["status"], "not_run")

    def test_source_change_during_diagnostic_never_writes_task_success(self):
        result = self.begin(); self.marker(result); before = self.read()
        def changed(*args, **kwargs):
            self.change_record(version="changed-mid-probe")
            return copy.deepcopy(self.ready)
        self.doctor.side_effect = changed
        with self.assertRaises(ActionRequired):
            acceptance.record_task(self.desk, self.state, confirmed=True)
        self.assertEqual(before, self.read())

    def test_task_record_never_starts_a_service_or_model(self):
        result = self.begin(); self.marker(result)
        with mock.patch.object(acceptance.managed_services, "start") as start, \
                mock.patch.object(cc_desk, "start") as engine:
            acceptance.record_task(self.desk, self.state, confirmed=True)
        start.assert_not_called(); engine.assert_not_called()

    def test_reconnection_requires_prior_task_and_attestation(self):
        self.begin()
        with self.assertRaises(ActionRequired):
            acceptance.record_reconnect(self.desk, self.state, confirmed=True)
        self.task()
        with self.assertRaises(ActionRequired):
            acceptance.record_reconnect(self.desk, self.state)
        result = acceptance.record_reconnect(self.desk, self.state, confirmed=True)
        self.assertEqual(result["steps"]["reconnection"]["evidence_type"], "user_attested")
        self.assertFalse(result["network_disconnect_automatically_verified"])

    def test_changed_task_file_does_not_prove_reconnection(self):
        value = self.task()
        (self.project / value["challenge"]["filename"]).write_text("changed")
        with self.assertRaises(ActionRequired):
            acceptance.record_reconnect(self.desk, self.state, confirmed=True)

    def test_rerecording_task_invalidates_later_steps(self):
        self.prior_steps()
        with mock.patch.object(acceptance, "_boot_identity", return_value="a" * 64):
            acceptance.prepare_reboot(self.desk, self.state)
        result = acceptance.record_task(self.desk, self.state, confirmed=True)
        for name in ("reconnection", "file_recovery", "reboot"):
            self.assertEqual(result["steps"][name]["status"], "not_run")
        self.assertIsNone(result["reboot_preparation"])

    def test_preflight_requires_stopped_without_installing_or_prompting(self):
        self.reconnect(); before = self.contents(self.state)
        with mock.patch.object(project_recovery, "recovery_drill") as drill, self.assertRaises(SetupError):
            acceptance.preflight(self.desk, self.state, require_stopped=True)
        drill.assert_not_called()
        self.assertEqual(before, self.contents(self.state))

    def test_running_service_blocks_real_recovery_before_call(self):
        self.reconnect()
        with mock.patch.object(project_recovery, "recovery_drill") as drill, self.assertRaises(SetupError):
            acceptance.recovery_drill(self.desk, self.state, self.recovery, PASSWORD)
        drill.assert_not_called()
        self.assertFalse(self.recovery.exists())

    def test_recovery_uses_project_drill_under_service_instance_and_acceptance_locks(self):
        self.reconnect(); self.service.return_value = copy.deepcopy(self.stopped)
        def run(project, recovery, password):
            self.assertEqual(Path(project), self.project)
            self.assertEqual(recovery, self.recovery)
            for folder in (self.desk / "services/desk", self.instance, self.state):
                with self.subTest(folder=folder), self.assertRaises(SetupError), lock(folder):
                    self.fail("lock was not held")
            return self.mock_drill()
        with mock.patch.object(project_recovery, "recovery_drill", side_effect=run):
            result = acceptance.recovery_drill(self.desk, self.state, self.recovery, PASSWORD)
        self.assertEqual(result["steps"]["file_recovery"]["scope"], "selected_project_with_recorded_exclusions")
        self.assertFalse(result["steps"]["file_recovery"]["workspace_history_only"])

    def test_failed_recovery_never_writes_pass(self):
        self.reconnect(); self.service.return_value = copy.deepcopy(self.stopped)
        with mock.patch.object(project_recovery, "recovery_drill", side_effect=SetupError("encryption failed")), self.assertRaises(SetupError):
            acceptance.recovery_drill(self.desk, self.state, self.recovery, PASSWORD)
        self.assertEqual(self.read()["steps"]["file_recovery"]["status"], "not_run")

    def test_recovery_destination_cannot_overlap_records(self):
        self.reconnect(); self.service.return_value = copy.deepcopy(self.stopped)
        for destination in (self.desk, self.instance / "restore", self.state / "restore", self.root):
            with self.subTest(destination=destination), self.assertRaises(SetupError):
                acceptance.recovery_drill(self.desk, self.state, destination, PASSWORD)

    def test_service_lock_blocks_recovery(self):
        self.reconnect(); self.service.return_value = copy.deepcopy(self.stopped)
        with lock(self.desk / "services/desk"), mock.patch.object(project_recovery, "recovery_drill") as drill:
            with self.assertRaises(SetupError):
                acceptance.recovery_drill(self.desk, self.state, self.recovery, PASSWORD)
        drill.assert_not_called()

    def test_reboot_preparation_requires_completed_prior_steps(self):
        self.begin()
        with mock.patch.object(acceptance, "_boot_identity") as boot, self.assertRaises(ActionRequired):
            acceptance.prepare_reboot(self.desk, self.state)
        boot.assert_not_called()

    def test_prepare_reboot_observes_but_never_reboots_or_marks_pass(self):
        self.prior_steps()
        with mock.patch.object(acceptance, "_boot_identity", return_value="a" * 64), \
                mock.patch.object(acceptance.managed_services, "start") as start, \
                mock.patch.object(acceptance.managed_services, "stop") as stop:
            result = acceptance.prepare_reboot(self.desk, self.state)
        self.assertEqual(result["reboot_preparation"]["boot_id_sha256"], "a" * 64)
        self.assertEqual(result["steps"]["reboot"]["status"], "not_run")
        self.assertFalse(result["reboot_executed"])
        start.assert_not_called(); stop.assert_not_called()

    def test_reboot_prepare_requires_enabled_observed_service(self):
        self.prior_steps(); self.service.return_value = {**self.running, "enabled": False}
        with self.assertRaises(ActionRequired):
            acceptance.prepare_reboot(self.desk, self.state)
        self.assertIsNone(self.read()["reboot_preparation"])

    def test_boot_identity_failure_does_not_arm(self):
        self.prior_steps()
        with mock.patch.object(acceptance, "_boot_identity", side_effect=ActionRequired("unavailable")), self.assertRaises(ActionRequired):
            acceptance.prepare_reboot(self.desk, self.state)
        self.assertIsNone(self.read()["reboot_preparation"])

    def test_reboot_needs_preparation_human_confirmation_and_changed_boot(self):
        self.prior_steps()
        with self.assertRaises(ActionRequired):
            acceptance.record_reboot(self.desk, self.state, confirmed=True)
        with mock.patch.object(acceptance, "_boot_identity", return_value="a" * 64):
            acceptance.prepare_reboot(self.desk, self.state)
            with self.assertRaises(ActionRequired):
                acceptance.record_reboot(self.desk, self.state)
            with self.assertRaises(ActionRequired):
                acceptance.record_reboot(self.desk, self.state, confirmed=True)
        self.assertEqual(self.read()["steps"]["reboot"]["status"], "not_run")

    def test_reboot_requires_current_service_identity_and_readiness(self):
        self.prior_steps()
        with mock.patch.object(acceptance, "_boot_identity", return_value="a" * 64):
            acceptance.prepare_reboot(self.desk, self.state)
        self.service.return_value = {**self.running, "service_name": "different.service"}
        with mock.patch.object(acceptance, "_boot_identity", return_value="b" * 64), self.assertRaises(ActionRequired):
            acceptance.record_reboot(self.desk, self.state, confirmed=True)
        self.assertEqual(self.read()["steps"]["reboot"]["status"], "not_run")

    def test_reboot_network_failure_preserves_pending_installation(self):
        self.prior_steps()
        with mock.patch.object(acceptance, "_boot_identity", return_value="a" * 64):
            acceptance.prepare_reboot(self.desk, self.state)
        self.doctor.return_value = {**self.ready, "status": "blocked"}
        with mock.patch.object(acceptance, "_boot_identity", return_value="b" * 64), self.assertRaises(ActionRequired):
            acceptance.record_reboot(self.desk, self.state, confirmed=True)
        result = self.read()
        self.assertEqual(result["steps"]["installation"]["status"], "failed")
        self.assertEqual(result["steps"]["reboot"]["status"], "not_run")

    def test_reboot_recheck_after_network_recovers_uses_original_preparation(self):
        self.prior_steps()
        with mock.patch.object(acceptance, "_boot_identity", return_value="a" * 64):
            before = acceptance.prepare_reboot(self.desk, self.state)
        self.doctor.return_value = {**self.ready, "status": "blocked"}
        with mock.patch.object(acceptance, "_boot_identity", return_value="b" * 64), self.assertRaises(ActionRequired):
            acceptance.record_reboot(self.desk, self.state, confirmed=True)
        self.doctor.return_value = copy.deepcopy(self.ready)
        with mock.patch.object(acceptance, "_boot_identity", return_value="b" * 64):
            after = acceptance.record_reboot(self.desk, self.state, confirmed=True)
        self.assertEqual(after["reboot_preparation"], before["reboot_preparation"])
        self.assertEqual(after["steps"]["reboot"]["status"], "passed")

    def test_completed_round_retains_all_human_and_scope_limits(self):
        self.prior_steps()
        with mock.patch.object(acceptance, "_boot_identity", return_value="a" * 64):
            acceptance.prepare_reboot(self.desk, self.state)
        with mock.patch.object(acceptance, "_boot_identity", return_value="b" * 64):
            result = acceptance.record_reboot(self.desk, self.state, confirmed=True)
        self.assertEqual(result["result"], "user_acceptance_recorded")
        for name in ("model_task", "reconnection", "reboot"):
            self.assertEqual(result["steps"][name]["evidence_type"], "user_attested")
        for flag in acceptance.FALSE_FLAGS:
            self.assertIs(result[flag], False)
        self.assertTrue(result["steps"]["reboot"]["kernel_boot_change_observed"])
        self.assertFalse(result["steps"]["reboot"]["automatic_service_start_independently_verified"])
        saved = json.dumps(result)
        self.assertNotIn(PASSWORD, saved)
        self.assertNotIn("rm_ingest_", saved)
        self.assertNotIn("TEST_KEY", saved)

    def test_record_cannot_promote_human_steps_or_provider_flags(self):
        self.task(); original = self.read()
        value = copy.deepcopy(original); value["steps"]["model_task"]["evidence_type"] = "automated"
        write_json(self.state / "acceptance.json", value)
        with self.assertRaises(SetupError):
            acceptance.status(self.desk, self.state)
        value = copy.deepcopy(original); value["actual_model_provider_verified"] = True
        write_json(self.state / "acceptance.json", value)
        with self.assertRaises(SetupError):
            acceptance.status(self.desk, self.state)

    def test_private_state_permissions_and_symlink_are_refused(self):
        self.begin(); self.state.chmod(0o755)
        with self.assertRaises(SetupError):
            acceptance.status(self.desk, self.state)
        self.state.chmod(0o700)
        linked = self.root / "linked"; linked.symlink_to(self.state, target_is_directory=True)
        with self.assertRaises(SetupError):
            acceptance.status(self.desk, linked)

    def test_actual_boot_marker_reader_returns_only_hash(self):
        result = acceptance._boot_identity()
        self.assertRegex(result, r"^[a-f0-9]{64}$")

    def test_invalid_boot_marker_is_refused(self):
        with mock.patch("builtins.open", mock.mock_open(read_data=b"not-a-boot-identity\n")), self.assertRaises(ActionRequired):
            acceptance._boot_identity()

    @unittest.skipUnless(shutil.which("gpg"), "local GnuPG not installed")
    def test_real_project_recovery_preserves_original_files_and_leaves_reboot_pending(self):
        self.reconnect(); self.service.return_value = copy.deepcopy(self.stopped)
        before = self.contents(self.project)
        result = acceptance.recovery_drill(self.desk, self.state, self.recovery, PASSWORD)
        proof = result["steps"]["file_recovery"]
        self.assertEqual(proof["status"], "passed")
        self.assertEqual(proof["evidence_type"], "automated")
        restored = Path(proof["restored_directory"])
        self.assertEqual((restored / "main.py").read_bytes(), (self.project / "main.py").read_bytes())
        self.assertEqual(before, self.contents(self.project))
        self.assertEqual(result["steps"]["reboot"]["status"], "not_run")
        self.assertFalse(result["automated_production_acceptance"])


if __name__ == "__main__":
    unittest.main()
