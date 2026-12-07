"""Real file/lock/rename transactions with controlled pinned-runtime builders."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from provisioning import audit_runtime, desk_runtime, managed_services, runtime_repair as repair
from provisioning.common import SetupError, lock, private_dir, read_private, write_json, write_private


class Interrupted(BaseException):
    pass


class RepairFixture(unittest.TestCase):
    role = "audit"

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state = private_dir(Path(self.temp.name) / "installation")
        if self.role == "audit":
            write_json(self.state / "installation.json", {"schema": 1, "kind": "red-magic-audit-installation-v1",
                "state_dir": str(self.state), "status": "prepared"})
        else:
            write_json(self.state / "instance/instance.json", {"schema": 1, "format": "red-magic-desk-instance-v1"})
        write_private(self.state / "private-data/customer.key", "customer-secret-keep")
        write_private(self.state / "private-data/project.txt", "original project bytes")
        self.patches = [mock.patch.object(desk_runtime, "_platform", return_value="x64"),
            mock.patch.object(desk_runtime, "_existing", return_value=None),
            mock.patch.object(desk_runtime, "_probe", side_effect=self.node_probe),
            mock.patch.object(audit_runtime, "_valid_python", side_effect=self.python_probe)]
        for patch in self.patches:
            patch.start(); self.addCleanup(patch.stop)
        self.target = repair._target(self.state, self.role)
        self.make_runtime(self.target, good=False)
        self.original_inode = self.target.stat().st_ino
        builder_patch = mock.patch.object(repair, "_build", side_effect=self.build_runtime)
        self.build = builder_patch.start()
        self.addCleanup(builder_patch.stop)

    def node_probe(self, executable):
        try:
            return Path(executable).read_bytes() == b"good-node"
        except OSError:
            return False

    def python_probe(self, executable):
        try:
            return (Path(executable).parents[2] / "ready.flag").read_text() == "good"
        except OSError:
            return False

    def make_runtime(self, root, *, good):
        private_dir(root.parent)
        root = private_dir(root)
        if self.role == "audit":
            private_dir(root / "venv")
            write_private(root / "venv/bin/python", "fixture interpreter")
            write_private(root / "ready.flag", "good" if good else "broken")
            write_json(root / "runtime.json", {"schema": 1, "kind": audit_runtime.FORMAT,
                "versions": audit_runtime.VERSIONS, "python_minor": list(repair.sys.version_info[:2])})
        else:
            write_private(root / "bin/node", b"good-node" if good else b"broken-node")
            (root / "bin/node").chmod(0o700)
            write_private(root / "lib/node_modules/npm/bin/npm-cli.js", "fixture npm")
            write_json(root / "runtime.json", {"schema": 1, "version": desk_runtime.VERSION,
                "platform": "linux-x64", "sha256": desk_runtime.DIGESTS["x64"]})
        write_private(root / "original-or-candidate.txt", "candidate" if good else "original")

    def build_runtime(self, places, role, *, no_prompt):
        self.assertEqual(role, self.role)
        self.make_runtime(places["candidate"], good=True)

    def assert_preserved(self):
        self.assertEqual(read_private(self.state / "private-data/customer.key"), b"customer-secret-keep")
        self.assertEqual(read_private(self.state / "private-data/project.txt"), b"original project bytes")

    def interrupt_move(self, number):
        original, calls = repair._move, []
        def move(*args):
            original(*args)
            calls.append(args)
            if len(calls) == number:
                raise Interrupted()
        return mock.patch.object(repair, "_move", side_effect=move)


class AuditRepairTests(RepairFixture):
    def test_check_broken_runtime_never_creates_or_downloads(self):
        before = sorted(str(p.relative_to(self.state)) for p in self.state.rglob("*"))
        result = repair.check(self.state, "audit")
        self.assertEqual(result["status"], "repair_required")
        self.assertFalse(result["runtime_ready"])
        self.assertEqual(before, sorted(str(p.relative_to(self.state)) for p in self.state.rglob("*")))
        self.build.assert_not_called()

    def test_success_stages_tests_and_retains_old_runtime(self):
        result = repair.repair(self.state, "audit", no_prompt=True)
        self.assertEqual(result["status"], "repaired")
        self.assertTrue(result["runtime_ready"])
        self.assertTrue(result["retained_previous"])
        self.assertTrue(result["service_restart_required"])
        self.assertFalse(result["service_started"])
        self.assertFalse(result["requests_replayed"])
        previous = Path(result["retained_previous_path"])
        self.assertEqual(previous.stat().st_ino, self.original_inode)
        self.assertEqual(read_private(previous / "original-or-candidate.txt"), b"original")
        self.assertEqual(read_private(self.target / "original-or-candidate.txt"), b"candidate")
        self.assertEqual(repair.check(self.state, "audit")["status"], "ready")
        self.assertTrue(repair.assert_start_allowed(self.state, "audit"))
        self.assert_preserved()

    def test_healthy_runtime_does_not_mutate_or_restart(self):
        self.make_runtime(self.target, good=True)
        with mock.patch.object(managed_services, "status", side_effect=AssertionError("unneeded service control")):
            result = repair.repair(self.state, "audit")
        self.assertEqual(result["status"], "already_healthy")
        self.assertFalse((self.state / "repairs").exists())
        self.build.assert_not_called()

    def test_completed_history_allows_new_crypto_pins_and_preserves_old_receipt(self):
        repair.repair(self.state, "audit")
        old = repair._read(self.state, "audit")
        old_receipt = repair._locations(self.state, "audit", old)["transaction"] / "transaction.json"
        old_bytes = read_private(old_receipt)
        old_runtime = self.target.stat().st_ino
        versions = {**audit_runtime.VERSIONS, "cryptography": "99.0.0"}
        with mock.patch.object(audit_runtime, "VERSIONS", versions):
            with mock.patch.object(repair, "_ready", side_effect=AssertionError("guard must not probe")):
                self.assertTrue(repair.assert_start_allowed(self.state, "audit"))
            self.assertEqual(repair.check(self.state, "audit")["status"], "repair_required")
            result = repair.repair(self.state, "audit")
            current = repair._read(self.state, "audit")
            self.assertEqual(current["expected"]["versions"], versions)
            self.assertTrue(repair.assert_start_allowed(self.state, "audit"))
        self.assertEqual(result["status"], "repaired")
        self.assertNotEqual(current["transaction"], old["transaction"])
        self.assertEqual(Path(result["retained_previous_path"]).stat().st_ino, old_runtime)
        self.assertEqual(read_private(old_receipt), old_bytes)
        self.assert_preserved()

    def test_completed_history_allows_changed_python_minor(self):
        repair.repair(self.state, "audit")
        version = repair.sys.version_info
        changed = (version[0], version[1] + 1, *version[2:])
        with mock.patch.object(repair.sys, "version_info", changed):
            self.assertTrue(repair.assert_start_allowed(self.state, "audit"))
            self.assertEqual(repair.check(self.state, "audit")["status"], "repair_required")
            self.assertEqual(repair.repair(self.state, "audit")["status"], "repaired")
            self.assertEqual(repair._read(self.state, "audit")["expected"]["python_minor"], list(changed[:2]))
        self.assert_preserved()

    def test_failed_history_allows_new_pins_without_recovering_old_attempt(self):
        self.build.side_effect = SetupError("fixture preparation failure")
        with self.assertRaises(repair.RuntimeRepairError):
            repair.repair(self.state, "audit")
        self.assertEqual(repair._read(self.state, "audit")["phase"], "failed")
        self.build.side_effect = self.build_runtime
        with mock.patch.object(audit_runtime, "VERSIONS", {**audit_runtime.VERSIONS, "cffi": "99.0.0"}):
            self.assertTrue(repair.assert_start_allowed(self.state, "audit"))
            self.assertEqual(repair.repair(self.state, "audit")["status"], "repaired")
        self.assert_preserved()

    def test_rolled_back_history_allows_new_pins_without_replaying_rejected_candidate(self):
        with mock.patch.object(audit_runtime, "_valid_python", side_effect=lambda binary:
                False if Path(binary) == self.target / "venv/bin/python" else self.python_probe(binary)):
            self.assertEqual(repair.repair(self.state, "audit")["status"], "rolled_back")
        old = repair._read(self.state, "audit")
        rejected = repair._locations(self.state, "audit", old)["rejected"]
        rejected_inode = rejected.stat().st_ino
        with mock.patch.object(audit_runtime, "VERSIONS", {**audit_runtime.VERSIONS, "cryptography": "99.0.0"}):
            self.assertTrue(repair.assert_start_allowed(self.state, "audit"))
            self.assertEqual(repair.repair(self.state, "audit")["status"], "repaired")
        self.assertEqual(rejected.stat().st_ino, rejected_inode)
        self.assertEqual(self.build.call_count, 2)
        self.assert_preserved()

    def test_pending_history_still_requires_original_crypto_pins(self):
        with self.interrupt_move(1), self.assertRaises(Interrupted):
            repair.repair(self.state, "audit")
        journal = repair._folder(self.state, "audit") / "repair.json"
        old_bytes = read_private(journal)
        with mock.patch.object(audit_runtime, "VERSIONS", {**audit_runtime.VERSIONS, "cryptography": "99.0.0"}):
            for operation in (repair.assert_start_allowed, repair.repair):
                with self.subTest(operation=operation.__name__), self.assertRaises(repair.RuntimeRepairError) as caught:
                    operation(self.state, "audit")
                self.assertEqual(caught.exception.reason, "recovery_required")
            self.assertEqual(read_private(journal), old_bytes)
            self.assertFalse(self.target.exists())
        self.assertEqual(repair.repair(self.state, "audit")["status"], "repaired")
        self.assertEqual(self.build.call_count, 1)

    def test_terminal_history_still_rejects_malformed_historical_pin_descriptors(self):
        repair.repair(self.state, "audit")
        record = repair._read(self.state, "audit")
        journal = repair._folder(self.state, "audit") / "repair.json"
        for expected in (None, {}, {**record["expected"], "kind": "node"},
                         {**record["expected"], "python_minor": [3, True]},
                         {**record["expected"], "versions": {"cryptography": "../../runtime"}}):
            with self.subTest(expected=expected):
                write_json(journal, {**record, "expected": expected})
                with self.assertRaises(repair.RuntimeRepairError):
                    repair.assert_start_allowed(self.state, "audit")

    def test_download_failure_keeps_original_in_place(self):
        self.build.side_effect = SetupError("PRIVATE raw remote secret")
        with self.assertRaises(repair.RuntimeRepairError) as failure:
            repair.repair(self.state, "audit")
        self.assertEqual(failure.exception.reason, "preparation_failed")
        self.assertNotIn("PRIVATE", str(failure.exception))
        self.assertEqual(self.target.stat().st_ino, self.original_inode)
        self.assertEqual(repair._read(self.state, "audit")["phase"], "failed")
        self.assert_preserved()

    def test_candidate_probe_failure_does_not_move_original(self):
        self.build.side_effect = lambda places, role, **kwargs: self.make_runtime(places["candidate"], good=False)
        with self.assertRaises(repair.RuntimeRepairError) as failure:
            repair.repair(self.state, "audit")
        self.assertEqual(failure.exception.reason, "preparation_failed")
        self.assertEqual(self.target.stat().st_ino, self.original_inode)

    def test_post_move_probe_failure_rolls_back_and_keeps_rejected(self):
        original = self.python_probe
        def probe(binary):
            if Path(binary) == self.target / "venv/bin/python":
                return False
            return original(binary)
        with mock.patch.object(audit_runtime, "_valid_python", side_effect=probe):
            result = repair.repair(self.state, "audit")
        self.assertEqual(result["status"], "rolled_back")
        self.assertEqual(self.target.stat().st_ino, self.original_inode)
        record = repair._read(self.state, "audit")
        self.assertTrue(repair._locations(self.state, "audit", record)["rejected"].is_dir())
        self.assert_preserved()

    def test_interrupted_old_move_resumes_without_another_download(self):
        with self.interrupt_move(1), self.assertRaises(Interrupted):
            repair.repair(self.state, "audit")
        self.assertFalse(self.target.exists())
        self.assertEqual(repair.check(self.state, "audit")["status"], "recovery_required")
        result = repair.repair(self.state, "audit")
        self.assertEqual(result["status"], "repaired")
        self.assertEqual(self.build.call_count, 1)
        self.assert_preserved()

    def test_interrupted_new_move_verifies_existing_candidate(self):
        with self.interrupt_move(2), self.assertRaises(Interrupted):
            repair.repair(self.state, "audit")
        self.assertTrue(self.target.exists())
        result = repair.repair(self.state, "audit")
        self.assertEqual(result["status"], "repaired")
        self.assertEqual(self.build.call_count, 1)

    def test_interrupted_rollback_is_finished_without_retrying_candidate(self):
        original = self.python_probe
        with mock.patch.object(audit_runtime, "_valid_python", side_effect=lambda binary:
                False if Path(binary) == self.target / "venv/bin/python" else original(binary)):
            with self.interrupt_move(3), self.assertRaises(Interrupted):
                repair.repair(self.state, "audit")
            result = repair.repair(self.state, "audit")
        self.assertEqual(result["status"], "rolled_back")
        self.assertEqual(self.build.call_count, 1)
        self.assertEqual(self.target.stat().st_ino, self.original_inode)

    def test_interrupted_preparation_retains_files_and_starts_fresh(self):
        def stop(places, role, **kwargs):
            private_dir(places["build"])
            write_private(places["build"] / "partial-download", "partial")
            raise Interrupted()
        self.build.side_effect = stop
        with self.assertRaises(Interrupted):
            repair.repair(self.state, "audit")
        old = repair._read(self.state, "audit")
        places = repair._locations(self.state, "audit", old)
        self.build.side_effect = self.build_runtime
        result = repair.repair(self.state, "audit")
        self.assertEqual(result["status"], "repaired")
        self.assertEqual(read_private(places["build"] / "partial-download"), b"partial")
        self.assertNotEqual(old["transaction"], repair._read(self.state, "audit")["transaction"])

    def test_interrupted_target_replaced_by_unrelated_directory_is_not_adopted(self):
        with self.interrupt_move(1), self.assertRaises(Interrupted):
            repair.repair(self.state, "audit")
        private_dir(self.target)
        write_private(self.target / "foreign", "keep")
        with self.assertRaises(repair.RuntimeRepairError) as failure:
            repair.repair(self.state, "audit")
        self.assertEqual(failure.exception.reason, "recovery_required")
        self.assertEqual(read_private(self.target / "foreign"), b"keep")

    def test_runtime_switch_io_failure_restores_old_directory(self):
        original = repair._move
        def move(source, destination, expected):
            if source.name == "runtime" and source.parent.name == "build":
                raise OSError("sensitive filesystem detail")
            return original(source, destination, expected)
        with mock.patch.object(repair, "_move", side_effect=move):
            result = repair.repair(self.state, "audit")
        self.assertEqual(result["status"], "rolled_back")
        self.assertEqual(self.target.stat().st_ino, self.original_inode)

    def test_active_background_service_refused_before_build(self):
        with mock.patch.object(managed_services, "status", return_value={"status": "running", "active": True, "process_id": 5}), \
                self.assertRaises(repair.RuntimeRepairError) as failure:
            repair.repair(self.state, "audit")
        self.assertEqual(failure.exception.reason, "service_running")
        self.build.assert_not_called()
        self.assertFalse((self.state / "repairs").exists())

    def test_unknown_manager_or_unverified_stop_is_refused(self):
        for status in ({"status": "action_required", "active": False, "process_id": 0},
                       {"status": "stopped", "active": False, "process_id": 0, "runtime_verified": False}):
            with self.subTest(status=status), mock.patch.object(managed_services, "status", return_value=status), \
                    self.assertRaises(repair.RuntimeRepairError) as failure:
                repair.repair(self.state, "audit")
            self.assertEqual(failure.exception.reason, "service_unknown")
        self.build.assert_not_called()

    def test_foreground_execution_lock_prevents_repair(self):
        with lock(self.state / "service-lock"), self.assertRaises(repair.RuntimeRepairError) as failure:
            repair.repair(self.state, "audit")
        self.assertEqual(failure.exception.reason, "operation_busy")
        self.build.assert_not_called()

    def test_registered_service_management_lock_prevents_start_race(self):
        private_dir(self.state / "services")
        with lock(self.state / "services/audit"), self.assertRaises(repair.RuntimeRepairError) as failure:
            repair.repair(self.state, "audit")
        self.assertEqual(failure.exception.reason, "operation_busy")
        self.build.assert_not_called()

    def test_concurrent_runtime_installation_refuses_repair(self):
        with lock(self.state / "runtime-install"), self.assertRaises(repair.RuntimeRepairError) as failure:
            repair.repair(self.state, "audit")
        self.assertEqual(failure.exception.reason, "operation_busy")

    def test_pending_repair_blocks_start_without_runtime_probe(self):
        with self.interrupt_move(1), self.assertRaises(Interrupted):
            repair.repair(self.state, "audit")
        with mock.patch.object(repair, "_ready", side_effect=AssertionError("no probe")), self.assertRaises(repair.RuntimeRepairError):
            repair.assert_start_allowed(self.state, "audit")

    def test_bootstrap_rechecks_pending_repair_under_runtime_install_lock(self):
        # The first runtime lookup sees an incomplete target. A repair then
        # moves it and crashes before bootstrap can acquire the shared lock.
        (self.target / "runtime.json").unlink()
        original_lock = audit_runtime.lock
        @contextlib.contextmanager
        def interleaved(directory):
            self.assertEqual(directory, self.state / "runtime-install")
            with self.interrupt_move(1), self.assertRaises(Interrupted):
                repair.repair(self.state, "audit")
            with original_lock(directory):
                yield
        with mock.patch.object(audit_runtime, "lock", side_effect=interleaved), \
                mock.patch.object(audit_runtime.subprocess, "run") as launch, \
                self.assertRaises(repair.RuntimeRepairError) as failure:
            audit_runtime.ensure_runtime(self.state, no_prompt=True)
        self.assertEqual(failure.exception.reason, "recovery_required")
        launch.assert_not_called()
        self.assertFalse(self.target.exists())
        record = repair._read(self.state, "audit")
        self.assertEqual(repair._locations(self.state, "audit", record)["previous"].stat().st_ino, self.original_inode)
        self.assert_preserved()

    def test_staged_bootstrap_uses_its_own_guard_without_replaying_parent_repair(self):
        with self.interrupt_move(1), self.assertRaises(Interrupted):
            repair.repair(self.state, "audit")
        journal = repair._folder(self.state, "audit") / "repair.json"
        before = read_private(journal)
        record = repair._read(self.state, "audit")
        stage = private_dir(repair._locations(self.state, "audit", record)["transaction"] / "fixture-stage")
        def completed(command, **kwargs):
            if command[1:4] == ["-I", "-m", "venv"]:
                venv = private_dir(command[4])
                write_private(venv / "bin/python", "fixture interpreter")
            return mock.Mock(returncode=0)
        with mock.patch.object(audit_runtime.subprocess, "run", side_effect=completed) as launch, \
                mock.patch.object(audit_runtime, "_valid_python", return_value=True), mock.patch("builtins.print"):
            self.assertEqual(audit_runtime.ensure_runtime(stage, no_prompt=True), stage / "runtime/venv/bin/python")
        self.assertEqual(launch.call_count, 2)
        self.assertFalse(self.target.exists())
        self.assertEqual(read_private(journal), before)
        self.assert_preserved()

    def test_wrong_identity_in_journal_refused(self):
        with self.interrupt_move(1), self.assertRaises(Interrupted):
            repair.repair(self.state, "audit")
        target = repair._folder(self.state, "audit") / "repair.json"
        value = json.loads(read_private(target))
        value["state_dir"] = "/different-installation"
        write_json(target, value)
        self.assertEqual(repair.check(self.state, "audit")["status"], "state_invalid")
        with self.assertRaises(repair.RuntimeRepairError):
            repair.repair(self.state, "audit")

    def test_hardlinked_journal_is_rejected(self):
        with self.interrupt_move(1), self.assertRaises(Interrupted):
            repair.repair(self.state, "audit")
        target = repair._folder(self.state, "audit") / "repair.json"
        os.link(target, target.with_name("other.json"))
        with self.assertRaises(repair.RuntimeRepairError):
            repair.assert_start_allowed(self.state, "audit")

    def test_history_cap_refuses_unbounded_retained_downloads(self):
        directory = private_dir(private_dir(private_dir(self.state / "repairs") / "audit") / "transactions")
        for i in range(repair.MAX_TRANSACTIONS):
            private_dir(directory / ("%032x" % i))
        with self.assertRaises(repair.RuntimeRepairError) as failure:
            repair.repair(self.state, "audit")
        self.assertEqual(failure.exception.reason, "history_full")
        self.build.assert_not_called()


class DeskRepairTests(RepairFixture):
    role = "desk"

    def test_completed_node_history_allows_new_pin_and_keeps_old_runtime(self):
        first = repair.repair(self.state, "desk")
        old_node = self.target.stat().st_ino
        old_receipt = repair._read(self.state, "desk")
        old_journal = repair._locations(self.state, "desk", old_receipt)["transaction"] / "transaction.json"
        old_bytes = read_private(old_journal)
        with mock.patch.object(desk_runtime, "VERSION", "24.22.4"), \
                mock.patch.object(desk_runtime, "DIGESTS", {**desk_runtime.DIGESTS, "x64": "a" * 64}):
            self.assertTrue(repair.assert_start_allowed(self.state, "desk"))
            self.assertEqual(repair.check(self.state, "desk")["status"], "repair_required")
            self.assertEqual(repair.repair(self.state, "desk")["status"], "repaired")
            self.assertEqual(repair.check(self.state, "desk")["status"], "ready")
            self.assertEqual(repair._read(self.state, "desk")["expected"]["version"], "24.22.4")
        self.assertEqual(self.target.stat().st_ino, old_node)
        self.assertEqual(Path(first["retained_previous_path"]).stat().st_ino, self.original_inode)
        self.assertEqual(read_private(old_journal), old_bytes)
        self.assert_preserved()

    def test_pending_node_history_cannot_be_resumed_by_different_version(self):
        with self.interrupt_move(1), self.assertRaises(Interrupted):
            repair.repair(self.state, "desk")
        journal = repair._folder(self.state, "desk") / "repair.json"
        old_bytes = read_private(journal)
        with mock.patch.object(desk_runtime, "VERSION", "24.22.4"):
            for operation in (repair.assert_start_allowed, repair.repair):
                with self.subTest(operation=operation.__name__), self.assertRaises(repair.RuntimeRepairError) as caught:
                    operation(self.state, "desk")
                self.assertEqual(caught.exception.reason, "recovery_required")
            self.assertFalse(repair._target(self.state, "desk").exists())
            self.assertEqual(read_private(journal), old_bytes)
        self.assertEqual(repair.repair(self.state, "desk")["status"], "repaired")
        self.assertEqual(self.build.call_count, 1)

    def test_terminal_node_history_still_rejects_invalid_historical_digest(self):
        repair.repair(self.state, "desk")
        record = repair._read(self.state, "desk")
        write_json(repair._folder(self.state, "desk") / "repair.json", {
            **record, "expected": {**record["expected"], "sha256": "invalid"}})
        with self.assertRaises(repair.RuntimeRepairError):
            repair.assert_start_allowed(self.state, "desk")

    def test_node_repair_keeps_previous_and_never_changes_global_node(self):
        external = {"node": "/external/node", "npm": "/external/npm", "managed": False}
        with mock.patch.object(desk_runtime, "_existing", return_value=external) as global_node:
            result = repair.repair(self.state, "desk")
        self.assertEqual(result["status"], "repaired")
        self.assertTrue(result["runtime_ready"])
        self.assertFalse(result["external_runtime_modified"])
        self.assertTrue(result["retained_previous"])
        global_node.assert_not_called()
        self.assert_preserved()

    def test_external_node_report_is_read_only_and_repair_prepares_private(self):
        moved = self.state / "old-node"
        os.rename(self.target, moved)
        external = {"node": "/external/node", "npm": "/external/npm", "managed": False}
        with mock.patch.object(desk_runtime, "_existing", return_value=external):
            value = repair.check(self.state, "desk")
            self.assertEqual(value["status"], "external_runtime")
            self.assertFalse(value["managed"])
            result = repair.repair(self.state, "desk")
        self.assertTrue(result["managed"])
        self.assertEqual(result["status"], "repaired")
        self.assertFalse(result["retained_previous"])
        self.assertTrue(moved.is_dir())

    def test_workspace_lock_prevents_repair(self):
        with lock(self.state / "instance"), self.assertRaises(repair.RuntimeRepairError) as failure:
            repair.repair(self.state, "desk")
        self.assertEqual(failure.exception.reason, "operation_busy")
        self.build.assert_not_called()

    def test_node_bootstrap_cannot_recreate_target_after_entry_guard_passed(self):
        self.assertTrue(repair.assert_start_allowed(self.state, "desk"))
        original_lookup = desk_runtime.managed_runtime
        interrupted = False
        def interleaved(directory):
            nonlocal interrupted
            # The CLI checked before repair started. Its runtime lookup now
            # runs after repair has moved the target and lost its process.
            if not interrupted:
                interrupted = True
                with self.interrupt_move(1), self.assertRaises(Interrupted):
                    repair.repair(self.state, "desk")
            return original_lookup(directory)
        with mock.patch.object(desk_runtime, "managed_runtime", side_effect=interleaved), \
                mock.patch.object(desk_runtime.urllib.request, "build_opener") as download, \
                self.assertRaises(repair.RuntimeRepairError) as failure:
            desk_runtime.ensure_runtime(self.state / "runtime", installation_dir=self.state)
        self.assertEqual(failure.exception.reason, "recovery_required")
        download.assert_not_called()
        self.assertFalse(self.target.exists())
        record = repair._read(self.state, "desk")
        self.assertEqual(repair._locations(self.state, "desk", record)["previous"].stat().st_ino, self.original_inode)
        self.assert_preserved()

    def test_node_bootstrap_rejects_wrong_installation_before_creating_state(self):
        missing = self.state / "wrong-root"
        with mock.patch.object(desk_runtime.urllib.request, "build_opener") as download, self.assertRaises(SetupError):
            desk_runtime.ensure_runtime(missing, installation_dir=self.state)
        self.assertFalse(missing.exists())
        download.assert_not_called()

    def test_node_stage_without_installation_root_can_build_beside_pending_repair(self):
        with self.interrupt_move(1), self.assertRaises(Interrupted):
            repair.repair(self.state, "desk")
        record = repair._read(self.state, "desk")
        stage = private_dir(repair._locations(self.state, "desk", record)["transaction"] / "fixture-stage")
        journal = repair._folder(self.state, "desk") / "repair.json"
        before = read_private(journal)
        archive = b"controlled test archive; no download"
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = archive
        opener = mock.Mock()
        opener.open.return_value = response
        with mock.patch.object(desk_runtime.urllib.request, "build_opener", return_value=opener), \
                mock.patch.object(desk_runtime, "DIGESTS", {**desk_runtime.DIGESTS, "x64": hashlib.sha256(archive).hexdigest()}), \
                mock.patch.object(desk_runtime, "_unpack", side_effect=lambda raw, root, arch: self.make_runtime(root, good=True)), \
                mock.patch("builtins.print"):
            result = desk_runtime.ensure_runtime(stage, managed_only=True)
        self.assertTrue(result["managed"])
        self.assertEqual(Path(result["node"]), stage / ("node-" + desk_runtime.VERSION + "-x64") / "bin/node")
        self.assertFalse(self.target.exists())
        self.assertEqual(read_private(journal), before)
        self.assert_preserved()

    def test_private_runtime_is_preferred_over_global_runtime(self):
        self.make_runtime(self.target, good=True)
        with mock.patch.object(desk_runtime, "_existing", side_effect=AssertionError("must not inspect global Node")):
            result = desk_runtime.ensure_runtime(self.state / "runtime")
        self.assertTrue(result["managed"])
        self.assertEqual(Path(result["node"]), self.target / "bin/node")

    def test_interrupted_node_install_resumes_and_retains_original(self):
        with self.interrupt_move(2), self.assertRaises(Interrupted):
            repair.repair(self.state, "desk")
        result = repair.repair(self.state, "desk")
        self.assertEqual(result["status"], "repaired")
        self.assertEqual(self.build.call_count, 1)
        self.assertEqual(Path(result["retained_previous_path"]).stat().st_ino, self.original_inode)

    def test_damaged_npm_is_not_reported_as_ready(self):
        self.make_runtime(self.target, good=True)
        (self.target / "lib/node_modules/npm/bin/npm-cli.js").unlink()
        self.assertFalse(repair.check(self.state, "desk")["runtime_ready"])
        self.assertEqual(repair.repair(self.state, "desk")["status"], "repaired")


class ReadOnlyAndBuilderTests(unittest.TestCase):
    def test_missing_check_and_start_guard_do_not_create_state(self):
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder) / "not-there"
            for role in ("audit", "desk"):
                with self.subTest(role=role):
                    self.assertEqual(repair.check(state, role)["status"], "not_prepared")
                    self.assertTrue(repair.assert_start_allowed(state, role))
                    with self.assertRaises(repair.RuntimeRepairError):
                        repair.repair(state, role)
                    self.assertFalse(state.exists())

    def test_audit_marker_without_venv_does_not_create_missing_directory(self):
        with tempfile.TemporaryDirectory() as folder:
            state = private_dir(Path(folder) / "audit")
            write_json(state / "runtime/runtime.json", {"schema": 1, "kind": audit_runtime.FORMAT,
                "versions": audit_runtime.VERSIONS, "python_minor": list(repair.sys.version_info[:2])})
            with self.assertRaises(SetupError):
                audit_runtime.runtime_python(state)
            self.assertFalse((state / "runtime/venv").exists())

    def test_private_stage_builder_does_not_request_external_node(self):
        with mock.patch.object(desk_runtime, "ensure_runtime") as builder:
            repair._build({"build": Path("/private/stage")}, "desk", no_prompt=True)
        builder.assert_called_once_with(Path("/private/stage"), managed_only=True)

    def test_audit_stage_builder_preserves_no_prompt_contract(self):
        with mock.patch.object(audit_runtime, "ensure_runtime") as builder:
            repair._build({"build": Path("/private/stage")}, "audit", no_prompt=True)
        builder.assert_called_once_with(Path("/private/stage"), no_prompt=True)

    def test_invalid_roles_are_safe_errors(self):
        for role in ([], {}, None, "server", "../audit"):
            with self.subTest(role=role), self.assertRaises(repair.RuntimeRepairError):
                repair.check("/missing", role)


if __name__ == "__main__":
    unittest.main()
