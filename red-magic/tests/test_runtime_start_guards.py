"""Repair journals are rechecked under the locks protecting actual startup.

The race is deterministic: an initial CLI check passes, then a genuine pending
repair receipt appears before the protected operation checks again. Services
use the controlled manager fixture; no systemd, Node, model or HTTP listener is
started. Locks, journal validation and prepared workspace metadata are real.
"""
from __future__ import annotations

import contextlib
import io
import json
from pathlib import Path
import tempfile
import types
import unittest
from unittest import mock

import oneclick
from integrations import cc_desk
from provisioning import audit_cli, audit_runtime, audit_service, desk_cli, desk_runtime
from provisioning import managed_operations, managed_services, runtime_repair
from provisioning.common import SetupError, lock, private_dir, write_json
from tests import test_cc_desk as desk_fixtures
from tests import test_managed_services as service_fixtures


def assert_lock_held(case, directory):
    """An independently opened flock must fail while the operation owns it."""
    with case.assertRaises(SetupError):
        with lock(directory):
            pass


def pending_record(state, role):
    # repair() normally establishes these private parents before its journal.
    private_dir(state / "repairs")
    private_dir(state / "repairs" / role)
    return runtime_repair._new_record(state, role)


def racing_guard(case, state, role, guarded_directory):
    original = runtime_repair.assert_start_allowed
    calls = []

    def guard(current, current_role):
        case.assertEqual((current, current_role), (state, role))
        calls.append((current, current_role))
        if len(calls) == 1:
            original(current, current_role)
            # Model another process beginning a repair after this check. The
            # pending receipt is valid and will be read by the real guard.
            pending_record(state, role)
            return True
        assert_lock_held(case, guarded_directory)
        return original(current, current_role)

    return guard, calls


class ServiceStartGuardTests(service_fixtures.Fixture):
    def guarded_execute(self, action):
        installer = types.SimpleNamespace(persist_source=mock.Mock(return_value=str(self.toolkit)))
        guard, calls = racing_guard(self, self.state, "audit", self.state / "services/audit")
        with mock.patch.object(runtime_repair, "assert_start_allowed", side_effect=guard), \
                contextlib.redirect_stdout(io.StringIO()), self.assertRaises(runtime_repair.RuntimeRepairError) as caught:
            managed_operations.execute(action, self.state, installer, "audit")
        self.assertEqual(caught.exception.reason, "recovery_required")
        self.assertEqual(len(calls), 2)
        self.assertFalse(any(operation in command for command in self.manager.calls
                             for operation in ("enable", "start", "restart", "daemon-reload")))
        return installer

    def test_install_rechecks_pending_repair_inside_registry_lock_before_manager(self):
        installer = self.guarded_execute("service-install")
        installer.persist_source.assert_called_once_with("client")
        self.assertEqual(self.manager.calls, [])
        self.assertFalse((self.state / "services/audit/service.json").exists())

    def test_start_rechecks_after_cli_check_and_never_starts_stopped_process(self):
        self.install()
        managed_services.stop(self.state, "audit")
        self.manager.calls.clear()
        self.guarded_execute("service-start")
        self.assertEqual(self.manager.calls, [])
        self.assertEqual(managed_services.status(self.state, "audit")["status"], "stopped")

    def test_pending_repair_does_not_disable_status_stop_or_disable_controls(self):
        for role in ("audit", "desk"):
            with self.subTest(role=role):
                self.install(role)
                pending_record(self.state, role)
                with self.assertRaises(runtime_repair.RuntimeRepairError):
                    runtime_repair.assert_start_allowed(self.state, role)
                with mock.patch.object(runtime_repair, "assert_start_allowed",
                                       wraps=runtime_repair.assert_start_allowed) as guard, \
                        contextlib.redirect_stdout(io.StringIO()):
                    for action in ("service-status", "service-stop", "service-disable"):
                        self.assertEqual(managed_operations.execute(action, self.state, object(), role), 0)
                guard.assert_not_called()
                actual = managed_services.status(self.state, role)
                self.assertEqual(actual["status"], "disabled")
                self.assertFalse(actual["active"])
                self.assertFalse(actual["enabled"])
                self.assertEqual(runtime_repair._read(self.state, role)["phase"], "preparing")


class AuditForegroundGuardTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="red-magic-start-guard-")
        self.addCleanup(temporary.cleanup)
        self.state = private_dir(Path(temporary.name) / "audit")

    def args(self, action):
        return oneclick.parser().parse_args(["audit", "--state-dir", str(self.state),
                                            "--action", action, "--no-prompt"])

    def test_foreground_rechecks_pending_transaction_inside_service_lock_before_bind(self):
        guard, calls = racing_guard(self, self.state, "audit", self.state / "service-lock")
        config = {"status": "prepared", "port": 17645, "public_origin": None}
        with mock.patch.object(runtime_repair, "assert_start_allowed", side_effect=guard), \
                mock.patch.object(audit_runtime, "in_managed_runtime", return_value=True), \
                mock.patch.object(audit_cli, "_config", return_value=config), \
                mock.patch.object(audit_service, "serve") as serve, \
                contextlib.redirect_stdout(io.StringIO()), self.assertRaises(runtime_repair.RuntimeRepairError) as caught:
            audit_cli.run(self.args("serve"), object())
        self.assertEqual(caught.exception.reason, "recovery_required")
        self.assertEqual(len(calls), 2)
        serve.assert_not_called()

    def test_restore_with_pending_repair_never_recreates_runtime_before_recovery(self):
        pending_record(self.state, "audit")
        with mock.patch.object(audit_runtime, "in_managed_runtime") as probe, \
                mock.patch.object(audit_runtime, "ensure_runtime") as install, \
                mock.patch.object(audit_cli, "_reexecute") as reexecute, \
                self.assertRaises(runtime_repair.RuntimeRepairError) as caught:
            audit_cli.run(self.args("restore"), object())
        self.assertEqual(caught.exception.reason, "recovery_required")
        probe.assert_not_called()
        install.assert_not_called()
        reexecute.assert_not_called()
        self.assertFalse((self.state / "runtime").exists())


class DeskStartGuardTests(unittest.TestCase):
    def setUp(self):
        # Reuse the real private workspace preparation fixture, without
        # inheriting/re-running its unrelated tests in this module.
        self.fixture = desk_fixtures.DeskPreparedTests("runTest")
        self.addCleanup(self.fixture.doCleanups)
        self.fixture.setUp()
        self.state = self.fixture.root
        self.instance = self.fixture.state

    def args(self, action, *, startup_mode="off"):
        return oneclick.parser().parse_args(["desk", "--state-dir", str(self.state),
                                            "--action", action, "--startup-updates", startup_mode, "--no-prompt"])

    def guarded_cli(self, action):
        guard, calls = racing_guard(self, self.state, "desk", self.instance)
        # Replace this module's os reference, not global os.geteuid: real
        # private-directory and flock checks must keep the actual OS identity.
        with mock.patch.object(desk_cli, "os", types.SimpleNamespace(geteuid=lambda: 1000)), \
                mock.patch.object(desk_cli.platform, "system", return_value="Linux"), \
                mock.patch.object(runtime_repair, "assert_start_allowed", side_effect=guard), \
                mock.patch.object(desk_runtime, "ensure_runtime", return_value={"node": "/trusted/node", "npm": "/trusted/npm"}), \
                mock.patch.object(cc_desk, "_runtime") as node_probe, \
                mock.patch.object(cc_desk.subprocess, "run") as execute, \
                contextlib.redirect_stdout(io.StringIO()), self.assertRaises(runtime_repair.RuntimeRepairError) as caught:
            desk_cli.run(self.args(action), object())
        self.assertEqual(caught.exception.reason, "recovery_required")
        self.assertEqual(len(calls), 2)
        node_probe.assert_not_called()
        execute.assert_not_called()

    def test_build_rechecks_pending_repair_under_instance_lock_before_node(self):
        self.guarded_cli("build")

    def test_start_rechecks_pending_repair_under_instance_lock_before_node(self):
        self.guarded_cli("start")

    def test_automatic_update_prechecks_cannot_replace_final_locked_start_guard(self):
        from provisioning import managed_runtime_updates
        original_lock, original_guard = cc_desk.lock, runtime_repair.assert_start_allowed
        checked_under_lock = []

        @contextlib.contextmanager
        def inject_before_protected_start(folder):
            with original_lock(folder):
                if Path(folder) == self.instance:
                    pending_record(self.state, "desk")
                yield

        def guard(current, role):
            if (self.state / "repairs/desk/repair.json").exists():
                assert_lock_held(self, self.instance)
                checked_under_lock.append(True)
            return original_guard(current, role)

        # This test exercises the actual startup hook's additional read checks,
        # then inserts a valid repair at the actual start lock. Signature and
        # installer behavior belong to the coordinator's own tests.
        managed_runtime_updates._attempted.discard((str(self.state), "desk"))
        with mock.patch.object(managed_runtime_updates, "run") as update, \
                mock.patch("provisioning.startup_jobs.request", return_value={"status": "scheduled"}) as request, \
                mock.patch.object(desk_cli, "os", types.SimpleNamespace(geteuid=lambda: 1000)), \
                mock.patch.object(desk_cli.platform, "system", return_value="Linux"), \
                mock.patch.object(cc_desk, "lock", side_effect=inject_before_protected_start), \
                mock.patch.object(runtime_repair, "assert_start_allowed", side_effect=guard), \
                mock.patch.object(desk_runtime, "ensure_runtime", return_value={"node": "/trusted/node", "npm": "/trusted/npm"}), \
                mock.patch.object(cc_desk, "_runtime") as node_probe, \
                mock.patch.object(cc_desk.subprocess, "run") as execute, \
                contextlib.redirect_stdout(io.StringIO()), self.assertRaises(runtime_repair.RuntimeRepairError):
            desk_cli.run(self.args("start", startup_mode="auto"), object())
        self.assertEqual(checked_under_lock, [True])
        node_probe.assert_not_called(); execute.assert_not_called()
        update.assert_not_called()
        request.assert_called_once_with("managed_runtime_check", target=self.state, role="desk")

    def test_pending_repair_prevents_background_scheduling_and_foreground_update(self):
        from provisioning import managed_runtime_updates
        pending_record(self.state, "desk")
        with mock.patch("provisioning.startup_jobs.request") as request, \
                mock.patch.object(managed_runtime_updates, "run") as update, \
                self.assertRaises(runtime_repair.RuntimeRepairError) as caught:
            managed_runtime_updates.before_start(self.state, "desk", progress=lambda _: None)
        self.assertEqual(caught.exception.reason, "recovery_required")
        self.assertEqual(runtime_repair._read(self.state, "desk")["phase"], "preparing")
        request.assert_not_called()
        update.assert_not_called()

    def test_reentry_rereads_real_repair_journal_even_when_check_already_scheduled(self):
        from provisioning import managed_runtime_updates
        managed_runtime_updates._attempted.discard((str(self.state), "desk"))
        with mock.patch("provisioning.startup_jobs.request", return_value={"status": "scheduled"}) as request:
            result = managed_runtime_updates.before_start(self.state, "desk", progress=lambda _: None)
            self.assertEqual(result["status"], "scheduled")
            pending_record(self.state, "desk")
            with self.assertRaises(runtime_repair.RuntimeRepairError) as caught:
                managed_runtime_updates.before_start(self.state, "desk", progress=lambda _: None)
        self.assertEqual(caught.exception.reason, "recovery_required")
        request.assert_called_once()
        self.assertEqual(runtime_repair._read(self.state, "desk")["phase"], "preparing")

    def test_queue_failure_cannot_bypass_repair_started_during_scheduling(self):
        from provisioning import managed_runtime_updates
        managed_runtime_updates._attempted.discard((str(self.state), "desk"))

        def fail_after_repair_started(*args, **kwargs):
            pending_record(self.state, "desk")
            raise SetupError("scheduler unavailable")

        with mock.patch("provisioning.startup_jobs.request", side_effect=fail_after_repair_started), \
                mock.patch.object(managed_runtime_updates, "run") as update, \
                self.assertRaises(runtime_repair.RuntimeRepairError) as caught:
            managed_runtime_updates.before_start(self.state, "desk", progress=lambda _: None)
        self.assertEqual(caught.exception.reason, "recovery_required")
        self.assertEqual(runtime_repair._read(self.state, "desk")["phase"], "preparing")
        update.assert_not_called()

    def test_wrong_installation_root_is_refused_before_runtime_or_guard(self):
        wrong_root = self.state / "another-installation"
        for operation in (cc_desk.build, cc_desk.start):
            with self.subTest(operation=operation.__name__), \
                    mock.patch.object(runtime_repair, "assert_start_allowed") as guard, \
                    mock.patch.object(cc_desk, "_runtime") as node_probe, \
                    mock.patch.object(cc_desk.subprocess, "run") as execute, \
                    self.assertRaises(cc_desk.DeskError):
                operation(self.instance, installation_dir=wrong_root)
            guard.assert_not_called()
            node_probe.assert_not_called()
            execute.assert_not_called()
        self.assertFalse(wrong_root.exists())

    def test_start_rereads_build_state_after_acquiring_instance_lock(self):
        record = json.loads((self.instance / "instance.json").read_text())
        record["build_complete"] = True
        write_json(self.instance / "instance.json", record)
        web = private_dir(self.instance / "source/apps/server/web")
        (web / "index.html").write_text("<!doctype html><title>Red Magic</title>")
        def invalidate_build(current, role):
            self.assertEqual((current, role), (self.state, "desk"))
            assert_lock_held(self, self.instance)
            write_json(self.instance / "instance.json", {**record, "build_complete": False})
            return True
        with mock.patch.object(runtime_repair, "assert_start_allowed", side_effect=invalidate_build), \
                mock.patch.object(cc_desk, "_runtime", return_value="/trusted/node"), \
                mock.patch.object(cc_desk.shutil, "which", return_value="/trusted/claude"), \
                mock.patch.object(cc_desk.subprocess, "run") as execute, \
                self.assertRaises(cc_desk.DeskError) as caught:
            cc_desk.start(self.instance, installation_dir=self.state)
        self.assertIn("先完成", str(caught.exception))
        execute.assert_not_called()

    def test_build_rereads_source_identity_after_acquiring_instance_lock(self):
        record = json.loads((self.instance / "instance.json").read_text())
        def invalidate_source(current, role):
            self.assertEqual((current, role), (self.state, "desk"))
            assert_lock_held(self, self.instance)
            write_json(self.instance / "instance.json", {**record, "source_hashes": {"placeholder.py": "0" * 64}})
            return True
        with mock.patch.object(runtime_repair, "assert_start_allowed", side_effect=invalidate_source), \
                mock.patch.object(cc_desk, "_runtime", return_value="/trusted/node"), \
                mock.patch.object(cc_desk.shutil, "which", return_value="/trusted/npm"), \
                mock.patch.object(cc_desk.subprocess, "run") as execute, \
                self.assertRaises(cc_desk.DeskError) as caught:
            cc_desk.build(self.instance, installation_dir=self.state)
        self.assertIn("源码已经改变", str(caught.exception))
        execute.assert_not_called()


if __name__ == "__main__":
    unittest.main()
