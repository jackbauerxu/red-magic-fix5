"""Operator workflows must not silently launch foreground work or runtimes."""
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
from provisioning import audit_cli, audit_runtime, desk_cli, desk_runtime, managed_operations
from provisioning import managed_services, managed_maintenance, audit_notifications
from provisioning import managed_readiness, runtime_repair, managed_runtime_updates
from provisioning.common import ActionRequired, private_dir, write_json


class ManagedEntryTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.state = Path(self.temporary.name) / "state"
        self.output = io.StringIO()
        self.installer = types.SimpleNamespace(persist_source=mock.Mock(return_value="/trusted/toolkit"))
        ready = mock.patch.object(managed_readiness, "check", return_value={
            "status": "ready", "application_ready_verified": True, "model_called": False})
        self.readiness = ready.start()
        self.addCleanup(ready.stop)
        startup = mock.patch.object(managed_runtime_updates, "before_start", return_value={"status": "completed"})
        self.startup = startup.start()
        self.addCleanup(startup.stop)

    def args(self, role, action, *extra):
        return oneclick.parser().parse_args([role, "--state-dir", str(self.state), "--action", action, "--no-prompt", *extra])

    def test_missing_audit_management_status_never_bootstraps_crypto(self):
        with mock.patch.object(audit_runtime, "in_managed_runtime") as probe, \
                mock.patch.object(audit_runtime, "ensure_runtime") as bootstrap, contextlib.redirect_stdout(self.output):
            for action in ("service-status", "update-status", "notification-status"):
                self.assertEqual(audit_cli.run(self.args("audit", action), self.installer), 0)
        probe.assert_not_called(); bootstrap.assert_not_called()
        self.assertFalse(self.state.exists())

    def test_stop_can_operate_even_if_audit_runtime_is_broken(self):
        with mock.patch.object(managed_services, "stop", return_value={"status": "stopped", "active": False}) as stop, \
                mock.patch.object(audit_runtime, "runtime_python", side_effect=AssertionError("must not inspect runtime")), \
                contextlib.redirect_stdout(self.output):
            self.assertEqual(audit_cli.run(self.args("audit", "service-stop"), self.installer), 0)
        stop.assert_called_once_with(self.state, "audit")

    def test_failed_background_start_is_not_reported_as_completed(self):
        with mock.patch.object(managed_services, "install", return_value={"status": "action_required", "active": False, "enabled": False,
                "foreground_command": "/trusted/python /trusted/toolkit/oneclick.py audit --action serve"}), \
                contextlib.redirect_stdout(self.output), self.assertRaises(ActionRequired):
            managed_operations.execute("service-install", self.state, self.installer, "audit")
        self.assertIn("--action serve", self.output.getvalue())
        self.assertIn("/trusted/toolkit/oneclick.py", self.output.getvalue())
        self.assertNotIn("后台进程已运行", self.output.getvalue())

    def test_login_only_service_does_not_claim_unattended_boot(self):
        with mock.patch.object(managed_services, "install", return_value={"status": "running", "active": True, "enabled": True, "startup": "user_login"}), \
                contextlib.redirect_stdout(self.output):
            managed_operations.execute("service-install", self.state, self.installer, "desk")
        self.assertIn("用户登录后恢复", self.output.getvalue())
        self.assertNotIn("系统已登记开机恢复", self.output.getvalue())

    def test_timer_unavailable_keeps_manual_check_path_and_nonzero_result(self):
        with mock.patch.object(managed_maintenance, "configure", return_value={"status": "action_required"}), \
                mock.patch.object(managed_runtime_updates, "configure", return_value={"mode": "auto"}), \
                contextlib.redirect_stdout(self.output), self.assertRaises(ActionRequired):
            managed_operations.execute("update-enable", self.state, self.installer, "audit")

    def test_manual_start_does_not_claim_disabled_autostart_was_enabled(self):
        with mock.patch.object(managed_services, "start", return_value={"status": "running", "active": True, "enabled": False, "startup": "system_boot"}), \
                contextlib.redirect_stdout(self.output):
            managed_operations.execute("service-start", self.state, self.installer, "audit")
        self.assertIn("自动启动仍处于停用", self.output.getvalue())
        self.assertNotIn("系统已登记开机恢复", self.output.getvalue())

    def test_failed_upgrade_with_old_process_restored_still_reports_incomplete(self):
        with mock.patch.object(managed_services, "install", return_value={"status": "action_required", "active": True, "enabled": True, "previous_service_restored": True}), \
                contextlib.redirect_stdout(self.output), self.assertRaises(ActionRequired):
            managed_operations.execute("service-install", self.state, self.installer, "audit")
        self.assertNotIn("后台进程已运行", self.output.getvalue())

    def test_partial_source_check_is_not_successful_scheduled_job(self):
        with mock.patch.object(managed_maintenance, "run", return_value={"status": "partial"}), \
                contextlib.redirect_stdout(self.output), self.assertRaises(ActionRequired):
            managed_operations.execute("update-check", self.state, self.installer, "audit")

    def test_desk_controls_do_not_prepare_node_or_read_provider_credentials(self):
        with mock.patch.object(desk_cli.platform, "system", return_value="Linux"), \
                mock.patch.object(desk_cli.os, "geteuid", return_value=1000), \
                mock.patch.object(desk_runtime, "ensure_runtime", side_effect=AssertionError("must not download")), \
                mock.patch.object(cc_desk, "_read", side_effect=AssertionError("must not open secrets")), \
                contextlib.redirect_stdout(self.output):
            for action in ("service-status", "update-status"):
                self.assertEqual(desk_cli.run(self.args("desk", action), self.installer), 0)
        self.assertFalse(self.state.exists())

    def test_desk_service_install_requires_completed_build(self):
        private_dir(self.state)
        write_json(self.state / "instance/instance.json", {"build_complete": False})
        with mock.patch.object(desk_cli.platform, "system", return_value="Linux"), \
                mock.patch.object(desk_cli.os, "geteuid", return_value=1000), \
                mock.patch.object(desk_cli, "_check_existing_arguments"), \
                mock.patch.object(cc_desk, "status", return_value={"build_complete": False}), \
                mock.patch.object(desk_runtime, "ensure_runtime") as runtime, \
                self.assertRaises(ActionRequired):
            desk_cli.run(self.args("desk", "service-install"), self.installer)
        runtime.assert_not_called()

    def test_desk_default_use_starts_background_after_build(self):
        private_dir(self.state)
        write_json(self.state / "instance/instance.json", {"build_complete": True})
        ready = {"build_complete": True, "workspace_url": "http://127.0.0.1:17877", "client_file": "/private/desk.json"}
        with mock.patch.object(desk_cli.platform, "system", return_value="Linux"), \
                mock.patch.object(desk_cli.os, "geteuid", return_value=1000), \
                mock.patch.object(desk_cli, "_check_existing_arguments"), \
                mock.patch.object(desk_cli, "_launcher"), \
                mock.patch.object(cc_desk, "status", return_value=ready), \
                mock.patch.object(cc_desk, "start") as foreground, \
                mock.patch.object(desk_runtime, "ensure_runtime", return_value={"node": "/trusted/node", "npm": "/trusted/npm"}), \
                mock.patch.object(managed_operations, "execute", return_value=0) as operation, \
                contextlib.redirect_stdout(self.output):
            self.assertEqual(desk_cli.run(self.args("desk", "use"), self.installer), 0)
        foreground.assert_not_called()
        self.startup.assert_called_once_with(self.state, "desk", startup_mode="auto")
        operation.assert_called_once_with("service-install", self.state, self.installer, "desk")

    def test_control_action_cannot_ignore_new_customer_configuration(self):
        private_dir(self.state)
        write_json(self.state / "instance/instance.json", {})
        with mock.patch.object(desk_cli.platform, "system", return_value="Linux"), \
                mock.patch.object(desk_cli.os, "geteuid", return_value=1000), \
                mock.patch.object(desk_cli, "_check_existing_arguments", side_effect=ActionRequired("wrong customer")) as check, \
                mock.patch.object(managed_operations, "execute") as operation, self.assertRaises(ActionRequired):
            desk_cli.run(self.args("desk", "service-start", "--connection", "/private/bob.json"), self.installer)
        check.assert_called_once(); operation.assert_not_called()

    def test_notification_runtime_reentry_passes_only_private_file_path(self):
        args = self.args("audit", "notification-configure", "--notification-file", "/private/notify.json")
        with mock.patch.object(audit_runtime, "runtime_python", return_value=Path("/trusted/python")), \
                mock.patch.object(audit_cli.subprocess, "run", return_value=types.SimpleNamespace(returncode=0)) as child:
            audit_cli._reexecute(args, self.state)
        command = child.call_args.args[0]
        self.assertIn("/private/notify.json", command)
        self.assertNotIn("signing_secret", " ".join(command))

    def test_running_process_with_unready_application_requires_action_without_stop(self):
        self.readiness.return_value = {"status": "not_ready", "application_ready_verified": False}
        with mock.patch.object(managed_services, "start", return_value={
                "status": "running", "active": True, "enabled": True, "startup": "user_login"}), \
                mock.patch.object(managed_services, "stop") as stop, \
                contextlib.redirect_stdout(self.output), self.assertRaises(ActionRequired):
            managed_operations.execute("service-start", self.state, self.installer, "desk")
        self.readiness.assert_called_once_with(self.state, "desk")
        stop.assert_not_called()
        self.assertIn("local_application_check", self.output.getvalue())

    def test_pending_runtime_repair_blocks_start_before_manager_or_persist(self):
        with mock.patch.object(runtime_repair, "assert_start_allowed", side_effect=runtime_repair.RuntimeRepairError("recovery_required")), \
                mock.patch.object(managed_services, "start") as start, \
                mock.patch.object(managed_services, "install") as install:
            for action in ("service-start", "service-install"):
                with self.subTest(action=action), self.assertRaises(runtime_repair.RuntimeRepairError):
                    managed_operations.execute(action, self.state, self.installer, "audit")
        start.assert_not_called(); install.assert_not_called()
        self.installer.persist_source.assert_not_called()

    def test_audit_startup_checks_repair_journal_before_runtime_bootstrap(self):
        with mock.patch.object(runtime_repair, "assert_start_allowed", side_effect=runtime_repair.RuntimeRepairError("recovery_required")) as guard, \
                mock.patch.object(audit_runtime, "in_managed_runtime") as runtime:
            for action in ("setup", "serve", "service-install", "restore"):
                with self.subTest(action=action), self.assertRaises(runtime_repair.RuntimeRepairError):
                    audit_cli.run(self.args("audit", action), self.installer)
        runtime.assert_not_called()
        self.assertEqual(guard.call_args_list, [mock.call(self.state, "audit")] * 4)

    def test_desk_startup_checks_repair_journal_with_root_not_nested_instance(self):
        with mock.patch.object(desk_cli.platform, "system", return_value="Linux"), \
                mock.patch.object(desk_cli.os, "geteuid", return_value=1000), \
                mock.patch.object(runtime_repair, "assert_start_allowed", side_effect=runtime_repair.RuntimeRepairError("recovery_required")) as guard, \
                mock.patch.object(desk_runtime, "ensure_runtime") as runtime:
            for action in ("use", "build", "start", "service-install"):
                with self.subTest(action=action), self.assertRaises(runtime_repair.RuntimeRepairError):
                    desk_cli.run(self.args("desk", action), self.installer)
        runtime.assert_not_called()
        self.assertEqual(guard.call_args_list, [mock.call(self.state, "desk")] * 4)

    def test_runtime_repair_can_run_before_broken_crypto_reentry_and_preserves_no_prompt(self):
        with mock.patch.object(audit_runtime, "in_managed_runtime", side_effect=AssertionError("cannot import broken runtime")), \
                mock.patch.object(runtime_repair, "repair", return_value={"status": "repaired", "runtime_ready": True}) as repair, \
                contextlib.redirect_stdout(self.output):
            self.assertEqual(audit_cli.run(self.args("audit", "runtime-repair"), self.installer), 0)
        repair.assert_called_once_with(self.state, "audit", no_prompt=True)
        self.assertIn("service-install", self.output.getvalue())

    def test_repair_rollback_is_not_reported_as_repaired_even_when_old_runtime_works(self):
        with mock.patch.object(runtime_repair, "repair", return_value={"status": "rolled_back", "runtime_ready": True}), \
                contextlib.redirect_stdout(self.output), self.assertRaises(ActionRequired):
            managed_operations.execute("runtime-repair", self.state, self.installer, "audit")
        self.assertNotIn("固定运行环境已通过检查", self.output.getvalue())

    def test_runtime_check_does_not_install_or_require_crypto(self):
        with mock.patch.object(audit_runtime, "in_managed_runtime", side_effect=AssertionError("must not bootstrap")), \
                mock.patch.object(runtime_repair, "check", return_value={"status": "repair_required", "runtime_ready": False}) as check, \
                mock.patch.object(runtime_repair, "repair") as repair, contextlib.redirect_stdout(self.output):
            self.assertEqual(audit_cli.run(self.args("audit", "runtime-check"), self.installer), 0)
        check.assert_called_once_with(self.state, "audit"); repair.assert_not_called()


if __name__ == "__main__":
    unittest.main()
