"""LaunchAgent lifecycle contracts with an explicit launchctl protocol double.

These tests do not claim a real macOS login, launchctl or process execution.
packaging/validate_macos_backend.py owns the native acceptance boundary.
"""
import json
import os
import plistlib
from pathlib import Path
import unittest
from unittest import mock

from provisioning import managed_services as service
from provisioning import managed_launchd as launchd
from tests.test_managed_services import Fixture


class Launchctl:
    def __init__(self):
        self.calls, self.jobs, self.disabled = [], {}, set()
        self.clock, self.pid = 0.0, 1234
        self.available, self.no_process, self.inconsistent = True, False, False
        self.fail_once, self.fail_always, self.print_failure = None, set(), None
        self.transform = lambda raw: raw
        self.disabled_override = None

    def sleep(self, seconds):
        self.clock += seconds

    def __call__(self, argv, **_kwargs):
        self.calls.append(list(argv))
        action = argv[1]
        if action in self.fail_always or self.fail_once == action:
            self.fail_once = None
            return 5, "private failure must not escape"
        if action == "print-disabled":
            if self.disabled_override is not None:
                return 0, self.disabled_override
            return 0, "disabled services = {\n" + "".join('  "' + key + '" => true\n' for key in sorted(self.disabled)) + "}\n"
        if action == "print":
            if argv[2].count("/") == 1:
                return (0, argv[2] + " = {\n}\n") if self.available else (1, "")
            name = argv[2].split("/")[-1]
            if self.print_failure is not None:
                return self.print_failure, ""
            if name not in self.jobs:
                return 113, ""
            job = self.jobs[name]
            args = job["config"]["ProgramArguments"]
            text = argv[2] + " = {\n"
            text += "  path = " + json.dumps(job["path"], ensure_ascii=False) + "\n"
            text += "  program = " + json.dumps(args[0]) + "\n"
            text += "  arguments = {\n" + "".join("    " + json.dumps(a, ensure_ascii=False) + "\n" for a in args) + "  }\n"
            text += "  state = " + ("running" if job["pid"] or self.inconsistent else "not running") + "\n"
            if job["pid"]:
                text += "  pid = " + str(job["pid"]) + "\n"
            text += "  runs = " + str(job["runs"]) + "\n}\n"
            return 0, self.transform(text)
        if action in {"enable", "disable"}:
            name = argv[2].split("/")[-1]
            if action == "enable":
                self.disabled.discard(name)
            else:
                self.disabled.add(name)
            return 0, ""
        if action == "bootstrap":
            config = plistlib.loads(Path(argv[3]).read_bytes())
            name = config["Label"]
            if name in self.disabled or name in self.jobs:
                return 5, ""
            self.pid += 1
            self.jobs[name] = {"config": config, "path": argv[3], "pid": 0 if self.no_process else self.pid, "runs": 1}
            return 0, ""
        if action == "bootout":
            name = argv[2].split("/")[-1]
            if name not in self.jobs:
                return 113, ""
            del self.jobs[name]
            return 0, ""
        if action == "kickstart":
            name = argv[2].split("/")[-1]
            if name not in self.jobs or name in self.disabled:
                return 5, ""
            self.pid += 1
            self.jobs[name]["pid"] = 0 if self.no_process else self.pid
            self.jobs[name]["runs"] += 1
            return 0, ""
        raise AssertionError("unexpected launchctl operation: " + repr(argv))


class LaunchdTests(Fixture):
    def setUp(self):
        super().setUp()
        self.backend = "launchd-user"
        self.manager = Launchctl()
        self.stack.enter_context(mock.patch.object(service, "_run", side_effect=self.manager))
        self.stack.enter_context(mock.patch.object(service.time, "sleep", side_effect=self.manager.sleep))

    def unit(self):
        return next(self.units.glob("*.plist"))

    def test_actual_interface_generates_private_agent_with_clean_environment(self):
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "do-not-store", "NODE_OPTIONS": "do-not-inherit"}):
            result = self.install()
        self.assertEqual(result["backend"], "launchd-user")
        self.assertEqual(result["status"], "running")
        self.assertTrue(result["active"])
        self.assertTrue(result["enabled"])
        self.assertTrue(result["runtime_verified"])
        self.assertEqual(result["startup"], "user_login")
        self.assertFalse(result["application_ready_verified"])
        self.assertFalse(result["persistent_across_logout"])
        self.assertFalse(result["system_daemon_installed"])
        value = plistlib.loads(self.unit().read_bytes())
        self.assertEqual(value["Umask"], 0o077)
        self.assertEqual(value["KeepAlive"], {"SuccessfulExit": False})
        self.assertFalse(value["AbandonProcessGroup"])
        self.assertEqual(value["StandardErrorPath"], "/dev/null")
        self.assertEqual(value["ProgramArguments"][:2], [str(self.runner / "env"), "-i"])
        self.assertNotIn("do-not-store", self.unit().read_text())
        self.assertNotIn("do-not-inherit", self.unit().read_text())
        self.assertEqual(self.unit().stat().st_mode & 0o777, 0o600)
        self.assertGreaterEqual(self.manager.clock, service.STABLE_SECONDS)

    def test_stop_start_disable_and_one_time_start_preserve_boot_semantics(self):
        self.install()
        stopped = service.stop(self.state, "audit")
        self.assertEqual(stopped["status"], "stopped")
        self.assertFalse(stopped["active"])
        self.assertTrue(stopped["enabled"])
        self.assertFalse(stopped["loaded"])
        self.assertEqual(service.status(self.state, "audit")["status"], "stopped")
        self.assertEqual(service.start(self.state, "audit")["status"], "running")
        disabled = service.disable(self.state, "audit")
        self.assertEqual(disabled["status"], "disabled")
        self.assertFalse(disabled["enabled"])
        started = service.start(self.state, "audit")
        self.assertTrue(started["active"])
        self.assertFalse(started["enabled"])
        self.assertEqual(service.status(self.state, "audit")["status"], "running")

    def test_repeat_install_does_not_restart(self):
        self.install()
        self.manager.calls.clear()
        self.assertEqual(self.install()["status"], "running")
        self.assertTrue(all(call[1] in {"print", "print-disabled"} for call in self.manager.calls))

    def test_audit_and_desk_are_distinct_jobs_and_stop_only_selected(self):
        audit = self.install()
        desk = self.install("desk")
        self.assertNotEqual(audit["service_name"], desk["service_name"])
        service.stop(self.state, "audit")
        self.assertTrue(service.status(self.state, "desk")["active"])
        self.binding_guard.assert_called_with(self.state, "desk")

    def test_no_gui_session_retains_pending_without_installing_file(self):
        self.manager.available = False
        result = self.install()
        self.assertEqual(result["status"], "action_required")
        self.assertEqual(result["reason"], "macos_gui_session_unavailable")
        self.assertFalse(result["runtime_verified"])
        self.assertFalse(self.units.exists())
        self.assertIsNotNone(self.record()["pending"])

    def test_bootstrap_failure_cannot_be_reported_running_and_disables_retry_loop(self):
        self.manager.fail_once = "bootstrap"
        result = self.install()
        self.assertEqual(result["status"], "action_required")
        self.assertFalse(result["active"])
        self.assertFalse(result["enabled"])
        self.assertTrue(self.unit().exists())
        self.assertIsNotNone(self.record()["pending"])

    def test_loaded_job_without_process_is_not_running(self):
        self.manager.no_process = True
        result = self.install()
        self.assertEqual(result["status"], "action_required")
        self.assertFalse(result["active"])
        self.assertEqual(result["process_id"], 0)

    def test_upgrade_restarts_only_owned_job_and_keeps_transaction(self):
        initial = self.install()
        new = self.make_toolkit("newer Mac release")
        self.manager.calls.clear()
        result = self.install(toolkit=new)
        self.assertEqual(result["status"], "running")
        self.assertNotEqual(initial["process_id"], result["process_id"])
        self.assertEqual(self.record()["active"]["toolkit_directory"], str(new))
        bootout = [row for row in self.manager.calls if row[1] == "bootout"]
        self.assertEqual(len(bootout), 1)
        self.assertTrue(bootout[0][2].endswith(self.unit().stem))

    def test_upgrade_failure_restores_old_program_and_state(self):
        self.install()
        old = self.record()["active"]
        self.manager.fail_once = "bootstrap"
        result = self.install(toolkit=self.make_toolkit("newer Mac release"))
        self.assertEqual(result["status"], "action_required")
        self.assertTrue(result["previous_service_restored"])
        self.assertEqual(self.record()["active"], old)
        self.assertTrue(service.status(self.state, "audit")["active"])

    def test_foreign_loaded_job_prevents_first_adoption(self):
        plan = service._plan(self.state, self.toolkit, "audit")
        self.manager.jobs[launchd.label(plan)] = {"config": plistlib.loads(launchd.file_content(plan)),
            "path": str(service._file_path(plan)), "pid": 1234, "runs": 1}
        with self.assertRaises(service.ServiceError):
            self.install()
        self.assertFalse(self.units.exists())
        self.assertFalse(any(row[1] in {"bootout", "bootstrap", "enable", "disable"} for row in self.manager.calls))

    def test_changed_loaded_arguments_are_rejected_before_mutation(self):
        self.install()
        job = next(iter(self.manager.jobs.values()))
        job["config"]["ProgramArguments"].append("--untrusted")
        self.manager.calls.clear()
        for operation in (service.status, service.stop, service.disable):
            with self.assertRaises(service.ServiceError):
                operation(self.state, "audit")
        self.assertTrue(all(row[1] in {"print", "print-disabled"} for row in self.manager.calls))

    def test_changed_plist_or_shared_permissions_are_not_adopted(self):
        self.install()
        self.unit().chmod(0o640)
        with self.assertRaises(service.ServiceError):
            service.status(self.state, "audit")
        self.unit().chmod(0o600)
        self.unit().write_bytes(self.unit().read_bytes() + b"<!-- changed -->")
        with self.assertRaises(service.ServiceError):
            service.stop(self.state, "audit")

    def test_ambiguous_manager_error_is_not_treated_as_missing(self):
        self.install()
        self.manager.print_failure = 125
        with self.assertRaises(service.ServiceError):
            service.status(self.state, "audit")

    def test_duplicate_or_nested_fields_cannot_spoof_runtime_identity(self):
        self.install()
        for transform in (
            lambda text: text.replace("  path = ", "  path = \"/foreign\"\n  path = ", 1),
            lambda text: text.replace("  path = ", "  environment = {\n    path = ", 1).replace("  program = ", "  }\n  program = ", 1),
            lambda text: text[:-2],
        ):
            self.manager.transform = transform
            with self.assertRaises(service.ServiceError):
                service.status(self.state, "audit")

    def test_malformed_disabled_map_fails_closed(self):
        self.install()
        name = self.unit().stem
        for raw in ("not a map", 'disabled services = {\n"' + name + '" => false\n"' + name + '" => true\n}\n'):
            self.manager.disabled_override = raw
            with self.assertRaises(service.ServiceError):
                service.status(self.state, "audit")

    def test_stop_error_keeps_receipt_and_does_not_claim_stopped(self):
        self.install()
        before = self.record()
        self.manager.fail_always.add("bootout")
        result = service.stop(self.state, "audit")
        self.assertEqual(result["status"], "action_required")
        self.assertTrue(result["active"])
        self.assertEqual(self.record(), before)

    def test_status_is_read_only_and_missing_installation_stays_absent(self):
        absent = self.root / "absent"
        self.assertEqual(service.status(absent, "audit")["status"], "not_installed")
        self.assertFalse(absent.exists())
        self.install()
        self.manager.calls.clear()
        before = self.record()
        self.assertEqual(service.status(self.state, "audit")["status"], "running")
        self.assertEqual(self.record(), before)
        self.assertTrue(all(row[1] in {"print", "print-disabled"} for row in self.manager.calls))


class MacHostTests(unittest.TestCase):
    def test_real_normal_user_host_branch_has_no_system_daemon(self):
        with mock.patch.object(service.platform, "system", return_value="Darwin"), \
                mock.patch.object(service.os, "geteuid", return_value=501), \
                mock.patch.object(service.os, "getuid", return_value=501):
            self.assertEqual(service._host("audit"), ("launchd-user", 501))
            self.assertEqual(service._host("desk"), ("launchd-user", 501))

    def test_root_and_mixed_identity_are_refused(self):
        with mock.patch.object(service.platform, "system", return_value="Darwin"):
            for effective, real in [(0, 0), (501, 502)]:
                with mock.patch.object(service.os, "geteuid", return_value=effective), \
                        mock.patch.object(service.os, "getuid", return_value=real):
                    for role in ("audit", "desk"):
                        with self.assertRaises(service.ServiceError):
                            service._host(role)
