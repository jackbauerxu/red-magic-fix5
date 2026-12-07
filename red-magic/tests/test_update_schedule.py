"""Real unit/plist files with a stateful scheduler double; no host tasks run."""
import contextlib
import json
import os
from pathlib import Path
import plistlib
import tempfile
import unittest
from unittest import mock

from provisioning import update_schedule as schedule
from provisioning.common import SetupError


class Scheduler:
    def __init__(self, directory):
        self.directory = directory
        self.calls = []
        self.loaded = {}
        self.enabled = set()
        self.active = set()
        self.disabled = {}
        self.available = True
        self.fail_once = None
        self.fail_always = set()
        self.lie_active = False
        self.foreign = None
        self.drop_in = False

    def __call__(self, argv, **kwargs):
        self.calls.append(list(argv))
        args = argv[1:]
        if args[:1] == ["--user"]:
            args = args[1:]
        command = args[0]
        if not self.available:
            return 125, "private-child-output-must-not-escape"
        if self.fail_once == command:
            self.fail_once = None
            return 1, "private-child-output-must-not-escape"
        if command in self.fail_always:
            return 1, "private-child-output-must-not-escape"
        if argv[0].endswith("launchctl"):
            return self.mac(args)
        if args == ["show", "--property=Version", "--value"]:
            return 0, "252\n"
        if command == "show":
            name = args[1]
            fragment = self.foreign or self.loaded.get(name, "")
            return 0, "LoadState=" + ("loaded" if fragment else "not-found") + "\nFragmentPath=" + str(fragment) + "\nDropInPaths=" + ("/unowned/override.conf" if self.drop_in else "") + "\n"
        if command == "daemon-reload":
            self.loaded = {p.name: str(p) for p in self.directory.iterdir() if p.suffix in {".service", ".timer"}}
            return 0, ""
        if command == "enable":
            self.enabled.add(args[-1])
            if not self.lie_active:
                self.active.add(args[-1])
            return 0, ""
        if command == "restart":
            if not self.lie_active:
                self.active.add(args[-1])
            return 0, ""
        if command == "disable":
            self.enabled.discard(args[-1])
            self.active.discard(args[-1])
            return 0, ""
        if command == "is-enabled":
            return (0, "enabled\n") if args[-1] in self.enabled else (1, "disabled\n")
        if command == "is-active":
            return (0, "active\n") if args[-1] in self.active else (3, "inactive\n")
        raise AssertionError(argv)

    def mac(self, args):
        command = args[0]
        if command == "print":
            if args[1].count("/") == 1:
                return 0, "GUI domain\n"
            label = args[1].split("/")[-1]
            target = self.foreign or self.loaded.get(label)
            return (0, "service = {\n path = " + str(target) + "\n state = not running\n}\n") if target else (113, "")
        if command == "print-disabled":
            return 0, "{\n" + "".join(' "' + label + '" => ' + str(value).lower() + "\n" for label, value in self.disabled.items()) + "}\n"
        if command in {"enable", "disable"}:
            self.disabled[args[1].split("/")[-1]] = command == "disable"
            return 0, ""
        if command == "bootout":
            self.loaded.pop(args[1].split("/")[-1], None)
            return 0, ""
        if command == "bootstrap":
            target = Path(args[2])
            value = plistlib.loads(target.read_bytes())
            if not self.lie_active:
                self.loaded[value["Label"]] = str(target)
            return 0, ""
        raise AssertionError(args)


class Fixture(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="cgk-schedule-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.state = self.root / "updates state %u $TOKEN"
        self.toolkit = self.root / 'release space "quoted" %h $HOME 中文'
        self.toolkit.mkdir(mode=0o700)
        (self.toolkit / "updates.py").write_text("# offline update coordinator fixture\n")
        self.units = self.root / "units"
        self.backend = "systemd-user"
        self.scheduler = Scheduler(self.units)
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(mock.patch.object(schedule, "_unit_directory", return_value=self.units))
        self.stack.enter_context(mock.patch.object(schedule, "_host", side_effect=lambda role: (self.backend, os.geteuid())))
        self.stack.enter_context(mock.patch.object(schedule, "_tool", side_effect=lambda name: "/fake/" + name))
        self.stack.enter_context(mock.patch.object(schedule, "_python", return_value="/private/python path/bin/python3"))
        self.stack.enter_context(mock.patch.object(schedule, "_run", side_effect=self.scheduler))

    def install(self, **kwargs):
        return schedule.install(self.state, self.toolkit, "client", **kwargs)

    def record(self):
        return json.loads((self.state / "scheduler/schedule.json").read_text())

    def files(self):
        return {p.name: p.read_bytes() for p in self.units.iterdir()}


class SystemdTests(Fixture):
    def test_install_verifies_enabled_and_active_and_has_no_credentials(self):
        result = self.install()
        self.assertEqual(result["status"], "enabled")
        self.assertTrue(result["scheduler_active"])
        self.assertFalse(result["update_success_verified"])
        self.assertEqual((result["hour"], result["minute"]), (3, 30))
        self.assertEqual(result["random_delay_seconds"], 1800)
        timer = next(p for p in self.units.iterdir() if p.suffix == ".timer").read_text()
        self.assertIn("OnCalendar=*-*-* 03:30:00", timer)
        self.assertIn("Persistent=true", timer)
        self.assertIn("RandomizedDelaySec=30min", timer)
        self.assertEqual(result["command"][-3:], ["--state-dir", str(self.state), "run"])
        self.assertEqual(result["command"][1:3], ["-E", "-s"])
        self.assertTrue(any("is-enabled" in call for call in self.scheduler.calls))
        self.assertTrue(any("is-active" in call for call in self.scheduler.calls))
        self.assertTrue(all(p.stat().st_mode & 0o777 == 0o600 for p in self.units.iterdir()))

    def test_systemd_path_percent_environment_and_quotes_escaped(self):
        self.install()
        service = next(p for p in self.units.iterdir() if p.suffix == ".service").read_text()
        working = next(line for line in service.splitlines() if line.startswith("WorkingDirectory="))
        command = next(line for line in service.splitlines() if line.startswith("ExecStart="))
        self.assertEqual(working, "WorkingDirectory=/")
        self.assertIn("%%h", command)
        self.assertIn("$$HOME", command)
        self.assertIn("%%u", command)
        self.assertIn("$$TOKEN", command)
        self.assertIn('\\"quoted\\"', command)
        self.assertIn('"/private/python path/bin/python3"', command)

    def test_repeat_install_is_read_only_when_actual_timer_is_ready(self):
        self.install(hour=5, minute=6)
        before = self.files()
        self.scheduler.calls.clear()
        again = self.install()
        self.assertEqual((again["hour"], again["minute"]), (5, 6))
        self.assertEqual(before, self.files())
        self.assertFalse(any(call[-1] == "daemon-reload" or "enable" in call or "restart" in call for call in self.scheduler.calls))

    def test_persistent_toolkit_upgrade_updates_only_owned_task(self):
        self.install()
        new = self.root / "another persistent release"
        new.mkdir(mode=0o700)
        (new / "updates.py").write_text("# newer fixture\n")
        result = schedule.install(self.state, new, "client", hour=6, minute=7)
        self.assertEqual(result["status"], "enabled")
        self.assertEqual(result["command"][3], str(new / "updates.py"))
        self.assertEqual(self.record()["active"]["toolkit_directory"], str(new))

    def test_status_reads_live_state_not_receipt_success(self):
        self.install()
        self.scheduler.active.clear()
        result = schedule.status(self.state)
        self.assertEqual(result["status"], "action_required")
        self.assertFalse(result["scheduler_active"])

    def test_absent_manager_saves_pending_only_and_does_not_claim_active(self):
        self.scheduler.available = False
        result = self.install()
        self.assertEqual(result["reason"], "systemd_user_manager_unavailable")
        self.assertFalse(result["scheduler_active"])
        self.assertFalse(self.units.exists())
        self.assertIsNone(self.record()["active"])
        self.assertTrue(result["manual_command"])
        self.scheduler.available = True
        self.assertEqual(self.install()["status"], "enabled")

    def test_generated_files_without_activation_are_not_success(self):
        self.scheduler.lie_active = True
        result = self.install()
        self.assertEqual(result["status"], "action_required")
        self.assertEqual(result["reason"], "scheduler_activation_failed")
        self.assertIsNone(self.record()["active"])
        self.assertTrue(self.units.exists())

    def test_pending_install_cannot_silently_change_time(self):
        self.scheduler.lie_active = True
        self.install()
        with self.assertRaises(schedule.ScheduleError):
            self.install(hour=12)

    def test_missing_session_without_published_files_can_accept_new_source(self):
        self.scheduler.available = False
        self.install()
        newer = self.root / "newer persistent release"
        newer.mkdir(mode=0o700)
        (newer / "updates.py").write_text("# new fixture\n")
        result = schedule.install(self.state, newer, "client", hour=6)
        self.assertEqual(result["status"], "action_required")
        self.assertEqual(self.record()["pending"]["toolkit_directory"], str(newer))
        self.scheduler.available = True
        self.assertEqual(schedule.install(self.state, newer, "client")["status"], "enabled")

    def test_failure_restores_previous_unit_generation_and_runtime(self):
        self.install()
        before = self.files()
        self.scheduler.fail_once = "restart"
        result = self.install(hour=7)
        self.assertEqual(result["status"], "action_required")
        self.assertTrue(result["previous_schedule_restored"])
        self.assertEqual(self.files(), before)
        self.assertEqual(schedule.status(self.state)["status"], "enabled")
        self.assertEqual(self.record()["active"]["hour"], 3)

    def test_failed_reenable_restores_disabled_state(self):
        self.install()
        schedule.disable(self.state)
        self.scheduler.fail_once = "restart"
        result = self.install(hour=8)
        self.assertTrue(result["previous_schedule_restored"])
        self.assertEqual(schedule.status(self.state)["status"], "disabled")

    def test_first_install_partial_file_write_can_resume(self):
        original = schedule._write
        count = 0
        def fail_second(*args, **kwargs):
            nonlocal count
            count += 1
            if count == 2:
                raise OSError("private-write-details")
            return original(*args, **kwargs)
        with mock.patch.object(schedule, "_write", side_effect=fail_second), self.assertRaises(OSError):
            self.install()
        self.assertIsNone(self.record()["active"])
        self.assertEqual(self.install()["status"], "enabled")

    def test_foreign_same_name_file_refused_without_mutation(self):
        plan = schedule._plan(self.state, self.toolkit, "client", None, None)
        self.units.mkdir(mode=0o700)
        target = next(iter(schedule._files(plan)))
        target.write_bytes(b"foreign service\n")
        before = target.read_bytes()
        with self.assertRaises(schedule.ScheduleError):
            self.install()
        self.assertEqual(target.read_bytes(), before)
        self.assertFalse(self.scheduler.calls)

    def test_modified_owned_file_not_overwritten_or_disabled(self):
        self.install()
        target = next(self.units.iterdir())
        target.write_bytes(b"modified by user\n")
        for action in (self.install, lambda: schedule.disable(self.state), lambda: schedule.status(self.state)):
            with self.assertRaises(schedule.ScheduleError):
                action()
        self.assertEqual(target.read_bytes(), b"modified by user\n")

    def test_foreign_runtime_unit_refused(self):
        self.scheduler.foreign = "/etc/systemd/system/foreign.service"
        with self.assertRaises(schedule.ScheduleError):
            self.install()
        self.assertFalse(self.units.exists())

    def test_unowned_drop_in_refused_after_install(self):
        self.install()
        self.scheduler.drop_in = True
        with self.assertRaises(schedule.ScheduleError):
            schedule.status(self.state)
        with self.assertRaises(schedule.ScheduleError):
            schedule.disable(self.state)

    def test_missing_owned_file_requires_repair_then_is_restored(self):
        self.install()
        next(self.units.iterdir()).unlink()
        self.assertEqual(schedule.status(self.state)["status"], "action_required")
        self.assertEqual(self.install()["status"], "enabled")

    def test_disable_is_verified_and_preserves_data_and_files(self):
        self.install()
        before = self.files()
        user_data = self.state / "private-config.json"
        user_data.write_text("preserve-data")
        result = schedule.disable(self.state)
        self.assertEqual(result["status"], "disabled")
        self.assertFalse(result["scheduler_active"])
        self.assertFalse(result["running_update_interrupted"])
        self.assertEqual(before, self.files())
        self.assertEqual(user_data.read_text(), "preserve-data")
        self.assertEqual(schedule.status(self.state)["status"], "disabled")

    def test_failed_disable_does_not_claim_disabled(self):
        self.install()
        self.scheduler.fail_once = "disable"
        result = schedule.disable(self.state)
        self.assertEqual(result["status"], "action_required")
        self.assertTrue(result["scheduler_active"])
        self.assertTrue(self.record()["desired_enabled"])

    def test_distinct_state_directories_have_distinct_jobs(self):
        first = self.install()
        second = schedule.install(self.root / "bob-updates", self.toolkit, "client")
        self.assertNotEqual(first["job_name"], second["job_name"])
        self.assertEqual(len(list(self.units.iterdir())), 4)
        schedule.disable(self.state)
        self.assertEqual(schedule.status(self.root / "bob-updates")["status"], "enabled")

    def test_system_role_uses_system_scope_not_user_switch(self):
        self.backend = "systemd-system"
        result = schedule.install(self.state, self.toolkit, "server")
        self.assertEqual(result["status"], "enabled")
        self.assertFalse(any("--user" in call for call in self.scheduler.calls))

    def test_missing_unit_nonzero_exit_requires_complete_structured_not_found(self):
        raw = "LoadState=not-found\nFragmentPath=\nDropInPaths=\n"
        with mock.patch.object(schedule, "_run", return_value=(4, raw)):
            self.assertEqual(schedule._properties(["/fake/systemctl"], "absent.timer")["LoadState"], "not-found")
        with mock.patch.object(schedule, "_run", return_value=(4, "private error\n")), self.assertRaises(schedule.ScheduleError):
            schedule._properties(["/fake/systemctl"], "absent.timer")


class LaunchdTests(Fixture):
    def setUp(self):
        super().setUp()
        self.backend = "launchd-user"

    def test_mac_plist_preserves_exact_paths_and_declares_offset(self):
        result = self.install()
        self.assertEqual(result["status"], "enabled")
        self.assertTrue(result["requires_logged_in_gui_session"])
        self.assertEqual(result["jitter_policy"], "stable_offset_per_installation")
        self.assertTrue(0 <= result["offset_minutes"] <= 30)
        target = next(self.units.iterdir())
        value = plistlib.loads(target.read_bytes())
        self.assertEqual(value["ProgramArguments"], result["command"])
        self.assertEqual(value["WorkingDirectory"], str(self.toolkit))
        self.assertEqual(value["StartCalendarInterval"], {"Hour": result["actual_hour"], "Minute": result["actual_minute"]})
        self.assertTrue(value["RunAtLoad"])
        self.assertNotIn("KeepAlive", value)
        self.assertTrue(any("bootstrap" in call for call in self.scheduler.calls))
        self.assertEqual(schedule.status(self.state)["status"], "enabled")

    def test_mac_no_gui_session_never_installs_daemon(self):
        self.scheduler.available = False
        result = self.install()
        self.assertEqual(result["reason"], "macos_gui_session_unavailable")
        self.assertFalse(self.units.exists())
        self.assertFalse(any("bootstrap" in call or "system" in call for call in self.scheduler.calls))

    def test_mac_reinstall_is_idempotent_without_bootout(self):
        first = self.install()
        self.scheduler.calls.clear()
        again = self.install()
        self.assertEqual(first, again)
        self.assertFalse(any("bootstrap" in call or "bootout" in call for call in self.scheduler.calls))

    def test_mac_configuration_update_reloads_verified_owned_agent(self):
        self.install()
        self.scheduler.calls.clear()
        result = self.install(hour=23, minute=50)
        self.assertEqual(result["status"], "enabled")
        self.assertTrue(any("bootout" in call for call in self.scheduler.calls))
        self.assertTrue(any("bootstrap" in call for call in self.scheduler.calls))
        self.assertIn(result["actual_hour"], (23, 0))

    def test_mac_registration_success_without_loaded_agent_is_not_ready(self):
        self.scheduler.lie_active = True
        result = self.install()
        self.assertEqual(result["status"], "action_required")
        self.assertFalse(result["scheduler_active"])

    def test_mac_disabled_override_cannot_report_ready(self):
        result = self.install()
        self.scheduler.disabled[result["job_name"]] = True
        self.assertEqual(schedule.status(self.state)["status"], "action_required")

    def test_mac_foreign_loaded_job_refused(self):
        self.scheduler.foreign = "/Library/LaunchAgents/foreign.plist"
        with self.assertRaises(schedule.ScheduleError):
            self.install()
        self.assertFalse(self.units.exists())

    def test_mac_disable_verifies_override_and_unloaded_state(self):
        self.install()
        before = self.files()
        result = schedule.disable(self.state)
        self.assertEqual(result["status"], "disabled")
        self.assertTrue(result["running_update_interrupted"])
        self.assertEqual(before, self.files())
        self.assertEqual(schedule.status(self.state)["status"], "disabled")

    def test_mac_failed_upgrade_restores_previous_agent(self):
        first = self.install()
        before = self.files()
        self.scheduler.fail_once = "bootstrap"
        result = self.install(hour=12)
        self.assertEqual(result["status"], "action_required")
        self.assertTrue(result["previous_schedule_restored"])
        self.assertEqual(before, self.files())
        self.assertEqual(schedule.status(self.state)["hour"], first["hour"])

    def test_mac_logs_are_private_and_links_are_refused_before_activation(self):
        self.install()
        folder = self.state / "scheduler"
        for name in ("stdout.log", "stderr.log"):
            self.assertEqual((folder / name).stat().st_mode & 0o777, 0o600)
        unrelated = self.root / "unrelated-log-target"
        unrelated.write_text("keep")
        (folder / "stdout.log").unlink()
        (folder / "stdout.log").symlink_to(unrelated)
        self.scheduler.calls.clear()
        with self.assertRaises(SetupError):
            self.install()
        self.assertFalse(self.scheduler.calls)
        self.assertEqual(unrelated.read_text(), "keep")


class InputTests(Fixture):
    def test_status_and_disable_of_missing_schedule_do_not_create_state(self):
        self.assertEqual(schedule.status(self.state)["status"], "not_installed")
        self.assertEqual(schedule.disable(self.state)["status"], "not_installed")
        self.assertFalse(self.state.exists())
        self.assertFalse(self.scheduler.calls)

    def test_invalid_hour_minute_rejected(self):
        for hour, minute in ((True, 30), (24, 30), (-1, 30), (3, 60), (3, "30")):
            with self.subTest(hour=hour, minute=minute), self.assertRaises(schedule.ScheduleError):
                self.install(hour=hour, minute=minute)

    def test_control_character_in_paths_refused(self):
        odd = self.root / "newline\n[Service]"
        odd.mkdir()
        (odd / "updates.py").write_text("# fixture\n")
        with self.assertRaises(schedule.ScheduleError):
            schedule.install(self.state, odd, "client")

    def test_missing_coordinator_refused_before_scheduler_calls(self):
        (self.toolkit / "updates.py").unlink()
        with self.assertRaises(schedule.ScheduleError):
            self.install()
        self.assertFalse(self.scheduler.calls)

    def test_writable_coordinator_refused(self):
        (self.toolkit / "updates.py").chmod(0o666)
        with self.assertRaises(schedule.ScheduleError):
            self.install()

    def test_unit_symlink_refused_without_touching_target(self):
        plan = schedule._plan(self.state, self.toolkit, "client", None, None)
        self.units.mkdir(mode=0o700)
        unrelated = self.root / "unrelated"
        unrelated.write_text("keep")
        next(iter(schedule._files(plan))).symlink_to(unrelated)
        with self.assertRaises(SetupError):
            self.install()
        self.assertEqual(unrelated.read_text(), "keep")

    def test_receipt_corruption_refused(self):
        self.install()
        target = self.state / "scheduler/schedule.json"
        value = self.record()
        value["active"]["identity"] = "another-installation"
        target.write_text(json.dumps(value))
        with self.assertRaises(schedule.ScheduleError):
            schedule.status(self.state)

    def test_real_host_role_validation_is_explicit(self):
        self.stack.close()
        with mock.patch.object(schedule.platform, "system", return_value="Linux"), \
             mock.patch.object(schedule.os, "geteuid", return_value=1000):
            self.assertEqual(schedule._host("native-client"), ("systemd-user", 1000))
            with self.assertRaises(schedule.ScheduleError):
                schedule._host("server")
        with mock.patch.object(schedule.platform, "system", return_value="Darwin"), \
             mock.patch.object(schedule.os, "geteuid", return_value=0), self.assertRaises(schedule.ScheduleError):
            schedule._host("client")


if __name__ == "__main__":
    unittest.main()
