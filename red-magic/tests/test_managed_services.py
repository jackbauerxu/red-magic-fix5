"""Owned service files and stateful systemd double; no host tasks are changed."""
import contextlib
import hashlib
import json
import os
from pathlib import Path
import stat
import sys
import tempfile
import unittest
from unittest import mock

from provisioning import managed_services as service
from provisioning.common import SetupError, write_json


class Manager:
    def __init__(self, directory):
        self.directory = directory
        self.calls = []
        self.available = True
        self.loaded = {}
        self.enabled = set()
        self.active = set()
        self.pid = 2345
        self.foreign = None
        self.drop_in = False
        self.fail_once = None
        self.fail_always = set()
        self.no_process = False
        self.active_without_pid = False
        self.linger = "no"
        self.restart_count = 0
        self.clock = 0.0
        self.startup_states = []

    def sleep(self, seconds):
        self.clock += seconds

    def __call__(self, argv, **kwargs):
        self.calls.append(list(argv))
        if argv[0].endswith("loginctl"):
            return (1, "private-output-must-not-escape") if self.linger is None else (0, self.linger + "\n")
        args = argv[1:]
        if args[:1] == ["--user"]:
            args = args[1:]
        if not self.available:
            return 125, "private-output-must-not-escape"
        command = args[0]
        if command == self.fail_once:
            self.fail_once = None
            return 1, "private-output-must-not-escape"
        if command in self.fail_always:
            return 1, "private-output-must-not-escape"
        if args == ["show", "--property=Version", "--value"]:
            return 0, "252\n"
        name = args[1] if len(args) > 1 else None
        if command == "show":
            fragment = self.foreign or self.loaded.get(name, "")
            active = name in self.active
            active_state, sub_state, pid = ("active", "running", self.pid) if active else ("inactive", "dead", 0)
            if self.active_without_pid and active:
                pid = 0
            if self.startup_states and active:
                active_state, sub_state, pid = self.startup_states.pop(0)
            values = {"LoadState": "loaded" if fragment else "not-found", "FragmentPath": str(fragment),
                      "DropInPaths": "/foreign/override.conf" if self.drop_in else "",
                      "ActiveState": active_state, "SubState": sub_state, "MainPID": str(pid),
                      "NRestarts": str(self.restart_count)}
            return 0, "".join(key + "=" + value + "\n" for key, value in values.items())
        if command == "daemon-reload":
            self.loaded = {p.name: str(p) for p in self.directory.glob("*.service")}
            return 0, ""
        if command == "enable":
            self.enabled.add(name)
            return 0, ""
        if command == "disable":
            self.enabled.discard(name)
            return 0, ""
        if command in {"start", "restart"}:
            if not self.no_process:
                self.active.add(name)
            return 0, ""
        if command == "stop":
            self.active.discard(name)
            return 0, ""
        if command == "reset-failed":
            return 0, ""
        if command == "is-enabled":
            return (0, "enabled\n") if name in self.enabled else (1, "disabled\n")
        raise AssertionError(argv)


class Fixture(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="red-magic-services-")
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.state = self.root / "state space %u $TOKEN"
        self.state.mkdir(mode=0o700)
        self.toolkit = self.make_toolkit('release "quote" %h $HOME 中文')
        self.units = self.root / "units"
        self.runner = self.root / "trusted-programs"
        self.runner.mkdir(mode=0o700)
        for name in ("python3", "env"):
            (self.runner / name).write_text("#!/bin/sh\nexit 0\n")
            (self.runner / name).chmod(0o700)
        self.manager = Manager(self.units)
        self.backend = "systemd-user"
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(mock.patch.object(service, "_host", side_effect=lambda role: (self.backend, os.geteuid())))
        self.stack.enter_context(mock.patch.object(service, "_unit_directory", return_value=self.units))
        self.stack.enter_context(mock.patch.object(service, "_home", return_value=str(self.root / "user home")))
        self.stack.enter_context(mock.patch.object(service, "_tool", side_effect=lambda name: str(self.runner / name) if name == "env" else "/usr/bin/" + name))
        self.stack.enter_context(mock.patch.object(service, "_python", return_value=str(self.runner / "python3")))
        self.stack.enter_context(mock.patch.object(service, "_run", side_effect=self.manager))
        self.stack.enter_context(mock.patch.object(service.time, "monotonic", side_effect=lambda: self.manager.clock))
        self.stack.enter_context(mock.patch.object(service.time, "sleep", side_effect=self.manager.sleep))
        self.stack.enter_context(mock.patch.object(service, "START_TIMEOUT", 1.0))
        # This fixture exercises manager transactions, not workspace setup.
        # Dedicated integration cases exercise the real account-binding guard.
        self.binding_guard = self.stack.enter_context(mock.patch.object(service, "_desk_binding_guard"))

    def make_toolkit(self, name):
        folder = self.root / name
        folder.mkdir(mode=0o700)
        content = {}
        for member in ("oneclick.py", "gateway.py", "install.sh", "bootstrap.sh"):
            raw = ("# offline fixture for " + name + "\n").encode()
            (folder / member).write_bytes(raw)
            (folder / member).chmod(0o600)
            content[member] = raw
        (folder / "SHA256SUMS").write_text("".join(hashlib.sha256(raw).hexdigest() + "  " + name + "\n" for name, raw in content.items()))
        return folder

    def install(self, role="audit", toolkit=None):
        return service.install(self.state, toolkit or self.toolkit, role)

    def record(self, role="audit"):
        return json.loads((self.state / "services" / role / "service.json").read_text())

    def unit(self):
        return next(self.units.glob("*.service"))


class LifecycleTests(Fixture):
    def test_install_process_verification_and_safe_unit(self):
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "secret-provider-key", "NODE_OPTIONS": "secret-node-option"}):
            result = self.install()
        self.assertEqual(result["status"], "running")
        self.assertTrue(result["enabled"])
        self.assertTrue(result["active"])
        self.assertTrue(result["runtime_verified"])
        self.assertEqual(result["process_id"], 2345)
        self.assertEqual(result["startup"], "user_login")
        self.assertFalse(result["application_ready_verified"])
        self.assertFalse(result["automatic_request_replay"])
        text = self.unit().read_text()
        self.assertIn("Type=exec\n", text)
        self.assertIn("Restart=on-failure\nRestartSec=5\n", text)
        self.assertIn("StartLimitBurst=3\n", text)
        self.assertIn("KillMode=control-group\n", text)
        self.assertIn("StandardOutput=null\nStandardError=null", text)
        self.assertIn('"' + str(self.runner / "env") + '" "-i"', text)
        self.assertIn('"audit"', text)
        self.assertIn('"serve" "--no-prompt"', text)
        self.assertNotIn("secret-provider-key", text)
        self.assertNotIn("secret-node-option", text)
        self.assertEqual(stat.S_IMODE(self.unit().stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE((self.state / "services").stat().st_mode), 0o700)
        self.assertGreaterEqual(self.manager.clock, service.STABLE_SECONDS)

    def test_paths_do_not_expand_systemd_specifiers_environment_or_quotes(self):
        self.install()
        text = self.unit().read_text()
        self.assertIn("%%h", text)
        self.assertIn("%%u", text)
        self.assertIn("$$HOME", text)
        self.assertIn("$$TOKEN", text)
        self.assertIn('\\"quote\\"', text)
        self.assertIn("WorkingDirectory=/\n", text)

    def test_repeat_install_does_not_restart_running_task(self):
        self.install()
        before = self.unit().read_bytes()
        self.manager.calls.clear()
        result = self.install()
        self.assertEqual(result["status"], "running")
        self.assertEqual(self.unit().read_bytes(), before)
        self.assertFalse(any(any(operation in call for operation in ("daemon-reload", "enable", "start", "restart", "stop")) for call in self.manager.calls))

    def test_stop_preserves_enablement_and_start_resumes(self):
        self.install()
        stopped = service.stop(self.state, "audit")
        self.assertEqual(stopped["status"], "stopped")
        self.assertFalse(stopped["active"])
        self.assertTrue(stopped["enabled"])
        self.assertEqual(service.status(self.state, "audit")["status"], "stopped")
        started = service.start(self.state, "audit")
        self.assertEqual(started["status"], "running")
        self.assertTrue(started["enabled"])

    def test_disable_stops_and_manual_start_keeps_disabled_boot(self):
        self.install()
        disabled = service.disable(self.state, "audit")
        self.assertEqual(disabled["status"], "disabled")
        self.assertFalse(disabled["active"])
        self.assertFalse(disabled["enabled"])
        started = service.start(self.state, "audit")
        self.assertTrue(started["active"])
        self.assertFalse(started["enabled"])
        self.assertEqual(service.status(self.state, "audit")["status"], "running")

    def test_status_reflects_unexpected_runtime_stop_and_preserves_data(self):
        self.install()
        sentinel = self.state / "private-project.data"
        sentinel.write_text("keep")
        self.manager.active.clear()
        result = service.status(self.state, "audit")
        self.assertEqual(result["status"], "action_required")
        self.assertEqual(result["reason"], "service_runtime_differs")
        self.assertFalse(result["active"])
        self.assertTrue(result["enabled"])
        self.assertEqual(sentinel.read_text(), "keep")

    def test_missing_state_status_and_controls_do_not_create_directories(self):
        target = self.root / "not installed"
        for operation in (service.status, service.start, service.stop, service.disable):
            self.assertEqual(operation(target, "desk")["status"], "not_installed")
            self.assertFalse(target.exists())

    def test_existing_empty_state_status_does_not_write(self):
        self.assertEqual(service.status(self.state, "audit")["status"], "not_installed")
        self.assertEqual(list(self.state.iterdir()), [])

    def test_role_and_state_have_distinct_names(self):
        audit = self.install()
        desk = self.install("desk")
        self.assertNotEqual(audit["service_name"], desk["service_name"])
        self.assertIn('"desk"', (self.units / desk["service_name"]).read_text())
        self.assertIn('"start" "--no-prompt"', (self.units / desk["service_name"]).read_text())
        service.stop(self.state, "audit")
        self.assertTrue(service.status(self.state, "desk")["active"])

    def test_linger_detected_without_mutation(self):
        self.manager.linger = "yes"
        result = self.install()
        self.assertEqual(result["startup"], "user_manager_boot")
        self.assertFalse(any("enable-linger" in call for call in self.manager.calls))
        self.manager.linger = None
        self.assertEqual(service.status(self.state, "audit")["startup"], "unknown")

    def test_system_scope_reports_boot_and_uses_multi_user_target(self):
        self.backend = "systemd-system"
        result = self.install()
        self.assertEqual(result["startup"], "system_boot")
        self.assertIn("WantedBy=multi-user.target", self.unit().read_text())
        self.assertFalse(any("--user" in call for call in self.manager.calls))

    def test_upgrade_restarts_only_owned_service(self):
        self.install()
        newer = self.make_toolkit("newer release")
        self.manager.calls.clear()
        result = self.install(toolkit=newer)
        self.assertTrue(result["active"])
        self.assertEqual(self.record()["active"]["toolkit_directory"], str(newer))
        self.assertIn(str(newer / "oneclick.py"), self.unit().read_text())
        self.assertTrue(any("restart" in call for call in self.manager.calls))
        self.assertTrue(all(call[-1] == result["service_name"] for call in self.manager.calls if "restart" in call))

    def test_stop_works_when_owned_unit_file_removed(self):
        self.install()
        self.unit().unlink()
        self.manager.calls.clear()
        result = service.stop(self.state, "audit")
        self.assertFalse(result["active"])
        self.assertEqual(result["status"], "stopped")
        self.assertFalse(any("daemon-reload" in call for call in self.manager.calls))

    def test_upgrade_of_inactive_generation_still_restarts(self):
        self.install()
        service.stop(self.state, "audit")
        newer = self.make_toolkit("inactive generation upgrade")
        self.manager.calls.clear()
        self.assertEqual(self.install(toolkit=newer)["status"], "running")
        self.assertTrue(any("restart" in call for call in self.manager.calls))
        self.assertFalse(any("start" in call for call in self.manager.calls))

    def test_upgrade_during_old_activation_does_not_relabel_live_generation(self):
        self.install()
        before = self.unit().read_bytes()
        original = self.record()
        newer = self.make_toolkit("transition upgrade")
        self.manager.startup_states = [("activating", "start", 2345)]
        self.manager.calls.clear()
        result = self.install(toolkit=newer)
        self.assertEqual(result["status"], "action_required")
        self.assertEqual(result["reason"], "service_transition_in_progress")
        self.assertEqual(self.unit().read_bytes(), before)
        self.assertEqual(self.record(), original)
        self.assertFalse(any("daemon-reload" in call or "start" in call or "restart" in call for call in self.manager.calls))


class RecoveryTests(Fixture):
    def test_missing_manager_saves_pending_receipt_only_then_can_resume(self):
        self.manager.available = False
        result = self.install()
        self.assertEqual(result["reason"], "systemd_user_manager_unavailable")
        self.assertEqual(result["status"], "action_required")
        self.assertFalse(result["active"])
        self.assertFalse(result["runtime_verified"])
        self.assertIsNone(self.record()["active"])
        self.assertFalse(self.units.exists())
        self.assertIn("--no-prompt", result["foreground_command"])
        self.manager.available = True
        self.assertEqual(self.install()["status"], "running")

    def test_first_start_failure_is_stopped_disabled_and_retryable(self):
        self.manager.fail_once = "start"
        result = self.install()
        self.assertEqual(result["reason"], "service_activation_failed")
        self.assertFalse(result["enabled"])
        self.assertFalse(result["active"])
        self.assertIsNone(self.record()["active"])
        self.assertIsNotNone(self.record()["pending"])
        self.assertNotIn("private-output", json.dumps(result))
        self.assertEqual(self.install()["status"], "running")

    def test_command_success_without_running_process_is_not_success(self):
        self.manager.no_process = True
        result = self.install()
        self.assertEqual(result["status"], "action_required")
        self.assertFalse(result["active"])
        self.assertFalse(result["enabled"])

    def test_active_flag_without_main_pid_is_not_a_running_process(self):
        self.manager.active_without_pid = True
        result = self.install()
        self.assertEqual(result["status"], "action_required")
        self.assertFalse(result["active"])
        self.assertGreaterEqual(self.manager.clock, service.START_TIMEOUT)

    def test_waits_through_startup_until_running_pid_stable(self):
        self.manager.startup_states = [("activating", "start", 0), ("active", "running", 4567),
                                       ("active", "running", 2345)]
        result = self.install()
        self.assertEqual(result["status"], "running")
        self.assertGreaterEqual(self.manager.clock, 1.0)

    def test_upgrade_failure_restores_previous_program_and_state(self):
        old = self.install()
        original = self.unit().read_bytes()
        self.manager.fail_once = "restart"
        new = self.make_toolkit("broken upgrade")
        result = self.install(toolkit=new)
        self.assertEqual(result["status"], "action_required")
        self.assertTrue(result["previous_service_restored"])
        self.assertTrue(result["active"])
        self.assertEqual(self.unit().read_bytes(), original)
        self.assertEqual(self.record()["active"]["toolkit_directory"], str(self.toolkit))
        self.assertEqual(result["service_name"], old["service_name"])

    def test_pending_configuration_cannot_be_silently_retargeted(self):
        self.manager.no_process = True
        self.install()
        new = self.make_toolkit("changed pending target")
        with self.assertRaises(ServiceError):
            self.install(toolkit=new)

    def test_start_will_not_activate_incomplete_configuration(self):
        self.manager.no_process = True
        self.install()
        self.manager.no_process = False
        self.manager.calls.clear()
        result = service.start(self.state, "audit")
        self.assertEqual(result["reason"], "service_configuration_incomplete")
        self.assertFalse(any("start" in call for call in self.manager.calls))

    def test_stop_failure_is_reported_without_claiming_success(self):
        self.install()
        self.manager.fail_once = "stop"
        result = service.stop(self.state, "audit")
        self.assertEqual(result["status"], "action_required")
        self.assertEqual(result["reason"], "service_stop_unverified")
        self.assertTrue(result["active"])
        self.assertTrue(self.record()["desired_running"])

    def test_disable_failure_is_reported_with_actual_runtime(self):
        self.install()
        self.manager.fail_once = "disable"
        result = service.disable(self.state, "audit")
        self.assertEqual(result["status"], "action_required")
        self.assertTrue(result["enabled"])
        self.assertFalse(result["active"])


ServiceError = service.ServiceError


class OwnershipTests(Fixture):
    def test_foreign_unit_file_not_overwritten_even_with_generated_content(self):
        plan = service._plan(self.state, self.toolkit, "audit")
        self.units.mkdir(mode=0o700)
        target = self.units / service._name(plan)
        original = service._file_content(plan)
        target.write_bytes(original)
        with self.assertRaises(ServiceError):
            self.install()
        self.assertEqual(target.read_bytes(), original)

    def test_foreign_loaded_service_is_never_taken_over(self):
        self.manager.foreign = "/other-owner/red-magic.service"
        with self.assertRaises(ServiceError):
            self.install()
        self.assertFalse(any("stop" in call or "start" in call for call in self.manager.calls))
        self.assertFalse(self.units.exists())

    def test_drop_in_refuses_control(self):
        self.install()
        self.manager.drop_in = True
        self.manager.calls.clear()
        with self.assertRaises(ServiceError):
            service.stop(self.state, "audit")
        self.assertFalse(any("stop" in call for call in self.manager.calls))

    def test_edited_unit_is_not_replaced_or_stopped(self):
        self.install()
        self.unit().write_text("[Service]\nExecStart=/other/program\n")
        for operation in (lambda: self.install(), lambda: service.status(self.state, "audit"),
                          lambda: service.stop(self.state, "audit")):
            with self.assertRaises(ServiceError):
                operation()

    def test_symlink_unit_refused(self):
        self.install()
        unit = self.unit()
        unit.unlink()
        target = self.root / "outside"
        target.write_text("not ours")
        unit.symlink_to(target)
        with self.assertRaises(SetupError):
            service.disable(self.state, "audit")
        self.assertEqual(target.read_text(), "not ours")

    def test_hardlinked_unit_refused(self):
        self.install()
        os.link(self.unit(), self.root / "external-link")
        with self.assertRaises(ServiceError):
            service.status(self.state, "audit")

    def test_group_writable_unit_refused(self):
        self.install()
        self.unit().chmod(0o660)
        with self.assertRaises(ServiceError):
            service.stop(self.state, "audit")

    def test_relocated_or_tampered_receipt_refused(self):
        self.install()
        record = self.record()
        record["active"]["state_dir"] = str(self.root / "other state")
        write_json(self.state / "services/audit/service.json", record)
        with self.assertRaises(ServiceError):
            service.status(self.state, "audit")

    def test_source_hash_failure_prevents_install_and_explicit_start(self):
        self.install()
        service.stop(self.state, "audit")
        (self.toolkit / "oneclick.py").write_text("# modified after manifest\n")
        with self.assertRaises(ServiceError):
            service.start(self.state, "audit")
        with self.assertRaises(ServiceError):
            self.install()
        self.assertFalse(self.manager.active)

    def test_stop_can_work_with_removed_program_but_start_cannot(self):
        self.install()
        (self.toolkit / "oneclick.py").unlink()
        self.assertEqual(service.stop(self.state, "audit")["status"], "stopped")
        with self.assertRaises(ServiceError):
            service.start(self.state, "audit")

    def test_insecure_state_and_missing_state_are_not_created_for_install(self):
        absent = self.root / "missing"
        with self.assertRaises(ServiceError):
            service.install(absent, self.toolkit, "audit")
        self.assertFalse(absent.exists())
        self.state.chmod(0o755)
        with self.assertRaises(ServiceError):
            self.install()

    def test_path_control_characters_cannot_inject_unit_directives(self):
        with self.assertRaises(ServiceError):
            service._safe_text("/tmp/path\nExecStart=/malicious")
        with self.assertRaises(ServiceError):
            service._safe_text("/tmp/path\r")


class PlatformAndProcessTests(unittest.TestCase):
    def test_unsupported_host_and_root_desk_rejected(self):
        with mock.patch.object(service.platform, "system", return_value="Windows"):
            with self.assertRaises(ServiceError):
                service._host("audit")
        with mock.patch.object(service.platform, "system", return_value="Linux"), mock.patch.object(service.os, "geteuid", return_value=0):
            self.assertEqual(service._host("audit"), ("systemd-system", 0))
            with self.assertRaises(ServiceError):
                service._host("desk")
        with self.assertRaises(ServiceError):
            service.status("/tmp/missing", "unknown")

    def test_process_manager_environment_does_not_include_credentials(self):
        captured = {}
        def run(argv, **kwargs):
            captured.update(kwargs)
            kwargs["stdout"].write(b"safe\n")
            return mock.Mock(returncode=0)
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "secret", "HTTPS_PROXY": "private-proxy", "PYTHONPATH": "inject", "NODE_OPTIONS": "inject", "XDG_RUNTIME_DIR": "/run/user/1000"}), mock.patch.object(service.subprocess, "run", side_effect=run):
            result = service._run(["/usr/bin/systemctl", "show"])
        self.assertEqual(result, (0, "safe\n"))
        self.assertNotIn("ANTHROPIC_API_KEY", captured["env"])
        self.assertNotIn("HTTPS_PROXY", captured["env"])
        self.assertNotIn("PYTHONPATH", captured["env"])
        self.assertNotIn("NODE_OPTIONS", captured["env"])
        self.assertEqual(captured["env"]["XDG_RUNTIME_DIR"], "/run/user/1000")
        self.assertEqual(captured["stdin"], service.subprocess.DEVNULL)
        self.assertEqual(captured["timeout"], 15)

    def test_oversized_or_failed_manager_output_is_sanitized(self):
        def oversized(argv, **kwargs):
            kwargs["stdout"].write(b"x" * (service.MAX_FILE + 1))
            return mock.Mock(returncode=0)
        with mock.patch.object(service.subprocess, "run", side_effect=oversized):
            self.assertEqual(service._run(["/usr/bin/systemctl"]), (125, ""))
        with mock.patch.object(service.subprocess, "run", side_effect=OSError("sensitive detail")):
            self.assertEqual(service._run(["/usr/bin/systemctl"]), (125, ""))


if __name__ == "__main__":
    unittest.main()
