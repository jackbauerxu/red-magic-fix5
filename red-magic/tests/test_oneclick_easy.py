"""Simple installer interaction and convenience failures without deployment."""
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

import oneclick
import provisioning
import updates
from provisioning import easy_entry as real_entry
from provisioning.common import ActionRequired, Journal, json_object, read_private


class ModelChoiceTests(unittest.TestCase):
    def setUp(self):
        self.connection = {"url": "https://api.example.test", "key": "PRIVATE_SENTINEL", "model": None}
        self.models = ["provider/claude-small", "provider/claude-large"]
        self.output = io.StringIO()
        self.addCleanup(self.output.close)

    def choose(self, responses, *, tty=True, no_prompt=False):
        with mock.patch.object(oneclick.configure_client, "probe_models", return_value=self.models), \
             mock.patch.object(oneclick.sys.stdin, "isatty", return_value=tty), \
             mock.patch("builtins.input", side_effect=responses) as prompt, \
             contextlib.redirect_stdout(self.output):
            result = oneclick.choose_model(self.connection, no_prompt=no_prompt)
        return result, prompt

    def test_invalid_choice_retries_without_new_network_probe(self):
        with mock.patch.object(oneclick.configure_client, "probe_models", return_value=self.models) as probe, \
             mock.patch.object(oneclick.sys.stdin, "isatty", return_value=True), \
             mock.patch("builtins.input", side_effect=["9", "wrong-model", "2"]), \
             contextlib.redirect_stdout(self.output):
            self.assertEqual(oneclick.choose_model(self.connection), self.models[1])
        probe.assert_called_once_with(self.connection["url"], self.connection["key"])
        self.assertEqual(self.output.getvalue().count("没有这个选项"), 2)
        self.assertNotIn(self.connection["key"], self.output.getvalue())

    def test_full_authorized_model_name_is_accepted(self):
        result, _ = self.choose([self.models[1]])
        self.assertEqual(result, self.models[1])

    def test_blank_uses_visible_default(self):
        result, _ = self.choose([""])
        self.assertEqual(result, self.models[0])

    def test_huge_numeric_input_is_rejected_then_can_exit(self):
        with self.assertRaises(ActionRequired):
            self.choose(["1" * 5000, "q"])

    def test_eof_is_a_controlled_action_required(self):
        with self.assertRaises(ActionRequired):
            self.choose([EOFError()])

    def test_nonterminal_does_not_guess_among_multiple_models(self):
        with mock.patch("builtins.input") as prompt, \
             mock.patch.object(oneclick.configure_client, "probe_models", return_value=self.models), \
             mock.patch.object(oneclick.sys.stdin, "isatty", return_value=False), \
             self.assertRaises(ActionRequired):
            oneclick.choose_model(self.connection)
        prompt.assert_not_called()

    def test_automation_keeps_existing_first_model_behavior(self):
        result, prompt = self.choose([], tty=False, no_prompt=True)
        self.assertEqual(result, self.models[0])
        prompt.assert_not_called()


class EasyFixture(unittest.TestCase):
    def setUp(self):
        original_umask = os.umask(0o077)
        os.umask(original_umask)
        self.addCleanup(os.umask, original_umask)
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.state = self.root / "installer"
        self.profile = self.root / "profiles"
        self.toolkit = self.root / "persistent release"
        self.entry_path = str(self.root / "local bin/cgk")
        self.shortcut = SimpleNamespace(ensure_shortcut=mock.Mock(return_value={
            "status": "ready", "path": self.entry_path, "command": "cgk", "message": "入口已准备"}))
        patcher = mock.patch.object(provisioning, "easy_entry", self.shortcut, create=True)
        patcher.start()
        self.addCleanup(patcher.stop)
        self.plan = {"user": "alice", "url": "https://api.example.test", "model": "provider/claude-small",
                     "profile_state": str(self.profile), "privacy": "minimal", "network": False,
                     "proxy_group": "PROXY"}
        self.summary = {"user": "alice", "endpoint": self.plan["url"], "model": self.plan["model"],
                        "start_command": "'/private user/bin/ccg' --ccg-profile alice", "client_mode": "native",
                        "inference_tested": False, "toolkit_directory": str(self.toolkit)}

    def journal(self):
        journal = Journal(self.state, "native-client", "alice", self.plan)
        journal.data["toolkit_directory"] = str(self.toolkit)
        journal.complete(dict(self.summary))
        return journal

    def run_native(self, *, simple=True, configure_result=None):
        args = ["native-client", "--state-dir", str(self.state), "--skip-network"]
        if simple:
            args.append("--simple")
        connection = {"name": "alice", "url": self.plan["url"], "model": self.plan["model"], "key": "SECRET_KEY"}
        events = []

        def apply(journal, current, supplied):
            events.append("runtime_verified")
            result = dict(self.summary)
            journal.complete(result)
            return result

        def shortcut(*args, **kwargs):
            events.append("shortcut")
            return {"status": "ready", "path": self.entry_path, "command": "cgk", "message": "入口已准备"}

        def configure(*args, **kwargs):
            events.append("schedule")
            return configure_result or {"status": "enabled", "mode": "auto", "schedule": {
                "status": "enabled", "scheduler_active": True}}

        stdout, stderr = io.StringIO(), io.StringIO()
        self.shortcut.ensure_shortcut.side_effect = shortcut
        with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr), \
             mock.patch.object(oneclick.platform, "system", return_value="Linux"), \
             mock.patch.object(oneclick.os, "geteuid", return_value=self.root.stat().st_uid), \
             mock.patch.object(oneclick, "load_connection", return_value=connection), \
             mock.patch.object(oneclick, "choose_model", return_value=self.plan["model"]), \
             mock.patch.object(oneclick, "native_plan", return_value=self.plan), \
             mock.patch.object(oneclick, "persist_source", return_value=str(self.toolkit)), \
             mock.patch.object(oneclick, "apply_native_client", side_effect=apply), \
             mock.patch.object(updates, "configure", side_effect=configure):
            code = oneclick.main(args)
        return code, stdout.getvalue(), stderr.getvalue(), events


class SpecificManagementCommandTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.state = self.root / "custom ' $(touch SHELL_MARKER) installer"
        self.entry = self.root / "bin ' $(touch ENTRY_MARKER)" / "cgk"
        self.entry.parent.mkdir(mode=0o700)
        program = "import json, sys; print(json.dumps(sys.argv[1:]))"
        self.entry.write_text("#!/bin/sh\nexec " + shlex.join([sys.executable, "-c", program]) + ' "$@"\n')
        self.entry.chmod(0o700)
        self.result = {"console": {"status": "ready", "path": str(self.entry),
            "state_dir": str(self.state), "role": "native-client", "command": "$(touch COMMAND_MARKER)"}}

    def release(self):
        staging = self.root / "releases" / "staging"
        staging.mkdir(mode=0o700, parents=True)
        contents = {name: b"# fixture\n" for name in real_entry.REQUIRED}
        contents["easy.py"] = b"import json, sys\nprint(json.dumps(sys.argv[1:]))\n"
        for name, raw in contents.items():
            filename = staging / name
            filename.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            filename.write_bytes(raw)
            filename.chmod(0o600)
        manifest = "".join(hashlib.sha256(raw).hexdigest() + "  " + name + "\n"
                           for name, raw in sorted(contents.items()))
        digest = hashlib.sha256(manifest.encode()).hexdigest()[:16]
        (staging / "SHA256SUMS").write_text(manifest)
        (staging / "SHA256SUMS").chmod(0o600)
        target = staging.parent / ("4.5.2-" + digest)
        staging.rename(target)
        python = self.root / "owned python"
        python.write_text("#!/bin/sh\nexec " + shlex.quote(sys.executable) + ' "$@"\n')
        python.chmod(0o700)
        return target, python

    def test_quoted_command_reopens_exact_custom_installation_without_shell_expansion(self):
        command = oneclick._console_command(self.result)
        completed = subprocess.run(["/bin/sh", "-c", command], cwd=self.root,
                                   capture_output=True, text=True, timeout=10)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(json.loads(completed.stdout), ["--state-dir", str(self.state)])
        for marker in ("SHELL_MARKER", "ENTRY_MARKER", "COMMAND_MARKER"):
            self.assertFalse((self.root / marker).exists())

    def test_server_and_default_locations_are_always_explicit(self):
        for role, state in (("server", "/opt/claude-gateway.installer"),
                            ("native-client", "/home/alice/.config/claude-gateway-native-installer/alice")):
            with self.subTest(role=role), mock.patch.object(oneclick.os, "geteuid", return_value=1000):
                command = oneclick._console_command(self.result, role=role, state_dir=state)
                prefix = ["sudo", "--"] if role == "server" else []
                self.assertEqual(shlex.split(command), [*prefix, str(self.entry), "--state-dir", state])

    def test_root_server_entry_runs_without_a_sudo_dependency(self):
        with mock.patch.object(oneclick.os, "geteuid", return_value=0):
            command = oneclick._console_command(self.result, role="server", state_dir=str(self.state))
        self.assertEqual(shlex.split(command), [str(self.entry), "--state-dir", str(self.state)])
        completed = subprocess.run(["/bin/sh", "-c", command], cwd=self.root,
                                   capture_output=True, text=True, timeout=10)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(json.loads(completed.stdout), ["--state-dir", str(self.state)])

    def test_invalid_state_role_and_command_paths_never_generate_an_entry(self):
        for state in (None, "relative", "/tmp/../wrong", "/tmp/bad\npath", "/tmp/bad\u202epath"):
            with self.subTest(state=state):
                value = {"console": {**self.result["console"], "state_dir": state}}
                self.assertIsNone(oneclick._console_command(value))
        self.assertIsNone(oneclick._console_command(self.result, role="unknown"))
        for command in ("relative/cgk", "/tmp/bad\ncommand", "/tmp/../cgk"):
            value = {"console": {**self.result["console"], "path": command}}
            self.assertIsNone(oneclick._console_command(value))
        alias = self.root / "alias"
        alias.symlink_to(self.entry)
        value = {"console": {**self.result["console"], "path": str(alias)}}
        self.assertIsNone(oneclick._console_command(value))

    def test_no_shortcut_uses_verified_persistent_release_and_safe_python(self):
        toolkit, python = self.release()
        value = {"console": {"status": "action_required"}, "toolkit_directory": str(toolkit)}
        with mock.patch.object(real_entry.sys, "executable", str(python)):
            command = oneclick._console_command(value, role="native-client", state_dir=str(self.state))
            self.assertEqual(shlex.split(command), [str(python), "-E", "-s", str(toolkit / "easy.py"),
                                                  "--state-dir", str(self.state)])
            completed = subprocess.run(["/bin/sh", "-c", command], cwd=self.root,
                                       capture_output=True, text=True, timeout=10)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertEqual(json.loads(completed.stdout), ["--state-dir", str(self.state)])
        self.assertFalse((self.root / "SHELL_MARKER").exists())

    def test_fallback_rejects_temporary_tampered_and_unsafe_releases(self):
        toolkit, python = self.release()
        with mock.patch.object(real_entry.sys, "executable", str(python)):
            value = {"toolkit_directory": str(self.root)}
            self.assertIsNone(oneclick._console_command(value, role="native-client", state_dir=str(self.state)))
            value["toolkit_directory"] = str(toolkit)
            (toolkit / "easy.py").chmod(0o666)
            self.assertIsNone(oneclick._console_command(value, role="native-client", state_dir=str(self.state)))
            (toolkit / "easy.py").chmod(0o600)
            (toolkit / "easy.py").write_text("# changed\n")
            self.assertIsNone(oneclick._console_command(value, role="native-client", state_dir=str(self.state)))

    def test_legacy_failure_summary_uses_current_journal_target_and_hides_error_text(self):
        journal = Journal(self.state, "native-client", "alice", {"schema": 1})
        journal.data.update(status="action_required", current_stage="ccg 实际鉴权与模型检查",
            error_type="PRIVATE_SENTINEL", error="PRIVATE_SENTINEL",
            summary={"console": {"status": "ready", "path": str(self.entry)}})
        output = io.StringIO()
        with contextlib.redirect_stderr(output):
            oneclick.show_simple_failure(journal)
        lines = output.getvalue().splitlines()
        command = next(line.strip() for line in lines if "--state-dir" in line)
        self.assertEqual(shlex.split(command), [str(self.entry), "--state-dir", str(self.state)])
        self.assertIn("不代表已确认当前故障原因", output.getvalue())
        self.assertIn("模型授权", output.getvalue())
        self.assertNotIn("PRIVATE_SENTINEL", output.getvalue())


class ConsoleHookTests(EasyFixture):
    def test_shortcut_is_saved_without_changing_completion_state(self):
        journal = self.journal()
        result = oneclick.finalize_console(journal, dict(self.summary))
        self.shortcut.ensure_shortcut.assert_called_once_with(str(self.toolkit), role="native-client")
        self.assertEqual(result["console"]["status"], "ready")
        saved = json_object(read_private(journal.file))
        self.assertEqual(saved["status"], "complete")
        self.assertEqual(saved["summary"]["console"]["path"], self.entry_path)
        self.assertEqual(saved["summary"]["console"]["state_dir"], str(self.state))
        self.assertEqual(shlex.split(oneclick._console_command(result)),
                         [self.entry_path, "--state-dir", str(self.state)])

    def test_shortcut_failure_preserves_completed_runtime_without_raw_error(self):
        journal = self.journal()
        self.shortcut.ensure_shortcut.side_effect = OSError("SECRET_ERROR")
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            result = oneclick.finalize_console(journal, dict(self.summary))
        self.assertEqual(result["console"]["status"], "action_required")
        self.assertEqual(journal.data["status"], "complete")
        self.assertNotIn("SECRET_ERROR", output.getvalue() + journal.file.read_text())

    def test_shortcut_receipt_write_failure_is_convenience_warning(self):
        journal = self.journal()
        output = io.StringIO()
        with mock.patch.object(journal, "save", side_effect=OSError("SECRET_DISK_ERROR")), \
             contextlib.redirect_stdout(output):
            result = oneclick.finalize_console(journal, dict(self.summary))
        self.assertEqual(result["console"]["status"], "action_required")
        self.assertEqual(journal.data["status"], "complete")
        self.assertNotIn("SECRET_DISK_ERROR", output.getvalue())

    def test_invalid_ready_shortcut_cannot_be_displayed_as_available(self):
        journal = self.journal()
        self.shortcut.ensure_shortcut.return_value = {"status": "ready", "path": "relative/path"}
        with contextlib.redirect_stdout(io.StringIO()):
            result = oneclick.finalize_console(journal, dict(self.summary))
        self.assertEqual(result["console"]["status"], "action_required")
        self.assertIsNone(oneclick._console_command(result))


class SimpleOutputTests(EasyFixture):
    def test_all_install_roles_accept_opt_in_simple_mode(self):
        for role in ("server", "client", "native-client"):
            with self.subTest(role=role):
                self.assertFalse(oneclick.parser().parse_args([role]).simple)
                self.assertTrue(oneclick.parser().parse_args([role, "--simple"]).simple)

    def test_server_page_explains_connection_delivery_without_client_command(self):
        value = {**self.summary, "connection_file": "/private/alice.connection.json",
                 "connection_scope": "public_https", "key": "DO_NOT_DISPLAY",
                 "console": {"status": "ready", "path": self.entry_path, "command": "cgk", "state_dir": str(self.state)},
                 "updates": {"status": "disabled"}}
        value.pop("start_command")
        output = io.StringIO()
        with contextlib.redirect_stdout(output), mock.patch.object(oneclick.os, "geteuid", return_value=1000):
            oneclick.show_simple_summary("server", value)
        text = output.getvalue()
        self.assertIn("/private/alice.connection.json", text)
        self.assertIn("私下交给对应用户", text)
        self.assertIn(self.entry_path, text)
        self.assertNotIn("DO_NOT_DISPLAY", text)
        self.assertNotIn("start_command", text)
        self.assertNotIn('"updates":', text)
        self.assertIn("sudo --", text)
        self.assertIn("--state-dir", text)

    def test_native_page_shows_real_absolute_launch_and_management_paths(self):
        value = {**self.summary, "console": {"status": "ready", "path": self.entry_path, "command": "cgk", "state_dir": str(self.state)},
                 "updates": {"status": "enabled", "mode": "check", "schedule": {
                     "status": "enabled", "scheduler_active": True}}}
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            oneclick.show_simple_summary("native-client", value)
        self.assertIn(self.summary["start_command"], output.getvalue())
        self.assertIn(self.entry_path, output.getvalue())
        self.assertIn("只检查新版本", output.getvalue())
        self.assertIn("--state-dir", output.getvalue())

    def test_cage_page_puts_command_inside_workbench(self):
        value = {**self.summary, "start_command": "claude-gateway", "updates": {"status": "disabled"}}
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            oneclick.show_simple_summary("client", value)
        self.assertIn("Red Magic 独立工作台的终端", output.getvalue())
        self.assertIn("claude-gateway", output.getvalue())

    def test_inactive_schedule_is_not_claimed_enabled(self):
        value = {**self.summary, "updates": {"status": "enabled", "mode": "auto", "schedule": {
            "status": "enabled", "scheduler_active": False}}}
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            oneclick.show_simple_summary("native-client", value)
        self.assertIn("尚未核验启用", output.getvalue())
        self.assertNotIn("定期维护：已核验启用", output.getvalue())

    @unittest.skipIf(oneclick.os.geteuid() == 0, "native entry is ordinary-user only")
    def test_native_main_runs_convenience_before_schedule_and_suppresses_json(self):
        code, output, errors, events = self.run_native()
        self.assertEqual(code, 0, errors)
        self.assertEqual(events, ["runtime_verified", "shortcut", "schedule"])
        self.assertIn("Red Magic 本机开发环境接入已完成", output)
        self.assertNotIn('"client_mode":', output)
        self.assertNotIn("SECRET_KEY", output + errors)

    @unittest.skipIf(oneclick.os.geteuid() == 0, "native entry is ordinary-user only")
    def test_default_main_output_keeps_machine_readable_summary(self):
        code, output, errors, _ = self.run_native(simple=False)
        self.assertEqual(code, 0, errors)
        self.assertIn('"client_mode": "native"', output)
        self.assertIn('"console": {', output)

    @unittest.skipIf(oneclick.os.geteuid() == 0, "native entry is ordinary-user only")
    def test_schedule_failure_keeps_console_and_incomplete_status(self):
        code, output, errors, events = self.run_native(configure_result={
            "status": "action_required", "mode": "auto", "schedule": {
                "status": "action_required", "scheduler_active": False, "reason": "user_bus_missing"}})
        self.assertEqual(code, 10)
        self.assertEqual(events, ["runtime_verified", "shortcut", "schedule"])
        record = json_object(read_private(self.state / "installer.json"))
        self.assertEqual(record["status"], "action_required")
        self.assertEqual(record["summary"]["console"]["status"], "ready")
        self.assertEqual(record["summary"]["updates"]["mode"], "auto")
        self.assertIn(self.entry_path, errors)
        self.assertNotIn("Red Magic 本机开发环境接入已完成", output)


class PersistentEntryTests(unittest.TestCase):
    def test_start_command_is_executable_in_private_persistent_copy(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            source.mkdir(mode=0o700)
            files = ("oneclick.py", "gateway.py", "install.sh", "bootstrap.sh", "Start.command")
            for name in files:
                (source / name).write_text("# fixture only\n")
            manifest = "".join(hashlib.sha256((source / name).read_bytes()).hexdigest() + "  " + name + "\n" for name in files)
            (source / "SHA256SUMS").write_text(manifest)
            destination = root / "persistent"
            oneclick.persist_source("client", source=source, destination=destination)
            self.assertEqual((destination / "Start.command").stat().st_mode & 0o777, 0o700)
            self.assertEqual((destination / "oneclick.py").stat().st_mode & 0o777, 0o600)


if __name__ == "__main__":
    unittest.main()
