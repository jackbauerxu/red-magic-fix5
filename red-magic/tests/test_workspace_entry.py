"""Public workspace routes stay distinct from API gateway provisioning."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import unittest
from unittest import mock

import easy
import oneclick
from provisioning import acceptance, project_recovery, remote_workspace, user_dependencies

ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("red_magic_workspace_shell_fixture", ROOT / "tests/test_oneclick_launcher.py")
_launcher = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_launcher)


class WorkspaceEntryTests(unittest.TestCase):
    setUp = _launcher.LauncherTests.setUp
    tearDown = _launcher.LauncherTests.tearDown
    build = _launcher.LauncherTests.build
    run_script = _launcher.LauncherTests.run_script
    fake_runtime = _launcher.LauncherTests.fake_runtime

    def test_role_arguments_are_not_evaluated_by_any_shell_entry(self):
        self.build()
        for role in ("workspace", "workspace-host", "project-recovery", "acceptance"):
            for script in (self.output, self.source / "bootstrap.sh", self.source / "install.sh"):
                with self.subTest(role=role, script=script.name):
                    args = ["--action", "status", "--state-dir", "/private state", "$(false)", "中文", ""]
                    result = self.run_script(script, "--" + role, *args,
                                             env=dict(self.fake_runtime("Linux"), CGK_TEST_EXIT="17"))
                    self.assertEqual(result.returncode, 17, result.stderr)
                    self.assertEqual(json.loads(self.log.read_text())["args"], [role, *args])

    def test_help_for_new_roles_needs_no_payload_or_dependencies(self):
        self.build()
        self.output.write_bytes(self.output.read_bytes().split(b"\n__CGK_PAYLOAD__\n")[0] + b"\n")
        (self.source / "oneclick.py").unlink()
        for role in ("workspace", "workspace-host", "project-recovery", "acceptance"):
            for script in (self.output, self.source / "bootstrap.sh", self.source / "install.sh"):
                with self.subTest(role=role, script=script.name):
                    result = self.run_script(script, "--" + role, "--help", env=self.fake_runtime("Darwin"))
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn(role, result.stdout)
                    self.assertFalse(self.log.exists())
                    self.assertFalse(self.allocated.exists())

    def test_conflicting_roles_fail_before_execution(self):
        self.build()
        for role in ("workspace", "workspace-host", "project-recovery", "acceptance"):
            for first, second in (("--" + role, "--personal"), ("--personal", "--" + role)):
                result = self.run_script(self.output, first, second, env=self.fake_runtime())
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("只能", result.stderr)
                self.assertFalse(self.log.exists())

    def test_mac_host_preparation_refused_before_payload_or_dependencies(self):
        self.build()
        for script in (self.output, self.source / "bootstrap.sh", self.source / "install.sh"):
            with self.subTest(script=script.name):
                result = self.run_script(script, "--workspace-host", env=self.fake_runtime("Darwin"))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("工作区主机需要 Linux", result.stderr)
                self.assertFalse(self.log.exists())
                self.assertFalse(self.allocated.exists())


class SimplifiedMenuTests(unittest.TestCase):
    def test_remote_main_entry_never_collects_gateway_credentials(self):
        with mock.patch.object(easy.os, "geteuid", return_value=1000), \
             mock.patch("builtins.input", side_effect=["2"]), \
             mock.patch.object(oneclick, "main", return_value=10) as invoke, \
             mock.patch.object(easy, "connection_arguments") as gateway, \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(easy.install_new(), 10)
        invoke.assert_called_once_with(["workspace", "--simple"])
        gateway.assert_not_called()

    def test_existing_gateway_is_only_selected_in_admin_menu(self):
        with mock.patch.object(easy.os, "geteuid", return_value=1000), \
             mock.patch("builtins.input", side_effect=["a", "2"]), \
             mock.patch.object(oneclick, "main") as invoke, \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(easy.install_new(has_installations=True), "manage")
        invoke.assert_not_called()

    def test_prepare_workspace_is_explicit_and_never_root_gateway_setup(self):
        with mock.patch.object(easy.os, "geteuid", return_value=1000), \
             mock.patch.object(easy.platform, "system", return_value="Linux"), \
             mock.patch("builtins.input", side_effect=["a", "3"]), \
             mock.patch.object(oneclick, "main", return_value=10) as invoke, \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(easy.install_new(), 10)
        invoke.assert_called_once_with(["workspace-host", "--simple", "--action", "prepare"])

    def test_mac_admin_menu_explains_remote_host_without_offering_local_prepare(self):
        output = io.StringIO()
        with mock.patch.object(easy.platform, "system", return_value="Darwin"), \
             mock.patch("builtins.input", return_value="0"), \
             mock.patch.object(oneclick, "main") as invoke, \
             contextlib.redirect_stdout(output):
            self.assertEqual(easy.administrator_menu(), 0)
        invoke.assert_not_called()
        self.assertIn("Linux VPS", output.getvalue())
        self.assertNotIn("3. 在这台开发机", output.getvalue())

    def test_recovery_and_acceptance_are_explicit_settings_actions(self):
        for choices, expected in ((["s", "7", "3"], ["project-recovery", "--simple", "--action", "drill"]),
                                  (["s", "8", "5"], ["acceptance", "--simple", "--action", "status"])):
            with self.subTest(choices=choices), mock.patch.object(easy.os, "geteuid", return_value=1000), \
                 mock.patch("builtins.input", side_effect=choices), \
                 mock.patch("provisioning.personal_client.read_installation", return_value=None), \
                 mock.patch.object(oneclick, "main", return_value=0) as invoke, \
                 contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(easy.install_new(), 0)
            invoke.assert_called_once_with(expected)

    def test_remote_reconnect_is_explicitly_recorded_as_remote(self):
        with mock.patch("builtins.input", side_effect=["3", "2"]), \
             mock.patch.object(oneclick, "main", return_value=0) as invoke, \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(easy.acceptance_menu(), 0)
        invoke.assert_called_once_with(["acceptance", "--simple", "--action", "record-reconnect",
                                      "--reconnect-kind", "ssh-tmux"])


class DependencyDispatchTests(unittest.TestCase):
    def setUp(self):
        previous = os.umask(0o077)
        self.addCleanup(os.umask, previous)

    def test_read_only_new_actions_never_prepare_packages(self):
        for module, command in ((remote_workspace, ["workspace", "--action", "status"]),
                                (remote_workspace, ["workspace-host", "--action", "status"]),
                                (project_recovery, ["project-recovery", "--action", "list"]),
                                (acceptance, ["acceptance", "--action", "status"]),
                                (acceptance, ["acceptance", "--action", "begin"])):
            with self.subTest(command=command), mock.patch.object(module, "run", return_value=0), \
                 mock.patch.object(user_dependencies, "ensure_tool") as prepare:
                self.assertEqual(oneclick.main(command), 0)
                prepare.assert_not_called()

    def test_recovery_and_host_preparation_require_only_their_tools(self):
        for module, command, tools in (
                (remote_workspace, ["workspace-host", "--no-prompt"], ["tmux", "gpg"]),
                (project_recovery, ["project-recovery", "--action", "backup", "--no-prompt"], ["gpg"]),
                (project_recovery, ["project-recovery", "--action", "restore", "--no-prompt"], ["gpg"]),
                (acceptance, ["acceptance", "--action", "drill", "--no-prompt"], ["gpg"])):
            with self.subTest(command=command), mock.patch.object(module, "run", return_value=0), \
                 mock.patch.object(remote_workspace, "_normal_user"), \
                 mock.patch.object(user_dependencies, "ensure_tool", return_value="/usr/bin/tool") as prepare:
                self.assertEqual(oneclick.main(command), 0)
                self.assertEqual(prepare.call_args_list, [mock.call(tool, no_prompt=True) for tool in tools])


if __name__ == "__main__":
    unittest.main()
