"""Dependency prompts never execute actual package installation in these tests."""
from __future__ import annotations

import contextlib
import io
import os
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

from provisioning import user_dependencies as dependencies
from provisioning.common import ActionRequired, InputCancelled, SetupError


class DependencyTests(unittest.TestCase):
    def setUp(self):
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(mock.patch.object(dependencies.os, "geteuid", return_value=1000))
        self.system = self.stack.enter_context(mock.patch.object(dependencies.platform, "system", return_value="Linux"))
        self.release = self.stack.enter_context(mock.patch.object(dependencies.platform, "freedesktop_os_release", return_value={"ID": "debian"}))
        self.stdin = self.stack.enter_context(mock.patch.object(dependencies.sys.stdin, "isatty", return_value=True))
        self.output = io.StringIO()
        self.output.isatty = lambda: True
        self.stack.enter_context(contextlib.redirect_stdout(self.output))
        self.find = self.stack.enter_context(mock.patch.object(dependencies, "_find_tool", side_effect=[None, "/usr/bin/tool"]))
        self.binary = self.stack.enter_context(mock.patch.object(dependencies, "_executable", side_effect=lambda value, **kwargs: value))
        self.run = self.stack.enter_context(mock.patch.object(dependencies.subprocess, "run", return_value=SimpleNamespace(returncode=0)))

    def test_available_tool_returns_without_installation_or_terminal(self):
        self.find.side_effect = None
        self.find.return_value = "/usr/bin/gpg"
        self.stdin.return_value = False
        self.assertEqual(dependencies.ensure_tool("gpg", no_prompt=True), "/usr/bin/gpg")
        self.run.assert_not_called()
        self.release.assert_not_called()

    def test_linux_install_uses_fixed_package_and_inherited_password_terminal(self):
        self.assertEqual(dependencies.ensure_tool("gpg"), "/usr/bin/tool")
        self.assertEqual(self.run.call_args_list, [
            mock.call(["/usr/bin/sudo", "--", "/usr/bin/apt-get", "update"], check=False, shell=False),
            mock.call(["/usr/bin/sudo", "--", "/usr/bin/apt-get", "install", "-y", "--", "gnupg"], check=False, shell=False)])
        self.assertTrue(all(not ({"input", "stdin", "env", "stdout", "stderr", "capture_output"} & set(call.kwargs))
                            for call in self.run.call_args_list))

    def test_ubuntu_tmux_package_is_fixed(self):
        self.release.return_value = {"ID": "ubuntu"}
        dependencies.ensure_tool("tmux")
        self.assertEqual(self.run.call_args.args[0][-1], "tmux")

    def test_no_prompt_never_installs(self):
        with self.assertRaisesRegex(ActionRequired, "非交互"):
            dependencies.ensure_tool("tmux", no_prompt=True)
        self.run.assert_not_called()

    def test_missing_input_terminal_never_installs(self):
        self.stdin.return_value = False
        with self.assertRaises(ActionRequired):
            dependencies.ensure_tool("gpg")
        self.run.assert_not_called()

    def test_redirected_output_never_installs(self):
        self.output.isatty = lambda: False
        with self.assertRaises(ActionRequired):
            dependencies.ensure_tool("gpg")
        self.run.assert_not_called()

    def test_root_is_refused_even_if_a_tool_might_exist(self):
        with mock.patch.object(dependencies.os, "geteuid", return_value=0):
            with self.assertRaisesRegex(ActionRequired, "普通用户"):
                dependencies.ensure_tool("gpg")
        self.find.assert_not_called()
        self.run.assert_not_called()

    def test_unsupported_system_never_runs_package_manager(self):
        self.system.return_value = "Windows"
        with self.assertRaises(ActionRequired):
            dependencies.ensure_tool("gpg")
        self.find.assert_not_called()
        self.run.assert_not_called()

    def test_unsupported_package_never_reaches_package_manager(self):
        for name in ("curl", "gpg;false", "--help", ["gpg"], None):
            with self.subTest(name=name), self.assertRaises(SetupError):
                dependencies.ensure_tool(name)
        self.run.assert_not_called()

    def test_non_debian_distro_requires_manual_installation(self):
        self.release.return_value = {"ID": "fedora"}
        with self.assertRaisesRegex(ActionRequired, "Ubuntu/Debian"):
            dependencies.ensure_tool("gpg")
        self.run.assert_not_called()

    def test_unreadable_distro_does_not_guess(self):
        self.release.side_effect = OSError()
        with self.assertRaises(ActionRequired):
            dependencies.ensure_tool("gpg")
        self.run.assert_not_called()

    def test_missing_or_untrusted_system_package_manager_stops(self):
        self.binary.side_effect = lambda value, **kwargs: None if value.endswith("sudo") else value
        with self.assertRaisesRegex(ActionRequired, "sudo/apt-get"):
            dependencies.ensure_tool("gpg")
        self.run.assert_not_called()

    def test_failed_update_does_not_attempt_install(self):
        self.run.return_value.returncode = 100
        with self.assertRaisesRegex(ActionRequired, "100"):
            dependencies.ensure_tool("gpg")
        self.assertEqual(self.run.call_count, 1)

    def test_failed_install_does_not_claim_tool_is_ready(self):
        self.run.side_effect = [SimpleNamespace(returncode=0), SimpleNamespace(returncode=1)]
        with self.assertRaisesRegex(ActionRequired, "退出码 1"):
            dependencies.ensure_tool("gpg")
        self.assertEqual(self.find.call_count, 1)

    def test_keyboard_interrupt_is_cancelled(self):
        self.run.side_effect = KeyboardInterrupt()
        with self.assertRaises(InputCancelled):
            dependencies.ensure_tool("tmux")
        self.assertEqual(self.run.call_count, 1)

    def test_package_manager_signal_exit_is_cancelled(self):
        for code in (130, -2, 143, -15):
            with self.subTest(code=code):
                self.find.side_effect = [None]
                self.run.return_value.returncode = code
                with self.assertRaises(InputCancelled):
                    dependencies.ensure_tool("gpg")

    def test_process_start_error_is_actionable(self):
        self.run.side_effect = OSError("not echoed")
        with self.assertRaisesRegex(ActionRequired, "无法启动"):
            dependencies.ensure_tool("gpg")

    def test_successful_package_exit_without_tool_is_not_success(self):
        self.find.side_effect = [None, None]
        with self.assertRaisesRegex(ActionRequired, "仍未找到"):
            dependencies.ensure_tool("gpg")

    def test_existing_homebrew_installs_only_gnupg_without_sudo(self):
        self.system.return_value = "Darwin"
        dependencies.ensure_tool("gpg")
        self.run.assert_called_once_with(["/opt/homebrew/bin/brew", "install", "gnupg"], check=False, shell=False)
        self.release.assert_not_called()

    def test_intel_homebrew_path_is_supported(self):
        self.system.return_value = "Darwin"
        self.binary.side_effect = lambda value, **kwargs: value if value.startswith("/usr/local/") else None
        dependencies.ensure_tool("gpg")
        self.run.assert_called_once_with(["/usr/local/bin/brew", "install", "gnupg"], check=False, shell=False)

    def test_no_homebrew_gives_official_guide_without_downloading(self):
        self.system.return_value = "Darwin"
        self.binary.return_value = None
        self.binary.side_effect = None
        with self.assertRaisesRegex(ActionRequired, "https://brew.sh/"):
            dependencies.ensure_tool("gpg")
        self.run.assert_not_called()

    def test_homebrew_symlink_cannot_escape_standard_prefixes(self):
        self.system.return_value = "Darwin"
        self.binary.side_effect = lambda value, **kwargs: "/tmp/unknown-brew"
        with self.assertRaises(ActionRequired):
            dependencies.ensure_tool("gpg")
        self.run.assert_not_called()

    def test_macos_tmux_requires_linux_host(self):
        self.system.return_value = "Darwin"
        with self.assertRaisesRegex(ActionRequired, "Linux"):
            dependencies.ensure_tool("tmux")
        self.run.assert_not_called()


class ExecutableDiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.tool = self.root / "gpg"
        self.tool.write_text("#!/bin/sh\nexit 99\n")
        self.tool.chmod(0o700)

    def test_existing_real_file_discovery_does_not_execute_it(self):
        with mock.patch.dict(os.environ, {"PATH": str(self.root)}), \
             mock.patch.object(dependencies.subprocess, "run") as run:
            self.assertEqual(dependencies._find_tool("gpg", "Linux"), str(self.tool))
        run.assert_not_called()

    def test_other_writable_tool_is_refused(self):
        self.tool.chmod(0o777)
        with mock.patch.dict(os.environ, {"PATH": str(self.root)}), self.assertRaises(ActionRequired):
            dependencies._find_tool("gpg", "Linux")

    def test_non_executable_directory_and_relative_path_are_not_tools(self):
        self.tool.chmod(0o600)
        self.assertIsNone(dependencies._executable(str(self.tool)))
        self.assertIsNone(dependencies._executable(str(self.root)))
        self.assertIsNone(dependencies._executable("relative/gpg"))

    def test_normal_tool_symlink_resolves_to_absolute_file(self):
        link = self.root / "link"
        link.symlink_to(self.tool)
        self.assertEqual(dependencies._executable(str(link)), str(self.tool))

    def test_fixed_homebrew_tool_activates_only_process_path(self):
        def available(value, **kwargs):
            return "/opt/homebrew/Cellar/gnupg/1/bin/gpg" if value == "/opt/homebrew/bin/gpg" else None
        with mock.patch.dict(os.environ, {"PATH": "/usr/bin:/bin"}), \
             mock.patch.object(dependencies.shutil, "which", return_value=None), \
             mock.patch.object(dependencies, "_executable", side_effect=available):
            self.assertEqual(dependencies._find_tool("gpg", "Darwin"), "/opt/homebrew/Cellar/gnupg/1/bin/gpg")
            self.assertEqual(os.environ["PATH"], "/opt/homebrew/bin:/usr/bin:/bin")


if __name__ == "__main__":
    unittest.main()
