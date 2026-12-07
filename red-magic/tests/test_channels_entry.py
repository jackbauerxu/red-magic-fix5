"""Channels is an explicit ordinary-user action, separate from gateway setup."""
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
from provisioning import channels, personal_client
from provisioning.common import InputCancelled


ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location("red_magic_channels_shell_fixture", ROOT / "tests/test_oneclick_launcher.py")
_launcher = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_launcher)


class ChannelsLauncherTests(unittest.TestCase):
    setUp = _launcher.LauncherTests.setUp
    tearDown = _launcher.LauncherTests.tearDown
    build = _launcher.LauncherTests.build
    run_script = _launcher.LauncherTests.run_script
    fake_runtime = _launcher.LauncherTests.fake_runtime

    def test_channels_help_needs_neither_payload_nor_dependencies(self):
        self.build()
        self.output.write_bytes(self.output.read_bytes().split(b"\n__CGK_PAYLOAD__\n")[0] + b"\n")
        (self.source / "oneclick.py").unlink()
        for script in (self.output, self.source / "bootstrap.sh", self.source / "install.sh"):
            for system in ("Darwin", "Linux"):
                with self.subTest(script=script.name, system=system):
                    result = self.run_script(script, "--channels", "--help", env=self.fake_runtime(system))
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("--channels", result.stdout)
                    self.assertFalse(self.log.exists())
                    self.assertFalse(self.allocated.exists())
                    self.assertNotIn("UNEXPECTED_DEPENDENCY_CALL", result.stderr)

    def test_channels_preserves_user_arguments_and_runtime_exit_code(self):
        self.build()
        arguments = ["--action", "status", "--state-dir", "/private state", "$(false)", "中文", ""]
        for script in (self.output, self.source / "bootstrap.sh", self.source / "install.sh"):
            for system in ("Darwin", "Linux"):
                with self.subTest(script=script.name, system=system):
                    result = self.run_script(script, "--channels", *arguments,
                                             env=dict(self.fake_runtime(system), CGK_TEST_EXIT="17"))
                    self.assertEqual(result.returncode, 17, result.stderr)
                    record = json.loads(self.log.read_text())
                    self.assertEqual(record["args"], ["channels", *arguments])
                    self.assertNotEqual(record["uid"], 0)
                    if script == self.output:
                        self.assertFalse(Path(record["root"]).parent.exists())

    def test_source_alias_selects_channels_only(self):
        for name in ("channels", "--channels"):
            with self.subTest(name=name):
                result = self.run_script(self.source / "install.sh", name, "--action", "status", env=self.fake_runtime("Linux"))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(self.log.read_text())["args"], ["channels", "--action", "status"])

    def test_combining_channels_with_another_role_is_rejected(self):
        self.build()
        for first, second in (("--channels", "--server"), ("--personal", "--channels"),
                              ("--channels", "--channels"), ("--cleanup", "--channels")):
            with self.subTest(first=first, second=second):
                result = self.run_script(self.output, first, second, env=self.fake_runtime("Linux"))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("只能", result.stderr)
                self.assertFalse(self.log.exists())


class ChannelsMenuTests(unittest.TestCase):
    def setUp(self):
        previous = os.umask(0o077)
        os.umask(previous)
        self.addCleanup(os.umask, previous)
        for stream in ("stdout", "stderr"):
            manager = getattr(contextlib, "redirect_" + stream)(io.StringIO())
            manager.__enter__()
            self.addCleanup(manager.__exit__, None, None, None)

    def test_public_and_personal_menu_route_to_channels_without_gateway_inputs(self):
        for entry, choices in ((easy.install_new, ["s", "6"]), (easy.personal_settings, ["6"])):
            with self.subTest(choices=choices), mock.patch.object(easy.os, "geteuid", return_value=1000), \
                 mock.patch("builtins.input", side_effect=choices), \
                 mock.patch.object(personal_client, "read_installation", return_value={"status": "complete"}), \
                 mock.patch.object(easy, "connection_arguments") as connection, \
                 mock.patch.object(easy, "local_gateway_install") as gateway, \
                 mock.patch.object(oneclick, "main", return_value=0) as run:
                self.assertEqual(entry(), 0)
            run.assert_called_once_with(["channels", "--simple"])
            connection.assert_not_called()
            gateway.assert_not_called()

    def test_role_dispatch_and_cleanup_option_are_owned_by_channel_flow(self):
        with mock.patch.object(channels, "run", return_value=0) as run, \
             mock.patch.object(oneclick, "collect_credentials") as credentials:
            self.assertEqual(oneclick.main(["channels", "--action", "status", "--pre-use-cleanup", "skip"]), 0)
        self.assertEqual(run.call_args.args[0].action, "status")
        self.assertEqual(run.call_args.args[0].pre_use_cleanup, "skip")
        self.assertIs(run.call_args.args[1], oneclick)
        credentials.assert_not_called()

    def test_cancelling_channels_returns_without_fake_success(self):
        with mock.patch.object(channels, "run", side_effect=InputCancelled("已返回")):
            self.assertEqual(oneclick.main(["channels"]), 130)


if __name__ == "__main__":
    unittest.main()
