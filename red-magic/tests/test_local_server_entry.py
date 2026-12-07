"""Exercise the local VM gateway entry without installing host or guest software."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
from pathlib import Path
import unittest
from unittest import mock

import easy


ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location(
    "red_magic_launcher_fixture", ROOT / "tests/test_oneclick_launcher.py")
_launcher = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_launcher)


class LocalServerLauncherTests(unittest.TestCase):
    # Reuse the real Bash/PTY fixture, without inheriting its unrelated tests.
    setUp = _launcher.LauncherTests.setUp
    tearDown = _launcher.LauncherTests.tearDown
    build = _launcher.LauncherTests.build
    run_script = _launcher.LauncherTests.run_script
    fake_runtime = _launcher.LauncherTests.fake_runtime

    def test_help_needs_neither_payload_nor_application(self):
        self.build()
        self.output.write_bytes(
            self.output.read_bytes().split(b"\n__CGK_PAYLOAD__\n")[0] + b"\n")
        (self.source / "oneclick.py").unlink()
        for script in (self.output, self.source / "bootstrap.sh"):
            with self.subTest(script=script.name):
                result = self.run_script(script, "--local-server", "--help", env=self.fake_runtime())
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("--local-server", result.stdout)
                self.assertFalse(self.log.exists())
                self.assertFalse(self.allocated.exists())
                self.assertNotIn("UNEXPECTED_DEPENDENCY_CALL", result.stderr)

    def test_local_server_arguments_and_status_survive_both_launchers(self):
        self.build()
        arguments = ["--proxy-file", "/a private/nodes.yaml", "$(false)", "中文", ""]
        for system in ("Linux", "Darwin"):
            for script in (self.output, self.source / "bootstrap.sh"):
                with self.subTest(system=system, script=script.name):
                    env = dict(self.fake_runtime(system), CGK_TEST_EXIT="10")
                    result = self.run_script(script, "--local-server", *arguments, env=env)
                    self.assertEqual(result.returncode, 10, result.stderr)
                    record = json.loads(self.log.read_text())
                    self.assertEqual(record["args"], ["local-server", *arguments])
                    self.assertNotEqual(record["uid"], 0)
                    if script == self.output:
                        self.assertFalse(Path(record["root"]).parent.exists())
                    self.assertNotIn("UNEXPECTED_DEPENDENCY_CALL", result.stderr)

    def test_second_role_cannot_replace_local_server(self):
        self.build()
        for first, second in (("--local-server", "--server"), ("--client", "--local-server"),
                              ("--local-server", "--native-client"),
                              ("--local-server", "--local-server")):
            with self.subTest(first=first, second=second):
                result = self.run_script(self.output, first, second, env=self.fake_runtime())
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("只能", result.stderr)
                self.assertFalse(self.log.exists())
                self.assertNotIn("UNEXPECTED_DEPENDENCY_CALL", result.stderr)

    def test_source_install_aliases_and_help(self):
        script = self.source / "install.sh"
        for alias in ("local-server", "--local-server"):
            with self.subTest(alias=alias):
                arguments = ["--domain", "api.example.test", "--proxy-file", "/private nodes.yaml"]
                result = self.run_script(script, alias, *arguments, env=self.fake_runtime())
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(self.log.read_text())["args"], ["local-server", *arguments])
                self.log.unlink()
                result = self.run_script(script, alias, "--help", env=self.fake_runtime())
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("--local-server", result.stdout)
                self.assertFalse(self.log.exists())
        result = self.run_script(script, "--help", env=self.fake_runtime())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("local-server", result.stdout)


class LocalServerMenuTests(unittest.TestCase):
    def test_new_vm_gateway_does_not_request_existing_connection(self):
        with mock.patch.object(easy.os, "geteuid", return_value=1000), \
             mock.patch.object(easy, "choose", side_effect=["a", "1", "1"]), \
             mock.patch.object(easy, "connection_arguments") as connection, \
             mock.patch.object(easy.oneclick, "main", return_value=10) as install, \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(easy.install_new(), 10)
        connection.assert_not_called()
        install.assert_called_once_with(["local-server", "--simple"])

    def test_existing_client_menu_can_reach_vm_gateway_entry(self):
        record = {"role": "client", "name": "alice", "state_dir": "/private/state"}
        with mock.patch.object(easy.os, "geteuid", return_value=1000), \
             mock.patch.object(easy.easy_state, "read_installation", return_value=record), \
             mock.patch.object(easy, "show_summary"), \
             mock.patch.object(easy, "choose", side_effect=["l", "0"]) as choose, \
             mock.patch.object(easy, "local_gateway_install", return_value=10) as install:
            self.assertEqual(easy.maintenance(record), "0")
        install.assert_called_once_with()
        self.assertIn("l", [key for key, _ in choose.call_args_list[0].args[1]])

    def test_existing_client_choices_keep_their_roles(self):
        for selection, role in (("1", "native-client"), ("2", "client")):
            with self.subTest(selection=selection), \
                 mock.patch.object(easy.os, "geteuid", return_value=1000), \
                 mock.patch.object(easy, "choose", side_effect=["3", selection]), \
                 mock.patch.object(easy, "connection_arguments", return_value=["--connection", "/private/file"]) as connection, \
                 mock.patch.object(easy.oneclick, "main", return_value=0) as install:
                self.assertEqual(easy.install_new(), 0)
            connection.assert_called_once_with(role)
            install.assert_called_once_with([role, "--simple", "--connection", "/private/file"])


if __name__ == "__main__":
    unittest.main()
