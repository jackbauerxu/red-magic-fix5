"""Run the personal-mode shell entries without installing or logging in."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location(
    "red_magic_personal_launcher_fixture", ROOT / "tests/test_oneclick_launcher.py")
_launcher = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_launcher)


class PersonalLauncherTests(unittest.TestCase):
    # Real Bash execution, with a harmless Python wizard recording exact argv.
    setUp = _launcher.LauncherTests.setUp
    tearDown = _launcher.LauncherTests.tearDown
    build = _launcher.LauncherTests.build
    run_script = _launcher.LauncherTests.run_script
    fake_runtime = _launcher.LauncherTests.fake_runtime

    def test_personal_help_needs_neither_payload_nor_application(self):
        self.build()
        self.output.write_bytes(
            self.output.read_bytes().split(b"\n__CGK_PAYLOAD__\n")[0] + b"\n")
        (self.source / "oneclick.py").unlink()
        for script in (self.output, self.source / "bootstrap.sh", self.source / "install.sh"):
            for flag in ("--help", "-h"):
                with self.subTest(script=script.name, flag=flag):
                    result = self.run_script(script, "--personal", flag, env=self.fake_runtime())
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertIn("--personal", result.stdout)
                    self.assertFalse(self.log.exists())
                    self.assertFalse(self.allocated.exists())
                    self.assertNotIn("UNEXPECTED_DEPENDENCY_CALL", result.stderr)

    def test_personal_arguments_and_status_survive_both_launchers(self):
        self.build()
        arguments = ["--simple", "--state-dir", "/a private/state", "$(false)", "中文", ""]
        for system in ("Linux", "Darwin"):
            for script in (self.output, self.source / "bootstrap.sh"):
                with self.subTest(system=system, script=script.name):
                    env = dict(self.fake_runtime(system), CGK_TEST_EXIT="17")
                    result = self.run_script(script, "--personal", *arguments, env=env)
                    self.assertEqual(result.returncode, 17, result.stderr)
                    record = json.loads(self.log.read_text())
                    self.assertEqual(record["args"], ["personal", *arguments])
                    self.assertNotEqual(record["uid"], 0)
                    if script == self.output:
                        self.assertEqual(record["temporary_mode"], 0o700)
                        self.assertFalse(Path(record["root"]).parent.exists())
                    self.assertNotIn("UNEXPECTED_DEPENDENCY_CALL", result.stderr)

    def test_personal_source_aliases_keep_all_following_arguments(self):
        script = self.source / "install.sh"
        for alias in ("personal", "--personal"):
            with self.subTest(alias=alias):
                arguments = ["--simple", "--state-dir", "/private state", "--", "--client"]
                result = self.run_script(script, alias, *arguments, env=self.fake_runtime())
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(self.log.read_text())["args"], ["personal", *arguments])
                self.log.unlink()
                result = self.run_script(script, alias, "--help", env=self.fake_runtime())
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("--personal", result.stdout)
                self.assertFalse(self.log.exists())
                self.assertFalse(self.allocated.exists())

    def test_only_the_leading_position_can_select_a_role(self):
        self.build()
        pairs = [("--personal", other) for other in
                 ("--personal", "--menu", "--native-client", "--client", "--local-server", "--server")]
        pairs.extend((other, "--personal") for other in ("--native-client", "--client", "--local-server"))
        for script in (self.output, self.source / "bootstrap.sh"):
            for first, second in pairs:
                with self.subTest(script=script.name, first=first, second=second):
                    result = self.run_script(script, first, second, env=self.fake_runtime())
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("只能", result.stderr)
                    self.assertFalse(self.log.exists())
                    self.assertNotIn("UNEXPECTED_DEPENDENCY_CALL", result.stderr)

    def test_unsupported_system_refused_before_unpacking(self):
        self.build()
        for script in (self.output, self.source / "bootstrap.sh"):
            with self.subTest(script=script.name):
                result = self.run_script(script, "--personal", env=self.fake_runtime("FreeBSD"))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("Linux / macOS", result.stderr)
                self.assertFalse(self.log.exists())
                self.assertFalse(self.allocated.exists())
                self.assertNotIn("UNEXPECTED_DEPENDENCY_CALL", result.stderr)

    def test_help_prioritizes_personal_existing_gateway_then_admin(self):
        self.build()
        for script in (self.output, self.source / "bootstrap.sh", self.source / "install.sh"):
            with self.subTest(script=script.name):
                result = self.run_script(script, "--help", env=self.fake_runtime())
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(_launcher.builder.VERSION, result.stdout)
                names = ["personal", "native-client", "client", "local-server"]
                if script.name == "install.sh":
                    commands = ["bash install.sh " + name + " [" for name in names + ["oneclick"]]
                else:
                    commands = ["bash Red-Magic-Setup.run --" + name + " [" for name in names + ["server"]]
                positions = [result.stdout.index(command) for command in commands]
                self.assertEqual(positions, sorted(positions))
                self.assertFalse(self.log.exists())
                self.assertFalse(self.allocated.exists())


if __name__ == "__main__":
    unittest.main()
