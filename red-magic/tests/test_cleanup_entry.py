"""Real shell dispatch and privilege gates; application calls are inert fixtures."""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]
_spec = importlib.util.spec_from_file_location(
    "red_magic_cleanup_launcher_fixture", ROOT / "tests/test_oneclick_launcher.py")
_launcher = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_launcher)


class CleanupLauncherTests(unittest.TestCase):
    setUp = _launcher.LauncherTests.setUp
    tearDown = _launcher.LauncherTests.tearDown
    build = _launcher.LauncherTests.build
    run_script = _launcher.LauncherTests.run_script
    fake_runtime = _launcher.LauncherTests.fake_runtime

    def test_cleanup_help_has_no_payload_application_or_dependency_side_effects(self):
        self.build()
        self.output.write_bytes(self.output.read_bytes().split(b"\n__CGK_PAYLOAD__\n")[0] + b"\n")
        (self.source / "oneclick.py").unlink()
        for script in (self.output, self.source / "bootstrap.sh", self.source / "install.sh"):
            for system in ("Linux", "Darwin"):
                for flag in ("--help", "-h"):
                    with self.subTest(script=script.name, system=system, flag=flag):
                        result = self.run_script(script, "--cleanup", flag, env=self.fake_runtime(system))
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertIn("--cleanup", result.stdout)
                        self.assertIn("--pre-use-cleanup", result.stdout)
                        self.assertFalse(self.log.exists())
                        self.assertFalse(self.allocated.exists())
                        self.assertNotIn("UNEXPECTED_DEPENDENCY_CALL", result.stderr)

    def test_cleanup_ordinary_user_dispatch_preserves_arguments_and_exit_status(self):
        self.build()
        arguments = ["--audit", "--", "/private state", "$(false)", "中文", ""]
        for script in (self.output, self.source / "bootstrap.sh", self.source / "install.sh"):
            with self.subTest(script=script.name):
                result = self.run_script(script, "--cleanup", *arguments,
                                         env=dict(self.fake_runtime("Darwin"), CGK_TEST_EXIT="17"))
                self.assertEqual(result.returncode, 17, result.stderr)
                record = json.loads(self.log.read_text())
                self.assertEqual(record["args"], ["cleanup", *arguments])
                self.assertNotEqual(record["uid"], 0)
                if script == self.output:
                    self.assertFalse(Path(record["root"]).parent.exists())
                self.assertNotIn("UNEXPECTED_DEPENDENCY_CALL", result.stderr)

    def test_source_cleanup_alias_matches_long_role(self):
        for alias in ("cleanup", "--cleanup"):
            with self.subTest(alias=alias):
                result = self.run_script(self.source / "install.sh", alias, "--audit", env=self.fake_runtime("Darwin"))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(self.log.read_text())["args"], ["cleanup", "--audit"])

    def test_linux_cleanup_is_a_noop_without_payload_python_or_dependencies(self):
        self.build()
        self.output.write_bytes(self.output.read_bytes().split(b"\n__CGK_PAYLOAD__\n")[0] + b"\n")
        (self.source / "oneclick.py").unlink()
        for script in (self.output, self.source / "bootstrap.sh", self.source / "install.sh"):
            with self.subTest(script=script.name):
                result = self.run_script(script, "--cleanup", "--audit", env=self.fake_runtime("Linux"))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("Linux 不适用", result.stdout)
                self.assertFalse(self.log.exists())
                self.assertFalse(self.allocated.exists())
                self.assertNotIn("UNEXPECTED_DEPENDENCY_CALL", result.stderr)

    def test_pre_use_cleanup_argument_is_forwarded_to_existing_roles_unchanged(self):
        self.build()
        for role in ("personal", "native-client", "client", "local-server"):
            for mode in ("auto", "skip"):
                for script in (self.output, self.source / "bootstrap.sh", self.source / "install.sh"):
                    with self.subTest(role=role, mode=mode, script=script.name):
                        args = ["--pre-use-cleanup", mode, "--state-dir", "/private state"]
                        result = self.run_script(script, "--" + role, *args, env=self.fake_runtime("Darwin"))
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(json.loads(self.log.read_text())["args"], [role, *args])

    def test_duplicate_cleanup_role_is_refused(self):
        self.build()
        for first, second in (("--cleanup", "--personal"), ("--personal", "--cleanup"),
                              ("--cleanup", "--cleanup"), ("--cleanup", "--server")):
            with self.subTest(first=first, second=second):
                result = self.run_script(self.output, first, second, env=self.fake_runtime("Darwin"))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("只能", result.stderr)
                self.assertFalse(self.log.exists())


if __name__ == "__main__":
    unittest.main()
