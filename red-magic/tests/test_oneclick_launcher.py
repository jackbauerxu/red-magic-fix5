"""Offline self-extractor checks: no package manager, Docker or model calls."""
from __future__ import annotations

import gzip
import importlib.util
import io
import json
import os
from pathlib import Path
import pty
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("cgk_oneclick_builder", ROOT / "packaging" / "build_oneclick.py")
builder = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(builder)


FIXTURE_MAIN = '''import json, os, pathlib, stat, sys
root = pathlib.Path(__file__).resolve().parent
pathlib.Path(os.environ["CGK_TEST_LOG"]).write_text(json.dumps({
    "args": sys.argv[1:], "root": str(root),
    "temporary_mode": stat.S_IMODE(root.parent.stat().st_mode),
    "uid": os.geteuid(), "exists": root.joinpath("bootstrap.sh").is_file(),
}), encoding="utf-8")
raise SystemExit(int(os.environ.get("CGK_TEST_EXIT", "0")))
'''


class LauncherTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="cgk-launcher-tests-")
        self.base = Path(self.tmp.name)
        self.base.chmod(0o755)
        self.source = self.base / "source"
        self.source.mkdir(mode=0o755)
        (self.source / "bootstrap.sh").write_bytes((ROOT / "bootstrap.sh").read_bytes())
        (self.source / "oneclick.py").write_text(FIXTURE_MAIN)
        (self.source / "easy.py").write_text(FIXTURE_MAIN)
        (self.source / "Start.command").write_bytes((ROOT / "Start.command").read_bytes())
        (self.source / "gateway.py").write_text('VERSION = "4.3.0"\n')
        (self.source / "install.sh").write_bytes((ROOT / "install.sh").read_bytes())
        self.output = self.base / "installer.run"
        self.logdir = self.base / "logs"
        self.logdir.mkdir(mode=0o777)
        self.logdir.chmod(0o777)
        self.log = self.logdir / "result.json"
        self.allocated = self.logdir / "temporary-paths"
        self.env = dict(os.environ, CGK_TEST_LOG=str(self.log), CGK_TEST_TEMPS=str(self.allocated))
        # Tests run the client as an ordinary account even when a CI runner is
        # root. This only changes the child process; no system files are touched.
        self.child_ids = {}
        if os.geteuid() == 0:
            self.child_ids = {"user": 65534, "group": 65534, "extra_groups": []}
        for path in self.source.iterdir():
            path.chmod(0o644)

    def tearDown(self):
        self.tmp.cleanup()

    def build(self):
        return builder.build(self.source, self.output)

    def run_script(self, path, *args, env=None, ordinary=True):
        return subprocess.run(["/bin/bash", str(path), *args], env=env or self.env,
                              stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True, timeout=20,
                              **(self.child_ids if ordinary else {}))

    def run_interactive(self, path, *args, env=None, ordinary=True):
        master, slave = pty.openpty()
        try:
            return subprocess.run(["/bin/bash", str(path), *args], env=env or self.env,
                                  stdin=slave, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                  text=True, timeout=20, **(self.child_ids if ordinary else {}))
        finally:
            os.close(slave)
            os.close(master)

    def decode_payload(self, path=None):
        data = (path or self.output).read_bytes()
        return data.split(b"\n__CGK_PAYLOAD__\n", 1)[1]

    def fake_runtime(self, system="Linux"):
        bindir = self.base / "fakebin"
        bindir.mkdir(mode=0o755, exist_ok=True)
        python = bindir / "python3"
        # A fixed real interpreter backs the fake runtime; unknown commands
        # cannot silently turn this into a dependency installation test.
        python.write_text("#!/bin/bash\nif [[ \"${1:-}\" == -I ]]; then exit 0; fi\nexec "
                          + repr(sys.executable) + " \"$@\"\n")
        python.chmod(0o755)
        uname = bindir / "uname"
        uname.write_text("#!/bin/bash\nprintf '%s\\n' '" + system + "'\n")
        uname.chmod(0o755)
        mktemp = bindir / "mktemp"
        mktemp.write_text("#!/bin/bash\nd=$(" + repr(shutil.which("mktemp"))
                          + " \"$@\") || exit $?\nprintf '%s\\n' \"$d\" >> \"$CGK_TEST_TEMPS\"\nprintf '%s\\n' \"$d\"\n")
        mktemp.chmod(0o755)
        for forbidden in ("apt-get", "sudo", "docker", "curl", "gpg"):
            command = bindir / forbidden
            command.write_text("#!/bin/bash\nprintf '%s\\n' 'UNEXPECTED_DEPENDENCY_CALL' >&2\nexit 99\n")
            command.chmod(0o755)
        return dict(self.env, PATH=str(bindir) + os.pathsep + os.environ.get("PATH", "/usr/bin:/bin"))

    def test_reproducible_build(self):
        first = self.build()
        content = self.output.read_bytes()
        os.utime(self.source / "gateway.py", (1234567890, 1234567890))
        second = self.build()
        self.assertEqual(content, self.output.read_bytes())
        self.assertEqual(first["sha256"], second["sha256"])
        self.assertEqual(stat.S_IMODE(self.output.stat().st_mode), 0o755)

    def test_whitelist_omits_credentials_state_and_recursive_output(self):
        private = ["config.json", ".env", "api.key", "backup.tar.gz", "previous.run",
                   "secrets/key.py", "state/runtime.py", "tests/__pycache__/cached.py",
                   "integrations/private.json", "provisioning/state/private.py",
                   "integrations/claude_cleanup/private.json",
                   "integrations/claude_cleanup/references/private.md"]
        for name in private:
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("DO_NOT_PACKAGE_THIS_SECRET")
        included = ["README_zh.md", "clients/configure_client.py", "tests/test_fixture.py",
                    "provisioning/personal_client.py", "tests/test_personal_entry.py",
                    "integrations/upstreams.lock.json", "integrations/cc_gateway_LICENSE.txt", "config.example.json",
                    "integrations/claude_cleanup/SKILL.md", "integrations/claude_cleanup/source.json",
                    "integrations/claude_cleanup/LICENSE", "integrations/claude_cleanup/references/context-slim.md",
                    "integrations/claude_cleanup/scripts/claude_cleanup.py",
                    "integrations/claude_cleanup/upstream_tests/test_claude_cleanup.py"]
        for name in included:
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("shipped source\n")
        self.build()
        raw = gzip.decompress(self.decode_payload())
        self.assertNotIn(b"DO_NOT_PACKAGE_THIS_SECRET", raw)
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as archive:
            names = archive.getnames()
            self.assertTrue(all(x.isfile() or x.isdir() for x in archive))
        for name in included:
            self.assertIn("red-magic/" + name, names)

    def test_output_inside_project_rejected(self):
        with self.assertRaises(builder.BuildError):
            builder.build(self.source, self.source / "installer.run")

    def test_symlink_source_rejected(self):
        (self.source / "gateway.py").unlink()
        (self.source / "gateway.py").symlink_to(self.source / "oneclick.py")
        with self.assertRaises(builder.BuildError):
            self.build()

    def test_source_directory_symlink_rejected(self):
        external = self.base / "external"
        external.mkdir()
        (external / "evil.py").write_text("never include")
        (self.source / "clients").symlink_to(external, target_is_directory=True)
        with self.assertRaises(builder.BuildError):
            self.build()

    def test_missing_main_rejected(self):
        (self.source / "oneclick.py").unlink()
        with self.assertRaises(builder.BuildError):
            self.build()

    def test_help_does_not_read_payload_or_start_wizard(self):
        self.build()
        self.output.write_bytes(self.output.read_bytes().split(b"\n__CGK_PAYLOAD__\n")[0] + b"\n")
        for args in (("--help",), ("--menu", "--help"), ("--client", "--help"), ("--native-client", "--help"), ("--server", "-h")):
            with self.subTest(args=args):
                result = self.run_script(self.output, *args, env=self.fake_runtime())
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("单文件一键安装", result.stdout)
                self.assertNotIn("UNEXPECTED_DEPENDENCY_CALL", result.stderr)
                self.assertFalse(self.log.exists())

    def test_bootstrap_help_without_application(self):
        (self.source / "oneclick.py").unlink()
        result = self.run_script(self.source / "bootstrap.sh", "--client", "--help", env=self.fake_runtime())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(self.log.exists())

    def test_nonroot_server_refused_before_payload(self):
        self.build()
        for args in (("--server",), ("--domain", "api.example.test")):
            result = self.run_script(self.output, *args)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("sudo", result.stderr)
            self.assertFalse(self.log.exists())

    def test_menu_without_tty_refused_before_unpacking_or_dependencies(self):
        self.build()
        for script in (self.output, self.source / "bootstrap.sh", self.source / "install.sh"):
            for args in ((), ("--menu",)):
                with self.subTest(script=script, args=args):
                    result = self.run_script(script, *args, env=self.fake_runtime())
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("交互终端", result.stderr)
                    self.assertNotIn("UNEXPECTED_DEPENDENCY_CALL", result.stderr)
                    self.assertFalse(self.log.exists())
                    self.assertFalse(self.allocated.exists())

    def test_source_installer_keeps_client_aliases_and_menu_dispatch(self):
        for flag, role in (("client", "client"), ("--client", "client"),
                           ("native-client", "native-client"), ("--native-client", "native-client")):
            with self.subTest(flag=flag):
                result = self.run_script(self.source / "install.sh", flag, "--privacy", "minimal", env=self.fake_runtime())
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(self.log.read_text())["args"], [role, "--privacy", "minimal"])
        result = self.run_interactive(self.source / "install.sh", env=self.fake_runtime())
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(self.log.read_text())["args"], [])

    def test_interactive_default_menu_works_on_linux_and_mac(self):
        self.build()
        for system in ("Linux", "Darwin"):
            with self.subTest(system=system):
                result = self.run_interactive(self.output, env=self.fake_runtime(system))
                self.assertEqual(result.returncode, 0, result.stderr)
                record = json.loads(self.log.read_text())
                self.assertEqual(record["args"], [])
                self.assertNotEqual(record["uid"], 0)
                self.assertFalse(Path(record["root"]).parent.exists())

    def test_menu_arguments_and_exit_code_preserved(self):
        self.build()
        env = dict(self.fake_runtime(), CGK_TEST_EXIT="23")
        args = ["--state-dir", "/private/has spaces", "$(false)"]
        result = self.run_interactive(self.output, "--menu", *args, env=env)
        self.assertEqual(result.returncode, 23, result.stderr)
        self.assertEqual(json.loads(self.log.read_text())["args"], args)

    def test_mac_command_opens_menu_without_changing_working_directory(self):
        result = self.run_interactive(self.source / "Start.command", "--state-dir", "/some state",
                                      env=self.fake_runtime("Darwin"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(self.log.read_text())["args"], ["--state-dir", "/some state"])

    def test_mac_command_is_executable_in_payload(self):
        self.build()
        with tarfile.open(fileobj=io.BytesIO(self.decode_payload()), mode="r:gz") as archive:
            self.assertEqual(archive.getmember("red-magic/Start.command").mode, 0o755)

    def test_nonroot_server_bootstrap_refused(self):
        result = self.run_script(self.source / "bootstrap.sh", "--server", env=self.fake_runtime())
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("sudo", result.stderr)
        self.assertNotIn("UNEXPECTED_DEPENDENCY_CALL", result.stderr)

    def test_client_arguments_preserved_and_temp_removed(self):
        self.build()
        args = ["--endpoint", "https://api.example.test", "space and quote ' value", "", "$(false)", "中文"]
        result = self.run_script(self.output, "--client", *args, env=self.fake_runtime())
        self.assertEqual(result.returncode, 0, result.stderr)
        record = json.loads(self.log.read_text())
        self.assertEqual(record["args"], ["client", *args])
        self.assertEqual(record["temporary_mode"], 0o700)
        self.assertNotEqual(record["uid"], 0)
        self.assertTrue(record["exists"])
        self.assertFalse(Path(record["root"]).parent.exists())

    def test_wizard_exit_status_preserved_and_temp_removed(self):
        self.build()
        env = dict(self.fake_runtime(), CGK_TEST_EXIT="23")
        result = self.run_script(self.output, "--client", env=env)
        self.assertEqual(result.returncode, 23, result.stderr)
        self.assertFalse(Path(json.loads(self.log.read_text())["root"]).parent.exists())

    def test_existing_mac_runtime_uses_client_without_installation(self):
        self.build()
        result = self.run_script(self.output, "--client", "--device", "mac book", env=self.fake_runtime("Darwin"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(self.log.read_text())["args"], ["client", "--device", "mac book"])

    def test_native_client_arguments_preserved_on_linux_and_mac(self):
        self.build()
        args = ["--connection", "/a private/file.json", "--privacy", "strict", "$(false)"]
        for system in ("Linux", "Darwin"):
            with self.subTest(system=system):
                result = self.run_script(self.output, "--native-client", *args, env=self.fake_runtime(system))
                self.assertEqual(result.returncode, 0, result.stderr)
                record = json.loads(self.log.read_text())
                self.assertEqual(record["args"], ["native-client", *args])
                self.assertFalse(Path(record["root"]).parent.exists())
                self.assertNotIn("UNEXPECTED_DEPENDENCY_CALL", result.stderr)

    @unittest.skipUnless(os.geteuid() == 0, "root rejection can only be exercised by root CI")
    def test_root_native_client_refused_before_payload(self):
        self.build()
        for system in ("Linux", "Darwin"):
            for script in (self.output, self.source / "bootstrap.sh", self.source / "install.sh"):
                for role in ("--personal", "--native-client", "--cleanup", "--channels"):
                    with self.subTest(system=system, script=script.name, role=role):
                        result = self.run_script(script, role, ordinary=False, env=self.fake_runtime(system))
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn("普通用户", result.stderr)
                        self.assertFalse(self.log.exists())
                        self.assertFalse(self.allocated.exists())
                        self.assertNotIn("UNEXPECTED_DEPENDENCY_CALL", result.stderr)

    def test_native_conflicting_roles_refused(self):
        self.build()
        for role in ("--server", "--client", "--native-client"):
            with self.subTest(role=role):
                result = self.run_script(self.output, "--native-client", role, env=self.fake_runtime())
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("只能", result.stderr)
                self.assertFalse(self.log.exists())

    def test_mac_server_refused(self):
        self.build()
        result = self.run_script(self.output, "--server", env=self.fake_runtime("Darwin"))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("Linux", result.stderr)
        self.assertFalse(self.log.exists())

    def test_conflicting_roles_refused(self):
        self.build()
        result = self.run_script(self.output, "--client", "--server", env=self.fake_runtime())
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("只能", result.stderr)
        self.assertFalse(self.log.exists())

    def test_tampered_payload_never_runs(self):
        self.build()
        content = bytearray(self.output.read_bytes())
        content[-10] ^= 1
        self.output.write_bytes(content)
        result = self.run_script(self.output, "--client", env=self.fake_runtime())
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SHA256", result.stderr)
        self.assertFalse(self.log.exists())
        self.assertTrue(self.allocated.exists())
        self.assertTrue(all(not Path(p).exists() for p in self.allocated.read_text().splitlines()))

    def test_tar_environment_cannot_inject_actions(self):
        self.build()
        env = dict(self.fake_runtime(), TAR_OPTIONS="--definitely-not-a-valid-option")
        result = self.run_script(self.output, "--client", env=env)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(self.log.exists())

    def malicious_package(self, name, kind=tarfile.REGTYPE):
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            entry = tarfile.TarInfo(name)
            entry.type = kind
            if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                entry.linkname = "/tmp/never-created-cgk-test"
            if kind == tarfile.REGTYPE:
                entry.size = 1
                archive.addfile(entry, io.BytesIO(b"x"))
            else:
                archive.addfile(entry)
        self.output.write_bytes(builder.launcher(gzip.compress(stream.getvalue(), mtime=0)))
        self.output.chmod(0o755)

    def test_absolute_parent_and_ambiguous_paths_rejected(self):
        for name in ("/tmp/cgk-escape", "../cgk-escape", "red-magic/../escape",
                     "red-magic//file", "red-magic/./file",
                     "red-magic/bad\nname"):
            with self.subTest(name=name):
                self.malicious_package(name)
                result = self.run_script(self.output, "--client", env=self.fake_runtime())
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("不安全路径", result.stderr)
                self.assertFalse(self.log.exists())

    def test_symlink_hardlink_and_special_member_rejected(self):
        for kind in (tarfile.SYMTYPE, tarfile.LNKTYPE, tarfile.FIFOTYPE, tarfile.CHRTYPE):
            with self.subTest(kind=kind):
                self.malicious_package("red-magic/unsafe", kind)
                result = self.run_script(self.output, "--client", env=self.fake_runtime())
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("链接或特殊文件", result.stderr)
                self.assertFalse(self.log.exists())
                self.assertTrue(all(not Path(p).exists() for p in self.allocated.read_text().splitlines()))

    def test_shell_syntax(self):
        # The .run file intentionally ends in binary data; check its shell header.
        header = self.base / "header.sh"
        header.write_text(builder.HEADER.split("__CGK_PAYLOAD__\n")[0])
        for path in (ROOT / "bootstrap.sh", ROOT / "install.sh", ROOT / "Start.command", header):
            result = subprocess.run(["/bin/bash", "-n", str(path)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
