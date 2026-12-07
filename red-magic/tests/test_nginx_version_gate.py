"""fix2 regression tests: an Nginx older than 1.23.0 must never receive the multiuser ingress.

Nginx < 1.23.0 hands only the FIRST of several identical request-header lines to
$http_x_api_key, so a duplicated x-api-key header cannot be rejected there
(Debian 12's 1.22.1 returned 200 where 401 is required). Generation, the
gateway controller and the preflight must therefore refuse an Nginx below 1.23.0
and any version that is unknown or unparseable. Synthetic credentials only.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import gateway
import tenant_ingress
from tenant_ingress import NginxVersionError

# SHA-256 of render() output of the unmodified 4.26.4 source for the users below.
GOLDEN_USERS_SHA256 = "f57e4c49f27f365f10d4f65c5785d0d13c5a3bcfbe1d18c9e5c85dbdc6228bf7"
GOLDEN_EMPTY_SHA256 = "ecb35a4dd1e04b9a424f1218ef4f0b9bfa713ccae58b0a09d3535a1ce7e3ff11"


def record(name, token, status="active", concurrency=2, rpm=60):
    return {"name": name, "token": "cg_" + token * 40, "status": status,
            "max_concurrency": concurrency, "rpm": rpm}


USERS = [record("alice", "a"), record("bob", "b", rpm=120), record("carol", "c", "disabled", 3)]
OLD = ("nginx version: nginx/1.22.1", "nginx/1.22.0", "1.22.1", "1.18.0", "1.9.15", "0.8.55",
       "nginx version: nginx/1.22.1 (Debian)")
NEW = ("nginx version: nginx/1.23.0", "nginx/1.24.0 (Ubuntu)", "1.23.0", "1.24.0", "1.28.0", "1.100.0",
       "2.0.0", "nginx version: nginx/1.27.4")
UNKNOWN = (None, "", " ", "garbage", "nginx", "nginx/", "1.24", "1.24.0.1", "nginx/1.24", "v1.24.0", "-1.24.0",
           "1.024.0", "nginx version: openresty/1.25.3", "nginx/1.24.0 extra",
           "nginx version: nginx/1.24.0\nnginx version: nginx/1.22.1", "nginx/1.22.1\nnginx/1.24.0",
           "nginx/99999.0.0", b"\xff\xfe", 1.24, (1, 24, 0), True, [], {})


class ParseAndRequireTests(unittest.TestCase):
    def test_supported_and_unsupported_versions(self):
        for text in NEW:
            with self.subTest(text=text):
                self.assertGreaterEqual(tenant_ingress.require_supported_nginx(text), (1, 23, 0))
        for text in OLD:
            with self.subTest(text=text), self.assertRaises(NginxVersionError) as raised:
                tenant_ingress.require_supported_nginx(text)
            self.assertIn("1.23.0", str(raised.exception))
            self.assertIn("x-api-key", str(raised.exception))

    def test_unknown_or_unparseable_versions_fail_closed(self):
        for text in UNKNOWN:
            with self.subTest(text=text), self.assertRaises(NginxVersionError):
                tenant_ingress.require_supported_nginx(text)

    def test_parse_returns_numeric_tuple_not_string_order(self):
        self.assertEqual(tenant_ingress.parse_nginx_version("nginx version: nginx/1.9.15"), (1, 9, 15))
        self.assertLess(tenant_ingress.parse_nginx_version("1.9.15"), tenant_ingress.MIN_NGINX_VERSION)
        self.assertGreater(tenant_ingress.parse_nginx_version("1.100.0"), tenant_ingress.MIN_NGINX_VERSION)


class RenderGateTests(unittest.TestCase):
    def test_render_refuses_without_a_version(self):
        with self.assertRaises(NginxVersionError):
            tenant_ingress.render(USERS)
        with self.assertRaises(NginxVersionError):
            tenant_ingress.render(USERS, nginx_version=None)

    def test_render_refuses_old_and_unknown_versions_and_emits_nothing(self):
        for text in OLD + UNKNOWN:
            with self.subTest(text=text), self.assertRaises(NginxVersionError):
                tenant_ingress.render(USERS, nginx_version=text)

    def test_version_is_checked_before_users_so_old_nginx_never_sees_a_config(self):
        with self.assertRaises(NginxVersionError):
            tenant_ingress.render("not users", nginx_version="1.22.1")

    def test_supported_versions_emit_the_identical_unchanged_configuration(self):
        for text in NEW:
            with self.subTest(text=text):
                config = tenant_ingress.render(USERS, nginx_version=text)
                self.assertEqual(hashlib.sha256(config.encode()).hexdigest(), GOLDEN_USERS_SHA256)
                self.assertEqual(hashlib.sha256(tenant_ingress.render([], nginx_version=text).encode()).hexdigest(),
                                 GOLDEN_EMPTY_SHA256)
        self.assertIn('map "$http_authorization:$http_x_api_key" $cg_user {',
                      tenant_ingress.render(USERS, nginx_version="1.24.0"))

    def test_existing_input_validation_is_not_weakened(self):
        bad = dict(USERS[0], token="cg_short")
        with self.assertRaises(ValueError):
            tenant_ingress.render([bad], nginx_version="1.24.0")


class DetectBinaryTests(unittest.TestCase):
    @staticmethod
    def runner(output=b"", code=0, error=None):
        def run(argv, **kwargs):
            if error:
                raise error
            assert argv[1:] == ["-v"], argv
            return subprocess.CompletedProcess(argv, code, output, None)
        return run

    def test_detects_supported_and_refuses_old(self):
        self.assertEqual(tenant_ingress.detect_nginx_version("nginx", runner=self.runner(b"nginx version: nginx/1.24.0\n")), (1, 24, 0))
        with self.assertRaises(NginxVersionError) as raised:
            tenant_ingress.detect_nginx_version("nginx", runner=self.runner(b"nginx version: nginx/1.22.1\n"))
        self.assertIn("1.22.1", str(raised.exception))

    def test_cannot_run_or_failing_or_garbage_output_fails_closed(self):
        for kwargs in ({"error": FileNotFoundError()}, {"error": PermissionError()},
                       {"error": subprocess.TimeoutExpired("nginx", 1)},
                       {"output": b"nginx version: nginx/1.24.0\n", "code": 1}, {"output": b""}, {"output": b"???"}):
            with self.subTest(kwargs=kwargs), self.assertRaises(NginxVersionError):
                tenant_ingress.detect_nginx_version("nginx", runner=self.runner(**kwargs))

    def test_command_line_exit_codes(self):
        directory = Path(tempfile.mkdtemp(prefix="rm-nginx-shim-"))
        self.addCleanup(shutil.rmtree, directory, True)
        def shim(name, body):
            path = directory / name
            path.write_text("#!/bin/sh\n" + body + "\n")
            path.chmod(0o700)
            return str(path)
        cases = ((shim("ok", "echo 'nginx version: nginx/1.24.0' >&2"), 0),
                 (shim("old", "echo 'nginx version: nginx/1.22.1' >&2"), 3),
                 (shim("junk", "echo hello >&2"), 3),
                 (str(directory / "missing"), 3))
        for binary, expected in cases:
            with self.subTest(binary=Path(binary).name):
                done = subprocess.run([sys.executable, "-B", str(ROOT / "tenant_ingress.py"), "check-nginx", binary],
                                      capture_output=True, text=True, timeout=30)
                self.assertEqual(done.returncode, expected, done.stderr)
                if expected:
                    self.assertIn("REFUSED", done.stderr)
        done = subprocess.run([sys.executable, "-B", str(ROOT / "tenant_ingress.py")], capture_output=True, text=True, timeout=30)
        self.assertEqual(done.returncode, 2)


class GatewayEdgeVersionTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="rm_gw_")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name) / "gateway"
        self.root.mkdir()
        self.locks = {"edge": "nginx@sha256:" + "ab" * 32}

    def gw(self):
        return gateway.Gateway(str(self.root))

    @staticmethod
    def fake_run(stderr=b"", stdout=b"", code=0):
        calls = []
        def run(argv, **kwargs):
            calls.append((list(argv), kwargs))
            return subprocess.CompletedProcess(argv, code, stdout, stderr)
        run.calls = calls
        return run

    def test_edge_image_version_is_read_with_a_throwaway_networkless_container(self):
        fake = self.fake_run(b"nginx version: nginx/1.28.0\n")
        with mock.patch.object(gateway, "run", fake):
            self.assertEqual(self.gw().edge_nginx_version(self.locks), (1, 28, 0))
        argv = fake.calls[0][0]
        for token in ("--rm", "--network", "none", "--read-only", "--entrypoint", "nginx", self.locks["edge"], "-v"):
            self.assertIn(token, argv)
        self.assertEqual(argv[argv.index("--pull") + 1], "never")

    def test_old_unknown_failed_or_unlocked_edge_is_refused(self):
        for fake in (self.fake_run(b"nginx version: nginx/1.22.1\n"), self.fake_run(b"nonsense"), self.fake_run(b""),
                     self.fake_run(b"nginx version: nginx/1.28.0\n", code=125)):
            with self.subTest(stderr=fake.calls), mock.patch.object(gateway, "run", fake), self.assertRaises(gateway.DeployError):
                self.gw().edge_nginx_version(self.locks)
        for locks in ({}, {"edge": "nginx:stable-alpine"}, {"edge": 7}, []):
            with self.subTest(locks=locks), mock.patch.object(gateway, "run", self.fake_run(b"nginx version: nginx/1.28.0\n")):
                with self.assertRaises(gateway.DeployError):
                    self.gw().edge_nginx_version(locks or {"edge": None})

    def test_write_ingress_refuses_before_writing_config_on_old_nginx(self):
        with mock.patch.object(gateway.multiuser, "enabled", return_value=True), \
                mock.patch.object(gateway.multiuser, "verify_published_users", return_value=USERS), \
                mock.patch.object(gateway.os, "chown"), \
                mock.patch.object(gateway, "run", self.fake_run(b"nginx version: nginx/1.22.1\n")):
            with self.assertRaises(gateway.DeployError) as raised:
                self.gw().write_ingress(self.locks)
        self.assertIn("1.23.0", str(raised.exception))
        self.assertFalse((self.root / "generated/nginx.conf").exists())

    def test_published_user_drift_is_still_refused_without_consulting_docker(self):
        with mock.patch.object(gateway.multiuser, "enabled", return_value=True), \
                mock.patch.object(gateway.multiuser, "verify_published_users", side_effect=ValueError("drift")), \
                mock.patch.object(gateway.os, "chown"), mock.patch.object(gateway, "run", self.fake_run(b"")) as fake:
            with self.assertRaises(ValueError):
                self.gw().write_ingress(self.locks)
        self.assertEqual(fake.calls, [])

    def test_write_ingress_writes_the_unchanged_config_on_supported_nginx(self):
        with mock.patch.object(gateway.multiuser, "enabled", return_value=True), \
                mock.patch.object(gateway.multiuser, "verify_published_users", return_value=USERS), \
                mock.patch.object(gateway.os, "chown"), \
                mock.patch.object(gateway, "run", self.fake_run(b"nginx version: nginx/1.24.0\n")):
            self.gw().write_ingress(self.locks)
        written = (self.root / "generated/nginx.conf").read_text()
        self.assertEqual(hashlib.sha256(written.encode()).hexdigest(), GOLDEN_USERS_SHA256)


PREFLIGHT = ROOT.parent.parent / "vps-preflight.sh"


@unittest.skipUnless(PREFLIGHT.is_file() and shutil.which("sh"), "vps-preflight.sh is not beside the source tree; the preflight verdict was not exercised")
class PreflightVerdictTests(unittest.TestCase):
    """Runs only the read-only version-verdict function, never the host inventory."""

    def setUp(self):
        text = PREFLIGHT.read_text()
        begin = text.index("# BEGIN rm-nginx-version-check")
        end = text.index("rm_nginx_min_check\nexit $?")
        self.temp = Path(tempfile.mkdtemp(prefix="rm-preflight-"))
        self.addCleanup(shutil.rmtree, self.temp, True)
        (self.temp / "fn.sh").write_text(text[begin:end] + "rm_nginx_min_check\n")

    def verdict(self, body=None):
        bin_dir = self.temp / "bin"
        shutil.rmtree(bin_dir, ignore_errors=True)
        bin_dir.mkdir()
        for tool in ("awk", "printf", "sh"):
            found = shutil.which(tool)
            if found and tool != "printf":
                (bin_dir / tool).symlink_to(found)
        if body is not None:
            shim = bin_dir / "nginx"
            shim.write_text("#!/bin/sh\n" + body + "\n")
            shim.chmod(0o700)
        done = subprocess.run(["/bin/sh", "-u", str(self.temp / "fn.sh")], capture_output=True, text=True, timeout=30,
                              env={"PATH": str(bin_dir), "LC_ALL": "C"})
        return done.returncode, done.stdout + done.stderr

    def test_old_unknown_or_failing_nginx_is_refused_with_exit_3(self):
        for name, body in (("1.22.1", "echo 'nginx version: nginx/1.22.1' >&2"), ("1.9.15", "echo 'nginx version: nginx/1.9.15' >&2"),
                           ("garbage", "echo hello >&2"), ("empty", "true"), ("two lines", "echo 'nginx/1.24.0' >&2; echo 'nginx/1.22.1' >&2"),
                           ("leading zero", "echo 'nginx version: nginx/1.024.0' >&2"), ("fork", "echo 'nginx version: openresty/1.25.3' >&2"),
                           ("failing", "echo 'nginx version: nginx/1.24.0' >&2; exit 1")):
            with self.subTest(name=name):
                code, text = self.verdict(body)
                self.assertEqual(code, 3, text)
                self.assertIn("NGINX_VERSION_CHECK: REFUSED", text)

    def test_supported_nginx_is_ok_and_missing_nginx_is_reported_not_accepted(self):
        for version in ("1.23.0", "1.24.0", "1.28.0", "1.100.0", "2.0.0"):
            with self.subTest(version=version):
                code, text = self.verdict(f"echo 'nginx version: nginx/{version} (Test)' >&2")
                self.assertEqual((code, "NGINX_VERSION_CHECK: OK"), (0, text.strip()[:23]), text)
        code, text = self.verdict(None)
        self.assertEqual(code, 0)
        self.assertIn("NOT_INSTALLED", text)


if __name__ == "__main__":
    unittest.main()
