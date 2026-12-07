"""Host-specific runtime bytes and markers; no pretend macOS execution."""
import hashlib
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest import mock

from provisioning import audit_runtime, desk_runtime, runtime_repair, update_schedule
from provisioning.common import ActionRequired, SetupError, private_dir, write_json, write_private


def node_archive(platform_name, arch, *, extra=None):
    out = io.BytesIO()
    prefix = "node-v" + desk_runtime.VERSION + "-" + platform_name + "-" + arch
    members = {"bin/node": b"fixture-node", "lib/node_modules/npm/bin/npm-cli.js": b"fixture-npm"}
    if extra:
        members.update(extra)
    with tarfile.open(fileobj=out, mode="w:xz") as archive:
        for name, data in members.items():
            info = tarfile.TarInfo(prefix + "/" + name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return out.getvalue()


class MacRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = private_dir(Path(self.temp.name) / "private")
        self.patch = mock.patch.object(desk_runtime.platform, "system", return_value="Darwin")
        self.patch.start()
        self.addCleanup(self.patch.stop)

    def test_official_darwin_pins_and_arch_names_are_distinct(self):
        self.assertEqual(desk_runtime.archive_metadata("arm64")["sha256"],
                         "1d64136c8a43d648d1b3bad10797a4c995b1ca032d2bde8799de43b37f058fe5")
        self.assertEqual(desk_runtime.archive_metadata("x64")["sha256"],
                         "4daeec962855c1a6e66cda398a25037319dc1bbd4a0939188b3547afbbfb6490")
        for machine, arch in [("arm64", "arm64"), ("x86_64", "x64")]:
            with mock.patch.object(desk_runtime.platform, "machine", return_value=machine):
                self.assertEqual(desk_runtime._platform(), arch)
                self.assertEqual(desk_runtime.archive_metadata()["filename"], "node-v24.22.3-darwin-" + arch + ".tar.xz")

    def test_darwin_archive_unpacks_real_fixture_bytes_and_rejects_linux_prefix(self):
        target = private_dir(self.root / "unpack")
        desk_runtime._unpack(node_archive("darwin", "arm64"), target, "arm64")
        self.assertEqual((target / "bin/node").read_bytes(), b"fixture-node")
        self.assertEqual((target / "bin/node").stat().st_mode & 0o777, 0o700)
        with self.assertRaises(SetupError):
            desk_runtime._unpack(node_archive("linux", "arm64"), private_dir(self.root / "wrong"), "arm64")

    def test_darwin_archive_cannot_escape_private_directory(self):
        raw = node_archive("darwin", "arm64", extra={"../../escaped": b"bad"})
        with self.assertRaises(SetupError):
            desk_runtime._unpack(raw, private_dir(self.root / "unpack"), "arm64")
        self.assertFalse((self.root.parent / "escaped").exists())

    def test_managed_runtime_rejects_linux_marker_before_executing_anything(self):
        runtime = private_dir(self.root / "runtime")
        target = private_dir(runtime / ("node-" + desk_runtime.VERSION + "-arm64"))
        write_json(target / "runtime.json", {"schema": 1, "version": desk_runtime.VERSION,
            "platform": "linux-arm64", "sha256": desk_runtime.DIGESTS["arm64"]})
        with mock.patch.object(desk_runtime, "_platform", return_value="arm64"), \
                mock.patch.object(desk_runtime, "_probe") as probe, self.assertRaises(ActionRequired):
            desk_runtime.managed_runtime(runtime)
        probe.assert_not_called()

    def test_download_selection_writes_host_marker_after_digest_and_probe(self):
        raw = node_archive("darwin", "arm64")
        digest = hashlib.sha256(raw).hexdigest()
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = raw
        opener = mock.Mock()
        opener.open.return_value = response
        with mock.patch.object(desk_runtime, "_platform", return_value="arm64"), \
                mock.patch.object(desk_runtime, "DARWIN_DIGESTS", {"arm64": digest, "x64": "f" * 64}), \
                mock.patch.object(desk_runtime.urllib.request, "build_opener", return_value=opener), \
                mock.patch.object(desk_runtime, "_probe", return_value=True), mock.patch("builtins.print"):
            result = desk_runtime.ensure_runtime(self.root / "runtime", managed_only=True)
        self.assertTrue(result["managed"])
        self.assertEqual(opener.open.call_args.args[0].full_url,
                         "https://nodejs.org/dist/v24.22.3/node-v24.22.3-darwin-arm64.tar.xz")
        marker = json.loads((Path(result["node"]).parents[1] / "runtime.json").read_text())
        self.assertEqual(marker["platform"], "darwin-arm64")
        self.assertEqual(marker["sha256"], digest)

    def test_digest_failure_never_publishes_runtime(self):
        response = mock.MagicMock()
        response.__enter__.return_value.read.return_value = node_archive("darwin", "x64")
        opener = mock.Mock()
        opener.open.return_value = response
        with mock.patch.object(desk_runtime, "_platform", return_value="x64"), \
                mock.patch.object(desk_runtime.urllib.request, "build_opener", return_value=opener), \
                mock.patch.object(desk_runtime, "_probe") as probe, mock.patch("builtins.print"), \
                self.assertRaises(SetupError):
            desk_runtime.ensure_runtime(self.root / "runtime", managed_only=True)
        probe.assert_not_called()
        self.assertFalse((self.root / "runtime/node-24.22.3-x64").exists())

    def test_repair_journal_binds_darwin_archive_digest(self):
        with mock.patch.object(desk_runtime, "_platform", return_value="x64"):
            self.assertEqual(runtime_repair._expected("desk")["sha256"], desk_runtime.DARWIN_DIGESTS["x64"])

    def test_mac_venv_failure_provides_mac_instruction_without_linux_install(self):
        with mock.patch.object(audit_runtime.subprocess, "run") as run, self.assertRaises(ActionRequired) as error:
            audit_runtime._prepare_venv_support(no_prompt=False)
        self.assertIn("Mac", str(error.exception))
        run.assert_not_called()

    def test_mac_managed_schedule_uses_current_normal_user(self):
        with mock.patch.object(update_schedule.os, "geteuid", return_value=501):
            self.assertEqual(update_schedule._host("desk"), ("launchd-user", 501))
            self.assertEqual(update_schedule._host("audit"), ("launchd-user", 501))
        with mock.patch.object(update_schedule.os, "geteuid", return_value=0):
            for role in ("desk", "audit"):
                with self.assertRaises(update_schedule.ScheduleError):
                    update_schedule._host(role)

    def test_unsupported_platform_or_arch_has_no_silent_linux_fallback(self):
        with mock.patch.object(desk_runtime.platform, "machine", return_value="ppc64le"), self.assertRaises(ActionRequired):
            desk_runtime._platform()
        with mock.patch.object(desk_runtime.platform, "system", return_value="Windows"), self.assertRaises(ActionRequired):
            desk_runtime.archive_metadata("x64")
