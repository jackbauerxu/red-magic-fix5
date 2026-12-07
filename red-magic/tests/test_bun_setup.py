"""Offline Bun setup tests: synthetic ZIPs and local fixtures, never real Bun."""
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import urllib.error
import warnings
import zipfile

from provisioning import bun_setup as setup
from provisioning.common import ActionRequired, read_private, write_json


VERSION = "1.4.4"


def fake_bun(version=VERSION):
    return ("#!/bin/sh\n[ \"$#\" -eq 1 ] && [ \"$1\" = \"--version\" ] || exit 91\n"
            "printf '%s\\n' '" + version + "'\n").encode()


def make_zip(binary, *, folder="bun-linux-x64", extra=None, kind=stat.S_IFREG, directory=True):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as package:
        if directory:
            entry = zipfile.ZipInfo(folder + "/")
            entry.create_system = 3
            entry.external_attr = (stat.S_IFDIR | 0o755) << 16
            package.writestr(entry, b"")
        entry = zipfile.ZipInfo(folder + "/bun")
        entry.create_system = 3
        entry.external_attr = (kind | 0o755) << 16
        package.writestr(entry, binary)
        if extra:
            entry = zipfile.ZipInfo(extra)
            entry.create_system = 3
            entry.external_attr = (stat.S_IFREG | 0o644) << 16
            package.writestr(entry, b"unrelated")
    return output.getvalue()


class Response(io.BytesIO):
    def __init__(self, data, url, *, length=None):
        super().__init__(data)
        self.url, self.status = url, 200
        self.headers = {"Content-Length": str(len(data) if length is None else length)}

    def geturl(self):
        return self.url


class Fixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name).resolve()
        self.state = self.root / "runtime"
        self.binary = fake_bun()
        self.existing = self.root / "existing-bun"
        self.existing.write_bytes(self.binary)
        self.existing.chmod(0o700)
        self.archive = make_zip(self.binary)
        self.release = {"tag_name": "bun-v" + VERSION, "draft": False, "prerelease": False,
                        "assets": [{"name": "bun-linux-x64.zip", "state": "uploaded", "size": len(self.archive),
                                    "digest": "sha256:" + hashlib.sha256(self.archive).hexdigest(),
                                    "browser_download_url": setup.DOWNLOAD_ROOT + "/bun-v" + VERSION + "/bun-linux-x64.zip"}]}
        self.calls = []
        self.patches = [mock.patch.object(setup, "_normal_user"),
                        mock.patch.object(setup, "_host_key", return_value="linux-x64"),
                        mock.patch.object(setup, "platform_key", return_value="linux-x64"),
                        mock.patch.object(setup, "_discover", return_value=None),
                        mock.patch.object(setup, "_open_public", side_effect=self.http)]
        self.mocks = [patch.start() for patch in self.patches]
        self.addCleanup(self.temp.cleanup)
        for patch in self.patches:
            self.addCleanup(patch.stop)

    def http(self, url):
        self.calls.append(url)
        return Response(json.dumps(self.release).encode() if url == setup.LATEST_URL else self.archive, url)

    def ensure(self, **kwargs):
        kwargs.setdefault("install_missing", True)
        return setup.ensure_runtime(self.state, **kwargs)

    def pin_archive(self, content):
        self.archive = content
        self.release["assets"][0].update(size=len(content), digest="sha256:" + hashlib.sha256(content).hexdigest())

    def selection(self):
        return json.loads(read_private(self.state / "selection.json"))

    def assert_not_published(self):
        self.assertFalse(list(self.state.glob("versions/*/bun")))
        self.assertFalse(list(self.state.glob("versions/.bun-stage-*")))


class PlatformTests(unittest.TestCase):
    def test_confirmed_platforms_match_official_asset_names(self):
        for machine, arch in (("x86_64", "x64"), ("AMD64", "x64"), ("aarch64", "aarch64"), ("arm64", "aarch64")):
            with self.subTest(machine=machine):
                self.assertEqual(setup.platform_key("Linux", machine, libc=("glibc", "2.17"), cpu_supported=True), "linux-" + arch)
                self.assertEqual(setup.platform_key("Linux", machine, libc=("musl", None), cpu_supported=True), "linux-" + arch + "-musl")
                self.assertEqual(setup.platform_key("Darwin", machine, mac_version="13.0", cpu_supported=True), "darwin-" + arch)

    def test_unknown_abi_old_glibc_old_mac_or_cpu_and_unsupported_hosts_stop(self):
        cases = [(('Linux', 'x86_64'), {"libc": (None, None), "cpu_supported": True}),
                 (('Linux', 'x86_64'), {"libc": ("glibc", "2.16"), "cpu_supported": True}),
                 (('Linux', 'x86_64'), {"libc": ("glibc", "2.36"), "cpu_supported": False}),
                 (('Darwin', 'arm64'), {"mac_version": "12.7"}),
                 (('Darwin', 'arm64'), {"mac_version": ""}),
                 (('Windows', 'x86_64'), {}), (('Linux', 'riscv64'), {})]
        for args, kwargs in cases:
            with self.subTest(args=args, kwargs=kwargs), self.assertRaises(ActionRequired):
                setup.platform_key(*args, **kwargs)

    def test_musl_detection_uses_actual_elf_interpreter(self):
        with mock.patch.object(os, "confstr", return_value=None), mock.patch.object(setup, "_elf_interpreter", return_value="/lib/ld-musl-x86_64.so.1"):
            self.assertEqual(setup._linux_libc(), ("musl", None))
        with mock.patch.object(os, "confstr", return_value=None), mock.patch.object(setup, "_elf_interpreter", return_value="/untrusted/lib/libc.so"):
            self.assertEqual(setup._linux_libc(), (None, None))
        with mock.patch.object(os, "confstr", return_value="glibc 2.36"):
            self.assertEqual(setup._linux_libc(), ("glibc", "2.36"))

    def test_bounded_elf_interpreter_parser(self):
        with tempfile.TemporaryDirectory() as folder:
            binary = Path(folder) / "python-fixture"
            interpreter = b"/lib/ld-musl-aarch64.so.1\0"
            header = bytearray(64)
            header[:6] = b"\x7fELF\x02\x01"
            struct.pack_into("<Q", header, 32, 64)
            struct.pack_into("<HH", header, 54, 56, 1)
            entry = bytearray(56)
            struct.pack_into("<I", entry, 0, 3)
            struct.pack_into("<Q", entry, 8, 120)
            struct.pack_into("<Q", entry, 32, len(interpreter))
            binary.write_bytes(header + entry + interpreter)
            self.assertEqual(setup._elf_interpreter(binary), interpreter[:-1].decode())
            struct.pack_into("<H", header, 56, 65535)
            binary.write_bytes(header + entry + interpreter)
            self.assertIsNone(setup._elf_interpreter(binary))


class ExistingTests(Fixture):
    def test_root_is_refused_before_state_or_network(self):
        self.patches[0].stop()
        with mock.patch.object(os, "geteuid", return_value=0), self.assertRaisesRegex(setup.BunSetupError, "ordinary_user"):
            self.ensure()
        self.assertFalse(self.state.exists())
        self.assertEqual(self.calls, [])

    def test_missing_without_install_permission_never_downloads(self):
        with self.assertRaises(ActionRequired):
            self.ensure(install_missing=False)
        self.assertEqual(self.calls, [])
        self.assertFalse((self.state / "selection.json").exists())

    def test_trusted_existing_is_only_probed_and_pinned(self):
        self.mocks[3].return_value = self.existing
        result = self.ensure(install_missing=False)
        self.assertEqual(result["status"], "runtime_ready")
        self.assertEqual(result["source"], "existing")
        self.assertEqual(result["binary"], str(self.existing))
        self.assertEqual(result["version"], VERSION)
        self.assertEqual(result["sha256"], hashlib.sha256(self.binary).hexdigest())
        self.assertIsNone(result["archive_sha256"])
        self.assertEqual(self.ensure(), result)
        self.assertEqual(self.calls, [])
        self.assertEqual(self.existing.read_bytes(), self.binary)

    def test_existing_change_is_rejected_before_execution_or_download(self):
        self.mocks[3].return_value = self.existing
        self.ensure()
        self.existing.write_bytes(fake_bun("1.4.5"))
        with mock.patch.object(setup, "_execute") as execute, self.assertRaisesRegex(setup.BunSetupError, "checksum_mismatch"):
            self.ensure()
        execute.assert_not_called()
        self.assertEqual(self.calls, [])

    def test_existing_version_probe_does_not_inherit_credentials_or_project(self):
        record = self.root / "probe.json"
        self.existing.write_text(f"#!{sys.executable}\nimport json,os,sys\nopen({str(record)!r},'w').write(json.dumps({{'args':sys.argv[1:],'cwd':os.getcwd(),'env':dict(os.environ)}}))\nprint('{VERSION}')\n")
        self.mocks[3].return_value = self.existing
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "do-not-pass", "TELEGRAM_BOT_TOKEN": "do-not-pass", "NODE_OPTIONS": "--require /private/injection", "BUN_OPTIONS": "bad", "BASH_ENV": "/private/injection"}):
            self.ensure()
        probe = json.loads(record.read_text())
        self.assertEqual(probe["args"], ["--version"])
        self.assertEqual(probe["cwd"], probe["env"]["HOME"])
        self.assertFalse(Path(probe["cwd"]).exists())
        for key in ("ANTHROPIC_API_KEY", "TELEGRAM_BOT_TOKEN", "NODE_OPTIONS", "BUN_OPTIONS", "BASH_ENV"):
            self.assertNotIn(key, probe["env"])

    def test_writable_binary_parent_or_hardlink_is_rejected(self):
        self.existing.chmod(0o777)
        with self.assertRaisesRegex(setup.BunSetupError, "writable_by_others"):
            setup._executable(self.existing)
        self.existing.chmod(0o700)
        folder = self.root / "unsafe"
        folder.mkdir(mode=0o777)
        folder.chmod(0o777)
        copied = folder / "bun"
        shutil.copyfile(self.existing, copied)
        copied.chmod(0o700)
        with self.assertRaisesRegex(setup.BunSetupError, "writable_by_others"):
            setup._executable(copied)
        os.link(self.existing, self.root / "hardlink")
        with self.assertRaisesRegex(setup.BunSetupError, "not_usable"):
            setup._executable(self.existing)

    def test_final_symlink_resolves_but_parent_link_is_refused(self):
        link = self.root / "bun"
        link.symlink_to(self.existing)
        self.assertEqual(setup._executable(link), self.existing)
        folder_link = self.root / "indirect"
        folder_link.symlink_to(self.root, target_is_directory=True)
        with self.assertRaisesRegex(setup.BunSetupError, "parent_is_symlink"):
            setup._executable(folder_link / "existing-bun")

    def test_invalid_existing_version_is_not_saved_and_output_is_not_leaked(self):
        self.existing.write_bytes(fake_bun("sensitive-invalid-output"))
        self.mocks[3].return_value = self.existing
        with self.assertRaisesRegex(setup.BunSetupError, "version_response_invalid") as failure:
            self.ensure()
        self.assertNotIn("sensitive", str(failure.exception))
        self.assertFalse((self.state / "selection.json").exists())
        self.assertEqual(self.calls, [])


class ManagedTests(Fixture):
    def test_verified_download_is_private_pinned_and_repeat_is_offline(self):
        result = self.ensure()
        binary = Path(result["binary"])
        self.assertEqual(result["status"], "runtime_ready")
        self.assertEqual(result["source"], "managed")
        self.assertEqual(result["version"], VERSION)
        self.assertEqual(binary.read_bytes(), self.binary)
        self.assertEqual(result["sha256"], hashlib.sha256(self.binary).hexdigest())
        self.assertEqual(result["archive_sha256"], hashlib.sha256(self.archive).hexdigest())
        self.assertEqual(stat.S_IMODE(binary.stat().st_mode), 0o500)
        self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((self.state / "selection.json").stat().st_mode), 0o600)
        self.assertEqual(self.selection()["binary_sha256"], result["sha256"])
        self.assertFalse(list(self.state.rglob("*.zip")))
        self.calls.clear()
        self.release["tag_name"] = "bun-v9.9.9"
        self.assertEqual(self.ensure(install_missing=False), result)
        self.assertEqual(self.calls, [])

    def test_failed_download_reuses_original_release_without_refetching_latest(self):
        self.archive = self.archive[:-1] + b"x"
        with self.assertRaisesRegex(setup.BunSetupError, "checksum_mismatch"):
            self.ensure()
        self.assertEqual(self.selection()["version"], VERSION)
        self.assert_not_published()
        self.archive = make_zip(self.binary)
        self.calls.clear()
        self.release["tag_name"] = "bun-v9.9.9"
        self.assertEqual(self.ensure()["version"], VERSION)
        self.assertEqual(self.calls, [setup.DOWNLOAD_ROOT + "/bun-v" + VERSION + "/bun-linux-x64.zip"])

    def test_bad_archive_hash_never_executes(self):
        self.release["assets"][0]["digest"] = "sha256:" + "0" * 64
        with mock.patch.object(setup, "_execute") as execute, self.assertRaisesRegex(setup.BunSetupError, "checksum_mismatch"):
            self.ensure()
        execute.assert_not_called()
        self.assert_not_published()

    def test_missing_official_digest_refuses_before_asset_download(self):
        self.release["assets"][0].pop("digest")
        with mock.patch.object(setup, "_execute") as execute, self.assertRaisesRegex(setup.BunSetupError, "digest_missing"):
            self.ensure()
        self.assertEqual(self.calls, [setup.LATEST_URL])
        execute.assert_not_called()

    def test_release_must_be_stable_exact_and_unambiguous(self):
        cases = [("tag_name", "canary"), ("tag_name", "bun-v01.4.4"), ("tag_name", "bun-v1.4.4-beta"),
                 ("draft", True), ("prerelease", True), ("draft", 0)]
        for key, value in cases:
            saved = copy.deepcopy(self.release)
            self.release[key] = value
            with self.subTest(key=key, value=value), self.assertRaises(setup.BunSetupError):
                self.ensure()
            self.release = saved
        self.release["assets"].append(copy.deepcopy(self.release["assets"][0]))
        with self.assertRaisesRegex(setup.BunSetupError, "duplicated"):
            self.ensure()
        self.assertTrue(all(url == setup.LATEST_URL for url in self.calls))

    def test_wrong_asset_origin_and_oversized_asset_are_refused(self):
        self.release["assets"][0]["browser_download_url"] = "https://attacker.invalid/bun.zip?secret=never-echo"
        with self.assertRaisesRegex(setup.BunSetupError, "contract_invalid") as failure:
            self.ensure()
        self.assertNotIn("secret", str(failure.exception))
        self.release["assets"][0]["browser_download_url"] = setup.DOWNLOAD_ROOT + "/bun-v" + VERSION + "/bun-linux-x64.zip"
        self.release["assets"][0]["size"] = setup.MAX_ARCHIVE + 1
        with self.assertRaisesRegex(setup.BunSetupError, "contract_invalid"):
            self.ensure()
        self.assertTrue(all(url == setup.LATEST_URL for url in self.calls))

    def test_unexpected_zip_paths_symlinks_and_special_files_never_execute(self):
        cases = [make_zip(self.binary, extra="../escaped", directory=False),
                 make_zip(self.binary, extra="extra", directory=False),
                 make_zip(b"/private/target", kind=stat.S_IFLNK),
                 make_zip(self.binary, kind=stat.S_IFIFO),
                 make_zip(self.binary, folder="wrong-platform")]
        for index, archive in enumerate(cases):
            self.state = self.root / ("case-" + str(index))
            self.pin_archive(archive)
            with self.subTest(index=index), mock.patch.object(setup, "_execute") as execute, self.assertRaises(setup.BunSetupError):
                self.ensure()
            execute.assert_not_called()
            self.assert_not_published()
        self.assertFalse((self.root / "escaped").exists())

    def test_duplicate_archive_members_and_expansion_limit_stop_before_execution(self):
        output = io.BytesIO()
        with zipfile.ZipFile(output, "w") as package:
            entry = zipfile.ZipInfo("bun-linux-x64/bun")
            entry.external_attr = (stat.S_IFREG | 0o755) << 16
            package.writestr(entry, self.binary)
            with warnings.catch_warnings():
                warnings.simplefilter('ignore', UserWarning)
                package.writestr(entry, self.binary)
        self.pin_archive(output.getvalue())
        with mock.patch.object(setup, "_execute") as execute, self.assertRaisesRegex(setup.BunSetupError, "entry_count"):
            self.ensure()
        execute.assert_not_called()
        self.state = self.root / "expansion"
        self.pin_archive(make_zip(self.binary))
        with mock.patch.object(setup, "MAX_BINARY", len(self.binary) - 1), mock.patch.object(setup, "_execute") as execute, self.assertRaises(setup.BunSetupError):
            self.ensure()
        execute.assert_not_called()

    def test_version_mismatch_never_publishes_or_floats_selection(self):
        self.pin_archive(make_zip(fake_bun("1.4.5")))
        with self.assertRaisesRegex(setup.BunSetupError, "version_mismatch"):
            self.ensure()
        self.assert_not_published()
        self.assertEqual(self.selection()["version"], VERSION)
        self.assertIsNotNone(self.selection()["binary_sha256"])
        self.calls.clear()
        with self.assertRaises(ActionRequired):
            self.ensure(install_missing=False)
        self.assertEqual(self.calls, [])

    def test_tampered_managed_runtime_is_not_executed_or_replaced(self):
        result = self.ensure()
        binary = Path(result["binary"])
        binary.chmod(0o700)
        binary.write_bytes(fake_bun("8.8.8"))
        binary.chmod(0o500)
        self.calls.clear()
        with mock.patch.object(setup, "_execute") as execute, self.assertRaisesRegex(setup.BunSetupError, "checksum_mismatch"):
            self.ensure()
        execute.assert_not_called()
        self.assertEqual(self.calls, [])
        self.assertIn(b"8.8.8", binary.read_bytes())

    def test_missing_managed_receipt_is_not_adopted(self):
        result = self.ensure()
        (Path(result["binary"]).parent / "release.json").unlink()
        self.calls.clear()
        with mock.patch.object(setup, "_execute") as execute, self.assertRaises(setup.BunSetupError):
            self.ensure()
        execute.assert_not_called()
        self.assertEqual(self.calls, [])

    def test_state_symlink_and_altered_selection_are_refused(self):
        elsewhere = self.root / "elsewhere"
        elsewhere.mkdir(mode=0o700)
        self.state.symlink_to(elsewhere, target_is_directory=True)
        with self.assertRaises(setup.BunSetupError):
            self.ensure()
        self.assertEqual(self.calls, [])
        self.state.unlink()
        self.ensure()
        selected = self.selection()
        selected["url"] = "https://attacker.invalid/runtime.zip"
        write_json(self.state / "selection.json", selected)
        self.calls.clear()
        with self.assertRaisesRegex(setup.BunSetupError, "contract_changed"):
            self.ensure()
        self.assertEqual(self.calls, [])

    def test_content_length_mismatch_stops_before_probing(self):
        real = self.http
        def wrong_length(url):
            response = real(url)
            if url != setup.LATEST_URL:
                response.headers["Content-Length"] = str(len(self.archive) + 1)
            return response
        self.mocks[4].side_effect = wrong_length
        with mock.patch.object(setup, "_execute") as execute, self.assertRaisesRegex(setup.BunSetupError, "content_length"):
            self.ensure()
        execute.assert_not_called()
        self.assert_not_published()


class DownloadTests(unittest.TestCase):
    def test_origin_allowlist_rejects_mirrors_credentials_http_and_other_repositories(self):
        bad = ["http://github.com/oven-sh/bun/releases/download/bun-v1.4.4/bun-linux-x64.zip",
               "https://github.com/attacker/bun/releases/download/bun-v1.4.4/bun-linux-x64.zip",
               "https://user:token@github.com/oven-sh/bun/releases/download/bun-v1.4.4/bun-linux-x64.zip",
               "https://release-assets.githubusercontent.com.attacker.invalid/github-production-release-asset/1/bun.zip",
               "https://release-assets.githubusercontent.com/github-production-release-asset/../private",
               "https://github.com/oven-sh/bun/releases/latest/download/bun-linux-x64.zip"]
        for url in bad:
            with self.subTest(url=url), self.assertRaises(setup.BunSetupError):
                setup._valid_download_url(url)

    def test_github_asset_redirect_only_reaches_verified_https_cdn(self):
        url = setup.DOWNLOAD_ROOT + "/bun-v" + VERSION + "/bun-linux-x64.zip"
        cdn = "https://release-assets.githubusercontent.com/github-production-release-asset/123/uuid?signature=opaque"
        opener = mock.Mock()
        opener.open.side_effect = [urllib.error.HTTPError(url, 302, "redirect", {"Location": cdn}, None), Response(b"zip", cdn)]
        with mock.patch.object(setup.urllib.request, "build_opener", return_value=opener):
            with setup._open_public(url) as response:
                self.assertEqual(response.read(), b"zip")
        self.assertEqual(opener.open.call_count, 2)
        self.assertEqual(opener.open.call_args.args[0].full_url, cdn)

    def test_untrusted_redirect_and_metadata_redirect_are_rejected(self):
        urls = [setup.DOWNLOAD_ROOT + "/bun-v" + VERSION + "/bun-linux-x64.zip", setup.LATEST_URL]
        for url in urls:
            opener = mock.Mock()
            opener.open.side_effect = urllib.error.HTTPError(url, 302, "redirect", {"Location": "https://attacker.invalid/secret"}, None)
            with self.subTest(url=url), mock.patch.object(setup.urllib.request, "build_opener", return_value=opener), self.assertRaises(setup.BunSetupError) as failure:
                setup._open_public(url)
            self.assertEqual(opener.open.call_count, 1)
            self.assertNotIn("attacker", str(failure.exception))

    def test_probe_timeout_is_bounded_and_redacted(self):
        with mock.patch.object(setup.subprocess, "run", side_effect=subprocess.TimeoutExpired(["secret"], 20)), self.assertRaisesRegex(setup.BunSetupError, "timed_out") as failure:
            setup._execute(["/fake/bun", "--version"], env={})
        self.assertNotIn("secret", str(failure.exception))


if __name__ == "__main__":
    unittest.main()
