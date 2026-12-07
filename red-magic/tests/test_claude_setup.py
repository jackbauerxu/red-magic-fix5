"""Offline native CLI setup tests; no real Claude installation or inference.

Small shell/Python fixtures exercise download hashing, real local files,
atomic publication and --version probing. Separate GPG cases verify a captured
official public manifest and signature, never an actual executable.
"""
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import urllib.error

from provisioning import claude_setup as setup
from provisioning.common import private_dir, read_private, write_json, write_private


VERSION = "2.1.311"


def fake_cli(version=VERSION):
    return ("#!/bin/sh\n[ \"$#\" -eq 1 ] && [ \"$1\" = \"--version\" ] || exit 91\n"
            "printf '%s\\n' '" + version + " (Claude Code)'\n").encode()


class Response(io.BytesIO):
    def __init__(self, raw, url="", *, size=True):
        super().__init__(raw)
        self.url, self.status = url, 200
        self.headers = {"Content-Length": str(len(raw))} if size else {}

    def geturl(self):
        return self.url


class Fixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        # macOS /tmp is a system symlink; use its actual private temp directory.
        self.root = Path(self.temp.name).resolve()
        self.state = self.root / "application"
        self.cli = self.root / "existing-claude"
        self.cli.write_bytes(fake_cli())
        self.cli.chmod(0o700)
        self.artifact = fake_cli()
        self.manifest = {"version": VERSION, "platforms": {}}
        for name in setup.PLATFORMS:
            self.manifest["platforms"][name] = {
                "binary": "claude", "size": len(self.artifact),
                "checksum": hashlib.sha256(self.artifact).hexdigest(),
            }
        self.http_calls = []
        self.patches = [
            mock.patch.object(setup, "_normal_user"),
            mock.patch.object(setup, "platform_key", return_value="linux-x64"),
            mock.patch.object(setup, "_discover", return_value=None),
            mock.patch.object(setup, "_gpg", return_value=Path("/usr/bin/gpg")),
            mock.patch.object(setup, "_verify_manifest_signature"),
            mock.patch.object(setup, "_open_public", side_effect=self.http),
        ]
        self.mocks = [patch.start() for patch in self.patches]
        self.addCleanup(self.temp.cleanup)
        for patch in self.patches:
            self.addCleanup(patch.stop)

    def http(self, url):
        self.http_calls.append(url)
        if url == setup.RELEASE_ROOT + "/stable":
            raw = VERSION.encode()
        elif url.endswith("/manifest.json"):
            raw = json.dumps(self.manifest).encode()
        elif url.endswith("/manifest.json.sig"):
            raw = b"fake signature, verified only by mocked verifier"
        elif url.endswith("/claude"):
            raw = self.artifact
        else:
            raise AssertionError("Unexpected network call " + url)
        return Response(raw, url)

    def ensure(self, **kwargs):
        kwargs.setdefault("install_missing", True)
        return setup.ensure_application(self.state, **kwargs)

    def receipt(self):
        return json.loads(read_private(self.state / "release.json"))

    def assert_no_artifact(self):
        self.assertFalse(any(url.endswith("/claude") for url in self.http_calls))
        self.assertFalse(list(self.state.glob("versions/*/claude")))


class PlatformTests(unittest.TestCase):
    def test_official_linux_and_macos_platform_matrix(self):
        for machine, arch in [("x86_64", "x64"), ("AMD64", "x64"), ("aarch64", "arm64"), ("arm64", "arm64")]:
            with self.subTest(machine=machine):
                self.assertEqual(setup.platform_key("Linux", machine, libc="glibc"), "linux-" + arch)
                self.assertEqual(setup.platform_key("Linux", machine, libc="musl"), "linux-" + arch + "-musl")
                self.assertEqual(setup.platform_key("Darwin", machine, mac_version="13.5"), "darwin-" + arch)

    def test_unsupported_platform_architecture_and_old_macos_stop(self):
        for args, kwargs in [(("Windows", "x86_64"), {}), (("Linux", "riscv64"), {}),
                             (("Darwin", "arm64"), {"mac_version": "12.7"}),
                             (("Darwin", "arm64"), {"mac_version": ""})]:
            with self.subTest(args=args, kwargs=kwargs), self.assertRaises(setup.ClaudeSetupError):
                setup.platform_key(*args, **kwargs)

    def test_versions_are_exact_and_signed_release_floor_is_enforced(self):
        for value in ["stable", "latest", "v2.1.311", "2.1.311/../../secret", "02.1.311", True, None]:
            with self.subTest(value=value), self.assertRaises(setup.ClaudeSetupError):
                setup._version(value)
        with self.assertRaisesRegex(setup.ClaudeSetupError, "predates_signed"):
            setup._signed_version("2.1.88")
        self.assertEqual(setup._signed_version("2.1.89"), "2.1.89")


class ExistingTests(Fixture):
    def test_root_is_refused_before_any_network_or_state(self):
        self.patches[0].stop()
        with mock.patch.object(os, "geteuid", return_value=0), self.assertRaisesRegex(
                setup.ClaudeSetupError, "ordinary_user"):
            self.ensure()
        self.assertFalse(self.state.exists())
        self.assertEqual(self.http_calls, [])

    def test_existing_cli_is_only_version_checked_and_never_downloaded(self):
        before = self.cli.read_bytes()
        result = self.ensure(binary=self.cli)
        self.assertEqual(result["status"], "application_ready")
        self.assertEqual(result["version"], VERSION)
        self.assertFalse(result["managed_installation"])
        self.assertEqual(result["signature_method"], "existing_cli_version_check_only")
        self.assertFalse(result["inference_tested"])
        self.assertEqual(self.cli.read_bytes(), before)
        self.assertEqual(self.http_calls, [])

    def test_existing_launcher_symlink_is_preserved_across_normal_updates(self):
        launcher = self.root / "claude"
        launcher.symlink_to(self.cli)
        first = self.ensure(binary=launcher)
        self.assertEqual(first["binary"], str(launcher))
        self.assertEqual(first["resolved_binary"], str(self.cli))
        replacement = self.root / "next-claude"
        replacement.write_bytes(fake_cli("2.1.312"))
        replacement.chmod(0o700)
        launcher.unlink()
        launcher.symlink_to(replacement)
        self.cli.unlink()
        again = self.ensure(binary=launcher)
        self.assertEqual(again["binary"], str(launcher))
        self.assertEqual(again["resolved_binary"], str(replacement))
        self.assertEqual(again["version"], "2.1.312")
        self.assertFalse(again["managed_installation"])
        self.assertEqual(self.http_calls, [])

    def test_discovery_reuses_selected_cli(self):
        self.mocks[2].return_value = self.cli
        self.assertFalse(self.ensure()["managed_installation"])
        self.assertEqual(self.http_calls, [])

    def test_changed_explicit_launcher_does_not_silently_rebind(self):
        self.ensure(binary=self.cli)
        with self.assertRaisesRegex(setup.ClaudeSetupError, "selection_would_change"):
            self.ensure(binary=self.root / "different")

    def test_non_claude_program_is_not_recorded_as_a_good_selection(self):
        self.cli.write_text("#!/bin/sh\nprintf 'not Claude Code\\n'\n")
        result = self.ensure(binary=self.cli)
        self.assertEqual(result["status"], "action_required")
        self.assertEqual(result["reason"], "claude_version_check_failed")
        self.assertFalse((self.state / "selection.json").exists())
        self.assertEqual(self.http_calls, [])

    def test_explicit_existing_version_mismatch_requires_action(self):
        result = self.ensure(binary=self.cli, version="2.1.312")
        self.assertEqual(result["required_action"], "claude_executable_version_mismatch")
        self.assertEqual(self.http_calls, [])

    def test_broken_or_writable_existing_cli_is_not_accepted(self):
        self.cli.chmod(0o777)
        with self.assertRaisesRegex(setup.ClaudeSetupError, "executable_not_usable"):
            self.ensure(binary=self.cli)
        self.cli.unlink()
        self.cli.symlink_to(self.root / "absent")
        with self.assertRaisesRegex(setup.ClaudeSetupError, "executable_not_usable"):
            self.ensure(binary=self.cli)

    def test_known_cage_switcher_is_rejected_before_any_version_execution(self):
        for resolved in (Path("/usr/local/lib/cage-claude-bin/claude"),
                         Path("/usr/local/bin/cage-claude-account")):
            with self.subTest(resolved=resolved), mock.patch.object(Path, "resolve", return_value=resolved), \
                    mock.patch.object(setup, "_execute") as execute, self.assertRaisesRegex(
                        setup.ClaudeSetupError, "cage_shim_not_supported"):
                setup._probe(self.cli, self.root)
            execute.assert_not_called()

    def test_existing_missing_cli_requires_action_without_install_replacement(self):
        self.ensure(binary=self.cli)
        self.cli.unlink()
        result = self.ensure()
        self.assertEqual(result["status"], "action_required")
        self.assertFalse(result["managed_installation"])
        self.assertEqual(self.http_calls, [])

    def test_version_probe_has_isolated_home_config_cwd_and_clean_known_auth_env(self):
        record = self.root / "probe.json"
        program = (f"#!{sys.executable}\nimport json,os,sys\n"
                   f"open({str(record)!r},'w').write(json.dumps({{'args':sys.argv[1:],'cwd':os.getcwd(),'env':dict(os.environ)}}))\n"
                   f"print({(VERSION + ' (Claude Code)')!r})\n")
        self.cli.write_text(program)
        injected = {"ANTHROPIC_API_KEY": "private-api-secret", "CLAUDE_CODE_OAUTH_TOKEN": "private-oauth-secret",
                    "NODE_OPTIONS": "--require /private/injection", "BASH_ENV": "/private/shell",
                    "LD_PRELOAD": "/private/injection", "DISABLE_AUTOUPDATER": "0"}
        with mock.patch.dict(os.environ, injected):
            self.ensure(binary=self.cli)
        data = json.loads(record.read_text())
        self.assertEqual(data["args"], ["--version"])
        self.assertEqual(data["env"]["HOME"], data["cwd"])
        self.assertEqual(data["env"]["CLAUDE_CONFIG_DIR"], data["cwd"])
        self.assertEqual(data["env"]["DISABLE_AUTOUPDATER"], "1")
        self.assertEqual(data["env"]["DISABLE_UPDATES"], "1")
        for key in injected.keys() - {"DISABLE_AUTOUPDATER"}:
            self.assertNotIn(key, data["env"])
        self.assertFalse(Path(data["cwd"]).exists())


class ManagedTests(Fixture):
    def test_new_download_is_pinned_verified_and_atomically_published(self):
        result = self.ensure()
        binary = Path(result["binary"])
        self.assertEqual(result["status"], "application_ready")
        self.assertTrue(result["managed_installation"])
        self.assertTrue(result["manifest_signature_verified"])
        self.assertEqual(result["signature_method"], "gpg_manifest")
        self.assertEqual(result["artifact_sha256"], hashlib.sha256(self.artifact).hexdigest())
        self.assertEqual(binary.read_bytes(), self.artifact)
        self.assertEqual(stat.S_IMODE(binary.stat().st_mode), 0o500)
        self.assertEqual(binary.stat().st_nlink, 1)
        self.assertEqual(self.receipt()["version"], VERSION)
        self.assertEqual(list((self.state / "versions").glob(".claude-stage-*")), [])
        self.assertFalse(result["inference_tested"])

    def test_repeat_uses_pinned_metadata_and_binary_without_network(self):
        first = self.ensure()
        calls = list(self.http_calls)
        self.mocks[5].side_effect = AssertionError("repeat must not access the network")
        again = self.ensure()
        self.assertEqual(again, first)
        self.assertEqual(self.http_calls, calls)

    def test_explicit_version_avoids_stable_and_existing_discovery(self):
        self.mocks[2].side_effect = AssertionError("exact-version request must not select unrelated installed CLI")
        result = self.ensure(version=VERSION)
        self.assertEqual(result["version"], VERSION)
        self.assertNotIn(setup.RELEASE_ROOT + "/stable", self.http_calls)

    def test_install_disabled_requires_action_without_network(self):
        result = self.ensure(install_missing=False)
        self.assertEqual(result["required_action"], "native_claude_missing")
        self.assertEqual(self.http_calls, [])

    def test_linux_missing_gpg_requires_action_before_floating_version_lookup(self):
        self.mocks[3].return_value = None
        result = self.ensure()
        self.assertEqual(result["required_action"], "native_claude_requires_gnupg")
        self.assertEqual(self.http_calls, [])
        self.assertFalse((self.state / "selection.json").exists())

    def test_failed_metadata_download_resumes_same_version_without_stable_refresh(self):
        def first_http(url):
            if url.endswith("/manifest.json"):
                raise setup.ClaudeSetupError("official_claude_download_failed")
            return self.http(url)
        self.mocks[5].side_effect = first_http
        with self.assertRaisesRegex(setup.ClaudeSetupError, "download_failed"):
            self.ensure()
        self.mocks[5].side_effect = self.http
        self.ensure()
        self.assertEqual(self.http_calls.count(setup.RELEASE_ROOT + "/stable"), 1)
        with self.assertRaisesRegex(setup.ClaudeSetupError, "already_pinned"):
            self.ensure(version="2.1.312")

    def test_manifest_contract_errors_stop_before_artifact(self):
        original = copy.deepcopy(self.manifest)
        variants = [
            ("version", "2.1.999"), ("platforms", {}),
            ("size", True), ("size", 0), ("size", setup.MAX_BINARY + 1),
            ("checksum", "abcdef"), ("checksum", "A" * 64), ("binary", "../../claude"),
        ]
        for index, (key, value) in enumerate(variants):
            with self.subTest(key=key, value=value):
                self.state = self.root / ("case" + str(index))
                self.manifest = copy.deepcopy(original)
                if key in {"version", "platforms"}:
                    self.manifest[key] = value
                else:
                    self.manifest["platforms"]["linux-x64"][key] = value
                with self.assertRaisesRegex(setup.ClaudeSetupError, "manifest_contract_invalid"):
                    self.ensure()
                self.assert_no_artifact()

    def test_invalid_signed_manifest_is_never_downloaded_or_executed(self):
        self.mocks[4].side_effect = setup.ClaudeSetupError("claude_manifest_signature_invalid")
        with self.assertRaisesRegex(setup.ClaudeSetupError, "signature_invalid"):
            self.ensure()
        self.assert_no_artifact()

    def test_manifest_receipt_changes_stop_instead_of_repinning(self):
        self.ensure()
        receipt = self.receipt()
        receipt["artifact_sha256"] = "0" * 64
        write_json(self.state / "release.json", receipt)
        with self.assertRaisesRegex(setup.ClaudeSetupError, "pinned_release_changed"):
            self.ensure()

    def test_download_checksum_mismatch_cleans_stage_and_never_publishes(self):
        self.artifact = self.artifact.replace(b"2.1.311", b"9.9.999")
        with self.assertRaisesRegex(setup.ClaudeSetupError, "download_checksum_mismatch"):
            self.ensure()
        self.assertEqual(list((self.state / "versions").iterdir()), [])

    def test_download_size_mismatch_cleans_stage(self):
        self.artifact += b"extra"
        with self.assertRaisesRegex(setup.ClaudeSetupError, "content_length_mismatch"):
            self.ensure()
        self.assertEqual(list((self.state / "versions").iterdir()), [])

    def test_stream_cannot_exceed_pinned_size_without_content_length(self):
        previous = self.http
        def oversized(url):
            if url.endswith("/claude"):
                return Response(self.artifact + b"extra", url, size=False)
            return previous(url)
        self.mocks[5].side_effect = oversized
        with self.assertRaisesRegex(setup.ClaudeSetupError, "download_limit_exceeded"):
            self.ensure()
        self.assertEqual(list((self.state / "versions").iterdir()), [])

    def test_valid_hash_but_wrong_cli_version_is_not_published(self):
        self.artifact = fake_cli("2.1.999")
        self.manifest["platforms"]["linux-x64"].update(
            size=len(self.artifact), checksum=hashlib.sha256(self.artifact).hexdigest())
        with self.assertRaisesRegex(setup.ClaudeSetupError, "version_mismatch"):
            self.ensure()
        self.assertEqual(list((self.state / "versions").iterdir()), [])

    def test_missing_managed_binary_is_restored_from_same_pin_only(self):
        first = self.ensure()
        binary = Path(first["binary"])
        binary.unlink()
        self.http_calls.clear()
        second = self.ensure()
        self.assertEqual(second, first)
        self.assertEqual(self.http_calls, [f"{setup.RELEASE_ROOT}/{VERSION}/linux-x64/claude"])
        self.assertEqual(binary.stat().st_nlink, 1)
        self.assertEqual(list((self.state / "versions").glob(".claude-stage-*")), [])

    def test_changed_managed_binary_is_not_overwritten(self):
        result = self.ensure()
        binary = Path(result["binary"])
        binary.chmod(0o700)
        binary.write_bytes(self.artifact.replace(b"2.1.311", b"2.1.999"))
        binary.chmod(0o500)
        self.http_calls.clear()
        with self.assertRaisesRegex(setup.ClaudeSetupError, "checksum_mismatch"):
            self.ensure()
        self.assertEqual(self.http_calls, [])

    def test_missing_managed_receipt_does_not_claim_or_replace_directory(self):
        result = self.ensure()
        binary = Path(result["binary"])
        (binary.parent / "release.json").unlink()
        binary.unlink()
        self.http_calls.clear()
        with self.assertRaisesRegex(setup.ClaudeSetupError, "private_state_invalid"):
            self.ensure()
        self.assertEqual(self.http_calls, [])
        self.assertFalse(binary.exists())

    def test_symlink_or_hardlink_cannot_replace_a_managed_binary(self):
        result = self.ensure()
        binary = Path(result["binary"])
        binary.unlink()
        binary.symlink_to(self.cli)
        with self.assertRaisesRegex(setup.ClaudeSetupError, "private_state_invalid"):
            self.ensure()
        binary.unlink()
        os.link(self.cli, binary)
        with self.assertRaisesRegex(setup.ClaudeSetupError, "properties_changed"):
            self.ensure()

    def test_application_summary_write_failure_resumes_published_binary(self):
        real_write = setup.write_json
        def interrupted(file, data):
            if Path(file).name == "application.json":
                raise OSError("simulated summary write interruption")
            return real_write(file, data)
        with mock.patch.object(setup, "write_json", side_effect=interrupted), self.assertRaises(setup.ClaudeSetupError):
            self.ensure()
        self.http_calls.clear()
        self.assertEqual(self.ensure()["status"], "application_ready")
        self.assertEqual(self.http_calls, [])

    def test_public_or_linked_state_is_refused(self):
        self.state.mkdir(mode=0o755)
        with self.assertRaisesRegex(setup.ClaudeSetupError, "private_state_invalid"):
            self.ensure()
        self.state.rmdir()
        target = private_dir(self.root / "target")
        self.state.symlink_to(target, target_is_directory=True)
        with self.assertRaisesRegex(setup.ClaudeSetupError, "private_state_invalid"):
            self.ensure()
        self.assertEqual(self.http_calls, [])

    def test_macos_without_gpg_reports_actual_verification_method(self):
        self.mocks[1].return_value = "darwin-arm64"
        self.mocks[3].return_value = None
        with mock.patch.object(setup, "_macos_signature") as signature:
            result = self.ensure()
        self.assertEqual(result["signature_method"], "https_manifest+anthropic_codesign+gatekeeper")
        self.assertFalse(result["manifest_signature_verified"])
        self.assertEqual(signature.call_count, 1)
        self.assertFalse(any(url.endswith(".sig") for url in self.http_calls))

    def test_macos_with_gpg_requires_both_signature_systems(self):
        self.mocks[1].return_value = "darwin-x64"
        with mock.patch.object(setup, "_macos_signature") as signature:
            result = self.ensure()
        self.assertEqual(result["signature_method"], "gpg_manifest+anthropic_codesign+gatekeeper")
        self.assertTrue(result["manifest_signature_verified"])
        signature.assert_called_once()

    def test_macos_gatekeeper_failure_does_not_publish_binary(self):
        self.mocks[1].return_value = "darwin-arm64"
        with mock.patch.object(setup, "_macos_signature", side_effect=setup.ClaudeSetupError(
                "claude_macos_gatekeeper_rejected")), self.assertRaisesRegex(setup.ClaudeSetupError, "gatekeeper_rejected"):
            self.ensure()
        self.assertEqual(list((self.state / "versions").iterdir()), [])


class VerificationTests(unittest.TestCase):
    def test_network_allows_only_exact_official_https_contract_paths(self):
        for suffix in ["stable", f"{VERSION}/manifest.json", f"{VERSION}/manifest.json.sig", f"{VERSION}/linux-x64/claude"]:
            url = setup.RELEASE_ROOT + "/" + suffix
            self.assertEqual(setup._public_url(url), url)
        self.assertEqual(setup._public_url(setup.KEY_URL), setup.KEY_URL)
        for url in ["http://downloads.claude.ai/keys/claude-code.asc",
                    "https://downloads.claude.ai.attacker.test/keys/claude-code.asc",
                    "https://user:password@downloads.claude.ai/keys/claude-code.asc",
                    setup.KEY_URL + "?token=secret", setup.KEY_URL + "#fragment",
                    "https://downloads.claude.ai:444/keys/claude-code.asc",
                    setup.RELEASE_ROOT + "/../../secret", setup.RELEASE_ROOT + "/latest",
                    setup.RELEASE_ROOT + f"/{VERSION}/linux-unknown/claude"]:
            with self.subTest(url=url), self.assertRaisesRegex(setup.ClaudeSetupError, "origin"):
                setup._public_url(url)

    def test_redirects_are_disabled_even_to_other_official_locations(self):
        self.assertIsNone(setup._NoRedirect().redirect_request(None, None, 302, "", {}, setup.KEY_URL))
        response = Response(b"body", setup.KEY_URL)
        opener = mock.Mock()
        opener.open.return_value = response
        with mock.patch.object(setup.urllib.request, "build_opener", return_value=opener), self.assertRaisesRegex(
                setup.ClaudeSetupError, "download_response"):
            setup._open_public(setup.RELEASE_ROOT + "/stable")
        self.assertTrue(response.closed)

    def test_failed_https_request_has_safe_reason(self):
        opener = mock.Mock()
        opener.open.side_effect = urllib.error.URLError("private proxy password from environment")
        with mock.patch.object(setup.urllib.request, "build_opener", return_value=opener), self.assertRaisesRegex(
                setup.ClaudeSetupError, "^official_claude_download_failed$"):
            setup._open_public(setup.KEY_URL)

    def test_metadata_cannot_be_empty_or_exceed_limit(self):
        for content in [b"", b"a" * 258]:
            with mock.patch.object(setup, "_open_public", return_value=Response(content)), self.assertRaisesRegex(
                    setup.ClaudeSetupError, "metadata_size_invalid"):
                setup._small(setup.RELEASE_ROOT + "/stable", maximum=256)

    def test_macos_verification_restricts_apple_signer_and_uses_gatekeeper(self):
        identity = ("TeamIdentifier=" + setup.MAC_TEAM_ID + "\nAuthority=" + setup.MAC_AUTHORITY + "\n").encode()
        with mock.patch.object(setup, "_execute", side_effect=[(0, b"", b""), (0, b"", identity), (0, b"", b"")]) as command:
            setup._macos_signature(Path("/private/claude"))
        verify = command.call_args_list[0].args[0]
        self.assertIn("--test-requirement", verify)
        self.assertIn("anchor apple generic", verify[-2])
        self.assertIn(setup.MAC_TEAM_ID, verify[-2])
        self.assertEqual(command.call_args_list[2].args[0][0], "/usr/sbin/spctl")

    def test_macos_wrong_team_or_gatekeeper_rejection_is_fatal(self):
        for identity in [b"TeamIdentifier=WRONG\nAuthority=Developer ID Application: Other\n",
                         ("TeamIdentifier=" + setup.MAC_TEAM_ID + "\nAuthority=Other\n").encode()]:
            with mock.patch.object(setup, "_execute", side_effect=[(0, b"", b""), (0, b"", identity)]), self.assertRaisesRegex(
                    setup.ClaudeSetupError, "signer_identity_mismatch"):
                setup._macos_signature(Path("/private/claude"))
        identity = ("TeamIdentifier=" + setup.MAC_TEAM_ID + "\nAuthority=" + setup.MAC_AUTHORITY + "\n").encode()
        with mock.patch.object(setup, "_execute", side_effect=[(0, b"", b""), (0, b"", identity), (1, b"", b"private rejection")]), self.assertRaisesRegex(
                setup.ClaudeSetupError, "^claude_macos_gatekeeper_rejected$"):
            setup._macos_signature(Path("/private/claude"))

    def test_version_probe_output_limit_and_timeout_are_safe(self):
        with self.assertRaisesRegex(setup.ClaudeSetupError, "output_too_large"):
            setup._execute([sys.executable, "-c", "print('a' * 70000)"])
        with mock.patch.object(subprocess, "run", side_effect=subprocess.TimeoutExpired("private-command", 1)), self.assertRaisesRegex(
                setup.ClaudeSetupError, "^claude_verification_command_failed_or_timed_out$"):
            setup._execute(["unexecuted"])


# Public verification fixtures captured from the official 2.1.311 release URLs.
SIGNED_MANIFEST = b'{\n  "version": "2.1.311",\n  "manifestSignatureEnforcement": "flag",\n  "commit": "e7d3b8365a0ffbe2f5dd032feb28e9fd9c7de025",\n  "buildDate": "2026-10-26T19:03:46Z",\n  "platforms": {\n    "darwin-arm64": {\n      "binary": "claude",\n      "checksum": "85d8c08707fcfd1e78ffa0204eefbc6ec9e4fe22f375fb2767ef85d957ed3161",\n      "size": 276185504\n    },\n    "darwin-x64": {\n      "binary": "claude",\n      "checksum": "d34e1cb82015b050471a97574aa6ea6f698ecf3a97a61c980961f43ad9f838f5",\n      "size": 287420928\n    },\n    "linux-arm64": {\n      "binary": "claude",\n      "checksum": "2e2496c9a8065df93acb0fca2d341f59a6b8777649b2e025ab8c9bcd5eef61f3",\n      "size": 293658808\n    },\n    "linux-x64": {\n      "binary": "claude",\n      "checksum": "86dc1fcc69498159eaf15f446613e847010f9036bfbbdffd4c49350be8489ada",\n      "size": 293776752\n    },\n    "linux-arm64-musl": {\n      "binary": "claude",\n      "checksum": "172150e3f9ea07e8e2e2e29862d7d9a25f5c234d8e909e4063df237665bf09b9",\n      "size": 285822152\n    },\n    "linux-x64-musl": {\n      "binary": "claude",\n      "checksum": "cd40dd327145ee47aa0deacd571801c1d782388f709d71242eee6b91de8ed11f",\n      "size": 287442392\n    },\n    "win32-x64": {\n      "binary": "claude.exe",\n      "checksum": "966f4b2ce962298f5dee6a942e8c47c8f97392e69e728e622319a98b259c0680",\n      "size": 298870432\n    },\n    "win32-arm64": {\n      "binary": "claude.exe",\n      "checksum": "951b5d94bf2a5296db2c442784e68d18fa04dec2d7d2e805aa50e75d618aad5e",\n      "size": 282933920\n    }\n  },\n  "sdkCompat": {\n    "testedWrapperVersions": [\n      "0.3.278",\n      "0.3.280",\n      "0.3.281",\n      "0.3.282",\n      "0.3.283",\n      "0.3.284",\n      "0.3.285",\n      "0.3.286",\n      "0.3.287",\n      "0.3.288",\n      "0.3.289",\n      "0.3.290",\n      "0.3.291",\n      "0.3.292",\n      "0.3.293",\n      "0.3.294",\n      "0.3.295",\n      "0.3.296",\n      "0.3.299",\n      "0.3.300",\n      "0.3.301",\n      "0.3.302",\n      "0.3.303",\n      "0.3.304",\n      "0.3.305",\n      "0.3.306"\n    ],\n    "harnessSchema": 1\n  }\n}\n'
MANIFEST_SIGNATURE = b'-----BEGIN PGP SIGNATURE-----\n\niQIzBAABCgAdFiEEMd3eJN36tnn0LXvSuqkp/xp+ys4FAmrfp6IACgkQuqkp/xp+\nys6y7A/+MvyARVGDqb3W3hjQzXImp4qW+7Y1QMphlsCzwHZlnImVtPO4d+D0TLzM\nInIoPw1UwNgiX6t8QHhRmGh8dp2JrrEKJict4Fcj3TF+W728qZrAI4XHEL1OjWZb\nQAhd28ZRVJu/1MyX4kwQULwt0SPaLxzg7GMMBhkOdqLGaMuXyeuq+82ieMji3Xxm\nZ1Lnkvk1CpH69yreel4NbiJaeut6r8sno/JCoTjniPyMXk0IApuFLeYx66Uaxhq6\nYhOnouPT327oEf5HETT3TUkf3xg4YYpj6m5i92PbtbyJ5EZo+CZRUn/FLWlyZyGu\nDriyR5/OIU2u01YAa60DTuaSoOdbz5+64qTg7zU3H6PZ5dme+doO7ZgUYLYJbjsv\nkxbcLaCOPXwvDWmtwKBcnYIuORM90bla+e/LoZZenIJ75DC9Us36OdZrEGRtpjC+\nxff5tkOqj8/bPMe4eUr7Vmu2ODkcHBtB7KjwDnSTSGsL5dShUv4wwsXi9NOX5GBt\nInPWxKFzVl4MYZLVfeCDY4NM8vKBDTePEhQIGOj8v+VkCR3XA+m3A7Dn0wNUb8sn\nxi9mjbuhsVQa57Pn1RjNOhouUV4WvniwkptXphihA7gB1fDazGnfQa+cITK2fEFe\nixyyoEn3v2aXwXWJ2/khz9QJIMMCtPsKmtxHutN5jq8Bc7XnnpU=\n=Z8VR\n-----END PGP SIGNATURE-----\n'
PUBLIC_KEY = b'-----BEGIN PGP PUBLIC KEY BLOCK-----\n\nmQINBGnK73ABEACnbytJXkjweYrwIr0aLEFRlH+C0nF44KxFc7gQmJ6PjSPMGZAD\ndxZcaixU7zZl8WxEpVO0wLmIH8cf2zGOdyuZg1Yaugk1vHb2b8WBhAGCQJdPgB8W\nXquedepEYtk56uP/gCoTjJDUZluEGBHnlnuujSJ4orxEdhSykEoAUfJZGEILPpMd\nbphFt/Sn+Eb/TxM5jpKPdwnv8AShNF/1mZU1fWTQq9tRKJUakZj04gdaDFElQXak\nCtTij+GT6yoYCARSHwGO+PC/Pr6q4tc+D7LRjxSBvUWDoFSmlqb/PJ1hj9D/7I2O\ne4XXniAPWMR56KvxHlzOzrNQdJujbJdSkCwh1ZijkSd3y8ayW5WYUTGdRab99NUw\nagzlabe/VVF6kzJ0Scn5q3PihB2Y9Bwo0CKnkYk7a7KT77EWv0Kkq+VHmOtqX3a2\nhhX+b6a6ve9rzJ1qZYGj+obv/C3Sx1LzUjAfqVy7RJDf2uAoP5t2g8u/TkSpUxhM\nVEjZBkSxYZhMyzQM6t8IgkUfnSrIPTHixbDWARZ4beMOBjxyPZK1nP7OOrNR3TkK\nJtwLMQAabURCDnL0PjS0iwBTU4jtumBD1XSULyWuoTvMljrpQr1nV1oDyOt0OLqa\nKA2McWtd9PdXhC8y2EIg7TmrTlJLfHYbdmkiCYj4J49Q8HWkN/6WE+RTUwARAQAB\ntD5BbnRocm9waWMgQ2xhdWRlIENvZGUgUmVsZWFzZSBTaWduaW5nIDxzZWN1cml0\neUBhbnRocm9waWMuY29tPokCUQQTAQoAOxYhBDHd3iTd+rZ59C170rqpKf8afsrO\nBQJpyu9wAhsPBQsJCAcCAiICBhUKCQgLAgQWAgMBAh4HAheAAAoJELqpKf8afsrO\nl5IP/2I8X1dFy5xYczWB/coIxGjuzS/V6ByZGZZEJsbr04pmuHiFUykJqPGWGQ6q\nU0YF5iEwvEkaagS5m7DzhSEf3FM3Cgafax/6d70tar9Vr1D+w6uPfxetu7u/WYJp\naolIsdh5fTrBh9zSM1Njl8FM8wG8CwZQjS33Oa7d8cwRkgdUWbt6LXgz+cTQNuBn\nBgW6Ks7oZFI25dfu0ojDR+aDFJg4+4wZoyDLPvJz1SIrJ5WFGs67zsx9SfS3yZnf\nXKmBe+f0dUy+GJ2nFZrXFf99+c0dPEHYO8DCeAHZizjkFrdYtUHdDU0YDYEGkLJa\nbE+pgcpkHf5EvsZzHsyDbl95W/eh7pcXMbwkN+W4CBYUE9X4uHhqzWaC5yAVRWUA\n1BJ9V4LjZfHPLEJt0I3TxzXiEg9/BVeaTYq9RjaxIFo9Nfk158HqJY6SA5jslBlx\nGv/No8u+xVcze2UJyGVfEIUfm92+0UAIkny3+5cuVV0ICzJxXlXj0CnLM9Lt50wE\np3suVwuBEviCbZ08eAH1Ht8gbBdSsiOkIU8CX3v/scwHHx5q0+NBL6xLrQObg13a\ntRXBlKObfElkPN3lTUbUnJOW4U8uSjH8VRP+AujKWMDFe7x0zCs+iYY1mTOvbrTS\n9n3CmZUmbynZ+E/QWNENpW/pDNZdWFy43PASmML5FHu4m9Sn\n=oqMI\n-----END PGP PUBLIC KEY BLOCK-----\n'


@unittest.skipUnless(shutil.which("gpg"), "GnuPG is needed for real signature verification fixtures")
class OfficialSignatureTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.directory = private_dir(Path(self.temp.name).resolve() / "signed-metadata")
        write_private(self.directory / "manifest.json", SIGNED_MANIFEST)
        write_private(self.directory / "manifest.json.sig", MANIFEST_SIGNATURE)
        write_private(self.directory / "claude-code.asc", PUBLIC_KEY)
        self.addCleanup(self.temp.cleanup)

    def test_real_official_manifest_is_verified_by_pinned_anthropic_fingerprint(self):
        with mock.patch.object(setup, "_open_public", side_effect=AssertionError("fixture must stay offline")):
            setup._verify_manifest_signature(self.directory, Path(shutil.which("gpg")))
        self.assertEqual(list(self.directory.glob(".gpg-*")), [])

    def test_tampered_official_manifest_is_rejected_by_real_gpg(self):
        write_private(self.directory / "manifest.json", SIGNED_MANIFEST.replace(b'"2.1.311"', b'"2.1.999"'))
        with self.assertRaisesRegex(setup.ClaudeSetupError, "manifest_signature_invalid"):
            setup._verify_manifest_signature(self.directory, Path(shutil.which("gpg")))
        self.assertEqual(list(self.directory.glob(".gpg-*")), [])

    def test_an_unpinned_signing_identity_is_refused(self):
        with mock.patch.object(setup, "SIGNING_FINGERPRINT", "0" * 40), self.assertRaisesRegex(
                setup.ClaudeSetupError, "signing_key_fingerprint_mismatch"):
            setup._verify_manifest_signature(self.directory, Path(shutil.which("gpg")))

    def test_real_signed_manifest_contract_selects_correct_platform_digest(self):
        release, verified = setup._manifest(self.directory, VERSION, "linux-x64", Path(shutil.which("gpg")))
        self.assertTrue(verified)
        self.assertEqual(release["size"], 293776752)
        self.assertEqual(release["artifact_sha256"], "86dc1fcc69498159eaf15f446613e847010f9036bfbbdffd4c49350be8489ada")
        self.assertEqual(release["manifest_sha256"], hashlib.sha256(SIGNED_MANIFEST).hexdigest())


if __name__ == "__main__":
    unittest.main()
