"""Signing/notarization contracts using synthetic Apple command responses.

These tests do not claim native macOS, a real signing identity or Apple receipt.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import plistlib
import tempfile
import unittest
from unittest import mock
import uuid

SPEC = importlib.util.spec_from_file_location("red_magic_macos_release_test",
    Path(__file__).resolve().parents[1] / "packaging/macos_release.py")
release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release)


class MacReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.root.chmod(0o700)
        self.app = self.root / "Input.app"
        (self.app / "Contents/Resources/app").mkdir(parents=True)
        (self.app / "Contents/Frameworks").mkdir()
        (self.app / "Contents/MacOS").mkdir()
        (self.app / "Contents/MacOS/RedMagic").write_bytes(b"\xcf\xfa\xed\xfeSYNTHETIC_NOT_EXECUTABLE")
        (self.app / "Contents/Resources/app/package.json").write_text('{"name":"red-magic-desktop","version":"4.24.0"}')
        (self.app / "Contents/Info.plist").write_bytes(plistlib.dumps({
            "CFBundleExecutable": "RedMagic", "CFBundleIdentifier": "com.redmagic.workspace.development"}))
        self.config = {"schema": 1, "kind": release.CONFIG_KIND, "app": str(self.app),
                      "output_dir": str(self.root / "new-release"), "identity_sha1": "A" * 40,
                      "team_id": "AB12345678", "bundle_id": "com.example.redmagic", "notary_profile": "synthetic-profile"}
        self.folder = Path(self.config["output_dir"])
        self.commands = []
        self.identifier = str(uuid.uuid4())
        self.apple_state = "Accepted"
        self.wrong_log_hash = False
        self.submit_timeout = False
        self.native = mock.patch.object(release, "_native")
        self.native.start(); self.addCleanup(self.native.stop)
        self.tool = mock.patch.object(release, "_run", side_effect=self.tool_response)
        self.tool.start(); self.addCleanup(self.tool.stop)

    def tool_response(self, argv, **kwargs):
        self.commands.append(list(argv))
        if argv[0] == "security":
            return '  1) ' + "A" * 40 + ' "Developer ID Application: Synthetic Test (AB12345678)"\n', ""
        if argv[:2] == ["codesign", "--display"]:
            return "", "Identifier=com.example.redmagic\nTeamIdentifier=AB12345678\nAuthority=Developer ID Application: Synthetic Test (AB12345678)\nCodeDirectory flags=0x10000(runtime)\nTimestamp=synthetic\n"
        if argv[0] == "ditto":
            Path(argv[-1]).write_bytes(b"SYNTHETIC_ZIP_FOR_CONTRACT_ONLY")
        if argv[:3] == ["xcrun", "notarytool", "submit"]:
            if self.submit_timeout:
                raise release.ReleaseError("apple_tool_timeout")
            return json.dumps({"id": self.identifier}), ""
        if argv[:3] == ["xcrun", "notarytool", "info"]:
            row = release._load(self.folder)
            return json.dumps({"id": self.identifier, "name": row["submission_archive"], "status": self.apple_state}), ""
        if argv[:3] == ["xcrun", "notarytool", "log"]:
            row = release._load(self.folder)
            Path(argv[-1]).write_text(json.dumps({"jobId": self.identifier, "status": self.apple_state,
                "archiveFilename": row["submission_archive"], "sha256": "0" * 64 if self.wrong_log_hash else row["submission_archive_sha256"],
                "issues": []}))
        return "", ""

    def prepared(self):
        return release.execute("prepare", config=self.config)

    def signed(self):
        self.prepared()
        return release.execute("sign", operation_dir=self.folder)

    def submitted(self):
        self.signed()
        return release.execute("submit", operation_dir=self.folder)

    def test_preparation_and_signing_preserve_original_app_and_use_specific_identity(self):
        original = release._tree(self.app)
        self.signed()
        self.assertEqual(release._tree(self.app), original)
        row = release._load(self.folder)
        self.assertEqual(row["state"], "signed")
        signs = [c for c in self.commands if c[:2] == ["codesign", "--force"]]
        self.assertTrue(signs)
        self.assertTrue(all("runtime" in c and "--timestamp" in c and "A" * 40 in c for c in signs))
        self.assertEqual((self.folder / "release.json").stat().st_mode & 0o777, 0o600)

    def test_changed_prepared_app_cannot_be_signed(self):
        self.prepared()
        (self.folder / "Red Magic.app/Contents/Resources/app/package.json").write_text('{"name":"red-magic-desktop","changed":true}')
        before = len(self.commands)
        with self.assertRaises(release.ReleaseError):
            release.execute("sign", operation_dir=self.folder)
        self.assertEqual(len(self.commands), before)

    def test_trailing_directory_separator_stays_usable_after_preparation(self):
        self.config["app"] += "/"
        self.config["output_dir"] += "/"
        self.prepared()
        result = release.execute("status", operation_dir=self.folder)
        self.assertEqual(result["state"], "prepared")
        result = release.execute("sign", operation_dir=self.folder)
        self.assertEqual(result["state"], "signed")

    def test_internal_framework_link_is_allowed_but_external_link_is_rejected(self):
        framework = self.app / "Contents/Frameworks/Test.framework"
        (framework / "Versions/A").mkdir(parents=True)
        (framework / "Versions/A/Test").write_bytes(b"\xcf\xfa\xed\xfeSYNTHETIC")
        (framework / "Versions/Current").symlink_to("A")
        (framework / "Test").symlink_to("Versions/Current/Test")
        self.assertRegex(release._tree(self.app), r"^[a-f0-9]{64}$")
        (framework / "Outside").symlink_to(self.root)
        with self.assertRaises(release.ReleaseError):
            release._tree(self.app)

    def test_full_contract_requires_apple_matching_hash_staple_and_gatekeeper(self):
        self.submitted()
        result = release.execute("query", operation_dir=self.folder)
        self.assertEqual(result["state"], "notarized")
        self.assertTrue(result["apple_log_verified"])
        result = release.execute("staple", operation_dir=self.folder)
        self.assertEqual(result["state"], "release_ready")
        self.assertFalse(result["application_runtime_verified"])
        self.assertFalse(result["backend_lifecycle_verified"])
        self.assertTrue(result["gatekeeper_accepted"])
        self.assertIn(["xcrun", "stapler", "validate", str(self.folder / "Red Magic.app")], self.commands)
        self.assertTrue(any(c[0] == "spctl" for c in self.commands))
        self.assertTrue((self.folder / "apple-notarization-receipt.json").exists())

    def test_submit_timeout_is_durable_and_cannot_be_repeated(self):
        self.signed()
        self.submit_timeout = True
        with self.assertRaises(release.ReleaseError):
            release.execute("submit", operation_dir=self.folder)
        self.assertEqual(release._load(self.folder)["state"], "submission_unknown")
        with self.assertRaises(release.ReleaseError):
            release.execute("submit", operation_dir=self.folder)
        self.assertEqual(sum(c[:3] == ["xcrun", "notarytool", "submit"] for c in self.commands), 1)
        result = release.execute("query", operation_dir=self.folder, submission_id=self.identifier)
        self.assertEqual(result["state"], "notarized")

    def test_wrong_apple_hash_is_rejected_and_cannot_staple(self):
        self.submitted()
        self.wrong_log_hash = True
        with self.assertRaises(release.ReleaseError):
            release.execute("query", operation_dir=self.folder)
        with self.assertRaises(release.ReleaseError):
            release.execute("staple", operation_dir=self.folder)
        self.assertFalse(any(c[:2] == ["xcrun", "stapler"] for c in self.commands))

    def test_pending_or_rejected_is_never_release_ready(self):
        self.submitted()
        self.apple_state = "In Progress"
        result = release.execute("query", operation_dir=self.folder)
        self.assertEqual(result["state"], "notarization_pending")
        self.assertFalse(result["notarized"])
        self.apple_state = "Invalid"
        result = release.execute("query", operation_dir=self.folder)
        self.assertEqual(result["state"], "rejected")
        with self.assertRaises(release.ReleaseError):
            release.execute("staple", operation_dir=self.folder)

    def test_readonly_status_does_not_call_apple_or_resubmit(self):
        self.submitted()
        before = len(self.commands)
        result = release.execute("status", operation_dir=self.folder)
        self.assertTrue(result["recorded_status_only"])
        self.assertEqual(len(self.commands), before)
        self.assertNotIn("config", result)

    def test_stapling_recovery_cannot_substitute_same_team_and_bundle(self):
        self.submitted()
        release.execute("query", operation_dir=self.folder)
        row = release._load(self.folder)
        row["state"] = "stapling"
        release._write(self.folder / "release.json", row)
        (self.folder / "Red Magic.app/Contents/Resources/app/package.json").write_text(
            '{"name":"red-magic-desktop","version":"changed"}')
        before = len(self.commands)
        with self.assertRaises(release.ReleaseError) as error:
            release.execute("staple", operation_dir=self.folder)
        self.assertEqual(error.exception.reason, "signed_app_changed")
        self.assertEqual(len(self.commands), before)
        self.assertEqual(release._load(self.folder)["state"], "stapling")

    def test_duplicate_json_key_and_boolean_schema_are_rejected(self):
        self.prepared()
        target = self.folder / "release.json"
        original = target.read_text()
        target.write_text(original[:-1] + ',"schema":1}')
        with self.assertRaises(release.ReleaseError):
            release.execute("status", operation_dir=self.folder)
        row = json.loads(original)
        row["schema"] = True
        release._write(target, row)
        with self.assertRaises(release.ReleaseError):
            release.execute("status", operation_dir=self.folder)

    def test_record_cannot_redirect_submission_archive_to_arbitrary_file(self):
        self.submitted()
        row = release._load(self.folder)
        row["submission_archive"] = "/tmp/arbitrary.zip"
        release._write(self.folder / "release.json", row)
        with self.assertRaises(release.ReleaseError):
            release.execute("query", operation_dir=self.folder)

    def test_missing_identity_or_fresh_output_blocks_before_app_mutation(self):
        with mock.patch.object(release, "_run", return_value=("", "")):
            with self.assertRaises(release.ReleaseError):
                self.prepared()
        self.assertFalse(self.folder.exists())
        self.folder.mkdir(mode=0o700)
        with self.assertRaises(release.ReleaseError):
            self.prepared()

    def test_non_native_host_is_reported_without_tool_execution(self):
        self.native.stop()
        with mock.patch.object(release.platform, "system", return_value="Linux"):
            with self.assertRaises(release.ReleaseError) as error:
                self.prepared()
        self.assertEqual(error.exception.reason, "native_macos_normal_user_required")
        self.assertFalse(self.commands)
