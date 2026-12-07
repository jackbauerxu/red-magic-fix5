"""Publisher gate and artifact boundaries with explicit test-only signatures.

Synthetic reports/crypto here exercise policy and file handling only. They are
never evidence that a browser, production signer, or real rollout passed.
"""
import contextlib
import copy
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("red_magic_publisher_gate_tests", ROOT / "packaging/release_sign.py")
publisher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publisher)
verification = publisher._verification()


class PublisherGateTests(unittest.TestCase):
    def setUp(self):
        self.old_umask = os.umask(0o077)
        self.addCleanup(os.umask, self.old_umask)
        temporary = tempfile.TemporaryDirectory(prefix="red-magic-publisher-gate-unit-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.source = publisher.private_dir(self.root / "source")
        self.report_dir = publisher.private_dir(self.root / "report")
        self.output = self.root / "output"
        self.home = self.root / "publisher"
        self.pin = "A" * 40
        self.version = verification.builder.VERSION
        for name in publisher.release.REQUIRED:
            content = ('VERSION = "' + self.version + '"\n').encode() if name in {
                "oneclick.py", "easy.py", "updates.py", "gateway.py"} else b"# explicit unit fixture\n"
            publisher.write_private(self.source / name, content)
        passed = sorted(verification.REQUIRED_REAL_TESTS)
        tests = {"schema": 1, "kind": verification.UNIT_FORMAT, "status": "passed",
                 "effective_uid": os.geteuid(), "resource_warnings_are_errors": True,
                 "discovered": len(passed), "run": len(passed), "passed": len(passed),
                 "failed": 0, "errors": 0, "skipped": 0, "passed_tests": passed,
                 "skipped_tests": [], "failed_tests": [], "error_tests": [], "not_run_tests": [],
                 "expected_failures": [], "unexpected_successes": [], "unraisable_exceptions": []}
        self.report = {"schema": 1, "kind": verification.FORMAT, "status": "passed", "strict": True,
                       "strict_required_passed": True, "verified_source_unchanged": True,
                       "source_snapshot_used": True, "effective_uid": os.geteuid(),
                       "tests": tests, "signing_returncode": 0,
                       "signing": {"schema": 1, "kind": "cgk-release-validation-v1", "status": "passed",
                                   "stage": "complete", "test_only": True, "production_signing_key_used": False,
                                   "published_online": False, "temporary_directory_removed": True,
                                   "agent_stopped": True},
                       "source": verification.source_inventory(self.source)}
        self.save_report()
        self.password = mock.Mock(return_value="TEST_ONLY_PRIVATE_PASSWORD_SENTINEL")
        self.addCleanup(mock.patch.stopall)
        mock.patch.object(publisher, "_verification", return_value=verification).start()
        self.fingerprint = mock.patch.object(publisher, "fingerprint", return_value=self.pin).start()
        mock.patch.object(publisher.release, "_gpg", return_value="TEST_ONLY_GPG").start()
        mock.patch.object(publisher.release, "verify_signature", side_effect=self.verify_fixture).start()
        mock.patch.object(publisher, "_signing_run", side_effect=self.sign_fixture).start()

    def save_report(self, report=None):
        publisher.write_private(self.report_dir / "report.json", json.dumps(self.report if report is None else report))

    def sign_fixture(self, arguments, **kwargs):
        if "--export" in arguments:
            return b"TEST ONLY PUBLIC KEY, NOT CRYPTOGRAPHIC EVIDENCE"
        if "--detach-sign" in arguments:
            content = Path(arguments[-1]).read_bytes()
            destination = Path(arguments[arguments.index("--output") + 1])
            publisher.write_private(destination, b"TEST ONLY SIGNATURE " + publisher.release._sha(content).encode())
            return b""
        raise AssertionError("Unexpected test signing operation")

    def verify_fixture(self, key, pin, manifest, signature):
        if pin != self.pin or signature != b"TEST ONLY SIGNATURE " + publisher.release._sha(manifest).encode():
            raise publisher.release.ReleaseError("signature_invalid")

    def build(self, **changes):
        values = {"source": self.source, "output": self.output, "home": self.home,
                  "expected_fingerprint": self.pin, "report_dir": self.report_dir,
                  "version": self.version, "sequence": 1, "passphrase_provider": self.password}
        values.update(changes)
        return publisher.build(**values)

    def assert_clean(self):
        self.assertFalse(self.output.exists())
        self.assertFalse(list(self.root.glob(".red-magic-verified-publish-*")))

    def test_development_failure_and_incomplete_reports_refuse_before_key_or_password(self):
        for change in ({"strict": False}, {"status": "failed"}, {"strict_required_passed": False},
                       {"verified_source_unchanged": False}, {"source_snapshot_used": False},
                       {"signing_returncode": 1}, {"signing": {"status": "not_run"}}):
            with self.subTest(change=change):
                self.save_report({**self.report, **change})
                with self.assertRaises(publisher.PublisherGateError):
                    self.build()
                self.password.assert_not_called()
                self.fingerprint.assert_not_called()
                self.assert_clean()

    def test_required_browser_skip_cannot_be_hidden_by_success_flags(self):
        report = copy.deepcopy(self.report)
        test = next(name for name in report["tests"]["passed_tests"] if "test_web_browser" in name)
        report["tests"]["passed_tests"].remove(test)
        report["tests"]["passed"] -= 1
        report["tests"]["skipped"] = 1
        report["tests"]["skipped_tests"] = [{"test": test, "reason": "explicit unit fixture"}]
        self.save_report(report)
        with self.assertRaises(publisher.PublisherGateError):
            self.build()
        self.password.assert_not_called()
        self.fingerprint.assert_not_called()

    def test_duplicate_json_and_missing_report_refuse_before_password(self):
        file = self.report_dir / "report.json"
        for raw in (b'{"strict":true,"strict":false}', None):
            if raw is None:
                file.unlink()
            else:
                publisher.write_private(file, raw)
            with self.subTest(raw=raw), self.assertRaises(publisher.PublisherGateError):
                self.build()
            self.password.assert_not_called()
            self.assert_clean()

    def test_changed_or_added_source_refuses_before_password(self):
        publisher.write_private(self.source / "README.md", b"not in accepted source")
        with self.assertRaises(publisher.PublisherGateError):
            self.build()
        self.password.assert_not_called()
        self.fingerprint.assert_not_called()
        self.assert_clean()

    def test_version_mismatch_refuses_before_password(self):
        with self.assertRaises(publisher.PublisherGateError):
            self.build(version="99.0.1")
        self.password.assert_not_called()
        self.assert_clean()

    def test_report_original_source_change_blocks_identical_alternate_copy(self):
        alternate = publisher.private_dir(self.root / "alternate")
        verification._copy_snapshot(self.source, self.report["source"], alternate)
        publisher.write_private(self.source / "README.md", b"report origin changed")
        with self.assertRaises(publisher.PublisherGateError):
            self.build(source=alternate)
        self.password.assert_not_called()
        self.assert_clean()

    def test_readonly_preflight_never_reads_keys_or_creates_output(self):
        result = publisher.preflight(self.source, self.report_dir)
        self.assertEqual(result["status"], "ready_for_signing")
        self.assertFalse(result["signed"])
        self.assertFalse(result["published_online"])
        self.assertEqual(result["source_digest"], self.report["source"]["digest"])
        self.password.assert_not_called()
        self.fingerprint.assert_not_called()
        self.assert_clean()

    def test_source_race_while_copying_snapshot_refuses_before_password(self):
        original = verification._copy_snapshot
        def changed(source, expected, destination):
            publisher.write_private(source / "README.md", b"changed before snapshot copy")
            return original(source, expected, destination)
        with mock.patch.object(verification, "_copy_snapshot", side_effect=changed), \
                self.assertRaises(publisher.PublisherGateError):
            self.build()
        self.password.assert_not_called()
        self.fingerprint.assert_not_called()
        self.assert_clean()

    def test_wrong_publisher_refuses_before_password(self):
        self.fingerprint.return_value = "B" * 40
        with self.assertRaises(publisher.PublisherGateError):
            self.build()
        self.password.assert_not_called()
        self.assert_clean()

    def test_invalid_release_parameters_refuse_before_password(self):
        for values in ({"sequence": True}, {"sequence": 0}, {"rollout_percent": 101},
                       {"rollout_percent": False}, {"channel": "unknown"},
                       {"lifetime_days": 0}, {"expected_fingerprint": "short"}):
            with self.subTest(values=values), self.assertRaises(publisher.PublisherGateError):
                self.build(**values)
            self.password.assert_not_called()
            self.assert_clean()

    def test_existing_and_unsafe_output_never_overwrites_or_prompts(self):
        self.output.mkdir(mode=0o700)
        marker = self.output / "keep"
        marker.write_bytes(b"preserve")
        for output in (self.output, self.source / "release", self.report_dir / "release", self.root / "absent" / "out"):
            with self.subTest(output=output), self.assertRaises(publisher.PublisherGateError):
                self.build(output=output)
            self.password.assert_not_called()
        self.assertEqual(marker.read_bytes(), b"preserve")

    def test_key_home_inside_report_refuses_before_password(self):
        with self.assertRaises(ValueError):
            self.build(home=self.report_dir / "keys")
        self.password.assert_not_called()
        self.assert_clean()

    def test_source_change_during_password_prompt_never_signs(self):
        def password():
            publisher.write_private(self.source / "README.md", b"changed while waiting for operator")
            return "test-only-secret"
        with mock.patch.object(publisher, "_build") as low, self.assertRaises(publisher.PublisherGateError):
            self.build(passphrase_provider=password)
        low.assert_not_called()
        self.assert_clean()

    def test_empty_password_and_operator_cancellation_leave_no_output(self):
        for provider, expected in ((lambda: "", publisher.PublisherGateError),
                                   (mock.Mock(side_effect=KeyboardInterrupt), KeyboardInterrupt)):
            with self.subTest(expected=expected), mock.patch.object(publisher, "_build") as low, \
                    self.assertRaises(expected):
                self.build(passphrase_provider=provider)
            low.assert_not_called()
            self.assert_clean()

    def test_complete_snapshot_is_checked_before_password_and_real_archive_matches_report(self):
        original = publisher._build
        observed = []
        def sign(staged, signed, *args, **kwargs):
            observed.append(staged)
            self.assertNotEqual(staged, self.source)
            verification.assert_source_unchanged(staged, self.report["source"])
            self.password.assert_called_once()
            return original(staged, signed, *args, **kwargs)
        with mock.patch.object(publisher, "_build", side_effect=sign):
            result = self.build()
        self.assertEqual(result["status"], "signed")
        self.assertTrue(result["strict_verification_passed"])
        self.assertTrue(result["source_snapshot_used"])
        self.assertFalse(result["published_online"])
        self.assertEqual(result["source_digest"], self.report["source"]["digest"])
        self.assertFalse(observed[0].exists())
        manifest = publisher.release.validate_manifest(Path(result["manifest"]).read_bytes())
        contents = publisher.release.unpack_verified(Path(result["archive"]).read_bytes(), manifest)
        for row in self.report["source"]["files"]:
            self.assertEqual(contents[row["path"]], (self.source / row["path"]).read_bytes())
        self.assertEqual({p.name for p in self.output.iterdir()}, {
            "manifest.json", "manifest.json.asc", manifest["artifact"]["filename"], "publisher.asc", "verification-report.json"})
        for file in self.output.iterdir():
            self.assertEqual(file.stat().st_mode & 0o777, 0o600)
            self.assertEqual(file.stat().st_nlink, 1)
            self.assertNotIn(b"TEST_ONLY_PRIVATE_PASSWORD_SENTINEL", file.read_bytes())

    def test_original_source_change_during_signing_leaves_no_publishable_directory(self):
        original = publisher._build
        def changed(*args, **kwargs):
            result = original(*args, **kwargs)
            publisher.write_private(self.source / "README.md", b"changed during signing")
            return result
        with mock.patch.object(publisher, "_build", side_effect=changed), \
                self.assertRaises(publisher.PublisherGateError):
            self.build()
        self.assert_clean()

    def test_changed_snapshot_is_not_accepted_using_its_own_new_manifest(self):
        original = publisher._build
        def changed(staged, *args, **kwargs):
            publisher.write_private(staged / "README.md", b"extra unsigned-by-report source")
            return original(staged, *args, **kwargs)
        with mock.patch.object(publisher, "_build", side_effect=changed), \
                self.assertRaises(publisher.PublisherGateError):
            self.build()
        self.assert_clean()

    def test_unexpected_signing_output_is_not_distributed(self):
        original = publisher._build
        def extra(staged, signed, *args, **kwargs):
            result = original(staged, signed, *args, **kwargs)
            publisher.write_private(signed / "private.log", b"never distribute")
            return result
        with mock.patch.object(publisher, "_build", side_effect=extra), \
                self.assertRaises(publisher.PublisherGateError):
            self.build()
        self.assert_clean()

    def test_published_artifact_uses_verified_bytes_even_if_temporary_file_changes(self):
        original = publisher.release.unpack_verified
        changed = []
        def mutate_after_validation(raw, manifest):
            result = original(raw, manifest)
            for directory in self.root.glob(".red-magic-verified-publish-*"):
                file = directory / "signed" / manifest["artifact"]["filename"]
                if file.exists():
                    publisher.write_private(file, b"UNVERIFIED LATE FILE CHANGE")
                    changed.append(file)
            return result
        with mock.patch.object(publisher.release, "unpack_verified", side_effect=mutate_after_validation):
            result = self.build()
        self.assertTrue(changed)
        manifest = publisher.release.validate_manifest(Path(result["manifest"]).read_bytes())
        self.assertEqual(publisher.release._sha(Path(result["archive"]).read_bytes()), manifest["artifact"]["sha256"])
        original(Path(result["archive"]).read_bytes(), manifest)

    def test_signed_manifest_cannot_silently_change_operator_rollout(self):
        original = publisher._build
        def changed(*args, **kwargs):
            kwargs["rollout_percent"] = 100
            return original(*args, **kwargs)
        with mock.patch.object(publisher, "_build", side_effect=changed), \
                self.assertRaises(publisher.PublisherGateError):
            self.build(rollout_percent=10)
        self.assert_clean()

    def test_signing_failure_is_not_published(self):
        with mock.patch.object(publisher, "_signing_run", side_effect=ValueError("test signing failure")), \
                self.assertRaises(ValueError):
            self.build()
        self.assert_clean()

    def test_output_appearing_during_signing_is_preserved(self):
        original = publisher._build
        def appeared(*args, **kwargs):
            result = original(*args, **kwargs)
            self.output.mkdir(mode=0o700)
            (self.output / "keep").write_bytes(b"concurrent user file")
            return result
        with mock.patch.object(publisher, "_build", side_effect=appeared), self.assertRaises(FileExistsError):
            self.build()
        self.assertEqual((self.output / "keep").read_bytes(), b"concurrent user file")
        self.assertEqual([p.name for p in self.output.iterdir()], ["keep"])

    def test_publication_failure_cleans_only_its_new_output(self):
        with mock.patch.object(publisher, "_write_new", side_effect=OSError("test disk error")), \
                self.assertRaises(OSError):
            self.build()
        self.assert_clean()

    def test_source_change_during_publication_removes_failed_output(self):
        original = publisher._write_new
        def changed(*args, **kwargs):
            result = original(*args, **kwargs)
            publisher.write_private(self.source / "README.md", b"changed in publication window")
            return result
        with mock.patch.object(publisher, "_write_new", side_effect=changed), \
                self.assertRaises(publisher.PublisherGateError):
            self.build()
        self.assert_clean()

    def test_public_cli_requires_report_and_rejects_development_before_password(self):
        arguments = ["build", "--source", str(self.source), "--output", str(self.output),
                     "--home", str(self.home), "--fingerprint", self.pin,
                     "--version", self.version, "--sequence", "1"]
        with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
            publisher.main(arguments)
        self.assertEqual(error.exception.code, 2)
        self.save_report({**self.report, "strict": False})
        with contextlib.redirect_stderr(io.StringIO()) as stderr, \
                mock.patch.object(publisher, "_passphrase") as password:
            code = publisher.main(arguments + ["--report-dir", str(self.report_dir)])
        self.assertEqual(code, 1)
        self.assertIn("严格验收", stderr.getvalue())
        password.assert_not_called()
        self.assert_clean()


if __name__ == "__main__":
    unittest.main()
