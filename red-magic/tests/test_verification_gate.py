"""Unit boundaries of the acceptance gate; never recursively run discovery.

The explicit synthetic reports below test policy only. They are not real
browser, Nginx or signing evidence and are never shipped as accepted reports.
"""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import warnings


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("cgk_verification_test", ROOT / "packaging/verify.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


def unit_report(*, uid=None, skipped=(), passed=None):
    passed = sorted(gate.REQUIRED_REAL_TESTS if passed is None else passed)
    skips = [{"test": name, "reason": "explicit unit fixture"} for name in skipped]
    return {"schema": 1, "kind": gate.UNIT_FORMAT, "status": "passed",
            "effective_uid": os.geteuid() if uid is None else uid,
            "resource_warnings_are_errors": True,
            "discovered": len(passed) + len(skips), "run": len(passed) + len(skips),
            "passed": len(passed), "failed": 0, "errors": 0, "skipped": len(skips),
            "passed_tests": passed, "skipped_tests": skips, "failed_tests": [], "error_tests": [],
            "not_run_tests": [], "expected_failures": [], "unexpected_successes": [],
            "unraisable_exceptions": []}


def signing_report():
    return {"schema": 1, "kind": "cgk-release-validation-v1", "status": "passed",
            "stage": "complete", "test_only": True, "production_signing_key_used": False,
            "published_online": False, "temporary_directory_removed": True, "agent_stopped": True}


class VerificationPolicyTests(unittest.TestCase):
    def test_development_skip_is_visible_and_is_not_strict_acceptance(self):
        report = unit_report(skipped=["test_fixture.Checks.test_optional"])
        development = gate.evaluate_tests(report, strict=False, effective_uid=os.geteuid())
        self.assertEqual(development["status"], "passed")
        self.assertFalse(development["strict_required_passed"])
        self.assertEqual(len(development["blocked_skips"]), 1)
        strict = gate.evaluate_tests(report, strict=True, effective_uid=os.geteuid())
        self.assertEqual(strict["status"], "failed")
        self.assertIn("required_tests_skipped", strict["reasons"])

    def test_only_exact_root_case_is_an_exception_only_for_nonroot(self):
        report = unit_report(uid=1000, skipped=[gate.ROOT_ONLY])
        accepted = gate.evaluate_tests(report, strict=True, effective_uid=1000)
        self.assertEqual(accepted["status"], "passed")
        self.assertEqual(accepted["non_root_exceptions"], report["skipped_tests"])
        self.assertEqual(accepted["blocked_skips"], [])
        self.assertTrue(accepted["strict_required_passed"])
        report["effective_uid"] = 0
        denied = gate.evaluate_tests(report, strict=True, effective_uid=0)
        self.assertEqual(denied["status"], "failed")
        self.assertEqual(denied["non_root_exceptions"], [])
        report["effective_uid"] = 1000
        report["skipped_tests"][0]["test"] += "_similar_but_different"
        self.assertEqual(gate.evaluate_tests(report, strict=True, effective_uid=1000)["status"], "failed")

    def test_a_deleted_required_real_test_cannot_make_the_gate_pass(self):
        missing = sorted(gate.REQUIRED_REAL_TESTS)[0]
        report = unit_report(passed=gate.REQUIRED_REAL_TESTS - {missing})
        result = gate.evaluate_tests(report, strict=True, effective_uid=os.geteuid())
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["required_real_missing"], [missing])

    def test_an_unraisable_resource_warning_fails_even_if_tests_report_success(self):
        report = unit_report()
        report["unraisable_exceptions"] = [{"type": "ResourceWarning"}]
        for strict in (False, True):
            with self.subTest(strict=strict):
                self.assertEqual(gate.evaluate_tests(report, strict=strict, effective_uid=os.geteuid())["status"], "failed")

    def test_unexecuted_and_expected_failure_cases_cannot_complete_strict_gate(self):
        for field in ("not_run_tests", "expected_failures", "unexpected_successes"):
            report = unit_report()
            report[field] = ["test_fixture.Checks.test_unfinished"]
            report["discovered"] += 1
            with self.subTest(field=field):
                self.assertEqual(gate.evaluate_tests(report, strict=True, effective_uid=os.geteuid())["status"], "failed")

    def test_report_contract_is_fail_closed_for_invalid_counts_and_outcomes(self):
        changes = [
            {"resource_warnings_are_errors": False}, {"run": True}, {"passed": 0},
            {"failed": 1}, {"effective_uid": "1000"}, {"skipped_tests": ["not a record"]},
            {"failed_tests": [sorted(gate.REQUIRED_REAL_TESTS)[0]], "failed": 1},
            {"passed_tests": sorted(gate.REQUIRED_REAL_TESTS) * 2}, {"unraisable_exceptions": "invalid"},
        ]
        for change in changes:
            with self.subTest(change=change):
                report = unit_report()
                report.update(change)
                result = gate.evaluate_tests(report, strict=True, effective_uid=os.geteuid())
                self.assertEqual(result["status"], "failed")

    def test_signing_requires_exit_zero_and_complete_real_cleanup_contract(self):
        report = signing_report()
        self.assertTrue(gate.evaluate_signing(0, report))
        self.assertFalse(gate.evaluate_signing(1, report))
        for field, value in (("status", "skipped"), ("status", "failed"), ("stage", "key_generation"),
                             ("test_only", False), ("production_signing_key_used", True),
                             ("published_online", True), ("temporary_directory_removed", False),
                             ("agent_stopped", False)):
            with self.subTest(field=field, value=value):
                self.assertFalse(gate.evaluate_signing(0, {**report, field: value}))
        self.assertFalse(gate.evaluate_signing(0, {"status": "passed"}))


class VerificationWorkerTests(unittest.TestCase):
    def run_fixture(self, cases):
        """Run only this explicit suite; discovery is replaced, never recursive."""
        with tempfile.TemporaryDirectory() as directory:
            report = Path(directory) / "unit.json"
            previous_cwd, previous_path = Path.cwd(), list(sys.path)
            try:
                with warnings.catch_warnings(), contextlib.redirect_stderr(io.StringIO()), \
                        mock.patch.object(gate.unittest.defaultTestLoader, "discover", return_value=unittest.TestSuite(cases)):
                    code = gate._worker_main(Path(directory), report)
                return code, json.loads(report.read_bytes())
            finally:
                os.chdir(previous_cwd)
                sys.path[:] = previous_path

    def test_worker_public_permission_fixture_uses_022_and_restores_private_caller_umask(self):
        from provisioning.common import SetupError

        observed = []
        class PublicPermissionCase(unittest.TestCase):
            def test_public_directory_is_rejected(self):
                directory = Path.cwd() / "deliberately-public-state"
                directory.mkdir(mode=0o755)
                observed.append(directory.stat().st_mode & 0o777)
                self.assertEqual(observed[-1], 0o755)
                with self.assertRaises(SetupError):
                    gate.private_dir(directory)

        previous = os.umask(0o077)
        try:
            code, report = self.run_fixture([PublicPermissionCase("test_public_directory_is_rejected")])
            restored = os.umask(0o077)
        finally:
            os.umask(previous)
        self.assertEqual(observed, [0o755])
        self.assertEqual(code, 0)
        self.assertEqual(report["passed"], 1)
        self.assertEqual(report["fixture_umask"], "0022")
        self.assertEqual(restored, 0o077)

    def test_worker_turns_ordinary_resource_warning_into_test_error(self):
        class WarningCase(unittest.TestCase):
            def test_warning(self):
                warnings.warn("explicit unit fixture", ResourceWarning)
        code, report = self.run_fixture([WarningCase("test_warning")])
        self.assertEqual(code, 1)
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["errors"], 1)
        self.assertEqual(report["passed"], 0)

    def test_worker_records_unraisable_destructor_warning_as_failure(self):
        class WarningCase(unittest.TestCase):
            def test_warning(self):
                class LeakFixture:
                    def __del__(self):
                        warnings.warn("explicit unit fixture", ResourceWarning)
                fixture = LeakFixture()
                del fixture
        code, report = self.run_fixture([WarningCase("test_warning")])
        self.assertEqual(code, 1)
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["unraisable_exceptions"], [{"type": "ResourceWarning"}])

    def test_setupclass_skip_reports_each_discovered_case_as_unexecuted_skip(self):
        class MissingEnvironmentCase(unittest.TestCase):
            @classmethod
            def setUpClass(cls):
                raise unittest.SkipTest("explicit missing environment fixture")
            def test_first(self):
                self.fail("never executed")
            def test_second(self):
                self.fail("never executed")
        code, report = self.run_fixture([MissingEnvironmentCase("test_first"), MissingEnvironmentCase("test_second")])
        self.assertEqual(code, 0)
        self.assertEqual((report["discovered"], report["run"], report["passed"], report["skipped"]), (2, 0, 0, 2))
        self.assertEqual(report["not_run_tests"], [])
        self.assertEqual(len(report["skipped_tests"]), 2)
        self.assertEqual(gate.evaluate_tests(report, strict=True, effective_uid=os.geteuid())["status"], "failed")


class VerificationSourceTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.directory = Path(self.temporary.name)
        self.source = self.directory / "source"
        self.source.mkdir(mode=0o700)
        for name in gate.builder.REQUIRED:
            (self.source / name).write_text("VERSION = '4.5.1'\n" if name == "oneclick.py" else "# unit fixture\n")
        (self.source / "README.md").write_text("Unit fixture, never executed.\n")
        (self.source / "SHA256SUMS").write_text("derived fixture\n")
        self.expected = gate.source_inventory(self.source)

    def verified_report(self):
        return {"schema": 1, "kind": gate.FORMAT, "status": "passed", "strict": True,
                "strict_required_passed": True, "verified_source_unchanged": True,
                "source_snapshot_used": True, "source": self.expected,
                "effective_uid": os.geteuid(), "tests": unit_report(),
                "signing": signing_report(), "signing_returncode": 0}

    def test_inventory_is_sorted_complete_and_ignores_only_derived_manifest(self):
        rows = self.expected["files"]
        self.assertEqual([row["path"] for row in rows], sorted(row["path"] for row in rows))
        self.assertEqual({row["path"] for row in rows}, gate.builder.REQUIRED | {"README.md"})
        self.assertTrue(all(set(row) == {"path", "sha256", "size"} for row in rows))
        (self.source / "SHA256SUMS").write_text("recomputed\n")
        gate.assert_source_unchanged(self.source, self.expected)

    def test_changed_added_and_deleted_shipped_bytes_invalidate_report(self):
        name = self.source / "README.md"
        original = name.read_bytes()
        name.write_bytes(original + b"changed\n")
        with self.assertRaises(gate.VerificationError):
            gate.assert_source_unchanged(self.source, self.expected)
        name.write_bytes(original)
        extra = self.source / "NEW.md"
        extra.write_text("added after acceptance")
        with self.assertRaises(gate.VerificationError):
            gate.assert_source_unchanged(self.source, self.expected)
        extra.unlink()
        name.unlink()
        with self.assertRaises(gate.VerificationError):
            gate.assert_source_unchanged(self.source, self.expected)

    def test_same_verified_bytes_at_a_different_staging_path_are_accepted(self):
        staged = self.directory / "staged"
        gate._copy_snapshot(self.source, self.expected, staged)
        self.assertNotEqual(str(staged), self.expected["path"])
        result = gate.assert_source_unchanged(staged, self.expected)
        self.assertEqual(result["digest"], self.expected["digest"])
        self.assertEqual(staged.stat().st_mode & 0o777, 0o700)

    def test_verified_report_checks_original_source_before_candidate_use(self):
        report_dir = self.directory / "reports"
        gate.write_json(report_dir / "report.json", self.verified_report())
        self.assertEqual(gate.read_verified_report(report_dir)["status"], "passed")
        (self.source / "README.md").write_text("different bytes after verification")
        with self.assertRaises(gate.VerificationError):
            gate.read_verified_report(report_dir)

    def test_development_failed_and_incomplete_reports_cannot_authorize_candidate(self):
        report_dir = self.directory / "reports"
        for change in ({"strict": False}, {"status": "failed"}, {"strict_required_passed": False},
                       {"verified_source_unchanged": False}, {"source_snapshot_used": False},
                       {"signing_returncode": 1}, {"signing": {"status": "passed"}}):
            with self.subTest(change=change):
                gate.write_json(report_dir / "report.json", {**self.verified_report(), **change})
                with self.assertRaises(gate.VerificationError):
                    gate.read_verified_report(report_dir)

    def test_ambiguous_or_publicly_readable_report_is_rejected(self):
        report_dir = self.directory / "reports"
        report_file = report_dir / "report.json"
        data = json.dumps(self.verified_report())
        gate.write_private(report_file, data[:-1] + ', "strict": true}')
        with self.assertRaises(gate.VerificationError):
            gate.read_verified_report(report_dir)
        gate.write_json(report_file, self.verified_report())
        report_file.chmod(0o644)
        with self.assertRaises(gate.VerificationError):
            gate.read_verified_report(report_dir)

    def test_report_directory_cannot_cover_source_or_overwrite_prior_evidence(self):
        for report_dir in (self.source, self.source / "new-report", self.directory):
            with self.subTest(report_dir=report_dir), mock.patch.object(gate.subprocess, "run") as run:
                with self.assertRaises(gate.VerificationError):
                    gate.verify(source=self.source, report_dir=report_dir)
                run.assert_not_called()
        report_dir = self.directory / "previous-report"
        gate.write_private(report_dir / "report.json", b"preserve previous evidence")
        with self.assertRaises(gate.VerificationError):
            gate.verify(source=self.source, report_dir=report_dir)
        self.assertEqual((report_dir / "report.json").read_bytes(), b"preserve previous evidence")

    def subprocess_fixture(self, *, changed=None, signing_exit=0, signing_status="passed"):
        calls = []
        def run(arguments, **kwargs):
            calls.append((arguments, kwargs))
            if "-c" in arguments:
                gate.write_json(Path(arguments[-1]), unit_report())
                if changed:
                    changed()
            else:
                kwargs["stdout"].write(json.dumps({**signing_report(), "status": signing_status}).encode())
            return subprocess.CompletedProcess(arguments, 0 if "-c" in arguments else signing_exit)
        return calls, run

    def test_coordinator_uses_private_snapshot_opt_in_and_no_production_signing_arguments(self):
        calls, run = self.subprocess_fixture()
        report_dir = self.directory / "reports"
        with mock.patch.object(gate.subprocess, "run", side_effect=run), \
                mock.patch.dict(os.environ, {"CGK_TEST_CHROMIUM": "", "GATEWAY_TEST_NGINX": ""}), \
                mock.patch.object(gate.shutil, "which", return_value="/fixture/nginx"):
            report = gate.verify(source=self.source, strict=True, report_dir=report_dir)
        self.assertEqual(report["status"], "passed")
        self.assertTrue(report["strict_required_passed"])
        self.assertEqual(len(calls), 2)
        snapshot = Path(calls[0][0][-2])
        self.assertNotEqual(snapshot, self.source)
        self.assertFalse(snapshot.exists())
        self.assertEqual(calls[0][1]["env"]["CGK_TEST_CHROMIUM"], "1")
        self.assertEqual(calls[0][1]["env"]["GATEWAY_TEST_NGINX"], "/fixture/nginx")
        self.assertEqual(calls[1][0][-2:], ["--source", str(snapshot)])
        self.assertTrue(report["verified_source_unchanged"])
        for file in report_dir.iterdir():
            self.assertEqual(file.stat().st_mode & 0o777, 0o600)

    def test_changed_source_between_test_and_signing_is_failed_before_signing(self):
        calls, run = self.subprocess_fixture(changed=lambda: (self.source / "README.md").write_text("changed"))
        with mock.patch.object(gate.subprocess, "run", side_effect=run):
            report = gate.verify(source=self.source, strict=True, report_dir=self.directory / "reports")
        self.assertEqual(report["status"], "failed")
        self.assertEqual(len(calls), 1)
        self.assertFalse(report["strict_required_passed"])
        self.assertIn("source_or_environment_changed", report["reasons"])

    def test_signing_nonzero_exit_or_skipped_status_cannot_be_strict_success(self):
        for number, (exitcode, status) in enumerate(((1, "passed"), (0, "skipped"))):
            calls, run = self.subprocess_fixture(signing_exit=exitcode, signing_status=status)
            with self.subTest(exitcode=exitcode, status=status), mock.patch.object(gate.subprocess, "run", side_effect=run):
                report = gate.verify(source=self.source, strict=True, report_dir=self.directory / ("reports-" + str(number)))
            self.assertEqual(report["status"], "failed")
            self.assertFalse(report["strict_required_passed"])
            self.assertIn("real_signing_acceptance_failed", report["reasons"])

    def test_timeout_is_failed_with_report_and_removes_source_snapshot(self):
        calls = []
        def timed_out(arguments, **kwargs):
            calls.append(arguments)
            raise subprocess.TimeoutExpired(arguments, 1800)
        with mock.patch.object(gate.subprocess, "run", side_effect=timed_out):
            report = gate.verify(source=self.source, strict=True, report_dir=self.directory / "reports")
        self.assertEqual(report["status"], "failed")
        self.assertFalse(Path(calls[0][-2]).exists())
        self.assertIn("acceptance_process_failed", report["reasons"])

    def test_development_mode_never_calls_real_signing_or_creates_strict_record(self):
        calls, run = self.subprocess_fixture()
        with mock.patch.object(gate.subprocess, "run", side_effect=run):
            report = gate.verify(source=self.source, strict=False, report_dir=self.directory / "reports")
        self.assertEqual(report["status"], "passed")
        self.assertEqual(len(calls), 1)
        self.assertFalse(report["strict_required_passed"])
        self.assertEqual(report["signing"]["status"], "not_run")

    def test_cli_failure_returns_one_and_does_not_dump_full_source_inventory(self):
        captured = io.StringIO()
        report = {"status": "failed", "source": self.expected, "tests": unit_report()}
        before = os.umask(0o022)
        self.addCleanup(os.umask, before)
        with mock.patch.object(gate, "verify", return_value=report), contextlib.redirect_stdout(captured):
            self.assertEqual(gate.main(["--strict"]), 1)
        value = json.loads(captured.getvalue())
        self.assertNotIn("source", value)
        self.assertNotIn("passed_tests", value["tests"])
        self.assertEqual(os.umask(0o022), 0o022)


if __name__ == "__main__":
    unittest.main()
