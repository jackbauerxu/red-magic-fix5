#!/usr/bin/env python3
"""Run reproducible development checks or a strict release acceptance gate.

Tests and signing run in a private source snapshot. The original source must
still match when the report is written and when a candidate builder consumes
it. Reports never turn missing browsers, missing crypto, or skipped checks into
release acceptance. No third-party library is required by this coordinator.
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import gc
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
import warnings


SOURCE = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SOURCE))
from provisioning.common import json_object, path, private_dir, read_private, write_json, write_private

spec = importlib.util.spec_from_file_location("cgk_verification_builder", SOURCE / "packaging/build_oneclick.py")
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)

FORMAT = "cgk-verification-v1"
UNIT_FORMAT = "cgk-unittest-results-v1"
ROOT_ONLY = "test_oneclick_launcher.LauncherTests.test_root_native_client_refused_before_payload"
REQUIRED_REAL_TESTS = frozenset({
    "test_nginx_live.RealNginxIngressTests.test_real_authentication_header_filter_and_query_identity_boundary",
    "test_nginx_live.RealNginxIngressTests.test_stream_holds_per_user_concurrency_without_blocking_other_users",
    "test_nginx_live.RealNginxIngressTests.test_graceful_reload_key_rotation_keeps_active_stream_reservation",
    "test_nginx_live.RealNginxIngressTests.test_rate_limit_uses_independent_user_buckets",
    "test_web_browser.BrowserAcceptanceTests.test_desktop_operator_flow_and_update_write_barrier",
    "test_web_browser.BrowserAcceptanceTests.test_lost_reply_retry_and_page_refresh_follow_original_mutation",
    "test_web_browser.BrowserAcceptanceTests.test_narrow_layout_and_file_picker_cancel_stream_and_size_boundary",
    "test_operations_hub_browser.OperationsHubBrowserTests.test_selected_home_login_refresh_and_narrow_layout_are_read_only",
    "test_operations_hub_browser.OperationsHubBrowserTests.test_all_six_actions_require_preview_confirmation_and_keep_queryable_receipts",
    "test_operations_hub_browser.OperationsHubBrowserTests.test_lost_execution_reply_refresh_and_server_reopen_query_without_replay",
    "test_operations_hub_browser.OperationsHubBrowserTests.test_saved_selection_change_revokes_pending_confirmation_before_execution",
    "test_operations_hub_browser.OperationsHubBrowserTests.test_partial_start_is_not_presented_as_success_and_source_change_keeps_history",
    "test_desk_connection_browser.DeskConnectionBrowserTests.test_built_gate_imports_native_file_locally_and_requires_explicit_login",
    "test_desk_connection_browser.DeskConnectionBrowserTests.test_built_gate_rejects_cross_origin_extra_fields_duplicates_and_oversize",
    "test_desk_connection_browser.DeskConnectionBrowserTests.test_built_gate_clear_during_native_read_discards_late_credentials",
    "test_gateway.FilesAndArchivesTests.test_real_gpg_roundtrip_and_wrong_passphrase_leave_no_plaintext_output",
    "test_recovery.RecoveryTests.test_real_gpg_roundtrip_and_wrong_password_use_stdin_only",
    "test_claude_setup.OfficialSignatureTests.test_real_official_manifest_is_verified_by_pinned_anthropic_fingerprint",
    "test_claude_setup.OfficialSignatureTests.test_tampered_official_manifest_is_rejected_by_real_gpg",
    "test_claude_setup.OfficialSignatureTests.test_an_unpinned_signing_identity_is_refused",
    "test_claude_setup.OfficialSignatureTests.test_real_signed_manifest_contract_selects_correct_platform_digest",
    "test_toolkit_release.RealSignatureTests.test_pinned_official_signature_is_cryptographically_verified",
    "test_toolkit_release.RealSignatureTests.test_real_gpg_rejects_changed_signed_bytes",
    "test_toolkit_release.RealSignatureTests.test_real_gpg_rejects_unknown_pinned_fingerprint",
    "test_toolkit_release.RealSignatureTests.test_real_gpg_rejects_malformed_detached_signature",
    "test_toolkit_release.RealSignatureTests.test_expired_or_revoked_status_cannot_be_overridden_by_an_otherwise_valid_signature",
})


class VerificationError(Exception):
    """Credential-free failure message suitable for build coordinators."""


def _canonical(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False) + "\n").encode()


def source_inventory(source):
    """Describe every shipped input except the derived SHA256SUMS file."""
    source = path(source)
    entries = []
    for relative in builder.source_files(source):
        if relative.as_posix() == "SHA256SUMS":
            continue
        content = builder.read_source(source, relative)
        entries.append({"path": relative.as_posix(), "sha256": hashlib.sha256(content).hexdigest(), "size": len(content)})
    return {"schema": 1, "path": str(source), "files": entries,
            "digest": hashlib.sha256(_canonical(entries)).hexdigest()}


def assert_source_unchanged(source, expected):
    """Candidate builders call this immediately before consuming source bytes."""
    try:
        current = source_inventory(source)
        if (not isinstance(expected, dict) or set(expected) != {"schema", "path", "files", "digest"}
                or any(expected[key] != current[key] for key in ("schema", "files", "digest"))):
            raise ValueError()
        return current
    except Exception:
        raise VerificationError("源码已变化或验收来源不匹配；请重新执行验收。") from None


def _copy_snapshot(source, expected, destination):
    destination = private_dir(destination)
    for item in expected["files"]:
        relative = Path(item["path"])
        data = builder.read_source(source, relative)
        if len(data) != item["size"] or hashlib.sha256(data).hexdigest() != item["sha256"]:
            raise VerificationError("复制期间源码发生变化，未开始验收。")
        file = destination / relative
        write_private(file, data)
        if file.suffix in {".sh", ".command"}:
            file.chmod(0o700)
    manifest = "".join(item["sha256"] + "  " + item["path"] + "\n" for item in expected["files"])
    write_private(destination / "SHA256SUMS", manifest.encode())
    assert_source_unchanged(source, expected)
    if source_inventory(destination)["digest"] != expected["digest"]:
        raise VerificationError("测试快照与原源码不一致。")


def _flatten(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from _flatten(item)
        else:
            yield item


def _case_id(test):
    return getattr(test, "test_case", test).id()


def _worker_main(source, destination):
    """Only the subprocess runs discovery; importing this module is inert."""
    warnings.simplefilter("error", ResourceWarning)
    unraisable = []
    old_hook = sys.unraisablehook

    def hook(error):
        unraisable.append({"type": type(error.exc_value).__name__})

    sys.unraisablehook = hook
    class Results(unittest.TextTestResult):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, **kwargs)
            self.passed_ids = []

        def addSuccess(self, test):
            self.passed_ids.append(test.id())
            super().addSuccess(test)

    started = time.monotonic()
    # The parent keeps its private 0077 umask. Permission-rejection tests need
    # to create deliberately public 0755 fixtures, so only this test process
    # starts with the normal 0022 fixture baseline. State/report helpers still
    # explicitly create 0700 directories and 0600 files.
    previous_umask = os.umask(0o022)
    try:
        os.chdir(source)
        sys.path.insert(0, str(source))
        suite = unittest.defaultTestLoader.discover(str(Path(source) / "tests"))
        ids = [test.id() for test in _flatten(suite)]
        counts = collections.Counter(test_id.split(".", 1)[0] + ".py" for test_id in ids)
        result = unittest.TextTestRunner(stream=sys.stderr, verbosity=2, resultclass=Results).run(suite)
        gc.collect()
        failed = {_case_id(test) for test, _ in result.failures}
        errors = {_case_id(test) for test, _ in result.errors}
        skipped = []
        for test, reason in result.skipped:
            item = _case_id(test)
            matches = [item] if item in ids else []
            if not matches and item.startswith(("setUpClass (", "setUpModule (")) and item.endswith(")"):
                prefix = item.partition("(")[2][:-1] + "."
                matches = [identifier for identifier in ids if identifier.startswith(prefix)]
            for identifier in matches or [item]:
                skipped.append({"test": identifier, "reason": str(reason)[:2000]})
        skip_ids = {item["test"] for item in skipped}
        expected_failures = {_case_id(test) for test, _ in result.expectedFailures}
        unexpected_successes = {_case_id(test) for test in result.unexpectedSuccesses}
        passed = set(result.passed_ids) - failed - errors - skip_ids
        outcomes = passed | failed | errors | skip_ids | expected_failures | unexpected_successes
        not_run = sorted(set(ids) - outcomes)
        report = {"schema": 1, "kind": UNIT_FORMAT, "status": "passed" if result.wasSuccessful() and not unraisable else "failed",
            "discovered": len(ids), "run": result.testsRun, "passed": len(passed),
            "failed": len(failed), "errors": len(errors), "skipped": len(skip_ids),
            "passed_tests": sorted(passed), "skipped_tests": skipped,
            "failed_tests": sorted(failed), "error_tests": sorted(errors), "not_run_tests": not_run,
            "expected_failures": sorted(expected_failures), "unexpected_successes": sorted(unexpected_successes),
            "unraisable_exceptions": unraisable, "counts": dict(sorted(counts.items())),
            "elapsed_seconds": round(time.monotonic() - started, 3), "effective_uid": os.geteuid(),
            "resource_warnings_are_errors": True, "fixture_umask": "0022"}
        write_json(destination, report)
        return 0 if report["status"] == "passed" and not not_run else 1
    finally:
        sys.unraisablehook = old_hook
        os.umask(previous_umask)


def evaluate_tests(results, *, strict, effective_uid):
    """Policy is independent of the runner; useful for unit-testing the gate."""
    try:
        if (results.get("schema") != 1 or results.get("kind") != UNIT_FORMAT
                or results.get("effective_uid") != effective_uid
                or results.get("resource_warnings_are_errors") is not True):
            raise ValueError()
        for key in ("discovered", "run", "passed", "failed", "errors", "skipped"):
            if type(results[key]) is not int or results[key] < 0:
                raise ValueError()
        if type(effective_uid) is not int or effective_uid < 0:
            raise ValueError()
        for key in ("passed_tests", "failed_tests", "error_tests", "not_run_tests",
                    "expected_failures", "unexpected_successes"):
            values = results[key]
            if (not isinstance(values, list) or len(values) != len(set(values))
                    or any(not isinstance(item, str) or not item for item in values)):
                raise ValueError()
        passed = set(results["passed_tests"])
        skipped = results["skipped_tests"]
        if (not isinstance(skipped, list) or any(not isinstance(item, dict)
                or not isinstance(item.get("test"), str) or not item["test"]
                or not isinstance(item.get("reason"), str) for item in skipped)):
            raise ValueError()
        other_outcomes = set().union(*(results[key] for key in ("failed_tests", "error_tests", "not_run_tests",
                                               "expected_failures", "unexpected_successes")))
        other_outcomes.update(item["test"] for item in skipped)
        if (results["passed"] != len(passed) or results["skipped"] != len({item["test"] for item in skipped})
                or results["failed"] != len(results["failed_tests"])
                or results["errors"] != len(results["error_tests"])
                or results["run"] > results["discovered"] or passed & other_outcomes
                or not isinstance(results["unraisable_exceptions"], list)):
            raise ValueError()
        failures = []
        if (results["status"] != "passed" or results["failed"] or results["errors"]
                or results["not_run_tests"] or results["unraisable_exceptions"] or results["unexpected_successes"]):
            failures.append("unit_tests_failed")
        if not results["discovered"]:
            failures.append("no_tests_discovered")
        exceptions = [item for item in skipped if item["test"] == ROOT_ONLY and effective_uid != 0]
        blocked = [item for item in skipped if item not in exceptions]
        missing = sorted(REQUIRED_REAL_TESTS - passed)
        if strict and blocked:
            failures.append("required_tests_skipped")
        if strict and missing:
            failures.append("real_acceptance_not_completed")
        if strict and results["expected_failures"]:
            failures.append("expected_failures_not_release_acceptance")
        return {"status": "passed" if not failures else "failed", "reasons": failures,
                "non_root_exceptions": exceptions, "blocked_skips": blocked,
                "required_real_tests": len(REQUIRED_REAL_TESTS), "required_real_missing": missing,
                "strict_required_passed": strict and not failures}
    except Exception:
        return {"status": "failed", "reasons": ["invalid_test_report"], "strict_required_passed": False,
                "non_root_exceptions": [], "blocked_skips": [], "required_real_missing": sorted(REQUIRED_REAL_TESTS)}


def evaluate_signing(returncode, report):
    return bool(returncode == 0 and isinstance(report, dict) and report.get("schema") == 1
        and report.get("kind") == "cgk-release-validation-v1" and report.get("status") == "passed"
        and report.get("stage") == "complete" and report.get("test_only") is True
        and report.get("production_signing_key_used") is False and report.get("published_online") is False
        and report.get("temporary_directory_removed") is True and report.get("agent_stopped") is True)


def read_verified_report(report_dir):
    """Read an actual strict gate result for a separate candidate builder."""
    try:
        value = json_object(read_private(path(report_dir) / "report.json", maximum=16 * 1024**2))
        if (value.get("schema") != 1 or value.get("kind") != FORMAT or value.get("status") != "passed"
                or value.get("strict") is not True or value.get("strict_required_passed") is not True
                or value.get("verified_source_unchanged") is not True
                or value.get("source_snapshot_used") is not True
                or evaluate_tests(value["tests"], strict=True, effective_uid=value["effective_uid"])["status"] != "passed"
                or not evaluate_signing(value["signing_returncode"], value["signing"])):
            raise ValueError()
        # This checks contents and origin, not just the report's success flag.
        assert_source_unchanged(value["source"]["path"], value["source"])
        return value
    except Exception:
        raise VerificationError("需要未失效的严格验收通过记录；开发模式、失败或已变化的源码不能构建发布候选。") from None


def _read_result(file):
    try:
        return json_object(read_private(file, maximum=16 * 1024**2))
    except Exception:
        return {"status": "failed", "reason": "missing_or_invalid_subprocess_report"}


def _binary_output(file):
    return os.fdopen(os.open(file, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb")


WORKER = ("import importlib.util,sys;from pathlib import Path;"
          "p=Path(sys.argv[1]);s=importlib.util.spec_from_file_location('cgk_gate_worker',p/'packaging/verify.py');"
          "m=importlib.util.module_from_spec(s);s.loader.exec_module(m);"
          "raise SystemExit(m._worker_main(p,Path(sys.argv[2])))")


def verify(*, source=SOURCE, strict=False, report_dir=None):
    started = time.monotonic()
    source = path(source)
    if report_dir is None:
        report_dir = Path(tempfile.mkdtemp(prefix="cgk-verification-report-"))
    directory = path(report_dir)
    if directory == source or directory.is_relative_to(source) or source.is_relative_to(directory):
        raise VerificationError("验收报告目录必须在源码目录之外，且不能包含源码。")
    directory = private_dir(directory)
    if any(directory.iterdir()):
        raise VerificationError("验收报告目录已有内容，请选择新的空目录，避免覆盖已有证据。")
    report = {"schema": 1, "kind": FORMAT, "status": "running", "strict": bool(strict),
        "strict_required_passed": False, "verified_source_unchanged": False, "source_snapshot_used": True,
        "report_directory": str(directory), "effective_uid": os.geteuid(), "reasons": [],
        "started_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "signing": {"status": "not_run", "reason": "not_requested"}, "signing_returncode": None}
    write_json(directory / "report.json", report)
    try:
        expected = source_inventory(source)
        report["source"] = expected
        with tempfile.TemporaryDirectory(prefix="cgk-verification-source-") as temporary:
            snapshot = Path(temporary) / "source"
            _copy_snapshot(source, expected, snapshot)
            env = os.environ.copy()
            if strict:
                if not env.get("CGK_TEST_CHROMIUM"):
                    env["CGK_TEST_CHROMIUM"] = "1"
                if not env.get("GATEWAY_TEST_NGINX"):
                    nginx = shutil.which("nginx")
                    if nginx:
                        env["GATEWAY_TEST_NGINX"] = nginx
            unit_file = directory / "unittest.json"
            with _binary_output(directory / "unittest.log") as log:
                completed = subprocess.run([sys.executable, "-B", "-E", "-s", "-c", WORKER, str(snapshot), str(unit_file)],
                    cwd=snapshot, env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=log, timeout=1800)
            tests = _read_result(unit_file)
            report["tests"] = tests
            policy = evaluate_tests(tests, strict=strict, effective_uid=os.geteuid())
            report["test_policy"] = policy
            report["reasons"].extend(policy["reasons"])
            if completed.returncode != 0 and "unit_tests_failed" not in report["reasons"]:
                report["reasons"].append("unit_process_failed")
            if source_inventory(snapshot)["digest"] != expected["digest"]:
                raise VerificationError("验收期间源码快照被修改。")
            assert_source_unchanged(source, expected)
            if strict:
                with _binary_output(directory / "signing.json") as output, _binary_output(directory / "signing.log") as log:
                    signed = subprocess.run([sys.executable, "-B", "-E", "-s", str(snapshot / "packaging/validate_release.py"),
                        "--source", str(snapshot)], cwd=snapshot, env=env, stdin=subprocess.DEVNULL,
                        stdout=output, stderr=log, timeout=900)
                report["signing"] = _read_result(directory / "signing.json")
                report["signing_returncode"] = signed.returncode
                if not evaluate_signing(signed.returncode, report["signing"]):
                    report["reasons"].append("real_signing_acceptance_failed")
            if source_inventory(snapshot)["digest"] != expected["digest"]:
                raise VerificationError("签名验收期间源码快照被修改。")
            assert_source_unchanged(source, expected)
            report["verified_source_unchanged"] = True
        report["status"] = "passed" if not report["reasons"] else "failed"
        report["strict_required_passed"] = strict and report["status"] == "passed"
    except (Exception, KeyboardInterrupt) as error:
        report["status"] = "failed"
        report["strict_required_passed"] = False
        report["reasons"].append("source_or_environment_changed" if isinstance(error, VerificationError) else "acceptance_process_failed")
    report["elapsed_seconds"] = round(time.monotonic() - started, 3)
    report["finished_at"] = dt.datetime.now(dt.timezone.utc).isoformat()
    report["message"] = ("严格验收所需项目已执行通过；非 root 专项例外单独记录。" if report["strict_required_passed"] else
                         "开发回归通过；这不是严格发布验收记录。" if report["status"] == "passed" else
                         "验收未通过；查看私有报告中的失败、跳过和环境条件，不能据此构建发布候选。")
    write_json(directory / "report.json", report)
    return report


def parser():
    result = argparse.ArgumentParser(description="完整回归与严格发布验收；在私有源码快照执行，不将关键skip算成功")
    result.add_argument("--strict", action="store_true", help="要求真实浏览器、Nginx、密码学及新签名演练，不允许关键跳过")
    result.add_argument("--report-dir", type=Path, help="源码之外的新空私有目录；默认创建独立临时报告目录")
    return result


def main(argv=None):
    args = parser().parse_args(argv)
    previous = os.umask(0o077)
    try:
        try:
            result = verify(strict=args.strict, report_dir=args.report_dir)
        except (Exception, KeyboardInterrupt):
            result = {"schema": 1, "kind": FORMAT, "status": "failed", "strict": args.strict,
                      "strict_required_passed": False, "reason": "report_setup_failed",
                      "message": "无法安全建立验收报告，请使用源码之外的新空私有目录。"}
        # The complete manifest lives in report.json; the console stays useful.
        summary = {key: value for key, value in result.items() if key != "source"}
        if isinstance(summary.get("tests"), dict):
            summary["tests"] = {key: value for key, value in summary["tests"].items()
                                if key not in {"passed_tests", "counts"}}
        print(json.dumps(summary, ensure_ascii=False, indent=2, allow_nan=False))
        return 0 if result["status"] == "passed" else 1
    finally:
        os.umask(previous)


if __name__ == "__main__":
    raise SystemExit(main())
