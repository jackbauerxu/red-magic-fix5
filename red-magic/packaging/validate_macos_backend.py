#!/usr/bin/env python3
"""Inspect or explicitly exercise an existing macOS managed backend.

Read-only is the default. --exercise-lifecycle starts/stops the chosen instance
and restores its original enablement/running state; use an idle instance. It
does not submit a model task, but configured background workers may run while
the existing audit service is active. No test double is selected here.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import platform
import sys


ROOT = Path(__file__).resolve().parents[1]
INPUTS = ("provisioning/managed_services.py", "provisioning/managed_launchd.py",
          "provisioning/managed_readiness.py", "provisioning/desk_runtime.py",
          "provisioning/audit_runtime.py", "provisioning/runtime_repair.py")


def _base(role, exercise):
    return {"schema": 1, "kind": "red-magic-macos-backend-acceptance-v1",
            "created_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "host": platform.system(), "architecture": platform.machine(),
            "role": role, "status": "target_required", "checks": [],
            "exercise_lifecycle_requested": exercise, "lifecycle_verified": False,
            "application_ready_verified": False, "model_task_submitted_by_validator": False,
            "configured_background_workers_may_run": bool(exercise and role == "audit"),
            "external_service_acceptance_completed": False,
            "production_signature_verified": False, "reboot_verified": False}


def run_acceptance(state_dir, toolkit, role, *, exercise_lifecycle=False):
    report = _base(role, exercise_lifecycle)
    if role not in {"audit", "desk"} or type(exercise_lifecycle) is not bool:
        return {**report, "status": "blocked", "reason": "invalid_parameters"}
    if platform.system() != "Darwin" or os.geteuid() == 0 or os.geteuid() != os.getuid():
        return {**report, "reason": "native_macos_normal_gui_user_required"}
    # toolkit is an explicit local software path, not a network-supplied value.
    toolkit = Path(toolkit).absolute()
    sys.path.insert(0, str(toolkit))
    try:
        from provisioning import managed_services as service, managed_readiness
        from provisioning.common import SetupError, path
    except ImportError:
        sys.path.remove(str(toolkit))
        return {**report, "status": "blocked", "reason": "toolkit_import_unavailable"}
    baseline = None
    mutation_started = False
    state = None
    try:
        state = path(state_dir)
        service._toolkit(toolkit)
        report["source_sha256"] = {name: hashlib.sha256((toolkit / name).read_bytes()).hexdigest() for name in INPUTS}
        report["validator_sha256"] = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
        from oneclick import VERSION
        report["version"] = VERSION
        baseline = service.status(state, role)
        report["checks"].append({"name": "existing_launchagent", "status": "observed", "result": baseline})
        if (baseline.get("backend") != "launchd-user" or not baseline.get("runtime_verified")
                or baseline.get("status") not in {"running", "stopped", "disabled"}):
            report.update(reason="registered_backend_required")
            return report
        record = service._read(state, role)
        if (record is None or record["pending"] is not None
                or Path(record["active"]["toolkit_directory"]) != toolkit):
            report.update(status="blocked", reason="service_generation_differs")
            return report
        if not exercise_lifecycle:
            readiness = managed_readiness.check(state, role) if baseline["active"] else None
            report["checks"].append({"name": "local_application", "status": "observed", "result": readiness})
            report.update(status="observed", reason="read_only_no_lifecycle_claim",
                          application_ready_verified=bool(readiness and readiness.get("application_ready_verified")))
            return report

        def step(name, callback, *, enabled, active):
            result = callback()
            passed = (result.get("backend") == "launchd-user" and result.get("runtime_verified") is True
                      and result.get("status") in {"running", "stopped", "disabled"}
                      and result.get("enabled") is enabled and result.get("active") is active
                      and (active or result.get("process_id") == 0))
            report["checks"].append({"name": name, "status": "passed" if passed else "failed", "result": result})
            if not passed:
                raise SetupError("当前后台操作未核验通过。")

        mutation_started = True
        step("install_and_start", lambda: service.install(state, toolkit, role), enabled=True, active=True)
        readiness = managed_readiness.check(state, role)
        passed = readiness.get("application_ready_verified") is True
        report["checks"].append({"name": "local_application", "status": "passed" if passed else "failed", "result": readiness})
        if not passed:
            raise SetupError("本机应用连接尚未核验通过。")
        report["application_ready_verified"] = True
        step("stop_preserves_login_start", lambda: service.stop(state, role), enabled=True, active=False)
        step("start_registered_backend", lambda: service.start(state, role), enabled=True, active=True)
        step("disable_stops_and_disables_login_start", lambda: service.disable(state, role), enabled=False, active=False)
        step("manual_start_preserves_disabled_login", lambda: service.start(state, role), enabled=False, active=True)
        step("stop_manual_instance", lambda: service.stop(state, role), enabled=False, active=False)
        report.update(status="passed", lifecycle_verified=True)
    except (SetupError, OSError, ValueError, KeyError, ImportError):
        report.update(status="failed", reason="native_backend_check_failed", lifecycle_verified=False)
    finally:
        if mutation_started and baseline is not None and state is not None:
            try:
                if baseline["enabled"]:
                    service.install(state, toolkit, role)
                    if not baseline["active"]:
                        service.stop(state, role)
                else:
                    service.disable(state, role)
                    if baseline["active"]:
                        service.start(state, role)
                actual = service.status(state, role)
                restored = (actual.get("runtime_verified") is True
                            and actual.get("status") in {"running", "stopped", "disabled"}
                            and actual["enabled"] == baseline["enabled"]
                            and actual["active"] == baseline["active"])
                report["checks"].append({"name": "restore_original_service_state",
                                         "status": "passed" if restored else "failed", "result": actual})
                report["original_service_state_restored"] = restored
                if not restored:
                    report.update(status="failed", reason="original_state_restore_unverified", lifecycle_verified=False)
            except (SetupError, OSError, KeyError):
                report.update(status="failed", reason="original_state_restore_unverified",
                              original_service_state_restored=False, lifecycle_verified=False)
        elif baseline is not None:
            report["original_service_state_restored"] = True
        sys.path.remove(str(toolkit))
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--state-dir", type=Path, required=True)
    parser.add_argument("--role", choices=("audit", "desk"), required=True)
    parser.add_argument("--toolkit", type=Path, default=ROOT)
    parser.add_argument("--exercise-lifecycle", action="store_true")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args(argv)
    report = run_acceptance(args.state_dir, args.toolkit, args.role, exercise_lifecycle=args.exercise_lifecycle)
    text = json.dumps(report, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        # Every native acceptance remains a separate receipt; no old evidence
        # is overwritten, including failed or interrupted attempts.
        fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w") as output:
            output.write(text)
    print(text, end="")
    return 0 if report["status"] in {"passed", "observed"} else 10


if __name__ == "__main__":
    raise SystemExit(main())
