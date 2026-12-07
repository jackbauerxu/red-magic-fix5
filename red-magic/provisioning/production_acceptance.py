"""Observed deployment checks, never a substitute for a production receipt.

The default check reads the explicitly selected installation and probes its
already configured local/public protocol. It never invents an endpoint, sends a
model request, creates a signing identity or accepts a user assertion as a
cryptographic signature. All unmet gates remain visible in the result.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import re

from provisioning.common import ActionRequired, SetupError, path, read_private


FORMAT = "red-magic-production-acceptance-v1"


def _base(scope):
    return {"schema": 1, "kind": FORMAT, "scope": scope,
            "observed_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "host": platform.system(), "architecture": platform.machine(),
            "status": "target_required", "checks": [],
            "production_acceptance_completed": False,
            "production_signing_key_used": False, "model_request_submitted": False,
            "message_sent_to_third_party": False, "service_started": False}


def inspect(state_dir, scope, *, offline=False):
    if scope not in {"audit", "desk"} or type(offline) is not bool:
        raise SetupError("请选择原记录中心或工作区。")
    state = path(state_dir)
    report = _base(scope)
    from provisioning import managed_services, managed_readiness, managed_proxy
    for name, callback, passed in (
        ("background_service", lambda: managed_services.status(state, scope),
         lambda result: result.get("runtime_verified") is True and result.get("active") is True),
        ("local_application", lambda: managed_readiness.check(state, scope),
         lambda result: result.get("application_ready_verified") is True),
        ("public_https", lambda: managed_proxy.check(state, scope, offline=offline),
         lambda result: result.get("status") == "ready"),
    ):
        if offline and name in {"local_application", "public_https"}:
            report["checks"].append({"name": name, "status": "not_checked", "reason": "offline"})
            continue
        try:
            result = callback()
            report["checks"].append({"name": name, "status": "passed" if passed(result) else "target_required", "result": result})
        except (SetupError, OSError, ValueError):
            report["checks"].append({"name": name, "status": "blocked", "reason": "original_installation_unverified"})
    if scope == "desk":
        from provisioning import tenant_boundary, desk_acceptance
        for name, callback in (("execution_boundary", lambda: tenant_boundary.status(state / "instance")),
                               ("real_task_reconnect_reboot", lambda: desk_acceptance.status(state, state / "acceptance"))):
            try:
                observed = callback()
                report["checks"].append({"name": name, "status": "observed", "result": observed,
                                         "independent_production_proof": False})
            except (SetupError, OSError, ValueError, TypeError):
                report["checks"].append({"name": name, "status": "target_required"})
        report["checks"].append({"name": "hostile_tenant_resource_and_kernel_boundary", "status": "target_required",
                                 "reason": "dedicated_vm_or_host_quota_acceptance_required"})
    else:
        from provisioning import offsite_backup, audit_semantic_review
        for name, callback in (("offsite_backup", lambda: offsite_backup.status(state)),
                               ("semantic_review", lambda: audit_semantic_review.status(state))):
            try:
                report["checks"].append({"name": name, "status": "observed", "result": callback(),
                                         "configuration_is_not_external_acceptance": True})
            except (SetupError, OSError, ValueError):
                report["checks"].append({"name": name, "status": "target_required"})
    report["checks"] += [
        {"name": "production_publisher_signature", "status": "target_required",
         "reason": "verify_selected_release_against_independently_obtained_publisher_fingerprint"},
        {"name": "real_external_service_roundtrip", "status": "target_required",
         "reason": "authorized_actual_target_and_observed_roundtrip_required"},
    ]
    if any(row["status"] == "blocked" for row in report["checks"]):
        report["status"] = "blocked"
    report["offline"] = offline
    return report


def verify_release(*, manifest, signature, archive, public_key, fingerprint):
    """Verify only the explicit offline artifacts; no private key or execution."""
    from provisioning import toolkit_release as release
    pin = fingerprint.upper() if isinstance(fingerprint, str) else ""
    if not re.fullmatch(r"[0-9A-F]{40}", pin):
        raise SetupError("发布者指纹需要独立取得的完整40位十六进制指纹。")
    raw = read_private(path(manifest), maximum=release.MAX_MANIFEST)
    release.verify_signature(read_private(path(public_key), maximum=release.MAX_KEY), pin, raw,
                             read_private(path(signature), maximum=release.MAX_KEY))
    value = release.validate_manifest(raw)
    bundle = read_private(path(archive), maximum=release.MAX_ARCHIVE)
    release.unpack_verified(bundle, value)
    return {**_base("release"), "status": "verified", "cryptographic_signature_verified": True,
            "selected_publisher_fingerprint": pin, "version": value["version"], "sequence": value["sequence"],
            "manifest_sha256": hashlib.sha256(raw).hexdigest(), "archive_sha256": hashlib.sha256(bundle).hexdigest(),
            "release_code_executed": False, "production_identity_independently_attested": False,
            "production_acceptance_completed": False}


def mac_backend(state_dir, toolkit, scope, *, exercise=False):
    source = path(toolkit) / "packaging/validate_macos_backend.py"
    spec = importlib.util.spec_from_file_location("red_magic_mac_backend_acceptance", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module.run_acceptance(path(state_dir), path(toolkit), scope, exercise_lifecycle=exercise)


def mac_release(action, *, config_file=None, operation_dir=None, submission_id=None):
    source = Path(__file__).resolve().parents[1] / "packaging/macos_release.py"
    spec = importlib.util.spec_from_file_location("red_magic_macos_release", source)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    try:
        config = module._json(read_private(path(config_file), maximum=32768)) if config_file else None
        return module.execute(action, config=config, operation_dir=operation_dir, submission_id=submission_id)
    except module.ReleaseError as error:
        return {"kind": module.KIND, "status": "target_required" if error.reason == "native_macos_normal_user_required" else "blocked",
                "reason": error.reason, "production_signed": False, "notarized": False,
                "automatic_resubmission": False}


def add_parser(sub):
    parser = sub.add_parser("production-acceptance", help="真实部署条件、Mac后台与指定发布签名验收")
    parser.add_argument("--state-dir", required=True)
    parser.add_argument("--scope", choices=("audit", "desk"), required=True)
    parser.add_argument("--action", choices=("inspect", "mac-inspect", "mac-lifecycle", "verify-release",
        "mac-release-prepare", "mac-release-status", "mac-release-sign", "mac-release-submit",
        "mac-release-query", "mac-release-staple"), default="inspect")
    parser.add_argument("--offline", action="store_true")
    for name in ("manifest", "signature", "archive", "public-key", "fingerprint"):
        parser.add_argument("--" + name)
    parser.add_argument("--release-config-file")
    parser.add_argument("--release-operation-dir")
    parser.add_argument("--submission-id")
    parser.add_argument("--no-prompt", action="store_true")
    return parser


def run(args, installer):
    if platform.system() not in {"Linux", "Darwin"} or os.geteuid() == 0:
        raise ActionRequired("请在原安装所属的 Linux 或 macOS 普通用户下执行验收。")
    keys = ("manifest", "signature", "archive", "public_key", "fingerprint")
    supplied = {key: getattr(args, key) for key in keys if getattr(args, key) is not None}
    release_args = {key: getattr(args, key, None) for key in ("release_config_file", "release_operation_dir", "submission_id")}
    if args.action.startswith("mac-release-"):
        if supplied or args.offline:
            raise SetupError("Mac 发布操作不接受其他验收参数。")
        report = mac_release(args.action.removeprefix("mac-release-"), config_file=release_args["release_config_file"],
                             operation_dir=release_args["release_operation_dir"], submission_id=release_args["submission_id"])
        print(json.dumps(report, ensure_ascii=False, indent=2))
        if report.get("status") in {"target_required", "blocked"} or report.get("state") in {"rejected", "failed", "submitting", "submission_unknown", "notarization_pending"}:
            raise ActionRequired("Mac 发布仍有未完成条件；已保留原提交编号，不会自动重复提交。")
        return 0
    if any(release_args.values()):
        raise SetupError("当前验收不接受 Mac 发布参数。")
    if args.action == "verify-release":
        if set(supplied) != set(keys) or args.offline:
            raise SetupError("签名验收需要完整清单、签名、归档、公钥及独立取得的指纹。")
        report = verify_release(**supplied)
    else:
        if supplied or args.offline and args.action != "inspect":
            raise SetupError("当前验收不接受这些额外参数。")
        if args.action == "inspect":
            report = inspect(args.state_dir, args.scope, offline=args.offline)
        else:
            report = mac_backend(args.state_dir, Path(__file__).resolve().parents[1], args.scope,
                                 exercise=args.action == "mac-lifecycle")
    print(json.dumps(report, ensure_ascii=False, indent=2))
    if report["status"] not in {"passed", "verified", "observed"}:
        raise ActionRequired("真实生产条件仍有未完成项目；报告保留实际范围，没有将配置或模拟检查记为生产通过。")
    return 0
