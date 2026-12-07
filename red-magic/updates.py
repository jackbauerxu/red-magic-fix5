#!/usr/bin/env python3
"""Periodic upstream maintenance without merging remote code into the toolkit.

The coordinator keeps source snapshots, active runtime versions and scheduler
state separate. Every execution uses a private policy and one process lock.
Source data is never executed. Runtime adapters validate their own candidates
and retain the prior working version when a check or an update fails.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
from pathlib import Path
import platform
import re
import secrets
import sys

from integrations import agent_route
from provisioning.common import SetupError, json_object, lock, path, private_dir, read_private, write_json


VERSION = "4.26.4"
FORMAT = "claude-gateway-update-policy-v1"
MODES = ("auto", "check", "off")
ROLES = ("server", "client", "native-client")
NAME = re.compile(r"[a-z][a-z0-9_-]{0,31}\Z")
HISTORY_LIMIT = 30
SOURCE = Path(__file__).resolve().parent
POLICY_FIELDS = {"schema", "format", "role", "identity", "target", "toolkit_directory",
                 "mode", "hour", "minute", "network", "proxy_group", "components",
                 "kit_version", "created_utc", "updated_utc"}


class UpdateError(SetupError):
    """Credential-free maintenance errors."""


def _now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _role(role):
    if role not in ROLES:
        raise UpdateError("更新目标的安装角色无效。")
    if role == "server":
        if platform.system() != "Linux" or os.geteuid() != 0:
            raise UpdateError("服务端更新需在 Linux 以 root 运行。")
    elif platform.system() not in {"Linux", "Darwin"} or os.geteuid() == 0:
        raise UpdateError("客户端更新需由 Linux/macOS 实际使用者运行，请勿 sudo。")


def _time_value(value, maximum):
    if type(value) is not int or not 0 <= value <= maximum:
        raise UpdateError("更新时刻无效，请使用本机时间的 0–23 时和 0–59 分。")
    return value


def _target(role, identity, value):
    fields = {"server": {"gateway_root"},
              "client": {"binding_state", "cage_config", "profile_name"},
              "native-client": {"profile_state", "profile_name"}}
    if role not in fields or not isinstance(value, dict) or set(value) != fields[role]:
        raise UpdateError("更新目标字段不完整。")
    normalized = {}
    for key, item in value.items():
        if key == "profile_name":
            if not isinstance(item, str) or not NAME.fullmatch(item) or item != identity:
                raise UpdateError("更新任务与客户端身份不匹配。")
            normalized[key] = item
        else:
            if not isinstance(item, str) or not Path(item).is_absolute():
                raise UpdateError("更新目标应使用明确的绝对路径。")
            normalized[key] = str(path(item))
    if role == "server" and identity != normalized["gateway_root"]:
        raise UpdateError("更新任务与网关数据目录不匹配。")
    return normalized


def _validate(value):
    from provisioning import update_sources
    if (not isinstance(value, dict) or set(value) != POLICY_FIELDS
            or type(value.get("schema")) is not int or value["schema"] != 1
            or value.get("format") != FORMAT or value.get("role") not in ROLES
            or value.get("mode") not in MODES or type(value.get("network")) is not bool):
        raise UpdateError("更新策略格式无效。")
    _time_value(value["hour"], 23)
    _time_value(value["minute"], 59)
    if _target(value["role"], value["identity"], value["target"]) != value["target"]:
        raise UpdateError("更新目标路径不是规范绝对路径。")
    if not isinstance(value["toolkit_directory"], str) or not Path(value["toolkit_directory"]).is_absolute():
        raise UpdateError("更新程序目录无效。")
    path(value["toolkit_directory"])
    agent_route._proxy_group(value["proxy_group"])
    if value["components"] not in tuple(list(group) for group in update_sources.COMPONENT_GENERATIONS):
        raise UpdateError("更新策略的集成仓库范围无效。")
    if not isinstance(value["kit_version"], str) or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", value["kit_version"]):
        raise UpdateError("更新程序版本标记无效。")
    for key in ("created_utc", "updated_utc"):
        try:
            if not isinstance(value[key], str) or len(value[key]) > 40 or dt.datetime.fromisoformat(value[key]).tzinfo is None:
                raise ValueError()
        except (ValueError, TypeError):
            raise UpdateError("更新策略时间标记无效。") from None
    return value


def load_policy(state_dir):
    return _validate(json_object(read_private(path(state_dir) / "policy.json")))


_EXPECTED_POLICY_UNSET = object()


def configure(state_dir, *, role, identity, target, toolkit_directory, network=True,
              proxy_group="PROXY", mode=None, hour=None, minute=None, expected_policy=_EXPECTED_POLICY_UNSET):
    """Register one immutable target and enable a verified platform schedule."""
    from provisioning import update_schedule, update_sources
    _role(role)
    state = path(state_dir)
    target = _target(role, identity, target)
    for key, item in target.items():
        if key == "profile_name":
            continue
        folder = Path(item)
        if state == folder or state.is_relative_to(folder) or folder.is_relative_to(state):
            raise UpdateError("更新状态不能与目标运行数据目录相互包含。")
    toolkit = path(toolkit_directory)
    if not (toolkit / "updates.py").is_file():
        raise UpdateError("持久程序目录缺少更新器，请使用完整 4.2 安装包。")
    with lock(state):
        raw = read_private(state / "policy.json", missing=True)
        previous = _validate(json_object(raw)) if raw is not None else None
        if expected_policy is not _EXPECTED_POLICY_UNSET and previous != expected_policy:
            raise UpdateError("定期维护策略在确认后发生变化，请重新查看并登记。")
        if previous is not None and any(previous[key] != expected for key, expected in (
                ("role", role), ("identity", identity), ("target", target))):
            raise UpdateError("此更新任务已登记另一目标，未自动改绑。")
        stamp = _now()
        policy = {"schema": 1, "format": FORMAT, "role": role, "identity": identity,
                  "target": target, "toolkit_directory": str(toolkit),
                  "mode": mode if mode is not None else previous["mode"] if previous else "auto",
                  "hour": hour if hour is not None else previous["hour"] if previous else 3,
                  "minute": minute if minute is not None else previous["minute"] if previous else 30,
                  "network": network, "proxy_group": proxy_group,
                  "components": list(previous["components"] if previous and tuple(previous["components"]) not in
                                     {update_sources.DEFAULT_COMPONENTS, update_sources.ALL_COMPONENTS}
                                     else update_sources.ALL_COMPONENTS), "kit_version": VERSION,
                  "created_utc": previous["created_utc"] if previous else stamp, "updated_utc": stamp}
        _validate(policy)
        # Record intended policy before starting a scheduler that can fire at
        # load/login. Its run lock sees either this complete record or the old.
        write_json(state / "policy.json", policy)
        if policy["mode"] == "off":
            scheduled = update_schedule.disable(state)
            status_value = "disabled" if scheduled.get("status") in {"disabled", "not_installed"} else scheduled.get("status")
        else:
            scheduled = update_schedule.install(state, toolkit, role, hour=policy["hour"], minute=policy["minute"])
            status_value = "enabled" if scheduled.get("scheduler_active") is True and scheduled.get("status") == "enabled" else "action_required"
        return {"status": status_value, "state_dir": str(state), "mode": policy["mode"],
                "schedule": scheduled, "source_repositories": list(policy["components"]),
                "source_sync_verified": False, "runtime_update_verified": False,
                "next_step": "scheduled_run_or_manual_sync" if status_value == "enabled" else "inspect_schedule"}


def target_from_plan(role, plan):
    if role == "server":
        return str(path(plan["root"])), {"gateway_root": str(path(plan["root"]))}
    if role == "native-client":
        return plan["user"], {"profile_name": plan["user"], "profile_state": str(path(plan["profile_state"]))}
    if role == "client":
        return plan["user"], {"profile_name": plan["user"], "binding_state": str(path(plan["binding_state"])),
                              "cage_config": str(path(plan["config"]))}
    raise UpdateError("安装记录的角色不受支持。")


def initialize_from_installer(state_dir, installer_state, *, mode=None, hour=None, minute=None, expected_installation=None):
    """Enable maintenance on a completed deployment without rerunning signup."""
    import oneclick
    directory = path(installer_state)
    with lock(directory):
        record = json_object(read_private(directory / "installer.json"))
        if (type(record.get("schema")) is not int or record["schema"] != 1
                or record.get("role") not in ROLES or record.get("status") != "complete"
                or not isinstance(record.get("plan"), dict) or not isinstance(record.get("summary"), dict)):
            raise UpdateError("需要已经完成的一键安装记录；未创建、改绑或重置任何用户。")
        role, plan = record["role"], record["plan"]
        _role(role)
        identity, target = target_from_plan(role, plan)
        if record.get("identity") != identity:
            raise UpdateError("安装记录的身份与目标不匹配。")
        selection = {"role": role, "identity": identity, "target": target}
        if expected_installation is not None and expected_installation != selection:
            raise UpdateError("确认后安装身份或更新目标改变，请重新选择原安装。")
        previous = load_policy(state_dir) if (path(state_dir) / "policy.json").exists() else None
        if previous is not None:
            if any(previous[key] != value for key, value in selection.items()):
                raise UpdateError("此更新任务已登记另一目标，未自动改绑。")
            if tuple(map(int, previous["kit_version"].split("."))) > tuple(map(int, VERSION.split("."))):
                raise UpdateError("现有维护程序比当前安装包更新，请打开当前版本，不要覆盖为旧版。")
        toolkit = oneclick.persist_source("server" if role == "server" else "client")
        result = configure(state_dir, role=role, identity=identity, target=target,
                           toolkit_directory=toolkit, network=previous["network"] if previous else plan["network"],
                           proxy_group=previous["proxy_group"] if previous else plan["proxy_group"],
                           mode=mode, hour=hour, minute=minute, expected_policy=previous)
        record["toolkit_directory"] = toolkit
        record["summary"]["toolkit_directory"] = toolkit
        record["summary"]["updates"] = result
        write_json(directory / "installer.json", record)
        return result


def _attempt(component, operation):
    try:
        result = operation()
        if not isinstance(result, dict) or not isinstance(result.get("status"), str):
            raise UpdateError("更新适配器未返回明确状态。")
        return {"component": component, **result}
    except Exception as error:
        # Never retain raw remote responses, credentials or child stderr in a
        # scheduled report. Detailed operators can reproduce the explicit task.
        reason = getattr(error, "reason", "component_update_failed")
        if not isinstance(reason, str) or not re.fullmatch(r"[a-z0-9_]{1,120}", reason):
            reason = "component_update_failed"
        return {"component": component, "status": "error", "reason": reason,
                "error_type": type(error).__name__, "running_version_preserved": None}


def _source_check(state, components):
    from provisioning import update_sources
    results = []
    for component in components:
        def inspect(component=component):
            candidate = update_sources.discover(component, state / "sources")
            return {**candidate, "status": "observed", "source_synced": False, "runtime_applied": False}
        results.append(_attempt(component, inspect))
    failures = sum(item["status"] == "error" for item in results)
    return {"component": "sources", "status": "failed" if failures == len(results) else "partial" if failures else "checked",
            "results": results, "runtime_applied": False}


def _runtime(state, policy, apply):
    from provisioning import upstream_compatibility
    return upstream_compatibility.coordinate_runtime(state, policy, apply=apply)


def _overall(results):
    failed = {"error", "failed", "partial", "rollback_failed", "rolled_back", "action_required", "needs_adapter", "blocked"}
    states = [item.get("status") for item in results if item.get("status") != "not_configured"]
    if any(value in failed for value in states):
        return "failed" if all(value in failed for value in states) else "partial"
    if any(value in {"deferred", "busy"} for value in states):
        return "deferred"
    return "completed"


def _toolkit_phase_safe(results):
    """A reviewed signed toolkit may supply a missing adapter without a loop.

    Only an explicit pre-mutation compatibility refusal is an exception to the
    old completed-only gate. Failed, pending, recovery and rolled-back work
    must never gain permission to switch the toolkit through this exception.
    """
    ordinary = {"updated", "unchanged", "synced", "checked", "available", "disabled_by_policy",
                "not_configured", "external_managed", "manual_runtime_upgrade"}
    for row in results:
        if row.get("status") in {"needs_adapter", "blocked"}:
            if (row.get("runtime_applied") is not False or row.get("mutation_started") is not False
                    or row.get("recovery_required") is not False or row.get("pending_transaction") is not False):
                return False
        elif row.get("status") not in ordinary:
            return False
    return True


def _record(state, report):
    history = private_dir(state / "history")
    name = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S") + "-" + secrets.token_hex(4) + ".json"
    write_json(history / name, report)
    write_json(state / "last-run.json", report)
    # Delete only this module's strictly named regular private report files.
    candidates = sorted(item for item in history.iterdir() if re.fullmatch(r"[0-9]{8}T[0-9]{6}-[a-f0-9]{8}\.json", item.name))
    for old in candidates[:-HISTORY_LIMIT]:
        read_private(old, maximum=8 * 1024 * 1024)
        old.unlink()


def _run_components(state_dir, *, action="run"):
    """Run existing components while holding their policy lock.

    The outer coordinator records the final report after the signed toolkit
    phase. Toolkit activation reconfigures the scheduler, so it cannot run
    inside this policy lock.
    """
    from provisioning import update_sources
    if action not in {"run", "apply", "sync", "check"}:
        raise UpdateError("不支持的更新操作。")
    state = path(state_dir)
    with lock(state):
        policy = load_policy(state)
        _role(policy["role"])
        started = _now()
        if action == "run" and policy["mode"] == "off":
            return {"status": "disabled", "action": action, "mode": "off", "components": []}
        # A killed job must not leave the last successful run as apparently
        # current. Runtime adapters recover their own durable transactions.
        write_json(state / "last-run.json", {"schema": 1, "status": "running", "action": action,
            "mode": policy["mode"], "role": policy["role"], "started_utc": started,
            "finished_utc": None, "components": [], "inference_tested": False})
        check_only = action == "check" or action == "run" and policy["mode"] == "check"
        if check_only:
            sources = _source_check(state, policy["components"])
        else:
            sources = _attempt("sources", lambda: update_sources.sync_sources(state / "sources", policy["components"]))
        results = [sources]
        if action != "sync":
            results.extend(_runtime(state, policy, apply=not check_only))
        report = {"schema": 1, "kit_version": VERSION, "status": _overall(results),
                  "action": action, "mode": policy["mode"], "role": policy["role"],
                  "started_utc": started, "finished_utc": _now(), "components": results,
                  "source_only": action == "sync", "check_only": check_only,
                  "inference_tested": False, "upstream_code_merged": False}
        return report


def run_updates(state_dir, *, action="run"):
    """Run components, then an explicitly trusted signed toolkit channel.

    Keep one coordinator lock across both phases, but release the policy lock
    before the toolkit's activation transaction reconfigures the scheduler.
    A failed/deferred component run permits toolkit checks only, not a switch.
    """
    from provisioning import toolkit_release
    if action not in {"run", "apply", "sync", "check"}:
        raise UpdateError("不支持的更新操作。")
    state = path(state_dir)
    with lock(state / "run-coordinator"):
        original = load_policy(state)
        report = _run_components(state, action=action)
        if report["status"] == "disabled":
            return report
        if action != "sync":
            current = load_policy(state)
            same_target = all(current[key] == original[key] for key in ("role", "identity", "target"))
            if not same_target or action == "run" and current["mode"] == "off":
                item = {"component": "toolkit_release", "status": "deferred",
                        "reason": "update_policy_changed", "runtime_applied": False}
            else:
                can_apply = (not report["check_only"] and _toolkit_phase_safe(report["components"])
                             and (action != "run" or current["mode"] == "auto"))
                item = _attempt("toolkit_release", lambda: toolkit_release.maintain(state, apply=can_apply))
                if not can_apply and not report["check_only"] and item.get("status") == "available":
                    item = {**item, "status": "deferred", "reason": "other_components_not_ready"}
            report["components"].append(item)
        report["status"] = _overall(report["components"])
        report["finished_utc"] = _now()
        with lock(state):
            latest = load_policy(state)
            if any(latest[key] != original[key] for key in ("role", "identity", "target")):
                raise UpdateError("更新目标在执行期间改变；未把本次结果写入另一目标的记录。")
            _record(state, report)
        return report


def inventory(state_dir):
    from provisioning import update_sources
    policy = load_policy(state_dir)
    baseline = json_object((SOURCE / "integrations/upstreams.lock.json").read_bytes())
    mapping = {"magpie": baseline.get("oneclick", {}).get("magpie_account_api_reviewed_commit"),
               "claude_cage": baseline.get("claude_cage", {}).get("reviewed_commit"),
               "agent_route": baseline.get("agent_route", {}).get("reviewed_source_commit"),
               "cc_gateway": baseline.get("cc_gateway", {}).get("reviewed_commit")}
    repositories = [{"component": component, **update_sources.CATALOG[component],
                     "adapter_reviewed_commit": mapping.get(component), "source_sync": "automatic",
                     "source_archive_executed": False} for component in policy["components"]]
    return {"repositories": repositories, "role": policy["role"],
            "runtime_policies": {
                "gateway_images": "fixed_publisher_digest_requires_reviewed_protocol_adapter_before_existing_transaction",
                "agent_route": "verified_release_data_and_export_only" if policy["network"] else "disabled_by_policy",
                "managed_native_claude": "official_signed_2_1_series_isolated_probe_profile_compare_and_swap_health_rollback",
                "cage_application": "supported_manual_workbench_upgrade",
                "cc_gateway_adapter": "updated_with_toolkit_release",
                "toolkit": "signed_releases_opt_in_requires_pinned_publisher_and_source",
                "docker_engine_compose_python": "system_package_manager_or_user_installation_not_replaced"},
            "other_source_catalog": {key: value for key, value in update_sources.CATALOG.items() if key not in policy["components"]}}


def status(state_dir):
    from provisioning import update_schedule, update_sources
    state = path(state_dir)
    policy = load_policy(state)
    last = read_private(state / "last-run.json", missing=True, maximum=8 * 1024 * 1024)
    if (state / "sources/owner.json").exists():
        cached = _attempt("sources", lambda: update_sources.status(state / "sources"))
    else:
        cached = {"status": "not_synced", "results": []}
    scheduler = _attempt("scheduler", lambda: update_schedule.status(state))
    return {"status": "configured", "state_dir": str(state), "policy": policy, "schedule": scheduler,
            "sources": cached, "last_run": json_object(last) if last else None,
            "inventory": inventory(state), "inference_tested": False}


def reconfigure(state_dir, *, mode=None, hour=None, minute=None):
    policy = load_policy(state_dir)
    return configure(state_dir, role=policy["role"], identity=policy["identity"], target=policy["target"],
                     toolkit_directory=policy["toolkit_directory"], network=policy["network"],
                     proxy_group=policy["proxy_group"], mode=mode, hour=hour, minute=minute)


def parser():
    p = argparse.ArgumentParser(description="Red Magic 4.26.4 仓库同步与定期更新")
    p.add_argument("--version", action="version", version=VERSION)
    p.add_argument("--state-dir", type=Path, required=True, help="安装摘要中的 updates.state_dir")
    sub = p.add_subparsers(dest="command", required=True)
    for name, description in (("status", "查看任务、缓存源码和实际更新结果"),
            ("sources", "列出所有来源与各自更新策略"), ("check", "只检查版本，不切换运行版本"),
            ("sync", "立即同步已登记的集成仓库源码，不执行上游代码"), ("run", "执行已保存策略，供定时任务调用"),
            ("apply", "本次同步并应用可管理的组件更新"), ("disable", "停用定期任务，保留状态和软件")):
        sub.add_parser(name, help=description)
    init = sub.add_parser("init", help="为已完成的旧安装启用更新，不重跑开户和部署")
    init.add_argument("--installer-state", type=Path, required=True)
    init.add_argument("--mode", choices=MODES)
    init.add_argument("--hour", type=int)
    init.add_argument("--minute", type=int)
    enable = sub.add_parser("enable", help="启用或调整已有任务")
    enable.add_argument("--mode", choices=("auto", "check"), default="auto")
    enable.add_argument("--hour", type=int)
    enable.add_argument("--minute", type=int)
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    os.umask(0o077)
    try:
        if args.command == "init":
            result = initialize_from_installer(args.state_dir, args.installer_state,
                mode=args.mode, hour=args.hour, minute=args.minute)
        elif args.command == "enable":
            result = reconfigure(args.state_dir, mode=args.mode, hour=args.hour, minute=args.minute)
        elif args.command == "disable":
            result = reconfigure(args.state_dir, mode="off")
        elif args.command == "status":
            result = status(args.state_dir)
        elif args.command == "sources":
            result = inventory(args.state_dir)
        else:
            result = run_updates(args.state_dir, action=args.command)
        print(json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False))
        return 10 if result.get("status") == "action_required" else 1 if result.get("status") in {"failed", "partial"} else 0
    except KeyboardInterrupt:
        print("更新已中断；当前状态保留，下次运行会重新核对。", file=sys.stderr)
        return 130
    except Exception as error:
        print(json.dumps({"status": "error", "reason": "maintenance_failed", "error_type": type(error).__name__,
                          "message": "更新检查或本地状态不满足条件；未显示底层敏感输出。"}, ensure_ascii=False), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
