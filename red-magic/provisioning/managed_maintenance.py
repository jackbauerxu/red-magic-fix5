"""Source refresh and optional bound runtime maintenance for managed roles.

The cache contains validated, inert archives of all 17 public repositories. It
does not replace a running workspace, a patched adapter, an engine, a runtime,
or this toolkit. A successful timer registration is not a successful network
check; the separate last-check receipt makes that distinction visible.
"""
from __future__ import annotations

import os
import re
import stat
import time

from provisioning.common import SetupError, json_object, lock, path, read_private, write_json
from provisioning import update_schedule, update_sources


FORMAT = "red-magic-managed-maintenance-v1"
ROLES = frozenset({"audit", "desk"})
COMPONENTS = tuple(update_sources.CATALOG)
LEGACY_COMPONENTS = tuple(update_sources.DEFAULT_COMPONENTS)
MODE = "source-cache-only"
REASON = re.compile(r"[a-z0-9_]{1,100}\Z")


class MaintenanceError(SetupError):
    """Only fixed, credential-free messages are presented to the operator."""


def _role(role):
    if not isinstance(role, str) or role not in ROLES:
        raise MaintenanceError("定期检查角色应为记录中心或受管工作区。")
    return role


def _existing_directory(value, *, missing=False):
    folder = path(value)
    try:
        info = folder.stat()
    except FileNotFoundError:
        if missing:
            return None
        raise MaintenanceError("安装尚未准备，不能创建定期检查任务。") from None
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise MaintenanceError("定期检查状态目录必须属于当前用户且为私有目录。")
    return folder


def _installation(state, role):
    """Read only enough installation identity to avoid adopting arbitrary dirs.

    No cryptography, provider credential, Node, or model-engine import is needed
    for this independent maintenance path. Broken runtimes can still have their
    schedules inspected or disabled through the read-only policy path.
    """
    _existing_directory(state)
    if role == "audit":
        record = json_object(read_private(state / "installation.json"))
        ready = (type(record.get("schema")) is int and record["schema"] == 1
                 and record.get("kind") == "red-magic-audit-installation-v1"
                 and record.get("state_dir") == str(state)
                 and record.get("status") == "prepared")
    else:
        _existing_directory(state / "instance")
        record = json_object(read_private(state / "instance/instance.json"))
        ready = (type(record.get("schema")) is int and record["schema"] == 1
                 and record.get("format") == "red-magic-desk-instance-v1"
                 and record.get("build_complete") is True)
    if not ready:
        raise MaintenanceError("请先完成对应安装，再启用或运行定期源码检查。")


def _folder(state):
    return path(state / "maintenance")


def _read(state, role):
    if _existing_directory(state, missing=True) is None:
        return None
    folder = _existing_directory(_folder(state), missing=True)
    if folder is None:
        return None
    raw = read_private(folder / "policy.json", missing=True)
    if raw is None:
        if any(item.name != ".installer.lock" for item in folder.iterdir()):
            raise MaintenanceError("现有检查目录缺少归属记录，未自动接管。")
        return None
    value = json_object(raw)
    expected = {"schema", "format", "role", "state_dir", "components", "mode", "created_at"}
    if (set(value) != expected or type(value.get("schema")) is not int or value["schema"] != 1
            or value.get("format") != FORMAT or value.get("role") != role
            or value.get("state_dir") != str(state) or value.get("components") not in (list(COMPONENTS), list(LEGACY_COMPONENTS))
            or value.get("mode") != MODE or type(value.get("created_at")) is not int
            or not 0 <= value["created_at"] < 2**53):
        raise MaintenanceError("源码检查归属或模式不正确，未自动修改。")
    return value


def _base(state, role):
    return {"product": "Red Magic", "role": role, "state_dir": str(state), "mode": MODE,
            "components": list(COMPONENTS), "source_cache_only": True,
            "runtime_applied": False, "automatic_runtime_updates": False,
            "archive_extracted": False, "publisher_signature_verified": False}


def _scheduled(state, role, result):
    return {**_base(state, role), "status": result["status"], "schedule": result,
            "enabled": result.get("enabled") is True,
            "scheduler_active": result.get("scheduler_active") is True}


def _schedule_owner(state, role):
    record = update_schedule._read(state)
    if record is not None and any(plan and plan["role"] != role for plan in (record["active"], record["pending"])):
        raise MaintenanceError("现有定期任务属于另一安装角色，未自动接管。")


def configure(state_dir, toolkit_directory, role, *, hour=None, minute=None, _guard=None, _scheduler_guard=None):
    """Opt in to a private policy and a verifiable daily scheduler task.

    A missing manager leaves an intended policy and pending schedule; the
    returned status is action_required. The operator may still run a manual
    check using that policy. Repeating configure preserves an existing time.
    """
    role, state = _role(role), path(state_dir)
    _installation(state, role)
    # Validate platform, coordinator, and time before writing a policy. The
    # scheduler repeats validation under its separate ownership lock.
    update_schedule._host(role)
    update_schedule._toolkit(toolkit_directory, role)
    if hour is not None or minute is not None:
        update_schedule._time(3 if hour is None else hour, 30 if minute is None else minute)
    _read(state, role)
    with lock(_folder(state)):
        _schedule_owner(state, role)
        policy = _read(state, role)
        if _guard is not None:
            _guard()
        if policy is None:
            policy = {"schema": 1, "format": FORMAT, "role": role, "state_dir": str(state),
                      "components": list(COMPONENTS), "mode": MODE, "created_at": int(time.time())}
            write_json(_folder(state) / "policy.json", policy)
        elif policy["components"] != list(COMPONENTS):
            policy = {**policy, "components": list(COMPONENTS)}
            write_json(_folder(state) / "policy.json", policy)
        guard_options = {} if _scheduler_guard is None else {"_guard": lambda: _scheduler_guard(policy)}
        result = update_schedule.install(state, toolkit_directory, role, hour=hour, minute=minute, **guard_options)
    return _scheduled(state, role, result)


install_schedule = configure


def _item(value, component):
    """Project the upstream receipt into fixed, non-secret display fields."""
    if not isinstance(value, dict) or value.get("component") != component:
        raise MaintenanceError("源码检查返回的仓库身份不匹配。")
    repository = update_sources.CATALOG[component]["repository"]
    if value.get("repository") != repository or value.get("runtime_applied") is not False:
        raise MaintenanceError("源码检查返回的仓库或运行模式无效。")
    state = value.get("status")
    if state not in {"updated", "unchanged", "error"}:
        raise MaintenanceError("源码检查返回的状态无效。")
    result = {"component": component, "repository": repository, "status": state, "runtime_applied": False}
    if state == "error":
        reason = value.get("reason")
        result["reason"] = reason if isinstance(reason, str) and REASON.fullmatch(reason) else "source_check_failed"
        retry = value.get("retry_after")
        if type(retry) is int and 0 <= retry < 2**53:
            result["retry_after"] = retry
        result["previous_cache_preserved"] = True
    else:
        commit, previous = value.get("commit"), value.get("previous_commit")
        if (not isinstance(commit, str) or not update_sources.SHA.fullmatch(commit)
                or previous is not None and (not isinstance(previous, str) or not update_sources.SHA.fullmatch(previous))):
            raise MaintenanceError("源码检查返回的固定提交无效。")
        result.update(commit=commit, previous_commit=previous, archive_extracted=False)
    return result


def _check_report(report, *, allow_legacy=False):
    if not isinstance(report, dict) or report.get("runtime_applied") is not False:
        raise MaintenanceError("源码检查报告无效。")
    values = report.get("results")
    selected = LEGACY_COMPONENTS if allow_legacy and isinstance(values, list) and len(values) == len(LEGACY_COMPONENTS) else COMPONENTS
    if not isinstance(values, list) or len(values) != len(selected):
        raise MaintenanceError("源码检查未覆盖完整仓库列表。")
    results = [_item(value, component) for component, value in zip(selected, values)]
    errors = sum(item["status"] == "error" for item in results)
    state = "failed" if errors == len(results) else "partial" if errors else "synced"
    if report.get("status") != state:
        raise MaintenanceError("源码检查汇总和逐仓库结果不一致。")
    return state, results


def _failure(reason="source_check_failed"):
    return [{"component": component, "repository": update_sources.CATALOG[component]["repository"],
             "status": "error", "reason": reason, "previous_cache_preserved": True,
             "runtime_applied": False} for component in COMPONENTS]


def _last_check(state):
    raw = read_private(_folder(state) / "last-check.json", missing=True)
    if raw is None:
        return None
    value = json_object(raw)
    if (set(value) != {"schema", "status", "started_at", "finished_at", "results", "runtime_applied"}
            or type(value.get("schema")) is not int or value["schema"] != 1
            or type(value.get("started_at")) is not int or not 0 <= value["started_at"] < 2**53
            or value.get("runtime_applied") is not False):
        raise MaintenanceError("上次源码检查记录损坏，未报告成功。")
    if value.get("status") == "running":
        if value.get("finished_at") is not None or value.get("results") != []:
            raise MaintenanceError("上次源码检查中断记录不正确。")
        return {**value, "completion_verified": False}
    if type(value.get("finished_at")) is not int or not 0 <= value["finished_at"] < 2**53:
        raise MaintenanceError("上次源码检查结束时间不正确。")
    state_value, results = _check_report(value, allow_legacy=True)
    return {**value, "status": state_value, "results": results, "completion_verified": True}


def run(state_dir, role, *, progress=None, _guard=None):
    """Run one configured check; never consult/require the OS scheduler.

    A pending or disabled schedule does not prevent an explicit manual check.
    Concurrent checks for one installation are refused by the private lock.
    A crash leaves a running receipt, never a manufactured success or replay.
    """
    role, state = _role(role), path(state_dir)
    if _read(state, role) is None:
        raise MaintenanceError("尚未配置源码检查；请先启用定期检查。")
    _installation(state, role)
    with lock(_folder(state)):
        selected = _read(state, role)
        if selected["components"] != list(COMPONENTS):
            write_json(_folder(state) / "policy.json", {**selected, "components": list(COMPONENTS)})
        if _guard is not None:
            _guard()
        started = int(time.time())
        target = _folder(state) / "last-check.json"
        write_json(target, {"schema": 1, "status": "running", "started_at": started,
                           "finished_at": None, "results": [], "runtime_applied": False})
        try:
            report = update_sources.sync_sources(_folder(state) / "sources", COMPONENTS, progress=progress)
            outcome, results = _check_report(report)
        except (SetupError, OSError, ValueError):
            # Public archive operations may fail before producing their normal
            # per-repository report. Never echo exception text or claim current.
            outcome, results = "failed", _failure()
        receipt = {"schema": 1, "status": outcome, "started_at": started,
                   "finished_at": int(time.time()), "results": results, "runtime_applied": False}
        write_json(target, receipt)
    result = {**_base(state, role), **receipt, "completion_verified": True}
    # A legacy source-only schedule is still readable. Once a runtime policy
    # is enrolled by startup or update-enable, run its real transactional path
    # after releasing the independent source cache lock.
    from provisioning import managed_runtime_updates
    if managed_runtime_updates.policy(state, role) is not None:
        try:
            runtime = managed_runtime_updates.run(state, role)
        except (SetupError, OSError, ValueError):
            runtime = {"status": "deferred", "runtime_applied": False, "components": [],
                       "reason": "managed_runtime_update_not_ready", "all_runtimes_latest": False}
        result.update(runtime_updates=runtime, source_cache_only=False,
                      automatic_runtime_updates=runtime.get("mode") != "off",
                      runtime_applied=runtime.get("runtime_applied") is True,
                      overall_status=runtime["status"] if outcome == "synced" else "partial")
    return result


check = run


def status(state_dir, role):
    """Read verified local receipts; no filesystem creation or network call."""
    role, state = _role(role), path(state_dir)
    if _read(state, role) is None:
        return {**_base(state, role), "status": "not_configured", "enabled": False,
                "scheduler_active": False, "schedule": None, "last_check": None,
                "source_cache": [], "remote_checked": False}
    _schedule_owner(state, role)
    schedule = update_schedule.status(state)
    last = _last_check(state)
    cache = update_sources.status(_folder(state) / "sources")
    safe_cache = []
    for item in cache["results"]:
        if item.get("component") not in COMPONENTS:
            raise MaintenanceError("源码缓存包含未配置仓库，未自动接管。")
        safe_cache.append({key: item[key] for key in ("component", "repository", "status", "current_commit",
                           "previous_commit", "runtime_applied", "reason") if key in item})
    result = {**_scheduled(state, role, schedule), "last_check": last,
              "source_cache": safe_cache, "remote_checked": False}
    from provisioning import managed_runtime_updates
    runtime = managed_runtime_updates.status(state, role)
    if runtime["status"] != "not_configured":
        result.update(runtime_updates=runtime, source_cache_only=False,
                      automatic_runtime_updates=runtime["policy"]["mode"] == "auto")
    return result


def disable(state_dir, role, *, _guard=None):
    """Disable only the owned timer; do not stop services or delete caches."""
    role, state = _role(role), path(state_dir)
    if _read(state, role) is None:
        return {**_base(state, role), "status": "not_configured", "enabled": False,
                "scheduler_active": False, "schedule": None}
    # A running check owns maintenance/.installer.lock. Disabling future timer
    # activations must remain possible without interrupting that current check;
    # the scheduler has its own ownership/operation lock.
    _schedule_owner(state, role)
    guard_options = {} if _guard is None else {"_guard": _guard}
    result = update_schedule.disable(state, **guard_options)
    from provisioning import managed_runtime_updates
    managed_runtime_updates.disable(state, role)
    return _scheduled(state, role, result)
