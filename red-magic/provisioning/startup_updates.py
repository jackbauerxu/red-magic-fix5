"""Queue source maintenance at startup and refresh all declared repositories.

This is independent of daily maintenance policies. Source generations are
verified and atomically selected by update_sources; executable adapters retain
their existing compatibility/signature gates. Reports never equate a downloaded
repository with an upgraded running process. Startup only schedules a detached
check with persistent cooldown/backoff; read-only status is inert.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
from pathlib import Path
import pwd
import platform
import re
import stat
import threading

from provisioning import update_sources
from provisioning.common import SetupError, json_object, lock, path, read_private, write_json


FORMAT = "red-magic-startup-updates-v1"
COMPONENTS = tuple(update_sources.CATALOG)
_attempted = False
_entry_lock = threading.Lock()
_last_entry = None
_runtime_attempted = set()
_REASON = re.compile(r"[a-z0-9_]{1,100}\Z")


def default_state():
    """Use the OS account home, not a caller-controlled HOME/XDG override."""
    try:
        return path(Path(pwd.getpwuid(os.geteuid()).pw_dir) / ".config/red-magic/startup-updates")
    except (KeyError, OSError):
        raise SetupError("无法确定启动更新所属系统用户。") from None


def _utc():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _item(raw, component):
    expected = update_sources.CATALOG[component]
    if (not isinstance(raw, dict) or raw.get("component") != component
            or raw.get("repository") != expected["repository"]
            or raw.get("runtime_applied") is not False
            or "channel" in raw and raw["channel"] != expected["channel"]
            or raw.get("publisher_signature_verified", False) is not False
            or raw.get("upstream_code_executed", False) is not False):
        raise SetupError("启动更新的仓库回执身份不匹配。")
    result = {"component": component, "repository": expected["repository"],
              "channel": expected["channel"], "runtime_applied": False}
    if raw.get("status") == "error":
        if raw.get("latest_verified", False) is not False:
            raise SetupError("失败的仓库回执不能声明已验证最新版本。")
        reason = raw.get("reason")
        result.update(status="error", reason=reason if isinstance(reason, str) and _REASON.fullmatch(reason)
                      else "repository_sync_failed", latest_verified=False)
        retry = raw.get("retry_after")
        if type(retry) is int and 0 <= retry < 2**53:
            result["retry_after"] = retry
        return result
    if (not isinstance(raw.get("status"), str) or raw["status"] not in {"updated", "unchanged"}
            or not isinstance(raw.get("commit"), str) or not update_sources.SHA.fullmatch(raw["commit"])
            or not isinstance(raw.get("archive_sha256"), str)
            or not update_sources.DIGEST.fullmatch(raw["archive_sha256"])
            or type(raw.get("archive_bytes")) is not int or not 1 <= raw["archive_bytes"] <= update_sources.MAX_ARCHIVE
            or raw.get("archive_extracted") is not False
            or raw.get("latest_verified", True) is not True):
        raise SetupError("启动更新的源码完整性回执无效。")
    result.update(status=raw["status"], commit=raw["commit"], archive_sha256=raw["archive_sha256"],
                  archive_bytes=raw["archive_bytes"], latest_verified=True)
    return result


def _failures(reason):
    return [{"component": name, "repository": update_sources.CATALOG[name]["repository"],
             "channel": update_sources.CATALOG[name]["channel"], "status": "error",
             "reason": reason, "latest_verified": False, "runtime_applied": False} for name in COMPONENTS]


def _base():
    return {"schema": 1, "kind": FORMAT, "components": list(COMPONENTS),
            "scope": "all_declared_public_repositories", "every_process_start": False,
            "auto_schedule": "background_with_persistent_cooldown",
            "runtime_all_latest": False, "upstream_code_executed": False,
            "publisher_signature_verified": False}


def _recorded_item(raw, component):
    """Validate a stored normalized row, not just a truthy latest flag."""
    if not isinstance(raw, dict):
        raise SetupError("启动更新的仓库记录不完整。")
    expected = _item({**raw, "archive_extracted": False}, component)
    if (set(raw) != set(expected) or raw != expected
            or raw.get("latest_verified") is not expected["latest_verified"]):
        raise SetupError("启动更新的仓库记录字段互相矛盾。")
    return expected


def _recorded_time(value):
    if not isinstance(value, str) or len(value) > 64:
        raise SetupError("启动更新记录的时间无效。")
    try:
        result = dt.datetime.fromisoformat(value)
    except ValueError:
        raise SetupError("启动更新记录的时间无效。") from None
    if result.tzinfo is None or result.utcoffset() is None:
        raise SetupError("启动更新记录的时间缺少时区。")
    return result


def _recorded_report(raw):
    """Recompute completed status from one canonical row per repository.

    ``running`` is the empty receipt written before a refresh starts. It must
    never inherit a prior completed run's rows, count, or success flag.
    """
    base = _base()
    fields = set(base) | {"status", "started_at", "finished_at", "results",
                          "all_repositories_latest", "latest_verified_count",
                          "total_repositories", "compatibility"}
    if (not isinstance(raw, dict) or set(raw) - fields
            or any(type(raw.get(key)) is not type(value) or raw[key] != value
                   for key, value in base.items())
            or not isinstance(raw.get("status"), str)
            or raw["status"] not in {"running", "updated", "partial", "failed"}
            or not isinstance(raw.get("results"), list)):
        raise SetupError("启动更新记录不完整，不能据此声明已更新。")
    started = _recorded_time(raw.get("started_at"))
    if raw["status"] == "running":
        if (raw["results"] or raw.get("finished_at") is not None
                or raw.get("all_repositories_latest") is not False
                or "latest_verified_count" in raw and
                (type(raw["latest_verified_count"]) is not int or raw["latest_verified_count"] != 0)
                or "total_repositories" in raw and
                (type(raw["total_repositories"]) is not int or raw["total_repositories"] != len(COMPONENTS))):
            raise SetupError("进行中的启动更新记录包含已完成结果。")
        results, passed = [], 0
    else:
        if len(raw["results"]) != len(COMPONENTS):
            raise SetupError("启动更新记录缺少仓库或包含重复仓库。")
        results = [_recorded_item(row, name) for row, name in zip(raw["results"], COMPONENTS)]
        passed = sum(row["latest_verified"] for row in results)
        expected_status = "updated" if passed == len(COMPONENTS) else "partial" if passed else "failed"
        if (_recorded_time(raw.get("finished_at")) < started
                or raw["status"] != expected_status
                or type(raw.get("latest_verified_count")) is not int or raw["latest_verified_count"] != passed
                or type(raw.get("total_repositories")) is not int or raw["total_repositories"] != len(COMPONENTS)
                or raw.get("all_repositories_latest") is not (passed == len(COMPONENTS))):
            raise SetupError("启动更新记录的状态、数量或时间互相矛盾。")
    return {**base, "status": raw["status"], "started_at": raw["started_at"],
            "finished_at": raw.get("finished_at"), "results": results,
            "latest_verified_count": passed, "total_repositories": len(COMPONENTS),
            "all_repositories_latest": raw["status"] == "updated"}


def _source_receipt_matches(report, cache):
    """A cached archive alone cannot prove that a remote check succeeded.

    Require the complete source synchronizer receipt from the same completed
    startup check. A later direct refresh, missing receipt, or contradictory
    source result conservatively invalidates this historical success claim.
    """
    source = cache.get("last_run") if isinstance(cache, dict) else None
    fields = {"schema", "status", "checked_at", "results", "runtime_applied"}
    if (report["status"] != "updated" or not isinstance(source, dict) or set(source) != fields
            or type(source.get("schema")) is not int or source["schema"] != 1
            or source.get("status") != "synced" or source.get("runtime_applied") is not False
            or not isinstance(source.get("results"), list)
            or len(source["results"]) != len(COMPONENTS)):
        return False
    try:
        checked = _recorded_time(source.get("checked_at"))
        results = [_item(row, name) for row, name in zip(source["results"], COMPONENTS)]
        return (_recorded_time(report["started_at"]) <= checked <= _recorded_time(report["finished_at"])
                and results == report["results"])
    except (SetupError, ValueError):
        return False


def _cache_intact(state, report, cache):
    """Bind normalized receipts to real current archives, including digest.

    The inventory checks previous generations as well as current ones. A
    separate immutable snapshot then binds the historical report to actual
    bytes, and rejects a cache rotation between the two reads. This is only an
    explicit status operation; the session-entry path never calls it.
    """
    if (not isinstance(cache, dict) or type(cache.get("schema")) is not int or cache["schema"] != 1
            or cache.get("status") != "cached" or cache.get("runtime_applied") is not False
            or cache.get("remote_checked") is not False or not isinstance(cache.get("results"), list)
            or len(cache["results"]) != len(COMPONENTS)):
        return False
    current = {}
    for row in cache["results"]:
        if not isinstance(row, dict):
            return False
        component = row.get("component")
        if (not isinstance(component, str) or component not in COMPONENTS or component in current
                or row.get("repository") != update_sources.CATALOG[component]["repository"]
                or row.get("status") != "cached" or row.get("runtime_applied") is not False
                or not isinstance(row.get("current_commit"), str)
                or not update_sources.SHA.fullmatch(row["current_commit"])):
            return False
        current[component] = row
    historical = {row["component"]: row for row in report["results"]}
    for component in COMPONENTS:
        try:
            actual = update_sources.snapshot(state / "sources", component)
        except (SetupError, OSError, ValueError):
            return False
        if (not isinstance(actual, dict) or actual.get("component") != component
                or actual.get("repository") != update_sources.CATALOG[component]["repository"]
                or actual.get("current_commit") != current[component]["current_commit"]
                or actual.get("commit") != current[component]["current_commit"]
                or actual.get("runtime_applied") is not False or actual.get("archive_extracted") is not False):
            return False
        receipt = historical.get(component)
        if receipt and receipt["latest_verified"] and any(
                actual.get(key) != receipt[key] for key in ("commit", "archive_sha256", "archive_bytes")):
            return False
    return True


def _owner(state):
    owner = state / "owner.json"
    raw = read_private(owner, missing=True)
    identity = {"schema": 1, "kind": FORMAT, "uid": os.geteuid()}
    if raw is None:
        if any(child.name != ".installer.lock" for child in state.iterdir()):
            raise SetupError("启动更新目录缺少归属记录，未自动接管。")
        write_json(owner, identity)
    elif json_object(raw) != identity:
        raise SetupError("启动更新目录的归属记录不正确。")


def configure_transport(state_dir=None, *, proxy_url=None):
    """Enroll an explicit public-source route without probing or fetching."""
    state = path(state_dir) if state_dir is not None else default_state()
    with lock(state):
        _owner(state)
        return update_sources.configure_transport(state / "sources", proxy_url=proxy_url)


def run(state_dir=None, *, progress=None):
    """Synchronously refresh all sources once; no timer or service is installed."""
    state = path(state_dir) if state_dir is not None else default_state()
    with lock(state):
        _owner(state)
        started = _utc()
        report = {**_base(), "status": "running", "started_at": started, "finished_at": None,
                  "all_repositories_latest": False, "results": []}
        write_json(state / "last-run.json", report)
        try:
            raw_report = update_sources.sync_sources(state / "sources", COMPONENTS, progress=progress)
            values = raw_report.get("results") if isinstance(raw_report, dict) else None
            if (not isinstance(values, list) or len(values) != len(COMPONENTS)
                    or type(raw_report.get("schema")) is not int or raw_report["schema"] != 1
                    or raw_report.get("runtime_applied") is not False):
                raise SetupError("启动更新返回的仓库清单不完整。")
            results = [_item(raw, name) for raw, name in zip(values, COMPONENTS)]
            errors = sum(item["status"] == "error" for item in results)
            expected = "failed" if errors == len(COMPONENTS) else "partial" if errors else "synced"
            if raw_report.get("status") != expected:
                raise SetupError("启动更新返回的仓库状态互相矛盾。")
        except (SetupError, OSError, ValueError):
            results = _failures("startup_update_incomplete")
        passed = sum(item["latest_verified"] for item in results)
        report.update(status="updated" if passed == len(COMPONENTS) else "partial" if passed else "failed",
                      finished_at=_utc(), results=results, all_repositories_latest=passed == len(COMPONENTS),
                      latest_verified_count=passed, total_repositories=len(COMPONENTS))
        # Source synchronization remains independent of executable activation.
        # Each actual source refresh pins the complete compatibility inventory;
        # a missing adapter is visible and never executes a cached checkout.
        from provisioning import upstream_compatibility
        try:
            upstream_compatibility.check(state / "compatibility", state / "sources")
            report["compatibility"] = upstream_compatibility.validate(state / "compatibility", progress=progress)
        except (SetupError, OSError, ValueError):
            report["compatibility"] = {"status": "blocked", "reason": "compatibility_check_incomplete",
                                       "runtime_applied": False, "all_runtimes_latest": False}
        write_json(state / "last-run.json", report)
        return report


def status(state_dir=None):
    """Return verified local receipts without writing, probing or downloading."""
    state = path(state_dir) if state_dir is not None else default_state()
    if not state.exists():
        return {**_base(), "status": "not_run", "results": [], "remote_checked_now": False,
                "all_repositories_latest": False}
    info = state.stat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077
            or json_object(read_private(state / "owner.json")) != {"schema": 1, "kind": FORMAT, "uid": os.geteuid()}):
        raise SetupError("启动更新目录的归属或权限不正确。")
    report = _recorded_report(json_object(read_private(state / "last-run.json", maximum=512 * 1024)))
    # A recorded remote head is only a statement about that past check. Recheck
    # the current local archives as well; never claim current remote freshness.
    cache = update_sources.status(state / "sources")
    intact = _cache_intact(state, report, cache)
    source_matches = _source_receipt_matches(report, cache)
    from provisioning import upstream_compatibility
    compatibility = upstream_compatibility.status(state / "compatibility")
    return {**report, "compatibility": compatibility, "remote_checked_now": False, "cached_archives_intact": bool(intact),
            "all_repositories_latest": False,
            "source_receipt_matches_last_check": source_matches,
            "all_repositories_latest_at_last_check": report.get("all_repositories_latest") is True and intact and source_matches}


def should_run(args):
    if getattr(args, "startup_updates", "auto") == "off" or getattr(args, "offline", False):
        return False
    if platform.system() not in {"Linux", "Darwin"}:
        return False
    role, action = getattr(args, "role", None), getattr(args, "action", None)
    if role in {"desk", "personal", "native-client", "client", "local-server", "workspace", "workspace-host", "channels"} and os.geteuid() == 0:
        return False
    if role is None:
        return getattr(args, "command", None) in {"menu", "web"}
    if role in {"server", "client", "native-client", "local-server"}:
        return True
    actions = {
        "personal": {"install", "use", "start", "choose-project"},
        "workspace": {"connect", "use", "start"},
        "workspace-host": {"prepare", "attach"},
        "channels": {"menu", "setup", "start", "use"},
        "desk": {"use", "prepare", "build", "start", "manage", "service-install", "service-start"},
        "audit": {"menu", "setup", "serve", "service-install", "service-start"},
        "operations": {"serve", "use", "open"},
    }
    return action in actions.get(role, set())


def prepare_entry(args, *, progress=print):
    """Queue source maintenance without putting it on the session path.

    The detached coordinator deduplicates across processes and applies its
    persistent cooldown/backoff. Nested menus share this scheduling receipt;
    neither a network request nor an archive integrity scan runs here.
    """
    global _attempted, _last_entry
    if not should_run(args):
        return {"status": "not_requested", "all_repositories_latest": False}
    with _entry_lock:
        if _attempted:
            return _last_entry or {"status": "running", "all_repositories_latest": False}
        _attempted = True
        _last_entry = {"status": "scheduling", "blocking": False,
                       "runtime_applied": False, "all_repositories_latest": False}

    from provisioning import startup_jobs
    try:
        _last_entry = startup_jobs.request("sources")
        if _last_entry["status"] == "scheduled":
            progress("上游仓库更新已交给后台维护；继续使用本地已准备好的版本。")
        elif _last_entry["status"] == "already_running":
            progress("上游仓库后台维护正在运行；本次启动共用该任务。")
        elif _last_entry["status"] in {"retry_later", "failed"}:
            progress("上游仓库维护稍后重试；可以继续使用本地已准备好的版本。")
    except (SetupError, OSError, ValueError):
        _last_entry = {"status": "failed", "reason": "startup_update_unavailable",
                       "blocking": False, "runtime_applied": False, "all_repositories_latest": False}
        progress("上游仓库后台维护暂不可用；可以继续使用本地已准备好的版本。")
    return _last_entry


def refresh_selected_installation(record, *, progress=print):
    """Queue a check for the selected installation's existing auto policy.

    This never creates a maintenance policy, changes an explicit off/check
    preference, scans for other installations, or bypasses an active-session,
    publisher-signature, image-health or rollback check in updates.py. Session
    entry never applies an update or switches the toolkit under this process.
    """
    from provisioning import easy_state
    import updates
    try:
        current = easy_state._fresh(record)
        if current["status"] != "complete":
            return {"status": "not_ready", "runtime_all_latest": False}
        state = path(current["updates_state_dir"])
        if read_private(state / "policy.json", missing=True) is None:
            return {"status": "not_configured", "runtime_all_latest": False}
        policy = updates.load_policy(state)
        if any(policy.get(key) != current[key] for key in ("role", "identity", "target")):
            raise SetupError("启动更新策略不属于所选安装。")
        if policy["mode"] != "auto":
            return {"status": "disabled_by_existing_policy", "mode": policy["mode"], "runtime_all_latest": False}
        key = (str(state), current["role"], current["identity"])
        if key in _runtime_attempted:
            return {"status": "already_attempted_this_process", "runtime_all_latest": False}
        _runtime_attempted.add(key)
        from provisioning import startup_jobs
        result = startup_jobs.request("installation_check", target=state)
        if result["status"] == "scheduled":
            progress("所选安装的版本检查已交给后台；会话继续使用当前已验证的运行版本。")
        return {**result, "restart_required": False, "runtime_all_latest": False}
    except (SetupError, OSError, ValueError, KeyError):
        progress("所选安装的后台版本检查暂不可用；当前运行版本保持不变。")
        return {"status": "failed", "blocking": False, "runtime_applied": False,
                "restart_required": False, "runtime_all_latest": False}


def main(argv=None):
    parser = argparse.ArgumentParser(description="启动按冷却期安排后台仓库维护；run 立即同步，status 仅读取上次记录")
    parser.add_argument("action", choices=("run", "status"))
    parser.add_argument("--state-dir", type=Path)
    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        report = run(args.state_dir, progress=print) if args.action == "run" else status(args.state_dir)
        print(json.dumps(report, ensure_ascii=False, indent=2))
        return 0 if args.action == "status" or report.get("all_repositories_latest") else 1
    except (SetupError, OSError, ValueError):
        print("无法安全完成启动仓库更新，请检查私有记录与网络条件。")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
