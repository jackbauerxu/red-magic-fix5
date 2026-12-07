"""Durable, bounded browser-admin operations for one fixed audit installation.

Only the five named maintenance operations below are callable. The HTTP layer
still owns browser sessions, Origin and CSRF checks. This module revalidates the
admin principal on every read/submission and again before worker execution.
Workers use their own database connection, never the HTTP server's connection.

The most recent 32 receipts remain visible. Up to 10,000 request identifiers are
retained as replay tombstones; a forgotten receipt is never treated as a new
request. Reaching that bound fails closed. There is no automatic replay after
a process interruption, no arbitrary shell execution, and no self-restart.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import threading
import time
import uuid

from provisioning.common import SetupError, json_object, lock, path, private_dir, read_private, write_json
from provisioning.message_audit import AuditError
from provisioning import managed_maintenance, managed_services, update_sources


FORMAT = "red-magic-audit-operations-v1"
MAX_JOBS = 32
MAX_IDENTIFIERS = 10000
MAX_STATE = 2 * 1024 * 1024
ACTIONS = frozenset({"refresh-status", "check-health", "check-repositories", "enable-checks", "disable-checks"})
STATES = frozenset({"queued", "running", "succeeded", "partial", "failed", "unknown"})
ACTIVE = frozenset({"queued", "running"})
MESSAGES = {
    "invalid_request": "维护操作或请求编号不正确。",
    "not_authenticated": "管理员身份已失效，请重新登录。",
    "forbidden": "只有管理员能使用运行维护功能。",
    "operation_conflict": "这个请求编号已对应其他操作，未重复执行。",
    "operation_busy": "已有维护操作正在执行，请先查看原任务。",
    "operation_not_found": "没有找到这个请求；不要自动重新提交，请先核查最近操作。",
    "operation_history_expired": "这个操作已受理过，但详细记录已移出近期列表；没有重新执行。",
    "operation_capacity": "维护操作编号记录已达到容量上限；未删除去重记录或执行新操作。",
    "coordinator_unavailable": "另一个维护管理进程仍在运行，当前入口未接管。",
    "coordinator_closed": "维护管理入口已停止，请重新打开记录中心。",
    "state_invalid": "维护操作记录或安装归属不正确，未执行操作。",
    "installation_changed": "安装程序已变化，请重新启动记录中心后再执行维护。",
    "checks_not_configured": "请先启用仓库检查，再执行首次检查。",
    "operation_failed": "维护操作未完成，请根据当前状态处理后重新检查。",
    "maintenance_incomplete": "仓库检查或定期任务设置尚未全部完成。",
    "health_not_ready": "本机应用就绪检查未通过，模型任务尚未验收。",
    "status_incomplete": "部分运行状态未能核验，不能把旧结果当作当前正常。",
    "operation_interrupted": "维护进程曾中断，原操作结果未知；没有自动重放。",
    "operation_result_unknown": "维护操作结果尚未核验；请先刷新实际状态，不要重复提交修改。",
    "worker_unavailable": "后台维护线程未启动，操作没有被自动重试。",
    "persistence_unavailable": "维护回执暂时无法保存，结果尚待核查；不要重复提交。",
}


class OperationsError(SetupError):
    def __init__(self, reason, status=400):
        self.reason = reason if reason in MESSAGES else "operation_failed"
        self.status = status
        super().__init__(MESSAGES[self.reason])


def _identifier(value):
    if not isinstance(value, str) or len(value) != 36:
        raise OperationsError("invalid_request")
    try:
        parsed = uuid.UUID(value)
        if str(parsed) != value or parsed.version != 4:
            raise ValueError()
    except (ValueError, AttributeError):
        raise OperationsError("invalid_request") from None
    return value


def _time(value, *, optional=False):
    if optional and value is None:
        return None
    if type(value) not in {int, float} or not math.isfinite(value) or not 0 <= value < 2**53:
        raise OperationsError("state_invalid", 503)
    return value


def _boolean(value, *, optional=False):
    if optional and value is None:
        return None
    if type(value) is not bool:
        raise OperationsError("state_invalid", 503)
    return value


def _integer(value, maximum=2**53):
    if type(value) is not int or not 0 <= value <= maximum:
        raise OperationsError("state_invalid", 503)
    return value


def _choice(value, choices, *, optional=False):
    if optional and value is None:
        return None
    if not isinstance(value, str) or value not in choices:
        raise OperationsError("state_invalid", 503)
    return value


def _installation(state):
    record = json_object(read_private(state / "installation.json"))
    if (type(record.get("schema")) is not int or record["schema"] != 1
            or record.get("kind") != "red-magic-audit-installation-v1"
            or record.get("state_dir") != str(state) or record.get("status") != "prepared"
            or not isinstance(record.get("toolkit_directory"), str)):
        raise OperationsError("state_invalid", 503)
    toolkit = path(record["toolkit_directory"])
    digest = hashlib.sha256(json.dumps(record, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()
    return str(toolkit), digest


def _authorize(store, principal):
    try:
        # Public admin-only store method rechecks the HMAC proof, token row,
        # current role and revocation. No client-supplied role is trusted.
        store.notification_watermark(principal)
    except AuditError as error:
        raise OperationsError("forbidden" if error.status == 403 else "not_authenticated",
                              403 if error.status == 403 else 401) from None


def _service(raw, observed_at):
    if not isinstance(raw, dict):
        raise OperationsError("state_invalid", 503)
    result = {
        "observed_at": _time(observed_at),
        "status": _choice(raw.get("status"), {"running", "stopped", "disabled", "not_installed", "action_required", "unavailable"}),
        "enabled": _boolean(raw.get("enabled", False)),
        "active": _boolean(raw.get("active", False)),
        "runtime_verified": _boolean(raw.get("runtime_verified", False)),
        "application_ready_verified": _boolean(raw.get("application_ready_verified", False)),
        "startup": _choice(raw.get("startup"), {"system_boot", "user_manager_boot", "user_login", "unknown"}, optional=True),
        "backend": _choice(raw.get("backend"), {"systemd-system", "systemd-user"}, optional=True),
        "process_id": _integer(raw.get("process_id", 0)),
        "restart_count": _integer(raw.get("restart_count", 0)),
    }
    return result


def _repositories(rows):
    if not isinstance(rows, list) or len(rows) > len(update_sources.DEFAULT_COMPONENTS):
        raise OperationsError("state_invalid", 503)
    result, seen = [], set()
    for row in rows:
        if not isinstance(row, dict):
            raise OperationsError("state_invalid", 503)
        name = row.get("component")
        if not isinstance(name, str) or name not in update_sources.DEFAULT_COMPONENTS or name in seen:
            raise OperationsError("state_invalid", 503)
        if row.get("repository") != update_sources.CATALOG[name]["repository"]:
            raise OperationsError("state_invalid", 503)
        seen.add(name)
        item = {"component": name, "repository": update_sources.CATALOG[name]["repository"],
                "status": _choice(row.get("status"), {"updated", "unchanged", "error", "cached", "not_cached"})}
        for key in ("commit", "previous_commit", "current_commit"):
            value = row.get(key)
            if value is not None:
                if not isinstance(value, str) or not update_sources.SHA.fullmatch(value):
                    raise OperationsError("state_invalid", 503)
                item[key] = value
        if item["status"] == "error":
            item["reason"] = "source_check_failed"
        result.append(item)
    return result


def _check(raw):
    if not isinstance(raw, dict):
        raise OperationsError("state_invalid", 503)
    result = {"status": _choice(raw.get("status"), {"running", "synced", "partial", "failed"}),
            "started_at": _time(raw.get("started_at")),
            "finished_at": _time(raw.get("finished_at"), optional=True),
            "completion_verified": _boolean(raw.get("completion_verified", raw.get("status") != "running")),
            "results": _repositories(raw.get("results", [])), "runtime_applied": False}
    rows = result["results"]
    if result["status"] == "running":
        if rows or result["completion_verified"] or result["finished_at"] is not None:
            raise OperationsError("state_invalid", 503)
    else:
        if (len(rows) != len(update_sources.DEFAULT_COMPONENTS) or not result["completion_verified"]
                or result["finished_at"] is None or any(row["status"] not in {"updated", "unchanged", "error"} for row in rows)):
            raise OperationsError("state_invalid", 503)
        failures = sum(row["status"] == "error" for row in rows)
        expected = "failed" if failures == len(rows) else "partial" if failures else "synced"
        if result["status"] != expected:
            raise OperationsError("state_invalid", 503)
    if raw.get("runtime_applied", False) is not False:
        raise OperationsError("state_invalid", 503)
    return result


def _maintenance(raw, observed_at):
    if not isinstance(raw, dict):
        raise OperationsError("state_invalid", 503)
    return {"observed_at": _time(observed_at, optional=True),
            "status": _choice(raw.get("status"), {"enabled", "disabled", "not_installed", "not_configured", "action_required", "unavailable", "not_checked"}),
            "enabled": _boolean(raw.get("enabled"), optional=True),
            "scheduler_active": _boolean(raw.get("scheduler_active"), optional=True),
            "repository_count": len(update_sources.DEFAULT_COMPONENTS),
            "automatic_runtime_updates": False,
            "last_check": _check(raw["last_check"]) if raw.get("last_check") is not None else None}


HEALTH_REASONS = frozenset({"not_prepared", "configuration_invalid", "build_incomplete", "frontend_missing",
    "connection_failed", "check_timed_out", "authentication_failed", "service_unavailable", "health_protocol_unavailable",
    "protocol_mismatch", "response_invalid", "response_too_large", "maintenance_degraded", "ready"})
HEALTH_FLAGS = ("application_ready_verified", "local_http_responded", "authenticated", "protocol_verified",
               "installation_identity_verified", "storage_readable", "retention_ok")


def _health(raw):
    if not isinstance(raw, dict):
        raise OperationsError("state_invalid", 503)
    result = {"status": _choice(raw.get("status"), {"ready", "not_ready"}),
              "reason": _choice(raw.get("reason"), HEALTH_REASONS),
              "checked_at": _time(raw.get("checked_at")),
              "scope": "local_authenticated_control_protocol", "model_called": False,
              "provider_checked": False, "public_endpoint_checked": False}
    for field in HEALTH_FLAGS:
        result[field] = _boolean(raw.get(field, False))
    if (raw.get("model_called", False) is not False or raw.get("provider_checked", False) is not False
            or raw.get("public_endpoint_checked", False) is not False):
        raise OperationsError("state_invalid", 503)
    if result["status"] == "ready" and (result["reason"] != "ready" or not all(result[field] for field in HEALTH_FLAGS)):
        raise OperationsError("state_invalid", 503)
    return result


def _result(value):
    if not isinstance(value, dict) or set(value) - {"service", "maintenance", "health", "repository_check"}:
        raise OperationsError("state_invalid", 503)
    result = {}
    if "service" in value:
        result["service"] = _service(value["service"], value["service"].get("observed_at"))
    if "maintenance" in value:
        result["maintenance"] = _maintenance(value["maintenance"], value["maintenance"].get("observed_at"))
    if "health" in value:
        result["health"] = _health(value["health"])
    if "repository_check" in value:
        result["repository_check"] = _check(value["repository_check"])
    return result


class Coordinator:
    def __init__(self, installation_dir, store):
        self.state = path(installation_dir)
        if self.state / "data" != store.directory:
            raise OperationsError("state_invalid", 503)
        private_dir(self.state)
        self.store = store
        self.directory = store.directory
        self.toolkit, self.fingerprint = _installation(self.state)
        self.folder = private_dir(self.state / "browser-operations")
        self.file = self.folder / "operations.json"
        self.mutex = threading.RLock()
        self.worker = None
        self.active_request_id = None
        self.closed = False
        self.failed = False
        self.guard = lock(self.folder / "coordinator-lock")
        try:
            self.guard.__enter__()
        except (SetupError, OSError):
            self.guard = None
            raise OperationsError("coordinator_unavailable", 503) from None
        try:
            raw = read_private(self.file, missing=True, maximum=MAX_STATE)
            if raw is None:
                if any(item.name != "coordinator-lock" for item in self.folder.iterdir()):
                    raise OperationsError("state_invalid", 503)
                self._save({"schema": 1, "format": FORMAT, "state_dir": str(self.state), "uid": os.geteuid(),
                            "jobs": [], "seen": [], "observations": {"service": None, "maintenance": None, "health": None}})
            record = self._read()
            changed = False
            for job in record["jobs"]:
                if job["status"] in ACTIVE:
                    job.update(status="unknown", finished_at=time.time(), reason="operation_interrupted")
                    changed = True
            if changed:
                self._save(record)
        except BaseException:
            self._release_guard()
            raise

    def _release_guard(self):
        if self.guard is not None:
            guard, self.guard = self.guard, None
            guard.__exit__(None, None, None)

    def _read(self):
        try:
            value = json_object(read_private(self.file, maximum=MAX_STATE))
            if (set(value) != {"schema", "format", "state_dir", "uid", "jobs", "seen", "observations"}
                    or type(value["schema"]) is not int or value["schema"] != 1 or value["format"] != FORMAT
                    or value["state_dir"] != str(self.state) or type(value["uid"]) is not int
                    or value["uid"] != os.geteuid() or not isinstance(value["jobs"], list)
                    or len(value["jobs"]) > MAX_JOBS or not isinstance(value["seen"], list)
                    or len(value["seen"]) > MAX_IDENTIFIERS):
                raise OperationsError("state_invalid", 503)
            seen = set()
            for item in value["seen"]:
                identifier = _identifier(item)
                if identifier in seen:
                    raise OperationsError("state_invalid", 503)
                seen.add(identifier)
            jobs, active = set(), 0
            for job in value["jobs"]:
                if (not isinstance(job, dict) or set(job) != {"request_id", "action", "status", "created_at", "started_at",
                        "finished_at", "actor_id", "result", "reason"}):
                    raise OperationsError("state_invalid", 503)
                identifier = _identifier(job["request_id"])
                if (identifier not in seen or identifier in jobs or not isinstance(job["actor_id"], str)
                        or not re.fullmatch(r"[A-Za-z0-9_-]{24}", job["actor_id"])):
                    raise OperationsError("state_invalid", 503)
                jobs.add(identifier)
                _choice(job["action"], ACTIONS); _choice(job["status"], STATES)
                _time(job["created_at"]); _time(job["started_at"], optional=True); _time(job["finished_at"], optional=True)
                if job["reason"] is not None:
                    _choice(job["reason"], MESSAGES)
                job["result"] = _result(job["result"])
                if job["status"] in ACTIVE:
                    active += 1
                    if job["finished_at"] is not None:
                        raise OperationsError("state_invalid", 503)
                elif job["finished_at"] is None:
                    raise OperationsError("state_invalid", 503)
            if active > 1 or not isinstance(value["observations"], dict) or set(value["observations"]) != {"service", "maintenance", "health"}:
                raise OperationsError("state_invalid", 503)
            projected = _result({key: item for key, item in value["observations"].items() if item is not None})
            value["observations"] = {key: projected.get(key) for key in ("service", "maintenance", "health")}
            return value
        except OperationsError:
            raise
        except (SetupError, OSError, ValueError, TypeError, AttributeError):
            raise OperationsError("state_invalid", 503) from None

    def _save(self, value):
        try:
            if len(json.dumps(value, ensure_ascii=False).encode()) > MAX_STATE:
                raise ValueError()
            write_json(self.file, value)
        except (SetupError, OSError, ValueError, TypeError):
            raise OperationsError("persistence_unavailable", 503) from None

    def _allowed(self):
        try:
            toolkit, fingerprint = _installation(self.state)
            return toolkit == self.toolkit and fingerprint == self.fingerprint
        except (SetupError, OSError):
            return False

    @staticmethod
    def _public(job):
        return {key: value for key, value in job.items() if key != "actor_id"}

    def snapshot(self, principal):
        _authorize(self.store, principal)
        with self.mutex:
            value = self._read()
            active = next((job["request_id"] for job in value["jobs"] if job["status"] in ACTIVE), None)
            return {"available": not self.closed and not self.failed,
                    "writes_allowed": not self.closed and not self.failed and self._allowed(),
                    "active_request_id": active,
                    "jobs": [self._public(job) for job in reversed(value["jobs"])],
                    "observations": value["observations"], "remote_checked_on_read": False,
                    "receipt_capacity": MAX_JOBS, "identifier_capacity": MAX_IDENTIFIERS}

    def get(self, principal, request_id):
        _authorize(self.store, principal)
        identifier = _identifier(request_id)
        with self.mutex:
            record = self._read()
            for job in record["jobs"]:
                if job["request_id"] == identifier:
                    return self._public(job)
            raise OperationsError("operation_history_expired" if identifier in record["seen"] else "operation_not_found", 409 if identifier in record["seen"] else 404)

    def submit(self, principal, action, request_id):
        _authorize(self.store, principal)
        identifier = _identifier(request_id)
        if not isinstance(action, str) or action not in ACTIONS:
            raise OperationsError("invalid_request")
        with self.mutex:
            record = self._read()
            for job in record["jobs"]:
                if job["request_id"] == identifier:
                    if job["action"] != action:
                        raise OperationsError("operation_conflict", 409)
                    return self._public(job)
            if identifier in record["seen"]:
                raise OperationsError("operation_history_expired", 409)
            if self.closed:
                raise OperationsError("coordinator_closed", 503)
            if self.failed:
                raise OperationsError("persistence_unavailable", 503)
            if not self._allowed():
                raise OperationsError("installation_changed", 409)
            # A final receipt may become visible before its directory fsync
            # finishes (or fails). Do not admit a second operation until the
            # previous worker has settled that outcome and released its guard.
            if (self.worker is not None and self.worker.is_alive()
                    or any(job["status"] in ACTIVE for job in record["jobs"])):
                raise OperationsError("operation_busy", 409)
            if len(record["seen"]) >= MAX_IDENTIFIERS:
                raise OperationsError("operation_capacity", 429)
            try:
                authority = self.store.fork_admin(principal)
            except AuditError as error:
                raise OperationsError("forbidden" if error.status == 403 else "not_authenticated",
                                      403 if error.status == 403 else 401) from None
            job = {"request_id": identifier, "action": action, "status": "queued", "created_at": time.time(),
                   "started_at": None, "finished_at": None, "actor_id": principal["token_id"], "result": {}, "reason": None}
            record["jobs"] = (record["jobs"][-(MAX_JOBS - 1):] if MAX_JOBS > 1 else []) + [job]
            record["seen"].append(identifier)
            try:
                self._save(record)
            except OperationsError:
                authority[0].close()
                self.failed = True
                raise
            self.active_request_id = identifier
            try:
                self.worker = threading.Thread(target=self._work, args=(identifier, authority),
                                               name="red-magic-browser-maintenance", daemon=True)
                self.worker.start()
            except Exception:
                authority[0].close()
                self.worker = None
                self.active_request_id = None
                job.update(status="failed", finished_at=time.time(), reason="worker_unavailable")
                try:
                    self._save(record)
                except OperationsError:
                    self.failed = True
                    raise
            return self._public(job)

    def _perform(self, action, authority):
        if not self._allowed():
            raise OperationsError("installation_changed", 409)
        own_store, principal = authority
        _authorize(own_store, principal)
        own_store.close()
        if action == "refresh-status":
            result, failed = {}, False
            try:
                result["service"] = _service(managed_services.status(self.state, "audit"), time.time())
            except Exception:
                result["service"] = _service({"status": "unavailable"}, time.time())
                failed = True
            try:
                result["maintenance"] = _maintenance(managed_maintenance.status(self.state, "audit"), time.time())
            except Exception:
                result["maintenance"] = _maintenance({"status": "unavailable", "enabled": None, "scheduler_active": None}, time.time())
                failed = True
            return ("partial" if failed else "succeeded"), result, "status_incomplete" if failed else None
        if action == "check-health":
            from provisioning import managed_readiness
            result = _health(managed_readiness.check(self.state, "audit"))
            ready = result["status"] == "ready" and result["application_ready_verified"]
            return ("succeeded" if ready else "failed"), {"health": result}, None if ready else "health_not_ready"
        if action == "check-repositories":
            if read_private(self.state / "maintenance/policy.json", missing=True) is None:
                raise OperationsError("checks_not_configured", 409)
            result = _check(managed_maintenance.run(self.state, "audit"))
            state = {"synced": "succeeded", "partial": "partial", "failed": "failed"}.get(result["status"], "unknown")
            return state, {"repository_check": result}, None if state == "succeeded" else "maintenance_incomplete"
        if action == "enable-checks":
            # configure() validates the complete persistent source manifest,
            # file ownership and fixed installation identity before publishing.
            result = _maintenance(managed_maintenance.configure(self.state, self.toolkit, "audit"), time.time())
            ready = result["status"] == "enabled" and result["enabled"] and result["scheduler_active"]
        else:
            result = _maintenance(managed_maintenance.disable(self.state, "audit"), time.time())
            ready = (result["status"] in {"disabled", "not_installed", "not_configured"}
                     and result["enabled"] is False and result["scheduler_active"] is False)
        return ("succeeded" if ready else "failed"), {"maintenance": result}, None if ready else "maintenance_incomplete"

    def _work(self, identifier, authority):
        try:
            with self.mutex:
                record = self._read()
                job = next(job for job in record["jobs"] if job["request_id"] == identifier)
                if self.closed:
                    job.update(status="unknown", finished_at=time.time(), reason="operation_interrupted")
                    self._save(record)
                    return
                job.update(status="running", started_at=time.time())
                self._save(record)
                action = job["action"]
            try:
                outcome, result, reason = self._perform(action, authority)
                result = _result(result)
            except OperationsError as error:
                known_before_execution = error.reason in {"installation_changed", "not_authenticated", "forbidden", "checks_not_configured"}
                unknown = action in {"enable-checks", "disable-checks", "check-repositories"} and not known_before_execution
                outcome, result, reason = ("unknown" if unknown else "failed"), {}, error.reason
            except Exception:
                unknown = action in {"enable-checks", "disable-checks", "check-repositories"}
                outcome, result, reason = ("unknown" if unknown else "failed"), {}, "operation_result_unknown" if unknown else "operation_failed"
            with self.mutex:
                record = self._read()
                job = next(job for job in record["jobs"] if job["request_id"] == identifier)
                job.update(status=outcome, result=result, reason=reason, finished_at=time.time())
                for key in ("service", "maintenance", "health"):
                    if key in result:
                        record["observations"][key] = result[key]
                if "repository_check" in result:
                    previous = record["observations"]["maintenance"] or _maintenance(
                        {"status": "not_checked", "enabled": None, "scheduler_active": None}, None)
                    record["observations"]["maintenance"] = {**previous, "last_check": result["repository_check"]}
                self._save(record)
        except Exception:
            # If the result cannot be persisted, its old queued/running receipt
            # stays unresolved; it must never be silently rerun under a new job.
            self.failed = True
        finally:
            authority[0].close()
            with self.mutex:
                if self.worker is threading.current_thread():
                    self.active_request_id = None
                    if self.closed:
                        self._release_guard()

    def close(self):
        with self.mutex:
            self.closed = True
            worker = self.worker
        if worker is not None and worker is not threading.current_thread():
            worker.join(timeout=1)
        with self.mutex:
            if worker is None or not worker.is_alive():
                self._release_guard()
            # An in-flight worker retains the interprocess guard until it ends.
            # A replacement coordinator cannot mistake still-running work for
            # a crashed job merely because the HTTP server has shut down.
            return {"closed": True, "worker_still_running": bool(worker and worker.is_alive())}
