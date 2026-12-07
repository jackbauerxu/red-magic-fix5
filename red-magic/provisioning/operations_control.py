"""Fixed, confirmed local controls with private durable replay protection.

The controller does not discover installations or accept shell commands. Its
caller selects a local target, keeps opaque previews inside an authenticated
session and supplies a fresh authorization guard at execution. Only apply may
create journal state. A process interruption is never permission to replay an
accepted identifier; history observes existing locks without creating them.
"""
from __future__ import annotations

from dataclasses import dataclass
import fcntl
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import platform
import re
import secrets
import stat
import threading
import time
import uuid

from provisioning.common import SetupError, json_object, lock, path, private_dir, read_private, write_json
from provisioning import managed_maintenance, managed_services, update_schedule


FORMAT = "red-magic-operations-control-v1"
MAX_DETAILS = 32
MAX_IDENTIFIERS = 10000
MAX_STATE = 8 * 1024 * 1024
PREVIEW_TTL = 600
ROLES = frozenset({"desk", "audit"})
STATES = frozenset({"running", "succeeded", "partial", "failed", "unknown"})
LABELS = {"service-start": "启动已登记的后台服务", "service-stop": "停止当前后台服务",
          "service-disable": "停用后台服务和自动启动", "update-check": "立即检查仓库源码",
          "update-enable": "开启每日仓库检查", "update-disable": "关闭每日仓库检查"}
ACTIONS = frozenset(LABELS)
IMPACTS = {
    "service-start": ["启动这个已登记的服务；保留原来的自动启动设置。", "启动后另查本机连接；不发送模型任务。"],
    "service-stop": ["停止这个后台服务，正在运行的任务可能中断，请先完成或保存工作。", "保留下一次登录或开机的启动设置。"],
    "service-disable": ["停止这个后台服务，正在运行的任务可能中断，请先完成或保存工作。", "同时关闭原来的自动启动设置，保留项目、客户与记录。"],
    "update-check": ["联网检查并缓存已配置的仓库源码，需要下载时间与空间。", "不执行仓库代码，不替换正在运行的版本。"],
    "update-enable": ["核验并保存当前工具包，在此安装登记每日源码检查。", "已有检查时刻保持不变；首次使用机器当地时间 03:30。", "计划启用和首次联网检查分别记录。"],
    "update-disable": ["关闭这个安装之后的定时仓库检查。", "不停止工作区服务，不删除缓存；已经开始的检查可以继续。"],
}
MESSAGES = {
    "invalid_request": "维护操作、目标或请求编号不正确。",
    "source_changed": "运行中心程序已变化，请重新打开新版运行中心后再执行。",
    "installation_changed": "所选安装或原确认条件已变化，请刷新并重新预览。",
    "not_prepared": "所选安装尚未准备，不能执行维护。",
    "service_not_installed": "此安装尚未登记后台服务，请先使用原安装向导完成登记。",
    "checks_not_configured": "尚未配置仓库检查，请先开启每日检查。",
    "state_invalid": "维护记录、安装归属或文件权限无法核验，已保留现场。",
    "confirmation_expired": "原确认已过期、已使用或不属于本运行中心，请重新预览。",
    "operation_conflict": "此操作编号已对应其他确认内容，没有重复执行。",
    "operation_busy": "这个安装已有维护操作正在执行，请查询原操作结果。",
    "operation_not_found": "没有找到这个操作编号，请先核对最近记录，不要自动重做。",
    "operation_history_expired": "该编号已受理过，但详细结果已移出近期记录；没有重复执行。",
    "operation_capacity": "维护编号记录已满，请保留证据后维护；未删除防重放记录。",
    "persistence_unavailable": "维护结果未能可靠保存，请先核对实际状态，不要重复提交。",
    "operation_interrupted": "原维护进程已结束，操作结果仍待核查；没有自动重放。",
    "operation_failed": "维护没有完成，请先核对当前状态和原操作记录。",
    "operation_partial": "部分条件尚未核验通过，请查看实际状态；没有报告整体成功。",
    "operation_succeeded": "本次操作及其指定检查已完成；这是当时的结果。",
    "operation_running": "操作正在执行，请查询这个原编号，不要重复提交。",
    "toolkit_unavailable": "当前入口没有提供可核验的持久工具包，未登记定期任务。",
    "host_unavailable": "这些维护动作需要使用对应 Linux 或 macOS 普通系统用户。",
}
NAME = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}\Z")
HEX = re.compile(r"[0-9a-f]{64}\Z")


class OperationsControlError(SetupError):
    def __init__(self, reason, status=400):
        self.reason = reason if reason in MESSAGES else "operation_failed"
        self.status = status
        super().__init__(MESSAGES[self.reason])


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode()


def _digest(value):
    return hashlib.sha256(_canonical(value)).hexdigest()


def _id(value):
    try:
        parsed = uuid.UUID(value) if isinstance(value, str) and len(value) == 36 else None
        if parsed is None or str(parsed) != value or parsed.version != 4:
            raise ValueError()
    except (ValueError, AttributeError):
        raise OperationsControlError("invalid_request") from None
    return value


def _role(value):
    if not isinstance(value, str) or value not in ROLES:
        raise OperationsControlError("invalid_request")
    return value


def _folder_info(folder, *, missing=False, source=False):
    folder = path(folder)
    try:
        info = folder.lstat()
    except FileNotFoundError:
        if missing:
            return None
        raise OperationsControlError("not_prepared") from None
    owners = {0, os.geteuid()} if source else {os.geteuid()}
    forbidden = 0o022 if source else 0o077
    if not stat.S_ISDIR(info.st_mode) or info.st_uid not in owners or info.st_mode & forbidden:
        raise OperationsControlError("state_invalid", 503)
    return {"path": str(folder), "device": info.st_dev, "inode": info.st_ino, "uid": info.st_uid}


def _file_token(file, *, missing=False):
    item = path(file)
    try:
        before = item.lstat()
    except FileNotFoundError:
        if missing:
            return None, None
        raise OperationsControlError("state_invalid", 503) from None
    raw = read_private(file, missing=missing, maximum=2 * 1024 * 1024)
    if raw is None:
        raise OperationsControlError("installation_changed", 409)
    info = item.lstat()
    if (before.st_dev, before.st_ino, before.st_mtime_ns, before.st_ctime_ns, before.st_size) != (
            info.st_dev, info.st_ino, info.st_mtime_ns, info.st_ctime_ns, info.st_size):
        raise OperationsControlError("installation_changed", 409)
    return {"sha256": hashlib.sha256(raw).hexdigest(), "device": info.st_dev, "inode": info.st_ino}, raw


def _source_snapshot(folder):
    """Observe actual runtime source; this is not publisher verification.

    The installer separately verifies its full manifest when persisting source.
    This snapshot must also work in a development tree whose derived manifest
    will only be regenerated after final verification.
    """
    folder = path(folder)
    identity = _folder_info(folder, source=True)
    root_files = {"SHA256SUMS", "oneclick.py", "gateway.py", "bootstrap.sh", "install.sh", "easy.py",
                  "plugins.py", "updates.py", "multiuser.py", "tenant_ingress.py", "usage_report.py", "Start.command"}
    prefixes = {"provisioning", "integrations", "clients", "packaging"}
    excluded = {"__pycache__", ".git", ".venv", "venv", "node_modules", "runtime", "state", "backups", "dist", "build"}
    members, total = {}, 0
    for base, directories, filenames in os.walk(folder, followlinks=False):
        parent = Path(base)
        if parent == folder:
            directories[:] = sorted(name for name in directories if name in prefixes)
        else:
            directories[:] = sorted(name for name in directories if name not in excluded)
        for name in directories:
            _folder_info(parent / name, source=True)
        for name in sorted(filenames):
            item = parent / name
            if parent == folder:
                if name not in root_files:
                    continue
            elif item.suffix not in {".py", ".mjs", ".json", ".txt"}:
                continue
            item = path(item)
            before = item.lstat()
            if (not stat.S_ISREG(before.st_mode) or before.st_uid not in {0, os.geteuid()}
                    or before.st_mode & 0o022 or before.st_nlink != 1 or before.st_size > 16 * 1024 * 1024):
                raise OperationsControlError("source_changed", 409)
            fd = os.open(item, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as stream:
                actual = os.fstat(stream.fileno())
                if (actual.st_dev, actual.st_ino, actual.st_size) != (before.st_dev, before.st_ino, before.st_size):
                    raise OperationsControlError("source_changed", 409)
                raw = stream.read(16 * 1024 * 1024 + 1)
                after = os.fstat(stream.fileno())
            if (len(raw) != before.st_size or (actual.st_mtime_ns, actual.st_ctime_ns) != (after.st_mtime_ns, after.st_ctime_ns)):
                raise OperationsControlError("source_changed", 409)
            total += len(raw)
            members[item.relative_to(folder).as_posix()] = hashlib.sha256(raw).hexdigest()
            if total > 64 * 1024 * 1024 or len(members) > 1024:
                raise OperationsControlError("source_changed", 409)
    if not {"oneclick.py", "gateway.py", "bootstrap.sh", "install.sh"} <= set(members):
        raise OperationsControlError("source_changed", 409)
    return {"directory": identity, "files": members}


def _target(state, role):
    state, role = path(state), _role(role)
    identity = {"directory": _folder_info(state), "role": role, "uid": os.geteuid()}
    metadata_file = state / ("instance/instance.json" if role == "desk" else "installation.json")
    metadata, raw = _file_token(metadata_file)
    record = json_object(raw)
    if type(record.get("schema")) is not int or record["schema"] != 1:
        raise OperationsControlError("state_invalid", 503)
    if role == "desk":
        if (record.get("format") != "red-magic-desk-instance-v1"
                or type(record.get("build_complete")) is not bool
                or any(not isinstance(record.get(key), str) or not NAME.fullmatch(record[key]) for key in ("customer_id", "binding_id"))):
            raise OperationsControlError("state_invalid", 503)
        identity["instance"] = _folder_info(state / "instance")
        _folder_info(state / "instance/secrets")
        connection, _ = _file_token(state / "instance/secrets/audit.json")
        from provisioning import desk_isolation
        customer, origin = desk_isolation._instance(state / "instance")
        origin_scope = desk_isolation._scope(customer, origin)
        identity.update(customer_id=customer, binding_id=record["binding_id"], audit_origin_sha256=origin_scope[1])
        guarded = {"metadata": metadata, "connection": connection}
    else:
        if (record.get("kind") != "red-magic-audit-installation-v1" or record.get("state_dir") != str(state)
                or record.get("status") != "prepared" or not isinstance(record.get("toolkit_directory"), str)):
            raise OperationsControlError("state_invalid", 503)
        identity["data"] = _folder_info(state / "data", missing=True)
        identity["public_origin"] = record.get("public_origin")
        identity["port"] = record.get("port")
        if (identity["public_origin"] is not None and not isinstance(identity["public_origin"], str)
                or type(identity["port"]) is not int or not 1024 <= identity["port"] <= 65535):
            raise OperationsControlError("state_invalid", 503)
        guarded = {"metadata": metadata}
    return identity, guarded, record


def _snapshot(state, role, action):
    identity, guarded, record = _target(state, role)
    if action.startswith("service-"):
        service = managed_services._read(state, role)
        if service is None:
            raise OperationsControlError("service_not_installed")
        guarded["service"] = _file_token(managed_services._directory(state, role) / "service.json")[0]
        if action == "service-start":
            plan = service["pending"] or service["active"]
            guarded["registered_source"] = _source_snapshot(plan["toolkit_directory"])
    else:
        policy = managed_maintenance._read(state, role)
        if policy is None and action != "update-enable":
            raise OperationsControlError("checks_not_configured")
        managed_maintenance._schedule_owner(state, role)
        guarded["policy"] = _file_token(state / "maintenance/policy.json", missing=True)[0]
        guarded["schedule"] = _file_token(state / "scheduler/schedule.json", missing=True)[0]
        if action in {"update-enable", "update-check"}:
            managed_maintenance._installation(state, role)
    return {"identity": identity, "guarded": guarded}


def _number(value, *, optional=False):
    if optional and value is None:
        return None
    if type(value) not in {int, float} or not math.isfinite(value) or not 0 <= value < 2**53:
        raise OperationsControlError("state_invalid", 503)
    return value


def _boolean(value):
    if type(value) is not bool:
        raise OperationsControlError("state_invalid", 503)
    return value


def _service(value):
    if not isinstance(value, dict) or value.get("status") not in {"running", "stopped", "disabled", "not_installed", "action_required"}:
        raise OperationsControlError("state_invalid", 503)
    result = {"status": value["status"]}
    for key in ("enabled", "active", "runtime_verified", "application_ready_verified"):
        result[key] = _boolean(value.get(key, False))
    for key, allowed in {"backend": {"systemd-user", "systemd-system"},
                         "startup": {"system_boot", "user_manager_boot", "user_login", "unknown"}}.items():
        if value.get(key) in allowed:
            result[key] = value[key]
    return result


def _health(value):
    if (not isinstance(value, dict) or value.get("status") not in {"ready", "not_ready"}
            or value.get("model_called", False) is not False):
        raise OperationsControlError("state_invalid", 503)
    result = {"status": value["status"], "model_called": False, "provider_verified": False, "public_access_verified": False}
    for key in ("authenticated", "protocol_verified", "application_ready_verified"):
        result[key] = _boolean(value.get(key, False))
    return result


def _maintenance(value):
    if not isinstance(value, dict) or value.get("status") not in {"enabled", "disabled", "not_installed", "not_configured", "action_required"}:
        raise OperationsControlError("state_invalid", 503)
    if value.get("runtime_applied", False) is not False or value.get("automatic_runtime_updates", False) is not False:
        raise OperationsControlError("state_invalid", 503)
    result = {"status": value["status"], "enabled": _boolean(value.get("enabled", False)),
              "scheduler_active": _boolean(value.get("scheduler_active", False)), "runtime_applied": False,
              "automatic_runtime_updates": False}
    # Accept our own small projection as input too: receipts are validated on
    # write and on every later read, so this projection must be idempotent.
    schedule = value.get("schedule", value)
    if isinstance(schedule, dict):
        for key in ("hour", "minute"):
            maximum = 23 if key == "hour" else 59
            if type(schedule.get(key)) is int and 0 <= schedule[key] <= maximum:
                result[key] = schedule[key]
    return result


def _repository_check(value):
    if not isinstance(value, dict) or value.get("completion_verified") is not True:
        raise OperationsControlError("state_invalid", 503)
    outcome, rows = managed_maintenance._check_report(value)
    # Drop upstream free-form diagnostics even if an older adapter exposed them.
    result = []
    for row in rows:
        item = {key: row[key] for key in ("component", "repository", "status", "runtime_applied")}
        for key in ("commit", "previous_commit"):
            if key in row:
                item[key] = row[key]
        result.append(item)
    return {"status": outcome, "completion_verified": True, "runtime_applied": False,
            "started_at": _number(value.get("started_at")), "finished_at": _number(value.get("finished_at")), "results": result}


def _safe_result(value):
    if not isinstance(value, dict) or set(value) - {"service", "health", "maintenance", "repository_check"}:
        raise OperationsControlError("state_invalid", 503)
    projections = {"service": _service, "health": _health, "maintenance": _maintenance, "repository_check": _repository_check}
    return {key: projections[key](item) for key, item in value.items()}


def _receipt(value):
    expected = {"operation_id", "role", "action", "label", "state", "created_at", "started_at", "finished_at",
                "updated_at", "reason", "message", "result", "execution_started"}
    if (not isinstance(value, dict) or set(value) != expected or value.get("action") not in ACTIONS
            or value.get("role") not in ROLES or value.get("state") not in STATES
            or value.get("label") != LABELS[value["action"]] or value.get("reason") not in MESSAGES
            or value.get("message") != MESSAGES[value["reason"]]):
        raise OperationsControlError("state_invalid", 503)
    _id(value["operation_id"])
    for key in ("created_at", "started_at", "updated_at"):
        _number(value[key])
    _number(value["finished_at"], optional=True)
    _boolean(value["execution_started"])
    if value["state"] == "running" and value["finished_at"] is not None:
        raise OperationsControlError("state_invalid", 503)
    return {**value, "result": _safe_result(value["result"])}


def _journal_folder(state):
    return path(state / "operations-control")


def _journal(state, role, identity):
    folder = _journal_folder(state)
    if _folder_info(folder, missing=True) is None:
        return None
    raw = read_private(folder / "operations.json", missing=True, maximum=MAX_STATE)
    if raw is None:
        if any(item.name != ".installer.lock" for item in folder.iterdir()):
            raise OperationsControlError("state_invalid", 503)
        return None
    value = json_object(raw)
    if (set(value) != {"schema", "format", "identity", "identifiers", "operations"}
            or type(value.get("schema")) is not int or value["schema"] != 1 or value.get("format") != FORMAT
            or value.get("identity") != identity or not isinstance(value.get("identifiers"), dict)
            or not isinstance(value.get("operations"), list) or len(value["identifiers"]) > MAX_IDENTIFIERS
            or len(value["operations"]) > MAX_DETAILS):
        raise OperationsControlError("state_invalid", 503)
    for identifier, item in value["identifiers"].items():
        _id(identifier)
        if (not isinstance(item, dict) or set(item) != {"action", "fingerprint"}
                or item["action"] not in ACTIONS or not isinstance(item["fingerprint"], str) or not HEX.fullmatch(item["fingerprint"])):
            raise OperationsControlError("state_invalid", 503)
    seen = set()
    for item in value["operations"]:
        _receipt(item)
        identifier = item["operation_id"]
        if (identifier in seen or identifier not in value["identifiers"] or item["role"] != role
                or item["action"] != value["identifiers"][identifier]["action"]):
            raise OperationsControlError("state_invalid", 503)
        seen.add(identifier)
    _markers(state, identity, value)
    return value


def _markers(state, identity, journal):
    folder = _journal_folder(state) / "inflight"
    if _folder_info(folder, missing=True) is None:
        return set()
    entries = list(folder.iterdir())
    if len(entries) > MAX_IDENTIFIERS:
        raise OperationsControlError("state_invalid", 503)
    identifiers = set()
    for entry in entries:
        if entry.suffix != ".json":
            raise OperationsControlError("state_invalid", 503)
        identifier = _id(entry.stem)
        if identifier not in journal["identifiers"]:
            raise OperationsControlError("state_invalid", 503)
        value = json_object(read_private(entry, maximum=4096))
        expected = {"schema": 1, "format": FORMAT + "-inflight", "operation_id": identifier,
                    "identity_sha256": _digest(identity), "fingerprint": journal["identifiers"][identifier]["fingerprint"]}
        if value != expected or type(value.get("schema")) is not int:
            raise OperationsControlError("state_invalid", 503)
        identifiers.add(identifier)
    return identifiers


def _sync_folder(folder):
    descriptor = os.open(path(folder), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def _mark_inflight(state, identity, identifier, fingerprint):
    folder = private_dir(_journal_folder(state) / "inflight")
    # Persist the newly created directory entry as well as the marker bytes.
    _sync_folder(_journal_folder(state))
    target = folder / (identifier + ".json")
    if target.exists():
        raise OperationsControlError("operation_conflict", 409)
    write_json(target, {"schema": 1, "format": FORMAT + "-inflight", "operation_id": identifier,
                       "identity_sha256": _digest(identity), "fingerprint": fingerprint})


def _clear_inflight(state, identifier):
    target = path(_journal_folder(state) / "inflight" / (identifier + ".json"))
    read_private(target, maximum=4096)
    target.unlink()
    _sync_folder(target.parent)


def _busy(state):
    """Inspect an existing lock; no mkdir, lock-file creation or journal write."""
    file = _journal_folder(state) / ".installer.lock"
    if read_private(file, missing=True, maximum=4096) is None:
        return False
    fd = os.open(path(file), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or info.st_nlink != 1):
            raise OperationsControlError("state_invalid", 503)
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        return False
    finally:
        os.close(fd)


def _observe(state, role, identity):
    """Bounded read-only observation across independent atomic publications.

    A writer can publish its journal or remove a marker between two reads.
    Retry that observation, never the operation, before calling it damaged.
    """
    error = None
    for _ in range(3):
        try:
            value = _journal(state, role, identity)
            if value is None:
                return None, False, set()
            markers = _markers(state, identity, value)
            latest = json_object(read_private(_journal_folder(state) / "operations.json", maximum=MAX_STATE))
            if latest != value:
                continue
            return value, _busy(state), markers
        except (SetupError, OSError, ValueError, TypeError) as caught:
            error = caught
    if _busy(state):
        raise OperationsControlError("operation_busy", 409) from None
    if error is not None:
        raise error
    raise OperationsControlError("operation_busy", 409)


@dataclass(frozen=True)
class Preview:
    _payload: bytes
    _signature: bytes

    @property
    def summary(self):
        return json.loads(self._payload)["summary"]


class Controller:
    def __init__(self, toolkit_directory=None, *, clock=time.monotonic):
        self.toolkit_directory = path(toolkit_directory or Path(__file__).resolve().parent.parent)
        self.clock = clock
        self._source = _source_snapshot(self.toolkit_directory)
        self._key = secrets.token_bytes(32)
        self._issued = {}
        self._mutex = threading.RLock()
        self._poisoned = {}

    def check_source(self):
        try:
            current = _source_snapshot(self.toolkit_directory)
        except (SetupError, OSError, ValueError, TypeError):
            raise OperationsControlError("source_changed", 409) from None
        if current != self._source:
            raise OperationsControlError("source_changed", 409)

    def scope_token(self, state_dir, role):
        """Read-only startup anchor; independent of release and token rotation.

        The hub keeps this digest on the server and compares it before both
        writes and history reads. No credential contents are returned.
        """
        return _digest(_target(path(state_dir), _role(role))[0])

    def preview(self, state_dir, role, action):
        if not isinstance(action, str) or action not in ACTIONS:
            raise OperationsControlError("invalid_request")
        if platform.system() not in {"Linux", "Darwin"} or os.geteuid() == 0:
            raise OperationsControlError("host_unavailable")
        self.check_source()
        state, role = path(state_dir), _role(role)
        snapshot = _snapshot(state, role, action)
        summary = {"role": role, "state_directory": str(state), "target_label": "受管工作区" if role == "desk" else "消息记录中心",
                   "action": action, "action_label": LABELS[action], "impact": list(IMPACTS[action]), "requires_confirmation": True}
        for key in ("customer_id", "binding_id"):
            if key in snapshot["identity"]:
                summary[key] = snapshot["identity"][key]
        with self._mutex:
            now = self.clock()
            self._issued = {key: expiry for key, expiry in self._issued.items() if expiry > now}
            if len(self._issued) >= 64:
                raise OperationsControlError("operation_busy", 409)
            token = secrets.token_hex(24)
            self._issued[token] = now + PREVIEW_TTL
            payload = _canonical({"token": token, "expires": now + PREVIEW_TTL, "state": str(state), "role": role,
                                  "action": action, "snapshot": snapshot, "summary": summary})
            return Preview(payload, hmac.digest(self._key, payload, "sha256"))

    def _decode(self, preview):
        if (type(preview) is not Preview or not isinstance(preview._payload, bytes) or not isinstance(preview._signature, bytes)
                or not hmac.compare_digest(hmac.digest(self._key, preview._payload, "sha256"), preview._signature)):
            raise OperationsControlError("confirmation_expired", 409)
        return json.loads(preview._payload)

    def _project(self, row, state, busy, markers=(), active_id=None):
        value = _receipt(row)
        poisoned = self._poisoned.get((str(state), value["operation_id"]))
        if poisoned is not None:
            return dict(poisoned)
        if value["operation_id"] in markers:
            if busy and active_id == value["operation_id"] and value["state"] != "unknown":
                value.update(state="running", finished_at=None, reason="operation_running", message=MESSAGES["operation_running"])
            else:
                value.update(state="unknown", reason="persistence_unavailable", message=MESSAGES["persistence_unavailable"])
        elif value["state"] == "running" and (not busy or active_id != value["operation_id"]):
            value.update(state="unknown", reason="operation_interrupted", message=MESSAGES["operation_interrupted"])
        return value

    def history(self, state_dir, role):
        state, role = path(state_dir), _role(role)
        if _folder_info(state, missing=True) is None:
            value, busy, markers = None, False, set()
        else:
            identity = _target(state, role)[0]
            value, busy, markers = _observe(state, role, identity)
        active_id = value["operations"][-1]["operation_id"] if busy and value and value["operations"] else None
        return {"product": "Red Magic", "role": role,
                "operations": [self._project(row, state, busy, markers, active_id) for row in reversed(value["operations"])] if value else [],
                "identifiers_retained": len(value["identifiers"]) if value else 0,
                "unresolved_count": len(markers),
                "capacity": MAX_IDENTIFIERS, "details_capacity": MAX_DETAILS,
                "configuration_modified": False}

    def lookup(self, state_dir, role, operation_id):
        identifier = _id(operation_id)
        state, role = path(state_dir), _role(role)
        identity = _target(state, role)[0]
        value, busy, markers = _observe(state, role, identity)
        if value is None or identifier not in value["identifiers"]:
            poisoned = self._poisoned.get((str(state), identifier))
            if poisoned is not None:
                return dict(poisoned)
            raise OperationsControlError("operation_not_found", 404)
        row = next((item for item in value["operations"] if item["operation_id"] == identifier), None)
        if row is None:
            raise OperationsControlError("operation_history_expired", 409)
        active_id = value["operations"][-1]["operation_id"] if busy and value["operations"] else None
        return self._project(row, state, busy, markers, active_id)

    def _execute(self, data, *, toolkit_resolver, guard):
        state, role, action = path(data["state"]), data["role"], data["action"]
        snapshot = data["snapshot"]

        def check(*, known_new_policy=None):
            if guard is not None:
                guard()
            self.check_source()
            current = _snapshot(state, role, action)
            expected = snapshot
            if known_new_policy is not None and snapshot["guarded"].get("policy") is None:
                policy = managed_maintenance._read(state, role)
                if policy != known_new_policy:
                    raise OperationsControlError("installation_changed", 409)
                current = {**current, "guarded": {**current["guarded"], "policy": None}}
            if current != expected:
                raise OperationsControlError("installation_changed", 409)

        if action.startswith("service-"):
            operation = {"service-start": managed_services.start, "service-stop": managed_services.stop,
                         "service-disable": managed_services.disable}[action]
            raw = operation(state, role, _guard=check)
            service = _service(raw)
            result = {"service": service}
            if action == "service-start":
                started = service["status"] == "running" and service["active"] and service["runtime_verified"]
                if started:
                    from provisioning import managed_readiness
                    try:
                        # Starting rewrites service.json. Recheck only the
                        # unchanged installation before sending an auth probe.
                        if guard is not None:
                            guard()
                        self.check_source()
                        current_identity, current_guarded, _ = _target(state, role)
                        if (current_identity != snapshot["identity"] or any(current_guarded.get(key) != snapshot["guarded"].get(key)
                                for key in current_guarded)):
                            raise OperationsControlError("installation_changed", 409)
                        health = _health(managed_readiness.check(state, role))
                    except (SetupError, OSError, ValueError, TypeError):
                        health = _health({"status": "not_ready"})
                    result["health"] = health
                    good = health["status"] == "ready" and all(health[key] for key in ("authenticated", "protocol_verified", "application_ready_verified"))
                else:
                    good = False
            elif action == "service-stop":
                good = service["status"] in {"stopped", "disabled"} and not service["active"] and service["runtime_verified"]
            else:
                good = service["status"] == "disabled" and not service["active"] and not service["enabled"] and service["runtime_verified"]
            return ("succeeded" if good else "partial"), result
        if action == "update-enable":
            if not callable(toolkit_resolver):
                raise OperationsControlError("toolkit_unavailable")
            toolkit = path(toolkit_resolver())
            # Normal oneclick resolver persists a manifest-verified private copy.
            # Require the exact private persistent release path used by the
            # installer, even when the hub already runs from that same path.
            check()
            from oneclick import VERSION, source_manifest
            manifest_digest, _ = source_manifest(toolkit)
            expected = path(Path.home() / ".local/share/claude-gateway-kit/releases" / (VERSION + "-" + manifest_digest))
            if toolkit != expected:
                raise OperationsControlError("toolkit_unavailable")
            update_schedule._toolkit(toolkit, role)
            persisted = _source_snapshot(toolkit)
            if persisted["files"] != self._source["files"]:
                raise OperationsControlError("source_changed", 409)
            raw = managed_maintenance.configure(state, toolkit, role, _guard=check,
                                                _scheduler_guard=lambda policy: check(known_new_policy=policy))
            result = _maintenance(raw)
            good = result["status"] == "enabled" and result["enabled"] and result["scheduler_active"]
            return ("succeeded" if good else "partial"), {"maintenance": result}
        if action == "update-disable":
            result = _maintenance(managed_maintenance.disable(state, role, _guard=check))
            good = result["status"] == "disabled" and not result["enabled"] and not result["scheduler_active"]
            return ("succeeded" if good else "partial"), {"maintenance": result}
        result = _repository_check(managed_maintenance.run(state, role, _guard=check))
        return {"synced": "succeeded", "partial": "partial", "failed": "failed"}[result["status"]], {"repository_check": result}

    def apply(self, preview, operation_id, *, toolkit_resolver=None, guard=None):
        identifier = _id(operation_id)
        data = self._decode(preview)
        state, role = path(data["state"]), data["role"]
        if guard is not None:
            guard()
        self.check_source()
        identity = _target(state, role)[0]
        if identity != data["snapshot"]["identity"]:
            raise OperationsControlError("installation_changed", 409)
        fingerprint = _digest({"action": data["action"], "snapshot": data["snapshot"]})
        existing = _journal(state, role, identity)
        if existing and identifier in existing["identifiers"]:
            if existing["identifiers"][identifier] != {"action": data["action"], "fingerprint": fingerprint}:
                raise OperationsControlError("operation_conflict", 409)
            return self.lookup(state, role, identifier)
        if any(target == str(state) for target, _ in self._poisoned):
            raise OperationsControlError("persistence_unavailable", 503)
        with self._mutex:
            expiry = self._issued.pop(data["token"], None)
            if expiry is None or self.clock() >= expiry:
                raise OperationsControlError("confirmation_expired", 409)
        # Refuse changed controls before creating the first journal directory.
        if _snapshot(state, role, data["action"]) != data["snapshot"]:
            raise OperationsControlError("installation_changed", 409)
        row = None
        journal = None
        entered = False
        try:
            with lock(_journal_folder(state)):
                entered = True
                if guard is not None:
                    guard()
                self.check_source()
                if _snapshot(state, role, data["action"]) != data["snapshot"]:
                    raise OperationsControlError("installation_changed", 409)
                journal = _journal(state, role, identity)
                if journal is None:
                    journal = {"schema": 1, "format": FORMAT, "identity": identity, "identifiers": {}, "operations": []}
                if identifier in journal["identifiers"]:
                    if journal["identifiers"][identifier] != {"action": data["action"], "fingerprint": fingerprint}:
                        raise OperationsControlError("operation_conflict", 409)
                    return self.lookup(state, role, identifier)
                if len(journal["identifiers"]) >= MAX_IDENTIFIERS:
                    raise OperationsControlError("operation_capacity", 409)
                now = time.time()
                row = {"operation_id": identifier, "role": role, "action": data["action"], "label": LABELS[data["action"]],
                       "state": "running", "created_at": now, "started_at": now, "finished_at": None, "updated_at": now,
                       "reason": "operation_running", "message": MESSAGES["operation_running"], "result": {}, "execution_started": False}
                journal["identifiers"][identifier] = {"action": data["action"], "fingerprint": fingerprint}
                for previous in journal["operations"]:
                    if previous["state"] == "running":
                        previous.update(state="unknown", reason="operation_interrupted", message=MESSAGES["operation_interrupted"])
                journal["operations"] = journal["operations"][-(MAX_DETAILS - 1):] + [row]
                _sync_folder(state)
                write_json(_journal_folder(state) / "operations.json", journal)
                _mark_inflight(state, identity, identifier, fingerprint)
                row["execution_started"] = True
                write_json(_journal_folder(state) / "operations.json", journal)
                try:
                    outcome, result = self._execute(data, toolkit_resolver=toolkit_resolver, guard=guard)
                    row.update(state=outcome, result=_safe_result(result), reason={"succeeded": "operation_succeeded",
                               "partial": "operation_partial", "failed": "operation_failed"}[outcome])
                except Exception as error:
                    row.update(state="unknown", reason=error.reason if isinstance(error, OperationsControlError) else "operation_failed")
                row.update(finished_at=time.time(), updated_at=time.time(), message=MESSAGES[row["reason"]])
                if _target(state, role)[0] != identity:
                    raise OperationsControlError("installation_changed", 409)
                write_json(_journal_folder(state) / "operations.json", journal)
                if row["state"] != "unknown":
                    if _target(state, role)[0] != identity:
                        raise OperationsControlError("installation_changed", 409)
                    _clear_inflight(state, identifier)
            return _receipt(row)
        except OperationsControlError:
            if row is None:
                raise
            return self._uncertain(state, row, journal)
        except (SetupError, OSError, ValueError, TypeError):
            if row is not None:
                return self._uncertain(state, row, journal)
            raise OperationsControlError("state_invalid" if entered else "operation_busy", 503 if entered else 409) from None

    def _uncertain(self, state, row, journal):
        row.update(state="unknown", reason="persistence_unavailable", message=MESSAGES["persistence_unavailable"], updated_at=time.time())
        self._poisoned[(str(state), row["operation_id"])] = dict(row)
        # The original lock may have been released by a failed close/fsync.
        # Never write the stale journal back: another controller may already
        # have accepted a new identifier. Re-lock and merge only our own row.
        try:
            if _target(state, row["role"])[0] != journal["identity"]:
                return _receipt(row)
            with lock(_journal_folder(state)):
                if _target(state, row["role"])[0] != journal["identity"]:
                    return _receipt(row)
                current = _journal(state, row["role"], journal["identity"])
                if current is not None and row["operation_id"] in current["identifiers"]:
                    item = next((item for item in current["operations"] if item["operation_id"] == row["operation_id"]), None)
                    if item is not None:
                        item.update(row)
                        write_json(_journal_folder(state) / "operations.json", current)
        except Exception:
            pass
        return _receipt(row)
