"""Explicit, recoverable replacement of private Red Magic runtimes only.

New files are prepared and tested before the installed directory is moved.
The previous directory is retained in an owned transaction; credentials,
projects, ledgers, the system interpreter and external Node are never changed.
An unfinished rename transaction is reconciled by inode identity, not guessed
from a 'completed' flag. Repair never starts a service or replays a request.
"""
from __future__ import annotations

from contextlib import ExitStack, contextmanager
from contextvars import ContextVar
import os
from pathlib import Path
import platform
import re
import stat
import sys
import time
import uuid

from provisioning import audit_runtime, desk_runtime, managed_services
from provisioning.common import SetupError, json_object, lock, path, private_dir, read_private, write_json


FORMAT = "red-magic-runtime-repair-v1"
ROLES = frozenset({"audit", "desk"})
PHASES = frozenset({"preparing", "prepared", "old_moved", "new_moved", "complete", "rolled_back", "failed"})
TERMINAL = frozenset({"complete", "rolled_back", "failed"})
MAX_TRANSACTIONS = 8
_STARTUP_OWNER = ContextVar("red_magic_runtime_startup_owner", default=None)
MESSAGES = {
    "invalid_role": "运行环境修复只支持消息记录中心和受管工作区。",
    "state_invalid": "运行环境修复的目录、归属或安装记录不正确，未自动接管。",
    "not_prepared": "请先准备对应的 Red Magic 安装，修复不会创建新的客户或项目。",
    "service_running": "请先停止此安装的后台服务，再修复运行环境；没有自动中断当前任务。",
    "service_unknown": "无法确认后台服务已经停止，暂不修复。请先核查并停止原服务。",
    "operation_busy": "此安装仍有运行或维护操作，请结束该操作后重试修复。",
    "history_full": "已保留八次运行环境修复记录。请先人工归档确认后的旧记录，再继续。",
    "preparation_failed": "新运行环境准备或自检失败；原环境、消息和项目保持不变。请检查官方依赖下载与 Python venv 支持后重试。",
    "recovery_required": "运行环境切换尚未完成或归属不能核验。原目录与候选目录均保留，请继续使用原版本程序的 runtime-repair 核查。",
    "activation_failed": "新运行环境启用未完成，已保留可恢复的切换记录；请重新运行 runtime-repair。",
}


class RuntimeRepairError(SetupError):
    def __init__(self, reason):
        self.reason = reason if reason in MESSAGES else "state_invalid"
        super().__init__(MESSAGES[self.reason])


def _role(role):
    if not isinstance(role, str) or role not in ROLES:
        raise RuntimeRepairError("invalid_role")
    return role


def _directory(value, *, missing=False):
    folder = path(value)
    try:
        info = folder.stat()
    except FileNotFoundError:
        if missing:
            return None
        raise RuntimeRepairError("state_invalid") from None
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise RuntimeRepairError("state_invalid")
    return folder


def _installation(state, role, *, missing=False):
    if _directory(state, missing=missing) is None:
        return False
    if role == "audit":
        raw = read_private(state / "installation.json", missing=missing)
        if raw is None:
            return False
        value = json_object(raw)
        valid = (type(value.get("schema")) is int and value["schema"] == 1
                 and value.get("kind") == "red-magic-audit-installation-v1"
                 and value.get("state_dir") == str(state)
                 and value.get("status") in {"preparing", "prepared", "restored_stopped"})
    else:
        if _directory(state / "instance", missing=missing) is None:
            return False
        raw = read_private(state / "instance/instance.json", missing=missing)
        if raw is None:
            return False
        value = json_object(raw)
        valid = (type(value.get("schema")) is int and value["schema"] == 1
                 and value.get("format") == "red-magic-desk-instance-v1")
    if not valid:
        raise RuntimeRepairError("state_invalid")
    return True


def _expected(role):
    if role == "audit":
        return {"kind": "python_crypto", "versions": audit_runtime.VERSIONS,
                "python_minor": list(sys.version_info[:2])}
    arch = desk_runtime._platform()
    return {"kind": "node", "version": desk_runtime.VERSION, "arch": arch,
            "sha256": desk_runtime.archive_metadata(arch)["sha256"]}


def _target(state, role):
    if role == "audit":
        return path(state / "runtime")
    return path(state / "runtime" / ("node-" + desk_runtime.VERSION + "-" + desk_runtime._platform()))


def _folder(state, role):
    return path(state / "repairs" / role)


def _identity(value):
    folder = _directory(value, missing=True)
    if folder is None:
        return None
    info = folder.stat()
    return {"device": info.st_dev, "inode": info.st_ino}


def _valid_identity(value):
    return (isinstance(value, dict) and set(value) == {"device", "inode"}
            and all(type(value[key]) is int and value[key] >= 0 for key in value)
            and value["inode"] > 0)


def _valid_expected(value, role):
    """Validate historical pins as data, never as download/activation inputs."""
    if not isinstance(value, dict):
        return False
    if role == "audit":
        if (set(value) != {"kind", "versions", "python_minor"} or value["kind"] != "python_crypto"
                or not isinstance(value["versions"], dict)
                or set(value["versions"]) != {"cryptography", "cffi", "pycparser"}
                or any(not isinstance(version, str) or not re.fullmatch(r"[0-9][A-Za-z0-9.!+_-]{0,63}", version)
                       for version in value["versions"].values())):
            return False
        minor = value["python_minor"]
        return (isinstance(minor, list) and len(minor) == 2
                and all(type(part) is int and 0 <= part < 100 for part in minor) and minor[0] >= 3)
    return (set(value) == {"kind", "version", "arch", "sha256"} and value["kind"] == "node"
            and isinstance(value["version"], str) and re.fullmatch(r"[0-9]{1,4}(?:\.[0-9]{1,4}){2}", value["version"]) is not None
            and isinstance(value["arch"], str) and value["arch"] in {"x64", "arm64"}
            and isinstance(value["sha256"], str) and re.fullmatch(r"[a-f0-9]{64}", value["sha256"]) is not None)


def _read(state, role):
    folder = _folder(state, role)
    if _directory(folder, missing=True) is None:
        return None
    raw = read_private(folder / "repair.json", missing=True, maximum=32768)
    if raw is None:
        return None
    value = json_object(raw)
    fields = {"schema", "format", "role", "state_dir", "uid", "transaction", "phase", "expected",
              "previous_identity", "candidate_identity", "created_at", "updated_at"}
    if (set(value) != fields or type(value.get("schema")) is not int or value["schema"] != 1
            or value.get("format") != FORMAT or value.get("role") != role
            or value.get("state_dir") != str(state) or type(value.get("uid")) is not int
            or value["uid"] != os.geteuid() or not isinstance(value.get("transaction"), str)
            or not re.fullmatch(r"[a-f0-9]{32}", value["transaction"])
            or not isinstance(value.get("phase"), str) or value["phase"] not in PHASES
            or not _valid_expected(value.get("expected"), role)
            # Completed history must not pin all future toolkit versions to
            # old dependencies or Python. An unfinished switch still requires
            # the exact original pins before any path is reconciled or moved.
            or value["phase"] not in TERMINAL and value["expected"] != _expected(role)
            or any(type(value.get(key)) is not int or not 0 <= value[key] < 2**53 for key in ("created_at", "updated_at"))
            or any(value.get(key) is not None and not _valid_identity(value[key])
                   for key in ("previous_identity", "candidate_identity"))
            or value["phase"] not in {"preparing", "failed"} and value["candidate_identity"] is None):
        raise RuntimeRepairError("recovery_required")
    _directory(folder / "transactions")
    _directory(folder / "transactions" / value["transaction"])
    return value


def _locations(state, role, record):
    transaction = path(_folder(state, role) / "transactions" / record["transaction"])
    build = transaction / "build"
    candidate = build / "runtime" if role == "audit" else build / ("node-" + desk_runtime.VERSION + "-" + desk_runtime._platform())
    return {"transaction": transaction, "build": path(build), "candidate": path(candidate),
            "target": _target(state, role), "previous": path(transaction / "previous"),
            "rejected": path(transaction / "rejected")}


def _save(state, role, record, phase=None):
    if phase is not None:
        record["phase"] = phase
    record["updated_at"] = int(time.time())
    places = _locations(state, role, record)
    write_json(places["transaction"] / "transaction.json", record)
    write_json(_folder(state, role) / "repair.json", record)


def _ready(state, role):
    try:
        if role == "audit":
            return audit_runtime.runtime_python(state) is not None
        return desk_runtime.managed_runtime(state / "runtime") is not None
    except (SetupError, OSError, ValueError):
        return False


def _candidate_ready(places, role):
    try:
        if role == "audit":
            return audit_runtime.runtime_python(places["build"]) is not None
        return desk_runtime.managed_runtime(places["build"]) is not None
    except (SetupError, OSError, ValueError):
        return False


def _result(state, role, status, *, ready=False, managed=True, record=None, restart=False):
    previous = None
    if record is not None and record["previous_identity"] is not None:
        candidate = _locations(state, role, record)["previous"]
        if _identity(candidate) == record["previous_identity"]:
            previous = str(candidate)
    return {"product": "Red Magic", "role": role, "status": status, "runtime_ready": ready,
            "runtime_kind": "python_crypto" if role == "audit" else "node", "managed": managed,
            "retained_previous": previous is not None, "retained_previous_path": previous,
            "recovery_required": record is not None and record["phase"] not in TERMINAL,
            "service_restart_required": restart, "service_started": False, "requests_replayed": False,
            "external_runtime_modified": False, "customer_data_modified": False,
            "repair_phase": record["phase"] if record else None}


def check(state_dir, role):
    """Read-only diagnostic. Missing/damaged states never trigger downloads."""
    role = _role(role)
    try:
        state = path(state_dir)
        if not _installation(state, role, missing=True):
            return _result(state, role, "not_prepared", managed=None)
        record = _read(state, role)
        if record is not None and record["phase"] not in TERMINAL:
            return _result(state, role, "recovery_required", record=record)
        if _ready(state, role):
            return _result(state, role, "ready", ready=True, record=record)
        if role == "desk" and _identity(_target(state, role)) is None:
            external = desk_runtime._existing()
            if external is not None:
                return _result(state, role, "external_runtime", ready=True, managed=False, record=record)
        return _result(state, role, "repair_required", record=record)
    except (SetupError, OSError, ValueError, TypeError):
        return {"product": "Red Magic", "role": role, "status": "state_invalid", "runtime_ready": False,
                "runtime_kind": "python_crypto" if role == "audit" else "node", "managed": None,
                "retained_previous": None, "recovery_required": True, "service_restart_required": False,
                "service_started": False, "requests_replayed": False, "customer_data_modified": False,
                "external_runtime_modified": False}


def assert_start_allowed(state_dir, role):
    """Fail closed on an interrupted repair without probing or creating state."""
    role = _role(role)
    try:
        record = _read(path(state_dir), role)
        if record is not None and record["phase"] not in TERMINAL:
            raise RuntimeRepairError("recovery_required")
    except RuntimeRepairError:
        raise
    except (SetupError, OSError, ValueError, TypeError):
        raise RuntimeRepairError("recovery_required") from None
    return True


def _stopped(state, role):
    try:
        current = managed_services.status(state, role)
    except (SetupError, OSError, ValueError, TypeError):
        raise RuntimeRepairError("service_unknown") from None
    if current.get("status") == "not_installed":
        return
    if current.get("active") is True or current.get("process_id", 0) > 0:
        # A managed service may upgrade before it opens any application socket
        # or worker. Only that exact OS-manager-verified main PID can use this
        # narrow, process-local context. No environment variable, saved receipt
        # or caller-supplied PID grants permission to update another process.
        if (_STARTUP_OWNER.get() == (str(state), role, os.getpid())
                and current.get("status") == "running" and current.get("runtime_verified") is True
                and type(current.get("process_id")) is int and current["process_id"] == os.getpid()):
            return
        raise RuntimeRepairError("service_running")
    if (current.get("status") not in {"stopped", "disabled"} or current.get("runtime_verified") is not True
            or current.get("active") is not False or current.get("process_id") != 0):
        raise RuntimeRepairError("service_unknown")


@contextmanager
def startup_owner(state_dir, role):
    """Scope pre-application upgrades to the current verified service process."""
    state, role = path(state_dir), _role(role)
    current = managed_services.status(state, role)
    owned = (current.get("status") == "running" and current.get("runtime_verified") is True
             and type(current.get("process_id")) is int and current["process_id"] == os.getpid())
    token = _STARTUP_OWNER.set((str(state), role, os.getpid()) if owned else None)
    try:
        yield
    finally:
        _STARTUP_OWNER.reset(token)


def _sync(folder):
    fd = os.open(path(folder), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _move(source, destination, expected):
    if expected is None or _identity(source) != expected or _identity(destination) is not None:
        raise RuntimeRepairError("recovery_required")
    os.rename(source, destination)
    _sync(source.parent)
    if source.parent != destination.parent:
        _sync(destination.parent)


def _new_record(state, role):
    folder = _folder(state, role)
    transactions = private_dir(folder / "transactions")
    entries = list(transactions.iterdir())
    if any(not re.fullmatch(r"[a-f0-9]{32}", entry.name) or _directory(entry) is None for entry in entries):
        raise RuntimeRepairError("state_invalid")
    if len(entries) >= MAX_TRANSACTIONS:
        raise RuntimeRepairError("history_full")
    transaction = uuid.uuid4().hex
    private_dir(transactions / transaction)
    now = int(time.time())
    record = {"schema": 1, "format": FORMAT, "role": role, "state_dir": str(state), "uid": os.geteuid(),
              "transaction": transaction, "phase": "preparing", "expected": _expected(role),
              "previous_identity": _identity(_target(state, role)), "candidate_identity": None,
              "created_at": now, "updated_at": now}
    _save(state, role, record)
    return record


def _build(places, role, *, no_prompt):
    if role == "audit":
        audit_runtime.ensure_runtime(places["build"], no_prompt=no_prompt)
    else:
        desk_runtime.ensure_runtime(places["build"], managed_only=True)


def _rollback(state, role, record):
    places = _locations(state, role, record)
    target, old, new = _identity(places["target"]), record["previous_identity"], record["candidate_identity"]
    if target == new and new is not None:
        _move(places["target"], places["rejected"], new)
        target = None
    if old is not None:
        if target is None:
            _move(places["previous"], places["target"], old)
        elif target != old or _identity(places["previous"]) is not None:
            raise RuntimeRepairError("recovery_required")
    elif target is not None:
        raise RuntimeRepairError("recovery_required")
    _save(state, role, record, "rolled_back")
    return _result(state, role, "rolled_back", ready=_ready(state, role), record=record)


def _activate(state, role, record):
    places = _locations(state, role, record)
    old, new = record["previous_identity"], record["candidate_identity"]
    target, previous = _identity(places["target"]), _identity(places["previous"])
    staged, rejected = _identity(places["candidate"]), _identity(places["rejected"])
    if new is None or previous not in (None, old) or rejected not in (None, new):
        raise RuntimeRepairError("recovery_required")
    # A crash may have occurred while returning the old runtime after a failed
    # activation. Complete that rollback without trying the candidate again.
    if rejected == new:
        if staged is not None or target not in (None, old):
            raise RuntimeRepairError("recovery_required")
        return _rollback(state, role, record)
    if target == new:
        if staged is not None or previous != old:
            raise RuntimeRepairError("recovery_required")
    else:
        if staged != new or target not in (None, old):
            raise RuntimeRepairError("recovery_required")
        if old is not None and ((target == old) == (previous == old)):
            raise RuntimeRepairError("recovery_required")
        if not _candidate_ready(places, role):
            return _rollback(state, role, record)
        if target == old and old is not None:
            _move(places["target"], places["previous"], old)
        _save(state, role, record, "old_moved")
        _move(places["candidate"], places["target"], new)
        _save(state, role, record, "new_moved")
    if not _ready(state, role):
        return _rollback(state, role, record)
    _save(state, role, record, "complete")
    return _result(state, role, "repaired", ready=True, record=record, restart=True)


def repair(state_dir, role, *, no_prompt=False):
    """Prepare a tested private replacement, retaining the original directory.

Explicit service control remains the operator's responsibility. Existing
foreground and background management locks cover the whole replacement.
Interrupted preparing attempts retain their staging files and start a new
transaction; interrupted moves are reconciled before any new download.
"""
    role = _role(role)
    if type(no_prompt) is not bool:
        raise RuntimeRepairError("state_invalid")
    try:
        state = path(state_dir)
        if not _installation(state, role, missing=True):
            raise RuntimeRepairError("not_prepared")
        if role == "desk" and (platform.system() not in {"Linux", "Darwin"} or os.geteuid() == 0):
            raise RuntimeRepairError("state_invalid")
        initial = check(state, role)
        if initial["status"] == "ready":
            return {**initial, "status": "already_healthy"}
        _stopped(state, role)
        private_dir(state / "services")
        private_dir(state / "repairs")
        folder = private_dir(_folder(state, role))
        if role == "desk":
            private_dir(state / "runtime")
        with ExitStack() as stack:
            try:
                stack.enter_context(lock(folder))
                stack.enter_context(lock(state / "services" / role))
                stack.enter_context(lock(state / "service-lock" if role == "audit" else state / "instance"))
                stack.enter_context(lock(state / "runtime-install" if role == "audit" else state / "runtime/node-install"))
            except SetupError:
                raise RuntimeRepairError("operation_busy") from None
            _stopped(state, role)
            record = _read(state, role)
            if record is not None and record["phase"] not in TERMINAL:
                places = _locations(state, role, record)
                if record["phase"] != "preparing":
                    return _activate(state, role, record)
                if (_identity(places["target"]) != record["previous_identity"]
                        or _identity(places["previous"]) is not None or _identity(places["rejected"]) is not None):
                    raise RuntimeRepairError("recovery_required")
                _save(state, role, record, "failed")
            if _ready(state, role):
                return _result(state, role, "already_healthy", ready=True, record=record)
            record = _new_record(state, role)
            places = _locations(state, role, record)
            try:
                _build(places, role, no_prompt=no_prompt)
                if not _candidate_ready(places, role):
                    raise RuntimeRepairError("preparation_failed")
            except (SetupError, OSError, ValueError):
                _save(state, role, record, "failed")
                raise RuntimeRepairError("preparation_failed") from None
            record["candidate_identity"] = _identity(places["candidate"])
            _save(state, role, record, "prepared")
            try:
                return _activate(state, role, record)
            except OSError:
                try:
                    return _rollback(state, role, record)
                except (SetupError, OSError):
                    raise RuntimeRepairError("activation_failed") from None
    except RuntimeRepairError:
        raise
    except (SetupError, OSError, ValueError, TypeError):
        raise RuntimeRepairError("state_invalid") from None
