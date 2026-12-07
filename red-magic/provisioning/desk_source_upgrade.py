"""Explicit, stopped-only upgrades of the pinned managed workspace adapter.

Source and instance metadata form one recoverable transaction. The existing
source and exact prior metadata are retained; credentials, projects, home,
history, receipts and customer bindings are never replaced. This is not an
upstream branch updater, a service restarter, or a model request retry.
"""
from __future__ import annotations

from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import stat
import time
import uuid

from integrations import cc_desk
from provisioning import desk_runtime, managed_services, runtime_repair, managed_boundary_migration
from provisioning.common import SetupError, json_object, lock, path, private_dir, read_private, write_json, write_private


FORMAT = "red-magic-desk-source-upgrade-v1"
MAX_TRANSACTIONS = 8
MAX_RECORD = 2 * 1024 * 1024
PHASES = frozenset({"preparing", "prepared", "old_moved", "new_moved", "record_written", "rolling_back", "complete", "failed", "rolled_back"})
TERMINAL = frozenset({"complete", "failed", "rolled_back"})
HEX = re.compile(r"[a-f0-9]{64}\Z")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+\Z")
MESSAGES = {
    "not_prepared": "工作区尚未准备；界面升级不会创建客户、密钥或项目。",
    "state_invalid": "工作区或界面升级记录不正确，未自动接管。",
    "service_running": "请先停止此工作区后台服务，再升级界面；没有自动中断任务。",
    "service_unknown": "无法确认原工作区服务已停止，请先核查服务状态。",
    "operation_busy": "工作区仍有前台运行或管理操作，请结束该操作后再升级界面。",
    "history_full": "已保留八次界面升级记录；请用 upgrade-history 查看，再用 upgrade-archive 明确归档已核实的旧记录。不会自动删除。",
    "preparation_failed": "新版界面准备或构建未完成，旧源码、客户配置及数据保留；请检查网络或构建环境后重试。",
    "recovery_required": "界面源码与安装记录的切换尚未核验完成；请用同一版本程序重新运行 interface-upgrade，未自动启动。",
    "activation_failed": "界面切换或恢复结果尚未核验，已保留事务与原源码；请重新运行 interface-upgrade。",
}


class DeskSourceUpgradeError(SetupError):
    def __init__(self, reason):
        self.reason = reason if reason in MESSAGES else "state_invalid"
        super().__init__(MESSAGES[self.reason])


def adapter_identity():
    """Bind resumptions to the exact adapter implementation and fixed pins."""
    files = {"adapter.py": Path(cc_desk.__file__), "upgrade.py": Path(__file__), "source.json": cc_desk.RESOURCE / "source.json",
             "audit.mjs": cc_desk.RESOURCE / "red_magic_audit.mjs",
             "transcript.mjs": cc_desk.RESOURCE / "red_magic_transcript.mjs",
             "attachment.mjs": cc_desk.RESOURCE / "red_magic_attachment.mjs",
             "connection.mjs": cc_desk.RESOURCE / "red_magic_connection.mjs"}
    for name in ("managed_boundary_migration.py", "tenant_boundary.py", "tenant_resources.py"):
        files[name] = Path(__file__).parent / name
    digest = hashlib.sha256()
    for name, file in sorted(files.items()):
        digest.update(name.encode() + b"\0" + hashlib.sha256(file.read_bytes()).digest())
    return digest.hexdigest()


def _expected():
    from oneclick import VERSION as toolkit_version
    return {"version": toolkit_version, "commit": cc_desk.COMMIT,
            "archive_sha256": cc_desk.ARCHIVE_SHA256, "adapter_sha256": adapter_identity()}


def _directory(value, *, missing=False):
    folder = path(value)
    try:
        info = folder.stat()
    except FileNotFoundError:
        if missing:
            return None
        raise DeskSourceUpgradeError("state_invalid") from None
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise DeskSourceUpgradeError("state_invalid")
    return folder


def _identity(value):
    folder = _directory(value, missing=True)
    if folder is None:
        return None
    info = folder.stat()
    return {"device": info.st_dev, "inode": info.st_ino}


def _valid_identity(value):
    return (isinstance(value, dict) and set(value) == {"device", "inode"}
            and all(type(value[key]) is int and value[key] >= 0 for key in value) and value["inode"] > 0)


def _hashes(value):
    if not isinstance(value, dict) or not 1 <= len(value) <= 5000:
        raise DeskSourceUpgradeError("state_invalid")
    for name, digest in value.items():
        relative = PurePosixPath(name) if isinstance(name, str) else None
        if (relative is None or not name or len(name) > 512 or relative.is_absolute()
                or ".." in relative.parts or "\\" in name or str(relative) != name
                or not isinstance(digest, str) or not HEX.fullmatch(digest)):
            raise DeskSourceUpgradeError("state_invalid")
    return value


def _instance_record(raw):
    value = json_object(raw)
    if (type(value.get("schema")) is not int or value["schema"] != 1 or value.get("format") != cc_desk.FORMAT
            or value.get("commit") not in {cc_desk.COMMIT, "e5386a8f4e105a0c13a4ba1ff791e99c7ede17b7"}
            or type(value.get("build_complete")) is not bool
            or not isinstance(value.get("version"), str) or not VERSION.fullmatch(value["version"])
            or any(not isinstance(value.get(key), str) or not cc_desk.NAME.fullmatch(value[key]) for key in ("customer_id", "binding_id"))
            or type(value.get("port")) is not int or not 1024 <= value["port"] <= 65535
            or not isinstance(value.get("public_host"), str) or not isinstance(value.get("claude_path"), str)):
        raise DeskSourceUpgradeError("state_invalid")
    _hashes(value.get("source_hashes"))
    return value


def _record_bytes(instance):
    raw = read_private(instance / "instance.json", maximum=MAX_RECORD)
    return raw, _instance_record(raw)


def _installation(state, *, missing=False):
    if _directory(state, missing=missing) is None or _directory(state / "instance", missing=missing) is None:
        return None
    raw = read_private(state / "instance/instance.json", missing=missing, maximum=MAX_RECORD)
    return None if raw is None else _instance_record(raw)


def _folder(instance):
    return path(instance / "source-upgrades")


def _valid_expected(value):
    return (isinstance(value, dict) and set(value) == {"version", "commit", "archive_sha256", "adapter_sha256"}
            and isinstance(value["version"], str) and VERSION.fullmatch(value["version"])
            and isinstance(value["commit"], str) and re.fullmatch(r"[a-f0-9]{40}", value["commit"])
            and all(isinstance(value[key], str) and HEX.fullmatch(value[key]) for key in ("archive_sha256", "adapter_sha256")))


def _read(instance):
    folder = _folder(instance)
    if _directory(folder, missing=True) is None:
        return None
    raw = read_private(folder / "upgrade.json", missing=True, maximum=32768)
    if raw is None:
        entries = [entry for entry in folder.iterdir() if entry.name != ".installer.lock"]
        if entries:
            raise DeskSourceUpgradeError("recovery_required")
        return None
    value = json_object(raw)
    fields = {"schema", "format", "instance_dir", "uid", "transaction", "phase", "expected",
              "previous_identity", "candidate_identity", "previous_record_sha256", "candidate_record_sha256",
              "created_at", "updated_at"}
    if (set(value) != fields or type(value.get("schema")) is not int or value["schema"] != 1
            or value.get("format") != FORMAT or value.get("instance_dir") != str(instance)
            or type(value.get("uid")) is not int or value["uid"] != os.geteuid()
            or not isinstance(value.get("transaction"), str) or not re.fullmatch(r"[a-f0-9]{32}", value["transaction"])
            or value.get("phase") not in PHASES or not _valid_expected(value.get("expected"))
            or not _valid_identity(value.get("previous_identity"))
            or value.get("candidate_identity") is not None and not _valid_identity(value["candidate_identity"])
            or any(not isinstance(value.get(key), str) or not HEX.fullmatch(value[key]) for key in ("previous_record_sha256",))
            or value.get("candidate_record_sha256") is not None and (
                not isinstance(value["candidate_record_sha256"], str) or not HEX.fullmatch(value["candidate_record_sha256"]))
            or value["phase"] not in {"preparing", "failed"} and (value["candidate_identity"] is None or value["candidate_record_sha256"] is None)
            or any(type(value.get(key)) is not int or not 0 <= value[key] < 2**53 for key in ("created_at", "updated_at"))
            or value["phase"] not in TERMINAL and value["expected"] != _expected()):
        raise DeskSourceUpgradeError("recovery_required")
    _directory(folder / "transactions")
    _directory(folder / "transactions" / value["transaction"])
    return value


def _locations(instance, record):
    transaction = path(_folder(instance) / "transactions" / record["transaction"])
    return {"transaction": transaction, "target": path(instance / "source"),
            "candidate": path(transaction / "candidate-source"), "previous": path(transaction / "previous-source"),
            "rejected": path(transaction / "rejected-source"), "home": path(transaction / "build-home"),
            "previous_record": path(transaction / "previous-instance.json"),
            "candidate_record": path(transaction / "candidate-instance.json")}


def _save(instance, record, phase=None):
    if phase is not None:
        record["phase"] = phase
    record["updated_at"] = int(time.time())
    # The installation journal is authoritative and is always written first.
    # A failed secondary history write cannot turn a live transaction invisible.
    write_json(_folder(instance) / "upgrade.json", record)
    write_json(_locations(instance, record)["transaction"] / "transaction.json", record)


def _saved_record(places, record, *, candidate=False):
    key = "candidate" if candidate else "previous"
    raw = read_private(places[key + "_record"], maximum=MAX_RECORD)
    if hashlib.sha256(raw).hexdigest() != record[key + "_record_sha256"]:
        raise DeskSourceUpgradeError("recovery_required")
    value = _instance_record(raw)
    if candidate:
        _, previous = _saved_record(places, record)
        mutable = {"version", "commit", "source_hashes", "source_adapter", "node_version", "build_complete"}
        if ({key: item for key, item in value.items() if key not in mutable}
                != {key: item for key, item in previous.items() if key not in mutable}
                or value.get("source_adapter") != record["expected"]["adapter_sha256"]
                or value["commit"] != record["expected"]["commit"]
                or value["version"] != record["expected"]["version"] or value["build_complete"] is not True
                or not isinstance(value.get("node_version"), str) or not re.fullmatch(r"v24\.[0-9]+\.[0-9]+", value["node_version"])):
            raise DeskSourceUpgradeError("recovery_required")
    return raw, value


def _verify_source(source, value, *, built=False):
    source = _directory(source)
    for relative, digest in _hashes(value["source_hashes"]).items():
        target = path(source / relative)
        info = target.stat()
        if (not target.is_relative_to(source) or not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o022 or info.st_nlink != 1 or info.st_size > cc_desk.MAX_EXPANDED
                or hashlib.sha256(target.read_bytes()).hexdigest() != digest):
            raise DeskSourceUpgradeError("state_invalid")
    if built and (value.get("build_complete") is not True
                  or "apps/server/web/index.html" not in value["source_hashes"]):
        raise DeskSourceUpgradeError("state_invalid")


def _current(value):
    expected = _expected()
    return (value["version"] == expected["version"] and value["commit"] == expected["commit"]
            and value.get("source_adapter") == expected["adapter_sha256"]
            and value["build_complete"] is True and "apps/server/web/index.html" in value["source_hashes"])


def _public(state, status, *, value=None, record=None, verified=False, restart=False):
    result = {"product": "Red Magic", "role": "desk", "status": status,
              "current_version": None if value is None else value["version"], "target_version": _expected()["version"],
              "source_verified": verified, "upgrade_required": status == "upgrade_available",
              "recovery_required": status in {"recovery_required", "state_invalid"},
              "transaction_phase": None if record is None else record["phase"],
              "service_restart_required": restart, "service_started": False, "requests_replayed": False,
              "customer_data_modified": False, "upstream_commit": cc_desk.COMMIT}
    if record is not None:
        previous = _locations(state / "instance", record)["previous"]
        if _identity(previous) == record["previous_identity"]:
            result["retained_previous_path"] = str(previous)
    return result


def check(state_dir):
    """Read only: do not create state, install dependencies, or start a service."""
    state = path(state_dir)
    try:
        value = _installation(state, missing=True)
        if value is None:
            return _public(state, "not_prepared")
        record = _read(state / "instance")
        if record is not None and record["phase"] not in TERMINAL:
            return _public(state, "recovery_required", value=value, record=record)
        _verify_source(state / "instance/source", value)
        return _public(state, "current" if _current(value) else "upgrade_available", value=value, record=record, verified=True)
    except (SetupError, OSError, ValueError, TypeError, KeyError):
        return _public(state, "state_invalid")


def assert_instance_start_allowed(instance_dir):
    """The low-level instance entry also checks this, without a managed root."""
    try:
        record = _read(path(instance_dir))
        if record is not None and record["phase"] not in TERMINAL:
            raise DeskSourceUpgradeError("recovery_required")
    except DeskSourceUpgradeError:
        raise
    except (SetupError, OSError, ValueError, TypeError, KeyError):
        raise DeskSourceUpgradeError("recovery_required") from None
    return True


def assert_start_allowed(state_dir):
    return assert_instance_start_allowed(path(state_dir) / "instance")


def _stopped(state):
    try:
        runtime_repair._stopped(state, "desk")
    except runtime_repair.RuntimeRepairError as error:
        raise DeskSourceUpgradeError(error.reason if error.reason in {"service_running", "service_unknown"} else "service_unknown") from None
    except (SetupError, OSError, ValueError, TypeError):
        raise DeskSourceUpgradeError("service_unknown") from None


def _sync(folder):
    fd = os.open(path(folder), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _move(source, destination, expected):
    if _identity(source) != expected or _identity(destination) is not None:
        raise DeskSourceUpgradeError("recovery_required")
    os.rename(source, destination)
    _sync(source.parent)
    if source.parent != destination.parent:
        _sync(destination.parent)


def _new_record(instance, raw):
    folder = _folder(instance)
    transactions = private_dir(folder / "transactions")
    entries = list(transactions.iterdir())
    if any(not re.fullmatch(r"[a-f0-9]{32}", entry.name) or _directory(entry) is None for entry in entries):
        raise DeskSourceUpgradeError("state_invalid")
    if len(entries) >= MAX_TRANSACTIONS:
        raise DeskSourceUpgradeError("history_full")
    transaction = uuid.uuid4().hex
    (transactions / transaction).mkdir(mode=0o700)
    now = int(time.time())
    record = {"schema": 1, "format": FORMAT, "instance_dir": str(instance), "uid": os.geteuid(),
              "transaction": transaction, "phase": "preparing", "expected": _expected(),
              "previous_identity": _identity(instance / "source"), "candidate_identity": None,
              "previous_record_sha256": hashlib.sha256(raw).hexdigest(), "candidate_record_sha256": None,
              "created_at": now, "updated_at": now}
    write_private(_locations(instance, record)["previous_record"], raw)
    _save(instance, record)
    return record


def _build_candidate(state, places, previous, *, source_archive, expected):
    """No connection file or API credential is needed for this build."""
    runtime = desk_runtime.ensure_runtime(state / "runtime", installation_dir=state)
    source = private_dir(places["candidate"])
    cc_desk._extract(cc_desk._archive(source_archive), source)
    hashes = cc_desk.patch_source(source)
    node_version = cc_desk._build_source(source, private_dir(places["home"]), node=runtime["node"], npm=runtime["npm"])
    hashes = cc_desk._built_source_hashes(source, hashes)
    candidate = {**previous, "version": expected["version"], "commit": expected["commit"],
                 "source_adapter": expected["adapter_sha256"],
                 "source_hashes": hashes, "node_version": node_version, "build_complete": True}
    _verify_source(source, candidate, built=True)
    write_json(places["candidate_record"], candidate)
    return candidate


def _current_digest(instance, record):
    raw, value = _record_bytes(instance)
    digest = hashlib.sha256(raw).hexdigest()
    if digest not in {record["previous_record_sha256"], record["candidate_record_sha256"]}:
        raise DeskSourceUpgradeError("recovery_required")
    return digest, value


def _write_instance(instance, raw, record):
    _current_digest(instance, record)
    write_private(instance / "instance.json", raw)


def _rollback(state, record):
    instance = state / "instance"
    places = _locations(instance, record)
    old, new = record["previous_identity"], record["candidate_identity"]
    target, previous = _identity(places["target"]), _identity(places["previous"])
    rejected = _identity(places["rejected"])
    if (target not in (None, old, new) or previous not in (None, old)
            or rejected not in (None, new) or (target == old) == (previous == old)):
        raise DeskSourceUpgradeError("recovery_required")
    _current_digest(instance, record)
    raw, value = _saved_record(places, record)
    _verify_source(places["target"] if target == old else places["previous"], value)
    managed_boundary_migration.rollback(instance, places["transaction"])
    _save(instance, record, "rolling_back")
    if target == new:
        if rejected is not None:
            raise DeskSourceUpgradeError("recovery_required")
        _move(places["target"], places["rejected"], new)
        target = None
    if target is None:
        _move(places["previous"], places["target"], old)
    _write_instance(instance, raw, record)
    _verify_source(places["target"], value)
    _save(instance, record, "rolled_back")
    return _public(state, "rolled_back", value=value, record=record, verified=True, restart=value["build_complete"])


def _activate(state, record, *, recovering=False):
    instance = state / "instance"
    places = _locations(instance, record)
    old, new = record["previous_identity"], record["candidate_identity"]
    target, previous = _identity(places["target"]), _identity(places["previous"])
    staged, rejected = _identity(places["candidate"]), _identity(places["rejected"])
    if record["phase"] == "rolling_back" or rejected == new:
        return _rollback(state, record)
    if (new is None or previous not in (None, old) or rejected is not None or target not in (None, old, new)
            or (target == old) == (previous == old) or (target == new) == (staged == new)
            or staged not in (None, new)):
        raise DeskSourceUpgradeError("recovery_required")
    digest, current = _current_digest(instance, record)
    if target != new and digest != record["previous_record_sha256"]:
        raise DeskSourceUpgradeError("recovery_required")
    _, previous_record = _saved_record(places, record)
    next_raw, candidate = _saved_record(places, record, candidate=True)
    _verify_source(places["target"] if target == old else places["previous"], previous_record)
    _verify_source(places["target"] if target == new else places["candidate"], candidate, built=True)
    from provisioning import desk_isolation
    desk_isolation.assert_instance(instance)
    _stopped(state)
    if record["expected"] != _expected():
        raise DeskSourceUpgradeError("recovery_required")
    if target == old:
        _move(places["target"], places["previous"], old)
        _save(instance, record, "old_moved")
        target = None
    if target is None:
        _move(places["candidate"], places["target"], new)
        _save(instance, record, "new_moved")
    if digest != record["candidate_record_sha256"]:
        _write_instance(instance, next_raw, record)
    _save(instance, record, "record_written")
    _verify_source(places["target"], candidate, built=True)
    if _current_digest(instance, record)[0] != record["candidate_record_sha256"]:
        raise DeskSourceUpgradeError("recovery_required")
    managed_boundary_migration.apply(instance, places["transaction"])
    _save(instance, record, "complete")
    return _public(state, "recovered" if recovering else "upgraded", value=candidate, record=record, verified=True, restart=True)


def _finish(state, record, *, recovering=False):
    try:
        return _activate(state, record, recovering=recovering)
    except (SetupError, OSError, ValueError, TypeError):
        try:
            return _rollback(state, record)
        except (SetupError, OSError, ValueError, TypeError):
            raise DeskSourceUpgradeError("activation_failed") from None


def upgrade(state_dir, *, source_archive=None, no_prompt=False):
    """Explicitly update the current fixed commit adapter, with no restart."""
    if type(no_prompt) is not bool:
        raise DeskSourceUpgradeError("state_invalid")
    try:
        state = path(state_dir)
        if platform.system() not in {"Linux", "Darwin"} or os.geteuid() == 0:
            raise DeskSourceUpgradeError("state_invalid")
        if _installation(state, missing=True) is None:
            raise DeskSourceUpgradeError("not_prepared")
        initial = check(state)
        if initial["status"] == "current":
            return {**initial, "status": "already_current"}
        _stopped(state)
        instance = state / "instance"
        private_dir(state / "services")
        with ExitStack() as stack:
            try:
                stack.enter_context(lock(state / "services/desk"))
                stack.enter_context(lock(instance))
                stack.enter_context(lock(_folder(instance)))
            except SetupError:
                raise DeskSourceUpgradeError("operation_busy") from None
            _stopped(state)
            runtime_repair.assert_start_allowed(state, "desk")
            from provisioning import desk_engine_upgrade
            desk_engine_upgrade.assert_start_allowed(state)
            record = _read(instance)
            if record is not None and record["phase"] not in TERMINAL:
                places = _locations(instance, record)
                if record["phase"] != "preparing":
                    return _finish(state, record, recovering=True)
                if (_identity(places["target"]) != record["previous_identity"]
                        or _identity(places["previous"]) is not None or _identity(places["rejected"]) is not None
                        or _current_digest(instance, record)[0] != record["previous_record_sha256"]):
                    raise DeskSourceUpgradeError("recovery_required")
                _save(instance, record, "failed")
            raw, previous = _record_bytes(instance)
            _verify_source(instance / "source", previous)
            cc_desk._assert_isolation(instance, previous)
            if _current(previous):
                return _public(state, "already_current", value=previous, record=record, verified=True)
            record = _new_record(instance, raw)
            places = _locations(instance, record)
            try:
                _build_candidate(state, places, previous, source_archive=source_archive, expected=record["expected"])
                _stopped(state)
                if _identity(places["target"]) != record["previous_identity"] or _current_digest(instance, record)[0] != record["previous_record_sha256"]:
                    raise DeskSourceUpgradeError("recovery_required")
                record["candidate_identity"] = _identity(places["candidate"])
                record["candidate_record_sha256"] = hashlib.sha256(read_private(places["candidate_record"], maximum=MAX_RECORD)).hexdigest()
                _, candidate = _saved_record(places, record, candidate=True)
                _verify_source(places["candidate"], candidate, built=True)
                managed_boundary_migration.prepare(instance, places["transaction"], claude_path=candidate["claude_path"])
                if record["expected"] != _expected():
                    raise DeskSourceUpgradeError("recovery_required")
            except (SetupError, OSError, ValueError, TypeError):
                if (_identity(places["target"]) != record["previous_identity"]
                        or _identity(places["previous"]) is not None or _identity(places["rejected"]) is not None
                        or _current_digest(instance, record)[0] != record["previous_record_sha256"]):
                    raise DeskSourceUpgradeError("recovery_required") from None
                _save(instance, record, "failed")
                raise DeskSourceUpgradeError("preparation_failed") from None
            _save(instance, record, "prepared")
            return _finish(state, record)
    except DeskSourceUpgradeError:
        raise
    except (SetupError, OSError, ValueError, TypeError, KeyError):
        raise DeskSourceUpgradeError("state_invalid") from None
