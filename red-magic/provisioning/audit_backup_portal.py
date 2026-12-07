"""Bounded, durable browser backup jobs for one fixed audit installation.

Only opaque IDs cross the HTTP boundary. Passwords and confirmation authority
remain in memory. A restore creates a stopped copy, never replacing the live
installation. Interrupted jobs are unknown and are never replayed.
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

from provisioning import audit_backup_files, audit_recovery
from provisioning.common import SetupError, json_object, lock, path, private_dir, read_private, write_json
from provisioning.message_audit import AuditError


LEGACY_FORMAT = "red-magic-audit-backup-portal-v1"
FORMAT = "red-magic-audit-backup-portal-v2"
MAX_JOBS, MAX_IDENTIFIERS, MAX_BACKUPS, MAX_RESTORES = 32, 10000, 32, 8
MAX_ARCHIVES = 128
MAX_STATE = 2 * 1024 * 1024
PREVIEW_TTL = 600
LEGACY_ACTIONS = frozenset({"create", "preview", "restore"})
LIFECYCLE_ACTIONS = frozenset({"archive", "unarchive", "delete", "reconcile"})
JSON_ACTIONS = LEGACY_ACTIONS | LIFECYCLE_ACTIONS
ACTIONS = JSON_ACTIONS | {"import"}
STATES = frozenset({"queued", "running", "succeeded", "failed", "unknown"})
ACTIVE = frozenset({"queued", "running"})
MESSAGES = {
    "invalid_request": "备份操作或编号不正确。",
    "not_authenticated": "管理员身份已失效，请重新登录。",
    "forbidden": "只有管理员能管理记录中心备份。",
    "backup_portal_unavailable": "备份管理进程暂不可用，请核查记录中心。",
    "coordinator_closed": "备份管理入口已停止，请重新打开记录中心。",
    "state_invalid": "备份管理记录或目录归属不正确，未自动接管。",
    "installation_changed": "安装程序已变化，请重新启动记录中心后再操作。",
    "operation_conflict": "这个操作编号已用于其他参数，未重复执行。",
    "operation_busy": "已有备份操作正在处理，请先查看原任务。",
    "operation_not_found": "没有找到原操作编号；不要自动重新提交，请先核查。",
    "operation_history_expired": "这个编号已受理过，详细记录已移出近期列表；未重复执行。",
    "operation_capacity": "操作编号记录已达到容量上限，未删除旧防重放记录。",
    "backup_capacity": "活动备份达到目录或登记上限；可明确归档已登记备份后再创建或导入，本程序不自动删除。",
    "archive_capacity": "归档备份达到目录或登记上限；请检查后明确删除不再需要的归档，本程序不自动删除。",
    "restore_capacity": "恢复副本数量达到目录或登记上限，本版不自动清理或重建记录；请保留副本和登记记录，联系维护者处理。",
    "backup_not_found": "未找到这个已登记备份；外部文件请先使用导入入口核验。",
    "backup_unavailable": "备份文件的权限、大小或摘要不符，未读取不可信文件。",
    "backup_state_conflict": "备份当前分类与这次操作不符，请刷新列表并核查存放位置。",
    "backup_archive_required": "只能明确删除已归档备份；活动备份请先归档。",
    "output_exists": "目标备份文件已存在，未覆盖或接管已有文件。",
    "import_incomplete": "导入内容未完整收到，未登记为可用备份。",
    "import_too_large": "导入文件超过受控大小上限，未继续接收。",
    "import_timeout": "导入接收超时，请按原编号核查结果后再处理。",
    "preview_required": "请先在当前管理员会话中预览这份备份，再明确确认恢复。",
    "preview_expired": "恢复预览已过期或已经使用，请重新预览。",
    "invalid_passphrase": "备份密码应为 16–1024 个字符，不能包含换行或空字符。",
    "operation_interrupted": "上次备份操作中断，结果未知；没有自动重新执行。",
    "operation_result_unknown": "操作结果尚未核验，请先检查原任务与目标目录，勿重复恢复。",
    "worker_unavailable": "备份工作线程未启动，没有自动重试。",
    "persistence_unavailable": "备份操作回执未能可靠保存，请先核查原操作。",
    "backup_failed": "备份操作未完成，请核查原任务后再处理。",
    "decryption_failed": "备份密码不正确或文件已损坏，未恢复。",
    "invalid_archive": "备份内容或清单校验不通过，未确认恢复完成。",
    "insufficient_space": "可用磁盘空间不足，未继续备份或恢复。",
    "space_unavailable": "无法核验可用磁盘空间，未继续备份或恢复。",
}


class BackupPortalError(SetupError):
    def __init__(self, reason, status=400):
        self.reason = reason if reason in MESSAGES else "backup_failed"
        self.status = status
        super().__init__(MESSAGES[self.reason])


def _id(value):
    try:
        if not isinstance(value, str) or len(value) != 36:
            raise ValueError()
        parsed = uuid.UUID(value)
        if parsed.version != 4 or str(parsed) != value:
            raise ValueError()
    except (ValueError, AttributeError):
        raise BackupPortalError("invalid_request") from None
    return value


def _time(value, optional=False):
    if optional and value is None:
        return None
    if type(value) not in {int, float} or not math.isfinite(value) or not 0 <= value < 2**53:
        raise BackupPortalError("state_invalid", 503)
    return value


def _integer(value, maximum=2**53):
    if type(value) is not int or not 0 <= value <= maximum:
        raise BackupPortalError("state_invalid", 503)
    return value


def _session(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-f0-9]{64}", value):
        raise BackupPortalError("preview_required", 409)
    return value


def _parameters(action, value):
    value = {} if value is None else value
    if not isinstance(value, dict):
        raise BackupPortalError("invalid_request")
    if action == "create" and not value:
        return {}
    if action == "preview" and set(value) == {"backup_id"}:
        return {"backup_id": _id(value["backup_id"])}
    if action == "restore" and set(value) == {"preview_id", "confirmed"} and value["confirmed"] is True:
        return {"preview_id": _id(value["preview_id"]), "confirmed": True}
    if (action == "import" and set(value) == {"size"} and type(value["size"]) is int
            and 0 < value["size"] <= audit_recovery.MAX_ENCRYPTED):
        return {"size": value["size"]}
    if (action in LIFECYCLE_ACTIONS and set(value) == {"backup_id", "sha256", "confirmed"}
            and value["confirmed"] is True and isinstance(value["sha256"], str)
            and re.fullmatch(r"[a-f0-9]{64}", value["sha256"])):
        return {"backup_id": _id(value["backup_id"]), "sha256": value["sha256"], "confirmed": True}
    raise BackupPortalError("invalid_request")


def _authorize(store, principal):
    try:
        store.notification_watermark(principal)
    except AuditError as error:
        raise BackupPortalError("forbidden" if error.status == 403 else "not_authenticated",
                                403 if error.status == 403 else 401) from None


def _installation(state):
    config = json_object(read_private(state / "installation.json", maximum=65536))
    if (type(config.get("schema")) is not int or config["schema"] != 1
            or config.get("kind") != "red-magic-audit-installation-v1"
            or config.get("state_dir") != str(state) or config.get("status") != "prepared"
            or not isinstance(config.get("toolkit_directory"), str)):
        raise BackupPortalError("state_invalid", 503)
    toolkit = str(path(config["toolkit_directory"]))
    digest = hashlib.sha256(json.dumps(config, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()
    return toolkit, digest


def _backup_name(identifier):
    return "Red-Magic-Audit-" + _id(identifier) + ".rma"


def _backup_public(value):
    if not isinstance(value, dict) or set(value) != {"backup_id", "filename", "size", "sha256", "created_at", "files"}:
        raise BackupPortalError("state_invalid", 503)
    identifier = _id(value["backup_id"])
    if (value["filename"] != _backup_name(identifier) or not isinstance(value["sha256"], str)
            or not re.fullmatch(r"[a-f0-9]{64}", value["sha256"])):
        raise BackupPortalError("state_invalid", 503)
    return {"backup_id": identifier, "filename": value["filename"],
            "size": _integer(value["size"], audit_recovery.MAX_ENCRYPTED), "sha256": value["sha256"],
            "created_at": _time(value["created_at"]), "files": _integer(value["files"], audit_recovery.MAX_FILES)}


def _summary(value, destination):
    keys = {"format", "created_at", "files", "total_bytes", "database_bytes", "excluded", "destination"}
    if (not isinstance(value, dict) or set(value) != keys or value["format"] != audit_recovery.FORMAT
            or value["excluded"] != audit_recovery.EXCLUDED or value["destination"] != str(destination)):
        raise BackupPortalError("state_invalid", 503)
    return {"format": value["format"], "created_at": _time(value["created_at"]),
            "files": _integer(value["files"], audit_recovery.MAX_FILES),
            "total_bytes": _integer(value["total_bytes"], audit_recovery.MAX_TOTAL),
            "database_bytes": _integer(value["database_bytes"], audit_recovery.MAX_DATABASE),
            "excluded": list(value["excluded"]), "destination": str(destination)}


def _restored(value, state, operation_id, preview_id):
    destination = state / "restores" / _id(preview_id)
    keys = {"status", "destination", "admin_file", "customers_disabled", "old_credentials_revoked",
            "new_customer_consent_required", "unknown_executions", "activation_required", "service_started",
            "upstream_requests_sent", "operation_id"}
    if (not isinstance(value, dict) or set(value) != keys or value["status"] != "restored_stopped"
            or value["destination"] != str(destination) or value["admin_file"] != str(destination / "admin.connection.json")
            or value["operation_id"] != operation_id
            or any(value[key] is not True for key in ("old_credentials_revoked", "new_customer_consent_required", "activation_required"))
            or any(value[key] is not False for key in ("service_started", "upstream_requests_sent"))):
        raise BackupPortalError("state_invalid", 503)
    result = dict(value)
    result["customers_disabled"] = _integer(value["customers_disabled"])
    result["unknown_executions"] = _integer(value["unknown_executions"])
    return result


def _lifecycle_result(action, parameters, result):
    keys = {"backup_id", "sha256", "storage_status"} | ({"already_missing"} if action == "delete" else set())
    expected = {"archive": {"archived"}, "unarchive": {"active"}, "delete": {"deleted"},
                "reconcile": {"active", "archived"}}[action]
    if (not isinstance(result, dict) or set(result) != keys or result["backup_id"] != parameters["backup_id"]
            or result["sha256"] != parameters["sha256"] or result["storage_status"] not in expected
            or action == "delete" and type(result["already_missing"]) is not bool):
        raise BackupPortalError("state_invalid", 503)
    return dict(result)


class Coordinator:
    def __init__(self, installation_dir, store):
        self.state = path(installation_dir)
        if self.state / "data" != store.directory:
            raise BackupPortalError("state_invalid", 503)
        private_dir(self.state)
        self.store = store
        self.toolkit, self.fingerprint = _installation(self.state)
        self.folder = private_dir(self.state / "browser-backups")
        self.backups = private_dir(self.state / "backups")
        self.archives = private_dir(self.state / "archived-backups")
        self.restores = private_dir(self.state / "restores")
        self.file = self.folder / "portal.json"
        self.mutex = threading.RLock()
        self.worker = None
        self.closed = False
        self.failed = False
        self.previews = {}
        self.guard = lock(self.folder / "coordinator-lock")
        try:
            self.guard.__enter__()
        except (SetupError, OSError):
            self.guard = None
            raise BackupPortalError("backup_portal_unavailable", 503) from None
        try:
            raw = read_private(self.file, maximum=MAX_STATE, missing=True)
            if raw is None:
                if any(item.name != "coordinator-lock" for item in self.folder.iterdir()):
                    raise BackupPortalError("state_invalid", 503)
                self._save({"schema": 2, "format": FORMAT, "state_dir": str(self.state), "uid": os.geteuid(),
                            "jobs": [], "seen": [], "backups": [], "archives": [], "restores": []})
            record = self._read(allow_legacy=True)
            changed = record["schema"] == 1
            if changed:
                record.update(schema=2, format=FORMAT, archives=[])
            for job in record["jobs"]:
                if job["status"] in ACTIVE:
                    job.update(status="unknown", finished_at=time.time(), reason="operation_interrupted")
                    changed = True
            if changed:
                self._save(record)
        except BaseException:
            self._release()
            raise

    def _release(self):
        if self.guard is not None:
            guard, self.guard = self.guard, None
            guard.__exit__(None, None, None)

    def _read(self, *, allow_legacy=False):
        try:
            value = json_object(read_private(self.file, maximum=MAX_STATE))
            legacy = type(value.get("schema")) is int and value["schema"] == 1 and allow_legacy
            keys = {"schema", "format", "state_dir", "uid", "jobs", "seen", "backups", "restores"}
            if not legacy:
                keys.add("archives")
            if (set(value) != keys or type(value["schema"]) is not int or value["schema"] != (1 if legacy else 2)
                    or value["format"] != (LEGACY_FORMAT if legacy else FORMAT)
                    or value["state_dir"] != str(self.state) or type(value["uid"]) is not int or value["uid"] != os.geteuid()):
                raise BackupPortalError("state_invalid", 503)
            limits = [("jobs", MAX_JOBS), ("seen", MAX_IDENTIFIERS), ("backups", MAX_BACKUPS), ("restores", MAX_RESTORES)]
            if not legacy:
                limits.append(("archives", MAX_ARCHIVES))
            for key, maximum in limits:
                if not isinstance(value[key], list) or len(value[key]) > maximum:
                    raise BackupPortalError("state_invalid", 503)
            seen = {_id(item) for item in value["seen"]}
            if len(seen) != len(value["seen"]):
                raise BackupPortalError("state_invalid", 503)
            jobs, active = set(), 0
            for job in value["jobs"]:
                if (not isinstance(job, dict) or set(job) != {"request_id", "action", "status", "created_at", "started_at",
                        "finished_at", "actor_id", "parameters", "result", "reason"}):
                    raise BackupPortalError("state_invalid", 503)
                identifier = _id(job["request_id"])
                if (identifier not in seen or identifier in jobs or not isinstance(job["action"], str)
                        or job["action"] not in (LEGACY_ACTIONS if legacy else ACTIONS)
                        or not isinstance(job["status"], str) or job["status"] not in STATES
                        or not isinstance(job["actor_id"], str) or not re.fullmatch(r"[A-Za-z0-9_-]{24}", job["actor_id"])):
                    raise BackupPortalError("state_invalid", 503)
                jobs.add(identifier)
                job["parameters"] = _parameters(job["action"], job["parameters"])
                _time(job["created_at"]); _time(job["started_at"], True); _time(job["finished_at"], True)
                if job["reason"] is not None and (not isinstance(job["reason"], str) or job["reason"] not in MESSAGES):
                    raise BackupPortalError("state_invalid", 503)
                if not isinstance(job["result"], dict):
                    raise BackupPortalError("state_invalid", 503)
                if job["result"]:
                    job["result"] = self._result(job["action"], identifier, job["parameters"], job["result"])
                if job["status"] in ACTIVE:
                    active += 1
                    if job["finished_at"] is not None:
                        raise BackupPortalError("state_invalid", 503)
                elif job["finished_at"] is None:
                    raise BackupPortalError("state_invalid", 503)
            if active > 1:
                raise BackupPortalError("state_invalid", 503)
            value["backups"] = [_backup_public(item) for item in value["backups"]]
            if not legacy:
                value["archives"] = [_backup_public(item) for item in value["archives"]]
            registered = value["backups"] + value.get("archives", [])
            if len({item["backup_id"] for item in registered}) != len(registered):
                raise BackupPortalError("state_invalid", 503)
            for item in value["restores"]:
                if not isinstance(item, dict) or set(item) != {"preview_id", "result"}:
                    raise BackupPortalError("state_invalid", 503)
                item["result"] = _restored(item["result"], self.state, _id(item["result"]["operation_id"]), _id(item["preview_id"]))
            if len({item["preview_id"] for item in value["restores"]}) != len(value["restores"]):
                raise BackupPortalError("state_invalid", 503)
            return value
        except BackupPortalError:
            raise BackupPortalError("state_invalid", 503) from None
        except (SetupError, OSError, ValueError, TypeError, KeyError, AttributeError):
            raise BackupPortalError("state_invalid", 503) from None

    def _save(self, value):
        try:
            if len(json.dumps(value, ensure_ascii=False, allow_nan=False).encode()) > MAX_STATE:
                raise ValueError()
            write_json(self.file, value)
        except (SetupError, OSError, ValueError, TypeError):
            raise BackupPortalError("persistence_unavailable", 503) from None

    def _allowed(self):
        try:
            return _installation(self.state) == (self.toolkit, self.fingerprint)
        except (SetupError, OSError, ValueError, TypeError):
            return False

    def _result(self, action, identifier, parameters, result):
        if action in {"create", "import"}:
            result = _backup_public(result)
            if result["backup_id"] != identifier:
                raise BackupPortalError("state_invalid", 503)
            return result
        if action == "preview":
            return _summary(result, self.restores / identifier)
        if action in LIFECYCLE_ACTIONS:
            return _lifecycle_result(action, parameters, result)
        return _restored(result, self.state, identifier, parameters["preview_id"])

    def _cleanup_previews(self, retained=None):
        now = time.monotonic()
        for identifier in list(self.previews):
            if (self.previews[identifier]["deadline"] <= now
                    or retained is not None and identifier not in retained):
                del self.previews[identifier]

    def _public(self, job, principal, session_id):
        self._cleanup_previews()
        preview = self.previews.get(job["request_id"])
        valid = (not self.closed and not self.failed and preview is not None
                 and preview["actor_id"] == principal["token_id"] and preview["session_id"] == session_id)
        return {**{key: value for key, value in job.items() if key != "actor_id"},
                "confirmation_available": bool(valid), "confirmation_expires_at": preview["expires_at"] if valid else None}

    def _listed_backup(self, item):
        try:
            storage = audit_backup_files.storage_status(self.state, item["backup_id"],
                expected_size=item["size"], expected_sha256=item["sha256"])["storage"]
            if storage not in {"active", "archived", "missing", "ambiguous"}:
                storage = "unavailable"
        except (SetupError, OSError, ValueError, TypeError, KeyError):
            storage = "unavailable"
        return {**item, "storage_status": storage}

    def snapshot(self, principal, *, session_id=None):
        _authorize(self.store, principal)
        with self.mutex:
            record = self._read()
            return {"available": not self.closed and not self.failed,
                    "writes_allowed": not self.closed and not self.failed and self._allowed(),
                    "active_request_id": next((job["request_id"] for job in record["jobs"] if job["status"] in ACTIVE), None),
                    "jobs": [self._public(job, principal, session_id) for job in reversed(record["jobs"])],
                    "backups": [self._listed_backup(item) for item in reversed(record["backups"])],
                    "archives": [self._listed_backup(item) for item in reversed(record["archives"])],
                    "restores": [item["result"] for item in reversed(record["restores"])],
                    "capacities": {"receipts": MAX_JOBS, "identifiers": MAX_IDENTIFIERS,
                                   "backups": MAX_BACKUPS, "archives": MAX_ARCHIVES, "restores": MAX_RESTORES},
                    "scope": "audit_record_center_only"}

    def get(self, principal, request_id, *, session_id=None):
        _authorize(self.store, principal)
        identifier = _id(request_id)
        with self.mutex:
            record = self._read()
            for job in record["jobs"]:
                if job["request_id"] == identifier:
                    return self._public(job, principal, session_id)
            raise BackupPortalError("operation_history_expired" if identifier in record["seen"] else "operation_not_found",
                                    409 if identifier in record["seen"] else 404)

    def _backup(self, record, identifier):
        return self._placement(record, identifier)[0]

    def _placement(self, record, identifier):
        for key, storage in (("backups", "active"), ("archives", "archived")):
            for item in record[key]:
                if item["backup_id"] == identifier:
                    return item, storage
        raise BackupPortalError("backup_not_found", 404)

    def _capacity(self, folder, maximum, reason, *, exclude=None):
        private_dir(folder)
        # Count unregistered published files and crash leftovers too. Never
        # silently adopt or remove them to make another operation fit.
        count = 0
        for entry in folder.iterdir():
            if exclude is not None and entry.name == exclude:
                continue
            count += 1
            if count >= maximum:
                raise BackupPortalError(reason, 429)

    def _available_slot(self, record, storage, *, existing=None):
        key, folder, limit, reason = (("backups", self.backups, MAX_BACKUPS, "backup_capacity")
            if storage == "active" else ("archives", self.archives, MAX_ARCHIVES, "archive_capacity"))
        if len(record[key]) >= limit:
            raise BackupPortalError(reason, 429)
        self._capacity(folder, limit, reason, exclude=existing)

    def _invalidate_backup_previews(self, backup_id):
        for identifier in list(self.previews):
            if self.previews[identifier]["backup_id"] == backup_id:
                del self.previews[identifier]

    def _fixed_source(self, item, storage):
        return (self.backups if storage == "active" else self.archives) / item["filename"]

    def _check_storage(self, item, storage):
        actual = audit_backup_files.storage_status(self.state, item["backup_id"],
            expected_size=item["size"], expected_sha256=item["sha256"])
        if actual["storage"] != storage:
            raise BackupPortalError("backup_unavailable", 409)

    def submit(self, principal, action, request_id, *, parameters=None, passphrase=None, session_id=None):
        if not isinstance(action, str) or action not in JSON_ACTIONS:
            raise BackupPortalError("invalid_request")
        return self._submit(principal, action, request_id, parameters=parameters,
            passphrase=passphrase, session_id=session_id)[0]

    def submit_import(self, principal, request_id, stream, *, size, passphrase, session_id):
        result, worker = self._submit(principal, "import", request_id, parameters={"size": size},
            passphrase=passphrase, session_id=session_id, stream=stream)
        if worker is None:
            # Duplicate IDs never consume another upload, even when the first
            # job is still receiving data in its own request handler.
            return result
        worker.join()
        return self.get(principal, request_id, session_id=session_id)

    def _submit(self, principal, action, request_id, *, parameters=None, passphrase=None, session_id=None, stream=None):
        _authorize(self.store, principal)
        identifier = _id(request_id)
        if not isinstance(action, str) or action not in ACTIONS:
            raise BackupPortalError("invalid_request")
        parameters = _parameters(action, parameters)
        with self.mutex:
            record = self._read()
            for job in record["jobs"]:
                if job["request_id"] == identifier:
                    if job["action"] != action or job["parameters"] != parameters:
                        raise BackupPortalError("operation_conflict", 409)
                    return self._public(job, principal, session_id), None
            if identifier in record["seen"]:
                raise BackupPortalError("operation_history_expired", 409)
            if self.closed:
                raise BackupPortalError("coordinator_closed", 503)
            if self.failed:
                raise BackupPortalError("persistence_unavailable", 503)
            if not self._allowed():
                raise BackupPortalError("installation_changed", 409)
            if (self.worker is not None and self.worker.is_alive()
                    or any(job["status"] in ACTIVE for job in record["jobs"])):
                raise BackupPortalError("operation_busy", 409)
            if len(record["seen"]) >= MAX_IDENTIFIERS:
                raise BackupPortalError("operation_capacity", 429)
            if action in LEGACY_ACTIONS or action == "import":
                try:
                    audit_recovery._password(passphrase)
                except audit_recovery.AuditRecoveryError:
                    raise BackupPortalError("invalid_passphrase") from None
            private = None
            if action in {"create", "import"}:
                self._available_slot(record, "active")
                if action == "import":
                    _session(session_id)
                    if not callable(getattr(stream, "read", None)):
                        raise BackupPortalError("invalid_request")
            elif action == "preview":
                _session(session_id)
                self._backup(record, parameters["backup_id"])
            elif action == "restore":
                _session(session_id)
                self._cleanup_previews()
                private = self.previews.get(parameters["preview_id"])
                if private is None:
                    raise BackupPortalError("preview_expired", 409)
                if private["actor_id"] != principal["token_id"] or private["session_id"] != session_id:
                    raise BackupPortalError("preview_required", 409)
                if len(record["restores"]) >= MAX_RESTORES:
                    raise BackupPortalError("restore_capacity", 429)
                self._capacity(self.restores, MAX_RESTORES, "restore_capacity")
            else:
                item, storage = self._placement(record, parameters["backup_id"])
                if item["sha256"] != parameters["sha256"]:
                    raise BackupPortalError("backup_unavailable", 409)
                if action == "delete" and storage != "archived":
                    raise BackupPortalError("backup_archive_required", 409)
                if (action == "archive" and storage != "active"
                        or action == "unarchive" and storage != "archived"):
                    raise BackupPortalError("backup_state_conflict", 409)
                if action in {"archive", "unarchive"}:
                    self._available_slot(record, "archived" if action == "archive" else "active")
            try:
                authority = self.store.fork_admin(principal)
            except AuditError as error:
                raise BackupPortalError("forbidden" if error.status == 403 else "not_authenticated",
                                        403 if error.status == 403 else 401) from None
            job = {"request_id": identifier, "action": action, "status": "queued", "created_at": time.time(),
                   "started_at": None, "finished_at": None, "actor_id": principal["token_id"],
                   "parameters": parameters, "result": {}, "reason": None}
            record["jobs"] = record["jobs"][-(MAX_JOBS - 1):] + [job] if MAX_JOBS > 1 else [job]
            record["seen"].append(identifier)
            if action == "restore":
                self.previews.pop(parameters["preview_id"])
            if action in LIFECYCLE_ACTIONS:
                self._invalidate_backup_previews(parameters["backup_id"])
            try:
                self._save(record)
            except BackupPortalError:
                authority[0].close()
                self.failed = True
                raise
            self._cleanup_previews({item["request_id"] for item in record["jobs"]})
            secret = {"passphrase": passphrase} if action in LEGACY_ACTIONS or action == "import" else {}
            if action == "import":
                secret["stream"] = stream
            try:
                self.worker = threading.Thread(target=self._work,
                    args=(identifier, authority, secret, session_id, private), name="red-magic-backup-job", daemon=True)
                self.worker.start()
            except Exception:
                secret.clear(); authority[0].close(); self.worker = None
                job.update(status="failed", finished_at=time.time(), reason="worker_unavailable")
                try:
                    self._save(record)
                except BackupPortalError:
                    self.failed = True
                    raise
            return self._public(job, principal, session_id), self.worker

    def _perform(self, job, authority, secret, session_id, preview):
        if not self._allowed():
            raise BackupPortalError("installation_changed", 409)
        own_store, principal = authority
        _authorize(own_store, principal)
        own_store.close()
        action, identifier, parameters = job["action"], job["request_id"], job["parameters"]
        if action == "create":
            target = self.backups / _backup_name(identifier)
            raw = audit_recovery.create_backup(self.state, target, secret["passphrase"])
            result = {"backup_id": identifier, "filename": target.name,
                      **{key: raw[key] for key in ("size", "sha256", "files", "created_at")}}
            return self._result(action, identifier, parameters, result), None
        if action == "import":
            raw = audit_backup_files.import_backup(self.state, identifier, secret["stream"],
                size=parameters["size"], passphrase=secret["passphrase"])
            return self._result(action, identifier, parameters, raw), None
        if action in LIFECYCLE_ACTIONS:
            return self._perform_lifecycle(job), None
        with self.mutex:
            backup, storage = self._placement(self._read(), parameters["backup_id"] if action == "preview" else preview["backup_id"])
        if action == "restore" and storage != preview["storage"]:
            raise BackupPortalError("backup_unavailable", 409)
        self._check_storage(backup, storage)
        source = self._fixed_source(backup, storage)
        if action == "preview":
            raw = audit_recovery.inspect_backup(source, secret["passphrase"])
            archive = raw["archive"]
            if archive["size"] != backup["size"] or archive["sha256"] != backup["sha256"]:
                raise BackupPortalError("backup_unavailable", 409)
            result = {key: raw[key] for key in ("format", "created_at", "files", "total_bytes", "database_bytes", "excluded")}
            result["destination"] = str(self.restores / identifier)
            private = {"actor_id": job["actor_id"], "session_id": session_id, "expires_at": time.time() + PREVIEW_TTL,
                       "deadline": time.monotonic() + PREVIEW_TTL,
                       "backup_id": backup["backup_id"], "archive": archive, "storage": storage,
                       "destination": result["destination"]}
            return self._result(action, identifier, parameters, result), private
        raw = audit_recovery.restore_backup(source, preview["destination"], secret["passphrase"],
            expected_archive=preview["archive"], operation_id=identifier)
        result = {key: raw[key] for key in ("status", "destination", "admin_file", "customers_disabled",
            "old_credentials_revoked", "new_customer_consent_required", "unknown_executions", "activation_required",
            "service_started", "upstream_requests_sent", "operation_id")}
        return self._result(action, identifier, parameters, result), None

    def _perform_lifecycle(self, job):
        action, parameters = job["action"], job["parameters"]
        with self.mutex:
            record = self._read()
            item, storage = self._placement(record, parameters["backup_id"])
        if item["sha256"] != parameters["sha256"]:
            raise BackupPortalError("backup_unavailable", 409)
        extra = {}
        if action in {"archive", "unarchive"}:
            expected = "active" if action == "archive" else "archived"
            if storage != expected:
                raise BackupPortalError("backup_state_conflict", 409)
            target = "archived" if storage == "active" else "active"
            self._available_slot(record, target)
            raw = audit_backup_files.move_backup(self.state, item["backup_id"], source=storage,
                expected_size=item["size"], expected_sha256=item["sha256"])
            if raw["storage"] != target:
                raise BackupPortalError("operation_result_unknown", 503)
        elif action == "delete":
            if storage != "archived":
                raise BackupPortalError("backup_archive_required", 409)
            raw = audit_backup_files.delete_backup(self.state, item["backup_id"], expected_size=item["size"],
                expected_sha256=item["sha256"], missing_ok=True)
            if raw["status"] != "deleted" or type(raw["already_missing"]) is not bool:
                raise BackupPortalError("operation_result_unknown", 503)
            target, extra = "deleted", {"already_missing": raw["already_missing"]}
        else:
            raw = audit_backup_files.storage_status(self.state, item["backup_id"], expected_size=item["size"],
                expected_sha256=item["sha256"], verify_hash=True)
            target = raw["storage"]
            if target not in {"active", "archived"} or raw["integrity_verified"] is not True:
                raise BackupPortalError("backup_unavailable", 409)
            if target != storage:
                # The verified file already occupies the destination slot;
                # capacity checks exclude it but count every other orphan.
                self._available_slot(record, target, existing=item["filename"])
        result = {"backup_id": item["backup_id"], "sha256": item["sha256"], "storage_status": target, **extra}
        return self._result(action, job["request_id"], parameters, result)

    def _work(self, identifier, authority, secret, session_id, preview):
        try:
            with self.mutex:
                record = self._read()
                job = next(item for item in record["jobs"] if item["request_id"] == identifier)
                if self.closed:
                    job.update(status="unknown", finished_at=time.time(), reason="operation_interrupted")
                    self._save(record)
                    return
                job.update(status="running", started_at=time.time())
                self._save(record)
            result, private, outcome, reason = {}, None, "succeeded", None
            try:
                result, private = self._perform(job, authority, secret, session_id, preview)
            except audit_backup_files.BackupFileError as error:
                outcome = "unknown" if error.mutation_started else "failed"
                reason = error.reason if error.reason in MESSAGES else "backup_failed"
            except BackupPortalError as error:
                before_execution = error.reason in {"installation_changed", "not_authenticated", "forbidden", "backup_unavailable",
                    "backup_state_conflict", "backup_archive_required", "backup_capacity", "archive_capacity"}
                outcome = "failed" if job["action"] == "preview" or before_execution else "unknown"
                reason = error.reason
            except audit_recovery.AuditRecoveryError as error:
                aliases = {"insufficient_disk": "insufficient_space", "disk_space_unknown": "space_unavailable",
                           "archive_changed": "backup_unavailable", "invalid_operation": "invalid_request"}
                reason = aliases.get(error.reason, error.reason)
                if reason not in MESSAGES:
                    reason = "backup_failed"
                # Invalid passwords and preflight limits happen before publish.
                before_publish = reason in {"invalid_passphrase", "decryption_failed", "insufficient_space", "space_unavailable",
                                            "backup_unavailable", "invalid_request"}
                outcome = "failed" if job["action"] == "preview" or before_publish else "unknown"
            except Exception:
                outcome = "failed" if job["action"] == "preview" else "unknown"
                reason = "backup_failed" if outcome == "failed" else "operation_result_unknown"
            with self.mutex:
                record = self._read()
                job = next(item for item in record["jobs"] if item["request_id"] == identifier)
                job.update(status=outcome, finished_at=time.time(), result=result, reason=reason)
                if outcome == "succeeded":
                    if job["action"] in {"create", "import"}:
                        record["backups"].append(result)
                    elif job["action"] == "restore":
                        record["restores"].append({"preview_id": job["parameters"]["preview_id"], "result": result})
                    elif job["action"] in LIFECYCLE_ACTIONS:
                        item, storage = self._placement(record, job["parameters"]["backup_id"])
                        source_key = "backups" if storage == "active" else "archives"
                        target = result["storage_status"]
                        if target == "deleted" or target != storage:
                            record[source_key].remove(item)
                            if target != "deleted":
                                record["backups" if target == "active" else "archives"].append(item)
                self._save(record)
                if private is not None and outcome == "succeeded" and not self.closed:
                    self._cleanup_previews()
                    self.previews[identifier] = private
        except Exception:
            self.failed = True
        finally:
            secret.clear()
            authority[0].close()
            with self.mutex:
                if self.closed:
                    self.previews.clear()
                    self._release()

    def open_download(self, principal, backup_id):
        _authorize(self.store, principal)
        identifier = _id(backup_id)
        with self.mutex:
            item, storage = self._placement(self._read(), identifier)
        stream, fd = None, None
        try:
            self._check_storage(item, storage)
            filename = path(self._fixed_source(item, storage))
            before = audit_recovery._file_info(filename, audit_recovery.MAX_ENCRYPTED)
            fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            stream = os.fdopen(fd, "rb")
            fd = None
            if audit_recovery._signature(os.fstat(stream.fileno())) != audit_recovery._signature(before):
                raise BackupPortalError("backup_unavailable", 409)
            digest, size = hashlib.sha256(), 0
            while data := stream.read(audit_recovery.CHUNK):
                size += len(data)
                if size > item["size"]:
                    raise BackupPortalError("backup_unavailable", 409)
                digest.update(data)
            if (size != item["size"] or digest.hexdigest() != item["sha256"]
                    or audit_recovery._signature(os.fstat(stream.fileno())) != audit_recovery._signature(before)):
                raise BackupPortalError("backup_unavailable", 409)
            stream.seek(0)
            result = {"stream": stream, "filename": item["filename"], "size": size, "sha256": item["sha256"]}
            stream = None
            return result
        except (SetupError, OSError, ValueError, TypeError):
            raise BackupPortalError("backup_unavailable", 409) from None
        finally:
            if stream is not None:
                stream.close()
            if fd is not None:
                os.close(fd)

    def close(self):
        with self.mutex:
            self.closed = True
            self.previews.clear()
            worker = self.worker
        if worker is not None and worker is not threading.current_thread():
            worker.join(timeout=1)
        with self.mutex:
            if worker is None or not worker.is_alive():
                self._release()
            return {"closed": True, "worker_still_running": bool(worker and worker.is_alive())}
