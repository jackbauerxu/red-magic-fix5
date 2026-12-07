"""Encrypted, stopped-only managed workspace history backup and inert restore.

The archive is NOT a live workspace image. Fixed SQL columns are exported into
new JSONL files, excluding credential-bearing tables and database free pages.
Only native *.jsonl below this instance's claude-config/projects is included.
Restores create a separate private HTML/JSONL archive, never sessions.sqlite,
secrets, running requests, browser grants, outbox entries, or external projects.
"""
from __future__ import annotations

import base64
import contextlib
import ctypes
import errno
import fcntl
import gzip
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import platform
import re
import shutil
import sqlite3
import stat
import struct
import tempfile
import time
import urllib.parse
import zlib

from integrations import cc_desk
from provisioning import audit_recovery as crypto, desk_isolation, managed_services
from provisioning.common import SetupError, json_object, lock, path, private_dir, read_private, write_json


FORMAT = "red-magic-desk-history-v1"
MAGIC = b"RED-MAGIC-DESK-HISTORY-1\n"
PLAIN_MAGIC = b"RED-MAGIC-DESK-INVENTORY-1\n"
SCOPE = "read_only_history"
MAX_DATABASE = 512 * 1024 * 1024
MAX_TOTAL = 128 * 1024 * 1024
MAX_ENCRYPTED = MAX_TOTAL + 2 * 1024 * 1024
MAX_MANIFEST = 1024 * 1024
MAX_NATIVE_FILE = 16 * 1024 * 1024
MAX_NATIVE_FILES = 512
MAX_NATIVE_ROWS = 200000
MAX_ROW = 1024 * 1024
MAX_SESSIONS = 1000
MAX_EVENTS = 200000
MAX_USAGE = 200000
CHUNK = 64 * 1024
RESERVE = 64 * 1024 * 1024
HEX = re.compile(r"[a-f0-9]{64}\Z")
BASE_FILES = ("history/sessions.jsonl", "history/events.jsonl", "history/usage.jsonl")
SESSION_FIELDS = {"session_id", "title", "project_path", "created_at", "updated_at", "model", "device_name", "read_only", "active_run"}
USAGE_FIELDS = ("id", "at", "session_id", "model", "input_tokens", "output_tokens", "cache_read_tokens",
                "cache_creation_tokens", "cost_usd", "duration_ms", "ttft_ms", "source", "request_id", "prompt_id")
EXCLUDED = ["managed API, ingest and workspace credential files", "web-session, TOTP and SSH authorization stores",
            "pending audit outbox and running requests", "project code and files outside this instance",
            "programs, runtime, settings, hooks and non-JSONL native files",
            "original SQLite databases, free pages, WAL, shared memory and prior backups"]
MESSAGES = {
    "not_prepared": "请先准备此客户的 Red Magic 工作区，再操作会话历史。",
    "invalid_state": "工作区历史或私有文件不完整、已变化或权限不正确，未继续。",
    "unbound": "此工作区尚未通过系统用户与客户的固定绑定核验，未自动登记或恢复。",
    "service_running": "请先停止此工作区，再备份或恢复历史；没有自动中断任务。",
    "service_unknown": "无法确认工作区服务已经停止，请先核查服务状态。",
    "operation_busy": "工作区正在运行或维护，请结束该操作后再处理历史。",
    "scope_mismatch": "备份属于另一客户或记录中心，不能恢复到此工作区。",
    "invalid_archive": "历史备份的格式、大小或内容校验未通过，未恢复。",
    "decryption_failed": "历史备份口令不正确或文件损坏，未恢复。",
    "invalid_passphrase": "历史备份口令应为 16–1024 个字符，不能含换行或空字符。",
    "capacity_exceeded": "历史记录超出受控大小、行数或文件数量限制，未发布备份或恢复。",
    "output_exists": "目标历史备份或恢复目录已经存在，未覆盖。",
    "preview_required": "请先预览并确认此备份，再恢复只读历史。",
    "archive_changed": "备份在预览后发生变化，请重新预览，未恢复。",
    "insufficient_space": "磁盘空间不足以安全暂存和核验历史，请释放空间后重试。",
    "nothing_to_backup": "此工作区还没有可备份的会话、用量或原生历史。",
    "publication_uncertain": "历史文件可能已发布，但最终状态或持久化核验未完成。请按下面的位置核对；不要删除原件或重复覆盖。工作区原数据与凭据未改动。",
    "backup_failed": "历史备份或恢复未完成，原工作区数据与凭据保持不变。",
}


class DeskRecoveryError(SetupError):
    def __init__(self, reason):
        self.reason = reason if reason in MESSAGES else "backup_failed"
        super().__init__(MESSAGES[self.reason])


def _publication_error(destination):
    error = DeskRecoveryError("publication_uncertain")
    error.published_path = str(destination)
    error.args = (str(error) + "\n位置：" + str(destination),)
    return error


def _canonical(value):
    return crypto._canonical(value)


def _password(value):
    try:
        crypto._password(value)
    except crypto.AuditRecoveryError:
        raise DeskRecoveryError("invalid_passphrase") from None


def _signature(info):
    return crypto._signature(info)


def _directory(value, *, missing=False, private=True):
    folder = path(value)
    try:
        info = folder.lstat()
    except FileNotFoundError:
        if missing:
            return None
        raise DeskRecoveryError("invalid_state") from None
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & (0o077 if private else 0o022):
        raise DeskRecoveryError("invalid_state")
    return folder


@contextlib.contextmanager
def _dirfd(folder, *, private=True):
    folder = _directory(folder, private=private)
    before = folder.lstat()
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        after = os.fstat(fd)
        if (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
            raise DeskRecoveryError("invalid_state")
        yield fd
        now = _directory(folder, private=private).lstat()
        if (before.st_dev, before.st_ino) != (now.st_dev, now.st_ino):
            raise DeskRecoveryError("invalid_state")
    finally:
        os.close(fd)


def _file_info(filename, maximum=MAX_TOTAL):
    filename = path(filename)
    info = filename.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077
            or info.st_nlink != 1 or not 0 <= info.st_size <= maximum):
        raise DeskRecoveryError("invalid_state")
    return info


def _ensure_space(folder, required):
    try:
        free = shutil.disk_usage(folder).free
    except OSError:
        raise DeskRecoveryError("insufficient_space") from None
    if free < required + RESERVE:
        raise DeskRecoveryError("insufficient_space")


def _stopped(state):
    try:
        value = managed_services.status(state, "desk")
    except (SetupError, OSError, ValueError, TypeError):
        raise DeskRecoveryError("service_unknown") from None
    if value.get("status") == "not_installed":
        return
    if value.get("active") is True or value.get("process_id", 0) > 0:
        raise DeskRecoveryError("service_running")
    if (value.get("status") not in {"stopped", "disabled"} or value.get("runtime_verified") is not True
            or value.get("active") is not False or value.get("process_id") != 0):
        raise DeskRecoveryError("service_unknown")


def _instance(state_dir):
    if platform.system() not in {"Linux", "Darwin"} or os.geteuid() == 0:
        raise DeskRecoveryError("invalid_state")
    state = path(state_dir)
    if _directory(state, missing=True) is None or _directory(state / "instance", missing=True) is None:
        raise DeskRecoveryError("not_prepared")
    instance = state / "instance"
    if not (instance / "instance.json").exists():
        raise DeskRecoveryError("not_prepared")
    record = json_object(read_private(instance / "instance.json"))
    if (record.get("format") != cc_desk.FORMAT or record.get("commit") != cc_desk.COMMIT
            or type(record.get("schema")) is not int or record["schema"] != 1):
        raise DeskRecoveryError("invalid_state")
    cc_desk._verify(instance, record)
    if desk_isolation.check_instance(instance).get("status") != "bound":
        raise DeskRecoveryError("unbound")
    cc_desk._managed_start_guard(instance, state)
    connection = cc_desk._connection(json_object(read_private(instance / "secrets/audit.json")))
    if any(connection[key] != record.get(key) for key in ("customer_id", "binding_id")):
        raise DeskRecoveryError("invalid_state")
    customer, origin = desk_isolation._scope(connection["customer_id"], connection["audit_url"])
    return state, instance, {"customer_id": customer, "binding_id": connection["binding_id"], "audit_origin_sha256": origin}


def _probe_lock(folder):
    filename = path(folder / ".installer.lock")
    if not filename.exists():
        return
    before = _file_info(filename, 1024)
    fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        if _signature(os.fstat(fd)) != _signature(before):
            raise DeskRecoveryError("invalid_state")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise DeskRecoveryError("operation_busy") from None
    finally:
        os.close(fd)


def preflight(state_dir, *, require_stopped=True, require_fresh=False):
    """Read-only prerequisite check, before optional crypto-runtime downloads.

    It does not reserve a later operation. Core operations repeat the check
    under the service/instance locks. No missing OS customer binding is adopted.
    """
    try:
        if type(require_stopped) is not bool or type(require_fresh) is not bool:
            raise DeskRecoveryError("invalid_state")
        state, instance, scope = _instance(state_dir)
        if require_stopped:
            _stopped(state)
            _probe_lock(state / "services/desk")
            _probe_lock(instance)
        if require_fresh:
            for name in ("data", "home", "claude-config", "outbox"):
                if any(_directory(instance / name).iterdir()):
                    raise DeskRecoveryError("invalid_state")
        return {"status": "ready", "scope": SCOPE, **scope, "service_started": False, "requests_replayed": False}
    except DeskRecoveryError:
        raise
    except (OSError, ValueError, TypeError, SetupError):
        raise DeskRecoveryError("invalid_state") from None


@contextlib.contextmanager
def _stopped_instance(state_dir):
    preflight(state_dir)
    state = path(state_dir)
    private_dir(state / "services")
    with contextlib.ExitStack() as stack:
        try:
            stack.enter_context(lock(state / "services/desk"))
            stack.enter_context(lock(state / "instance"))
        except SetupError:
            raise DeskRecoveryError("operation_busy") from None
        state, instance, scope = _instance(state)
        _stopped(state)
        stack.enter_context(_dirfd(state))
        stack.enter_context(_dirfd(instance))
        yield state, instance, scope


def _private_parents(root, relative):
    folder = root
    for component in PurePosixPath(relative).parts:
        folder = private_dir(folder / component)
    return folder


def _copy_checked(source, destination, maximum, *, private_parent=True):
    """Copy one stable private inode; never follow a symlink or hard link."""
    source = path(source)
    before = _file_info(source, maximum)
    with _dirfd(source.parent, private=private_parent) as parent:
        fd = os.open(source.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        digest, size = hashlib.sha256(), 0
        with os.fdopen(fd, "rb") as incoming:
            if _signature(os.fstat(incoming.fileno())) != _signature(before):
                raise DeskRecoveryError("invalid_state")
            target = os.open(destination, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(target, "wb") as outgoing:
                while value := incoming.read(CHUNK):
                    size += len(value)
                    if size > before.st_size:
                        raise DeskRecoveryError("invalid_state")
                    outgoing.write(value)
                    digest.update(value)
                outgoing.flush()
                os.fsync(outgoing.fileno())
                if _signature(os.fstat(incoming.fileno())) != _signature(before) or size != before.st_size:
                    raise DeskRecoveryError("invalid_state")
        if _signature(os.stat(source.name, dir_fd=parent, follow_symlinks=False)) != _signature(before):
            raise DeskRecoveryError("invalid_state")
    return {"size": size, "sha256": digest.hexdigest()}, _signature(before)


def _string(value, maximum, *, nullable=False, nonempty=False):
    if nullable and value is None:
        return value
    if not isinstance(value, str) or len(value) > maximum or nonempty and not value:
        raise DeskRecoveryError("invalid_archive")
    return value


def _jsonl_object(raw):
    # json.loads(bytes) auto-detects UTF-16/32; every exported/history viewer
    # member uses strict UTF-8 instead, for the same semantics in all stages.
    try:
        text = raw.decode("utf-8")
    except UnicodeError:
        raise DeskRecoveryError("invalid_archive") from None
    return json_object(text)


def _id(value, *, nullable=False):
    if nullable and value is None:
        return None
    if not isinstance(value, str) or not cc_desk.NAME.fullmatch(value):
        raise DeskRecoveryError("invalid_archive")
    return value


def _session(row):
    if not isinstance(row, dict) or set(row) != SESSION_FIELDS or row.get("read_only") is not True or row.get("active_run") is not None:
        raise DeskRecoveryError("invalid_archive")
    _id(row["session_id"])
    for field, maximum in (("title", 120), ("project_path", 2048), ("created_at", 128), ("updated_at", 128)):
        _string(row[field], maximum, nonempty=True)
    _string(row["model"], 200, nullable=True)
    _string(row["device_name"], 120, nullable=True)
    return row


def _event(row, sessions):
    if not isinstance(row, dict) or set(row) != {"session_id", "sequence", "run_id", "event"}:
        raise DeskRecoveryError("invalid_archive")
    _id(row["session_id"]); _id(row["run_id"])
    event = row["event"]
    if (row["session_id"] not in sessions or type(row["sequence"]) is not int or not 1 <= row["sequence"] < 2**53
            or not isinstance(event, dict) or set(event) != {"sessionId", "sequence", "runId", "createdAt", "payload"}
            or event["sessionId"] != row["session_id"] or event["runId"] != row["run_id"]
            or type(event["sequence"]) is not int or event["sequence"] != row["sequence"]
            or not isinstance(event["payload"], dict)):
        raise DeskRecoveryError("invalid_archive")
    _string(event["createdAt"], 128, nonempty=True)
    _string(event["payload"].get("type"), 128, nonempty=True)
    return row


def _usage(row):
    if not isinstance(row, dict) or set(row) != set(USAGE_FIELDS):
        raise DeskRecoveryError("invalid_archive")
    for field in ("id", "at", "input_tokens", "output_tokens", "cache_read_tokens", "cache_creation_tokens", "duration_ms", "ttft_ms"):
        value = row[field]
        if field == "ttft_ms" and value is None:
            continue
        if type(value) is not int or not 0 <= value < 2**63 or field == "id" and value == 0:
            raise DeskRecoveryError("invalid_archive")
    if type(row["cost_usd"]) not in {int, float} or not math.isfinite(row["cost_usd"]) or not 0 <= row["cost_usd"] < 2**53:
        raise DeskRecoveryError("invalid_archive")
    _id(row["session_id"], nullable=True)
    _string(row["model"], 200, nonempty=True)
    for name in ("source", "request_id", "prompt_id"):
        _string(row[name], 512, nullable=True)
    return row


class _Export:
    def __init__(self, stage):
        self.stage = stage
        self.total = 0
        self.entries = []
        self.counts = {"sessions": 0, "events": 0, "usage": 0, "native_files": 0}
        self.native_rows = 0

    def rows(self, name, rows, count, limit):
        target = self.stage / name
        private_dir(target.parent)
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        digest, size = hashlib.sha256(), 0
        with os.fdopen(fd, "wb") as stream:
            for row in rows:
                raw = _canonical(row) + b"\n"
                size += len(raw); self.total += len(raw); self.counts[count] += 1
                if len(raw) > MAX_ROW or self.total > MAX_TOTAL or self.counts[count] > limit:
                    raise DeskRecoveryError("capacity_exceeded")
                stream.write(raw); digest.update(raw)
            stream.flush(); os.fsync(stream.fileno())
        self.entries.append({"path": name, "size": size, "sha256": digest.hexdigest()})


def _table(connection, name, columns, *, optional=False):
    table = connection.execute("SELECT type, sql FROM sqlite_master WHERE name=?", (name,)).fetchone()
    if table is None and optional:
        return False
    if (table is None or table[0] != "table" or not isinstance(table[1], str)
            or not re.match(r"\s*CREATE\s+TABLE\b", table[1], flags=re.I)):
        raise DeskRecoveryError("invalid_state")
    details = connection.execute('PRAGMA table_xinfo("' + name + '")').fetchall()
    if not set(columns) <= {row[1] for row in details} or any(row[6] != 0 for row in details):
        raise DeskRecoveryError("invalid_state")
    return True


def _snapshot_database(instance, stage, export):
    data = _directory(instance / "data")
    database = data / "sessions.sqlite"
    if not database.exists():
        # Legacy JSON files are not guessed at or silently omitted.
        if any(item.name.endswith((".json", ".sqlite-wal", ".sqlite-journal")) for item in data.iterdir()):
            raise DeskRecoveryError("invalid_state")
        for name, count in zip(BASE_FILES, ("sessions", "events", "usage")):
            export.rows(name, (), count, 0)
        return
    snapshot = private_dir(stage / "database-snapshot")
    names = ("sessions.sqlite", "sessions.sqlite-wal", "sessions.sqlite-journal")
    captured, total = {}, 0
    for name in names:
        file = data / name
        if file.exists():
            info = _file_info(file, MAX_DATABASE)
            total += info.st_size
            if total > MAX_DATABASE:
                raise DeskRecoveryError("capacity_exceeded")
            captured[name] = _signature(info)
    _ensure_space(stage, total + MAX_TOTAL * 2)
    for name in captured:
        _copy_checked(data / name, snapshot / name, MAX_DATABASE)
    for name in names:
        file = data / name
        if (file.exists() != (name in captured)
                or name in captured and _signature(_file_info(file, MAX_DATABASE)) != captured[name]):
            raise DeskRecoveryError("invalid_state")
    connection = sqlite3.connect(snapshot / "sessions.sqlite", timeout=2, isolation_level=None)
    try:
        # The original database is never connected to SQLite. Hot WAL/journal
        # recovery is confined to this disposable, owner-only snapshot.
        connection.execute("PRAGMA trusted_schema=OFF")
        connection.execute("PRAGMA query_only=ON")
        connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, MAX_ROW)
        deadline = time.monotonic() + 30
        connection.set_progress_handler(lambda: int(time.monotonic() > deadline), 10000)
        if connection.execute("PRAGMA quick_check").fetchone() != ("ok",):
            raise DeskRecoveryError("invalid_state")
        _table(connection, "sessions", {"id", "metadata", "create_request_id"})
        _table(connection, "events", {"session_id", "sequence", "run_id", "data"})
        has_usage = _table(connection, "api_requests", USAGE_FIELDS, optional=True)
        sessions = set()

        def session_rows():
            for identifier, raw in connection.execute("SELECT id, metadata FROM sessions ORDER BY id"):
                metadata = json_object(raw)
                if metadata.get("id") != identifier:
                    raise DeskRecoveryError("invalid_state")
                device = metadata.get("device") or {}
                if not isinstance(device, dict):
                    raise DeskRecoveryError("invalid_state")
                row = _session({"session_id": identifier, "title": metadata.get("title"),
                                "project_path": metadata.get("projectPath"), "created_at": metadata.get("createdAt"),
                                "updated_at": metadata.get("updatedAt"), "model": metadata.get("model"),
                                "device_name": device.get("name"), "read_only": True, "active_run": None})
                sessions.add(identifier)
                yield row

        def event_rows():
            for sid, sequence, run, raw in connection.execute("SELECT session_id, sequence, run_id, data FROM events ORDER BY session_id, sequence"):
                yield _event({"session_id": sid, "sequence": sequence, "run_id": run, "event": json_object(raw)}, sessions)

        def usage_rows():
            if has_usage:
                for row in connection.execute("SELECT " + ",".join(USAGE_FIELDS) + " FROM api_requests ORDER BY id"):
                    yield _usage(dict(zip(USAGE_FIELDS, row)))

        export.rows(BASE_FILES[0], session_rows(), "sessions", MAX_SESSIONS)
        export.rows(BASE_FILES[1], event_rows(), "events", MAX_EVENTS)
        export.rows(BASE_FILES[2], usage_rows(), "usage", MAX_USAGE)
    finally:
        connection.close()
        shutil.rmtree(snapshot)


def _native_name(name):
    if not isinstance(name, str) or not name.startswith("native/") or not name.endswith(".jsonl"):
        return False
    relative = PurePosixPath(name)
    return (str(relative) == name and len(name) <= 2048 and not relative.is_absolute()
            and 2 <= len(relative.parts) <= 18 and all(part not in {".", "..", ""} and len(part.encode("utf-8")) <= 255
                                                     and "\\" not in part and not any(ord(c) < 32 or ord(c) == 127 for c in part)
                                                     for part in relative.parts))


class _NativeValidator:
    """A .jsonl suffix alone must never admit SQLite pages or arbitrary bytes."""
    def __init__(self, maximum=MAX_NATIVE_ROWS):
        self.pending = b""
        self.rows = 0
        self.maximum = maximum

    def row(self, raw):
        if len(raw) + 1 > MAX_ROW:
            raise DeskRecoveryError("capacity_exceeded")
        if not raw.strip():
            return
        value = _jsonl_object(raw)
        _string(value.get("type"), 128, nonempty=True)
        self.rows += 1
        if self.rows > self.maximum:
            raise DeskRecoveryError("capacity_exceeded")

    def feed(self, chunk):
        self.pending += chunk
        while b"\n" in self.pending:
            line, self.pending = self.pending.split(b"\n", 1)
            self.row(line)
        if len(self.pending) > MAX_ROW:
            raise DeskRecoveryError("capacity_exceeded")

    def finish(self):
        if self.pending:
            self.row(self.pending)
        self.pending = b""
        return self.rows


def _validate_native_file(file, maximum):
    validator = _NativeValidator(maximum)
    with open(file, "rb") as source:
        while chunk := source.read(CHUNK):
            validator.feed(chunk)
    return validator.finish()


def _native_files(instance, stage, export):
    config = _directory(instance / "claude-config")
    # Some official CLI versions make intermediate project directories 0755.
    # The enclosing claude-config is pinned 0700. Below that boundary accept
    # owned, non-group/world-writable directories, never a shared writer.
    root = _directory(config / "projects", missing=True, private=False)
    if root is None:
        return
    visited = 0

    def walk(folder, parts=()):
        nonlocal visited
        before = folder.lstat()
        with _dirfd(folder, private=False) as fd:
            for name in sorted(os.listdir(fd)):
                visited += 1
                if visited > 10000 or len(parts) > 16:
                    raise DeskRecoveryError("capacity_exceeded")
                info = os.stat(name, dir_fd=fd, follow_symlinks=False)
                child = folder / name
                if stat.S_ISLNK(info.st_mode):
                    raise DeskRecoveryError("invalid_state")
                if stat.S_ISDIR(info.st_mode):
                    _directory(child, private=False)
                    walk(child, (*parts, name))
                elif name.endswith(".jsonl"):
                    relative = "native/" + "/".join((*parts, name))
                    if not _native_name(relative):
                        raise DeskRecoveryError("invalid_state")
                    size = _file_info(child, MAX_NATIVE_FILE).st_size
                    if export.counts["native_files"] >= MAX_NATIVE_FILES or export.total + size > MAX_TOTAL:
                        raise DeskRecoveryError("capacity_exceeded")
                    target = stage / relative
                    _private_parents(stage, str(PurePosixPath(relative).parent))
                    entry, _ = _copy_checked(child, target, MAX_NATIVE_FILE, private_parent=False)
                    export.native_rows += _validate_native_file(target, MAX_NATIVE_ROWS - export.native_rows)
                    export.entries.append({"path": relative, **entry})
                    export.counts["native_files"] += 1
                    export.total += size
            after = os.fstat(fd)
            if _signature(before) != _signature(after):
                raise DeskRecoveryError("invalid_state")
    walk(root)


def _write_encrypted(output, passphrase, manifest, stage):
    Cipher, algorithms, modes, _ = crypto._crypto()
    salt, nonce = os.urandom(16), os.urandom(12)
    header = {"schema": 1, "format": FORMAT, "cipher": "AES-256-GCM", "compression": "gzip",
              "kdf": {"name": "scrypt", "n": crypto.SCRYPT_N, "r": crypto.SCRYPT_R, "p": crypto.SCRYPT_P,
                      "salt": base64.b64encode(salt).decode()}, "nonce": base64.b64encode(nonce).decode()}
    raw = _canonical(header)
    aad = MAGIC + struct.pack(">I", len(raw)) + raw
    cipher = Cipher(algorithms.AES(crypto._derive(passphrase, salt)), modes.GCM(nonce)).encryptor()
    cipher.authenticate_additional_data(aad)
    fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(aad)
        with gzip.GzipFile(fileobj=crypto._EncryptWriter(stream, cipher), mode="wb", filename="", mtime=0) as zipped:
            payload = _canonical(manifest)
            if len(payload) > MAX_MANIFEST:
                raise DeskRecoveryError("capacity_exceeded")
            zipped.write(PLAIN_MAGIC + struct.pack(">I", len(payload)) + payload)
            for entry in manifest["entries"]:
                source = stage / entry["path"]
                before = _file_info(source)
                fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                digest, size = hashlib.sha256(), 0
                with os.fdopen(fd, "rb") as incoming:
                    if _signature(os.fstat(incoming.fileno())) != _signature(before):
                        raise DeskRecoveryError("invalid_state")
                    while chunk := incoming.read(CHUNK):
                        size += len(chunk)
                        if size > entry["size"]:
                            raise DeskRecoveryError("invalid_state")
                        zipped.write(chunk); digest.update(chunk)
                    if (size != entry["size"] or digest.hexdigest() != entry["sha256"]
                            or _signature(os.fstat(incoming.fileno())) != _signature(before)):
                        raise DeskRecoveryError("invalid_state")
        stream.write(cipher.finalize()); stream.write(cipher.tag)
        stream.flush(); os.fsync(stream.fileno())


def _public(manifest, archive):
    return {"format": FORMAT, "scope": SCOPE, "created_at": manifest["created_at"],
            "customer_id": manifest["customer_id"], "binding_id": manifest["binding_id"],
            "audit_origin_sha256": manifest["audit_origin_sha256"], "counts": manifest["counts"],
            "total_bytes": sum(entry["size"] for entry in manifest["entries"]),
            "files": len(manifest["entries"]), "excluded": EXCLUDED, "archive": archive,
            "service_started": False, "requests_replayed": False, "credentials_restored": False,
            "live_data_modified": False, "native_resume_supported": False}


def create_backup(state_dir, output_file, passphrase):
    _password(passphrase)
    published = False
    try:
        output = path(output_file)
        _directory(output.parent)
        if output.exists():
            raise DeskRecoveryError("output_exists")
        with _stopped_instance(state_dir) as (state, instance, scope), _dirfd(output.parent) as parent:
            _ensure_space(state, MAX_TOTAL * 2)
            _ensure_space(output.parent, MAX_ENCRYPTED)
            with tempfile.TemporaryDirectory(prefix=".desk-history-", dir=state) as temporary:
                stage = Path(temporary)
                export = _Export(stage)
                _snapshot_database(instance, stage, export)
                _native_files(instance, stage, export)
                if not any(export.counts.values()):
                    raise DeskRecoveryError("nothing_to_backup")
                manifest = {"schema": 1, "format": FORMAT, "scope": SCOPE, "created_at": int(time.time()),
                            **scope, "upstream_commit": cc_desk.COMMIT, "counts": export.counts,
                            "entries": export.entries, "excluded": EXCLUDED}
                # Use a temporary file on the destination filesystem so an
                # exclusive hard-link publication cannot fall back to overwrite.
                with tempfile.TemporaryDirectory(prefix=".desk-history-output-", dir=output.parent) as work:
                    candidate = Path(work) / "encrypted"
                    _write_encrypted(candidate, passphrase, manifest, stage)
                    preview = inspect_backup(candidate, passphrase)
                    published = True  # An I/O error may occur after the link took effect.
                    try:
                        os.link(candidate, output.name, dst_dir_fd=parent, follow_symlinks=False)
                    except FileExistsError:
                        published = False
                        raise DeskRecoveryError("output_exists") from None
                    candidate.unlink()
                    os.fsync(parent)
                info = _file_info(output, MAX_ENCRYPTED)
                preview["archive"]["identity"] = list(_signature(info))
                return {**preview, "status": "backed_up", "backup_file": str(output)}
    except DeskRecoveryError:
        if published:
            raise _publication_error(output) from None
        raise
    except crypto.AuditRecoveryError as exc:
        if published:
            raise _publication_error(output) from None
        raise DeskRecoveryError("invalid_passphrase" if exc.reason == "invalid_passphrase" else "backup_failed") from None
    except (OSError, ValueError, TypeError, sqlite3.Error, SetupError, zlib.error):
        if published:
            raise _publication_error(output) from None
        raise DeskRecoveryError("backup_failed") from None


def _exact(stream, size):
    value = stream.read(size)
    if len(value) != size:
        raise DeskRecoveryError("invalid_archive")
    return value


def _header(stream, size, passphrase):
    if _exact(stream, len(MAGIC)) != MAGIC:
        raise DeskRecoveryError("invalid_archive")
    length_bytes = _exact(stream, 4)
    length = struct.unpack(">I", length_bytes)[0]
    if not 1 <= length <= 2048:
        raise DeskRecoveryError("invalid_archive")
    raw = _exact(stream, length)
    value = json_object(raw)
    if (set(value) != {"schema", "format", "cipher", "compression", "kdf", "nonce"}
            or type(value["schema"]) is not int or value["schema"] != 1 or value["format"] != FORMAT
            or value["cipher"] != "AES-256-GCM" or value["compression"] != "gzip"):
        raise DeskRecoveryError("invalid_archive")
    kdf = value["kdf"]
    if (not isinstance(kdf, dict) or set(kdf) != {"name", "n", "r", "p", "salt"} or kdf["name"] != "scrypt"
            or any(type(kdf[key]) is not int or kdf[key] != expected
                   for key, expected in (("n", crypto.SCRYPT_N), ("r", crypto.SCRYPT_R), ("p", crypto.SCRYPT_P)))):
        raise DeskRecoveryError("invalid_archive")
    try:
        salt = base64.b64decode(kdf["salt"], validate=True)
        nonce = base64.b64decode(value["nonce"], validate=True)
        if len(salt) != 16 or len(nonce) != 12:
            raise ValueError()
    except (ValueError, TypeError):
        raise DeskRecoveryError("invalid_archive") from None
    offset = len(MAGIC) + 4 + length
    if size - offset - 16 <= 0:
        raise DeskRecoveryError("invalid_archive")
    stream.seek(size - 16)
    tag = _exact(stream, 16)
    return {"offset": offset, "size": size - offset - 16, "tag": tag, "nonce": nonce,
            "key": crypto._derive(passphrase, salt), "aad": MAGIC + length_bytes + raw}


def _expected(value):
    if (not isinstance(value, dict) or set(value) != {"size", "sha256", "identity"}
            or type(value["size"]) is not int or not 0 < value["size"] <= MAX_ENCRYPTED
            or not isinstance(value["sha256"], str) or not HEX.fullmatch(value["sha256"])
            or not isinstance(value["identity"], list) or len(value["identity"]) != 8
            or any(type(n) is not int or n < 0 for n in value["identity"])
            or value["identity"][1] == 0 or value["identity"][4] != 1 or value["identity"][5] != value["size"]):
        raise DeskRecoveryError("archive_changed")
    return value


@contextlib.contextmanager
def _verified_archive(filename, passphrase, expected=None):
    filename = path(filename)
    if expected is not None:
        _expected(expected)
    before = _file_info(filename, MAX_ENCRYPTED)
    identity = _signature(before)
    with _dirfd(filename.parent):
        fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as source:
            if _signature(os.fstat(source.fileno())) != identity:
                raise DeskRecoveryError("archive_changed")
            if expected is not None and (expected["identity"] != list(identity) or expected["size"] != before.st_size):
                raise DeskRecoveryError("archive_changed")
            digest, size = hashlib.sha256(), 0
            while chunk := source.read(CHUNK):
                size += len(chunk)
                if size > before.st_size:
                    raise DeskRecoveryError("archive_changed")
                digest.update(chunk)
            archive = {"size": size, "sha256": digest.hexdigest(), "identity": list(identity)}
            if size != before.st_size or _signature(os.fstat(source.fileno())) != identity:
                raise DeskRecoveryError("archive_changed")
            if expected is not None and archive != expected:
                raise DeskRecoveryError("archive_changed")
            source.seek(0)
            header = _header(source, size, passphrase)
            reader = crypto._reader(source, header)
            while reader.read(CHUNK):
                pass
            if _signature(os.fstat(source.fileno())) != identity:
                raise DeskRecoveryError("archive_changed")
            yield source, header, archive
            if (_signature(os.fstat(source.fileno())) != identity
                    or _signature(_file_info(filename, MAX_ENCRYPTED)) != identity):
                raise DeskRecoveryError("archive_changed")


def _manifest(stream):
    if _exact(stream, len(PLAIN_MAGIC)) != PLAIN_MAGIC:
        raise DeskRecoveryError("invalid_archive")
    size = struct.unpack(">I", _exact(stream, 4))[0]
    if not 1 <= size <= MAX_MANIFEST:
        raise DeskRecoveryError("invalid_archive")
    value = json_object(_exact(stream, size))
    fields = {"schema", "format", "scope", "created_at", "customer_id", "binding_id", "audit_origin_sha256",
              "upstream_commit", "counts", "entries", "excluded"}
    if (set(value) != fields or type(value["schema"]) is not int or value["schema"] != 1
            or value["format"] != FORMAT or value["scope"] != SCOPE or value["upstream_commit"] != cc_desk.COMMIT
            or type(value["created_at"]) is not int or not 0 <= value["created_at"] < 2**53
            or value["excluded"] != EXCLUDED or not isinstance(value["audit_origin_sha256"], str)
            or not HEX.fullmatch(value["audit_origin_sha256"])):
        raise DeskRecoveryError("invalid_archive")
    _id(value["customer_id"]); _id(value["binding_id"])
    counts = value["counts"]
    if not isinstance(counts, dict) or set(counts) != {"sessions", "events", "usage", "native_files"}:
        raise DeskRecoveryError("invalid_archive")
    for key, maximum in (("sessions", MAX_SESSIONS), ("events", MAX_EVENTS), ("usage", MAX_USAGE), ("native_files", MAX_NATIVE_FILES)):
        if type(counts[key]) is not int or not 0 <= counts[key] <= maximum:
            raise DeskRecoveryError("capacity_exceeded")
    entries = value["entries"]
    if not isinstance(entries, list) or len(entries) != 3 + counts["native_files"]:
        raise DeskRecoveryError("invalid_archive")
    seen, total = set(), 0
    for index, entry in enumerate(entries):
        if not isinstance(entry, dict) or set(entry) != {"path", "size", "sha256"}:
            raise DeskRecoveryError("invalid_archive")
        name, size = entry["path"], entry["size"]
        if (not isinstance(name, str) or name in seen or (name != BASE_FILES[index] if index < 3 else not _native_name(name))
                or type(size) is not int or not 0 <= size <= (MAX_TOTAL if index < 3 else MAX_NATIVE_FILE)
                or not isinstance(entry["sha256"], str) or not HEX.fullmatch(entry["sha256"])):
            raise DeskRecoveryError("invalid_archive")
        if any(name.startswith(other + "/") or other.startswith(name + "/") for other in seen):
            raise DeskRecoveryError("invalid_archive")
        seen.add(name); total += size
    if total > MAX_TOTAL:
        raise DeskRecoveryError("capacity_exceeded")
    return value


def _members(stream, manifest, stage=None):
    sessions, previous_session, previous_event, previous_usage = set(), "", ("", 0), -1
    native_rows = 0
    counts = {"sessions": 0, "events": 0, "usage": 0, "native_files": 0}
    for entry in manifest["entries"]:
        name, remaining = entry["path"], entry["size"]
        digest, pending = hashlib.sha256(), b""
        native = _NativeValidator(MAX_NATIVE_ROWS - native_rows) if name.startswith("native/") else None
        handle = None
        if stage is not None:
            target = stage / name
            _private_parents(stage, str(PurePosixPath(name).parent))
            handle = os.fdopen(os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600), "wb")
        try:
            while remaining:
                chunk = _exact(stream, min(CHUNK, remaining))
                remaining -= len(chunk); digest.update(chunk)
                if handle is not None:
                    handle.write(chunk)
                if native is not None:
                    native.feed(chunk)
                    continue
                pending += chunk
                while b"\n" in pending:
                    line, pending = pending.split(b"\n", 1)
                    if len(line) + 1 > MAX_ROW:
                        raise DeskRecoveryError("capacity_exceeded")
                    row = _jsonl_object(line)
                    if name == BASE_FILES[0]:
                        _session(row)
                        if row["session_id"] <= previous_session:
                            raise DeskRecoveryError("invalid_archive")
                        previous_session = row["session_id"]; sessions.add(previous_session)
                        counts["sessions"] += 1
                    elif name == BASE_FILES[1]:
                        _event(row, sessions)
                        position = (row["session_id"], row["sequence"])
                        if position <= previous_event:
                            raise DeskRecoveryError("invalid_archive")
                        previous_event = position; counts["events"] += 1
                    else:
                        _usage(row)
                        if row["id"] <= previous_usage:
                            raise DeskRecoveryError("invalid_archive")
                        previous_usage = row["id"]; counts["usage"] += 1
                    if any(counts[key] > manifest["counts"][key] for key in counts):
                        raise DeskRecoveryError("invalid_archive")
                if len(pending) > MAX_ROW:
                    raise DeskRecoveryError("capacity_exceeded")
            if pending or digest.hexdigest() != entry["sha256"]:
                raise DeskRecoveryError("invalid_archive")
            if native is not None:
                native_rows += native.finish()
                counts["native_files"] += 1
            if handle is not None:
                handle.flush(); os.fsync(handle.fileno())
        finally:
            if handle is not None:
                handle.close()
    if counts != manifest["counts"] or stream.read(1):
        raise DeskRecoveryError("invalid_archive")


def inspect_backup(backup_file, passphrase):
    """Authenticate and validate every byte/row for preview without extraction."""
    _password(passphrase)
    try:
        with _verified_archive(backup_file, passphrase) as (source, header, archive):
            reader = crypto._reader(source, header)
            with gzip.GzipFile(fileobj=reader, mode="rb") as zipped:
                manifest = _manifest(zipped)
                _members(zipped, manifest)
            while reader.read(CHUNK):
                pass
            return _public(manifest, archive)
    except DeskRecoveryError:
        raise
    except crypto.AuditRecoveryError as exc:
        raise DeskRecoveryError("decryption_failed" if exc.reason == "decryption_failed" else "invalid_archive") from None
    except (OSError, ValueError, TypeError, SetupError, zlib.error, EOFError):
        raise DeskRecoveryError("invalid_archive") from None


def _publish_directory(parent_fd, source, destination):
    """Atomic exclusive publication on Linux and macOS; no unsafe fallback."""
    library = ctypes.CDLL(None, use_errno=True)
    system = platform.system()
    rename = getattr(library, "renameatx_np" if system == "Darwin" else "renameat2", None)
    flag = 0x00000004 if system == "Darwin" else 1
    if system not in {"Linux", "Darwin"}:
        raise DeskRecoveryError("backup_failed")
    if rename is None:
        raise DeskRecoveryError("backup_failed")
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    if rename(parent_fd, os.fsencode(source), parent_fd, os.fsencode(destination), flag) != 0:
        error = ctypes.get_errno()
        if error == errno.EEXIST:
            raise DeskRecoveryError("output_exists")
        raise OSError(error, "private history publication failed")


def _sync_tree(root):
    for folder, directories, files in os.walk(root, topdown=False, followlinks=False):
        with _dirfd(folder) as fd:
            os.fsync(fd)


def restore_backup(state_dir, backup_file, passphrase, *, expected_archive=None):
    """Publish a separate inert archive in a stopped, already bound instance.

    The destination's existing API/ingest/workspace credentials and live data
    are never replaced. Source credentials are not in the archive, so this
    does not remotely revoke or alter the original installation's credentials.
    """
    _password(passphrase)
    if expected_archive is None:
        raise DeskRecoveryError("preview_required")
    expected_archive = _expected(expected_archive)
    temporary = None
    published = False
    try:
        with _stopped_instance(state_dir) as (state, instance, scope):
            with _verified_archive(backup_file, passphrase, expected_archive) as (source, header, archive):
                reader = crypto._reader(source, header)
                with gzip.GzipFile(fileobj=reader, mode="rb") as zipped:
                    manifest = _manifest(zipped)
                    if any(scope[key] != manifest[key] for key in ("customer_id", "audit_origin_sha256")):
                        raise DeskRecoveryError("scope_mismatch")
                    total = sum(entry["size"] for entry in manifest["entries"])
                    _ensure_space(instance, total * 8 + 8 * 1024 * 1024)
                    root = private_dir(instance / "history-restores")
                    destination = root / archive["sha256"]
                    if destination.exists():
                        raise DeskRecoveryError("output_exists")
                    with _dirfd(root) as parent:
                        temporary = Path(tempfile.mkdtemp(prefix=".restore-", dir=root))
                        _members(zipped, manifest, temporary)
                        while reader.read(CHUNK):
                            pass
                        from provisioning.desk_history_viewer import create_viewer
                        viewer = create_viewer(temporary, manifest)
                        result = {**_public(manifest, archive), **viewer, "status": "restored_read_only",
                                  "history_dir": str(destination), "index_file": str(destination / "index.html"),
                                  "target_binding_id": scope["binding_id"]}
                        write_json(temporary / "recovery.json", result)
                        _sync_tree(temporary)
                        # Check the same input and scope again before publication;
                        # never substitute a path after preview or rebind a client.
                        if _signature(_file_info(backup_file, MAX_ENCRYPTED)) != tuple(archive["identity"]):
                            raise DeskRecoveryError("archive_changed")
                        if _instance(state)[2] != scope:
                            raise DeskRecoveryError("scope_mismatch")
                        published = True
                        try:
                            _publish_directory(parent, temporary.name, destination.name)
                        except DeskRecoveryError as exc:
                            if exc.reason == "output_exists":
                                published = False
                            raise
                        temporary = None
                        os.fsync(parent)
                        return result
    except DeskRecoveryError:
        if published:
            raise _publication_error(destination) from None
        raise
    except crypto.AuditRecoveryError as exc:
        if published:
            raise _publication_error(destination) from None
        raise DeskRecoveryError("decryption_failed" if exc.reason == "decryption_failed" else "invalid_archive") from None
    except (OSError, ValueError, TypeError, SetupError, zlib.error, EOFError):
        if published:
            raise _publication_error(destination) from None
        raise DeskRecoveryError("backup_failed") from None
    finally:
        if temporary is not None:
            shutil.rmtree(temporary, ignore_errors=True)
