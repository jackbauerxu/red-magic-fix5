"""Passphrase-encrypted Red Magic audit backups and stopped, new-folder restore.

The snapshot contains the encrypted ledger, its key and controlled installation
records. Programs, runtime environments, projects and upstream credentials are
excluded. Restoring never starts a service or reactivates an old credential.
"""
from __future__ import annotations

import base64
import contextlib
import gzip
import hashlib
import io
import json
import math
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import struct
import tempfile
import time
import uuid
import zlib

from provisioning.common import SetupError, json_object, lock, path, private_dir, read_private, write_json
from provisioning.message_audit import AuditStore, AuditError, FORMAT as STORE_FORMAT


FORMAT = "red-magic-audit-backup-v1"
MAGIC = b"RED-MAGIC-AUDIT-BACKUP-1\n"
PLAIN_MAGIC = b"RED-MAGIC-AUDIT-INVENTORY-1\n"
MAX_DATABASE = 512 * 1024 * 1024
MAX_TOTAL = MAX_DATABASE + 8 * 1024 * 1024
MAX_ENCRYPTED = MAX_TOTAL + 2 * 1024 * 1024
MAX_MANIFEST = 1024 * 1024
MAX_FILES = 512
CHUNK = 64 * 1024
DISK_RESERVE = 64 * 1024 * 1024
SCRYPT_N, SCRYPT_R, SCRYPT_P = 32768, 8, 1
CUSTOMER_RE = re.compile(r"[a-z][a-z0-9_-]{0,31}\Z")
BASE_FILES = {"installation.json", "admin.connection.json", "data/owner.json", "data/encryption.key", "data/audit.sqlite3"}
EXCLUDED = ["runtime environment and toolkit programs", "desktop workspaces and projects", "upstream API or subscription credentials",
            "live locks, WAL and shared-memory files", "prior backups, logs and recovered historical exports"]
SCOPE_COUNTS = frozenset({"legacy_events", "transcript_entries", "transcript_runs", "complete_runs",
                         "open_runs", "incomplete_runs", "review_jobs", "reviewed_runs",
                         "pending_reviews", "blocked_reviews", "payload_bytes"})
MESSAGES = {
    "invalid_passphrase": "Red Magic 备份口令应为 16–1024 个字符，不能含换行或空字符。",
    "invalid_state": "Red Magic 记录中心不完整或文件权限不正确，未创建备份。",
    "invalid_archive": "Red Magic 备份清单、大小或内容校验不通过，未恢复。",
    "decryption_failed": "Red Magic 备份口令不正确或文件已损坏，未恢复。",
    "capacity_exceeded": "Red Magic 备份超出受控大小或文件数量限制。",
    "unsafe_destination": "Red Magic 恢复只写入新的空私有目录；已有数据未改动。",
    "output_exists": "Red Magic 备份文件已存在，未覆盖。",
    "backup_busy": "记录中心正在安装或维护，请完成后再备份。",
    "backup_failed": "Red Magic 备份或恢复未完成，原始数据未改动。",
    "insufficient_space": "可用磁盘空间不足，未继续写入备份或恢复副本。请释放空间后重新核验。",
    "space_unavailable": "无法确认目标磁盘的可用空间，未继续写入。请检查磁盘状态后重试。",
    "archive_changed": "这份备份在预览后已变化，请重新预览；未使用新的文件继续恢复。",
    "invalid_operation": "恢复操作编号不正确，未创建恢复副本。",
}


class AuditRecoveryError(SetupError):
    def __init__(self, reason):
        self.reason = reason if reason in MESSAGES else "backup_failed"
        super().__init__(MESSAGES[self.reason])


def _password(value):
    if not isinstance(value, str) or not 16 <= len(value) <= 1024 or any(c in value for c in "\r\n\0"):
        raise AuditRecoveryError("invalid_passphrase")
    try:
        return value.encode("utf-8")
    except UnicodeError:
        raise AuditRecoveryError("invalid_passphrase") from None


def _canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _crypto():
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
        return Cipher, algorithms, modes, Scrypt
    except ImportError:
        raise AuditRecoveryError("backup_failed") from None


def _derive(password, salt):
    _, _, _, Scrypt = _crypto()
    return Scrypt(salt=salt, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P).derive(_password(password))


def _signature(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _file_info(filename, maximum=MAX_TOTAL):
    filename = path(filename)
    info = filename.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077
            or info.st_nlink != 1 or info.st_size > maximum):
        raise AuditRecoveryError("invalid_state")
    return info


def _hash_file(filename, maximum=MAX_TOTAL):
    before = _file_info(filename, maximum)
    digest = hashlib.sha256()
    fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        if _signature(os.fstat(source.fileno())) != _signature(before):
            raise AuditRecoveryError("invalid_state")
        size = 0
        while data := source.read(CHUNK):
            size += len(data)
            if size > maximum:
                raise AuditRecoveryError("capacity_exceeded")
            digest.update(data)
        if size != before.st_size or _signature(os.fstat(source.fileno())) != _signature(before):
            raise AuditRecoveryError("invalid_state")
    return {"size": size, "sha256": digest.hexdigest()}, _signature(before)


def _safe_parent(filename):
    parent = path(filename).parent
    info = parent.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise AuditRecoveryError("unsafe_destination")
    return parent


def _ensure_space(directory, required):
    """Conservatively reserve room before creating a large temporary file."""
    try:
        free = shutil.disk_usage(directory).free
        if type(free) is not int or free < 0:
            raise ValueError()
    except (OSError, ValueError, TypeError, AttributeError):
        raise AuditRecoveryError("space_unavailable") from None
    if free < required + DISK_RESERVE:
        raise AuditRecoveryError("insufficient_space")


def _allowed(name):
    if name in BASE_FILES:
        return True
    parts = name.split("/")
    if len(parts) != 3 or parts[0] != "customers" or not CUSTOMER_RE.fullmatch(parts[1]):
        return False
    return parts[2] in {parts[1] + ".customer.json", parts[1] + ".ingest.json", "pending-export.json"}


def _records(state):
    config = json_object(read_private(state / "installation.json"))
    if (config.get("schema") != 1 or config.get("kind") != "red-magic-audit-installation-v1"
            or config.get("state_dir") != str(state) or type(config.get("port")) is not int
            or not 1024 <= config["port"] <= 65535):
        raise AuditRecoveryError("invalid_state")
    result = {name: state / name for name in BASE_FILES if name != "data/audit.sqlite3"}
    folder = state / "customers"
    if folder.exists():
        private_dir(folder)
        for customer in folder.iterdir():
            if not CUSTOMER_RE.fullmatch(customer.name):
                raise AuditRecoveryError("invalid_state")
            private_dir(customer)
            for entry in customer.iterdir():
                name = entry.relative_to(state).as_posix()
                if not _allowed(name):
                    raise AuditRecoveryError("invalid_state")
                result[name] = entry
    return result


def _snapshot(store, filename):
    deadline = time.monotonic() + 120
    def progress(status, remaining, total):
        if time.monotonic() > deadline or total * page_size > MAX_DATABASE:
            raise AuditRecoveryError("capacity_exceeded")
    with store._guard:
        store._check_files(store.database)
        page_size = store._db.execute("PRAGMA page_size").fetchone()[0]
        count = store._db.execute("PRAGMA page_count").fetchone()[0]
        if count * page_size > MAX_DATABASE:
            raise AuditRecoveryError("capacity_exceeded")
        _ensure_space(Path(filename).parent, count * page_size)
        fd = os.open(filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        os.close(fd)
        target = sqlite3.connect(filename, isolation_level=None)
        try:
            store._db.backup(target, pages=256, progress=progress, sleep=.01)
        finally:
            target.close()
    _file_info(filename, MAX_DATABASE)


def _snapshot_scope(filename):
    """Count the immutable snapshot, never a later live ledger generation."""
    connection = sqlite3.connect(Path(filename).as_uri() + "?mode=ro&immutable=1", uri=True)
    try:
        connection.execute("PRAGMA trusted_schema=OFF")
        connection.enable_load_extension(False)
        row = connection.execute("SELECT value FROM metadata WHERE name='schema'").fetchone()
        if row is None or row[0] not in {"1", "2"}:
            raise AuditRecoveryError("invalid_archive")
        schema = int(row[0])
        scope = {"schema": 1, "ledger_schema": schema, "central_received_only": True,
                 "remote_pending_included": False, "captured_attachment_bytes_included": True,
                 **{name: 0 for name in SCOPE_COUNTS}}
        scope["legacy_events"] = connection.execute("SELECT COUNT(*) FROM events").fetchone()[0]
        if schema == 2:
            scope["transcript_entries"] = connection.execute("SELECT COUNT(*) FROM transcript_entries").fetchone()[0]
            scope["transcript_runs"] = connection.execute("SELECT COUNT(*) FROM transcript_runs").fetchone()[0]
            for status, count in connection.execute("SELECT status,COUNT(*) FROM transcript_runs GROUP BY status"):
                if status not in {"complete", "open", "incomplete"}:
                    raise AuditRecoveryError("invalid_archive")
                scope[{"complete": "complete_runs", "open": "open_runs", "incomplete": "incomplete_runs"}[status]] = count
            scope["payload_bytes"] = connection.execute("SELECT COALESCE(SUM(payload_bytes),0) FROM transcript_runs").fetchone()[0]
            scope["review_jobs"] = connection.execute("SELECT COUNT(*) FROM transcript_review_jobs").fetchone()[0]
            scope["reviewed_runs"] = connection.execute("SELECT COUNT(*) FROM (SELECT customer_id,run_id FROM transcript_review_jobs WHERE status='completed' GROUP BY customer_id,run_id)").fetchone()[0]
            for status, count in connection.execute("SELECT status,COUNT(*) FROM transcript_review_jobs GROUP BY status"):
                if status in {"pending", "in_progress", "retry"}:
                    scope["pending_reviews"] += count
                elif status == "blocked_oversize":
                    scope["blocked_reviews"] += count
                elif status != "completed":
                    raise AuditRecoveryError("invalid_archive")
        return _validated_scope(scope)
    finally:
        connection.close()


def _validated_scope(value):
    required = SCOPE_COUNTS | {"schema", "ledger_schema", "central_received_only",
                               "remote_pending_included", "captured_attachment_bytes_included"}
    if (not isinstance(value, dict) or set(value) != required or type(value["schema"]) is not int
            or value["schema"] != 1 or type(value["ledger_schema"]) is not int or value["ledger_schema"] not in {1, 2}
            or value["central_received_only"] is not True or value["remote_pending_included"] is not False
            or value["captured_attachment_bytes_included"] is not True
            or any(type(value[name]) is not int or not 0 <= value[name] < 2**53 for name in SCOPE_COUNTS)
            or value["transcript_runs"] != value["complete_runs"] + value["open_runs"] + value["incomplete_runs"]
            or value["reviewed_runs"] > value["transcript_runs"] or value["reviewed_runs"] > value["review_jobs"]
            or value["pending_reviews"] + value["blocked_reviews"] > value["review_jobs"]):
        raise AuditRecoveryError("invalid_archive")
    if value["ledger_schema"] == 1 and any(value[name] for name in SCOPE_COUNTS - {"legacy_events"}):
        raise AuditRecoveryError("invalid_archive")
    return value


class _EncryptWriter:
    def __init__(self, stream, encryptor):
        self.stream, self.encryptor = stream, encryptor
    def write(self, value):
        self.stream.write(self.encryptor.update(value))
        return len(value)
    def flush(self):
        self.stream.flush()


def _write_encrypted(output, password, manifest, files):
    Cipher, algorithms, modes, _ = _crypto()
    salt, nonce = os.urandom(16), os.urandom(12)
    header = {"schema": 1, "format": FORMAT, "cipher": "AES-256-GCM", "compression": "gzip",
              "kdf": {"name": "scrypt", "n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P, "salt": base64.b64encode(salt).decode()},
              "nonce": base64.b64encode(nonce).decode()}
    metadata = _canonical(header)
    aad = MAGIC + struct.pack(">I", len(metadata)) + metadata
    cipher = Cipher(algorithms.AES(_derive(password, salt)), modes.GCM(nonce)).encryptor()
    cipher.authenticate_additional_data(aad)
    with open(output, "wb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(aad)
        with gzip.GzipFile(fileobj=_EncryptWriter(stream, cipher), mode="wb", filename="", mtime=0, compresslevel=6) as zipped:
            payload = _canonical(manifest)
            if len(payload) > MAX_MANIFEST:
                raise AuditRecoveryError("capacity_exceeded")
            zipped.write(PLAIN_MAGIC + struct.pack(">I", len(payload)) + payload)
            for entry in manifest["entries"]:
                filename, signature = files[entry["path"]]
                if _signature(_file_info(filename)) != signature:
                    raise AuditRecoveryError("invalid_state")
                fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
                digest, size = hashlib.sha256(), 0
                with os.fdopen(fd, "rb") as source:
                    if _signature(os.fstat(source.fileno())) != signature:
                        raise AuditRecoveryError("invalid_state")
                    while data := source.read(CHUNK):
                        size += len(data)
                        if size > entry["size"]:
                            raise AuditRecoveryError("invalid_state")
                        zipped.write(data)
                        digest.update(data)
                    if (_signature(os.fstat(source.fileno())) != signature or size != entry["size"]
                            or digest.hexdigest() != entry["sha256"]):
                        raise AuditRecoveryError("invalid_state")
        stream.write(cipher.finalize())
        stream.write(cipher.tag)
        stream.flush()
        os.fsync(stream.fileno())


def create_backup(state_dir, output_file, passphrase):
    """Create one non-overwriting encrypted artifact; no model or network work."""
    _password(passphrase)
    temporary = None
    try:
        state = path(state_dir)
        private_dir(state)
        output = path(output_file)
        if output.exists():
            raise AuditRecoveryError("output_exists")
        parent = _safe_parent(output)
        if output.is_relative_to(state / "data") or output.is_relative_to(state / "customers"):
            raise AuditRecoveryError("unsafe_destination")
        try:
            with lock(state / "setup-lock"), lock(state / "operator-lock"):
                originals = _records(state)
                with tempfile.TemporaryDirectory(prefix=".audit-snapshot-", dir=state) as snapshot_dir:
                    snapshot = Path(snapshot_dir) / "audit.sqlite3"
                    with AuditStore(state / "data") as store:
                        _snapshot(store, snapshot)
                    content_scope = _snapshot_scope(snapshot)
                    originals["data/audit.sqlite3"] = snapshot
                    entries, files, total = [], {}, 0
                    for name, filename in sorted(originals.items()):
                        info, signature = _hash_file(filename, MAX_DATABASE if name == "data/audit.sqlite3" else MAX_MANIFEST)
                        total += info["size"]
                        entries.append({"path": name, **info})
                        files[name] = (filename, signature)
                    if total > MAX_TOTAL or len(entries) > MAX_FILES:
                        raise AuditRecoveryError("capacity_exceeded")
                    manifest = {"schema": 2, "format": FORMAT, "created_at": time.time(), "source_state": str(state),
                                "entries": entries, "excluded": EXCLUDED, "content_scope": content_scope}
                    _ensure_space(parent, total + MAX_MANIFEST + 2 * 1024 * 1024)
                    fd, filename = tempfile.mkstemp(prefix=".red-magic-backup-", suffix=".partial", dir=parent)
                    os.close(fd)
                    temporary = Path(filename)
                    _write_encrypted(temporary, passphrase, manifest, files)
                    info, _ = _hash_file(temporary, MAX_ENCRYPTED)
                    try:
                        os.link(temporary, output, follow_symlinks=False)
                    except FileExistsError:
                        raise AuditRecoveryError("output_exists") from None
                    temporary.unlink()
                    temporary = None
                    dfd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
                    try:
                        os.fsync(dfd)
                    finally:
                        os.close(dfd)
            return {"status": "encrypted", "backup_file": str(output), **info, "files": len(entries),
                    "created_at": manifest["created_at"], "consistent_sqlite_snapshot": True, "excluded": EXCLUDED,
                    "content_scope": content_scope}
        except SetupError as error:
            if isinstance(error, (AuditRecoveryError, AuditError)):
                raise
            raise AuditRecoveryError("backup_busy") from None
    except AuditRecoveryError:
        raise
    except (OSError, ValueError, sqlite3.Error, SetupError):
        raise AuditRecoveryError("backup_failed") from None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def _read_exact(stream, count):
    value = stream.read(count)
    if len(value) != count:
        raise AuditRecoveryError("invalid_archive")
    return value


class _DecryptReader:
    def __init__(self, stream, size, decryptor):
        self.stream, self.remaining, self.decryptor = stream, size, decryptor
        self.buffer = b""
        self.finalized = False
    def read(self, count=-1):
        if count < 0:
            count = self.remaining + len(self.buffer)
        while len(self.buffer) < count and not self.finalized:
            if self.remaining:
                raw = self.stream.read(min(CHUNK, self.remaining))
                if not raw:
                    raise AuditRecoveryError("decryption_failed")
                self.remaining -= len(raw)
                self.buffer += self.decryptor.update(raw)
            else:
                try:
                    self.buffer += self.decryptor.finalize()
                except Exception:
                    raise AuditRecoveryError("decryption_failed") from None
                self.finalized = True
        result, self.buffer = self.buffer[:count], self.buffer[count:]
        return result


def _read_header(stream, size, passphrase):
    if _read_exact(stream, len(MAGIC)) != MAGIC:
        raise AuditRecoveryError("invalid_archive")
    length_bytes = _read_exact(stream, 4)
    length = struct.unpack(">I", length_bytes)[0]
    if not 1 <= length <= 2048:
        raise AuditRecoveryError("invalid_archive")
    raw = _read_exact(stream, length)
    value = json_object(raw)
    if (set(value) != {"schema", "format", "cipher", "compression", "kdf", "nonce"}
            or type(value.get("schema")) is not int or value["schema"] != 1 or value.get("format") != FORMAT
            or value.get("cipher") != "AES-256-GCM" or value.get("compression") != "gzip"):
        raise AuditRecoveryError("invalid_archive")
    kdf = value.get("kdf")
    if (not isinstance(kdf, dict) or set(kdf) != {"name", "n", "r", "p", "salt"}
            or kdf.get("name") != "scrypt" or type(kdf.get("n")) is not int or kdf["n"] != SCRYPT_N
            or type(kdf.get("r")) is not int or kdf["r"] != SCRYPT_R
            or type(kdf.get("p")) is not int or kdf["p"] != SCRYPT_P):
        raise AuditRecoveryError("invalid_archive")
    try:
        salt = base64.b64decode(kdf["salt"], validate=True)
        nonce = base64.b64decode(value["nonce"], validate=True)
        if len(salt) != 16 or len(nonce) != 12:
            raise ValueError()
    except (TypeError, ValueError):
        raise AuditRecoveryError("invalid_archive") from None
    offset = len(MAGIC) + 4 + length
    ciphertext_size = size - offset - 16
    if ciphertext_size <= 0:
        raise AuditRecoveryError("invalid_archive")
    stream.seek(size - 16)
    tag = _read_exact(stream, 16)
    stream.seek(offset)
    key = _derive(passphrase, salt)
    return {"offset": offset, "size": ciphertext_size, "key": key, "nonce": nonce,
            "tag": tag, "aad": MAGIC + length_bytes + raw}


def _reader(stream, header):
    Cipher, algorithms, modes, _ = _crypto()
    stream.seek(header["offset"])
    decryptor = Cipher(algorithms.AES(header["key"]), modes.GCM(header["nonce"], header["tag"])).decryptor()
    decryptor.authenticate_additional_data(header["aad"])
    return _DecryptReader(stream, header["size"], decryptor)


def _manifest(zipped):
    if _read_exact(zipped, len(PLAIN_MAGIC)) != PLAIN_MAGIC:
        raise AuditRecoveryError("invalid_archive")
    length = struct.unpack(">I", _read_exact(zipped, 4))[0]
    if not 1 <= length <= MAX_MANIFEST:
        raise AuditRecoveryError("invalid_archive")
    value = json_object(_read_exact(zipped, length))
    base_fields = {"schema", "format", "created_at", "source_state", "entries", "excluded"}
    if (type(value.get("schema")) is not int or value["schema"] not in {1, 2}
            or set(value) != base_fields | ({"content_scope"} if value["schema"] == 2 else set())
            or value["format"] != FORMAT
            or not isinstance(value["source_state"], str) or len(value["source_state"]) > 4096
            or type(value["created_at"]) not in {int, float} or not 0 <= value["created_at"] < 2**53
            or not math.isfinite(value["created_at"]) or not isinstance(value["entries"], list)
            or not 1 <= len(value["entries"]) <= MAX_FILES or value["excluded"] != EXCLUDED):
        raise AuditRecoveryError("invalid_archive")
    if value["schema"] == 2:
        _validated_scope(value["content_scope"])
    seen, total = set(), 0
    for entry in value["entries"]:
        if not isinstance(entry, dict) or set(entry) != {"path", "size", "sha256"}:
            raise AuditRecoveryError("invalid_archive")
        name, size = entry["path"], entry["size"]
        if (not isinstance(name, str) or not _allowed(name) or name in seen or type(size) is not int
                or not 0 <= size <= (MAX_DATABASE if name == "data/audit.sqlite3" else MAX_MANIFEST)
                or not isinstance(entry["sha256"], str) or not re.fullmatch(r"[a-f0-9]{64}", entry["sha256"])):
            raise AuditRecoveryError("invalid_archive")
        seen.add(name)
        total += size
    if not BASE_FILES <= seen or total > MAX_TOTAL:
        raise AuditRecoveryError("invalid_archive")
    return value


def _expected_archive(value):
    if value is None:
        return None
    if (not isinstance(value, dict) or set(value) != {"size", "sha256", "identity"}
            or type(value["size"]) is not int or not 0 < value["size"] <= MAX_ENCRYPTED
            or not isinstance(value["sha256"], str) or not re.fullmatch(r"[a-f0-9]{64}", value["sha256"])
            or not isinstance(value["identity"], list) or len(value["identity"]) != 8
            or any(type(number) is not int or number < 0 for number in value["identity"])
            or value["identity"][1] <= 0 or value["identity"][4] != 1
            or value["identity"][5] != value["size"]):
        raise AuditRecoveryError("archive_changed")
    return value


def _operation_id(value):
    if value is None:
        return None
    try:
        if not isinstance(value, str) or len(value) != 36:
            raise ValueError()
        parsed = uuid.UUID(value)
        if parsed.version != 4 or str(parsed) != value:
            raise ValueError()
    except (ValueError, AttributeError):
        raise AuditRecoveryError("invalid_operation") from None
    return value


@contextlib.contextmanager
def _verified_archive(filename, passphrase, expected_archive=None):
    """Pin, hash and authenticate one open descriptor before using plaintext."""
    expected = _expected_archive(expected_archive)
    before = _file_info(filename, MAX_ENCRYPTED)
    identity = _signature(before)
    fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        if _signature(os.fstat(source.fileno())) != identity:
            raise AuditRecoveryError("archive_changed" if expected is not None else "invalid_archive")
        if expected is not None and (expected["identity"] != list(identity) or expected["size"] != before.st_size):
            raise AuditRecoveryError("archive_changed")
        digest, size = hashlib.sha256(), 0
        while data := source.read(CHUNK):
            size += len(data)
            if size > before.st_size or size > MAX_ENCRYPTED:
                raise AuditRecoveryError("archive_changed" if expected is not None else "invalid_archive")
            digest.update(data)
        if size != before.st_size or _signature(os.fstat(source.fileno())) != identity:
            raise AuditRecoveryError("archive_changed" if expected is not None else "invalid_archive")
        archive = {"size": size, "sha256": digest.hexdigest(), "identity": list(identity)}
        if expected is not None and archive["sha256"] != expected["sha256"]:
            raise AuditRecoveryError("archive_changed")
        source.seek(0)
        header = _read_header(source, before.st_size, passphrase)
        verify = _reader(source, header)
        while verify.read(CHUNK):
            pass
        if _signature(os.fstat(source.fileno())) != identity:
            raise AuditRecoveryError("archive_changed" if expected is not None else "invalid_archive")
        yield source, header, archive
        if _signature(os.fstat(source.fileno())) != identity:
            raise AuditRecoveryError("archive_changed" if expected is not None else "invalid_archive")


def _verify_members(zipped, manifest):
    """Read exact bounded members and discard bytes; no plaintext files."""
    for entry in manifest["entries"]:
        digest, remaining = hashlib.sha256(), entry["size"]
        while remaining:
            value = _read_exact(zipped, min(remaining, CHUNK))
            digest.update(value)
            remaining -= len(value)
        if digest.hexdigest() != entry["sha256"]:
            raise AuditRecoveryError("invalid_archive")
    if zipped.read(1):
        raise AuditRecoveryError("invalid_archive")


def inspect_backup(backup_file, passphrase):
    """Verify archive integrity for a preview without extracting any files.

    This validates the authenticated container, inventory and member digests.
    It does not claim that SQLite semantics or a new restored installation
    have been accepted; those checks happen during the stopped restore.
    """
    _password(passphrase)
    try:
        backup = path(backup_file)
        with _verified_archive(backup, passphrase) as (source, header, archive):
            decrypted = _reader(source, header)
            with gzip.GzipFile(fileobj=decrypted, mode="rb") as zipped:
                manifest = _manifest(zipped)
                _verify_members(zipped, manifest)
            if not decrypted.finalized:
                while decrypted.read(CHUNK):
                    pass
        return {"format": FORMAT, "created_at": manifest["created_at"], "files": len(manifest["entries"]),
                "total_bytes": sum(entry["size"] for entry in manifest["entries"]),
                "database_bytes": next(entry["size"] for entry in manifest["entries"] if entry["path"] == "data/audit.sqlite3"),
                "excluded": EXCLUDED, "archive": archive, "content_scope": manifest.get("content_scope"),
                "coverage_verified_against_database": False}
    except AuditRecoveryError:
        raise
    except (OSError, ValueError, sqlite3.Error, SetupError, gzip.BadGzipFile, zlib.error):
        raise AuditRecoveryError("invalid_archive") from None


def _extract(zipped, stage, manifest):
    for entry in manifest["entries"]:
        target = stage / entry["path"]
        parent = stage
        for component in Path(entry["path"]).parts[:-1]:
            parent = private_dir(parent / component)
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        digest, remaining = hashlib.sha256(), entry["size"]
        with os.fdopen(fd, "wb") as output:
            while remaining:
                value = _read_exact(zipped, min(remaining, CHUNK))
                output.write(value)
                digest.update(value)
                remaining -= len(value)
            output.flush()
            os.fsync(output.fileno())
        if digest.hexdigest() != entry["sha256"]:
            raise AuditRecoveryError("invalid_archive")
    if zipped.read(1):
        raise AuditRecoveryError("invalid_archive")


def _check_sqlite(filename):
    connection = sqlite3.connect(filename, isolation_level=None)
    try:
        connection.execute("PRAGMA trusted_schema=OFF")
        connection.enable_load_extension(False)
        tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        expected = {"metadata", "customers", "tokens", "events", "tombstones", "alerts", "admin_actions", "sqlite_sequence"}
        row = connection.execute("SELECT value FROM metadata WHERE name='schema'").fetchone()
        if row is None or row[0] not in {"1", "2"}:
            raise AuditRecoveryError("invalid_archive")
        if row[0] == "2":
            from provisioning.audit_transcripts import TABLES
            expected |= TABLES
        if tables != expected or connection.execute("SELECT COUNT(*) FROM sqlite_master WHERE type IN ('trigger','view')").fetchone()[0]:
            raise AuditRecoveryError("invalid_archive")
        if connection.execute("PRAGMA quick_check").fetchone()[0] != "ok":
            raise AuditRecoveryError("invalid_archive")
    finally:
        connection.close()


def _stop_restored_state(stage, destination, backup, manifest, *, operation_id=None, archive=None):
    config = json_object(read_private(stage / "installation.json"))
    if (config.get("schema") != 1 or config.get("kind") != "red-magic-audit-installation-v1"
            or config.get("state_dir") != manifest["source_state"] or type(config.get("port")) is not int
            or not 1024 <= config["port"] <= 65535):
        raise AuditRecoveryError("invalid_archive")
    _check_sqlite(stage / "data/audit.sqlite3")
    original_scope = _snapshot_scope(stage / "data/audit.sqlite3")
    if manifest["schema"] == 2 and original_scope != manifest["content_scope"]:
        raise AuditRecoveryError("invalid_archive")
    with AuditStore(stage / "data") as store:
        verified_transcripts = store._verify_transcript_snapshot()
        with store._transaction():
            store._db.execute("UPDATE tokens SET active=0")
            store._db.execute("DELETE FROM tokens WHERE role='admin'")
            store._db.execute("UPDATE customers SET active=0,consent_hash=NULL,consent_at=NULL")
            cleared_reviews = store._stop_transcript_review_for_restore()
        admin_token = store.create_admin_token()
        admin = store.authenticate(admin_token, roles={"admin"})
        unknown = store.recover_executions(admin)
        expiry = store.purge_expired()
        customers = len(store.list_customers(admin))
    history = private_dir(stage / "recovered-records")
    for name in ("installation.json", "admin.connection.json", "customers"):
        source = stage / name
        if source.exists():
            source.rename(history / name)
    restored = {"schema": 1, "kind": "red-magic-audit-installation-v1", "state_dir": str(destination),
                "port": config["port"], "public_origin": None, "status": "restored_stopped",
                "toolkit_directory": None, "requires_customer_review": True}
    write_json(stage / "installation.json", restored)
    write_json(stage / "admin.connection.json", {"schema": 1, "kind": "red-magic-audit-admin",
               "portal_url": "http://127.0.0.1:" + str(config["port"]), "token": admin_token})
    receipt = {"schema": 1, "kind": "red-magic-audit-restore-v1", "status": "restored_stopped", "at": time.time(),
               "backup_file": backup.name, "customers_disabled": customers, "old_credentials_revoked": True,
               "new_customer_consent_required": True, "unknown_executions": unknown["changed"], "expired_records": expiry,
               "activation_required": True, "service_started": False, "upstream_requests_sent": False,
               **cleared_reviews,
               "content_scope": original_scope, "coverage_verified_against_database": True,
               "transcript_integrity": verified_transcripts}
    if operation_id is not None:
        receipt["operation_id"] = operation_id
        receipt["archive"] = {key: archive[key] for key in ("size", "sha256")}
    write_json(stage / "restore.json", receipt)
    return receipt


def _sync_directories(root):
    # Extracted files and SQLite transactions are individually synced. Sync
    # their directory entries too before publishing the restored root.
    def fail(error):
        raise error
    for directory, _, _ in os.walk(root, topdown=False, followlinks=False, onerror=fail):
        fd = os.open(path(directory), os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def restore_backup(backup_file, destination, passphrase, *, expected_archive=None, operation_id=None):
    """Authenticate before extraction, restore into a new folder, revoke old keys.

    Decryption is verified twice. The first pass discards plaintext in memory;
    the second writes only an unpublished 0700 staging folder. No plaintext
    archive file is created. Original installations are never overwritten.
    """
    _password(passphrase)
    _expected_archive(expected_archive)
    operation_id = _operation_id(operation_id)
    stage = None
    try:
        backup, destination = path(backup_file), path(destination)
        parent = _safe_parent(destination)
        original = None
        if destination.exists():
            private_dir(destination)
            if any(destination.iterdir()):
                raise AuditRecoveryError("unsafe_destination")
            original = _signature(destination.stat())
        with _verified_archive(backup, passphrase, expected_archive) as (source, header, archive):
            decrypted = _reader(source, header)
            with gzip.GzipFile(fileobj=decrypted, mode="rb") as zipped:
                manifest = _manifest(zipped)
                _ensure_space(parent, 2 * sum(entry["size"] for entry in manifest["entries"]))
                stage = Path(tempfile.mkdtemp(prefix=".red-magic-restore-", dir=parent))
                _extract(zipped, stage, manifest)
            if not decrypted.finalized:
                while decrypted.read(CHUNK):
                    pass
        receipt = _stop_restored_state(stage, destination, backup, manifest, operation_id=operation_id, archive=archive)
        if original is not None:
            if _signature(destination.stat()) != original or any(destination.iterdir()):
                raise AuditRecoveryError("unsafe_destination")
        elif destination.exists():
            raise AuditRecoveryError("unsafe_destination")
        _sync_directories(stage)
        os.rename(stage, destination)
        stage = None
        dfd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
        return {**receipt, "destination": str(destination), "admin_file": str(destination / "admin.connection.json")}
    except AuditRecoveryError:
        raise
    except (OSError, ValueError, sqlite3.Error, SetupError, gzip.BadGzipFile, zlib.error):
        raise AuditRecoveryError("invalid_archive") from None
    finally:
        if stage is not None:
            shutil.rmtree(stage)
