"""Inspect and preserve pending audit result receipts without executing them.

The live bridge owns delivery and retry. This module never contacts that bridge,
the audit hub or a model. An encrypted backup contains only validated finish
receipts, not conversation text or credentials. Restore publishes inert JSONL
outside instance/outbox; verification authenticates the original backup again.
"""
from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import tempfile
import time

from integrations import cc_desk
from provisioning import audit_recovery as crypto, desk_recovery as guard
from provisioning.common import SetupError, json_object, path, private_dir, write_private


FORMAT = "red-magic-desk-outbox-v1"
RESTORE_FORMAT = "red-magic-desk-outbox-restore-v1"
SCOPE = "inert_result_receipts"
MAGIC = b"RED-MAGIC-DESK-OUTBOX-1\n"
PLAIN_MAGIC = b"RED-MAGIC-RESULT-RECEIPTS-1\n"
MAX_ENTRIES = 10000
MAX_ENTRY = 1024
MAX_PAYLOAD = 4 * 1024 * 1024
MAX_ENCRYPTED = MAX_PAYLOAD + 4096
HEX = re.compile(r"[a-f0-9]{64}\Z")
NAME = re.compile(r"[a-f0-9]{64}\.json\Z")
IDENTIFIER = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")
FINAL = ("completed", "failed", "unknown")
ROW_FIELDS = {"event_id", "status", "source_sha256", "observed_mtime_ns"}
RESTORED_FILES = {"recovery.json", "pending-results.jsonl"}
EXCLUDED = ["conversation text, prompts and model output", "API, ingest and workspace credentials",
            "commands, approval grants and executable requests", "project files, databases and session history",
            "invalid, unexpected or changing outbox entries"]
MESSAGES = {
    "not_prepared": "请先准备此客户的受管工作区，再检查或备份待回传结果。",
    "invalid_state": "工作区、身份或回执目录未通过权限与完整性核验；未继续。",
    "unbound": "此工作区尚未通过客户与系统账号的固定绑定核验；未继续。",
    "service_running": "请先停止此工作区，再备份或恢复待回传结果；没有自动中断任务。",
    "service_unknown": "无法确认工作区服务已停止，请先核查服务状态。",
    "operation_busy": "工作区正在运行或维护，请结束该操作后再备份或恢复回执。",
    "queue_invalid": "回执目录含无效或非预期条目，未跳过这些条目发布备份。请保留现场并核查。",
    "queue_changing": "回执目录在检查中发生变化，请重新检查；未发布不完整快照。",
    "nothing_to_backup": "当前没有待回传结果回执；这不证明中央已拥有完整会话记录。",
    "invalid_passphrase": "备份口令应为 16–1024 个字符，不能含换行或空字符。",
    "capacity_exceeded": "回执数量或文件大小超出受控上限，未发布备份或恢复。",
    "invalid_archive": "回执备份的格式、范围或内容校验失败，未恢复。",
    "decryption_failed": "回执备份口令不正确或文件已损坏，未恢复。",
    "scope_mismatch": "备份的客户、记录中心或原环境绑定与当前工作区不一致，未恢复。",
    "preview_required": "请先预览并确认此回执备份，再恢复为独立复核档案。",
    "archive_changed": "备份在预览或读取后发生变化，请重新预览；未使用替换文件继续。",
    "output_exists": "目标回执备份或恢复目录已存在，未覆盖；已有恢复请使用 outbox-verify 复核。",
    "unsafe_destination": "回执备份不能写入 instance 或其任何子目录。请选择工作区实例之外的私有备份目录；原队列、凭据和源码未改动。",
    "invalid_restore": "恢复档案与原加密备份不一致、含额外文件或权限不正确，请保留原件并核查。",
    "insufficient_space": "磁盘可用空间不足，未继续写入回执备份或恢复。",
    "publication_uncertain": "回执文件可能已发布，但最后的持久化或复核未完成。请保留原队列与备份，按原目标复核，不要覆盖重试。",
    "backup_failed": "回执备份或恢复未完成；原队列、客户凭据和工作区数据未改动。",
}


class OutboxError(SetupError):
    def __init__(self, reason):
        self.reason = reason if reason in MESSAGES else "backup_failed"
        super().__init__(MESSAGES[self.reason])


def _canonical(value):
    return crypto._canonical(value)


def _password(value):
    try:
        crypto._password(value)
    except crypto.AuditRecoveryError:
        raise OutboxError("invalid_passphrase") from None


def _translate(error, fallback="invalid_state"):
    reason = getattr(error, "reason", None)
    return OutboxError(reason if reason in MESSAGES else fallback)


def _publication_error(destination):
    error = OutboxError("publication_uncertain")
    error.published_path = str(destination)
    return error


def _read_at(directory, name, maximum):
    """Read a bounded owner-only regular inode without following links."""
    before = os.stat(name, dir_fd=directory, follow_symlinks=False)
    if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid() or before.st_mode & 0o077
            or before.st_nlink != 1 or not 0 <= before.st_size <= maximum):
        raise OutboxError("invalid_state")
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    with os.fdopen(fd, "rb") as source:
        identity = crypto._signature(before)
        if crypto._signature(os.fstat(source.fileno())) != identity:
            raise OutboxError("queue_changing")
        raw = source.read(maximum + 1)
        if (len(raw) != before.st_size or len(raw) > maximum
                or crypto._signature(os.fstat(source.fileno())) != identity
                or crypto._signature(os.stat(name, dir_fd=directory, follow_symlinks=False)) != identity):
            raise OutboxError("queue_changing")
        return raw, before


def _names(directory, maximum):
    result = []
    with os.scandir(directory) as entries:
        for entry in entries:
            result.append(entry.name)
            if len(result) > maximum:
                raise OutboxError("capacity_exceeded")
    return sorted(result)


def _scan(instance, now):
    result = {"valid_pending": 0, "counts": dict.fromkeys(FINAL, 0), "invalid_entries": 0,
              "unexpected_entries": 0, "oldest_age_seconds": None, "queue_snapshot_complete": True}
    rows, seen, changing = [], [], False
    with guard._dirfd(instance / "outbox") as directory:
        before = crypto._signature(os.fstat(directory))
        names = _names(directory, MAX_ENTRIES)
        for name in names:
            if not NAME.fullmatch(name):
                result["unexpected_entries"] += 1
                continue
            try:
                raw, info = _read_at(directory, name, MAX_ENTRY)
                value = json_object(raw)
                if (set(value) != {"event_id", "status"} or value["event_id"] != name[:-5]
                        or not isinstance(value["status"], str) or value["status"] not in FINAL
                        or not 0 <= info.st_mtime_ns < 2 ** 63):
                    raise OutboxError("queue_invalid")
                rows.append({"event_id": value["event_id"], "status": value["status"],
                             "source_sha256": hashlib.sha256(raw).hexdigest(), "observed_mtime_ns": info.st_mtime_ns})
                seen.append((name, crypto._signature(info)))
                result["counts"][value["status"]] += 1
                result["valid_pending"] += 1
                age = max(0, now - info.st_mtime_ns // 1000000000)
                result["oldest_age_seconds"] = max(result["oldest_age_seconds"] or 0, age)
            except FileNotFoundError:
                changing = True
            except OutboxError as error:
                if error.reason == "queue_changing":
                    changing = True
                else:
                    result["invalid_entries"] += 1
            except (OSError, ValueError, TypeError, SetupError):
                result["invalid_entries"] += 1
        if names != _names(directory, MAX_ENTRIES) or before != crypto._signature(os.fstat(directory)):
            changing = True
        for name, identity in seen:
            try:
                if crypto._signature(os.stat(name, dir_fd=directory, follow_symlinks=False)) != identity:
                    changing = True
            except OSError:
                changing = True
    result["queue_snapshot_complete"] = not changing
    result["status"] = ("attention" if result["invalid_entries"] or result["unexpected_entries"] else
                        "changing" if changing else "pending" if rows else "clear")
    if result["status"] == "attention":
        result["reason"] = "queue_invalid"
    elif changing:
        result["reason"] = "queue_changing"
    return result, rows


def status(state_dir, *, details=False):
    """Read-only live-queue snapshot; an empty queue is not a delivery proof."""
    now = int(time.time())
    base = {"observed_at": now, "valid_pending": 0, "counts": dict.fromkeys(FINAL, 0),
            "invalid_entries": 0, "unexpected_entries": 0, "oldest_age_seconds": None,
            "queue_snapshot_complete": False, "network_probed": False,
            "central_delivery_verified": False, "model_replayed": False}
    try:
        if type(details) is not bool:
            raise OutboxError("invalid_state")
        state, instance, scope = guard._instance(state_dir)
        scan, rows = _scan(instance, now)
        if guard._instance(state)[2] != scope:
            raise OutboxError("invalid_state")
        result = {**base, **scope, **scan}
        if details:
            result["receipts"] = [{"event_id": row["event_id"], "status": row["status"],
                                   "source_sha256": row["source_sha256"],
                                   "age_seconds": max(0, now - row["observed_mtime_ns"] // 1000000000)} for row in rows]
        return result
    except (OutboxError, guard.DeskRecoveryError) as error:
        return {**base, "status": "attention", "reason": error.reason if error.reason in MESSAGES else "invalid_state"}
    except (OSError, ValueError, TypeError, SetupError):
        return {**base, "status": "attention", "reason": "invalid_state"}


def _require_snapshot(instance, *, require_receipts):
    scan, rows = _scan(instance, int(time.time()))
    if scan["status"] == "attention":
        raise OutboxError("queue_invalid")
    if scan["status"] == "changing":
        raise OutboxError("queue_changing")
    if require_receipts and not rows:
        raise OutboxError("nothing_to_backup")
    return rows


def _backup_destination(instance, output_file):
    output = path(output_file)
    if output == instance or instance in output.parents:
        raise OutboxError("unsafe_destination")
    guard._directory(output.parent)
    if output.exists():
        raise OutboxError("output_exists")
    return output


def preflight(state_dir, *, require_receipts=False, require_stopped=True, output_file=None):
    """No writes/downloads: verify stopped state and, for backup, the queue."""
    try:
        if type(require_receipts) is not bool or type(require_stopped) is not bool:
            raise OutboxError("invalid_state")
        result = guard.preflight(state_dir, require_stopped=require_stopped)
        if output_file is not None:
            _backup_destination(path(state_dir) / "instance", output_file)
        if require_receipts:
            _require_snapshot(path(state_dir) / "instance", require_receipts=True)
        return {**result, "scope": SCOPE}
    except OutboxError:
        raise
    except guard.DeskRecoveryError as error:
        raise _translate(error) from None
    except (OSError, ValueError, TypeError, SetupError):
        raise OutboxError("invalid_state") from None


def _rows_bytes(rows):
    return b"".join(_canonical(row) + b"\n" for row in rows)


def _inventory(scope, rows):
    counts = {key: sum(row["status"] == key for row in rows) for key in FINAL}
    return {"schema": 1, "format": FORMAT, "scope": SCOPE, "created_at": int(time.time()), **scope,
            "upstream_commit": cc_desk.COMMIT, "receipt_count": len(rows), "counts": counts,
            "receipts_sha256": hashlib.sha256(_rows_bytes(rows)).hexdigest(), "excluded": EXCLUDED}


def _validate_payload(value):
    if not isinstance(value, dict) or set(value) != {"manifest", "receipts"}:
        raise OutboxError("invalid_archive")
    manifest, rows = value["manifest"], value["receipts"]
    required = {"schema", "format", "scope", "created_at", "customer_id", "binding_id", "audit_origin_sha256",
                "upstream_commit", "receipt_count", "counts", "receipts_sha256", "excluded"}
    if (not isinstance(manifest, dict) or set(manifest) != required or type(manifest["schema"]) is not int
            or manifest["schema"] != 1 or manifest["format"] != FORMAT or manifest["scope"] != SCOPE
            or type(manifest["created_at"]) is not int or not 0 <= manifest["created_at"] < 2 ** 63
            or manifest["upstream_commit"] != cc_desk.COMMIT or manifest["excluded"] != EXCLUDED
            or not isinstance(rows, list) or not 1 <= len(rows) <= MAX_ENTRIES
            or type(manifest["receipt_count"]) is not int or manifest["receipt_count"] != len(rows)):
        raise OutboxError("invalid_archive")
    for key, pattern in (("customer_id", IDENTIFIER), ("binding_id", IDENTIFIER),
                         ("audit_origin_sha256", HEX), ("receipts_sha256", HEX)):
        if not isinstance(manifest[key], str) or not pattern.fullmatch(manifest[key]):
            raise OutboxError("invalid_archive")
    previous = ""
    for row in rows:
        if (not isinstance(row, dict) or set(row) != ROW_FIELDS or not isinstance(row["event_id"], str)
                or not HEX.fullmatch(row["event_id"]) or row["event_id"] <= previous
                or not isinstance(row["status"], str) or row["status"] not in FINAL
                or not isinstance(row["source_sha256"], str) or not HEX.fullmatch(row["source_sha256"])
                or type(row["observed_mtime_ns"]) is not int or not 0 <= row["observed_mtime_ns"] < 2 ** 63):
            raise OutboxError("invalid_archive")
        previous = row["event_id"]
    expected_counts = {key: sum(row["status"] == key for row in rows) for key in FINAL}
    counts = manifest["counts"]
    if (not isinstance(counts, dict) or set(counts) != set(FINAL)
            or any(type(counts[key]) is not int or counts[key] != expected_counts[key] for key in FINAL)
            or hashlib.sha256(_rows_bytes(rows)).hexdigest() != manifest["receipts_sha256"]):
        raise OutboxError("invalid_archive")
    return manifest, rows


def _write_encrypted(filename, passphrase, payload):
    plain = PLAIN_MAGIC + _canonical(payload)
    if len(plain) > MAX_PAYLOAD:
        raise OutboxError("capacity_exceeded")
    Cipher, algorithms, modes, _ = crypto._crypto()
    salt, nonce = os.urandom(16), os.urandom(12)
    header = {"schema": 1, "format": FORMAT, "cipher": "AES-256-GCM",
              "kdf": {"name": "scrypt", "n": crypto.SCRYPT_N, "r": crypto.SCRYPT_R, "p": crypto.SCRYPT_P,
                      "salt": base64.b64encode(salt).decode()}, "nonce": base64.b64encode(nonce).decode()}
    raw = _canonical(header)
    aad = MAGIC + struct.pack(">I", len(raw)) + raw
    cipher = Cipher(algorithms.AES(crypto._derive(passphrase, salt)), modes.GCM(nonce)).encryptor()
    cipher.authenticate_additional_data(aad)
    fd = os.open(filename, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(aad + cipher.update(plain) + cipher.finalize() + cipher.tag)
        stream.flush()
        os.fsync(stream.fileno())


def _decrypt(raw, passphrase):
    if len(raw) < len(MAGIC) + 4 + 16 or not raw.startswith(MAGIC):
        raise OutboxError("invalid_archive")
    length = struct.unpack(">I", raw[len(MAGIC):len(MAGIC) + 4])[0]
    offset = len(MAGIC) + 4 + length
    if not 1 <= length <= 2048 or not 0 < len(raw) - offset - 16 <= MAX_PAYLOAD:
        raise OutboxError("invalid_archive")
    header = json_object(raw[len(MAGIC) + 4:offset])
    if (set(header) != {"schema", "format", "cipher", "kdf", "nonce"} or type(header["schema"]) is not int
            or header["schema"] != 1 or header["format"] != FORMAT or header["cipher"] != "AES-256-GCM"):
        raise OutboxError("invalid_archive")
    kdf = header["kdf"]
    if (not isinstance(kdf, dict) or set(kdf) != {"name", "n", "r", "p", "salt"} or kdf["name"] != "scrypt"
            or any(type(kdf[key]) is not int or kdf[key] != expected
                   for key, expected in (("n", crypto.SCRYPT_N), ("r", crypto.SCRYPT_R), ("p", crypto.SCRYPT_P)))):
        raise OutboxError("invalid_archive")
    try:
        salt = base64.b64decode(kdf["salt"], validate=True)
        nonce = base64.b64decode(header["nonce"], validate=True)
    except (ValueError, TypeError):
        raise OutboxError("invalid_archive") from None
    if len(salt) != 16 or len(nonce) != 12:
        raise OutboxError("invalid_archive")
    Cipher, algorithms, modes, _ = crypto._crypto()
    from cryptography.exceptions import InvalidTag
    cipher = Cipher(algorithms.AES(crypto._derive(passphrase, salt)), modes.GCM(nonce, raw[-16:])).decryptor()
    cipher.authenticate_additional_data(raw[:offset])
    try:
        plain = cipher.update(raw[offset:-16]) + cipher.finalize()
    except InvalidTag:
        raise OutboxError("decryption_failed") from None
    if not plain.startswith(PLAIN_MAGIC):
        raise OutboxError("invalid_archive")
    return _validate_payload(json_object(plain[len(PLAIN_MAGIC):]))


def _expected(value):
    try:
        guard._expected(value)
    except guard.DeskRecoveryError:
        raise OutboxError("archive_changed") from None
    if value["size"] > MAX_ENCRYPTED:
        raise OutboxError("archive_changed")
    return value


@contextlib.contextmanager
def _archive(filename, passphrase, expected=None):
    filename = path(filename)
    if expected is not None:
        _expected(expected)
    with guard._dirfd(filename.parent) as directory:
        raw, before = _read_at(directory, filename.name, MAX_ENCRYPTED)
        archive = {"size": len(raw), "sha256": hashlib.sha256(raw).hexdigest(),
                   "identity": list(crypto._signature(before))}
        if expected is not None and archive != expected:
            raise OutboxError("archive_changed")
        manifest, rows = _decrypt(raw, passphrase)
        if crypto._signature(os.stat(filename.name, dir_fd=directory, follow_symlinks=False)) != tuple(archive["identity"]):
            raise OutboxError("archive_changed")
        yield manifest, rows, archive
        if crypto._signature(os.stat(filename.name, dir_fd=directory, follow_symlinks=False)) != tuple(archive["identity"]):
            raise OutboxError("archive_changed")


def _public(manifest, archive):
    return {"format": FORMAT, "scope": SCOPE, "created_at": manifest["created_at"],
            "customer_id": manifest["customer_id"], "binding_id": manifest["binding_id"],
            "audit_origin_sha256": manifest["audit_origin_sha256"], "receipt_count": manifest["receipt_count"],
            "counts": manifest["counts"], "receipts_sha256": manifest["receipts_sha256"],
            "archive": archive, "excluded": EXCLUDED, "contains_conversation_text": False,
            "service_started": False, "requests_replayed": False, "credentials_restored": False,
            "live_queue_modified": False, "network_probed": False, "central_delivery_verified": False}


def inspect_backup(backup_file, passphrase):
    """Authenticate the whole encrypted input and every receipt; never extract."""
    _password(passphrase)
    try:
        with _archive(backup_file, passphrase) as (manifest, rows, archive):
            return {**_public(manifest, archive), "status": "authenticated_preview"}
    except OutboxError:
        raise
    except crypto.AuditRecoveryError as error:
        raise _translate(error, "invalid_archive") from None
    except (OSError, ValueError, TypeError, SetupError):
        raise OutboxError("invalid_archive") from None


def create_backup(state_dir, output_file, passphrase):
    """Take a locked stopped snapshot, authenticate it, then publish exclusively."""
    _password(passphrase)
    published = False
    try:
        # Reject instance destinations before _stopped_instance can create
        # maintenance locks. Repeat with the instance pinned under those locks.
        state, instance, scope = guard._instance(state_dir)
        output = _backup_destination(instance, output_file)
        with guard._stopped_instance(state_dir) as (state, instance, scope), guard._dirfd(output.parent) as parent:
            _backup_destination(instance, output)
            rows = _require_snapshot(instance, require_receipts=True)
            manifest = _inventory(scope, rows)
            payload = {"manifest": manifest, "receipts": rows}
            _validate_payload(payload)
            guard._ensure_space(output.parent, MAX_ENCRYPTED)
            with tempfile.TemporaryDirectory(prefix=".outbox-backup-", dir=output.parent) as temporary:
                candidate = Path(temporary) / "encrypted"
                _write_encrypted(candidate, passphrase, payload)
                preview = inspect_backup(candidate, passphrase)
                if guard._instance(state)[2] != scope:
                    raise OutboxError("scope_mismatch")
                if _require_snapshot(instance, require_receipts=True) != rows:
                    raise OutboxError("queue_changing")
                published = True
                try:
                    os.link(candidate, output.name, dst_dir_fd=parent, follow_symlinks=False)
                except FileExistsError:
                    published = False
                    raise OutboxError("output_exists") from None
                candidate.unlink()
                os.fsync(parent)
                final = inspect_backup(output, passphrase)
                if (final["archive"]["sha256"] != preview["archive"]["sha256"]
                        or final["archive"]["size"] != preview["archive"]["size"]):
                    raise OutboxError("archive_changed")
                return {**final, "status": "backed_up", "backup_file": str(output)}
    except (OutboxError, guard.DeskRecoveryError, crypto.AuditRecoveryError) as error:
        if published:
            raise _publication_error(output) from None
        raise _translate(error, "backup_failed") from None
    except (OSError, ValueError, TypeError, SetupError):
        if published:
            raise _publication_error(output) from None
        raise OutboxError("backup_failed") from None


def _scope_matches(scope, manifest):
    if any(scope[key] != manifest[key] for key in ("customer_id", "binding_id", "audit_origin_sha256")):
        raise OutboxError("scope_mismatch")


def _restore_files(manifest, rows, archive):
    record = {"schema": 1, "format": RESTORE_FORMAT, "scope": SCOPE, "manifest": manifest,
              "archive": {"sha256": archive["sha256"], "size": archive["size"]},
              "receipts_file": "pending-results.jsonl", "live_queue_modified": False,
              "requests_replayed": False, "credentials_restored": False, "central_delivery_verified": False}
    return {"recovery.json": _canonical(record) + b"\n", "pending-results.jsonl": _rows_bytes(rows)}


def _verify_files(directory, expected):
    try:
        with guard._dirfd(directory) as folder:
            before = crypto._signature(os.fstat(folder))
            if set(_names(folder, len(RESTORED_FILES))) != RESTORED_FILES:
                raise OutboxError("invalid_restore")
            for name, value in expected.items():
                raw, info = _read_at(folder, name, MAX_PAYLOAD)
                if raw != value:
                    raise OutboxError("invalid_restore")
            if before != crypto._signature(os.fstat(folder)):
                raise OutboxError("invalid_restore")
    except (OSError, ValueError, TypeError, SetupError):
        raise OutboxError("invalid_restore") from None


def verify_restore(state_dir, backup_file, passphrase):
    """Read-only, authenticated comparison against the original encrypted backup."""
    _password(passphrase)
    try:
        state, instance, scope = guard._instance(state_dir)
        with _archive(backup_file, passphrase) as (manifest, rows, archive):
            _scope_matches(scope, manifest)
            destination = state / "outbox-restores" / archive["sha256"]
            _verify_files(destination, _restore_files(manifest, rows, archive))
            if guard._instance(state)[2] != scope:
                raise OutboxError("scope_mismatch")
            return {**_public(manifest, archive), "status": "verified_inert", "archive_dir": str(destination),
                    "authenticated_against_backup": True}
    except (OutboxError, guard.DeskRecoveryError, crypto.AuditRecoveryError) as error:
        raise _translate(error, "invalid_restore") from None
    except (OSError, ValueError, TypeError, SetupError):
        raise OutboxError("invalid_restore") from None


def restore_backup(state_dir, backup_file, passphrase, *, expected_archive=None):
    """Restore only inert evidence, never the live outbox or executable authority."""
    _password(passphrase)
    if expected_archive is None:
        raise OutboxError("preview_required")
    _expected(expected_archive)
    temporary, published = None, False
    try:
        with guard._stopped_instance(state_dir) as (state, instance, scope):
            with _archive(backup_file, passphrase, expected_archive) as (manifest, rows, archive):
                _scope_matches(scope, manifest)
                files = _restore_files(manifest, rows, archive)
                guard._ensure_space(state, sum(map(len, files.values())) * 2)
                root = private_dir(state / "outbox-restores")
                destination = root / archive["sha256"]
                if destination.exists():
                    raise OutboxError("output_exists")
                with guard._dirfd(root) as parent:
                    temporary = Path(tempfile.mkdtemp(prefix=".restore-", dir=root))
                    for name, raw in files.items():
                        write_private(temporary / name, raw)
                    _verify_files(temporary, files)
                    guard._sync_tree(temporary)
                    if guard._instance(state)[2] != scope:
                        raise OutboxError("scope_mismatch")
                    if crypto._signature(guard._file_info(backup_file, MAX_ENCRYPTED)) != tuple(archive["identity"]):
                        raise OutboxError("archive_changed")
                    published = True
                    try:
                        guard._publish_directory(parent, temporary.name, destination.name)
                    except guard.DeskRecoveryError as error:
                        if error.reason == "output_exists":
                            published = False
                        raise
                    temporary = None
                    os.fsync(parent)
                    _verify_files(destination, files)
                    return {**_public(manifest, archive), "status": "restored_inert", "archive_dir": str(destination),
                            "receipts_file": str(destination / "pending-results.jsonl"),
                            "authenticated_against_backup": True}
    except (OutboxError, guard.DeskRecoveryError, crypto.AuditRecoveryError) as error:
        if published:
            raise _publication_error(destination) from None
        raise _translate(error, "backup_failed") from None
    except (OSError, ValueError, TypeError, SetupError):
        if published:
            raise _publication_error(destination) from None
        raise OutboxError("backup_failed") from None
    finally:
        if temporary is not None:
            shutil.rmtree(temporary, ignore_errors=True)
