"""Private ciphertext storage helpers for one registered audit installation.

The caller owns authorization, durable operation IDs and the backup ledger.
Only canonical UUIDs and an installation root enter this module; browser paths
and original upload filenames never select a filesystem destination. Mutating
operations require a serialized caller. Published or claimed files are kept
after an uncertain result, never silently rolled back or adopted.
"""
from __future__ import annotations

import contextlib
import hashlib
import hmac
import os
import re
import shutil
import stat
import uuid

from provisioning import audit_recovery
from provisioning.common import SetupError, json_object, path, read_private


ACTIVE = "backups"
ARCHIVED = "archived-backups"
MAX_ENCRYPTED = audit_recovery.MAX_ENCRYPTED
RESERVE = audit_recovery.DISK_RESERVE
CHUNK = audit_recovery.CHUNK
MESSAGES = {
    "invalid_request": "备份文件操作的编号或参数不正确。",
    "state_invalid": "记录中心目录或安装归属不正确，未接管其他路径。",
    "backup_not_found": "没有找到已登记的备份文件。",
    "backup_unavailable": "备份的权限、身份、大小或摘要不符，请先核查原文件。",
    "output_exists": "目标位置已有文件，未覆盖。",
    "import_incomplete": "上传未完整接收，未登记这份备份。",
    "import_too_large": "上传超过声明大小或允许的加密备份上限。",
    "import_timeout": "上传超时，未登记这份备份。",
    "invalid_passphrase": "备份口令应为 16–1024 个字符，不能包含换行或空字符。",
    "decryption_failed": "备份口令不正确或密文已损坏，未导入。",
    "invalid_archive": "备份清单或内容完整性未通过，未导入。",
    "insufficient_space": "可用空间不足，未继续接收备份。",
    "space_unavailable": "无法核验可用空间，未继续接收备份。",
    "backup_failed": "备份文件操作未完成，请核查原任务。",
    "operation_result_unknown": "文件操作结果尚未核验，请保留现场并查询原操作。",
}
STATUSES = {"invalid_request": 400, "state_invalid": 503, "backup_not_found": 404,
            "backup_unavailable": 409, "output_exists": 409, "import_incomplete": 400,
            "import_too_large": 413, "import_timeout": 408, "invalid_passphrase": 400,
            "decryption_failed": 400, "invalid_archive": 400, "insufficient_space": 507,
            "space_unavailable": 503, "backup_failed": 503, "operation_result_unknown": 503}


class BackupFileError(SetupError):
    def __init__(self, reason, status=None, *, mutation_started=False):
        self.reason = reason if reason in MESSAGES else "backup_failed"
        self.mutation_started = bool(mutation_started)
        if self.mutation_started:
            self.reason = "operation_result_unknown"
        self.status = STATUSES[self.reason] if status is None else status
        super().__init__(MESSAGES[self.reason])


def _id(value):
    try:
        if not isinstance(value, str) or len(value) != 36:
            raise ValueError()
        parsed = uuid.UUID(value)
        if parsed.version != 4 or str(parsed) != value:
            raise ValueError()
    except (ValueError, AttributeError):
        raise BackupFileError("invalid_request") from None
    return value


def _name(identifier):
    return "Red-Magic-Audit-" + _id(identifier) + ".rma"


def _size(value, *, upload=False):
    if type(value) is not int or value <= 0:
        raise BackupFileError("invalid_request")
    if value > MAX_ENCRYPTED:
        raise BackupFileError("import_too_large" if upload else "invalid_request")
    return value


def _expected(size, sha256):
    _size(size)
    if not isinstance(sha256, str) or not re.fullmatch(r"[a-f0-9]{64}", sha256):
        raise BackupFileError("invalid_request")


def _directory_identity(info):
    return info.st_dev, info.st_ino, info.st_mode, info.st_uid


def _private_directory(info):
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise BackupFileError("state_invalid")


def _regular(info, *, size=None, links=1):
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077
            or info.st_nlink != links or not 0 <= info.st_size <= MAX_ENCRYPTED
            or size is not None and info.st_size != size):
        raise BackupFileError("backup_unavailable")


def _stat(directory, name):
    try:
        return os.stat(name, dir_fd=directory, follow_symlinks=False)
    except FileNotFoundError:
        return None


def _stable_file(info):
    # Renaming/linking changes ctime and the link count, but must not change
    # the inode, ownership, permissions, data size or data modification time.
    return info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_size, info.st_mtime_ns


def _same_file(directory, name, fd, baseline=None, *, links=1, exact=False):
    current, named = os.fstat(fd), _stat(directory, name)
    _regular(current, links=links)
    if named is None or audit_recovery._signature(named) != audit_recovery._signature(current):
        raise BackupFileError("backup_unavailable")
    if baseline is not None:
        signature = audit_recovery._signature if exact else _stable_file
        if signature(current) != signature(baseline):
            raise BackupFileError("backup_unavailable")
    return current


class _Storage:
    def __init__(self, state):
        self.state = path(state)
        before = self.state.lstat()
        _private_directory(before)
        self.root = os.open(self.state, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        self.directories = {}
        self.mutation_started = False
        try:
            if _directory_identity(os.fstat(self.root)) != _directory_identity(before):
                raise BackupFileError("state_invalid")
            self.identity = _directory_identity(before)
            config = json_object(read_private(self.state / "installation.json", maximum=65536))
            if (type(config.get("schema")) is not int or config["schema"] != 1
                    or config.get("kind") != "red-magic-audit-installation-v1"
                    or config.get("state_dir") != str(self.state) or config.get("status") != "prepared"
                    or not isinstance(config.get("toolkit_directory"), str)):
                raise BackupFileError("state_invalid")
            self.check()
        except BaseException:
            os.close(self.root)
            raise

    def check(self):
        _private_directory(os.fstat(self.root))
        if (_directory_identity(os.fstat(self.root)) != self.identity
                or _directory_identity(path(self.state).lstat()) != self.identity):
            raise BackupFileError("state_invalid")
        for name, descriptor in self.directories.items():
            current = _stat(self.root, name)
            if current is None:
                raise BackupFileError("state_invalid")
            _private_directory(current)
            if _directory_identity(current) != _directory_identity(os.fstat(descriptor)):
                raise BackupFileError("state_invalid")

    def folder(self, name, *, create=False):
        if name not in {ACTIVE, ARCHIVED}:
            raise BackupFileError("invalid_request")
        self.check()
        if name in self.directories:
            return self.directories[name]
        before = _stat(self.root, name)
        if before is None:
            if not create:
                return None
            try:
                os.mkdir(name, mode=0o700, dir_fd=self.root)
            except FileExistsError:
                pass
            before = _stat(self.root, name)
            if before is None:
                raise BackupFileError("state_invalid")
            os.fsync(self.root)
        _private_directory(before)
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=self.root)
        try:
            if _directory_identity(os.fstat(fd)) != _directory_identity(before):
                raise BackupFileError("state_invalid")
            self.directories[name] = fd
            self.check()
        except BaseException:
            self.directories.pop(name, None)
            os.close(fd)
            raise
        return fd

    def close(self):
        error = None
        for descriptor in [*self.directories.values(), self.root]:
            try:
                os.close(descriptor)
            except BaseException as problem:
                # A failed close may already have closed this descriptor;
                # never retry it or skip closing the remaining owned handles.
                if error is None:
                    error = problem
        self.directories.clear()
        if error is not None:
            raise error


@contextlib.contextmanager
def _storage(state):
    storage = None
    try:
        try:
            storage = _Storage(state)
            try:
                yield storage
            except BackupFileError as error:
                if error.mutation_started:
                    storage.mutation_started = True
                raise
        finally:
            if storage is not None:
                storage.close()
    except BackupFileError:
        if storage is not None and storage.mutation_started:
            raise BackupFileError("operation_result_unknown", mutation_started=True) from None
        raise
    except Exception:
        if storage is not None and storage.mutation_started:
            raise BackupFileError("operation_result_unknown", mutation_started=True) from None
        raise BackupFileError("state_invalid") from None


@contextlib.contextmanager
def _verified(directory, name, size, sha256):
    if directory is None:
        raise BackupFileError("backup_not_found")
    before = _stat(directory, name)
    if before is None:
        raise BackupFileError("backup_not_found")
    _regular(before, size=size)
    fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=directory)
    try:
        if audit_recovery._signature(os.fstat(fd)) != audit_recovery._signature(before):
            raise BackupFileError("backup_unavailable")
        _hash_fd(fd, size, sha256)
        _same_file(directory, name, fd, before, exact=True)
        yield fd, before
    finally:
        os.close(fd)


def _hash_fd(fd, size, sha256, *, links=1):
    before = os.fstat(fd)
    _regular(before, size=size, links=links)
    os.lseek(fd, 0, os.SEEK_SET)
    digest, count = hashlib.sha256(), 0
    while chunk := os.read(fd, CHUNK):
        count += len(chunk)
        if count > size:
            raise BackupFileError("backup_unavailable")
        digest.update(chunk)
    if (count != size or not hmac.compare_digest(digest.hexdigest(), sha256)
            or audit_recovery._signature(os.fstat(fd)) != audit_recovery._signature(before)):
        raise BackupFileError("backup_unavailable")


def _transit(directory, identifier):
    if directory is None:
        return False
    prefixes = (".red-magic-transfer-" + identifier + "-", ".red-magic-import-" + identifier + "-")
    return any(name.startswith(prefixes) for name in os.listdir(directory))


def _absent(directory, name):
    return directory is None or _stat(directory, name) is None


def _no_transit(storage, identifier):
    if any(_transit(storage.folder(folder), identifier) for folder in (ACTIVE, ARCHIVED)):
        raise BackupFileError("backup_unavailable")


def _space(storage, size):
    storage.check()
    try:
        free = shutil.disk_usage(storage.state / ACTIVE).free
        if type(free) is not int or free < 0:
            raise ValueError()
    except (OSError, ValueError, TypeError, AttributeError):
        raise BackupFileError("space_unavailable") from None
    if free < size + RESERVE:
        raise BackupFileError("insufficient_space")


def _stream_piece(stream, requested):
    try:
        value = stream.read(requested)
    except Exception as error:
        reason = getattr(error, "reason", None)
        if isinstance(error, TimeoutError) or reason in {"backup_upload_timeout", "import_timeout"}:
            raise BackupFileError("import_timeout") from None
        if reason in {"backup_upload_incomplete", "import_incomplete"}:
            raise BackupFileError("import_incomplete") from None
        raise BackupFileError("backup_failed") from None
    if not isinstance(value, bytes) or not value:
        raise BackupFileError("import_incomplete")
    if len(value) > requested:
        raise BackupFileError("import_too_large")
    return value


def import_backup(state, backup_id, stream, *, size, passphrase):
    """Receive exactly ``size`` ciphertext bytes and publish a verified backup.

    The caller bounds the stream to this upload body and supplies network
    deadlines. This function never reads past that body or closes the caller's
    stream. Its result is the existing six-field portal registration record.
    """
    identifier, filename = _id(backup_id), _name(backup_id)
    _size(size, upload=True)
    if not callable(getattr(stream, "read", None)):
        raise BackupFileError("invalid_request")
    try:
        audit_recovery._password(passphrase)
    except audit_recovery.AuditRecoveryError:
        raise BackupFileError("invalid_passphrase") from None
    with _storage(state) as storage:
        active = storage.folder(ACTIVE, create=True)
        archived = storage.folder(ARCHIVED)
        if not _absent(active, filename) or not _absent(archived, filename):
            raise BackupFileError("output_exists")
        _no_transit(storage, identifier)
        _space(storage, size)
        temporary = ".red-magic-import-" + identifier + "-" + uuid.uuid4().hex + ".partial"
        fd, mutated = None, False
        try:
            fd = os.open(temporary, os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_NONBLOCK,
                         0o600, dir_fd=active)
            remaining, digest = size, hashlib.sha256()
            while remaining:
                chunk = _stream_piece(stream, min(CHUNK, remaining))
                remaining -= len(chunk)
                digest.update(chunk)
                offset = 0
                while offset < len(chunk):
                    written = os.write(fd, chunk[offset:])
                    if written <= 0:
                        raise BackupFileError("backup_failed")
                    offset += written
            os.fsync(fd)
            before = _same_file(active, temporary, fd)
            storage.check()
            try:
                inspected = audit_recovery.inspect_backup(storage.state / ACTIVE / temporary, passphrase)
            except audit_recovery.AuditRecoveryError as error:
                reason = error.reason if error.reason in {"invalid_passphrase", "decryption_failed"} else "invalid_archive"
                raise BackupFileError(reason) from None
            if (inspected["archive"]["identity"] != list(audit_recovery._signature(before))
                    or inspected["archive"]["size"] != size
                    or not hmac.compare_digest(inspected["archive"]["sha256"], digest.hexdigest())):
                raise BackupFileError("backup_unavailable")
            _same_file(active, temporary, fd, before, exact=True)
            storage.check()
            if not _absent(archived, filename):
                raise BackupFileError("output_exists")
            # link is an atomic non-overwriting publication. Conservatively
            # classify unexpected errors around this boundary as uncertain.
            mutated = True
            storage.mutation_started = True
            try:
                os.link(temporary, filename, src_dir_fd=active, dst_dir_fd=active, follow_symlinks=False)
            except FileExistsError:
                mutated = False
                storage.mutation_started = False
                raise BackupFileError("output_exists") from None
            _same_file(active, filename, fd, before, links=2)
            _same_file(active, temporary, fd, before, links=2)
            os.unlink(temporary, dir_fd=active)
            temporary = None
            _same_file(active, filename, fd, before)
            os.fsync(fd)
            os.fsync(active)
            storage.check()
            if not _absent(archived, filename):
                raise BackupFileError("backup_unavailable")
            return {"backup_id": identifier, "filename": filename, "size": size,
                    "sha256": digest.hexdigest(), "files": inspected["files"], "created_at": inspected["created_at"]}
        except BackupFileError as error:
            if mutated:
                raise BackupFileError("operation_result_unknown", mutation_started=True) from None
            raise error
        except Exception:
            raise BackupFileError("operation_result_unknown" if mutated else "backup_failed",
                                  mutation_started=mutated) from None
        finally:
            try:
                if temporary is not None and fd is not None and not mutated:
                    _same_file(active, temporary, fd)
                    os.unlink(temporary, dir_fd=active)
                    os.fsync(active)
            except Exception:
                raise BackupFileError("operation_result_unknown", mutation_started=True) from None
            finally:
                if fd is not None:
                    os.close(fd)


def _stage(directory, identifier):
    name = ".red-magic-transfer-" + identifier + "-" + uuid.uuid4().hex
    os.mkdir(name, mode=0o700, dir_fd=directory)
    before = _stat(directory, name)
    _private_directory(before)
    fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=directory)
    if _directory_identity(os.fstat(fd)) != _directory_identity(before):
        os.close(fd)
        raise BackupFileError("backup_unavailable")
    return name, fd


def _remove_empty_stage(directory, stage, fd):
    named = _stat(directory, stage)
    if named is None or _directory_identity(named) != _directory_identity(os.fstat(fd)):
        raise BackupFileError("backup_unavailable")
    os.rmdir(stage, dir_fd=directory)


def _claim(storage, directory, stage_fd, filename, fd, baseline):
    storage.check()
    _same_file(directory, filename, fd, baseline, exact=True)
    # The private, exclusively created staging directory is empty. Rename
    # before unlinking so a source-name replacement is preserved, never
    # deleted merely because the old file descriptor verified successfully.
    os.rename(filename, filename, src_dir_fd=directory, dst_dir_fd=stage_fd)
    current = _same_file(stage_fd, filename, fd, baseline)
    os.fsync(stage_fd)
    os.fsync(directory)
    return current


def move_backup(state, backup_id, *, source, expected_size, expected_sha256):
    """Archive/unarchive one registered file without overwriting either slot."""
    identifier, filename = _id(backup_id), _name(backup_id)
    _expected(expected_size, expected_sha256)
    if not isinstance(source, str) or source not in {"active", "archived"}:
        raise BackupFileError("invalid_request")
    original, target = (ACTIVE, ARCHIVED) if source == "active" else (ARCHIVED, ACTIVE)
    with _storage(state) as storage:
        source_dir, target_dir = storage.folder(original), storage.folder(target, create=True)
        _no_transit(storage, identifier)
        if not _absent(target_dir, filename):
            raise BackupFileError("output_exists")
        if source_dir is not None and os.fstat(source_dir).st_dev != os.fstat(target_dir).st_dev:
            raise BackupFileError("backup_unavailable")
        with _verified(source_dir, filename, expected_size, expected_sha256) as (fd, baseline):
            stage, stage_fd, mutated = None, None, False
            try:
                stage, stage_fd = _stage(source_dir, identifier)
                storage.check()
                _same_file(source_dir, filename, fd, baseline, exact=True)
                if not _absent(target_dir, filename):
                    raise BackupFileError("output_exists")
                mutated = True
                storage.mutation_started = True
                current = _claim(storage, source_dir, stage_fd, filename, fd, baseline)
                _hash_fd(fd, expected_size, expected_sha256)
                _same_file(stage_fd, filename, fd, current, exact=True)
                storage.check()
                if not _absent(source_dir, filename):
                    raise BackupFileError("backup_unavailable")
                os.link(filename, filename, src_dir_fd=stage_fd, dst_dir_fd=target_dir, follow_symlinks=False)
                _same_file(target_dir, filename, fd, current, links=2)
                _same_file(stage_fd, filename, fd, current, links=2)
                os.fsync(fd)
                os.fsync(target_dir)
                os.unlink(filename, dir_fd=stage_fd)
                _same_file(target_dir, filename, fd, current)
                os.fsync(fd)
                os.fsync(stage_fd)
                _remove_empty_stage(source_dir, stage, stage_fd)
                stage = None
                os.fsync(source_dir)
                os.fsync(target_dir)
                storage.check()
                if not _absent(source_dir, filename):
                    raise BackupFileError("backup_unavailable")
                return {"backup_id": identifier, "filename": filename, "storage": "archived" if source == "active" else "active",
                        "size": expected_size, "sha256": expected_sha256}
            except Exception as error:
                if mutated:
                    raise BackupFileError("operation_result_unknown", mutation_started=True) from None
                if isinstance(error, BackupFileError):
                    raise
                raise BackupFileError("backup_failed") from None
            finally:
                try:
                    if stage is not None and stage_fd is not None and not mutated:
                        _remove_empty_stage(source_dir, stage, stage_fd)
                        os.fsync(source_dir)
                finally:
                    if stage_fd is not None:
                        os.close(stage_fd)


def delete_backup(state, backup_id, *, expected_size, expected_sha256, missing_ok=False):
    """Delete only the explicitly registered archived file, never its active slot.

    ``already_missing`` authorizes the caller to remove only its ledger entry.
    A same-ID active file or an interrupted transfer prevents this result.
    """
    identifier, filename = _id(backup_id), _name(backup_id)
    _expected(expected_size, expected_sha256)
    if type(missing_ok) is not bool:
        raise BackupFileError("invalid_request")
    with _storage(state) as storage:
        active, archived = storage.folder(ACTIVE), storage.folder(ARCHIVED)
        _no_transit(storage, identifier)
        if not _absent(active, filename):
            raise BackupFileError("backup_unavailable")
        if _absent(archived, filename):
            if not missing_ok:
                raise BackupFileError("backup_not_found")
            storage.check()
            if not _absent(active, filename) or not _absent(archived, filename):
                raise BackupFileError("backup_unavailable")
            return {"backup_id": identifier, "filename": filename, "status": "deleted", "already_missing": True}
        with _verified(archived, filename, expected_size, expected_sha256) as (fd, baseline):
            stage, stage_fd, mutated = None, None, False
            try:
                stage, stage_fd = _stage(archived, identifier)
                storage.check()
                _same_file(archived, filename, fd, baseline, exact=True)
                if not _absent(active, filename):
                    raise BackupFileError("backup_unavailable")
                mutated = True
                storage.mutation_started = True
                current = _claim(storage, archived, stage_fd, filename, fd, baseline)
                _hash_fd(fd, expected_size, expected_sha256)
                if not _absent(active, filename):
                    raise BackupFileError("backup_unavailable")
                _same_file(stage_fd, filename, fd, current, exact=True)
                storage.check()
                os.unlink(filename, dir_fd=stage_fd)
                os.fsync(stage_fd)
                _remove_empty_stage(archived, stage, stage_fd)
                stage = None
                os.fsync(archived)
                storage.check()
                if not _absent(active, filename) or not _absent(archived, filename):
                    raise BackupFileError("backup_unavailable")
                return {"backup_id": identifier, "filename": filename, "status": "deleted", "already_missing": False}
            except Exception as error:
                if mutated:
                    raise BackupFileError("operation_result_unknown", mutation_started=True) from None
                if isinstance(error, BackupFileError):
                    raise
                raise BackupFileError("backup_failed") from None
            finally:
                try:
                    if stage is not None and stage_fd is not None and not mutated:
                        _remove_empty_stage(archived, stage, stage_fd)
                        os.fsync(archived)
                finally:
                    if stage_fd is not None:
                        os.close(stage_fd)


def storage_status(state, backup_id, *, expected_size, expected_sha256, verify_hash=False):
    """Read only: classify fixed slots; ordinary listings never hash the files.

    This reports storage evidence, not ledger membership or permission to
    adopt files. Reconciliation must require ``integrity_verified`` and a
    unique active/archived location for an already registered backup.
    """
    identifier, filename = _id(backup_id), _name(backup_id)
    _expected(expected_size, expected_sha256)
    if type(verify_hash) is not bool:
        raise BackupFileError("invalid_request")
    with _storage(state) as storage:
        folders = {"active": storage.folder(ACTIVE), "archived": storage.folder(ARCHIVED)}
        entries = {key: None if fd is None else _stat(fd, filename) for key, fd in folders.items()}
        locations = [key for key, value in entries.items() if value is not None]
        result = {"storage": "missing", "active_exists": entries["active"] is not None,
                  "archived_exists": entries["archived"] is not None, "integrity_verified": False}
        if any(_transit(fd, identifier) for fd in folders.values()) or len(locations) > 1:
            result["storage"] = "ambiguous"
        elif locations:
            location = locations[0]
            try:
                _regular(entries[location], size=expected_size)
                if verify_hash:
                    with _verified(folders[location], filename, expected_size, expected_sha256):
                        pass
                    result["integrity_verified"] = True
                result["storage"] = location
            except (BackupFileError, OSError):
                result["storage"] = "ambiguous"
        storage.check()
        return result
