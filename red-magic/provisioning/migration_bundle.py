"""Portable encrypted data migration, with no executable or credential activation.

The container authenticates a bounded manifest and exact member bytes. Central
data uses the existing consistent audit snapshot and restore verifier. Projects
use the existing safe, two-pass capture policy. Workspace history remains an
inert archive; live sessions and unfinished delivery queues are never replayed.
"""
from __future__ import annotations

import base64
import contextlib
import ctypes
import errno
import gzip
import hashlib
import os
from pathlib import Path
import platform
import re
import shutil
import stat
import struct
import tempfile
import time
import uuid

from integrations import cc_desk
from provisioning import audit_recovery as audit, desk_recovery as history, project_recovery as project_data
from provisioning.common import SetupError, json_object, lock, path, private_dir, read_private, write_json


FORMAT = "red-magic-migration-bundle-v1"
MAGIC = b"RED-MAGIC-MIGRATION-1\n"
PLAIN_MAGIC = b"RED-MAGIC-MIGRATION-INVENTORY-1\n"
MAX_TOTAL = 2 * 1024 * 1024 * 1024
MAX_MANIFEST = 8 * 1024 * 1024
MAX_ENCRYPTED = MAX_TOTAL + MAX_MANIFEST + 4096
MAX_PROJECTS = 4
CHUNK = 64 * 1024
NAME = re.compile(r"[a-z][a-z0-9_-]{0,31}\Z")
HEX = re.compile(r"[a-f0-9]{64}\Z")
EXCLUDED = ["programs, system services and runtime binaries", "managed upstream, SSH and offsite credential stores",
            "active model, tool or approval tasks", "pending remote transcript and result queues",
            "unselected files and project policy exclusions"]
MESSAGES = {
    "invalid_input": "迁移范围、文件或参数无效，未继续。",
    "invalid_archive": "迁移包的认证、清单或成员校验未通过，未恢复。",
    "archive_changed": "迁移包在预览后变化，请重新预览。",
    "source_running": "迁移需要先停止所选服务；没有自动中断任务。",
    "source_unknown": "不能确认所选服务已停止，未创建迁移包。",
    "pending_delivery": "所选工作区仍有待回传、开放或不完整运行，请先核验并完成回传。",
    "source_changed": "迁移期间源数据改变，未发布迁移包。",
    "output_exists": "目标文件或恢复目录已存在，未覆盖。",
    "capacity_exceeded": "迁移包超过文件数、项目数或 2 GiB 总容量上限。",
    "insufficient_space": "迁移暂存空间不足，未继续。",
    "publication_uncertain": "文件可能已发布但最终持久化未确认，请先核对目标，不要重复覆盖。",
    "operation_failed": "迁移或备份未完成，源安装和任务没有自动改变。",
}


class MigrationError(SetupError):
    def __init__(self, reason):
        self.reason = reason if reason in MESSAGES else "operation_failed"
        super().__init__(MESSAGES[self.reason])


def _directory(value, *, private=True):
    result = path(value)
    info = result.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or info.st_mode & (0o077 if private else 0o022)):
        raise MigrationError("invalid_input")
    return result


def _space(folder, size):
    if shutil.disk_usage(folder).free < size + 64 * 1024 * 1024:
        raise MigrationError("insufficient_space")


def _hash(filename, maximum=MAX_ENCRYPTED):
    try:
        return audit._hash_file(filename, maximum)
    except SetupError:
        raise MigrationError("invalid_input") from None


def _selected(values):
    if values is None:
        return []
    if not isinstance(values, list) or len(values) > MAX_PROJECTS:
        raise MigrationError("invalid_input")
    result, seen, paths = [], set(), []
    for row in values:
        if (not isinstance(row, dict) or set(row) != {"name", "path"}
                or not isinstance(row["name"], str) or not NAME.fullmatch(row["name"]) or row["name"] in seen):
            raise MigrationError("invalid_input")
        source = project_data.project_path(row["path"])
        if any(source.is_relative_to(other) or other.is_relative_to(source) for other in paths):
            raise MigrationError("invalid_input")
        seen.add(row["name"]); paths.append(source)
        result.append({"name": row["name"], "path": source})
    return result


def _stopped(state, role):
    from provisioning import managed_services
    try:
        value = managed_services.status(state, role)
    except SetupError:
        raise MigrationError("source_unknown") from None
    if value.get("status") == "not_installed":
        return
    if value.get("active") is True or value.get("process_id", 0) > 0:
        raise MigrationError("source_running")
    if (value.get("status") not in {"stopped", "disabled"} or value.get("runtime_verified") is not True
            or value.get("active") is not False or value.get("process_id") != 0):
        raise MigrationError("source_unknown")


def _queues_clear(state, instance):
    from provisioning import desk_outbox
    transcript = cc_desk.transcript_status(instance)
    receipts = desk_outbox.status(state)
    if (transcript.get("status") != "clear" or transcript.get("queue_snapshot_complete") is not True
            or any(transcript.get(key) != 0 for key in ("pending", "open_runs", "incomplete_runs"))
            or receipts.get("status") != "clear" or receipts.get("queue_snapshot_complete") is not True
            or receipts.get("valid_pending") != 0):
        raise MigrationError("pending_delivery")
    return {"transcript_queue_verified_empty": True, "result_queue_verified_empty": True,
            "central_delivery_verified": False}


def _header(stream, size, passphrase):
    if audit._read_exact(stream, len(MAGIC)) != MAGIC:
        raise MigrationError("invalid_archive")
    length_bytes = audit._read_exact(stream, 4)
    length = struct.unpack(">I", length_bytes)[0]
    if not 1 <= length <= 2048:
        raise MigrationError("invalid_archive")
    raw = audit._read_exact(stream, length)
    value = json_object(raw)
    if (set(value) != {"schema", "format", "cipher", "kdf", "nonce"} or type(value.get("schema")) is not int
            or value["schema"] != 1 or value.get("format") != FORMAT or value.get("cipher") != "AES-256-GCM"):
        raise MigrationError("invalid_archive")
    kdf = value.get("kdf")
    if (not isinstance(kdf, dict) or set(kdf) != {"name", "n", "r", "p", "salt"}
            or kdf.get("name") != "scrypt" or any(type(kdf.get(key)) is not int for key in ("n", "r", "p"))
            or (kdf["n"], kdf["r"], kdf["p"]) != (audit.SCRYPT_N, audit.SCRYPT_R, audit.SCRYPT_P)):
        raise MigrationError("invalid_archive")
    salt = base64.b64decode(kdf["salt"], validate=True)
    nonce = base64.b64decode(value["nonce"], validate=True)
    if len(salt) != 16 or len(nonce) != 12:
        raise MigrationError("invalid_archive")
    offset = len(MAGIC) + 4 + length
    if not 1 <= size - offset - 16 <= MAX_TOTAL + MAX_MANIFEST + 128:
        raise MigrationError("invalid_archive")
    stream.seek(size - 16); tag = audit._read_exact(stream, 16)
    stream.seek(offset)
    return {"offset": offset, "size": size - offset - 16, "key": audit._derive(passphrase, salt),
            "nonce": nonce, "tag": tag, "aad": MAGIC + length_bytes + raw}


def _validate_manifest(value):
    fields = {"schema", "format", "created_at", "bundle_id", "purpose", "audit", "history", "projects", "entries", "excluded"}
    if (set(value) != fields or type(value.get("schema")) is not int or value["schema"] != 1
            or value.get("format") != FORMAT or value.get("purpose") not in {"migration", "backup"}
            or type(value.get("created_at")) is not int or not 0 <= value["created_at"] < 2**53
            or not isinstance(value.get("bundle_id"), str) or not re.fullmatch(r"[a-f0-9]{32}", value["bundle_id"])
            or value.get("excluded") != EXCLUDED or not isinstance(value.get("projects"), list)
            or len(value["projects"]) > MAX_PROJECTS):
        raise MigrationError("invalid_archive")
    expected = {}
    if value["audit"] is not None:
        if not isinstance(value["audit"], dict) or set(value["audit"]) != {"content_scope"}:
            raise MigrationError("invalid_archive")
        audit._validated_scope(value["audit"]["content_scope"])
        expected["central/audit.rma"] = None
    if value["history"] is not None:
        item = value["history"]
        if (not isinstance(item, dict) or set(item) != {"customer_id", "binding_id", "audit_origin_sha256", "queues"}
                or any(not isinstance(item.get(k), str) or not cc_desk.NAME.fullmatch(item[k]) for k in ("customer_id", "binding_id"))
                or not isinstance(item.get("audit_origin_sha256"), str) or not HEX.fullmatch(item["audit_origin_sha256"])
                or item.get("queues") != {"transcript_queue_verified_empty": True, "result_queue_verified_empty": True,
                                          "central_delivery_verified": False}):
            raise MigrationError("invalid_archive")
        expected["workspace/history.rmh"] = None
    names = set()
    for item in value["projects"]:
        if (not isinstance(item, dict) or set(item) != {"name", "manifest"}
                or not isinstance(item.get("name"), str) or not NAME.fullmatch(item["name"]) or item["name"] in names):
            raise MigrationError("invalid_archive")
        names.add(item["name"])
        manifest = project_data._validate_manifest(item["manifest"])
        for row in manifest["entries"]:
            if row["type"] == "file":
                expected["projects/" + item["name"] + "/" + row["path"]] = {"size": row["size"], "sha256": row["sha256"]}
    if value["audit"] is None and value["history"] is None and not value["projects"]:
        raise MigrationError("invalid_archive")
    entries = value["entries"]
    if not isinstance(entries, list) or len(entries) != len(expected) or len(entries) > 40002:
        raise MigrationError("invalid_archive")
    seen, total = set(), 0
    for row in entries:
        if (not isinstance(row, dict) or set(row) != {"path", "size", "sha256"}
                or not isinstance(row.get("path"), str) or row["path"] not in expected or row["path"] in seen
                or type(row.get("size")) is not int or not 0 <= row["size"] <= MAX_TOTAL
                or not isinstance(row.get("sha256"), str) or not HEX.fullmatch(row["sha256"])):
            raise MigrationError("invalid_archive")
        if expected[row["path"]] is not None and expected[row["path"]] != {"size": row["size"], "sha256": row["sha256"]}:
            raise MigrationError("invalid_archive")
        total += row["size"]; seen.add(row["path"])
    if total > MAX_TOTAL:
        raise MigrationError("capacity_exceeded")
    return value


def _manifest(reader):
    if audit._read_exact(reader, len(PLAIN_MAGIC)) != PLAIN_MAGIC:
        raise MigrationError("invalid_archive")
    size = struct.unpack(">I", audit._read_exact(reader, 4))[0]
    if not 1 <= size <= MAX_MANIFEST:
        raise MigrationError("invalid_archive")
    return _validate_manifest(json_object(audit._read_exact(reader, size)))


def _members(reader, manifest, destination=None):
    for row in manifest["entries"]:
        digest, remaining = hashlib.sha256(), row["size"]
        with contextlib.ExitStack() as stack:
            output = None
            if destination is not None:
                file = destination / row["path"]
                private_dir(file.parent)
                fd = os.open(file, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
                output = stack.enter_context(os.fdopen(fd, "wb"))
            while remaining:
                data = audit._read_exact(reader, min(CHUNK, remaining))
                digest.update(data); remaining -= len(data)
                if output is not None:
                    output.write(data)
            if output is not None:
                output.flush(); os.fsync(output.fileno())
        if digest.hexdigest() != row["sha256"]:
            raise MigrationError("invalid_archive")
    if reader.read(1):
        raise MigrationError("invalid_archive")


@contextlib.contextmanager
def _verified(archive, passphrase, expected=None):
    filename = path(archive)
    metadata, signature = _hash(filename)
    if expected is not None:
        if not isinstance(expected, dict) or set(expected) != {"size", "sha256"} or expected != metadata:
            raise MigrationError("archive_changed")
    fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as source:
        if audit._signature(os.fstat(source.fileno())) != signature:
            raise MigrationError("archive_changed")
        header = _header(source, metadata["size"], passphrase)
        reader = audit._reader(source, header)
        manifest = _manifest(reader); _members(reader, manifest)
        # Authentication completed before any caller can extract plaintext.
        if not reader.finalized:
            raise MigrationError("invalid_archive")
        yield source, header, manifest, metadata
        if (audit._signature(os.fstat(source.fileno())) != signature
                or audit._signature(filename.lstat()) != signature):
            raise MigrationError("archive_changed")


def _write(output, passphrase, manifest, files):
    raw_manifest = audit._canonical(_validate_manifest(manifest))
    if len(raw_manifest) > MAX_MANIFEST:
        raise MigrationError("capacity_exceeded")
    Cipher, algorithms, modes, _ = audit._crypto()
    salt, nonce = os.urandom(16), os.urandom(12)
    header = {"schema": 1, "format": FORMAT, "cipher": "AES-256-GCM",
              "kdf": {"name": "scrypt", "n": audit.SCRYPT_N, "r": audit.SCRYPT_R, "p": audit.SCRYPT_P,
                      "salt": base64.b64encode(salt).decode()}, "nonce": base64.b64encode(nonce).decode()}
    raw = audit._canonical(header); aad = MAGIC + struct.pack(">I", len(raw)) + raw
    cipher = Cipher(algorithms.AES(audit._derive(passphrase, salt)), modes.GCM(nonce)).encryptor()
    cipher.authenticate_additional_data(aad)
    fd = os.open(output, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(aad)
        stream.write(cipher.update(PLAIN_MAGIC + struct.pack(">I", len(raw_manifest)) + raw_manifest))
        for row in manifest["entries"]:
            file, signature = files[row["path"]]
            if audit._signature(file.lstat()) != signature:
                raise MigrationError("source_changed")
            fd = os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as source:
                if audit._signature(os.fstat(source.fileno())) != signature:
                    raise MigrationError("source_changed")
                digest, length = hashlib.sha256(), 0
                while data := source.read(CHUNK):
                    length += len(data)
                    if length > row["size"]:
                        raise MigrationError("source_changed")
                    digest.update(data); stream.write(cipher.update(data))
                if (length != row["size"] or digest.hexdigest() != row["sha256"]
                        or audit._signature(os.fstat(source.fileno())) != signature):
                    raise MigrationError("source_changed")
        stream.write(cipher.finalize()); stream.write(cipher.tag)
        stream.flush(); os.fsync(stream.fileno())


def _public(manifest, archive):
    return {"schema": 1, "format": FORMAT, "bundle_id": manifest["bundle_id"], "purpose": manifest["purpose"],
            "created_at": manifest["created_at"], "archive": archive, "files": len(manifest["entries"]),
            "content_bytes": sum(row["size"] for row in manifest["entries"]),
            "central": manifest["audit"], "workspace_history": manifest["history"],
            "projects": [{"name": item["name"], "files": sum(row["type"] == "file" for row in item["manifest"]["entries"]),
                          "excluded_count": len(item["manifest"]["excluded"])} for item in manifest["projects"]],
            "excluded": EXCLUDED, "global_application_transaction": False,
            "service_started": False, "model_replayed": False, "live_workspace_restored": False}


def create_bundle(output_file, passphrase, *, audit_state_dir=None, desk_state_dir=None, projects=None, purpose="migration"):
    """Create an exclusive encrypted bundle. Migration requires stopped services.

    Backup allows an online central SQLite snapshot. Optional workspace history
    always requires stopped execution and verified empty pending queues. Projects
    must remain unchanged until the complete bundle has been sealed.
    """
    output = path(output_file); published = False
    try:
        audit._password(passphrase)
        if purpose not in {"migration", "backup"}:
            raise MigrationError("invalid_input")
        selected = _selected(projects)
        if not audit_state_dir and not desk_state_dir and not selected:
            raise MigrationError("invalid_input")
        parent = _directory(output.parent, private=False)
        if output.exists():
            raise MigrationError("output_exists")
        for item in selected:
            if output.is_relative_to(item["path"]):
                raise MigrationError("invalid_input")
        manifest = {"schema": 1, "format": FORMAT, "created_at": int(time.time()), "bundle_id": uuid.uuid4().hex,
                    "purpose": purpose, "audit": None, "history": None, "projects": [], "entries": [], "excluded": EXCLUDED}
        with contextlib.ExitStack() as locks:
            audit_state = _directory(audit_state_dir) if audit_state_dir else None
            control_roots = ([audit_state] if audit_state else []) + ([path(desk_state_dir)] if desk_state_dir else [])
            if any(item["path"].is_relative_to(control) or control.is_relative_to(item["path"])
                   for item in selected for control in control_roots):
                raise MigrationError("invalid_input")
            if audit_state and any(output.is_relative_to(audit_state / name) for name in ("data", "customers", "semantic-review")):
                raise MigrationError("invalid_input")
            if desk_state_dir and output.is_relative_to(path(desk_state_dir) / "instance"):
                raise MigrationError("invalid_input")
            if audit_state and purpose == "migration":
                _stopped(audit_state, "audit")
                locks.enter_context(lock(audit_state / "service-lock"))
            desk = locks.enter_context(history._stopped_instance(desk_state_dir)) if desk_state_dir else None
            queues = _queues_clear(desk[0], desk[1]) if desk else None
            with tempfile.TemporaryDirectory(prefix=".red-magic-migrate-", dir=parent) as temporary:
                stage = Path(temporary); stage.chmod(0o700)
                payload = private_dir(stage / "payload"); files, captures = {}, []
                if audit_state:
                    private_dir(payload / "central")
                    result = audit.create_backup(audit_state, payload / "central/audit.rma", passphrase)
                    manifest["audit"] = {"content_scope": result["content_scope"]}
                if desk:
                    private_dir(payload / "workspace")
                    export_dir = private_dir(stage / "history-export")
                    export = history._Export(export_dir)
                    history._snapshot_database(desk[1], export_dir, export)
                    history._native_files(desk[1], export_dir, export)
                    history_manifest = {"schema": 1, "format": history.FORMAT, "scope": history.SCOPE,
                        "created_at": int(time.time()), **desk[2], "upstream_commit": cc_desk.COMMIT,
                        "counts": export.counts, "entries": export.entries, "excluded": history.EXCLUDED}
                    history._write_encrypted(payload / "workspace/history.rmh", passphrase, history_manifest, export_dir)
                    history.inspect_backup(payload / "workspace/history.rmh", passphrase)
                    manifest["history"] = {**desk[2], "queues": queues}
                for item in selected:
                    target = private_dir(payload / "projects" / item["name"])
                    project_manifest, signature = project_data._manifest(item["path"], target)
                    manifest["projects"].append({"name": item["name"], "manifest": project_manifest})
                    captures.append((item["path"], signature))
                for file in sorted(payload.rglob("*")):
                    if file.is_dir():
                        continue
                    metadata, signature = _hash(file, MAX_TOTAL)
                    name = file.relative_to(payload).as_posix()
                    manifest["entries"].append({"path": name, **metadata}); files[name] = (file, signature)
                total = sum(row["size"] for row in manifest["entries"])
                _validate_manifest(manifest); _space(parent, total + MAX_MANIFEST)
                candidate = stage / "bundle.rmm"
                _write(candidate, passphrase, manifest, files)
                preview = inspect_bundle(candidate, passphrase)
                for source, signature in captures:
                    if project_data._capture(source) != signature:
                        raise MigrationError("source_changed")
                if desk and _queues_clear(desk[0], desk[1]) != queues:
                    raise MigrationError("source_changed")
                if audit_state and purpose == "migration":
                    _stopped(audit_state, "audit")
                published = True
                try:
                    os.link(candidate, output, follow_symlinks=False)
                except FileExistsError:
                    published = False
                    raise MigrationError("output_exists") from None
                candidate.unlink()
                _sync_dir(parent)
                return {**preview, "status": "encrypted", "backup_file": str(output)}
    except MigrationError:
        if published:
            raise MigrationError("publication_uncertain") from None
        raise
    except (OSError, ValueError, TypeError, SetupError, EOFError):
        raise MigrationError("publication_uncertain" if published else "operation_failed") from None


def inspect_bundle(backup_file, passphrase):
    try:
        audit._password(passphrase)
        with _verified(backup_file, passphrase) as (_, _, manifest, metadata):
            return {**_public(manifest, metadata), "status": "verified", "central_database_semantics_verified": False}
    except MigrationError:
        raise
    except (OSError, ValueError, TypeError, SetupError, EOFError):
        raise MigrationError("invalid_archive") from None


def _sync_dir(folder):
    fd = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _publish(source, destination):
    """Atomic no-replace publication on the supported Linux and macOS hosts."""
    library = ctypes.CDLL(None, use_errno=True)
    if platform.system() == "Linux":
        rename = getattr(library, "renameat2", None); flag = 1
    elif platform.system() == "Darwin":
        rename = getattr(library, "renameatx_np", None); flag = 4  # RENAME_EXCL
    else:
        rename = None
    if rename is None:
        raise MigrationError("operation_failed")
    fd = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
        rename.restype = ctypes.c_int
        if rename(fd, os.fsencode(source.name), fd, os.fsencode(destination.name), flag) != 0:
            error = ctypes.get_errno()
            if error in {errno.EEXIST, errno.ENOTEMPTY}:
                raise MigrationError("output_exists")
            raise OSError(error, "migration publication failed")
        os.fsync(fd)
    finally:
        os.close(fd)


def _restore_history(archive, passphrase, destination, expected):
    destination.mkdir(mode=0o700)
    with history._verified_archive(archive, passphrase) as (source, header, identity):
        reader = audit._reader(source, header)
        with gzip.GzipFile(fileobj=reader, mode="rb") as zipped:
            manifest = history._manifest(zipped)
            if any(manifest[k] != expected[k] for k in ("customer_id", "binding_id", "audit_origin_sha256")):
                raise MigrationError("invalid_archive")
            history._members(zipped, manifest, destination)
        while reader.read(CHUNK):
            pass
    from provisioning.desk_history_viewer import create_viewer
    create_viewer(destination, manifest)
    return {"status": "restored_read_only", "customer_id": expected["customer_id"],
            "source_binding_id": expected["binding_id"], "new_workspace_binding_required": True,
            "native_resume_supported": False, "credentials_restored": False}


def restore_bundle(backup_file, destination, passphrase, *, expected_archive=None):
    """Restore data into a new private directory; do not start any service."""
    output = path(destination); stage = None; published = False
    try:
        audit._password(passphrase)
        parent = _directory(output.parent, private=False)
        if output.exists():
            raise MigrationError("output_exists")
        with _verified(backup_file, passphrase, expected_archive) as (source, header, manifest, metadata):
            total = sum(row["size"] for row in manifest["entries"])
            _space(parent, 3 * total + MAX_MANIFEST)
            stage = Path(tempfile.mkdtemp(prefix=".red-magic-migration-restore-", dir=parent))
            payload = private_dir(stage / "payload")
            reader = audit._reader(source, header)
            if _manifest(reader) != manifest:
                raise MigrationError("archive_changed")
            _members(reader, manifest, payload)
        result = {**_public(manifest, metadata), "status": "restored_stopped", "destination": str(output),
                  "activation_required": True, "source_installation_modified": False,
                  "old_remote_source_credentials_revoked": False, "source_cutover_required": True,
                  "offsite_schedule_restored": False, "projects_verified": [], "history_restore": None,
                  "central_restore": None}
        if manifest["audit"] is not None:
            restored = audit.restore_backup(payload / "central/audit.rma", stage / "audit", passphrase)
            config = json_object(read_private(stage / "audit/installation.json"))
            config["state_dir"] = str(output / "audit")
            write_json(stage / "audit/installation.json", config)
            if restored["content_scope"] != manifest["audit"]["content_scope"]:
                raise MigrationError("invalid_archive")
            result["central_restore"] = {key: restored[key] for key in (
                "status", "old_credentials_revoked", "new_customer_consent_required", "semantic_review_enabled",
                "service_started", "upstream_requests_sent", "content_scope", "transcript_integrity")}
            result["central_restore"]["admin_file"] = str(output / "audit/admin.connection.json")
        if manifest["history"] is not None:
            result["history_restore"] = _restore_history(payload / "workspace/history.rmh", passphrase,
                                                          stage / "workspace-history", manifest["history"])
        for item in manifest["projects"]:
            target = private_dir(stage / "projects" / item["name"])
            source_project = payload / "projects" / item["name"]
            for row in item["manifest"]["entries"]:
                out = target / row["path"]
                if row["type"] == "directory":
                    out.mkdir(mode=0o700)
                else:
                    os.rename(source_project / row["path"], out)
                    out.chmod(0o700 if row["executable"] else 0o600)
            entries, excluded, _, _ = project_data._capture(target)
            if entries != item["manifest"]["entries"] or excluded:
                raise MigrationError("invalid_archive")
            result["projects_verified"].append({"name": item["name"], "destination": str(output / "projects" / item["name"])})
        shutil.rmtree(payload)
        write_json(stage / "migration.json", result)
        audit._sync_directories(stage)
        published = True
        try:
            _publish(stage, output)
        except MigrationError as exc:
            if exc.reason == "output_exists":
                published = False
            raise
        stage = None
        return result
    except MigrationError:
        if published:
            raise MigrationError("publication_uncertain") from None
        raise
    except (OSError, ValueError, TypeError, SetupError, EOFError):
        raise MigrationError("publication_uncertain" if published else "invalid_archive") from None
    finally:
        if stage is not None and stage.exists():
            shutil.rmtree(stage)
