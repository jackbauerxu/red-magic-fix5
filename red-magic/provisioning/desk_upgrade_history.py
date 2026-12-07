"""Explicit preservation-only archiving of older workspace upgrade history.

The latest upgrade and every non-terminal or unverified record remain in place.
Only a complete directory rename between two fixed local directories is used:
there is no deletion, decompression, execution, or reduction in disk usage.
The process-local preview is a short-lived confirmation, not authorization to
ignore the current owner, metadata, instance, or service-state checks.
"""
from __future__ import annotations

from contextlib import ExitStack
import copy
import ctypes
import errno
import hashlib
import json
import os
import platform
import re
import secrets
import stat
import threading
import time

from provisioning import desk_isolation, desk_source_upgrade as upgrade, runtime_repair
from provisioning.common import SetupError, json_object, lock, path, private_dir, read_private


MAX_ARCHIVED = 128
MAX_ENTRIES = 256
MAX_PREVIEWS = 32
PREVIEW_SECONDS = 600
ARCHIVES = "archived-transactions"
IDENTIFIER = re.compile(r"[a-f0-9]{32}\Z")
_tickets = {}
_ticket_lock = threading.RLock()
MESSAGES = {
    "not_prepared": "工作区或升级历史尚未准备，未创建任何客户或历史记录。",
    "state_invalid": "升级历史的格式、归属或目录不正确，未自动接管。",
    "latest_protected": "最近一次升级记录必须保留，不能归档。",
    "unfinished_protected": "尚未结束或无法核验的升级记录不能归档，请先完成原恢复。",
    "archive_full": "归档已达到 128 份，本次没有移动或删除任何历史。",
    "preview_required": "请先查看本次归档预览，再明确确认。",
    "preview_expired": "归档预览已过期或不属于当前进程，请重新查看并确认。",
    "preview_changed": "升级历史或当前安装在确认期间改变，请重新查看，不使用旧预览。",
    "preview_limit": "待确认的归档预览过多，请稍后重新查看。",
    "operation_busy": "工作区仍在运行或有其他管理操作，请先停止后再归档。",
    "unbound": "当前系统用户尚未绑定此客户和记录中心，未自动登记或归档。",
    "archive_conflict": "同一编号在两个位置出现或目标已存在，未覆盖或删除。",
    "atomic_move_unavailable": "当前系统或文件系统不能安全地进行不覆盖归档，原历史保留。",
    "archive_result_unknown": "归档移动或最终同步尚未确认。请保留现场并按原编号核对，不要删除目录。",
}


class HistoryError(SetupError):
    def __init__(self, reason, *, mutation_started=False):
        self.reason = reason if reason in MESSAGES else "state_invalid"
        self.mutation_started = mutation_started
        super().__init__(MESSAGES[self.reason])


def _uid():
    uid = os.geteuid()
    if platform.system() != "Linux" or uid == 0 or os.getuid() != uid:
        raise HistoryError("state_invalid")
    return uid


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False)


def _directory(value, *, missing=False):
    folder = path(value)
    try:
        info = folder.lstat()
    except FileNotFoundError:
        if missing:
            return None
        raise HistoryError("state_invalid") from None
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != _uid() or info.st_mode & 0o077:
        raise HistoryError("state_invalid")
    return folder


def _dir_identity(folder):
    info = _directory(folder).stat()
    return [info.st_dev, info.st_ino, info.st_uid, stat.S_IMODE(info.st_mode)]


def _record_file(file, *, maximum):
    before = path(file).lstat()
    raw = read_private(file, maximum=maximum)
    after = file.lstat()
    fields = lambda info: [info.st_dev, info.st_ino, info.st_uid, info.st_mode,
                           info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns]
    if fields(before) != fields(after):
        raise HistoryError("preview_changed")
    return raw, {"identity": fields(after), "sha256": hashlib.sha256(raw).hexdigest()}


def _context(state_dir, *, missing=False):
    _uid()
    state = path(state_dir)
    if _directory(state, missing=missing) is None:
        return None
    instance = state / "instance"
    if _directory(instance, missing=missing) is None:
        return None
    try:
        instance_raw, instance_file = _record_file(instance / "instance.json", maximum=upgrade.MAX_RECORD)
    except FileNotFoundError:
        if missing:
            return None
        raise
    current = upgrade._instance_record(instance_raw)
    folder = instance / "source-upgrades"
    if _directory(folder, missing=True) is None:
        return {"state": state, "instance": instance, "folder": folder, "current": current, "latest": None}
    latest = upgrade._read(instance)
    if latest is None:
        return {"state": state, "instance": instance, "folder": folder, "current": current, "latest": None}
    latest_raw, latest_file = _record_file(folder / "upgrade.json", maximum=32768)
    if json_object(latest_raw) != latest:
        raise HistoryError("preview_changed")
    active = _directory(folder / "transactions")
    archived = _directory(folder / ARCHIVES, missing=True)
    return {"state": state, "instance": instance, "folder": folder, "current": current, "latest": latest,
            "active": active, "archived": archived, "latest_file": latest_file,
            "instance_file": instance_file,
            "parents": {"state": _dir_identity(state), "instance": _dir_identity(instance),
                        "folder": _dir_identity(folder), "active": _dir_identity(active)}}


def _names(directory):
    if directory is None:
        return []
    entries = list(directory.iterdir())
    if len(entries) > MAX_ENTRIES or any(not IDENTIFIER.fullmatch(entry.name) for entry in entries):
        raise HistoryError("state_invalid")
    for entry in entries:
        _directory(entry)
    return sorted(entry.name for entry in entries)


def _history_record(raw, context, transaction):
    value = json_object(raw)
    fields = {"schema", "format", "instance_dir", "uid", "transaction", "phase", "expected",
              "previous_identity", "candidate_identity", "previous_record_sha256", "candidate_record_sha256",
              "created_at", "updated_at"}
    if (set(value) != fields or type(value.get("schema")) is not int or value["schema"] != 1
            or value.get("format") != upgrade.FORMAT or value.get("instance_dir") != str(context["instance"])
            or type(value.get("uid")) is not int or value["uid"] != _uid() or value.get("transaction") != transaction
            or not isinstance(value.get("phase"), str) or value["phase"] not in upgrade.PHASES
            or not upgrade._valid_expected(value.get("expected"))
            or not upgrade._valid_identity(value.get("previous_identity"))
            or value.get("candidate_identity") is not None and not upgrade._valid_identity(value["candidate_identity"])
            or not isinstance(value.get("previous_record_sha256"), str) or not upgrade.HEX.fullmatch(value["previous_record_sha256"])
            or value.get("candidate_record_sha256") is not None and (
                not isinstance(value["candidate_record_sha256"], str) or not upgrade.HEX.fullmatch(value["candidate_record_sha256"]))
            or value["phase"] not in {"preparing", "failed"} and (
                value["candidate_identity"] is None or value["candidate_record_sha256"] is None)
            or any(type(value.get(key)) is not int or not 0 <= value[key] < 2**53 for key in ("created_at", "updated_at"))):
        raise HistoryError("state_invalid")
    return value


def _boundary_proof(context, folder):
    """Verify saved migration metadata without activating a historical policy.

    The v1 sidecar is optional for older transactions. Its files remain opaque
    preserved artifacts: neither current helper versions nor live execution
    policy are consulted when archiving a terminal upgrade.
    """
    _directory(folder)
    raw, snapshot_file = _record_file(folder / "snapshot.json", maximum=16384)
    value = json_object(raw)
    digests = {"previous_policy_sha256", "candidate_policy_sha256",
               "previous_launcher_sha256", "candidate_launcher_sha256", "resources_sha256"}
    fields = {"schema", "kind", "instance_dir", "configured", "phase"} | digests
    if (set(value) != fields or type(value.get("schema")) is not int or value["schema"] != 1
            or value.get("kind") != "red-magic-boundary-upgrade-snapshot-v1"
            or value.get("instance_dir") != str(context["instance"])
            or type(value.get("configured")) is not bool
            or not isinstance(value.get("phase"), str) or value["phase"] not in {"prepared", "applied", "restored"}
            or any(value[key] is not None and (not isinstance(value[key], str) or not upgrade.HEX.fullmatch(value[key]))
                   for key in digests)
            or value["configured"] and any(value[key] is None for key in digests - {"resources_sha256"})
            or not value["configured"] and any(value[key] is not None for key in digests)):
        raise HistoryError("state_invalid")
    saved = {}
    if value["configured"]:
        for which in ("previous", "candidate"):
            saved[which + "-policy.json"] = (which + "_policy_sha256", 16384)
            saved[which + "-executor"] = (which + "_launcher_sha256", 8192)
    if {child.name for child in folder.iterdir()} != {"snapshot.json"} | set(saved):
        raise HistoryError("state_invalid")
    files = {"snapshot.json": snapshot_file}
    for name, (digest, maximum) in saved.items():
        _, metadata = _record_file(folder / name, maximum=maximum)
        if metadata["sha256"] != value[digest]:
            raise HistoryError("state_invalid")
        files[name] = metadata
    return {"directory": _dir_identity(folder), "files": files}


def _proof(context, transaction, location):
    base = context["active"] if location == "active" else context["archived"]
    if base is None:
        raise HistoryError("state_invalid")
    folder = _directory(base / transaction)
    raw, journal = _record_file(folder / "transaction.json", maximum=32768)
    record = _history_record(raw, context, transaction)
    if record["phase"] not in upgrade.TERMINAL:
        raise HistoryError("unfinished_protected")
    previous_raw, previous_file = _record_file(folder / "previous-instance.json", maximum=upgrade.MAX_RECORD)
    if previous_file["sha256"] != record["previous_record_sha256"]:
        raise HistoryError("state_invalid")
    previous = upgrade._instance_record(previous_raw)
    if any(previous[key] != context["current"][key] for key in ("customer_id", "binding_id")):
        raise HistoryError("state_invalid")
    files = {"transaction": journal, "previous": previous_file}
    if record["candidate_record_sha256"] is not None:
        candidate_raw, candidate_file = _record_file(folder / "candidate-instance.json", maximum=upgrade.MAX_RECORD)
        if candidate_file["sha256"] != record["candidate_record_sha256"]:
            raise HistoryError("state_invalid")
        # Reuse immutable customer/environment comparison against the saved
        # previous record; these records contain metadata, not API credentials.
        upgrade._saved_record({"previous_record": folder / "previous-instance.json",
                               "candidate_record": folder / "candidate-instance.json"}, record, candidate=True)
        files["candidate"] = candidate_file
    allowed = {"transaction.json", "previous-instance.json", "candidate-instance.json",
               "candidate-source", "previous-source", "rejected-source", "build-home", "boundary-migration"}
    children = {}
    for child in folder.iterdir():
        if child.name not in allowed:
            raise HistoryError("state_invalid")
        info = child.lstat()
        if child.name.endswith(".json"):
            read_private(child, maximum=upgrade.MAX_RECORD)
        elif child.name == "boundary-migration":
            files["boundary"] = _boundary_proof(context, child)
        else:
            _directory(child)
        children[child.name] = [info.st_dev, info.st_ino, info.st_uid, info.st_mode]
    # Renaming a parent preserves the content and inode of every child. We
    # verify metadata and top-level ownership; unbuilt caches are not executed
    # or represented as successfully verified application source.
    proof = {"directory": _dir_identity(folder), "files": files, "children": children}
    row = {"transaction_id": transaction, "phase": record["phase"], "from_version": previous["version"],
           "to_version": record["expected"]["version"], "created_at": record["created_at"],
           "updated_at": record["updated_at"], "location": location, "record_verified": True,
           "source_cache_verified": False, "latest": transaction == context["latest"]["transaction"]}
    row["can_archive"] = location == "active" and not row["latest"] and context["latest"]["phase"] in upgrade.TERMINAL
    return proof, row


def snapshot(state_dir):
    """List metadata only, without creating directories, locks or previews."""
    try:
        context = _context(state_dir, missing=True)
        result = {"product": "Red Magic", "scope": "workspace_upgrade_history", "status": "not_prepared",
                  "active": [], "archived": [], "latest_transaction_id": None,
                  "active_count": 0, "archived_count": 0, "available_active_slots": upgrade.MAX_TRANSACTIONS,
                  "capacities": {"active": upgrade.MAX_TRANSACTIONS, "archived": MAX_ARCHIVED},
                  "storage_reclaimed_bytes": 0, "automatic_deletion": False}
        if context is None or context["latest"] is None:
            return result
        result["status"] = "ready" if context["latest"]["phase"] in upgrade.TERMINAL else "recovery_required"
        result["latest_transaction_id"] = context["latest"]["transaction"]
        active, archived = _names(context["active"]), _names(context["archived"])
        if set(active) & set(archived):
            raise HistoryError("archive_conflict")
        for location, names in (("active", active), ("archived", archived)):
            for transaction in names:
                try:
                    _, row = _proof(context, transaction, location)
                except (SetupError, OSError, ValueError, TypeError, KeyError):
                    row = {"transaction_id": transaction, "location": location, "phase": "needs_review",
                           "latest": transaction == result["latest_transaction_id"], "record_verified": False,
                           "source_cache_verified": False, "can_archive": False}
                result[location].append(row)
        result["active_count"], result["archived_count"] = len(active), len(archived)
        result["available_active_slots"] = max(0, upgrade.MAX_TRANSACTIONS - len(active))
        return result
    except HistoryError:
        raise
    except (SetupError, OSError, ValueError, TypeError, KeyError):
        raise HistoryError("state_invalid") from None


def _ticket_context(context):
    return {"uid": _uid(), "state": str(context["state"]), "latest_file": context["latest_file"],
            "instance_file": context["instance_file"], "parents": context["parents"]}


def preview(state_dir, transaction_id):
    """Issue a ten-minute, process-local confirmation for one older record."""
    try:
        if not isinstance(transaction_id, str) or not IDENTIFIER.fullmatch(transaction_id):
            raise HistoryError("state_invalid")
        context = _context(state_dir, missing=True)
        if context is None or context["latest"] is None:
            raise HistoryError("not_prepared")
        if transaction_id == context["latest"]["transaction"]:
            raise HistoryError("latest_protected")
        if context["latest"]["phase"] not in upgrade.TERMINAL:
            raise HistoryError("unfinished_protected")
        active, archived = _names(context["active"]), _names(context["archived"])
        if set(active) & set(archived):
            raise HistoryError("archive_conflict")
        already = transaction_id in archived
        if transaction_id not in active and not already:
            raise HistoryError("state_invalid")
        if not already and len(archived) >= MAX_ARCHIVED:
            raise HistoryError("archive_full")
        proof, row = _proof(context, transaction_id, "archived" if already else "active")
        with _ticket_lock:
            now = time.monotonic()
            for key in list(_tickets):
                if _tickets[key]["deadline"] <= now:
                    del _tickets[key]
            if len(_tickets) >= MAX_PREVIEWS:
                raise HistoryError("preview_limit")
            token = secrets.token_urlsafe(32)
            public = {**row, "ticket": token, "expires_at": int(time.time()) + PREVIEW_SECONDS,
                      "effect": "verify_preserved_archive" if already else "move_to_preserved_archive",
                      "storage_reclaimed_bytes": 0,
                      "latest_kept": True, "customer_data_modified": False}
            _tickets[token] = {"public": _canonical(public), "deadline": now + PREVIEW_SECONDS,
                               "context": _ticket_context(context), "proof": proof,
                               "transaction": transaction_id, "location": row["location"]}
        return copy.deepcopy(public)
    except HistoryError:
        raise
    except (SetupError, OSError, ValueError, TypeError, KeyError):
        raise HistoryError("state_invalid") from None


def _ticket(state, value):
    if not isinstance(value, dict) or not isinstance(value.get("ticket"), str):
        raise HistoryError("preview_required")
    with _ticket_lock:
        item = _tickets.get(value["ticket"])
        if item is None or item["deadline"] <= time.monotonic():
            raise HistoryError("preview_expired")
        if (item["public"] != _canonical(value) or item["context"]["state"] != str(state)
                or item["context"]["uid"] != _uid()):
            raise HistoryError("preview_changed")
        return copy.deepcopy(item)


def _bound(instance):
    """Check an existing OS-user reservation without adopting missing state."""
    try:
        binding = desk_isolation.check_instance(instance)
        if not isinstance(binding, dict) or binding.get("status") != "bound":
            raise HistoryError("unbound")
    except (SetupError, OSError, ValueError, TypeError, KeyError):
        raise HistoryError("unbound") from None


def _rename_noreplace(source_fd, target_fd, name):
    """Linux renameat2(RENAME_NOREPLACE), refusing an unsafe fallback.

    https://man7.org/linux/man-pages/man2/rename.2.html
    A destination race must never overwrite even an empty foreign directory.
    """
    try:
        function = ctypes.CDLL(None, use_errno=True).renameat2
    except (OSError, AttributeError):
        raise HistoryError("atomic_move_unavailable") from None
    function.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    function.restype = ctypes.c_int
    raw = name.encode("ascii")
    if function(source_fd, raw, target_fd, raw, 1) != 0:
        error = ctypes.get_errno()
        if error == errno.EEXIST:
            raise HistoryError("archive_conflict")
        if error in {errno.ENOSYS, errno.EINVAL, errno.EOPNOTSUPP, errno.EXDEV}:
            raise HistoryError("atomic_move_unavailable")
        raise OSError(error, "archive rename was not confirmed")


def archive(state_dir, confirmation, *, confirmed=False):
    """Move a verified older record, preserving a retryable original preview."""
    mutation_started = False
    try:
        if confirmed is not True:
            raise HistoryError("preview_required")
        state = path(state_dir)
        ticket = _ticket(state, confirmation)
        transaction = ticket["transaction"]
        context = _context(state)
        if context is None or context["latest"] is None:
            raise HistoryError("not_prepared")
        _bound(context["instance"])
        try:
            upgrade._stopped(state)
        except SetupError:
            raise HistoryError("operation_busy") from None
        private_dir(state / "services")
        with ExitStack() as stack:
            try:
                stack.enter_context(lock(state / "services/desk"))
                stack.enter_context(lock(context["instance"]))
                stack.enter_context(lock(context["folder"]))
            except SetupError:
                raise HistoryError("operation_busy") from None
            _ticket(state, confirmation)
            context = _context(state)
            if _ticket_context(context) != ticket["context"]:
                raise HistoryError("preview_changed")
            _bound(context["instance"])
            if transaction == context["latest"]["transaction"]:
                raise HistoryError("latest_protected")
            if context["latest"]["phase"] not in upgrade.TERMINAL:
                raise HistoryError("unfinished_protected")
            try:
                upgrade._stopped(state)
            except SetupError:
                raise HistoryError("operation_busy") from None
            runtime_repair.assert_start_allowed(state, "desk")
            upgrade._verify_source(context["instance"] / "source", context["current"])
            active, archived = _names(context["active"]), _names(context["archived"])
            if set(active) & set(archived):
                raise HistoryError("archive_conflict")
            already = transaction not in active and transaction in archived
            if transaction not in active and not already:
                raise HistoryError("preview_changed")
            if ticket["location"] == "archived" and not already:
                raise HistoryError("preview_changed")
            if not already and len(archived) >= MAX_ARCHIVED:
                raise HistoryError("archive_full")
            current_proof, _ = _proof(context, transaction, "archived" if already else "active")
            if current_proof != ticket["proof"]:
                raise HistoryError("preview_changed")
            archive_dir = private_dir(context["folder"] / ARCHIVES)
            context["archived"] = archive_dir
            descriptors = []
            try:
                # Sync the history parent too: it owns the new archive directory.
                directories = (context["active"], archive_dir, context["folder"])
                identities = []
                for directory in directories:
                    descriptor = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                    descriptors.append(descriptor)
                    info = os.fstat(descriptor)
                    identity = [info.st_dev, info.st_ino, info.st_uid, stat.S_IMODE(info.st_mode)]
                    identities.append(identity)
                    if identity != _dir_identity(directory):
                        raise HistoryError("preview_changed")
                if not already:
                    # Unknown kernel/filesystem failures can occur after a
                    # rename; errors never promise that no move happened.
                    mutation_started = True
                    try:
                        _rename_noreplace(descriptors[0], descriptors[1], transaction)
                    except HistoryError as error:
                        # These are documented no-move errno results from the
                        # kernel, unlike a generic I/O error after an attempt.
                        if error.reason in {"archive_conflict", "atomic_move_unavailable"}:
                            mutation_started = False
                        raise
                else:
                    mutation_started = True
                for descriptor in descriptors:
                    os.fsync(descriptor)
                if transaction in _names(context["active"]):
                    raise HistoryError("archive_conflict")
                actual, _ = _proof(context, transaction, "archived")
                if actual != ticket["proof"] or _ticket_context(_context(state)) != ticket["context"]:
                    raise HistoryError("preview_changed")
                if any(_dir_identity(directory) != identity for directory, identity in zip(directories, identities)):
                    raise HistoryError("preview_changed")
            finally:
                close_error = None
                for descriptor in reversed(descriptors):
                    try:
                        os.close(descriptor)
                    except OSError as error:
                        close_error = error
                if close_error is not None:
                    raise close_error
            result = {"product": "Red Magic", "status": "already_archived" if already else "archived",
                      "transaction_id": transaction, "archive_path": str(archive_dir / transaction),
                      "active_count": len(_names(context["active"])), "archived_count": len(_names(archive_dir)),
                      "storage_reclaimed_bytes": 0, "customer_data_modified": False,
                      "latest_kept": True, "service_started": False, "requests_replayed": False}
        return result
    except HistoryError as error:
        if mutation_started:
            raise HistoryError("archive_result_unknown", mutation_started=True) from None
        raise
    except (SetupError, OSError, ValueError, TypeError, KeyError):
        raise HistoryError("archive_result_unknown" if mutation_started else "state_invalid",
                           mutation_started=mutation_started) from None
