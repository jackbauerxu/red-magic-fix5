"""Preserve older audit-schema and Desk-engine upgrade transactions.

The active latest transaction and every unfinished transaction are protected.
Archiving renames one complete private directory without replacement. It never
deletes old ledgers, encryption keys, applications or recovery material, and
never starts a service. Public previews contain a stable content fingerprint;
the fingerprint is a change detector, never an authorization token.
"""
from __future__ import annotations

from contextlib import ExitStack
import copy
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import secrets
import stat
import threading
import time

from provisioning import desk_engine_upgrade as engine, desk_isolation, desk_source_upgrade
from provisioning import managed_runtime_updates as updates, runtime_repair
from provisioning.common import SetupError, json_object, lock, path, private_dir, read_private

KIND = "red-magic-runtime-upgrade-history-v1"
MAX_ARCHIVED = 128
MAX_ENTRIES = 256
MAX_PREVIEWS = 32
PREVIEW_SECONDS = 600
MAX_TREE_BYTES = 2 * 1024**3
MAX_TREE_ENTRIES = 64
HEX = re.compile(r"[a-f0-9]{64}\Z")
IDENTIFIER = re.compile(r"[a-f0-9]{32}\Z")
TERMINAL = frozenset({"complete", "failed", "rolled_back"})
_tickets = {}
_ticket_lock = threading.RLock()

MESSAGES = {
    "invalid_role": "此历史管理只支持记录中心数据库迁移和工作区引擎升级。",
    "not_prepared": "对应安装或升级记录尚未准备，未创建新的安装或历史。",
    "state_invalid": "升级历史格式、归属或目录不正确，未自动接管。",
    "latest_protected": "最近一次升级记录必须保留，不能归档。",
    "unfinished_protected": "升级或恢复尚未结束，不能归档；请先处理原事务。",
    "archive_full": "归档已达到 128 份；没有移动或删除历史。",
    "preview_required": "请先查看指定事务的归档预览，再明确确认。",
    "preview_expired": "归档预览已过期或不属于当前进程，请重新查看并确认。",
    "preview_changed": "安装、升级历史或归档目录发生变化，请重新查看预览。",
    "preview_limit": "待确认预览过多，请稍后重试。",
    "operation_busy": "服务仍在运行或另有维护操作，请先停止后再归档。",
    "unbound": "此系统用户未绑定当前客户与记录中心，未自动登记或归档。",
    "archive_conflict": "同一编号出现于两个位置或目标已存在，未覆盖。",
    "atomic_move_unavailable": "当前系统或文件系统不支持安全的不覆盖移动，原记录保留。",
    "archive_result_unknown": "归档移动或最终同步尚未确认；请保留现场并按原事务编号核查。",
}


class HistoryError(SetupError):
    def __init__(self, reason, *, mutation_started=False):
        self.reason = reason if reason in MESSAGES else "state_invalid"
        self.mutation_started = mutation_started
        super().__init__(MESSAGES[self.reason])


def _uid():
    uid = os.geteuid()
    if platform.system() not in {"Linux", "Darwin"} or uid == 0 or os.getuid() != uid:
        raise HistoryError("state_invalid")
    return uid


def _role(role):
    if not isinstance(role, str) or role not in {"audit", "desk"}:
        raise HistoryError("invalid_role")
    return role


def _canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _digest(value):
    return hashlib.sha256(_canonical(value).encode()).hexdigest()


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
    # A directory's ctime changes on rename; its identity and contents do not.
    return [info.st_dev, info.st_ino, info.st_uid, stat.S_IMODE(info.st_mode)]


def _file_identity(info):
    return [info.st_dev, info.st_ino, info.st_uid, info.st_mode, info.st_nlink,
            info.st_size, info.st_mtime_ns, info.st_ctime_ns]


def _record_file(file, *, maximum=32768):
    file = path(file)
    before = file.lstat()
    raw = read_private(file, maximum=maximum)
    after = file.lstat()
    if _file_identity(before) != _file_identity(after):
        raise HistoryError("preview_changed")
    return raw, {"identity": _file_identity(after), "sha256": hashlib.sha256(raw).hexdigest()}


def _names(directory):
    if directory is None:
        return []
    children = list(directory.iterdir())
    if len(children) > MAX_ENTRIES or any(not IDENTIFIER.fullmatch(p.name) for p in children):
        raise HistoryError("state_invalid")
    for child in children:
        _directory(child)
    return sorted(p.name for p in children)


def _record(raw, context, transaction=None):
    value = json_object(raw)
    if context["role"] == "audit":
        fields = {"schema", "kind", "state_dir", "identity", "contract", "transaction", "phase", "old", "new", "counts"}
        allowed_phases = {"preparing", "prepared", "old_moved", "new_moved", *TERMINAL}
        counts = value.get("counts")
        if (set(value) != fields or value.get("kind") != updates.FORMAT
                or value.get("state_dir") != str(context["state"])
                or not runtime_repair._valid_identity(value.get("old"))
                or value.get("new") is not None and not runtime_repair._valid_identity(value["new"])
                or value.get("phase") not in {"preparing", "failed"} and value.get("new") is None
                or not isinstance(counts, dict) or set(counts) != {"schema", "events", "customers", "tokens"}
                or any(type(v) is not int or not 0 <= v < 2**63 for v in counts.values())
                or counts["schema"] not in {1, 2}):
            raise HistoryError("state_invalid")
    else:
        fields = {"schema", "kind", "identity", "contract", "transaction", "version", "phase",
                  "old_sha256", "new_sha256", "artifact_sha256"}
        allowed_phases = {"preparing", "prepared", "selector_written", *TERMINAL}
        if (set(value) != fields or value.get("kind") != engine.KIND
                or not isinstance(value.get("version"), str) or not engine.VERSION.fullmatch(value["version"])
                or not isinstance(value.get("old_sha256"), str) or not HEX.fullmatch(value["old_sha256"])
                or any(value.get(k) is not None and (not isinstance(value[k], str) or not HEX.fullmatch(value[k]))
                       for k in ("new_sha256", "artifact_sha256"))
                or value.get("phase") not in {"preparing", "failed"}
                   and (value.get("new_sha256") is None or value.get("artifact_sha256") is None)):
            raise HistoryError("state_invalid")
    if (type(value.get("schema")) is not int or value["schema"] != 1
            or value.get("identity") != context["identity"]
            or not isinstance(value.get("contract"), str) or not HEX.fullmatch(value["contract"])
            or not isinstance(value.get("transaction"), str) or not IDENTIFIER.fullmatch(value["transaction"])
            or transaction is not None and value["transaction"] != transaction
            or not isinstance(value.get("phase"), str) or value["phase"] not in allowed_phases):
        raise HistoryError("state_invalid")
    return value


def _context(state_dir, role, *, missing=False):
    _uid(); _role(role)
    state = path(state_dir)
    if _directory(state, missing=missing) is None or not runtime_repair._installation(state, role, missing=missing):
        return None
    install = state / ("installation.json" if role == "audit" else "instance/instance.json")
    install_raw, install_file = _record_file(install, maximum=engine.MAX_RECORD)
    current = None if role == "audit" else desk_source_upgrade._instance_record(install_raw)
    identity = updates._identity(state, role)
    update_root = state / "runtime-updates"
    folder = update_root if role == "audit" else update_root / "desk-engine"
    active = folder / ("schema-transactions" if role == "audit" else "transactions")
    archived = folder / ("schema-archived-transactions" if role == "audit" else "archived-transactions")
    pointer = folder / ("schema.json" if role == "audit" else "pending.json")
    result = {"state": state, "role": role, "identity": identity, "current": current,
              "folder": folder, "update_root": update_root, "active": active, "archived": None,
              "archive_path": archived, "latest": None, "installation_file": install_file}
    if _directory(update_root, missing=True) is None or _directory(folder, missing=True) is None:
        return result
    result["archived"] = _directory(archived, missing=True)
    active_found = _directory(active, missing=True)
    raw = read_private(pointer, missing=True, maximum=32768)
    if raw is None:
        if _names(active_found) or _names(result["archived"]):
            raise HistoryError("state_invalid")
        return result
    if active_found is None:
        raise HistoryError("state_invalid")
    raw, latest_file = _record_file(pointer)
    latest = _record(raw, result)
    latest_directory = _dir_identity(active / latest["transaction"])
    latest_raw, latest_journal = _record_file(active / latest["transaction"] / "transaction.json")
    if _record(latest_raw, result, latest["transaction"]) != latest:
        raise HistoryError("state_invalid")
    parents = {"state": _dir_identity(state), "updates": _dir_identity(update_root),
               "folder": _dir_identity(folder), "active": _dir_identity(active)}
    if role == "desk":
        parents["instance"] = _dir_identity(state / "instance")
    else:
        parents["data"] = _dir_identity(state / "data")
    result.update(latest=latest, latest_file=latest_file, latest_journal=latest_journal,
                  latest_directory=latest_directory, parents=parents)
    return result


def _hash_file(file, maximum, *, contents):
    file = path(file); before = file.lstat()
    if (not stat.S_ISREG(before.st_mode) or before.st_uid != _uid() or before.st_mode & 0o077
            or before.st_nlink != 1 or before.st_size > maximum):
        raise HistoryError("state_invalid")
    digest = None
    if contents:
        fd = os.open(file, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            if _file_identity(os.fstat(stream.fileno())) != _file_identity(before):
                raise HistoryError("preview_changed")
            hashed = hashlib.sha256(); size = 0
            while True:
                block = stream.read(1024 * 1024)
                if not block:
                    break
                size += len(block)
                if size > maximum:
                    raise HistoryError("state_invalid")
                hashed.update(block)
            if size != before.st_size or _file_identity(os.fstat(stream.fileno())) != _file_identity(before):
                raise HistoryError("preview_changed")
            digest = hashed.hexdigest()
    if _file_identity(file.lstat()) != _file_identity(before):
        raise HistoryError("preview_changed")
    return {"identity": _file_identity(before), "sha256": digest}, before.st_size


def _tree(folder, *, contents):
    """A bounded, non-executing fingerprint of every retained file and directory."""
    result = {}; total = 0
    def traversal_error(_):
        raise HistoryError("state_invalid")
    for current, directories, files in os.walk(folder, followlinks=False, onerror=traversal_error):
        root = path(current)
        relative = root.relative_to(folder).as_posix()
        result[relative + "/"] = {"directory": _dir_identity(root)}
        if len(result) + len(directories) + len(files) > MAX_TREE_ENTRIES:
            raise HistoryError("state_invalid")
        for name in directories:
            _directory(root / name)
        for name in files:
            file = root / name
            maximum = updates.MAX_DATABASE if name.startswith("audit.sqlite3") else engine.MAX_RECORD
            result[file.relative_to(folder).as_posix()], size = _hash_file(file, maximum, contents=contents)
            total += size
            if total > MAX_TREE_BYTES:
                raise HistoryError("state_invalid")
    return result, total


def _audit_payload(folder, record):
    children = {p.name for p in folder.iterdir()}
    retained = children - {"transaction.json"}
    if (not retained.issubset({"candidate", "previous", "rejected"})
            or record["phase"] == "complete" and retained != {"previous"}
            or record["phase"] == "rolled_back" and retained not in ({"candidate"}, {"rejected"})
            or record["phase"] == "failed" and not retained.issubset({"candidate"})):
        raise HistoryError("state_invalid")
    allowed = {"owner.json", "encryption.key", ".audit-init.lock", "audit.sqlite3",
               "audit.sqlite3-wal", "audit.sqlite3-shm", "audit.sqlite3-journal"}
    for name in retained:
        directory = _directory(folder / name)
        names = {p.name for p in directory.iterdir()}
        if not names.issubset(allowed) or record["phase"] != "failed" and not {"owner.json", "encryption.key", "audit.sqlite3"}.issubset(names):
            raise HistoryError("state_invalid")
        if any(not stat.S_ISREG((directory / name).lstat().st_mode) for name in names):
            raise HistoryError("state_invalid")
        expected = record["old"] if name == "previous" else record["new"]
        if expected is not None and runtime_repair._identity(directory) != expected:
            raise HistoryError("state_invalid")
        if "owner.json" in names:
            from provisioning.message_audit import FORMAT, SCHEMA
            if json_object(read_private(directory / "owner.json", maximum=4096)) != {"format": FORMAT, "schema": SCHEMA}:
                raise HistoryError("state_invalid")
        if "encryption.key" in names and (directory / "encryption.key").lstat().st_size != 32:
            raise HistoryError("state_invalid")


def _boundary_payload(instance, folder):
    _directory(folder)
    value = json_object(read_private(folder / "snapshot.json", maximum=16384))
    digests = {"previous_policy_sha256", "candidate_policy_sha256", "previous_launcher_sha256",
               "candidate_launcher_sha256", "resources_sha256"}
    fields = {"schema", "kind", "instance_dir", "configured", "phase"} | digests
    if (set(value) != fields or type(value.get("schema")) is not int or value["schema"] != 1
            or value.get("kind") != "red-magic-boundary-upgrade-snapshot-v1"
            or value.get("instance_dir") != str(instance) or type(value.get("configured")) is not bool
            or not isinstance(value.get("phase"), str) or value["phase"] not in {"prepared", "applied", "restored"}
            or any(value[k] is not None and (not isinstance(value[k], str) or not HEX.fullmatch(value[k])) for k in digests)
            or value["configured"] and any(value[k] is None for k in digests - {"resources_sha256"})
            or not value["configured"] and any(value[k] is not None for k in digests)):
        raise HistoryError("state_invalid")
    saved = {}
    if value["configured"]:
        for which in ("previous", "candidate"):
            saved[which + "-policy.json"] = (which + "_policy_sha256", 16384)
            saved[which + "-executor"] = (which + "_launcher_sha256", 8192)
    if {p.name for p in folder.iterdir()} != {"snapshot.json"} | set(saved):
        raise HistoryError("state_invalid")
    for name, (key, maximum) in saved.items():
        if hashlib.sha256(read_private(folder / name, maximum=maximum)).hexdigest() != value[key]:
            raise HistoryError("state_invalid")


def _engine_payload(context, folder, record):
    children = {p.name for p in folder.iterdir()}
    if not children.issubset({"transaction.json", "previous-instance.json", "candidate-instance.json", "boundary-migration"}):
        raise HistoryError("state_invalid")
    if any(not stat.S_ISREG((folder / name).lstat().st_mode) for name in children - {"boundary-migration"}):
        raise HistoryError("state_invalid")
    raw = read_private(folder / "previous-instance.json", maximum=engine.MAX_RECORD)
    if hashlib.sha256(raw).hexdigest() != record["old_sha256"]:
        raise HistoryError("state_invalid")
    old = desk_source_upgrade._instance_record(raw)
    if any(old[k] != context["current"][k] for k in ("customer_id", "binding_id")):
        raise HistoryError("state_invalid")
    if record["new_sha256"] is not None:
        raw = read_private(folder / "candidate-instance.json", maximum=engine.MAX_RECORD)
        if hashlib.sha256(raw).hexdigest() != record["new_sha256"]:
            raise HistoryError("state_invalid")
        new = desk_source_upgrade._instance_record(raw)
        if {k: v for k, v in old.items() if k != "claude_path"} != {k: v for k, v in new.items() if k != "claude_path"}:
            raise HistoryError("state_invalid")
    if "boundary-migration" in children:
        _boundary_payload(context["state"] / "instance", folder / "boundary-migration")


def _proof(context, transaction, location, *, contents=True, expected_directory=None):
    base = context["active"] if location == "active" else context["archived"]
    if base is None:
        raise HistoryError("state_invalid")
    folder = _directory(base / transaction)
    if expected_directory is not None and _dir_identity(folder) != expected_directory:
        raise HistoryError("preview_changed")
    raw, journal = _record_file(folder / "transaction.json")
    record = _record(raw, context, transaction)
    if record["phase"] not in TERMINAL:
        raise HistoryError("unfinished_protected")
    if context["role"] == "audit":
        _audit_payload(folder, record)
    else:
        _engine_payload(context, folder, record)
    inventory, size = _tree(folder, contents=contents)
    proof = {"journal": journal, "inventory": inventory}
    row = {"transaction_id": transaction, "role": context["role"], "phase": record["phase"],
           "location": location, "latest": transaction == context["latest"]["transaction"],
           "record_verified": True, "retained_bytes": size, "retained_file_count": sum(1 for k in inventory if not k.endswith('/')),
           "contents_fingerprinted": contents, "historical_payload_activated": False,
           "can_archive": location == "active" and transaction != context["latest"]["transaction"]
                          and context["latest"]["phase"] in TERMINAL}
    if context["role"] == "desk":
        row["version"] = record["version"]
    else:
        row["from_schema"] = record["counts"]["schema"]
    return proof, row


def _ticket_context(context):
    return {"uid": _uid(), "role": context["role"], "state": str(context["state"]),
            "identity": context["identity"], "latest_file": context["latest_file"],
            "latest_directory": context["latest_directory"], "latest_journal": context["latest_journal"],
            "installation_file": context["installation_file"], "parents": context["parents"]}


def snapshot(state_dir, role):
    """Read metadata only; do not create an installation, locks or previews."""
    try:
        _role(role)
        maximum = updates.MAX_TRANSACTIONS if role == "audit" else engine.MAX_GENERATIONS
        result = {"kind": KIND, "role": role, "status": "not_prepared", "active": [], "archived": [],
                  "latest_transaction_id": None, "active_count": 0, "archived_count": 0,
                  "available_active_slots": maximum, "capacities": {"active": maximum, "archived": MAX_ARCHIVED},
                  "storage_reclaimed_bytes": 0, "automatic_deletion": False, "runtime_applied": False}
        context = _context(state_dir, role, missing=True)
        if context is None or context["latest"] is None:
            return result
        result["status"] = "ready" if context["latest"]["phase"] in TERMINAL else "recovery_required"
        result["latest_transaction_id"] = context["latest"]["transaction"]
        active, archived = _names(context["active"]), _names(context["archived"])
        if set(active) & set(archived):
            raise HistoryError("archive_conflict")
        for location, names in (("active", active), ("archived", archived)):
            for transaction in names:
                try:
                    _, row = _proof(context, transaction, location, contents=False)
                except (SetupError, OSError, ValueError, TypeError, KeyError):
                    row = {"transaction_id": transaction, "role": role, "location": location, "phase": "needs_review",
                           "latest": transaction == result["latest_transaction_id"], "record_verified": False,
                           "contents_fingerprinted": False, "can_archive": False}
                result[location].append(row)
        result.update(active_count=len(active), archived_count=len(archived), available_active_slots=max(0, maximum - len(active)))
        return result
    except HistoryError:
        raise
    except (SetupError, OSError, ValueError, TypeError, KeyError):
        raise HistoryError("state_invalid") from None


def _selected(context, transaction):
    if not isinstance(transaction, str) or not IDENTIFIER.fullmatch(transaction):
        raise HistoryError("state_invalid")
    if context is None or context["latest"] is None:
        raise HistoryError("not_prepared")
    active, archived = _names(context["active"]), _names(context["archived"])
    if set(active) & set(archived):
        raise HistoryError("archive_conflict")
    if transaction not in active and transaction not in archived:
        raise HistoryError("state_invalid")
    return "archived" if transaction in archived else "active", active, archived


def archive_status(state_dir, role, transaction_id):
    """Observe the original ID across processes; never move or replay anything."""
    try:
        context = _context(state_dir, role, missing=True)
        location, _, _ = _selected(context, transaction_id)
        _, row = _proof(context, transaction_id, location)
        return {**row, "kind": KIND, "status": "archived_observed" if location == "archived" else "not_archived",
                "archive_present": location == "archived", "moved_now": False, "runtime_applied": False,
                "storage_reclaimed_bytes": 0, "automatic_deletion": False,
                "customer_data_modified": False, "requests_replayed": False,
                "durability_reverified": False}
    except HistoryError:
        raise
    except (SetupError, OSError, ValueError, TypeError, KeyError):
        raise HistoryError("state_invalid") from None


def preview(state_dir, role, transaction_id, *, issue_ticket=True):
    try:
        context = _context(state_dir, role, missing=True)
        location, _, archived = _selected(context, transaction_id)
        if transaction_id == context["latest"]["transaction"]:
            raise HistoryError("latest_protected")
        if context["latest"]["phase"] not in TERMINAL:
            raise HistoryError("unfinished_protected")
        if location == "active" and len(archived) >= MAX_ARCHIVED:
            raise HistoryError("archive_full")
        proof, row = _proof(context, transaction_id, location)
        bound = _ticket_context(context)
        destination = _dir_identity(context["archived"]) if context["archived"] else None
        fingerprint = _digest({"context": bound, "proof": proof, "location": location, "destination": destination})
        public = {**row, "kind": KIND, "status": "previewed", "preview_digest": fingerprint,
                  "effect": "verify_preserved_archive" if location == "archived" else "move_to_preserved_archive",
                  "storage_reclaimed_bytes": 0, "automatic_deletion": False,
                  "latest_kept": True, "customer_data_modified": False}
        if issue_ticket is False:
            return public
        if issue_ticket is not True:
            raise HistoryError("preview_required")
        with _ticket_lock:
            now = time.monotonic()
            for key in list(_tickets):
                if _tickets[key]["deadline"] <= now:
                    del _tickets[key]
            if len(_tickets) >= MAX_PREVIEWS:
                raise HistoryError("preview_limit")
            token = secrets.token_urlsafe(32)
            public.update(ticket=token, expires_at=int(time.time()) + PREVIEW_SECONDS)
            _tickets[token] = {"public": _canonical(public), "deadline": now + PREVIEW_SECONDS, "context": bound,
                               "proof": proof, "transaction": transaction_id, "location": location,
                               "destination_identity": destination}
        return copy.deepcopy(public)
    except HistoryError:
        raise
    except (SetupError, OSError, ValueError, TypeError, KeyError):
        raise HistoryError("state_invalid") from None


def inspect_preview(state_dir, role, transaction_id):
    """Stateless GUI/CLI preview; no ticket allocation and no file writes."""
    return preview(state_dir, role, transaction_id, issue_ticket=False)


def _ticket(state, role, confirmation, expected_preview):
    if not isinstance(confirmation, dict) or not isinstance(confirmation.get("ticket"), str):
        raise HistoryError("preview_required")
    with _ticket_lock:
        value = _tickets.get(confirmation["ticket"])
        if value is None or value["deadline"] <= time.monotonic():
            raise HistoryError("preview_expired")
        if (value["public"] != _canonical(confirmation) or value["context"]["state"] != str(state)
                or value["context"]["role"] != role or value["context"]["uid"] != _uid()
                or expected_preview is not None and (not isinstance(expected_preview, str)
                    or not HEX.fullmatch(expected_preview) or expected_preview != confirmation["preview_digest"])):
            raise HistoryError("preview_changed")
        return copy.deepcopy(value)


def _bound(context):
    if context["role"] == "desk":
        try:
            result = desk_isolation.check_instance(context["state"] / "instance")
            if not isinstance(result, dict) or result.get("status") != "bound":
                raise HistoryError("unbound")
        except (SetupError, OSError, ValueError, TypeError):
            raise HistoryError("unbound") from None


def _locks(context):
    state, role = context["state"], context["role"]
    # Same coordinator and execution locks used by the real upgraders. Locks
    # are non-blocking: conflicting maintenance remains busy, never adopted.
    result = [context["update_root"] / "coordinator", context["update_root"], state / "services" / role]
    if role == "audit":
        result.extend(state / name for name in ("service-lock", "setup-lock", "operator-lock"))
    else:
        result.extend((state / "instance", context["folder"]))
    return result


def _rename_noreplace(source_fd, target_fd, name):
    """Use the same native exclusive-rename contracts as migration restore."""
    system = platform.system()
    try:
        library = ctypes.CDLL(None, use_errno=True)
        function = getattr(library, "renameatx_np" if system == "Darwin" else "renameat2")
    except (OSError, AttributeError):
        raise HistoryError("atomic_move_unavailable") from None
    if system not in {"Linux", "Darwin"}:
        raise HistoryError("atomic_move_unavailable")
    function.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    function.restype = ctypes.c_int
    if function(source_fd, name.encode("ascii"), target_fd, name.encode("ascii"), 4 if system == "Darwin" else 1) != 0:
        error = ctypes.get_errno()
        if error in {errno.EEXIST, errno.ENOTEMPTY}:
            raise HistoryError("archive_conflict")
        if error in {errno.ENOSYS, errno.EINVAL, errno.EOPNOTSUPP, errno.EXDEV}:
            raise HistoryError("atomic_move_unavailable")
        raise OSError(error, "history rename was not confirmed")


def archive(state_dir, role, confirmation, *, confirmed=False, expected_preview=None):
    mutation_started = False
    try:
        _role(role)
        if confirmed is not True:
            raise HistoryError("preview_required")
        state = path(state_dir)
        ticket = _ticket(state, role, confirmation, expected_preview)
        transaction = ticket["transaction"]
        context = _context(state, role)
        _bound(context)
        try:
            runtime_repair._stopped(state, role)
        except SetupError:
            raise HistoryError("operation_busy") from None
        # A cross-process digest is checked against a freshly issued full
        # preview before this call and again against the saved proof below.
        if _ticket_context(context) != ticket["context"]:
            raise HistoryError("preview_changed")
        if expected_preview is not None:
            # Do not treat an externally supplied digest as permission. Recheck
            # the complete selected payload before acquiring mutation locks;
            # the exact same proof is checked again while every lock is held.
            location, _, _ = _selected(context, transaction)
            proof, _ = _proof(context, transaction, location,
                              expected_directory=ticket["proof"]["inventory"]["./"]["directory"])
            destination = _dir_identity(context["archived"]) if context["archived"] else None
            if (proof != ticket["proof"] or destination != ticket["destination_identity"]
                    or ticket["location"] == "archived" and location != "archived"):
                raise HistoryError("preview_changed")
        # Older updaters created this non-sensitive container through mkdir's
        # parent handling. Its role subdirectory is still required to be 0700
        # by the real service lock, and the installation parent is private.
        service_parent = path(state / "services")
        if not service_parent.exists():
            private_dir(service_parent)
        else:
            info = service_parent.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != _uid() or info.st_mode & 0o022:
                raise HistoryError("state_invalid")
        with ExitStack() as stack:
            try:
                for directory in _locks(context):
                    stack.enter_context(lock(directory))
            except SetupError:
                raise HistoryError("operation_busy") from None
            _ticket(state, role, confirmation, expected_preview)
            context = _context(state, role)
            if _ticket_context(context) != ticket["context"]:
                raise HistoryError("preview_changed")
            _bound(context)
            try:
                runtime_repair._stopped(state, role)
            except SetupError:
                raise HistoryError("operation_busy") from None
            runtime_repair.assert_start_allowed(state, role)
            if role == "desk":
                desk_source_upgrade.assert_start_allowed(state)
                engine.assert_start_allowed(state)
            if transaction == context["latest"]["transaction"]:
                raise HistoryError("latest_protected")
            if context["latest"]["phase"] not in TERMINAL:
                raise HistoryError("unfinished_protected")
            location, active, archived = _selected(context, transaction)
            already = location == "archived"
            if ticket["location"] == "archived" and not already:
                raise HistoryError("preview_changed")
            if not already and len(archived) >= MAX_ARCHIVED:
                raise HistoryError("archive_full")
            actual, _ = _proof(context, transaction, location,
                               expected_directory=ticket["proof"]["inventory"]["./"]["directory"])
            if actual != ticket["proof"]:
                raise HistoryError("preview_changed")
            destination = _dir_identity(context["archived"]) if context["archived"] else None
            if destination != ticket["destination_identity"]:
                raise HistoryError("preview_changed")
            archive_dir = private_dir(context["archive_path"])
            if context["archived"] is None:
                destination = _dir_identity(archive_dir)
                with _ticket_lock:
                    _tickets[confirmation["ticket"]]["destination_identity"] = destination
                ticket["destination_identity"] = destination
            context["archived"] = archive_dir
            descriptors = []
            try:
                directories = (context["active"], archive_dir, context["folder"])
                identities = []
                for directory in directories:
                    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
                    descriptors.append(fd)
                    info = os.fstat(fd)
                    identity = [info.st_dev, info.st_ino, info.st_uid, stat.S_IMODE(info.st_mode)]
                    identities.append(identity)
                    if identity != _dir_identity(directory):
                        raise HistoryError("preview_changed")
                if not already:
                    mutation_started = True
                    try:
                        _rename_noreplace(descriptors[0], descriptors[1], transaction)
                    except HistoryError as error:
                        if error.reason in {"archive_conflict", "atomic_move_unavailable"}:
                            mutation_started = False
                        raise
                else:
                    mutation_started = True
                for fd in descriptors:
                    os.fsync(fd)
                if transaction in _names(context["active"]):
                    raise HistoryError("archive_conflict")
                proof, row = _proof(context, transaction, "archived")
                if proof != ticket["proof"] or _ticket_context(_context(state, role)) != ticket["context"]:
                    raise HistoryError("preview_changed")
                if any(_dir_identity(directory) != identity for directory, identity in zip(directories, identities)):
                    raise HistoryError("preview_changed")
            finally:
                close_error = None
                for fd in reversed(descriptors):
                    try:
                        os.close(fd)
                    except OSError as error:
                        close_error = error
                if close_error is not None:
                    raise close_error
            result = {**row, "kind": KIND, "status": "already_archived" if already else "archived",
                      "archive_path": str(archive_dir / transaction), "active_count": len(_names(context["active"])),
                      "archived_count": len(_names(archive_dir)), "moved_now": not already,
                      "storage_reclaimed_bytes": 0, "automatic_deletion": False,
                      "customer_data_modified": False, "latest_kept": True,
                      "service_started": False, "requests_replayed": False, "runtime_applied": False,
                      "durability_reverified": True}
        return result
    except HistoryError as error:
        if mutation_started:
            raise HistoryError("archive_result_unknown", mutation_started=True) from None
        raise
    except (SetupError, OSError, ValueError, TypeError, KeyError):
        raise HistoryError("archive_result_unknown" if mutation_started else "state_invalid",
                           mutation_started=mutation_started) from None
