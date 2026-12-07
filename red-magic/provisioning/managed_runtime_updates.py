"""Installation-bound automatic upgrades for the managed audit and desk roles.

Only adapters shipped in the verified toolkit can execute. Source-cache status
does not authorize new code. Private runtimes and desk sources reuse their
recoverable replacement transactions; ledger migrations are staged against a
consistent SQLite snapshot before either live directory is moved. The previous
generation is retained. No task, credential rotation or service stop is replayed.
"""
from __future__ import annotations

from contextlib import ExitStack, closing
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import stat
import subprocess
import time
import uuid

from provisioning.common import SetupError, json_object, lock, path, private_dir, read_private, write_json, write_private

FORMAT = "red-magic-managed-runtime-updates-v1"
ROOT = Path(__file__).resolve().parents[1]
MODES = ("auto", "check", "off")
MAX_REPORT = 2 * 1024 * 1024
MAX_DATABASE = 512 * 1024 * 1024
MAX_TRANSACTIONS = 8
TERMINAL = {"complete", "failed", "rolled_back"}
REASON = re.compile(r"[a-z][a-z0-9_]{0,119}\Z")
_attempted = set()


class ManagedUpdateError(SetupError):
    def __init__(self, reason):
        self.reason = reason if isinstance(reason, str) and REASON.fullmatch(reason) else "managed_update_failed"
        super().__init__(self.reason)


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()).hexdigest()


def _now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _identity(state, role):
    from provisioning import runtime_repair
    if role not in {"audit", "desk"} or not runtime_repair._installation(state, role, missing=True):
        raise ManagedUpdateError("managed_installation_required")
    if role == "audit":
        record = json_object(read_private(state / "installation.json"))
        if record.get("status") != "prepared":
            raise ManagedUpdateError("restored_installation_requires_setup")
        selected = {"state_dir": str(state), "kind": record["kind"]}
    else:
        record = json_object(read_private(state / "instance/instance.json", maximum=MAX_REPORT))
        # audit_cli's default binding is "rm-" + UUID (35 characters).
        # Customer and existing desk-binding contracts are intentionally distinct.
        from integrations import cc_desk
        if (not isinstance(record.get("customer_id"), str)
                or not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", record["customer_id"])
                or not isinstance(record.get("binding_id"), str) or not cc_desk.NAME.fullmatch(record["binding_id"])):
            raise ManagedUpdateError("managed_installation_identity_invalid")
        selected = {"state_dir": str(state), "customer_id": record["customer_id"], "binding_id": record["binding_id"]}
    return _digest({"role": role, "uid": os.geteuid(), **selected})


def _folder(state):
    return path(state / "runtime-updates")


def policy(state_dir, role, *, verify_installation=True):
    """Read policy without creating state; a missing policy is not an opt-out."""
    state = path(state_dir)
    if not _folder(state).exists():
        return None
    from provisioning import runtime_repair
    runtime_repair._directory(_folder(state))
    raw = read_private(_folder(state) / "policy.json", missing=True)
    if raw is None:
        if any(child.name != ".installer.lock" for child in _folder(state).iterdir()):
            raise ManagedUpdateError("managed_update_policy_missing")
        return None
    value = json_object(raw)
    fields = {"schema", "kind", "role", "state_dir", "uid", "identity", "mode", "created_at", "updated_at"}
    if (set(value) != fields or value.get("schema") != 1 or type(value.get("schema")) is not int
            or value.get("kind") != FORMAT or value.get("role") != role or value.get("state_dir") != str(state)
            or type(value.get("uid")) is not int or value["uid"] != os.geteuid()
            or value.get("mode") not in MODES or not isinstance(value.get("identity"), str)
            or not re.fullmatch(r"[a-f0-9]{64}", value["identity"])
            or verify_installation and value.get("identity") != _identity(state, role)
            or any(not isinstance(value.get(key), str) or len(value[key]) > 64 for key in ("created_at", "updated_at"))):
        raise ManagedUpdateError("managed_update_policy_identity_changed")
    return value


def disable(state_dir, role):
    """Record the opt-out even without a source timer; never require a runtime."""
    state = path(state_dir)
    selected = policy(state, role, verify_installation=False)
    if selected is None:
        from provisioning import runtime_repair
        if not runtime_repair._installation(state, role, missing=True):
            return {**_base(role), "status": "not_configured", "runtime_applied": False}
        selected = configure(state, role, mode="off")
    else:
        with lock(_folder(state)):
            current = policy(state, role, verify_installation=False)
            if current != selected:
                raise ManagedUpdateError("managed_update_policy_changed")
            selected = {**selected, "mode": "off", "updated_at": _now()}
            write_json(_folder(state) / "policy.json", selected)
    return {**_base(role), "status": "disabled", "policy": selected, "runtime_applied": False}


def configure(state_dir, role, *, mode=None):
    state = path(state_dir)
    identity = _identity(state, role)
    if mode is not None and mode not in MODES:
        raise ManagedUpdateError("managed_update_mode_invalid")
    with lock(_folder(state)):
        previous = policy(state, role)
        stamp = _now()
        value = {"schema": 1, "kind": FORMAT, "role": role, "state_dir": str(state), "uid": os.geteuid(),
                 "identity": identity, "mode": mode or (previous["mode"] if previous else "auto"),
                 "created_at": previous["created_at"] if previous else stamp, "updated_at": stamp}
        write_json(_folder(state) / "policy.json", value)
    return value


def _contract(role):
    from provisioning import runtime_repair, desk_source_upgrade
    files = ("provisioning/managed_runtime_updates.py", "provisioning/runtime_repair.py",
             "provisioning/audit_runtime.py", "provisioning/audit_transcripts.py", "provisioning/message_audit.py",
             "provisioning/desk_runtime.py", "provisioning/desk_source_upgrade.py", "provisioning/desk_engine_upgrade.py",
             "provisioning/managed_boundary_migration.py",
             "integrations/cc_desk.py")
    return _digest({"runtime": runtime_repair._expected(role),
                    "desk": desk_source_upgrade._expected() if role == "desk" else None,
                    "files": {name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() for name in files}})


def _base(role):
    return {"schema": 1, "kind": FORMAT, "role": role, "source_cache_only": False,
            "all_runtimes_latest": False, "service_started": False, "requests_replayed": False,
            "provider_credentials_modified": False, "system_packages_modified": False}


def _receipt(state, role, report):
    selected = policy(state, role)
    if selected is None or report.get("identity") != selected["identity"]:
        raise ManagedUpdateError("managed_update_policy_identity_changed")
    write_json(_folder(state) / "last-run.json", report)


def status(state_dir, role):
    state = path(state_dir)
    selected = policy(state, role, verify_installation=False)
    if selected is None:
        return {**_base(role), "status": "not_configured", "policy": None, "last_run": None}
    raw = read_private(_folder(state) / "last-run.json", missing=True, maximum=MAX_REPORT)
    last = json_object(raw) if raw is not None else None
    if last is not None and (last.get("kind") != FORMAT or last.get("identity") != selected["identity"]
                             or last.get("role") != role or not isinstance(last.get("components"), list)):
        raise ManagedUpdateError("managed_update_receipt_invalid")
    return {**_base(role), "status": "configured", "policy": selected, "last_run": last,
            "remote_checked_now": False}


def _runtime(state, role, apply):
    from provisioning import runtime_repair
    checked = runtime_repair.check(state, role)
    if checked.get("runtime_ready") is True:
        return {**checked, "component": "private_runtime", "status": "unchanged" if checked.get("managed") else "external_managed",
                "runtime_applied": False, "runtime_validation_passed": True}
    if checked.get("status") not in {"repair_required", "recovery_required"}:
        return {**checked, "component": "private_runtime", "status": "blocked", "runtime_applied": False}
    if not apply:
        return {**checked, "component": "private_runtime", "status": "available", "runtime_applied": False}
    result = runtime_repair.repair(state, role, no_prompt=True)
    return {**result, "component": "private_runtime", "status": "updated" if result.get("status") in {"repaired", "already_healthy"} else result["status"],
            "runtime_applied": result.get("status") == "repaired", "runtime_validation_passed": result.get("runtime_ready") is True}


def _desk(state, apply):
    from provisioning import desk_source_upgrade
    checked = desk_source_upgrade.check(state)
    if checked["status"] == "current":
        return {**checked, "component": "desk_adapter", "status": "unchanged", "runtime_applied": False,
                "runtime_validation_passed": True}
    if checked["status"] not in {"upgrade_available", "recovery_required"}:
        return {**checked, "component": "desk_adapter", "status": "blocked", "runtime_applied": False}
    if not apply:
        return {**checked, "component": "desk_adapter", "status": "available", "runtime_applied": False}
    result = desk_source_upgrade.upgrade(state, no_prompt=True)
    return {**result, "component": "desk_adapter", "status": "updated" if result["status"] in {"upgraded", "recovered"} else result["status"],
            "runtime_applied": result["status"] in {"upgraded", "recovered"},
            "runtime_validation_passed": result.get("source_verified") is True}


def _database_info(folder):
    from provisioning import audit_transcripts
    folder = path(folder)
    read_private(folder / "owner.json", maximum=4096)
    database = path(folder / "audit.sqlite3")
    info = database.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or info.st_nlink != 1 or info.st_size > MAX_DATABASE:
        raise ManagedUpdateError("audit_database_properties_invalid")
    for suffix in ("-wal", "-shm"):
        side = Path(str(database) + suffix)
        if side.exists():
            details = path(side).stat()
            if not stat.S_ISREG(details.st_mode) or details.st_uid != os.geteuid() or details.st_mode & 0o077 or details.st_nlink != 1:
                raise ManagedUpdateError("audit_database_properties_invalid")
    with closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=5)) as connection:
        connection.execute("PRAGMA trusted_schema=OFF")
        row = connection.execute("SELECT value FROM metadata WHERE name='schema'").fetchone()
        version = int(row[0]) if row is not None and str(row[0]) in {"1", str(audit_transcripts.DB_SCHEMA)} else None
        if version is None:
            raise ManagedUpdateError("audit_schema_needs_adapter")
        tables = {row[0] for row in connection.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if version == audit_transcripts.DB_SCHEMA and not audit_transcripts.TABLES.issubset(tables):
            raise ManagedUpdateError("audit_schema_incomplete")
        if connection.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
            raise ManagedUpdateError("audit_database_integrity_failed")
        return {"schema": version, "events": connection.execute("SELECT COUNT(*) FROM events").fetchone()[0],
                "customers": connection.execute("SELECT COUNT(*) FROM customers").fetchone()[0],
                "tokens": connection.execute("SELECT COUNT(*) FROM tokens").fetchone()[0]}


def _snapshot_database(source, target):
    """Use SQLite's backup API, including committed WAL pages, not a file copy."""
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    os.close(fd)
    deadline = time.monotonic() + 120
    with closing(sqlite3.connect(source.as_uri() + "?mode=ro", uri=True, timeout=5)) as original, closing(sqlite3.connect(target)) as copied:
        page_size = original.execute("PRAGMA page_size").fetchone()[0]
        def progress(code, remaining, total):
            if total * page_size > MAX_DATABASE or time.monotonic() > deadline:
                raise ManagedUpdateError("audit_migration_snapshot_limit")
        original.backup(copied, pages=256, progress=progress, sleep=.01)
    with open(target, "rb") as stream:
        os.fsync(stream.fileno())


def _probe_audit(state, folder):
    """Use the hash-pinned private Python, with no provider configuration."""
    from provisioning import audit_runtime
    binary = audit_runtime.runtime_python(state)
    if binary is None:
        raise ManagedUpdateError("audit_migration_runtime_required")
    script = ("import json,sys; from pathlib import Path; sys.path.insert(0,sys.argv[1]); "
              "from provisioning.message_audit import AuditStore; "
              "s=AuditStore(Path(sys.argv[2])); "
              "assert s._db.execute('PRAGMA quick_check').fetchall()[0][0]=='ok'; "
              "v=s._db.execute(\"SELECT value FROM metadata WHERE name='schema'\").fetchone()[0]; "
              "s.close(); print(json.dumps({'schema':int(v),'key_authenticated':True}))")
    result = subprocess.run([str(binary), "-I", "-c", script, str(ROOT), str(folder)],
        env={"PATH": os.defpath, "LANG": "C.UTF-8"}, capture_output=True, timeout=120, check=False)
    try:
        value = json.loads(result.stdout) if len(result.stdout) <= 4096 else None
    except (ValueError, UnicodeError):
        value = None
    if result.returncode or value != {"schema": 2, "key_authenticated": True}:
        raise ManagedUpdateError("audit_migration_probe_failed")
    return value


def _schema_record(state):
    from provisioning import runtime_repair
    raw = read_private(_folder(state) / "schema.json", missing=True)
    if raw is None:
        return None
    value = json_object(raw)
    keys = {"schema", "kind", "state_dir", "identity", "contract", "transaction", "phase", "old", "new", "counts"}
    if (set(value) != keys or value.get("schema") != 1 or value.get("kind") != FORMAT
            or value.get("state_dir") != str(state) or value.get("identity") != _identity(state, "audit")
            or not isinstance(value.get("contract"), str) or not re.fullmatch(r"[a-f0-9]{64}", value["contract"])
            or value.get("phase") not in {"preparing", "prepared", "old_moved", "new_moved", "complete", "failed", "rolled_back"}
            or not isinstance(value.get("transaction"), str) or not re.fullmatch(r"[a-f0-9]{32}", value["transaction"])
            or not runtime_repair._valid_identity(value.get("old"))
            or value.get("new") is not None and not runtime_repair._valid_identity(value["new"])
            or not isinstance(value.get("counts"), dict)):
        raise ManagedUpdateError("audit_migration_record_invalid")
    if value["phase"] not in TERMINAL and value["contract"] != _contract("audit"):
        raise ManagedUpdateError("audit_migration_requires_original_adapter")
    return value


def _schema_places(state, record):
    base = path(_folder(state) / "schema-transactions" / record["transaction"])
    return {"root": base, "target": state / "data", "candidate": base / "candidate",
            "previous": base / "previous", "rejected": base / "rejected"}


def _save_schema(state, record, phase):
    record["phase"] = phase
    write_json(_folder(state) / "schema.json", record)
    write_json(_schema_places(state, record)["root"] / "transaction.json", record)


def _schema_rollback(state, record):
    from provisioning import runtime_repair as repair
    places = _schema_places(state, record)
    old, new = record["old"], record["new"]
    target = repair._identity(places["target"])
    if target == new and new is not None:
        repair._move(places["target"], places["rejected"], new)
        target = None
    if target is None:
        repair._move(places["previous"], places["target"], old)
    elif target != old or repair._identity(places["previous"]) is not None:
        raise ManagedUpdateError("audit_migration_recovery_required")
    if _database_info(places["target"]) != record["counts"]:
        raise ManagedUpdateError("audit_migration_rollback_invalid")
    _save_schema(state, record, "rolled_back")
    return {"component": "audit_schema", "status": "rolled_back", "runtime_applied": False,
            "previous_generation_restored": True, "recovery_required": False}


def _activate_schema(state, record):
    from provisioning import runtime_repair as repair
    places = _schema_places(state, record)
    old, new = record["old"], record["new"]
    target, prior = repair._identity(places["target"]), repair._identity(places["previous"])
    candidate, rejected = repair._identity(places["candidate"]), repair._identity(places["rejected"])
    if new is None or prior not in (None, old) or target not in (None, old, new) or candidate not in (None, new):
        raise ManagedUpdateError("audit_migration_recovery_required")
    if rejected == new:
        return _schema_rollback(state, record)
    if rejected is not None or (target == old) == (prior == old) or (target == new) == (candidate == new):
        raise ManagedUpdateError("audit_migration_recovery_required")
    try:
        _probe_audit(state, places["target"] if target == new else places["candidate"])
        if target == old:
            repair._move(places["target"], places["previous"], old)
            _save_schema(state, record, "old_moved")
            target = None
        if target is None:
            repair._move(places["candidate"], places["target"], new)
            _save_schema(state, record, "new_moved")
        current = _database_info(places["target"])
        if current != {**record["counts"], "schema": 2}:
            raise ManagedUpdateError("audit_migration_counts_changed")
        _probe_audit(state, places["target"])
        _save_schema(state, record, "complete")
        return {"component": "audit_schema", "status": "updated", "runtime_applied": True,
                "previous_generation_retained": True, "schema": 2, "consent_reconfirmation_required": True,
                "runtime_validation_passed": True, "recovery_required": False}
    except (SetupError, OSError, ValueError, sqlite3.Error, subprocess.TimeoutExpired):
        return _schema_rollback(state, record)


def _audit_schema(state, apply):
    # Every applying path, including recovery and an already-current probe,
    # shares the cutover gate. Acquire it after the existing setup lock so
    # first-time migration registration cannot race a queued database swap.
    from provisioning import migration_cutover
    with ExitStack() as stack:
        if apply:
            for folder in (state / "services/audit", state / "service-lock", state / "setup-lock", state / "operator-lock"):
                stack.enter_context(lock(folder))
            stack.enter_context(migration_cutover.setup_guard(state))
        return _audit_schema_locked(state, apply)


def _audit_schema_locked(state, apply):
    from provisioning import runtime_repair as repair
    record = _schema_record(state)
    if record is None or record["phase"] in TERMINAL:
        current = _database_info(state / "data")
        if current["schema"] == 2:
            if apply:
                _probe_audit(state, state / "data")
            return {"component": "audit_schema", "status": "unchanged", "schema": 2,
                    "runtime_applied": False, "runtime_validation_passed": apply,
                    "key_authenticated": apply}
    if not apply:
        return {"component": "audit_schema", "status": "available", "runtime_applied": False,
                "recovery_required": bool(record and record["phase"] not in TERMINAL)}
    repair._stopped(state, "audit")
    if record is not None and record["phase"] not in TERMINAL:
        if record["phase"] != "preparing":
            return _activate_schema(state, record)
        places = _schema_places(state, record)
        if repair._identity(places["target"]) != record["old"] or repair._identity(places["previous"]) is not None:
            raise ManagedUpdateError("audit_migration_recovery_required")
        _save_schema(state, record, "failed")
    current = _database_info(state / "data")
    transactions = private_dir(_folder(state) / "schema-transactions")
    children = list(transactions.iterdir())
    if any(not re.fullmatch(r"[a-f0-9]{32}", p.name) or repair._directory(p) is None for p in children):
        raise ManagedUpdateError("audit_migration_history_invalid")
    if len(children) >= MAX_TRANSACTIONS:
        raise ManagedUpdateError("audit_migration_history_full")
    size = (state / "data/audit.sqlite3").stat().st_size
    if shutil.disk_usage(state).free < max(size * 3, 64 * 1024 * 1024):
        raise ManagedUpdateError("audit_migration_insufficient_space")
    record = {"schema": 1, "kind": FORMAT, "state_dir": str(state), "identity": _identity(state, "audit"),
              "contract": _contract("audit"), "transaction": uuid.uuid4().hex, "phase": "preparing",
              "old": repair._identity(state / "data"), "new": None, "counts": current}
    places = _schema_places(state, record)
    private_dir(places["root"])
    _save_schema(state, record, "preparing")
    try:
        private_dir(places["candidate"])
        for name, maximum in (("owner.json", 4096), ("encryption.key", 32)):
            write_private(places["candidate"] / name, read_private(state / "data" / name, maximum=maximum))
        _snapshot_database(state / "data/audit.sqlite3", places["candidate"] / "audit.sqlite3")
        _probe_audit(state, places["candidate"])
        if _database_info(places["candidate"]) != {**current, "schema": 2}:
            raise ManagedUpdateError("audit_migration_counts_changed")
        if repair._identity(state / "data") != record["old"] or _database_info(state / "data") != current:
            raise ManagedUpdateError("audit_migration_source_changed")
        record["new"] = repair._identity(places["candidate"])
        _save_schema(state, record, "prepared")
    except (SetupError, OSError, ValueError, sqlite3.Error, subprocess.TimeoutExpired):
        _save_schema(state, record, "failed")
        raise ManagedUpdateError("audit_migration_preparation_failed") from None
    return _activate_schema(state, record)


def _safe(component, callback):
    try:
        result = callback()
        if not isinstance(result, dict) or not isinstance(result.get("status"), str):
            raise ManagedUpdateError("managed_adapter_result_invalid")
        return result
    except (SetupError, OSError, ValueError, sqlite3.Error, subprocess.TimeoutExpired) as error:
        reason = getattr(error, "reason", "managed_adapter_failed")
        return {"component": component, "status": "blocked", "reason": reason if isinstance(reason, str) and REASON.fullmatch(reason) else "managed_adapter_failed",
                "runtime_applied": False, "recovery_required": True}


def run(state_dir, role, *, apply=True, startup=False):
    """Run the bound policy. Existing off/check modes are never escalated."""
    from provisioning import runtime_repair, managed_services
    state = path(state_dir)
    if type(apply) is not bool or type(startup) is not bool:
        raise ManagedUpdateError("managed_update_options_invalid")
    selected = policy(state, role) or configure(state, role)
    if selected["mode"] == "off":
        return {**_base(role), "status": "disabled", "mode": "off", "runtime_applied": False, "components": []}
    apply = apply and selected["mode"] == "auto"
    with lock(_folder(state) / "coordinator"):
        current = policy(state, role)
        if current != selected:
            raise ManagedUpdateError("managed_update_policy_changed")
        report = {**_base(role), "status": "running", "identity": selected["identity"], "mode": selected["mode"],
                  "started_at": _now(), "finished_at": None, "components": [], "runtime_applied": False,
                  "startup_triggered": startup, "apply_requested": apply, "contract": _contract(role)}
        _receipt(state, role, report)
        # Whole-source integrity and ownership are checked before any adapter
        # may mutate an installed generation. This is not a publisher signature.
        managed_services._toolkit(ROOT)
        context = runtime_repair.startup_owner(state, role) if startup else ExitStack()
        with context:
            if apply:
                runtime_repair._stopped(state, role)
            rows = [_safe("private_runtime", lambda: _runtime(state, role, apply))]
            engine_recovered = False
            if role == "desk" and rows[0].get("status") in {"unchanged", "updated", "external_managed", "available"}:
                from provisioning import desk_engine_upgrade
                if desk_engine_upgrade.recovery_required(state):
                    rows.append(_safe("desk_claude_engine", lambda: desk_engine_upgrade.run(state, apply=apply)))
                    engine_recovered = True
            if rows[-1].get("status") in {"unchanged", "updated", "external_managed", "available"}:
                rows.append(_safe("desk_adapter" if role == "desk" else "audit_schema",
                                  lambda: _desk(state, apply) if role == "desk" else _audit_schema(state, apply)))
            if role == "desk" and not engine_recovered and rows[-1].get("status") in {"unchanged", "updated", "external_managed", "available"}:
                from provisioning import desk_engine_upgrade
                rows.append(_safe("desk_claude_engine", lambda: desk_engine_upgrade.run(state, apply=apply)))
            if _contract(role) != report["contract"] or policy(state, role) != selected:
                raise ManagedUpdateError("managed_update_inputs_changed")
        good = {"unchanged", "updated", "already_current", "external_managed"} | ({"available"} if not apply else set())
        outcome = "completed" if all(row["status"] in good for row in rows) else "partial"
        report.update(status=outcome, components=rows, finished_at=_now(),
                      runtime_applied=any(row.get("runtime_applied") is True for row in rows),
                      runtime_validation_passed=all(row.get("runtime_validation_passed") is True for row in rows) if apply else False)
        _receipt(state, role, report)
        return report


def before_start(state_dir, role, *, startup_mode="auto", progress=print):
    """Check local recovery guards, then queue optional version discovery.

    A normal service/session start does not repair, migrate, download or
    activate a generation. Explicit maintenance retains those transactions.
    Incomplete local transactions and incompatible schemas still block start.
    """
    from provisioning import runtime_repair
    state = path(state_dir)
    if role not in {"audit", "desk"}:
        raise ManagedUpdateError("managed_installation_required")
    if startup_mode == "off":
        _assert_schema_start_allowed(state, role)
        if role == "desk":
            from provisioning import desk_engine_upgrade
            desk_engine_upgrade.assert_start_allowed(state)
        return {**_base(role), "status": "disabled", "runtime_applied": False}
    if startup_mode != "auto":
        raise ManagedUpdateError("managed_startup_mode_invalid")
    if not runtime_repair._installation(state, role, missing=True):
        return {**_base(role), "status": "not_prepared", "runtime_applied": False}
    _assert_local_start_allowed(state, role)
    key = (str(state), role)
    try:
        selected = policy(state, role)
        if selected is not None and selected["mode"] == "off":
            return {**_base(role), "status": "disabled", "mode": "off", "runtime_applied": False}
        if key in _attempted:
            return {**_base(role), "status": "already_attempted_this_process", "blocking": False,
                    "runtime_applied": False}
        _attempted.add(key)
        from provisioning import startup_jobs
        job = startup_jobs.request("managed_runtime_check", target=state, role=role)
        result = {**_base(role), "status": job["status"], "blocking": False, "check_only": True,
                  "runtime_applied": False, "job": job}
        if job["status"] == "scheduled":
            progress("受管组件版本检查已交给后台；当前已准备好的运行版本继续启动。")
    except (SetupError, OSError, ValueError) as error:
        reason = getattr(error, "reason", "managed_startup_update_unavailable")
        result = {**_base(role), "status": "deferred", "reason": reason if isinstance(reason, str) and REASON.fullmatch(reason) else "managed_startup_update_unavailable",
                  "blocking": False, "runtime_applied": False}
        progress("受管组件后台检查暂不可用；当前运行版本保持不变。")
    # Existing transaction guards are the final authority: a staged or partly
    # moved generation must not be started merely because discovery was soft-fail.
    _assert_local_start_allowed(state, role)
    return result


def _assert_local_start_allowed(state, role):
    from provisioning import runtime_repair
    runtime_repair.assert_start_allowed(state, role)
    if role == "desk":
        from provisioning import desk_source_upgrade, desk_engine_upgrade
        desk_source_upgrade.assert_start_allowed(state)
        desk_engine_upgrade.assert_start_allowed(state)
    _assert_schema_start_allowed(state, role)


def _assert_schema_start_allowed(state, role):
    """Never let AuditStore's legacy in-place migration bypass a staged failure.

    An explicit check/off keeps the old data unchanged; the new service cannot
    silently perform a different migration when its controller opens SQLite.
    """
    if role != "audit":
        return
    record = _schema_record(state) if _folder(state).exists() else None
    if record is not None and record["phase"] not in TERMINAL:
        raise ManagedUpdateError("audit_migration_recovery_required")
    if (state / "data/audit.sqlite3").exists() and _database_info(state / "data")["schema"] != 2:
        raise ManagedUpdateError("audit_schema_upgrade_required")
