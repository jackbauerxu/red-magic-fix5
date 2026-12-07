"""Durable execution-policy snapshots inside a verified desk upgrade journal.

The caller holds the instance lock and has authenticated the new source/CLI.
Original and candidate bytes are saved before either policy or launcher changes.
Every resume and rollback compares both files; unrelated administrator edits are
never overwritten. Resource-policy contents and their binding remain unchanged.
"""
from __future__ import annotations

import hashlib
from pathlib import Path
import re

from provisioning.common import SetupError, json_object, path, private_dir, read_private, write_json, write_private
from provisioning import tenant_boundary

KIND = "red-magic-boundary-upgrade-snapshot-v1"
HEX = re.compile(r"[a-f0-9]{64}\Z")


class BoundaryMigrationError(SetupError):
    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _folder(instance, transaction):
    instance, transaction = path(instance), path(transaction)
    roots = (instance / "source-upgrades/transactions", instance.parent / "runtime-updates/desk-engine/transactions")
    if not any(transaction.parent == root for root in roots) or not re.fullmatch(r"[a-f0-9]{32}", transaction.name):
        raise BoundaryMigrationError("boundary_snapshot_location_invalid")
    return path(transaction / "boundary-migration")


def _read(instance, transaction):
    folder = _folder(instance, transaction)
    value = json_object(read_private(folder / "snapshot.json", maximum=16384))
    fields = {"schema", "kind", "instance_dir", "configured", "phase", "previous_policy_sha256",
              "candidate_policy_sha256", "previous_launcher_sha256", "candidate_launcher_sha256", "resources_sha256"}
    if (set(value) != fields or type(value.get("schema")) is not int or value["schema"] != 1
            or value.get("kind") != KIND or value.get("instance_dir") != str(path(instance))
            or type(value.get("configured")) is not bool or value.get("phase") not in {"prepared", "applied", "restored"}
            or any(value.get(k) is not None and (not isinstance(value[k], str) or not HEX.fullmatch(value[k]))
                   for k in fields if k.endswith("sha256"))
            or value["configured"] and any(value[k] is None for k in fields if k.endswith("sha256") and k != "resources_sha256")
            or not value["configured"] and any(value[k] is not None for k in fields if k.endswith("sha256"))):
        raise BoundaryMigrationError("boundary_snapshot_invalid")
    return folder, value


def _bytes(folder, record, which):
    policy = read_private(folder / (which + "-policy.json"), maximum=16384)
    launcher = read_private(folder / (which + "-executor"), maximum=8192)
    if _digest(policy) != record[which + "_policy_sha256"] or _digest(launcher) != record[which + "_launcher_sha256"]:
        raise BoundaryMigrationError("boundary_snapshot_corrupt")
    return policy, launcher


def _save(folder, value, phase):
    value["phase"] = phase
    write_json(folder / "snapshot.json", value)


def prepare(instance, transaction, *, claude_path=None):
    instance = path(instance)
    tenant_boundary._assert_instance_lock_held(instance)
    folder = private_dir(_folder(instance, transaction))
    if any(folder.iterdir()):
        raise BoundaryMigrationError("boundary_snapshot_already_exists")
    policy = read_private(instance / "tenant-boundary/policy.json", missing=True, maximum=16384)
    value = {"schema": 1, "kind": KIND, "instance_dir": str(instance), "configured": policy is not None,
             "phase": "prepared", "previous_policy_sha256": None, "candidate_policy_sha256": None,
             "previous_launcher_sha256": None, "candidate_launcher_sha256": None, "resources_sha256": None}
    if policy is not None:
        launcher = read_private(instance / "tenant-boundary/executor", maximum=8192)
        planned = tenant_boundary.preview_verified_policy(instance, expected_policy_sha256=_digest(policy), claude_path=claude_path)
        receipt = planned["receipt"]
        value.update({key: receipt[key] for key in value if key.endswith("sha256")})
        for which, p, e in (("previous", policy, launcher), ("candidate", planned["policy_bytes"], planned["launcher_bytes"])):
            write_private(folder / (which + "-policy.json"), p)
            write_private(folder / (which + "-executor"), e)
    _save(folder, value, "prepared")
    return {"configured": value["configured"], "resource_policy_preserved": True, "runtime_verified": False}


def _current(instance, record):
    raw = read_private(instance / "tenant-boundary/policy.json", missing=True, maximum=16384)
    if not record["configured"]:
        if raw is not None:
            raise BoundaryMigrationError("boundary_policy_changed")
        return None, None
    executor = read_private(instance / "tenant-boundary/executor", maximum=8192)
    if (raw is None or _digest(raw) not in {record["previous_policy_sha256"], record["candidate_policy_sha256"]}
            or _digest(executor) not in {record["previous_launcher_sha256"], record["candidate_launcher_sha256"]}):
        raise BoundaryMigrationError("boundary_policy_changed")
    current = json_object(raw)
    if current.get("resources_sha256") != record["resources_sha256"]:
        raise BoundaryMigrationError("boundary_resource_policy_changed")
    tenant_boundary._resource_policy(instance, current)
    return raw, executor


def apply(instance, transaction):
    instance = path(instance)
    tenant_boundary._assert_instance_lock_held(instance)
    folder, record = _read(instance, transaction)
    raw, launcher = _current(instance, record)
    if not record["configured"]:
        _save(folder, record, "applied")
        return {"configured": False, "runtime_verified": False, "resource_policy_preserved": True}
    new_policy, new_launcher = _bytes(folder, record, "candidate")
    candidate = json_object(new_policy)
    if raw != new_policy or launcher != new_launcher:
        receipt = tenant_boundary.migrate_verified_policy(instance, expected_policy_sha256=_digest(raw),
            claude_path=candidate["cli"]["path"] if candidate["cli"] else None,
            expected_candidate_policy_sha256=record["candidate_policy_sha256"])
        if any(receipt[key] != record[key] for key in ("candidate_policy_sha256", "candidate_launcher_sha256", "resources_sha256")):
            raise BoundaryMigrationError("boundary_candidate_changed")
    if _current(instance, record) != (new_policy, new_launcher):
        raise BoundaryMigrationError("boundary_candidate_changed")
    _save(folder, record, "applied")
    verified = tenant_boundary.probe(instance)
    if verified.get("status") != "ready" or verified.get("runtime_verified") is not True:
        raise BoundaryMigrationError("boundary_migration_probe_failed")
    return {"configured": True, "runtime_verified": True, "resource_policy_preserved": True,
            "resources_sha256": record["resources_sha256"], "strong_isolation_verified": verified.get("strong_isolation_verified") is True}


def rollback(instance, transaction):
    instance = path(instance)
    tenant_boundary._assert_instance_lock_held(instance)
    folder, record = _read(instance, transaction)
    raw, launcher = _current(instance, record)
    if record["configured"]:
        old_policy, old_launcher = _bytes(folder, record, "previous")
        if raw != old_policy or launcher != old_launcher:
            tenant_boundary.restore_migrated_policy(instance, expected_current_sha256=_digest(raw),
                previous_policy_bytes=old_policy, previous_launcher_bytes=old_launcher)
        if _current(instance, record) != (old_policy, old_launcher):
            raise BoundaryMigrationError("boundary_rollback_failed")
    _save(folder, record, "restored")
    return {"configured": record["configured"], "restored": True, "resource_policy_preserved": True}
