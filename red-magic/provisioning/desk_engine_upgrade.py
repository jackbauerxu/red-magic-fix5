"""Signed, isolated Claude engine upgrades for one stopped managed workspace.

The updater never adopts an external CLI. Candidate executables stay in private
version directories, authenticated by claude_setup and probed without provider
credentials or network. Only the instance's CLI selector is changed. A private
CAS journal retains the original selector and can recover an interrupted write.
"""
from __future__ import annotations

from contextlib import ExitStack
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import uuid

from provisioning.common import SetupError, json_object, lock, path, private_dir, read_private, write_json, write_private
from provisioning import claude_setup, desk_source_upgrade, runtime_repair, upstream_compatibility, managed_boundary_migration

KIND = "red-magic-desk-engine-upgrade-v1"
HEX = re.compile(r"[a-f0-9]{64}\Z")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+\Z")
TERMINAL = {"complete", "failed", "rolled_back"}
MAX_RECORD = 2 * 1024 * 1024
MAX_GENERATIONS = 8


class EngineUpgradeError(SetupError):
    def __init__(self, reason):
        self.reason = reason if isinstance(reason, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,100}", reason) else "desk_engine_upgrade_failed"
        super().__init__(self.reason)


def _digest(raw):
    return hashlib.sha256(raw).hexdigest()


def _folder(state):
    return path(state / "runtime-updates/desk-engine")


def _identity(state):
    from provisioning import managed_runtime_updates
    return managed_runtime_updates._identity(state, "desk")


def _contract():
    return upstream_compatibility.contract_identity()


def _record(state):
    raw = read_private(_folder(state) / "pending.json", missing=True)
    if raw is None:
        return None
    value = json_object(raw)
    required = {"schema", "kind", "identity", "contract", "transaction", "version", "phase", "old_sha256", "new_sha256", "artifact_sha256"}
    if (set(value) != required or type(value.get("schema")) is not int or value["schema"] != 1
            or value.get("kind") != KIND or value.get("identity") != _identity(state)
            or not isinstance(value.get("contract"), str) or not HEX.fullmatch(value["contract"])
            or not isinstance(value.get("transaction"), str) or not re.fullmatch(r"[a-f0-9]{32}", value["transaction"])
            or not isinstance(value.get("version"), str) or not VERSION.fullmatch(value["version"])
            or value.get("phase") not in {"preparing", "prepared", "selector_written", *TERMINAL}
            or not isinstance(value.get("old_sha256"), str) or not HEX.fullmatch(value["old_sha256"])
            or any(value.get(key) is not None and (not isinstance(value[key], str) or not HEX.fullmatch(value[key]))
                   for key in ("new_sha256", "artifact_sha256"))
            or value["phase"] not in {"preparing", "failed"} and (value["new_sha256"] is None or value["artifact_sha256"] is None)
            or value["phase"] not in TERMINAL and value["contract"] != _contract()):
        raise EngineUpgradeError("desk_engine_recovery_required")
    return value


def _places(state, record):
    folder = path(_folder(state) / "transactions" / record["transaction"])
    return {"transaction": folder, "old": folder / "previous-instance.json", "new": folder / "candidate-instance.json",
            "application": _folder(state) / "applications" / record["version"]}


def _save(state, record, phase):
    record["phase"] = phase
    write_json(_folder(state) / "pending.json", record)
    write_json(_places(state, record)["transaction"] / "transaction.json", record)


def _instance(state):
    raw = read_private(state / "instance/instance.json", maximum=MAX_RECORD)
    value = desk_source_upgrade._instance_record(raw)
    return raw, value


def _saved(state, record, *, candidate=False):
    key = "new" if candidate else "old"
    raw = read_private(_places(state, record)[key], maximum=MAX_RECORD)
    if _digest(raw) != record[key + "_sha256"]:
        raise EngineUpgradeError("desk_engine_recovery_required")
    value = desk_source_upgrade._instance_record(raw)
    if candidate:
        _, previous = _saved(state, record)
        if ({k: v for k, v in value.items() if k != "claude_path"}
                != {k: v for k, v in previous.items() if k != "claude_path"}):
            raise EngineUpgradeError("desk_engine_recovery_required")
    return raw, value


def _application(state, value):
    """Authenticate managed bytes without executing them on the host."""
    binary = path(value["claude_path"])
    initial = state / "claude-engine"
    applications = _folder(state) / "applications"
    if binary.is_relative_to(initial / "versions"):
        directory = initial
    elif binary.is_relative_to(applications):
        relative = binary.relative_to(applications)
        if len(relative.parts) < 4 or not VERSION.fullmatch(relative.parts[0]) or relative.parts[1] != "versions":
            raise EngineUpgradeError("desk_engine_private_application_invalid")
        directory = applications / relative.parts[0]
    else:
        return None
    selection = json_object(read_private(directory / "selection.json"))
    if (set(selection) != {"schema", "source", "platform", "version"} or type(selection.get("schema")) is not int
            or selection["schema"] != 1 or selection.get("source") != "managed"
            or not isinstance(selection.get("version"), str) or not VERSION.fullmatch(selection["version"])
            or selection.get("platform") != claude_setup.platform_key()):
        raise EngineUpgradeError("desk_engine_private_application_invalid")
    version = claude_setup._signed_version(selection["version"])
    gpg = claude_setup._gpg()
    release, manifest_verified = claude_setup._manifest(directory / "metadata" / version, version, selection["platform"], gpg)
    expected = directory / "versions" / (version + "-" + selection["platform"] + "-" + release["artifact_sha256"][:16]) / "claude"
    if (binary != expected or json_object(read_private(directory / "release.json")) != release
            or json_object(read_private(binary.parent / "release.json")) != release):
        raise EngineUpgradeError("desk_engine_private_application_invalid")
    claude_setup._check_binary(binary, release)
    if selection["platform"].startswith("darwin-"):
        claude_setup._macos_signature(binary)
    elif manifest_verified is not True:
        raise EngineUpgradeError("desk_engine_publisher_signature_required")
    return {"version": version, "binary": str(binary), "artifact_sha256": release["artifact_sha256"],
            "application_dir": str(directory), "platform": selection["platform"]}


def _candidate(state, record):
    application = _places(state, record)["application"]
    result = claude_setup.ensure_application(application, version=record["version"], install_missing=True,
        isolated_probe=upstream_compatibility.probe_native)
    if (result.get("status") != "application_ready" or result.get("managed_installation") is not True
            or result.get("manifest_signature_verified") is not True or result.get("signature_method") != "gpg_manifest"
            or result.get("version") != record["version"] or not isinstance(result.get("artifact_sha256"), str)
            or not HEX.fullmatch(result["artifact_sha256"])):
        raise EngineUpgradeError("desk_engine_signed_isolated_candidate_required")
    _, previous = _saved(state, record)
    candidate = {**previous, "claude_path": result["binary"]}
    checked = _application(state, candidate)
    if (checked is None or checked["artifact_sha256"] != result["artifact_sha256"]
            or checked["application_dir"] != str(application)):
        raise EngineUpgradeError("desk_engine_candidate_binding_invalid")
    write_json(_places(state, record)["new"], candidate)
    record["new_sha256"] = _digest(read_private(_places(state, record)["new"], maximum=MAX_RECORD))
    record["artifact_sha256"] = result["artifact_sha256"]
    managed_boundary_migration.prepare(state / "instance", _places(state, record)["transaction"], claude_path=result["binary"])
    _save(state, record, "prepared")


def _cas_instance(state, record, replacement):
    raw, _ = _instance(state)
    if _digest(raw) not in {record["old_sha256"], record["new_sha256"]}:
        raise EngineUpgradeError("desk_engine_instance_changed")
    write_private(state / "instance/instance.json", replacement)


def _rollback(state, record):
    old_raw, previous = _saved(state, record)
    if _application(state, previous) is None:
        raise EngineUpgradeError("desk_engine_previous_application_invalid")
    managed_boundary_migration.rollback(state / "instance", _places(state, record)["transaction"])
    _cas_instance(state, record, old_raw)
    _save(state, record, "rolled_back")
    return {"component": "desk_claude_engine", "status": "rolled_back", "runtime_applied": False,
            "previous_generation_retained": True, "candidate": record["version"], "inference_tested": False}


def _activate(state, record):
    new_raw, candidate = _saved(state, record, candidate=True)
    current_raw, _ = _instance(state)
    if _digest(current_raw) not in {record["old_sha256"], record["new_sha256"]}:
        raise EngineUpgradeError("desk_engine_instance_changed")
    checked = _application(state, candidate)
    if checked is None or checked["artifact_sha256"] != record["artifact_sha256"] or checked["version"] != record["version"]:
        raise EngineUpgradeError("desk_engine_candidate_binding_invalid")
    try:
        upstream_compatibility.probe_native(checked["binary"], checked["application_dir"], expected=record["version"])
        _cas_instance(state, record, new_raw)
        _save(state, record, "selector_written")
        after = _application(state, _instance(state)[1])
        if after != checked:
            raise EngineUpgradeError("desk_engine_activation_health_failed")
        upstream_compatibility.probe_native(after["binary"], after["application_dir"], expected=record["version"])
        boundary = managed_boundary_migration.apply(state / "instance", _places(state, record)["transaction"])
        _save(state, record, "complete")
        return {"component": "desk_claude_engine", "status": "updated", "runtime_applied": True,
                "version": record["version"], "artifact_sha256": record["artifact_sha256"],
                "publisher_signature_verified": True, "isolation_verified": True, "runtime_validation_passed": True,
                "execution_policy_migrated": boundary["configured"],
                "previous_generation_retained": True, "inference_tested": False, "requests_replayed": False}
    except (SetupError, OSError, ValueError):
        return _rollback(state, record)


def assert_start_allowed(state_dir):
    if recovery_required(state_dir):
        raise EngineUpgradeError("desk_engine_recovery_required")
    return True


def recovery_required(state_dir):
    state = path(state_dir)
    if not _folder(state).exists():
        return False
    record = _record(state)
    return record is not None and record["phase"] not in TERMINAL


def run(state_dir, *, apply=True):
    state = path(state_dir)
    if type(apply) is not bool:
        raise EngineUpgradeError("desk_engine_options_invalid")
    _, instance = _instance(state)
    current = _application(state, instance)
    if current is None:
        return {"component": "desk_claude_engine", "status": "external_managed", "runtime_applied": False,
                "reason": "external_cli_not_automatically_replaced"}
    record = _record(state) if _folder(state).exists() else None
    recovering = record is not None and record["phase"] not in TERMINAL
    if recovering:
        version = record["version"]
    else:
        try:
            version = claude_setup._small(claude_setup.RELEASE_ROOT + "/stable", maximum=256).decode("ascii").strip()
        except UnicodeError:
            raise EngineUpgradeError("desk_engine_stable_metadata_invalid") from None
    upstream_compatibility._native_contract(version)
    if not recovering and tuple(map(int, version.split('.'))) <= tuple(map(int, current["version"].split('.'))):
        return {"component": "desk_claude_engine", "status": "unchanged", "runtime_applied": False,
                "version": current["version"], "candidate": version, "runtime_validation_passed": False,
                "artifact_authenticated": True, "isolated_probe_performed": False,
                "downgrade_avoided": version != current["version"]}
    if record is not None and record["phase"] == "rolled_back" and record["version"] == version:
        return {"component": "desk_claude_engine", "status": "deferred", "runtime_applied": False,
                "reason": "failed_cli_version_held", "candidate": version}
    if not apply:
        return {"component": "desk_claude_engine", "status": "available", "runtime_applied": False,
                "version": current["version"], "candidate": version, "recovery_required": recovering}
    with ExitStack() as stack:
        stack.enter_context(lock(state / "services/desk"))
        stack.enter_context(lock(state / "instance"))
        stack.enter_context(lock(_folder(state)))
        runtime_repair._stopped(state, "desk")
        runtime_repair.assert_start_allowed(state, "desk")
        desk_source_upgrade.assert_start_allowed(state)
        if _record(state) != record:
            raise EngineUpgradeError("desk_engine_record_changed")
        raw, value = _instance(state)
        if _application(state, value) != current:
            raise EngineUpgradeError("desk_engine_instance_changed")
        if not recovering:
            transactions = private_dir(_folder(state) / "transactions")
            entries = list(transactions.iterdir())
            if any(not re.fullmatch(r"[a-f0-9]{32}", entry.name) or runtime_repair._directory(entry) is None for entry in entries):
                raise EngineUpgradeError("desk_engine_history_invalid")
            if len(entries) >= MAX_GENERATIONS:
                raise EngineUpgradeError("desk_engine_history_full")
            if shutil.disk_usage(state).free < 1024 * 1024 * 1024:
                raise EngineUpgradeError("desk_engine_insufficient_space")
            record = {"schema": 1, "kind": KIND, "identity": _identity(state), "contract": _contract(),
                      "transaction": uuid.uuid4().hex, "version": version, "phase": "preparing",
                      "old_sha256": _digest(raw), "new_sha256": None, "artifact_sha256": None}
            private_dir(_places(state, record)["transaction"])
            write_private(_places(state, record)["old"], raw)
            _save(state, record, "preparing")
        if record["phase"] == "preparing":
            if _digest(raw) != record["old_sha256"]:
                raise EngineUpgradeError("desk_engine_recovery_required")
            try:
                _candidate(state, record)
            except (SetupError, OSError, ValueError):
                _save(state, record, "failed")
                raise
        return _activate(state, record)
