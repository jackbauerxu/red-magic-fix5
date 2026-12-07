"""Fixed candidates and fail-closed upstream compatibility coordination.

Source commits and runtime artifacts are deliberately different identities.
The 17-repository cache is inert. Data releases and signed native CLI updates
use their real adapters; unreviewed application protocols/toolchains remain
blocked until a reviewed toolkit supplies the required adapter. A saved report
is evidence, never authority to skip a fresh validation or transaction gate.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import signal
import stat
import subprocess
import tempfile

from provisioning import update_sources
from provisioning.common import SetupError, json_object, lock, path, private_dir, read_private, write_json


FORMAT = "red-magic-upstream-compatibility-v1"
COMPONENTS = tuple(update_sources.CATALOG)
MAX_REPORT = 2 * 1024 * 1024
HISTORY_LIMIT = 30
REASON = re.compile(r"[a-z][a-z0-9_]{0,119}\Z")
HEX = re.compile(r"[a-f0-9]{64}\Z")
VERSION = re.compile(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\Z")
ROOT = Path(__file__).resolve().parent.parent
NATIVE_SERIES = (2, 1)


class CompatibilityError(SetupError):
    def __init__(self, reason):
        self.reason = reason if isinstance(reason, str) and REASON.fullmatch(reason) else "compatibility_failed"
        super().__init__(self.reason)


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()


def _utc():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def contracts():
    """Versioned, shipped contracts. Local reports cannot widen these rules."""
    pins = json_object((ROOT / "integrations/upstreams.lock.json").read_bytes())
    reviewed = {
        "magpie": [pins["oneclick"]["magpie_account_api_reviewed_commit"]],
        "claude_cage": [pins["claude_cage"]["reviewed_commit"], pins["oneclick"]["cage_release_source_commit"]],
        "agent_route": [pins["agent_route"]["reviewed_source_commit"]],
        "cc_gateway": [pins["cc_gateway"]["reviewed_commit"]],
        "claude_cleanup": [pins["claude_cleanup"]["reviewed_commit"]],
        "claude_channels": [pins["claude_channels"]["reviewed_commit"]],
        "cc_desk": [pins["cc_desk"]["reviewed_commit"]],
    }
    runtime = {"magpie": "gateway_images", "agent_route": "agent_route_data",
               "claude_code": "native_claude", "cc_desk": "reviewed_desk_source_transaction",
               "nginx": "gateway_images", "cloudflared": "gateway_images", "caddy": "gateway_images"}
    result = {}
    for name in COMPONENTS:
        kind = ("system_package" if name in {"python", "docker_engine", "docker_compose"}
                else "pinned_toolchain" if name in {"node", "bun", "electron"}
                else "signed_native_release" if name == "claude_code"
                else "container_artifact" if name in {"nginx", "cloudflared", "caddy"}
                else "reviewed_source")
        value = {"id": name + ":v1", "component": name, "kind": kind,
                 "reviewed_commits": reviewed.get(name, []), "runtime_adapter": runtime.get(name),
                 "unknown_code_policy": "needs_adapter", "runtime_validation_required": True}
        if name == "agent_route":
            value["runtime_contract"] = "verified_release_manifest_index_rules_licenses_strict_export"
            value["runtime_code_executed"] = False
        if name == "claude_code":
            value["version_constraint"] = ">=2.1.0,<2.2.0"
            value["runtime_contract"] = "publisher_signature_exact_artifact_isolated_version_profile_cas_health"
        if name == "cc_desk":
            value["reviewed_archive_sha256"] = pins["cc_desk"]["source_archive_sha256"]
        result[name] = value
    return result


def contract_identity():
    helpers = ("provisioning/upstream_compatibility.py", "provisioning/update_sources.py",
               "provisioning/update_runtime.py", "provisioning/claude_setup.py",
               "provisioning/tenant_boundary.py", "integrations/agent_route.py",
               "provisioning/route_prepare.py", "provisioning/managed_runtime_updates.py",
               "provisioning/runtime_repair.py", "provisioning/desk_source_upgrade.py",
               "provisioning/managed_boundary_migration.py",
               "provisioning/desk_engine_upgrade.py", "integrations/upstreams.lock.json")
    return _digest({"contracts": contracts(), "helpers": {
        name: hashlib.sha256((ROOT / name).read_bytes()).hexdigest() for name in helpers}})


def _selection(components):
    return update_sources._selection(COMPONENTS if components is None else components)


def _initialize(state_dir, source_state_dir):
    state, sources = path(state_dir), path(source_state_dir)
    if state == sources or state in sources.parents or sources in state.parents:
        raise CompatibilityError("compatibility_source_state_overlap")
    private_dir(state)
    expected = {"schema": 1, "kind": FORMAT, "uid": os.geteuid(), "source_state_dir": str(sources)}
    raw = read_private(state / "owner.json", missing=True)
    if raw is None:
        if any(item.name != ".installer.lock" for item in state.iterdir()):
            raise CompatibilityError("compatibility_state_not_owned")
        write_json(state / "owner.json", expected)
    elif json_object(raw) != expected:
        raise CompatibilityError("compatibility_state_identity_changed")
    return state, sources


def _read(state_dir):
    state = path(state_dir)
    if not state.exists():
        return state, None, None
    info = state.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise CompatibilityError("compatibility_state_not_private")
    owner = json_object(read_private(state / "owner.json"))
    if (set(owner) != {"schema", "kind", "uid", "source_state_dir"}
            or type(owner.get("schema")) is not int or owner["schema"] != 1
            or owner.get("kind") != FORMAT or type(owner.get("uid")) is not int or owner["uid"] != os.geteuid()
            or not isinstance(owner.get("source_state_dir"), str)
            or str(path(owner["source_state_dir"])) != owner["source_state_dir"]):
        raise CompatibilityError("compatibility_state_not_owned")
    raw = read_private(state / "last-check.json", missing=True, maximum=MAX_REPORT)
    report = json_object(raw) if raw is not None else None
    if report is not None:
        fields = {"schema", "kind", "status", "checked_at", "source_state_dir", "contracts_sha256",
                  "results", "remote_checked_now", "runtime_applied", "all_runtimes_latest", "source_only"}
        if (set(report) != fields or report.get("schema") != 1 or report.get("kind") != FORMAT
                or report.get("source_state_dir") != owner["source_state_dir"]
                or not isinstance(report.get("contracts_sha256"), str) or not HEX.fullmatch(report["contracts_sha256"])
                or report.get("runtime_applied") is not False or report.get("all_runtimes_latest") is not False
                or report.get("source_only") is not True or type(report.get("remote_checked_now")) is not bool
                or not isinstance(report.get("checked_at"), str) or len(report["checked_at"]) > 64
                or not isinstance(report.get("results"), list) or not 1 <= len(report["results"]) <= len(COMPONENTS)):
            raise CompatibilityError("compatibility_report_invalid")
        seen = set()
        for item in report["results"]:
            row_fields = {"component", "repository", "candidate", "contract", "runtime_applied",
                          "runtime_validation_passed", "upstream_code_executed", "publisher_signature_verified",
                          "validation", "status", "reason"}
            if (not isinstance(item, dict) or set(item) != row_fields or item.get("component") not in COMPONENTS
                    or item["component"] in seen or item.get("runtime_applied") is not False
                    or item.get("runtime_validation_passed") is not False
                    or item.get("upstream_code_executed") is not False or item.get("publisher_signature_verified") is not False
                    or item.get("status") not in {"blocked", "needs_adapter", "artifact_required", "supported_source", "source_verified"}
                    or not isinstance(item.get("reason"), str) or not REASON.fullmatch(item["reason"])
                    or item.get("repository") != update_sources.CATALOG[item["component"]]["repository"]):
                raise CompatibilityError("compatibility_report_invalid")
            seen.add(item["component"])
            candidate = item.get("candidate")
            if candidate is not None and (not isinstance(candidate, dict)
                    or set(candidate) != {"commit", "archive_sha256", "content_tree_sha256", "archive_bytes"}
                    or not isinstance(candidate["commit"], str) or not update_sources.SHA.fullmatch(candidate["commit"])
                    or any(not isinstance(candidate[key], str) or not HEX.fullmatch(candidate[key])
                           for key in ("archive_sha256", "content_tree_sha256"))
                    or type(candidate["archive_bytes"]) is not int or not 0 < candidate["archive_bytes"] <= update_sources.MAX_ARCHIVE):
                raise CompatibilityError("compatibility_candidate_invalid")
            validation = item.get("validation")
            if validation is not None and (not isinstance(validation, dict)
                    or set(validation) != {"level", "checked_at", "archive_extracted", "runtime_validation_passed"}
                    or validation.get("level") != "fixed_source_identity_and_archive_structure"
                    or validation.get("archive_extracted") is not False or validation.get("runtime_validation_passed") is not False
                    or not isinstance(validation.get("checked_at"), str) or len(validation["checked_at"]) > 64):
                raise CompatibilityError("compatibility_validation_invalid")
    return state, owner, report


def _candidate(snapshot):
    return {key: snapshot[key] for key in ("commit", "archive_sha256", "content_tree_sha256", "archive_bytes")}


def _row(component, contract, candidate=None):
    base = {"component": component, "repository": update_sources.CATALOG[component]["repository"],
            "candidate": candidate, "contract": contract, "runtime_applied": False,
            "runtime_validation_passed": False, "upstream_code_executed": False,
            "publisher_signature_verified": False, "validation": None}
    if candidate is None:
        return {**base, "status": "blocked", "reason": "source_candidate_not_cached"}
    kind = contract["kind"]
    if kind == "system_package":
        return {**base, "status": "blocked", "reason": "system_package_migration_adapter_required"}
    if kind == "pinned_toolchain":
        return {**base, "status": "needs_adapter", "reason": "reviewed_toolchain_release_required"}
    if kind in {"signed_native_release", "container_artifact"}:
        return {**base, "status": "artifact_required", "reason": "source_commit_does_not_identify_runtime_artifact"}
    if candidate["commit"] not in contract["reviewed_commits"]:
        return {**base, "status": "needs_adapter", "reason": "unreviewed_source_commit"}
    if contract.get("reviewed_archive_sha256") not in (None, candidate["archive_sha256"]):
        return {**base, "status": "blocked", "reason": "reviewed_archive_digest_mismatch"}
    return {**base, "status": "supported_source", "reason": "reviewed_source_requires_target_runtime_validation"}


def _summary(rows):
    if any(row["status"] == "needs_adapter" for row in rows):
        return "needs_adapter"
    if any(row["status"] == "blocked" for row in rows):
        return "blocked"
    return "checked"


def _report(sources, rows, *, remote=False):
    return {"schema": 1, "kind": FORMAT, "status": _summary(rows), "checked_at": _utc(),
            "source_state_dir": str(sources), "contracts_sha256": contract_identity(), "results": rows,
            "remote_checked_now": remote, "runtime_applied": False, "all_runtimes_latest": False,
            "source_only": True}


def check(state_dir, source_state_dir, *, components=None, synchronize=False, progress=None):
    """Pin all requested local candidates, optionally refreshing public sources."""
    selected = _selection(components)
    if type(synchronize) is not bool:
        raise CompatibilityError("compatibility_sync_option_invalid")
    with lock(state_dir):
        state, sources = _initialize(state_dir, source_state_dir)
        if synchronize:
            update_sources.sync_sources(sources, selected, progress=progress)
        table = contracts()
        rows = []
        for component in selected:
            try:
                snapshot = update_sources.snapshot(sources, component)
                row = _row(component, table[component], _candidate(snapshot))
            except (SetupError, OSError, ValueError):
                row = _row(component, table[component])
            rows.append(row)
        result = _report(sources, rows, remote=synchronize)
        write_json(state / "last-check.json", result)
        return result


def status(state_dir):
    """Recheck local candidate identities; no mutation, network or execution."""
    state, owner, report = _read(state_dir)
    if owner is None or report is None:
        return {"schema": 1, "kind": FORMAT, "status": "not_configured", "results": [],
                "remote_checked_now": False, "runtime_applied": False, "all_runtimes_latest": False,
                "source_only": True}
    changed = report["contracts_sha256"] != contract_identity()
    table = contracts()
    rows = []
    for row in report["results"]:
        value = _row(row["component"], table[row["component"]], row["candidate"])
        if value["status"] == "supported_source":
            if row["status"] == "source_verified" and row["validation"] is not None:
                value.update(status="source_verified", reason="runtime_target_validation_still_required", validation=row["validation"])
            elif row["status"] == "blocked" and row["reason"] == "source_archive_contract_failed":
                value.update(status="blocked", reason="source_archive_contract_failed")
        try:
            if changed:
                raise CompatibilityError("adapter_contract_changed_recheck")
            if row["candidate"] is not None:
                current = update_sources.snapshot(owner["source_state_dir"], row["component"],
                                                   commit=row["candidate"]["commit"])
                if _candidate(current) != row["candidate"]:
                    raise CompatibilityError("source_candidate_changed")
        except (SetupError, OSError, ValueError):
            value.update(status="blocked", reason="adapter_contract_changed_recheck" if changed
                         else "source_candidate_changed_or_unavailable", validation=None)
        rows.append(value)
    return {**report, "status": _summary(rows), "results": rows, "remote_checked_now": False,
            "runtime_applied": False, "all_runtimes_latest": False}


def validate(state_dir, *, component=None, progress=None):
    """Validate fixed source contents, never call static checks runtime success.

    Source-only contracts have no authority to execute a checkout or deploy it.
    Actual native/data validation occurs in coordinate_runtime with an owned
    target; all such executable probes are isolated and freshly repeated.
    """
    if component is not None:
        update_sources._component(component)
    with lock(state_dir):
        state, owner, saved = _read(state_dir)
        if owner is None or saved is None:
            raise CompatibilityError("compatibility_check_required")
        result = status(state)
        if component is not None and component not in {row["component"] for row in result["results"]}:
            raise CompatibilityError("compatibility_component_not_checked")
        rows = []
        for row in result["results"]:
            value = dict(row)
            if (component is None or component == row["component"]) and row["status"] in {"supported_source", "source_verified"}:
                try:
                    if progress:
                        progress("核对固定源码契约：" + row["component"])
                    snapshot = update_sources.snapshot(owner["source_state_dir"], row["component"],
                                                       commit=row["candidate"]["commit"])
                    checked = update_sources._validate_archive(Path(snapshot["source_archive"]),
                        snapshot["repository"], snapshot["commit"])
                    if any(checked[key] != snapshot[key] for key in checked):
                        raise CompatibilityError("source_archive_contract_changed")
                    value.update(status="source_verified", reason="runtime_target_validation_still_required",
                        validation={"level": "fixed_source_identity_and_archive_structure", "checked_at": _utc(),
                                    "archive_extracted": False, "runtime_validation_passed": False})
                except (SetupError, OSError, ValueError):
                    value.update(status="blocked", reason="source_archive_contract_failed", validation=None)
            rows.append(value)
        result = {**result, "status": _summary(rows), "results": rows, "remote_checked_now": False}
        write_json(state / "last-check.json", result)
        return result


def _native_contract(version):
    if not isinstance(version, str) or not VERSION.fullmatch(version):
        raise CompatibilityError("native_candidate_version_invalid")
    if tuple(map(int, version.split(".")[:2])) != NATIVE_SERIES:
        raise CompatibilityError("native_version_needs_adapter")


def _sandbox_script(binary, expected, hidden):
    # This script is trusted coordinator code, not taken from the candidate.
    # Candidate stdout/stderr have private bounded files and never reach the
    # control-plane terminal or JSON parser as commands or arbitrary messages.
    return "\n".join([
        "import hashlib,json,os,pathlib,re,subprocess,tempfile",
        "fields=dict(line.split(':',1) for line in pathlib.Path('/proc/self/status').read_text().splitlines() if ':' in line)",
        "proof={'ns':{n:os.readlink('/proc/self/ns/'+n) for n in ['user','pid','net','mnt']},'nnp':fields.get('NoNewPrivs','').strip(),'caps':fields.get('CapEff','').strip(),'hidden_absent':all(not pathlib.Path(p).exists() for p in " + repr(hidden) + "),'home':os.environ.get('HOME'),'environment':sorted(os.environ)}",
        "result={'proof':proof,'version':None,'artifact_sha256':None,'code':0}",
        "binary=" + repr(binary),
        "if binary is not None:",
        "    checksum=hashlib.sha256()",
        "    with open(binary,'rb') as f:",
        "        while chunk:=f.read(1048576): checksum.update(chunk)",
        "    result['artifact_sha256']=checksum.hexdigest()",
        "    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:",
        "        child=subprocess.run([binary,'--version'],stdin=subprocess.DEVNULL,stdout=out,stderr=err,timeout=20,close_fds=True,cwd='/tmp/home')",
        "        if out.tell()>8192 or err.tell()>8192: raise RuntimeError('candidate_output_limit')",
        "        out.seek(0); text=out.read().decode('ascii').strip()",
        "    match=re.fullmatch(r'([0-9]+\\.[0-9]+\\.[0-9]+) \\(Claude Code\\)',text)",
        "    result['code']=child.returncode",
        "    result['version']=match[1] if match else None",
        "print(json.dumps(result,sort_keys=True))",
    ])


def _isolated(binary=None, *, expected=None, hidden=()):
    from provisioning import tenant_boundary
    fd = None
    try:
        bwrap, python = tenant_boundary._tools()
        host = {name: os.readlink("/proc/self/ns/" + name) for name in ("user", "pid", "net", "mnt")}
        home = pwd.getpwuid(os.geteuid()).pw_dir
        hidden = sorted({str(path(item)) for item in (*hidden, home) if str(path(item)) not in {"/", "/usr", "/bin", "/lib", "/lib64"}})
        checksum = None
        if binary is not None:
            binary = path(binary)
            before = binary.stat()
            if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                    or before.st_mode & 0o077 or before.st_nlink != 1 or not os.access(binary, os.X_OK)
                    or not 0 < before.st_size <= 512 * 1024 * 1024):
                raise CompatibilityError("native_candidate_properties_invalid")
            fd = os.open(binary, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            after = os.fstat(fd)
            if ((before.st_dev, before.st_ino, before.st_size) != (after.st_dev, after.st_ino, after.st_size)
                    or not stat.S_ISREG(after.st_mode) or after.st_uid != os.geteuid()
                    or after.st_mode & 0o077 or after.st_nlink != 1 or not after.st_mode & stat.S_IXUSR):
                raise CompatibilityError("native_candidate_changed_during_open")
            checksum = hashlib.sha256()
            while chunk := os.read(fd, 1024 * 1024):
                checksum.update(chunk)
            checksum = checksum.hexdigest()
            os.lseek(fd, 0, os.SEEK_SET)
        with tenant_boundary._filter_fd() as seccomp:
            command = tenant_boundary._base_command(bwrap, seccomp)
            command += ["--dir", "/tmp/home", "--chdir", "/tmp/home", "--setenv", "HOME", "/tmp/home",
                "--setenv", "XDG_CONFIG_HOME", "/tmp/home", "--setenv", "CLAUDE_CONFIG_DIR", "/tmp/home",
                "--setenv", "DISABLE_AUTOUPDATER", "1", "--setenv", "DISABLE_UPDATES", "1",
                "--setenv", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1", "--setenv", "NO_COLOR", "1"]
            if fd is not None:
                command += ["--dir", "/candidate", "--ro-bind", "/proc/self/fd/" + str(fd), "/candidate/claude"]
            command += ["--remount-ro", "/", "--", str(python), "-I", "-c", _sandbox_script(
                "/candidate/claude" if fd is not None else None, expected, hidden)]
            with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
                process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                    cwd="/", env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
                    pass_fds=(seccomp,) if fd is None else (seccomp, fd), close_fds=True,
                    start_new_session=True, preexec_fn=tenant_boundary._limits)
                try:
                    process.wait(timeout=30)
                except subprocess.TimeoutExpired:
                    raise CompatibilityError("sandbox_probe_timed_out") from None
                finally:
                    # Parent-death handling is insufficient if this operation
                    # is interrupted while the long-lived GUI stays alive.
                    # Kill the entire probe group on every unfinished exit.
                    if process.poll() is None:
                        try:
                            os.killpg(process.pid, signal.SIGKILL)
                        except ProcessLookupError:
                            pass
                        process.wait(timeout=10)
                if process.returncode or out.tell() > 16384 or err.tell() > 16384:
                    raise CompatibilityError("sandbox_probe_failed")
                out.seek(0)
                result = json_object(out.read())
        proof = result.get("proof", {})
        allowed_env = {"PATH", "LANG", "HOME", "XDG_CONFIG_HOME", "CLAUDE_CONFIG_DIR", "DISABLE_AUTOUPDATER",
                       "DISABLE_UPDATES", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "NO_COLOR"}
        if (not isinstance(proof, dict) or proof.get("nnp") != "1" or proof.get("caps") != "0000000000000000"
                or proof.get("hidden_absent") is not True or proof.get("home") != "/tmp/home"
                or proof.get("environment") != sorted(allowed_env) or not isinstance(proof.get("ns"), dict)
                or set(proof["ns"]) != set(host) or any(not isinstance(proof["ns"][key], str)
                    or not re.fullmatch(re.escape(key) + r":\[[0-9]{1,20}\]", proof["ns"][key])
                    or proof["ns"][key] == host[key] for key in host)):
            raise CompatibilityError("sandbox_proof_invalid")
        if binary is not None and (result.get("artifact_sha256") != checksum or result.get("code") != 0
                or not isinstance(result.get("version"), str) or not VERSION.fullmatch(result["version"])
                or expected is not None and result["version"] != expected):
            raise CompatibilityError("native_candidate_probe_failed")
        return {"status": "validated", "sandbox": "linux_namespace_seccomp", "isolation_verified": True,
                "version": result.get("version"), "artifact_sha256": checksum,
                "network_available": False, "host_home_mounted": False, "control_state_mounted": False,
                "host_credentials_in_environment": False, "vm_isolation": False,
                "host_memory_quota_enforced": False, "candidate_executed": binary is not None}
    except tenant_boundary.BoundaryError as error:
        raise CompatibilityError("sandbox_" + error.reason) from None
    except CompatibilityError:
        raise
    except (SetupError, OSError, KeyError, ValueError, subprocess.SubprocessError):
        raise CompatibilityError("sandbox_unavailable") from None
    finally:
        if fd is not None:
            os.close(fd)


def isolation_status():
    """Perform a real empty sandbox probe; never execute candidate code."""
    try:
        return _isolated()
    except CompatibilityError as error:
        return {"status": "blocked", "reason": error.reason, "isolation_verified": False,
                "candidate_executed": False, "host_fallback_used": False}


def probe_native(binary, directory, expected=None):
    """Drop-in trusted probe callback for the signed native installation path."""
    from provisioning import claude_setup
    try:
        if expected is not None:
            _native_contract(expected)
        value = _isolated(binary, expected=expected, hidden=(directory, ROOT))
        _native_contract(value["version"])
        write_json(path(directory) / "compatibility-validation.json", {
            "schema": 1, "kind": FORMAT, "checked_at": _utc(), "contracts_sha256": contract_identity(),
            "candidate": {"version": value["version"], "artifact_sha256": value["artifact_sha256"]},
            "validation": value, "inference_tested": False})
    except CompatibilityError as error:
        raise claude_setup.ClaudeSetupError(error.reason) from None
    return {"binary": str(path(binary)), "resolved_binary": str(path(binary)), "version": value["version"]}


def _runtime_record(state, value):
    folder = private_dir(state / "compatibility-runtime")
    expected = {"schema": 1, "kind": FORMAT, "uid": os.geteuid(), "updates_state_dir": str(state)}
    raw = read_private(folder / "owner.json", missing=True)
    if raw is None:
        if any(item.name != ".installer.lock" for item in folder.iterdir()):
            raise CompatibilityError("runtime_compatibility_state_not_owned")
        write_json(folder / "owner.json", expected)
    elif json_object(raw) != expected:
        raise CompatibilityError("runtime_compatibility_state_not_owned")
    history = private_dir(folder / "history")
    name = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%f") + ".json"
    write_json(history / name, value)
    write_json(folder / "last-run.json", value)
    for old in sorted(item for item in history.iterdir() if re.fullmatch(r"[0-9]{8}T[0-9]{12}\.json", item.name))[:-HISTORY_LIMIT]:
        read_private(old, maximum=MAX_REPORT)
        old.unlink()


def _safe_runtime(component, operation):
    try:
        value = operation()
        if not isinstance(value, dict) or not isinstance(value.get("status"), str):
            raise CompatibilityError("runtime_adapter_response_invalid")
        return {**value, "component": component}
    except Exception:
        return {"component": component, "status": "failed", "reason": "runtime_compatibility_operation_failed",
                "runtime_applied": False, "previous_runtime_preserved_or_recovery_required": True}


def _native_runtime(state, policy, apply):
    from provisioning import update_runtime
    target = policy["target"]
    args = (state / "runtime", target["profile_state"], target["profile_name"])
    checked = update_runtime.update_native(*args, toolkit_directory=policy["toolkit_directory"], apply=False)
    if checked.get("status") == "deferred" and checked.get("reason") == "interrupted_update_needs_recovery":
        if not apply:
            return checked
        ready = isolation_status()
        if ready["status"] != "validated":
            return {"status": "blocked", "reason": ready["reason"], "validation": ready,
                    "runtime_applied": False, "recovery_required": True}
        return update_runtime.update_native(*args, toolkit_directory=policy["toolkit_directory"], apply=True,
                                             isolated_probe=probe_native)
    if checked.get("status") != "available":
        return {**checked, "runtime_applied": False}
    version = checked.get("candidate")
    preserved = {"mutation_started": False, "pending_transaction": False, "recovery_required": False}
    try:
        _native_contract(version)
    except CompatibilityError as error:
        return {**checked, **preserved, "status": "needs_adapter", "reason": error.reason, "runtime_applied": False}
    if not apply:
        return {**checked, "contract": "claude_code:v1", "validation": "required", "runtime_applied": False}
    ready = isolation_status()
    if ready["status"] != "validated":
        return {**checked, **preserved, "status": "blocked", "reason": ready["reason"], "validation": ready, "runtime_applied": False}
    value = update_runtime.update_native(*args, toolkit_directory=policy["toolkit_directory"], apply=True,
                                         expected_version=version, isolated_probe=probe_native)
    return {**value, "candidate": version, "contract": "claude_code:v1",
            "runtime_applied": value.get("status") == "updated", "isolated_probe_required": True,
            "runtime_validation_passed": value.get("status") == "updated",
            "old_runtime_retained": True, "inference_tested": False}


def _images_runtime(state, policy, apply):
    from provisioning import update_runtime
    checked = update_runtime.update_images(state / "runtime", policy["target"]["gateway_root"], apply=False)
    if checked.get("status") != "available":
        # Interrupted image transitions use the adapter's existing recovery,
        # which restores the previously selected generation. Never start a new
        # candidate merely because a saved compatibility report said passed.
        if apply and checked.get("reason") == "interrupted_update_needs_recovery":
            return update_runtime.update_images(state / "runtime", policy["target"]["gateway_root"], apply=True)
        return {**checked, "runtime_applied": False}
    return {**checked, "status": "needs_adapter", "reason": "image_protocol_candidate_validation_required",
            "runtime_applied": False, "current_images_preserved": True,
            "mutation_started": False, "pending_transaction": False, "recovery_required": False,
            "source_commit_is_binary_attestation": False,
            "validation": {"level": "publisher_digest_discovery", "runtime_validation_passed": False}}


def _routes_runtime(state, policy, apply):
    from provisioning import update_runtime
    checked = update_runtime.update_routes(state / "runtime", proxy_group=policy["proxy_group"], apply=False)
    if not apply or checked.get("status") != "available":
        return {**checked, "runtime_applied": False, "upstream_code_executed": False}
    candidate = checked.get("candidate")
    if not isinstance(candidate, str) or not update_sources.SHA.fullmatch(candidate):
        raise CompatibilityError("route_candidate_invalid")
    # prepare() validates manifest, index, each payload, licences and the full
    # reconstructed export before the existing active pointer is published.
    result = update_runtime.update_routes(state / "runtime", proxy_group=policy["proxy_group"],
                                         release_sha=candidate, apply=True)
    return {**result, "candidate": candidate, "contract": "agent_route:v1",
            "runtime_applied": result.get("status") == "updated", "upstream_code_executed": False,
            "validation": {"level": "verified_data_schema_and_strict_export", "executable_code": False},
            "client_applied": False, "cage_applied": False}


def coordinate_runtime(state_dir, policy, *, apply):
    """Internal updates.py gate; policy is reloaded under its existing lock."""
    import updates
    state = path(state_dir)
    current = updates.load_policy(state)
    if current != policy:
        raise CompatibilityError("runtime_policy_changed")
    if type(apply) is not bool:
        raise CompatibilityError("runtime_apply_option_invalid")
    evidence = {"schema": 1, "kind": FORMAT, "checked_at": _utc(), "role": policy["role"],
        "identity": policy["identity"], "target_sha256": _digest(policy["target"]),
        "contracts_sha256": contract_identity(), "apply_requested": apply,
        "all_runtimes_latest": False, "inference_tested": False}
    _runtime_record(state, {**evidence, "phase": "running", "results": []})
    rows = []
    if policy["role"] == "server":
        rows.append(_safe_runtime("gateway_images", lambda: _images_runtime(state, policy, apply)))
    elif policy["role"] == "native-client":
        rows.append(_safe_runtime("native_claude", lambda: _native_runtime(state, policy, apply)))
    else:
        rows.append({"component": "cage_application", "status": "needs_adapter",
                     "reason": "cage_application_vm_migration_contract_required", "runtime_applied": False,
                     "mutation_started": False, "pending_transaction": False, "recovery_required": False})
    if policy["network"]:
        rows.append(_safe_runtime("agent_route_data", lambda: _routes_runtime(state, policy, apply)))
    else:
        rows.append({"component": "agent_route_data", "status": "disabled_by_policy", "runtime_applied": False})
    _runtime_record(state, {**evidence, "phase": "complete", "results": rows})
    return rows


def run_auto(state_dir, source_state_dir, *, target=None, progress=None):
    """Refresh all 17 sources, validate fixed contracts, run an existing policy.

    target is an already-owned updates policy directory, not a command, URL or
    credential mapping. CLI callers additionally verify its installation bind.
    The existing policy's off/check modes are respected by updates.run_updates.
    """
    managed = isinstance(target, dict)
    if managed and (set(target) != {"role", "state_dir"} or target.get("role") not in {"audit", "desk"}
                    or not isinstance(target.get("state_dir"), str) or not Path(target["state_dir"]).is_absolute()):
        raise CompatibilityError("managed_runtime_target_invalid")
    if target is not None and not managed and not isinstance(target, (str, Path)):
        raise CompatibilityError("runtime_target_policy_path_required")
    check(state_dir, source_state_dir, synchronize=True, progress=progress)
    result = validate(state_dir, progress=progress)
    runtime = None
    if managed:
        from provisioning import managed_runtime_updates
        runtime = managed_runtime_updates.run(path(target["state_dir"]), target["role"])
    elif target is not None:
        import updates
        updates.load_policy(path(target))
        runtime = updates.run_updates(path(target), action="run")
    return {**result, "source_only": target is None, "runtime": runtime,
            "runtime_applied": bool(runtime and any(row.get("runtime_applied") is True
                for row in runtime.get("components", []))), "all_runtimes_latest": False}
