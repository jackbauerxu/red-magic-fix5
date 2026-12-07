"""Opt-in, fail-closed Linux namespace boundary for the managed CLI.

The HTTP/workspace control plane stays outside the namespaces. Only a native
CLI, one native working directory and this tenant's CLI home/history are mounted.
The one Unix socket is a protocol-limited model API broker, not a host socket.
This shares the host kernel. Optional, bound resource policies require real
cgroup-v2 limits and a separate hard-capped execution filesystem.
"""
from __future__ import annotations

import contextlib
import ast
import ctypes
import errno
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import resource
import secrets
import shutil
import signal
import stat
import struct
import subprocess
import tempfile
import time

from provisioning.common import SetupError, json_object, lock, path, private_dir, read_private, write_json, write_private
from provisioning import tenant_resources

KIND = "red-magic-tenant-boundary-v1"
MODE = "linux-namespace-v1"
NAME = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")
HEX = re.compile(r"[a-f0-9]{64}\Z")
API_ORIGIN = "https://api.anthropic.com"
HELPERS = ("tenant_boundary.py", "tenant_api_broker.py", "tenant_net_bridge.py", "tenant_resources.py")
SYSTEM_MOUNTS = ("/usr", "/bin", "/lib", "/lib64")
MESSAGES = {
    "not_configured": "此工作区尚未启用严格执行边界；当前仍是可信系统用户模式。",
    "platform_unsupported": "严格执行边界当前需要 Linux；不会在此平台退回宿主直接执行。",
    "ordinary_user_required": "严格执行边界需要普通系统用户，不能以 root 或混合身份启动。",
    "instance_invalid": "工作区身份或私有目录不符合固定绑定，未执行客户代码。",
    "policy_invalid": "严格执行策略缺失、损坏或身份不匹配，未回退到宿主执行。",
    "helper_changed": "严格执行适配程序已变化，需要重新核对并登记边界策略。",
    "cli_missing": "尚未登记可用的 Linux 原生 Claude CLI；严格模式保持阻断。",
    "cli_changed": "固定执行文件内容或权限已变化，严格模式保持阻断。",
    "system_tool_untrusted": "需要 root 持有、不可由普通用户修改的 bubblewrap 与系统 Python。",
    "namespace_unavailable": "本机命名空间或 seccomp 条件未通过实际探测，未回退执行。",
    "probe_invalid": "隔离进程没有证明所需命名空间、无新权限和只读控制边界。",
    "native_directory_invalid": "执行目录不在本工作区的原生会话目录内，未挂载或执行。",
    "runtime_unavailable": "严格执行代理尚未运行或已经关闭，未执行客户代码。",
    "broker_unavailable": "固定模型代理无法建立，未把真实凭据交给执行进程。",
    "architecture_unsupported": "当前 CPU 架构没有本版经过审阅的 seccomp 规则。",
    "policy_migration_lock_required": "执行边界迁移要求本进程已持有实例排他锁，未修改策略。",
    "policy_migration_conflict": "执行边界策略与升级事务保存的摘要不同，未覆盖现有策略。",
    "policy_migration_recovery_required": "执行边界迁移需要按已保存事务恢复，未继续运行。",
    "vm_policy_migration_required": "MicroVM 策略需要独立审阅的镜像与协议迁移，不会降级为命名空间或忽略资源限制。",
    **tenant_resources.REASONS,
}


class BoundaryError(SetupError):
    def __init__(self, reason):
        self.reason = reason if reason in MESSAGES else "policy_invalid"
        super().__init__(MESSAGES[self.reason])


def _sha(file):
    h = hashlib.sha256()
    with file.open("rb") as source:
        for chunk in iter(lambda: source.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _directory(value):
    try:
        result = path(value)
        info = result.stat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError()
        return result
    except (SetupError, OSError, ValueError):
        raise BoundaryError("instance_invalid") from None


def _instance(value):
    state = _directory(value)
    try:
        item = json_object(read_private(state / "instance.json", maximum=2 * 1024 * 1024))
        if (item.get("schema") != 1 or item.get("format") != "red-magic-desk-instance-v1"
                or any(not isinstance(item.get(k), str) or not NAME.fullmatch(item[k]) for k in ("customer_id", "binding_id"))):
            raise ValueError()
        identity = {"instance_dir": str(state), "uid": os.geteuid(),
                    "customer_id": item["customer_id"], "binding_id": item["binding_id"]}
        return state, item, identity
    except (SetupError, OSError, ValueError):
        raise BoundaryError("instance_invalid") from None


def _helpers():
    directory = Path(__file__).parent
    return {name: _sha(directory / name) for name in HELPERS}


def _native_cli(value):
    try:
        selected = shutil.which(str(value)) if value else None
        if selected is None:
            return None
        selected = Path(selected).resolve(strict=True)
        info = selected.stat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in {0, os.geteuid()}
                or info.st_mode & 0o022 or info.st_mode & 0o6000 or not info.st_mode & 0o100):
            raise ValueError()
        with selected.open("rb") as source:
            if source.read(4) != b"\x7fELF":
                raise ValueError()
        # Never mount an entire npm prefix or trust an interpreter script.
        return {"path": str(selected), "sha256": _sha(selected)}
    except (OSError, ValueError):
        raise BoundaryError("cli_changed") from None


def _read(value):
    state, instance, identity = _instance(value)
    folder = path(state / "tenant-boundary")
    if not folder.exists():
        return state, None
    try:
        _directory(folder)
        item = _policy_bytes(read_private(folder / "policy.json", maximum=16384), identity)
        return state, item
    except (SetupError, OSError, ValueError):
        raise BoundaryError("policy_invalid") from None


def _policy_bytes(raw, identity):
    try:
        item = json_object(raw)
        if item.get("mode") == "firecracker-vsock-v1":
            from provisioning import tenant_vm
            return tenant_vm.policy_bytes(raw, identity)
        fields = {"schema", "kind", "mode", "identity", "cli", "helpers", "created_at"}
        if (len(raw) > 16384 or set(item) not in (fields, fields | {"resources_sha256"})
                or type(item.get("schema")) is not int or item["schema"] != 1 or item.get("kind") != KIND
                or item.get("mode") != MODE or item.get("identity") != identity
                or type(item.get("created_at")) is not int or item["created_at"] < 0
                or not isinstance(item.get("helpers"), dict)
                or set(item["helpers"]) not in (set(HELPERS), {"tenant_boundary.py", "tenant_api_broker.py", "tenant_net_bridge.py"})
                or any(not isinstance(v, str) or not HEX.fullmatch(v) for v in item["helpers"].values())
                or item.get("resources_sha256") is not None and
                (not isinstance(item["resources_sha256"], str) or not HEX.fullmatch(item["resources_sha256"]))):
            raise ValueError()
        cli = item.get("cli")
        if cli is not None and (not isinstance(cli, dict) or set(cli) != {"path", "sha256"}
                or not isinstance(cli["path"], str) or not Path(cli["path"]).is_absolute()
                or not isinstance(cli["sha256"], str) or not HEX.fullmatch(cli["sha256"])):
            raise ValueError()
        return item
    except (SetupError, OSError, ValueError):
        raise BoundaryError("policy_invalid") from None


def _system_program(value):
    try:
        file = Path(value).resolve(strict=True)
        for part in (file, *file.parents):
            info = part.stat()
            if info.st_uid != 0 or info.st_mode & 0o022 or info.st_mode & 0o6000:
                raise ValueError()
        if not file.is_file() or not os.access(file, os.X_OK):
            raise ValueError()
        return file
    except (OSError, ValueError):
        raise BoundaryError("system_tool_untrusted") from None


def _tools():
    if platform.system() != "Linux":
        raise BoundaryError("platform_unsupported")
    if os.geteuid() == 0 or os.getuid() != os.geteuid() or os.getgid() != os.getegid():
        raise BoundaryError("ordinary_user_required")
    bwrap, python = _system_program("/usr/bin/bwrap"), _system_program("/usr/bin/python3")
    for name in SYSTEM_MOUNTS:
        directory = Path(name).resolve(strict=True)
        info = directory.stat()
        if not directory.is_dir() or info.st_uid != 0 or info.st_mode & 0o022:
            raise BoundaryError("system_tool_untrusted")
    return bwrap, python


def _verify_policy(policy):
    if policy.get("mode") == "firecracker-vsock-v1":
        from provisioning import tenant_vm
        tenant_vm.verify_policy(policy)
        return
    state = Path(policy["identity"]["instance_dir"])
    toolkit = Path(__file__).resolve().parent.parent
    if any(toolkit.is_relative_to(state / relative) for relative in ("home", "claude-config", "data/native")):
        raise BoundaryError("helper_changed")
    if policy["helpers"] != _helpers():
        raise BoundaryError("helper_changed")
    if policy["cli"] is None:
        raise BoundaryError("cli_missing")
    if _native_cli(policy["cli"]["path"]) != policy["cli"]:
        raise BoundaryError("cli_changed")
    _resource_policy(state, policy)


def configure(instance_dir, *, claude_path=None, resources=None):
    """Persist strict intent even if dependencies are absent; no install/network."""
    state, instance, identity = _instance(instance_dir)
    if platform.system() != "Linux":
        raise BoundaryError("platform_unsupported")
    with lock(state):
        _, old = _read(state)
        if old is not None and old.get("mode") == "firecracker-vsock-v1":
            raise BoundaryError("vm_policy_migration_required")
        resource_sha = old.get("resources_sha256") if old else None
        if resource_sha is not None:
            _resource_policy(state, old)
        if resources is not None:
            # Validate before writing either policy; explicit refresh never
            # silently removes the previously configured hard-limit intent.
            try:
                tenant_resources.validate_config(resources, identity)
            except tenant_resources.ResourceError as exc:
                raise BoundaryError(exc.reason) from None
        folder = private_dir(state / "tenant-boundary")
        cli = _native_cli(claude_path or instance.get("claude_path"))
        if resources is not None:
            resource_sha = tenant_resources.write_policy(state, identity, resources)
        write_json(folder / "policy.json", {"schema": 1, "kind": KIND, "mode": MODE,
            "identity": identity, "cli": cli, "helpers": _helpers(), "created_at": int(time.time()),
            "resources_sha256": resource_sha})
        write_private(folder / "executor", _launcher(state))
        (folder / "executor").chmod(0o700)
    return status(state)


def _resource_policy(state, policy):
    if policy.get("mode") == "firecracker-vsock-v1":
        raise BoundaryError("vm_policy_migration_required")
    expected = policy.get("resources_sha256")
    if expected is None:
        # A policy artifact without its binding must not downgrade to no limits.
        if (state / "tenant-boundary/resources.json").exists():
            raise BoundaryError("resource_policy_invalid")
        return None
    try:
        return tenant_resources.read_policy(state, policy["identity"], expected)
    except tenant_resources.ResourceError as exc:
        raise BoundaryError(exc.reason) from None


@contextlib.contextmanager
def _prepared_resources(state, policy):
    value = _resource_policy(state, policy)
    fd = None
    try:
        if value is None:
            yield None, None
        else:
            fd, checked = tenant_resources.prepare(value)
            yield fd, checked
    except tenant_resources.ResourceError as exc:
        raise BoundaryError(exc.reason) from None
    finally:
        if fd is not None:
            os.close(fd)


def _child_limits(resource_fd=None, *, expected_cgroup=None, evidence_fd=None, nonce=None):
    membership = None
    if resource_fd is not None:
        membership = tenant_resources.join_and_close(resource_fd, expected_cgroup)
    _limits()
    if evidence_fd is not None:
        try:
            raw = json.dumps({**membership, "nonce": nonce}, separators=(",", ":")).encode()
            if len(raw) > 4096 or os.write(evidence_fd, raw) != len(raw):
                raise BoundaryError("cgroup_limits_unavailable")
        finally:
            os.close(evidence_fd)


@contextlib.contextmanager
def _membership_pipe(required):
    if not required:
        yield None, None
        return
    reader, writer = os.pipe2(os.O_CLOEXEC | os.O_NONBLOCK)
    try:
        yield reader, writer
    finally:
        os.close(reader); os.close(writer)


def resource_requirements(instance_dir):
    """Read-only administrator plan; never changes cgroups or mounts volumes."""
    state, instance, identity = _instance(instance_dir)
    digest = tenant_resources.identity_digest(identity)
    return {"kind": "red-magic-tenant-resource-plan-v1", "configured": False,
            "host_modified": False, "tenant_sha256": digest,
            "resource_config": {
                "cgroup_path": "/sys/fs/cgroup/red-magic/" + tenant_resources.cgroup_name(identity),
                "disk_volume": "/var/lib/red-magic/execution-volumes/" + digest[:32],
                "cpu_millis": 1000, "memory_mib": 1024, "pids": 128, "disk_mib": 2048},
            "volume_marker": tenant_resources.volume_marker(identity),
            "writable_trees": dict(tenant_resources.WRITABLE_TREES),
            "control_filesystem_must_be_separate": True,
            "administrator_preparation_required": True,
            "production_acceptance_passed": False}


def vm_target_status(instance_dir, *, config=None):
    state, instance, identity = _instance(instance_dir)
    from provisioning import tenant_vm
    if config is None:
        _, policy = _read(instance_dir)
        if policy is not None and policy.get("mode") == tenant_vm.MODE:
            return tenant_vm.status(instance_dir)
    return {**tenant_vm.inspect_target(config, identity=identity), "tenant_sha256": tenant_resources.identity_digest(identity)}


def _assert_instance_lock_held(state):
    """Internal migration API: a boolean argument cannot substitute for a lock."""
    try:
        read_private(state / ".installer.lock", maximum=4096)
        info = (state / ".installer.lock").stat()
        with open("/proc/locks", "rb") as source:
            raw = source.read(4 * 1024 * 1024 + 1)
        if len(raw) > 4 * 1024 * 1024:
            raise ValueError()
        for line in raw.decode("ascii").splitlines():
            fields = line.split()
            if len(fields) < 8 or fields[1:4] != ["FLOCK", "ADVISORY", "WRITE"]:
                continue
            if fields[4] != str(os.getpid()):
                continue
            major, minor, inode = fields[5].split(":")
            if (int(major, 16), int(minor, 16), int(inode)) == (os.major(info.st_dev), os.minor(info.st_dev), info.st_ino):
                return
        raise ValueError()
    except (OSError, SetupError, ValueError, UnicodeError):
        raise BoundaryError("policy_migration_lock_required") from None


def _valid_saved_launcher(raw, state):
    try:
        if not isinstance(raw, bytes) or len(raw) > 8192:
            raise ValueError()
        lines = raw.decode("utf-8").splitlines()
        prefix = "sys.path.insert(0, "
        if len(lines) != 5 or not lines[2].startswith(prefix) or not lines[2].endswith(")"):
            raise ValueError()
        toolkit = ast.literal_eval(lines[2][len(prefix):-1])
        if (not isinstance(toolkit, str) or not Path(toolkit).is_absolute()
                or ".." in Path(toolkit).parts or raw != _launcher(state, toolkit=toolkit)):
            raise ValueError()
    except (ValueError, SyntaxError, TypeError, UnicodeError, RecursionError):
        raise BoundaryError("policy_invalid") from None


def preview_verified_policy(instance_dir, *, expected_policy_sha256, claude_path=None):
    """Produce exact migration bytes for the caller's durable upgrade journal.

    Internal API only: the caller already verified the new source and CLI and
    must hold the instance flock. No file, tool or target is changed or run.
    """
    state, instance, identity = _instance(instance_dir)
    _assert_instance_lock_held(state)
    if not isinstance(expected_policy_sha256, str) or not HEX.fullmatch(expected_policy_sha256):
        raise BoundaryError("policy_migration_conflict")
    folder = state / "tenant-boundary"
    original = read_private(folder / "policy.json", maximum=16384)
    launcher = read_private(folder / "executor", maximum=8192)
    if hashlib.sha256(original).hexdigest() != expected_policy_sha256:
        raise BoundaryError("policy_migration_conflict")
    old = _policy_bytes(original, identity)
    if old.get("mode") == "firecracker-vsock-v1":
        raise BoundaryError("vm_policy_migration_required")
    _resource_policy(state, old)
    _valid_saved_launcher(launcher, state)
    candidate_cli = old["cli"]
    if claude_path is not None or candidate_cli is not None:
        candidate_cli = _native_cli(claude_path if claude_path is not None else candidate_cli["path"])
        if candidate_cli is None:
            raise BoundaryError("cli_missing")
    candidate = {**old, "helpers": _helpers(), "cli": candidate_cli,
                 "resources_sha256": old.get("resources_sha256")}
    candidate_raw = (json.dumps(candidate, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False) + "\n").encode()
    candidate_launcher = _launcher(state)
    new_sha = hashlib.sha256(candidate_raw).hexdigest()
    receipt = {"kind": "red-magic-tenant-policy-migration-v1", "previous_policy_sha256": expected_policy_sha256,
               "candidate_policy_sha256": new_sha, "previous_launcher_sha256": hashlib.sha256(launcher).hexdigest(),
               "candidate_launcher_sha256": hashlib.sha256(candidate_launcher).hexdigest(),
               "resources_sha256": old.get("resources_sha256"), "identity_preserved": True,
               "resource_policy_preserved": True, "cli_executed": False, "runtime_verified": False,
               "changed": original != candidate_raw or launcher != candidate_launcher}
    return {"policy_bytes": candidate_raw, "launcher_bytes": candidate_launcher, "receipt": receipt}


def migrate_verified_policy(instance_dir, *, expected_policy_sha256, claude_path=None,
                            expected_candidate_policy_sha256=None):
    """Apply the deterministic preview under the caller's existing instance lock.

    Save old and preview bytes in a durable upgrade journal before this call.
    A failure remains blocked and must roll back the complete source/CLI update.
    """
    plan = preview_verified_policy(instance_dir, expected_policy_sha256=expected_policy_sha256,
                                   claude_path=claude_path)
    if (expected_candidate_policy_sha256 is not None
            and expected_candidate_policy_sha256 != plan["receipt"]["candidate_policy_sha256"]):
        raise BoundaryError("policy_migration_conflict")
    state, instance, identity = _instance(instance_dir)
    _assert_instance_lock_held(state)
    folder = state / "tenant-boundary"
    original = read_private(folder / "policy.json", maximum=16384)
    launcher = read_private(folder / "executor", maximum=8192)
    receipt, candidate_raw, candidate_launcher = plan["receipt"], plan["policy_bytes"], plan["launcher_bytes"]
    new_sha = receipt["candidate_policy_sha256"]
    if (hashlib.sha256(original).hexdigest() != receipt["previous_policy_sha256"]
            or hashlib.sha256(launcher).hexdigest() != receipt["previous_launcher_sha256"]):
        raise BoundaryError("policy_migration_conflict")
    candidate = _policy_bytes(candidate_raw, identity)
    if not receipt["changed"]:
        return receipt
    try:
        write_private(folder / "policy.json", candidate_raw)
        write_private(folder / "executor", candidate_launcher)
        (folder / "executor").chmod(0o700)
        if (read_private(folder / "policy.json", maximum=16384) != candidate_raw
                or read_private(folder / "executor", maximum=8192) != candidate_launcher):
            raise BoundaryError("policy_migration_conflict")
        _resource_policy(state, candidate)
        return receipt
    except (OSError, SetupError):
        try:
            present = read_private(folder / "policy.json", maximum=16384)
            if hashlib.sha256(present).hexdigest() not in {new_sha, expected_policy_sha256}:
                raise BoundaryError("policy_migration_conflict")
            write_private(folder / "policy.json", original)
            write_private(folder / "executor", launcher)
            (folder / "executor").chmod(0o700)
        except (OSError, SetupError):
            raise BoundaryError("policy_migration_recovery_required") from None
        raise BoundaryError("policy_migration_recovery_required") from None


def restore_migrated_policy(instance_dir, *, expected_current_sha256, previous_policy_bytes, previous_launcher_bytes):
    """Compare-and-swap rollback; caller retains the instance lock and journal."""
    state, instance, identity = _instance(instance_dir)
    _assert_instance_lock_held(state)
    if (not isinstance(expected_current_sha256, str) or not HEX.fullmatch(expected_current_sha256)
            or not isinstance(previous_policy_bytes, bytes)):
        raise BoundaryError("policy_migration_conflict")
    folder = state / "tenant-boundary"
    current_raw = read_private(folder / "policy.json", maximum=16384)
    if hashlib.sha256(current_raw).hexdigest() != expected_current_sha256:
        raise BoundaryError("policy_migration_conflict")
    current, previous = _policy_bytes(current_raw, identity), _policy_bytes(previous_policy_bytes, identity)
    if current.get("resources_sha256") != previous.get("resources_sha256"):
        raise BoundaryError("policy_migration_conflict")
    _resource_policy(state, previous)
    _valid_saved_launcher(previous_launcher_bytes, state)
    write_private(folder / "executor", previous_launcher_bytes)
    (folder / "executor").chmod(0o700)
    write_private(folder / "policy.json", previous_policy_bytes)
    return {"kind": "red-magic-tenant-policy-migration-v1", "restored": True,
            "policy_sha256": hashlib.sha256(previous_policy_bytes).hexdigest(),
            "launcher_sha256": hashlib.sha256(previous_launcher_bytes).hexdigest(),
            "resource_policy_preserved": True, "cli_executed": False, "runtime_verified": False}


def status(instance_dir):
    base = {"kind": KIND, "configured": False, "mode": "trusted-system-user",
            "status": "not_configured", "reason": "not_configured", "runtime_verified": False,
            "vm_isolation": False, "host_resource_quotas_enforced": False,
            "production_acceptance_passed": False, "network_probed": False, "model_called": False}
    try:
        state, policy = _read(instance_dir)
        if policy is None:
            return {**base, "message": MESSAGES["not_configured"]}
        if policy.get("mode") == "firecracker-vsock-v1":
            from provisioning import tenant_vm
            return tenant_vm.status(state)
        base.update(configured=True, mode=MODE, api_origin=API_ORIGIN,
                    provider_key_in_execution=False, control_directories_mounted=False,
                    host_network_shared=False, host_container_socket_mounted=False,
                    remote_ssh_supported=False, unrestricted_tool_network=False)
        _verify_policy(policy)
        resource_policy = _resource_policy(state, policy)
        base["resource_policy_configured"] = resource_policy is not None
        if resource_policy is not None:
            resources = tenant_resources.current_status(resource_policy)
            base["resources"] = resources
            if resources["status"] == "blocked":
                raise BoundaryError(resources["reason"])
        _tools()
        if read_private(state / "tenant-boundary/executor") != _launcher(state):
            raise BoundaryError("helper_changed")
        return {**base, "status": "configured", "reason": "probe_required",
                "message": "严格策略已登记；启动前仍需实际命名空间探测，配置本身不代表隔离验收通过。"}
    except BoundaryError as exc:
        return {**base, "status": "blocked", "reason": exc.reason, "message": str(exc)}
    except (SetupError, OSError):
        return {**base, "status": "blocked", "reason": "policy_invalid", "message": MESSAGES["policy_invalid"]}


def _launcher(state, *, toolkit=None):
    toolkit = str(Path(__file__).resolve().parent.parent) if toolkit is None else toolkit
    return ("#!/usr/bin/python3 -I\nimport sys\nsys.path.insert(0, " + repr(toolkit) + ")\n"
            "from provisioning.tenant_boundary import executor_main\n"
            "raise SystemExit(executor_main(" + repr(str(state)) + ", sys.argv[1:]))\n").encode()


def _seccomp_bytes():
    architecture = platform.machine().lower()
    if architecture in {"x86_64", "amd64"}:
        arch, clone = 0xc000003e, 56
        denied = (101, 155, 161, 165, 166, 246, 248, 249, 250, 272, 298, 304, 308, 310, 311, 321, 323)
    elif architecture in {"aarch64", "arm64"}:
        arch, clone = 0xc00000b7, 220
        denied = (39, 40, 41, 51, 97, 104, 117, 217, 218, 219, 241, 265, 268, 270, 271, 280, 282)
    else:
        raise BoundaryError("architecture_unsupported")
    # Linux classic BPF over struct seccomp_data. Reject foreign ABI/x32.
    code = [(0x20, 0, 0, 4), (0x15, 1, 0, arch), (0x06, 0, 0, 0x80000000),
            (0x20, 0, 0, 0), (0x45, 0, 1, 0x40000000), (0x06, 0, 0, 0x80000000)]
    for nr in denied + (425, 426, 427, 428, 429, 430, 431, 432, 433, 438, 442):
        code += [(0x15, 0, 1, nr), (0x06, 0, 0, 0x50000 | errno.EPERM)]
    # ENOSYS permits libc/Bun to use ordinary clone, whose namespace flags are checked.
    code += [(0x15, 0, 1, 435), (0x06, 0, 0, 0x50000 | errno.ENOSYS),
             (0x15, 0, 4, clone), (0x20, 0, 0, 16),
             (0x45, 0, 1, 0x7e020000), (0x06, 0, 0, 0x50000 | errno.EPERM),
             (0x06, 0, 0, 0x7fff0000), (0x06, 0, 0, 0x7fff0000)]
    return b"".join(struct.pack("HBBI", *instruction) for instruction in code)


def _base_command(bwrap, seccomp_fd):
    result = [str(bwrap), "--unshare-user", "--unshare-pid", "--unshare-net", "--unshare-ipc",
              "--unshare-uts", "--unshare-cgroup", "--disable-userns", "--assert-userns-disabled",
              "--new-session", "--die-with-parent", "--cap-drop", "ALL", "--clearenv",
              "--uid", str(os.geteuid()), "--gid", str(os.getegid()), "--hostname", "red-magic-executor"]
    for name in SYSTEM_MOUNTS:
        result += ["--ro-bind", str(Path(name).resolve()), name]
    result += ["--proc", "/proc", "--remount-ro", "/proc", "--dev", "/dev",
               "--size", str(256 * 1024 * 1024), "--tmpfs", "/tmp",
               "--size", str(8 * 1024 * 1024), "--tmpfs", "/run",
               "--dir", "/opt/redmagic", "--setenv", "PATH", "/usr/bin:/bin",
               "--setenv", "LANG", "C.UTF-8", "--seccomp", str(seccomp_fd)]
    return result


@contextlib.contextmanager
def _filter_fd():
    fd = os.memfd_create("red-magic-seccomp", os.MFD_CLOEXEC)
    try:
        os.write(fd, _seccomp_bytes()); os.lseek(fd, 0, os.SEEK_SET)
        yield fd
    finally:
        os.close(fd)


def _limits():
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    resource.setrlimit(resource.RLIMIT_NOFILE, (512, 512))
    resource.setrlimit(resource.RLIMIT_NPROC, (256, 256))
    resource.setrlimit(resource.RLIMIT_FSIZE, (256 * 1024 * 1024,) * 2)
    # cpu.max limits fair scheduling classes. Do not inherit permission to
    # switch a customer process into a real-time scheduling class.
    if hasattr(resource, "RLIMIT_RTPRIO"):
        resource.setrlimit(resource.RLIMIT_RTPRIO, (0, 0))
    if hasattr(resource, "RLIMIT_NICE"):
        resource.setrlimit(resource.RLIMIT_NICE, (0, 0))
    # Bun reserves large virtual cages. An address-space cap would be neither a
    # reliable RSS quota nor compatible with the native CLI. VM/cgroup memory
    # and filesystem quotas remain a separate deployment requirement.
    resource.setrlimit(resource.RLIMIT_CPU, (3600, 3600))


def _parent_death_guard():
    """The SDK launcher must not outlive a killed control process."""
    parent = os.getppid()
    if parent <= 1:
        raise BoundaryError("runtime_unavailable")
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0 or os.getppid() != parent:
        raise BoundaryError("runtime_unavailable")


def probe(instance_dir):
    current = status(instance_dir)
    if current.get("mode") == "firecracker-vsock-v1":
        from provisioning import tenant_vm
        return tenant_vm.probe(instance_dir)
    if current["status"] != "configured":
        return current
    state, policy = _read(instance_dir)
    try:
        bwrap, python = _tools()
        host = {name: os.readlink("/proc/self/ns/" + name) for name in ("user", "pid", "net", "mnt")}
        script = ("import json,os,pathlib; d=dict(line.split(':',1) for line in pathlib.Path('/proc/self/status').read_text().splitlines() if ':' in line); "
                  "print(json.dumps({'ns':{n:os.readlink('/proc/self/ns/'+n) for n in ['user','pid','net','mnt']},"
                  "'nnp':d.get('NoNewPrivs','').strip(),'caps':d.get('CapEff','').strip(),"
                  "'control_visible':pathlib.Path(" + repr(str(state)) + ").exists()}))")
        with _filter_fd() as seccomp, _prepared_resources(state, policy) as (resource_fd, resource_check), \
                _membership_pipe(resource_fd is not None) as (evidence_read, evidence_write):
            nonce = secrets.token_hex(16)
            expected_group = resource_check["cgroup_path"] if resource_check is not None else None
            command = _base_command(bwrap, seccomp) + ["--remount-ro", "/", "--", str(python), "-I", "-c", script]
            result = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, timeout=15,
                                    env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
                                    pass_fds=(seccomp,) + ((resource_fd, evidence_write) if resource_fd is not None else ()),
                                    close_fds=True, preexec_fn=lambda: _child_limits(resource_fd,
                                        expected_cgroup=expected_group, evidence_fd=evidence_write, nonce=nonce))
            membership = None
            if evidence_read is not None:
                try:
                    membership = json_object(os.read(evidence_read, 8193))
                    if (set(membership) != {"pid", "cgroup_path", "pid_observed_in_cgroup_procs", "nonce"}
                            or type(membership["pid"]) is not int or membership["pid"] <= 1
                            or membership["cgroup_path"] != expected_group
                            or membership["pid_observed_in_cgroup_procs"] is not True
                            or membership["nonce"] != nonce):
                        raise ValueError()
                except (OSError, SetupError, ValueError):
                    raise BoundaryError("cgroup_limits_unavailable") from None
        if result.returncode != 0 or len(result.stdout) > 8192:
            raise BoundaryError("namespace_unavailable")
        actual = json_object(result.stdout)
        if (actual.get("nnp") != "1" or actual.get("caps") != "0000000000000000"
                or actual.get("control_visible") is not False or not isinstance(actual.get("ns"), dict)
                or set(actual["ns"]) != set(host) or any(actual["ns"][name] == host[name] for name in host)):
            raise BoundaryError("probe_invalid")
        return {**current, "status": "ready", "reason": "namespace_probe_passed", "runtime_verified": True,
                "host_resource_quotas_enforced": resource_check is not None,
                "resources": ({**resource_check, "process_membership_verified": True,
                               "host_resource_quotas_enforced": True,
                               "membership_evidence": {key: membership[key] for key in membership if key != "nonce"}}
                              if resource_check is not None else None),
                "namespace_probe": {"different_namespaces": sorted(host), "no_new_privs": True,
                                    "capabilities_empty": True, "control_directory_absent": True},
                "message": "本次 Linux 命名空间探测通过；资源策略单独报告，本结果不代表独立 VM 或完整生产攻击验收。"}
    except (BoundaryError, SetupError, OSError, subprocess.SubprocessError) as exc:
        reason = exc.reason if isinstance(exc, BoundaryError) else "namespace_unavailable"
        return {**current, "status": "blocked", "reason": reason, "message": MESSAGES[reason], "runtime_verified": False}


def _open_directory(value):
    folder = _directory(value)
    before = folder.stat()
    fd = os.open(folder, os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW)
    after = os.fstat(fd)
    if (before.st_ino, before.st_dev) != (after.st_ino, after.st_dev):
        os.close(fd); raise BoundaryError("native_directory_invalid")
    # Pre-existing host sockets, special files and hardlinks must not become
    # escape channels. Customer-created symlinks resolve only inside the new
    # mount namespace, where control directories are absent.
    checked = 0
    try:
        for directory, dirs, files in os.walk(folder, followlinks=False):
            for name in dirs + files:
                info = (Path(directory) / name).lstat()
                checked += 1
                if (checked > 50000 or info.st_uid != os.geteuid()
                        or not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode))
                        or stat.S_ISREG(info.st_mode) and info.st_nlink != 1):
                    raise BoundaryError("native_directory_invalid")
    except (OSError, BoundaryError):
        os.close(fd)
        raise BoundaryError("native_directory_invalid") from None
    return fd


def _native_work(state, cwd):
    try:
        folder = _directory(cwd)
        relative = folder.relative_to(state / "data/native")
        if len(relative.parts) != 1 or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", relative.parts[0]):
            raise ValueError()
        _directory(state / "data"); _directory(state / "data/native")
        return folder
    except (BoundaryError, SetupError, ValueError):
        raise BoundaryError("native_directory_invalid") from None


def _runtime_record(state, policy):
    try:
        value = json_object(read_private(state / "tenant-boundary/runtime.json", maximum=8192))
        if (set(value) != {"schema", "kind", "identity", "pid", "nonce", "socket", "policy_sha256"}
                or value.get("schema") != 1 or value.get("kind") != KIND or value.get("identity") != policy["identity"]
                or type(value.get("pid")) is not int or value["pid"] <= 1
                or not isinstance(value.get("nonce"), str) or not re.fullmatch(r"[a-f0-9]{32}", value["nonce"])
                or value.get("policy_sha256") != _sha(state / "tenant-boundary/policy.json")):
            raise ValueError()
        sock = path(value["socket"])
        if sock.name != "model.sock" or not sock.parent.name.startswith("red-magic-boundary-"):
            raise ValueError()
        _directory(sock.parent)
        info = sock.lstat()
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise ValueError()
        os.kill(value["pid"], 0)
        return value
    except (BoundaryError, SetupError, OSError, ValueError, KeyError):
        raise BoundaryError("runtime_unavailable") from None


@contextlib.contextmanager
def execution_environment(instance_dir, claude, environment):
    """Used by cc_desk.start, never by an untrusted request body."""
    state, policy = _read(instance_dir)
    if policy is None:
        yield environment
        return
    if policy.get("mode") == "firecracker-vsock-v1":
        from provisioning import tenant_vm
        with tenant_vm.execution_environment(state, environment) as safe:
            yield safe
        return
    _verify_policy(policy)
    if _native_cli(claude) != policy["cli"]:
        raise BoundaryError("cli_changed")
    checked = probe(state)
    if checked.get("status") != "ready":
        raise BoundaryError(checked.get("reason"))
    from provisioning.tenant_api_broker import ModelBroker, BrokerError
    launcher = state / "tenant-boundary/executor"
    if read_private(launcher) != _launcher(state):
        raise BoundaryError("helper_changed")
    key = read_private(state / "secrets/anthropic.key", maximum=16384).strip()
    runtime_file = state / "tenant-boundary/runtime.json"
    with tempfile.TemporaryDirectory(prefix="red-magic-boundary-", dir="/tmp") as temporary:
        socket_path = Path(temporary) / "model.sock"
        try:
            with contextlib.ExitStack() as cleanup:
                try:
                    cleanup.enter_context(ModelBroker(socket_path, key))
                except (BrokerError, OSError):
                    raise BoundaryError("broker_unavailable") from None
                write_json(runtime_file, {"schema": 1, "kind": KIND, "identity": policy["identity"],
                    "pid": os.getpid(), "nonce": secrets.token_hex(16), "socket": str(socket_path),
                    "policy_sha256": _sha(state / "tenant-boundary/policy.json")})
                safe = {k: v for k, v in environment.items() if k not in {
                    "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "CLAUDE_CODE_OAUTH_TOKEN"}}
                safe.update(CLAUDE_PATH=str(launcher), ANTHROPIC_API_KEY="sk-ant-red-magic-isolated-placeholder",
                            RED_MAGIC_EXECUTION_BOUNDARY=MODE)
                yield safe
        finally:
            if runtime_file.exists():
                runtime_file.unlink()


def executor_main(instance_dir, arguments):
    """SDK executable shim: fixed host policy, inherited stdin/stdout protocol."""
    fds = []
    process = None
    old_signals = {}
    try:
        state, policy = _read(instance_dir)
        if policy is None:
            raise BoundaryError("policy_invalid")
        if policy.get("mode") == "firecracker-vsock-v1":
            from provisioning import tenant_vm
            return tenant_vm.executor_main(instance_dir, arguments)
        _verify_policy(policy)
        bwrap, python = _tools()
        _parent_death_guard()
        runtime = _runtime_record(state, policy)
        cwd = _native_work(state, Path.cwd())
        if (not isinstance(arguments, list) or len(arguments) > 256
                or any(not isinstance(v, str) or "\x00" in v or len(v) > 65536 for v in arguments)):
            raise BoundaryError("policy_invalid")
        # An SDK child may never select another host cwd, binary or broker.
        bridge = Path(__file__).with_name("tenant_net_bridge.py")
        with _filter_fd() as seccomp, _prepared_resources(state, policy) as (resource_fd, resource_check):
            command = _base_command(bwrap, seccomp)
            if resource_check is not None:
                parent_fd = os.open(_directory(state / "data/native"), os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW)
                try:
                    tenant_resources.verify_directory_fd(resource_check["disk"], "native", parent_fd)
                finally:
                    os.close(parent_fd)
            for name, directory in (("native-session", cwd), ("home", state / "home"),
                                    ("claude-config", state / "claude-config")):
                fd = _open_directory(directory); fds.append(fd)
                if resource_check is not None:
                    tenant_resources.verify_directory_fd(resource_check["disk"], name, fd)
                command += ["--bind-fd", str(fd), str(directory)]
            for source, destination in ((Path(policy["cli"]["path"]), "/opt/redmagic/claude"),
                                        (bridge, "/opt/redmagic/bridge.py"),
                                        (Path(runtime["socket"]), "/run/model.sock")):
                fd = os.open(source, os.O_PATH | os.O_NOFOLLOW); fds.append(fd)
                command += ["--ro-bind-fd", str(fd), destination]
            command += ["--chdir", str(cwd), "--setenv", "HOME", str(state / "home"),
                        "--setenv", "CLAUDE_CONFIG_DIR", str(state / "claude-config"),
                        "--setenv", "DISABLE_AUTOUPDATER", "1", "--setenv", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1",
                        "--remount-ro", "/", "--", str(python), "-I", "/opt/redmagic/bridge.py", "/opt/redmagic/claude", *arguments]
            process = subprocess.Popen(command, env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
                pass_fds=(seccomp, *fds) + ((resource_fd,) if resource_fd is not None else ()),
                close_fds=True, preexec_fn=lambda: _child_limits(resource_fd,
                    expected_cgroup=resource_check["cgroup_path"] if resource_check is not None else None))
            for sig in (signal.SIGTERM, signal.SIGINT):
                old_signals[sig] = signal.signal(sig, lambda signum, frame: process.send_signal(signum))
            return process.wait()
    except (BoundaryError, SetupError, OSError, subprocess.SubprocessError) as exc:
        import sys
        reason = exc.reason if isinstance(exc, BoundaryError) else "runtime_unavailable"
        print("Red Magic: " + MESSAGES[reason], file=sys.stderr)
        return 78
    finally:
        for sig, handler in old_signals.items():
            signal.signal(sig, handler)
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill(); process.wait(timeout=5)
        for fd in fds:
            os.close(fd)
