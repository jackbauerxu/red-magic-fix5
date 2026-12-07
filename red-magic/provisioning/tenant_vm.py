"""Pinned Firecracker/KVM execution with a fixed SDK/vsock guest contract.

Read-only status never boots a VM. Explicit probes and executions require real
KVM, a namespace jail, reviewed root-owned artifacts, a fixed disk, and cgroup
limits. No missing requirement permits a host execution fallback.
"""
from __future__ import annotations

import fcntl
import contextlib
import hashlib
import http.client
import json
import os
from pathlib import Path
import platform
import re
import resource
import secrets
import select
import signal
import socket
import stat
import subprocess
import tempfile
import threading
import time

from provisioning.common import SetupError, json_object, lock, path, private_dir, read_private, write_json, write_private
from provisioning import tenant_resources
from provisioning import tenant_vm_protocol as wire

KIND = "red-magic-tenant-vm-target-v1"
KVM_GET_API_VERSION = 0xAE00
ARTIFACTS = ("vmm", "kernel", "rootfs")
CONFIG_FIELDS = {item + suffix for item in ARTIFACTS for suffix in ("_path", "_sha256")}
MODE = "firecracker-vsock-v1"
RUNTIME_FIELDS = CONFIG_FIELDS | {"data_disk_path", "disk_mib", "cgroup_path", "cpu_millis", "memory_mib", "pids", "vcpu_count", "cli_sha256"}
HELPERS = ("tenant_vm.py", "tenant_vm_protocol.py", "tenant_vm_guest.py", "tenant_vm_launcher.py", "tenant_boundary.py", "tenant_api_broker.py", "tenant_resources.py")
BOOT_SECONDS = 45
HEX32 = re.compile(r"[a-f0-9]{32}\Z")


class VmError(SetupError):
    def __init__(self, reason):
        self.reason = reason if isinstance(reason, str) and re.fullmatch(r"[a-z_]{1,80}", reason) else "vm_operation_failed"
        super().__init__(self.reason)


def _helpers():
    return {name: hashlib.sha256(Path(__file__).with_name(name).read_bytes()).hexdigest() for name in HELPERS}


def _toolkit_guard(identity):
    toolkit = Path(__file__).resolve().parent.parent
    state = Path(identity["instance_dir"])
    if any(toolkit.is_relative_to(state / relative) for relative in ("home", "claude-config", "data/native")):
        raise VmError("vm_control_tree_overlap")


def _artifact(name, file, expected, *, hold=False):
    if (not isinstance(file, str) or len(file) > 4096 or not Path(file).is_absolute()
            or str(Path(file)) != file or any(part in {".", ".."} for part in Path(file).parts)
            or any(ord(c) < 32 for c in file) or not isinstance(expected, str)
            or not re.fullmatch(r"[a-f0-9]{64}", expected)):
        raise ValueError("invalid_artifact_config")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        parts = Path(file).parts[1:]
        for i, part in enumerate(parts):
            flags = os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK
            if i < len(parts) - 1: flags |= os.O_DIRECTORY
            child = os.open(part, flags, dir_fd=fd); os.close(fd); fd = child
            info = os.fstat(fd)
            if info.st_uid != 0 or info.st_mode & 0o022 or info.st_mode & 0o6000:
                raise ValueError("untrusted_artifact")
        before = os.fstat(fd)
        cap = {"vmm": 256 * 1024 * 1024, "kernel": 512 * 1024 * 1024,
               "rootfs": 16 * 1024 * 1024 * 1024}[name]
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or not 0 < before.st_size <= cap
                or name == "vmm" and not before.st_mode & 0o100):
            raise ValueError("invalid_artifact")
        digest = hashlib.sha256()
        read_bytes = 0
        while chunk := os.read(fd, 1024 * 1024):
            read_bytes += len(chunk)
            if read_bytes > cap:
                raise ValueError("artifact_changed")
            digest.update(chunk)
        after = os.fstat(fd)
        if ((before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns)
                != (after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns)
                or digest.hexdigest() != expected):
            raise ValueError("artifact_changed")
        checked = {"sha256": expected, "bytes": before.st_size, "root_owned": True, "executed": False}
        if hold:
            result, fd = fd, None
            return result, checked
        return checked
    finally:
        if fd is not None:
            os.close(fd)


def _kvm():
    fd = os.open("/dev/kvm", os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        info = os.fstat(fd)
        if not stat.S_ISCHR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o002:
            raise ValueError("kvm_device_untrusted")
        actual = fcntl.ioctl(fd, KVM_GET_API_VERSION, 0)
        if actual != 12:
            raise ValueError("kvm_api_unsupported")
        return {"device_accessible": True, "api_version": actual, "vm_created": False}
    finally:
        os.close(fd)


def validate_config(config, identity):
    if not isinstance(config, dict) or set(config) != RUNTIME_FIELDS:
        raise VmError("vm_config_invalid")
    wire.instance_path(identity["instance_dir"])
    for name in ARTIFACTS:
        file, digest = config[name + "_path"], config[name + "_sha256"]
        if (not isinstance(file, str) or not file.startswith("/") or str(Path(file)) != file or ".." in Path(file).parts
                or any(ord(c) < 33 for c in file) or not isinstance(digest, str) or not wire.HEX.fullmatch(digest)):
            raise VmError("vm_config_invalid")
    if not isinstance(config["cli_sha256"], str) or not wire.HEX.fullmatch(config["cli_sha256"]):
        raise VmError("vm_config_invalid")
    for name, low, high in (("cpu_millis", 100, 16000), ("memory_mib", 768, 65536),
                             ("pids", 32, 512), ("disk_mib", 256, 65536), ("vcpu_count", 1, 16)):
        if type(config[name]) is not int or not low <= config[name] <= high:
            raise VmError("vm_config_invalid")
    digest = tenant_resources.identity_digest(identity)
    disk, group = config["data_disk_path"], config["cgroup_path"]
    if (not isinstance(disk, str) or not isinstance(group, str) or len(disk) > 2048 or len(group) > 2048
            or str(Path(disk)) != disk or str(Path(group)) != group or ".." in Path(disk).parts or ".." in Path(group).parts
            or not disk.startswith("/var/lib/red-magic/vm-disks/") or Path(disk).name != digest[:32] + ".ext4"
            or not group.startswith("/sys/fs/cgroup/") or len(Path(group).parts) < 6
            or Path(group).name != tenant_resources.cgroup_name(identity) + "-vm"):
        raise VmError("vm_resource_binding_invalid")
    return dict(config)


def _disk(config, *, hold=False):
    """Root-owned preallocated file; held fd and RLIMIT_FSIZE bind its size."""
    file = Path(config["data_disk_path"])
    parent = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    fd = None
    try:
        for part in file.parts[1:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
            os.close(parent); parent = child
            info = os.fstat(parent)
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise VmError("vm_disk_untrusted")
        fd = os.open(file.name, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, dir_fd=parent)
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != os.getegid() or info.st_mode & 0o6007
                or info.st_nlink != 1 or info.st_size != config["disk_mib"] * 1024 * 1024
                or info.st_blocks * 512 < info.st_size):
            raise VmError("vm_disk_untrusted")
        value = {"device": info.st_dev, "inode": info.st_ino, "bytes": info.st_size, "preallocated": True}
        if hold:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            selected, fd = fd, None
            return selected, value
        return value
    finally:
        os.close(parent)
        if fd is not None:
            os.close(fd)


def _cgroup(config, *, hold=False):
    fd = tenant_resources._cgroup_handle(config["cgroup_path"])
    try:
        expected = tenant_resources.expected_limits(config)
        if any(tenant_resources._read_at(fd, name) != content for name, content in expected.items()):
            raise VmError("vm_cgroup_limits_required")
        if hold and (tenant_resources._read_at(fd, "cgroup.procs")
                     or dict(line.split() for line in tenant_resources._read_at(fd, "cgroup.events").splitlines()).get("populated") != "0"):
            raise VmError("vm_cgroup_busy")
        checked = {"limits": expected, "cgroup_path": tenant_resources.cgroup_relative(config), "limits_match": True}
        if hold:
            member = os.open("cgroup.procs", os.O_RDWR | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=fd)
            return member, checked
        return checked
    finally:
        os.close(fd)


def policy_bytes(raw, identity):
    try:
        value = json_object(raw)
        if (len(raw) > 16384 or set(value) != {"schema", "kind", "mode", "identity", "config", "disk_identity", "helpers", "created_at"}
                or type(value["schema"]) is not int or value["schema"] != 1 or value["kind"] != KIND
                or value["mode"] != MODE or value["identity"] != identity or type(value["created_at"]) is not int
                or value["created_at"] < 0 or not isinstance(value["helpers"], dict) or set(value["helpers"]) != set(HELPERS)
                or any(not isinstance(v, str) or not wire.HEX.fullmatch(v) for v in value["helpers"].values())):
            raise ValueError()
        validate_config(value["config"], identity)
        disk = value["disk_identity"]
        if disk is not None and (not isinstance(disk, dict) or set(disk) != {"device", "inode", "bytes", "preallocated"}
                or any(type(disk[name]) is not int or disk[name] < 0 for name in ("device", "inode", "bytes"))
                or disk["preallocated"] is not True or disk["bytes"] != value["config"]["disk_mib"] * 1024 * 1024):
            raise ValueError()
        return value
    except (SetupError, OSError, ValueError, KeyError, wire.ProtocolError):
        raise VmError("vm_policy_invalid") from None


def verify_policy(value):
    _toolkit_guard(value["identity"])
    if value["helpers"] != _helpers():
        raise VmError("vm_helper_changed")
    if value["disk_identity"] is None:
        raise VmError("vm_disk_binding_required")
    if _disk(value["config"]) != value["disk_identity"]:
        raise VmError("vm_disk_identity_changed")


def configure(instance_dir, *, config):
    from provisioning import tenant_boundary as boundary
    state, instance, identity = boundary._instance(instance_dir)
    _toolkit_guard(identity)
    config = validate_config(config, identity)
    if platform.system() != "Linux":
        raise VmError("native_linux_kvm_required")
    with lock(state):
        # Changing an existing execution backend is a migration, not an
        # implicit policy overwrite that could discard its resource binding.
        _, old = boundary._read(state)
        if old is not None and old.get("mode") != MODE:
            raise VmError("vm_existing_boundary_migration_required")
        try:
            disk = _disk(config)
        except (OSError, ValueError, VmError):
            disk = None
        folder = private_dir(state / "tenant-boundary")
        if (folder / "vm-runtime.json").exists() or (folder / "vm-pending-run.json").exists():
            raise VmError("vm_runtime_or_recovery_active")
        write_json(folder / "policy.json", {"schema": 1, "kind": KIND, "mode": MODE, "identity": identity,
            "config": config, "disk_identity": disk, "helpers": _helpers(), "created_at": int(time.time())})
        write_private(folder / "executor", boundary._launcher(state))
        (folder / "executor").chmod(0o700)
    return status(state)


def _read(instance_dir):
    from provisioning import tenant_boundary as boundary
    state, instance, identity = boundary._instance(instance_dir)
    raw = read_private(state / "tenant-boundary/policy.json", missing=True, maximum=16384)
    if raw is None:
        return state, None
    return state, policy_bytes(raw, identity)


def inspect_target(config=None, *, identity=None):
    result = {"kind": KIND, "status": "target_required", "read_only": True,
              "host": platform.system(), "architecture": platform.machine(),
              "vm_created": False, "guest_booted": False, "customer_code_executed": False,
              "sdk_guest_adapter_implemented": True, "host_fallback_used": False,
              "vm_isolation_verified": False, "production_acceptance_passed": False,
              "requirements": ["native_linux_kvm", "root_owned_pinned_firecracker",
                               "reviewed_pinned_guest_kernel_and_rootfs", "fixed_sdk_vsock_guest_adapter",
                               "separate_cgroup_and_disk_limits", "real_guest_and_escape_acceptance"]}
    if result["host"] != "Linux" or result["architecture"].lower() not in {"x86_64", "amd64", "aarch64", "arm64"}:
        return {**result, "reason": "native_linux_kvm_required"}
    try:
        result["kvm"] = _kvm()
    except (OSError, ValueError):
        return {**result, "reason": "kvm_target_unavailable"}
    if config is None:
        return {**result, "reason": "trusted_guest_artifacts_required"}
    if not isinstance(config, dict) or set(config) not in (CONFIG_FIELDS, RUNTIME_FIELDS):
        return {**result, "status": "blocked", "reason": "invalid_artifact_config"}
    artifacts = {}
    try:
        for name in ARTIFACTS:
            artifacts[name] = _artifact(name, config[name + "_path"], config[name + "_sha256"])
    except (OSError, ValueError):
        return {**result, "status": "blocked", "reason": "trusted_guest_artifacts_unavailable",
                "artifacts_checked": artifacts}
    result["artifacts_checked"] = artifacts
    if set(config) == CONFIG_FIELDS or identity is None:
        return {**result, "reason": "vm_runtime_resource_config_required"}
    try:
        from provisioning import tenant_boundary as boundary
        validate_config(config, identity)
        boundary._tools()
        result["disk"] = _disk(config)
        result["resources"] = _cgroup(config)
    except (SetupError, OSError, ValueError, wire.ProtocolError) as exc:
        return {**result, "reason": getattr(exc, "reason", "vm_target_unavailable")}
    return {**result, "status": "configured", "reason": "real_guest_probe_required"}


def status(instance_dir):
    try:
        state, policy = _read(instance_dir)
        if policy is None:
            return inspect_target()
        result = inspect_target(policy["config"], identity=policy["identity"])
        result.update(configured=True, mode=MODE, provider_key_in_execution=False,
                      host_directories_mounted_in_guest=False, host_network_shared=False)
        verify_policy(policy)
        return result
    except (SetupError, OSError, ValueError, wire.ProtocolError) as exc:
        return {"kind": KIND, "mode": MODE, "status": "target_required", "reason": getattr(exc, "reason", "vm_policy_invalid"),
                "read_only": True, "vm_isolation_verified": False, "guest_booted": False,
                "production_acceptance_passed": False, "host_fallback_used": False}


def _connect(socket_path, *, seconds=wire.RUN_SECONDS):
    selected = path(socket_path)
    info = selected.lstat()
    if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise VmError("vm_socket_untrusted")
    connection = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        connection.settimeout(5); connection.connect(str(selected))
        connection.sendall(("CONNECT " + str(wire.SDK_PORT) + "\n").encode())
        response = bytearray()
        while len(response) < 64:
            byte = connection.recv(1)
            if not byte:
                raise VmError("vm_vsock_unavailable")
            response.extend(byte)
            if byte == b"\n":
                break
        if not re.fullmatch(rb"OK [1-9][0-9]{0,9}\n", bytes(response)):
            raise VmError("vm_vsock_handshake_invalid")
        return connection, wire.Channel(connection, seconds=seconds)
    except BaseException:
        connection.close()
        raise


class _UnixHTTP(http.client.HTTPConnection):
    def __init__(self, selected):
        super().__init__("localhost", timeout=3)
        self.selected = selected

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.settimeout(self.timeout)
        self.sock.connect(str(self.selected))


def _api_running(socket_path):
    with contextlib.closing(_UnixHTTP(socket_path)) as http:
        http.request("GET", "/", headers={"Connection": "close"})
        response = http.getresponse()
        raw = response.read(65537)
        if response.status != 200 or len(raw) > 65536:
            raise VmError("vm_api_unavailable")
        value = wire.document(raw)
        if value.get("state") != "Running":
            raise VmError("vm_not_running")


def _process_evidence(config, vmm_fd):
    """Observe the actual VMM host process and its kernel-created KVM fd."""
    group = tenant_resources._cgroup_handle(config["cgroup_path"])
    try:
        pids = tenant_resources._read_at(group, "cgroup.procs").split()
    finally:
        os.close(group)
    if len(pids) > config["pids"] or any(not pid.isdecimal() for pid in pids):
        raise VmError("vm_process_evidence_invalid")
    expected = os.fstat(vmm_fd)
    matches = []
    for pid in pids:
        directory = Path("/proc") / pid
        try:
            before = (directory / "stat").read_text().rsplit(")", 1)[1].split()[19]
            executable = (directory / "exe").stat()
            if (executable.st_dev, executable.st_ino) != (expected.st_dev, expected.st_ino):
                continue
            status = dict(line.split(":", 1) for line in (directory / "status").read_text().splitlines() if ":" in line)
            files = list((directory / "fd").iterdir())
            if (len(files) > 512 or status.get("NoNewPrivs", "").strip() != "1"
                    or status.get("CapEff", "").strip() != "0000000000000000"
                    or not any(os.readlink(file) == "anon_inode:kvm-vm" for file in files)
                    or before != (directory / "stat").read_text().rsplit(")", 1)[1].split()[19]):
                raise VmError("vm_process_evidence_invalid")
            matches.append({"pid": int(pid), "start_ticks": before, "kvm_vm_fd_observed": True,
                            "executable_inode_verified": True, "no_new_privs": True, "capabilities_empty": True})
        except (OSError, ValueError, IndexError):
            continue
    if len(matches) != 1:
        raise VmError("vm_process_evidence_invalid")
    return matches[0]


class VirtualMachine:
    def __init__(self, state, policy, *, key=None):
        self.state, self.policy, self.key = state, policy, key
        self.process = None
        self.cleanup = contextlib.ExitStack()
        self.nonce = secrets.token_hex(16)
        self.directory = self.socket = None
        self.evidence = None
        self.vmm_pidfd = None

    def __enter__(self):
        from provisioning import tenant_boundary as boundary
        from provisioning.tenant_api_broker import ModelBroker
        config = self.policy["config"]
        try:
            verify_policy(self.policy)
            if inspect_target(config, identity=self.policy["identity"])["status"] != "configured":
                raise VmError("vm_target_required")
            bwrap, python = boundary._tools()
            fds = {}
            for name in ARTIFACTS:
                fd, _ = _artifact(name, config[name + "_path"], config[name + "_sha256"], hold=True)
                fds[name] = fd; self.cleanup.callback(os.close, fd)
            disk_fd, disk = _disk(config, hold=True)
            self.cleanup.callback(os.close, disk_fd)
            if disk != self.policy["disk_identity"]:
                raise VmError("vm_disk_identity_changed")
            membership, quota = _cgroup(config, hold=True)
            self.cleanup.callback(os.close, membership)
            directory = self.cleanup.enter_context(tempfile.TemporaryDirectory(prefix="rm-vm-", dir="/tmp"))
            self.directory = Path(directory)
            self.socket = self.directory / "vsock.sock"
            if self.key is not None:
                self.cleanup.enter_context(ModelBroker(Path(str(self.socket) + "_" + str(wire.MODEL_PORT)), self.key))
            self.key = None
            write_json(self.directory / "proof.json", {"nonce": self.nonce, "control_path": str(self.state)})
            write_json(self.directory / "firecracker.json", {
                "boot-source": {"kernel_image_path": "/opt/redmagic/kernel", "boot_args":
                    "ro root=/dev/vda reboot=k panic=1 pci=off 8250.nr_uarts=0 quiet loglevel=0 init=/sbin/red-magic-guest-init"},
                "drives": [{"drive_id": "rootfs", "path_on_host": "/opt/redmagic/rootfs", "is_root_device": True, "is_read_only": True},
                           {"drive_id": "tenant", "path_on_host": "/opt/redmagic/data.ext4", "is_root_device": False, "is_read_only": False}],
                "machine-config": {"vcpu_count": config["vcpu_count"], "mem_size_mib": config["memory_mib"] - 256, "smt": False},
                "vsock": {"guest_cid": wire.CID, "uds_path": "/run/redmagic/vsock.sock"}})
            seccomp = self.cleanup.enter_context(boundary._filter_fd())
            command = boundary._base_command(bwrap, seccomp)
            for name in ARTIFACTS:
                command += ["--ro-bind-fd", str(fds[name]), "/opt/redmagic/" + ("firecracker" if name == "vmm" else name)]
            command += ["--bind-fd", str(disk_fd), "/opt/redmagic/data.ext4", "--dev-bind", "/dev/kvm", "/dev/kvm",
                        "--bind", str(self.directory), "/run/redmagic", "--ro-bind", str(Path(__file__).with_name("tenant_vm_launcher.py")),
                        "/opt/redmagic/vmm-launcher.py", "--remount-ro", "/", "--", str(python), "-I", "/opt/redmagic/vmm-launcher.py"]
            def child():
                tenant_resources.join_and_close(membership, quota["cgroup_path"])
                resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
                resource.setrlimit(resource.RLIMIT_NOFILE, (512, 512))
                resource.setrlimit(resource.RLIMIT_FSIZE, (disk["bytes"], disk["bytes"]))
                if hasattr(resource, "RLIMIT_RTPRIO"):
                    resource.setrlimit(resource.RLIMIT_RTPRIO, (0, 0))
                os.umask(0o077)
            host_ns = {name: os.readlink("/proc/self/ns/" + name) for name in ("user", "pid", "net", "mnt")}
            self.process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}, close_fds=True,
                pass_fds=(seccomp, membership, disk_fd, *fds.values()), preexec_fn=child, start_new_session=True)
            deadline = time.monotonic() + BOOT_SECONDS
            while True:
                if self.process.poll() is not None or time.monotonic() >= deadline:
                    raise VmError("vm_boot_failed")
                try:
                    _api_running(self.directory / "api.sock")
                    connection, channel = _connect(self.socket, seconds=BOOT_SECONDS)
                    break
                except (OSError, http.client.HTTPException, VmError):
                    time.sleep(0.1)
            proof = json_object(read_private(self.directory / "namespace.json", maximum=8192))
            if (set(proof) != {"namespaces", "no_new_privs", "capabilities", "control_visible", "nonce"}
                    or proof["nonce"] != self.nonce or proof["no_new_privs"] != "1"
                    or proof["capabilities"] != "0000000000000000" or proof["control_visible"] is not False
                    or not isinstance(proof["namespaces"], dict) or set(proof["namespaces"]) != set(host_ns)
                    or any(proof["namespaces"][name] == host_ns[name] for name in host_ns)):
                connection.close()
                raise VmError("vm_namespace_evidence_invalid")
            observed = _process_evidence(config, fds["vmm"])
            if not hasattr(os, "pidfd_open") or not hasattr(signal, "pidfd_send_signal"):
                raise VmError("vm_pidfd_required")
            self.vmm_pidfd = os.pidfd_open(observed["pid"], 0)
            self.cleanup.callback(os.close, self.vmm_pidfd)
            if _ticks(observed["pid"]) != observed["start_ticks"]:
                raise VmError("vm_process_evidence_invalid")
            hello = {"protocol": wire.PROTOCOL, "nonce": self.nonce, "instance_dir": str(self.state),
                     "tenant_sha256": tenant_resources.identity_digest(self.policy["identity"]),
                     "cli_sha256": config["cli_sha256"], "agent_sha256": self.policy["helpers"]["tenant_vm_guest.py"],
                     "wire_sha256": self.policy["helpers"]["tenant_vm_protocol.py"]}
            with connection:
                channel.send_json("hello", hello)
                expected = {key: value for key, value in hello.items() if key != "instance_dir"}
                expected.update(guest_booted=True, model_called=False)
                if channel.expect_json("ready") != expected:
                    raise VmError("vm_guest_contract_failed")
            self.evidence = {"vm_created": True, "guest_booted": True, "vm_isolation_verified": True,
                "host_resource_quotas_enforced": True, "vmm_process": observed, "cgroup": quota,
                "namespace": {key: proof[key] for key in proof if key != "nonce"}, "disk": disk,
                "provider_key_in_execution": False, "host_fallback_used": False,
                "production_acceptance_passed": False, "customer_code_executed": False,
                "model_called": False, "guest_contract_verified": True}
            return self
        except BaseException:
            self.__exit__(None, None, None)
            raise

    def __exit__(self, *_):
        process = self.process
        try:
            if process is not None and process.poll() is None:
                if self.socket is not None and self.evidence is not None:
                    try:
                        connection, channel = _connect(self.socket, seconds=5)
                        with connection:
                            channel.send_json("stop", {"nonce": self.nonce})
                            if channel.expect_json("stopped") != {"guest_synced": True}:
                                raise VmError("vm_stop_failed")
                    except (OSError, VmError, wire.ProtocolError):
                        pass
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill(); process.wait(timeout=5)
            if self.vmm_pidfd is not None:
                ready, _, _ = select.select([self.vmm_pidfd], [], [], 2)
                if not ready:
                    signal.pidfd_send_signal(self.vmm_pidfd, signal.SIGKILL)
                    ready, _, _ = select.select([self.vmm_pidfd], [], [], 3)
                if not ready:
                    raise VmError("vm_cleanup_failed")
            if process is not None:
                group = tenant_resources._cgroup_handle(self.policy["config"]["cgroup_path"])
                try:
                    deadline = time.monotonic() + 3
                    while tenant_resources._read_at(group, "cgroup.procs"):
                        if time.monotonic() >= deadline:
                            raise VmError("vm_cleanup_failed")
                        time.sleep(0.05)
                finally:
                    os.close(group)
        finally:
            self.cleanup.close()


def probe(instance_dir):
    result = status(instance_dir)
    if result["status"] != "configured":
        return result
    try:
        with lock(instance_dir):
            state, policy = _read(instance_dir)
            with VirtualMachine(state, policy) as vm:
                evidence = dict(vm.evidence)
        return {**result, **evidence, "status": "ready", "reason": "real_guest_probe_passed", "read_only": False,
                "runtime_verified": True, "guest_stopped": True, "model_called": False}
    except (SetupError, OSError, ValueError, subprocess.SubprocessError, wire.ProtocolError) as exc:
        return {**result, "status": "target_required", "reason": getattr(exc, "reason", "vm_probe_failed"),
                "read_only": False, "runtime_verified": False, "vm_isolation_verified": False, "host_fallback_used": False}


def _ticks(pid):
    return (Path("/proc") / str(pid) / "stat").read_text().rsplit(")", 1)[1].split()[19]


def runtime_record(state, policy):
    value = json_object(read_private(state / "tenant-boundary/vm-runtime.json", maximum=8192))
    fields = {"schema", "kind", "identity", "pid", "start_ticks", "vmm_pid", "vmm_start_ticks", "socket", "nonce", "policy_sha256"}
    if (set(value) != fields or value["schema"] != 1 or type(value["schema"]) is not int or value["kind"] != KIND
            or value["identity"] != policy["identity"] or any(type(value[k]) is not int or value[k] <= 1 for k in ("pid", "vmm_pid"))
            or any(not isinstance(value[k], str) or not value[k].isdecimal() for k in ("start_ticks", "vmm_start_ticks"))
            or not isinstance(value["nonce"], str) or not HEX32.fullmatch(value["nonce"])
            or value["policy_sha256"] != hashlib.sha256(read_private(state / "tenant-boundary/policy.json")).hexdigest()
            or _ticks(value["pid"]) != value["start_ticks"] or _ticks(value["vmm_pid"]) != value["vmm_start_ticks"]):
        raise VmError("vm_runtime_unavailable")
    selected = path(value["socket"])
    if selected.parent.parent != Path("/tmp") or not selected.parent.name.startswith("rm-vm-") or selected.name != "vsock.sock":
        raise VmError("vm_runtime_unavailable")
    private_dir(selected.parent)
    return value


@contextlib.contextmanager
def execution_environment(instance_dir, environment):
    from provisioning import tenant_boundary as boundary
    state, policy = _read(instance_dir)
    if policy is None:
        raise VmError("vm_policy_required")
    verify_policy(policy)
    launcher = state / "tenant-boundary/executor"
    if read_private(launcher) != boundary._launcher(state):
        raise VmError("vm_helper_changed")
    key = read_private(state / "secrets/anthropic.key", maximum=16384).strip()
    runtime_file = state / "tenant-boundary/vm-runtime.json"
    with VirtualMachine(state, policy, key=key) as vm:
        del key
        write_json(runtime_file, {"schema": 1, "kind": KIND, "identity": policy["identity"],
            "pid": os.getpid(), "start_ticks": _ticks(os.getpid()),
            "vmm_pid": vm.evidence["vmm_process"]["pid"], "vmm_start_ticks": vm.evidence["vmm_process"]["start_ticks"],
            "socket": str(vm.socket), "nonce": vm.nonce,
            "policy_sha256": hashlib.sha256(read_private(state / "tenant-boundary/policy.json")).hexdigest()})
        safe = {key: value for key, value in environment.items() if key not in {
            "ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_BASE_URL", "CLAUDE_CODE_OAUTH_TOKEN"}}
        safe.update(CLAUDE_PATH=str(launcher), ANTHROPIC_API_KEY="sk-ant-red-magic-isolated-placeholder",
                    RED_MAGIC_EXECUTION_BOUNDARY=MODE)
        try:
            yield safe
        finally:
            runtime_file.unlink(missing_ok=True)


def _roots(state, session):
    if not isinstance(session, str) or not wire.NAME.fullmatch(session):
        raise VmError("vm_session_invalid")
    from provisioning import tenant_boundary as boundary
    work = boundary._native_work(state, state / "data/native" / session)
    projects = private_dir(state / "claude-config/projects")
    return {"work": work, "history": projects}


def _journal(state, policy):
    raw = read_private(state / "tenant-boundary/vm-pending-run.json", missing=True, maximum=4 * wire.MAX_FRAME)
    if raw is None:
        return None
    value = json_object(raw)
    if (set(value) != {"schema", "kind", "identity", "policy_sha256", "run_id", "session", "trees", "phase"}
            or value["schema"] != 1 or type(value["schema"]) is not int or value["kind"] != KIND
            or value["identity"] != policy["identity"] or value["policy_sha256"] != hashlib.sha256(read_private(state / "tenant-boundary/policy.json")).hexdigest()
            or not isinstance(value["run_id"], str) or not HEX32.fullmatch(value["run_id"])
            or not isinstance(value["session"], str) or not wire.NAME.fullmatch(value["session"])
            or value["phase"] not in {"prepared", "executing"}
            or not isinstance(value["trees"], dict) or set(value["trees"]) != set(wire.SCOPES)):
        raise VmError("vm_history_journal_invalid")
    for scope, tree in value["trees"].items():
        if (not isinstance(tree, dict) or set(tree) != {"entries", "bytes", "device", "inode"}
                or any(type(tree[key]) is not int or tree[key] < 0 for key in ("device", "inode"))):
            raise VmError("vm_history_journal_invalid")
        wire.manifest({key: tree[key] for key in ("entries", "bytes")} | {"scope": scope}, scope)
    return value


def _export(channel, roots, journal, *, recovering=False):
    receipts = [wire.receive_tree(channel, roots[scope], scope, expected=journal["trees"][scope]) for scope in wire.SCOPES]
    channel.send_json("ready", {"mirrored": True, "run_id": journal["run_id"]})
    result = channel.expect_json("exit")
    if (set(result) != {"run_id", "exit_code", "history_mirrored"} or result["run_id"] != journal["run_id"]
            or type(result["exit_code"]) is not int or not 0 <= result["exit_code"] <= 255 or result["history_mirrored"] is not True):
        raise VmError("vm_sdk_exit_invalid")
    # A recovered file mirror never proves that the interrupted model run or
    # its audit transaction completed. Do not replay it or promote its exit 0.
    return {"receipts": receipts, "exit_code": 78 if recovering else result["exit_code"],
            "recovered_history_only": recovering, "audit_completion_asserted": False}


def _recover(state, policy, runtime):
    pending = _journal(state, policy)
    if pending is None:
        return None
    roots = _roots(state, pending["session"])
    connection, channel = _connect(runtime["socket"])
    with connection:
        channel.send_json("recover", {"nonce": runtime["nonce"], "run_id": pending["run_id"], "session": pending["session"]})
        ready = channel.expect_json("ready")
        if ready == {"run_id": pending["run_id"], "unstarted": True}:
            if pending["phase"] != "prepared":
                raise VmError("vm_history_recovery_contradiction")
            result = {"recovered_history_only": True, "guest_run_started": False, "audit_completion_asserted": False}
        elif ready == {"run_id": pending["run_id"], "recovering": True}:
            result = _export(channel, roots, pending, recovering=True)
        else:
            raise VmError("vm_history_recovery_failed")
    write_json(state / "tenant-boundary/vm-last-recovery.json", {"schema": 1, "kind": KIND,
        "identity": policy["identity"], "run_id": pending["run_id"], **result})
    (state / "tenant-boundary/vm-pending-run.json").unlink()
    return result


def _sdk_stream(channel, run_id, input_fd, output_fd, error_fd, cancelled):
    stop, eof_sent, input_complete, failed = threading.Event(), threading.Event(), threading.Event(), threading.Event()
    input_guard = threading.Lock()
    def eof():
        with input_guard:
            if not eof_sent.is_set():
                channel.send("eof"); eof_sent.set()
    def finish_input():
        with input_guard:
            if not eof_sent.is_set():
                channel.send("eof"); eof_sent.set()
            if not input_complete.is_set():
                input_complete.set(); channel.send("input-end")
    def input_stream():
        total = 0
        try:
            while not stop.wait(0.05):
                if input_complete.is_set():
                    return
                if cancelled.is_set():
                    with input_guard:
                        if not input_complete.is_set():
                            channel.deadline = min(channel.deadline, time.monotonic() + 15)
                            channel.send("cancel")
                    return
                if eof_sent.is_set():
                    continue
                ready, _, _ = select.select([input_fd], [], [], 0.1)
                if ready:
                    raw = os.read(input_fd, wire.CHUNK)
                    if not raw:
                        eof(); continue
                    total += len(raw)
                    if total > wire.MAX_STREAM:
                        raise wire.ProtocolError("sdk_input_limit")
                    with input_guard:
                        if not eof_sent.is_set():
                            channel.send("stdin", raw)
        except (OSError, ValueError, wire.ProtocolError):
            failed.set()
            try:
                channel.socket.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
    reader = threading.Thread(target=input_stream, daemon=True)
    original_flags = {fd: fcntl.fcntl(fd, fcntl.F_GETFL) for fd in {output_fd, error_fd}}
    for fd, flags in original_flags.items():
        fcntl.fcntl(fd, fcntl.F_SETFL, flags | os.O_NONBLOCK)
    reader.start()
    total = 0
    try:
        while not failed.is_set():
            kind, raw = channel.receive()
            if kind == "ready" and wire.document(raw) == {"run_id": run_id, "close_input": True}:
                finish_input()
                continue
            if kind == "tree":
                # The tree frame has already been received. Hand it back once
                # through a wrapper, not a second concurrent socket reader.
                stop.set(); reader.join(timeout=6)
                if reader.is_alive():
                    raise VmError("vm_input_shutdown_failed")
                return kind, raw
            if kind not in {"stdout", "stderr"}:
                raise wire.ProtocolError("unexpected_sdk_output")
            total += len(raw)
            if total > wire.MAX_STREAM:
                raise wire.ProtocolError("sdk_output_limit")
            target, offset = (output_fd if kind == "stdout" else error_fd), 0
            while offset < len(raw):
                if time.monotonic() >= channel.deadline:
                    raise VmError("vm_sdk_timeout")
                _, writable, _ = select.select([], [target], [], min(1, max(0, channel.deadline - time.monotonic())))
                if not writable:
                    if time.monotonic() >= channel.deadline:
                        raise VmError("vm_sdk_timeout")
                    continue
                try:
                    written = os.write(target, raw[offset:])
                except BlockingIOError:
                    continue
                if written <= 0:
                    raise VmError("vm_sdk_pipe_closed")
                offset += written
        raise VmError("vm_sdk_input_failed")
    finally:
        stop.set(); reader.join(timeout=6)
        for fd, flags in original_flags.items():
            fcntl.fcntl(fd, fcntl.F_SETFL, flags)


class _FirstFrame:
    def __init__(self, channel, first):
        self.channel, self.first = channel, first

    def receive(self):
        if self.first is not None:
            first, self.first = self.first, None
            return first
        return self.channel.receive()

    def expect_json(self, kind):
        actual, raw = self.receive()
        if actual != kind:
            raise wire.ProtocolError("unexpected_frame")
        return wire.document(raw)

    def send_json(self, kind, value):
        return self.channel.send_json(kind, value)


def executor_main(instance_dir, arguments, *, input_fd=0, output_fd=1, error_fd=2):
    from provisioning import tenant_boundary as boundary
    old_signals, cancelled = {}, threading.Event()
    try:
        state, policy = _read(instance_dir)
        if policy is None:
            raise VmError("vm_policy_required")
        verify_policy(policy)
        boundary._parent_death_guard()
        runtime = runtime_record(state, policy)
        work = boundary._native_work(state, Path.cwd())
        arguments = wire.arguments(arguments)
        with lock(state / "tenant-boundary/vm-execution"):
            if _recover(state, policy, runtime) is not None:
                # This invocation may itself be an SDK restart of the unknown
                # interrupted request. Recover files only; a later explicitly
                # admitted user action must create a new execution.
                return 78
            roots, run_id = _roots(state, work.name), secrets.token_hex(16)
            journal = {"schema": 1, "kind": KIND, "identity": policy["identity"], "run_id": run_id, "session": work.name,
                       "phase": "prepared",
                       "policy_sha256": hashlib.sha256(read_private(state / "tenant-boundary/policy.json")).hexdigest(),
                       "trees": {scope: wire.snapshot(root) for scope, root in roots.items()}}
            write_json(state / "tenant-boundary/vm-pending-run.json", journal)
            for sig in (signal.SIGINT, signal.SIGTERM):
                old_signals[sig] = signal.signal(sig, lambda *_: cancelled.set())
            connection, channel = _connect(runtime["socket"])
            with connection:
                channel.send_json("run", {"nonce": runtime["nonce"], "run_id": run_id, "session": work.name, "arguments": arguments})
                if channel.expect_json("ready") != {"run_id": run_id, "import": list(wire.SCOPES)}:
                    raise VmError("vm_sdk_import_failed")
                for scope in wire.SCOPES:
                    wire.send_tree(channel, roots[scope], scope, expected=journal["trees"][scope])
                if channel.expect_json("ready") != {"run_id": run_id, "executing": True}:
                    raise VmError("vm_sdk_start_failed")
                journal["phase"] = "executing"
                write_json(state / "tenant-boundary/vm-pending-run.json", journal)
                first = _sdk_stream(channel, run_id, input_fd, output_fd, error_fd, cancelled)
                result = _export(_FirstFrame(channel, first), roots, journal)
            (state / "tenant-boundary/vm-pending-run.json").unlink()
            return 130 if cancelled.is_set() else result["exit_code"]
    except (SetupError, OSError, ValueError, subprocess.SubprocessError, wire.ProtocolError):
        os.write(error_fd, b"Red Magic: microVM execution or history transfer failed; host fallback disabled.\n")
        return 78
    finally:
        for sig, previous in old_signals.items():
            signal.signal(sig, previous)
