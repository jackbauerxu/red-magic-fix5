"""Kernel-enforced, tenant-wide limits for the namespace execution backend.

Only already delegated cgroup-v2 groups and administrator-mounted dedicated
filesystems are accepted. This module never mounts, invokes sudo, edits global
controller settings, or substitutes directory scans for a disk capacity limit.
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import stat

from provisioning.common import SetupError, json_object, read_private, write_json

KIND = "red-magic-tenant-resources-v1"
VOLUME_KIND = "red-magic-tenant-execution-volume-v1"
CGROUP2_SUPER_MAGIC = 0x63677270
FIELDS = {"cgroup_path", "disk_volume", "cpu_millis", "memory_mib", "pids", "disk_mib"}
WRITABLE_TREES = {"home": "home", "claude-config": "claude-config", "native": "data/native"}
LIMIT_FILES = ("cpu.max", "memory.max", "memory.swap.max", "pids.max", "memory.oom.group")
REASONS = {
    "resource_policy_invalid": "租户资源策略缺失或被修改，严格执行保持阻断。",
    "cgroup_target_required": "需要管理员委派的专属 cgroup v2；不会修改宿主全局资源设置。",
    "cgroup_untrusted": "cgroup 路径、内核类型、归属或控制器不符合严格策略。",
    "cgroup_limits_unavailable": "租户 cgroup 硬限制尚未成功写入并回读确认，未执行客户代码。",
    "cgroup_busy": "现有 cgroup 包含运行进程，不能在运行中改变租户资源策略。",
    "disk_target_required": "需要管理员准备的独占定长执行卷及三个固定挂载目录。",
    "disk_identity_invalid": "执行卷身份、挂载、所有者或可写目录不符合租户绑定。",
    "disk_capacity_exceeded": "执行卷实际容量超出登记的硬限制，未执行客户代码。",
}


class ResourceError(SetupError):
    def __init__(self, reason):
        self.reason = reason if reason in REASONS else "resource_policy_invalid"
        super().__init__(REASONS[self.reason])


def identity_digest(identity):
    return hashlib.sha256(json.dumps(identity, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def volume_marker(identity):
    """Exact non-secret marker an administrator places at the volume root."""
    return {"schema": 1, "kind": VOLUME_KIND, "tenant_sha256": identity_digest(identity),
            "uid": identity["uid"]}


def cgroup_name(identity):
    return "red-magic-" + identity_digest(identity)[:32]


def _absolute(value):
    if (not isinstance(value, str) or len(value) > 4096 or not value.startswith("/")
            or any(ord(c) < 32 for c in value) or "\\" in value):
        raise ResourceError("resource_policy_invalid")
    selected = Path(value)
    if str(selected) != value or any(part in {".", ".."} for part in selected.parts):
        raise ResourceError("resource_policy_invalid")
    return selected


def validate_config(value, identity):
    if not isinstance(value, dict) or set(value) != FIELDS:
        raise ResourceError("resource_policy_invalid")
    ranges = {"cpu_millis": (100, 64000), "memory_mib": (128, 1048576),
              "pids": (32, 4096), "disk_mib": (256, 1048576)}
    for name, (low, high) in ranges.items():
        if type(value[name]) is not int or not low <= value[name] <= high:
            raise ResourceError("resource_policy_invalid")
    group = _absolute(value["cgroup_path"])
    volume = _absolute(value["disk_volume"])
    if (not group.is_relative_to("/sys/fs/cgroup") or len(str(group)) > 2048 or group.name != cgroup_name(identity)
            or len(group.parts) < 6 or volume in {Path("/"), Path(identity["instance_dir"])}
            or Path(identity["instance_dir"]).is_relative_to(volume)):
        raise ResourceError("resource_policy_invalid")
    return dict(value)


def policy(identity, config):
    return {"schema": 1, "kind": KIND, "identity": identity,
            "config": validate_config(config, identity)}


def read_policy(state, identity, expected_sha256):
    try:
        raw = read_private(Path(state) / "tenant-boundary/resources.json", maximum=16384)
        if hashlib.sha256(raw).hexdigest() != expected_sha256:
            raise ResourceError("resource_policy_invalid")
        value = json_object(raw)
        if (set(value) != {"schema", "kind", "identity", "config"} or type(value["schema"]) is not int
                or value["schema"] != 1 or value["kind"] != KIND or value["identity"] != identity):
            raise ResourceError("resource_policy_invalid")
        validate_config(value["config"], identity)
        return value
    except (OSError, SetupError, ValueError, KeyError):
        raise ResourceError("resource_policy_invalid") from None


def write_policy(state, identity, config):
    value = policy(identity, config)
    target = Path(state) / "tenant-boundary/resources.json"
    write_json(target, value)
    return hashlib.sha256(read_private(target, maximum=16384)).hexdigest()


def _open_dir(value, *, root_owned=False):
    """Walk each component with O_NOFOLLOW; hold the selected object by fd."""
    selected = _absolute(str(value))
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in selected.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd); fd = child
            info = os.fstat(fd)
            if info.st_uid not in {0, os.geteuid()} or info.st_mode & 0o022:
                raise ResourceError("resource_policy_invalid")
        if root_owned and os.fstat(fd).st_uid != 0:
            raise ResourceError("resource_policy_invalid")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _filesystem_type(fd):
    # Linux struct statfs starts with a signed long f_type on both supported ABIs.
    buffer = ctypes.create_string_buffer(256)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.fstatfs(fd, ctypes.byref(buffer)) != 0:
        raise OSError(ctypes.get_errno(), "fstatfs failed")
    return ctypes.c_long.from_buffer(buffer).value


def _read_at(fd, name, maximum=65536):
    handle = os.open(name, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    try:
        info = os.fstat(handle)
        if not stat.S_ISREG(info.st_mode) or info.st_uid not in {0, os.geteuid()} or info.st_mode & 0o022:
            raise ResourceError("resource_policy_invalid")
        raw = os.read(handle, maximum + 1)
        if len(raw) > maximum:
            raise ResourceError("resource_policy_invalid")
        return raw.decode("utf-8").strip()
    finally:
        os.close(handle)


def _write_at(fd, name, content):
    handle = os.open(name, os.O_WRONLY | os.O_CLOEXEC | os.O_NOFOLLOW, dir_fd=fd)
    try:
        info = os.fstat(handle)
        if not stat.S_ISREG(info.st_mode) or info.st_uid not in {0, os.geteuid()} or info.st_mode & 0o022:
            raise ResourceError("cgroup_untrusted")
        raw = (content + "\n").encode("ascii")
        if os.write(handle, raw) != len(raw):
            raise ResourceError("cgroup_limits_unavailable")
    finally:
        os.close(handle)


def expected_limits(config):
    return {"cpu.max": f"{config['cpu_millis'] * 100} 100000",
            "memory.max": str(config["memory_mib"] * 1024 * 1024),
            "memory.swap.max": "0", "pids.max": str(config["pids"]), "memory.oom.group": "1"}


def cgroup_relative(config):
    return "/" + str(Path(config["cgroup_path"]).relative_to("/sys/fs/cgroup"))


def _cgroup_handle(value):
    fd = None
    try:
        fd = _open_dir(value)
        if _filesystem_type(fd) != CGROUP2_SUPER_MAGIC:
            raise ResourceError("cgroup_untrusted")
        if _read_at(fd, "cgroup.type") != "domain":
            raise ResourceError("cgroup_untrusted")
        # The dedicated leaf must not delegate its limit authority further.
        if _read_at(fd, "cgroup.subtree_control"):
            raise ResourceError("cgroup_untrusted")
        for name in LIMIT_FILES:
            _read_at(fd, name)
        _read_at(fd, "cgroup.procs")
        _read_at(fd, "cgroup.events")
        return fd
    except BaseException as exc:
        if fd is not None:
            os.close(fd)
        if isinstance(exc, ResourceError):
            raise
        raise ResourceError("cgroup_target_required") from None


def _decode_mount(value):
    # proc(5) mountinfo escapes only these four characters.
    return re.sub(r"\\(040|011|012|134)", lambda m: chr(int(m.group(1), 8)), value)


def _mounts():
    rows = []
    for line in Path("/proc/self/mountinfo").read_text().splitlines():
        left, right = line.split(" - ", 1)
        a, b = left.split(), right.split()
        if len(a) < 6 or len(b) < 3:
            raise ResourceError("disk_identity_invalid")
        rows.append({"id": int(a[0]), "device": a[2], "root": _decode_mount(a[3]),
                     "mount": _decode_mount(a[4]), "options": a[5].split(","),
                     "fstype": b[0], "source": _decode_mount(b[1])})
    return rows


def check_disk(value):
    """Verify a real, independent filesystem hard-cap and its mounted trees."""
    config, identity = value["config"], value["identity"]
    volume = Path(config["disk_volume"])
    state = Path(identity["instance_dir"])
    handles = []
    try:
        volume_fd = _open_dir(volume, root_owned=True); handles.append(volume_fd)
        volume_stat = os.fstat(volume_fd)
        rows = _mounts()
        selected = [m for m in rows if m["mount"] == str(volume)]
        if (len(selected) != 1 or selected[0]["root"] != "/"
                or selected[0]["fstype"] not in {"ext4", "xfs"}
                or "rw" not in selected[0]["options"]
                or selected[0]["device"] != f"{os.major(volume_stat.st_dev)}:{os.minor(volume_stat.st_dev)}"):
            raise ResourceError("disk_identity_invalid")
        marker_fd = os.open(".red-magic-volume.json", os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=volume_fd)
        handles.append(marker_fd)
        info = os.fstat(marker_fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
                or info.st_nlink != 1 or info.st_size > 4096):
            raise ResourceError("disk_identity_invalid")
        marker = json_object(os.read(marker_fd, 4097))
        if (type(marker.get("schema")) is not int or type(marker.get("uid")) is not int
                or marker != volume_marker(identity)):
            raise ResourceError("disk_identity_invalid")
        fs = os.fstatvfs(volume_fd)
        capacity = fs.f_blocks * fs.f_frsize
        if capacity <= 0 or capacity > config["disk_mib"] * 1024 * 1024:
            raise ResourceError("disk_capacity_exceeded")
        # Filling this filesystem must not fill the control plane / outbox disk.
        if state.stat().st_dev == volume_stat.st_dev:
            raise ResourceError("disk_identity_invalid")
        tree_identities = {}
        for source, destination in WRITABLE_TREES.items():
            target = state / destination
            source_fd = _open_dir(volume / source); handles.append(source_fd)
            target_fd = _open_dir(target); handles.append(target_fd)
            a, b = os.fstat(source_fd), os.fstat(target_fd)
            if (a.st_dev != volume_stat.st_dev or (a.st_dev, a.st_ino) != (b.st_dev, b.st_ino)
                    or a.st_uid != identity["uid"] or a.st_mode & 0o077):
                raise ResourceError("disk_identity_invalid")
            # Extra bind/submounts could expose another volume even with equal dev.
            if any(Path(m["mount"]).is_relative_to(target) and Path(m["mount"]) != target for m in rows):
                raise ResourceError("disk_identity_invalid")
            if any(Path(m["mount"]).is_relative_to(volume / source)
                   and Path(m["mount"]) != volume / source for m in rows):
                raise ResourceError("disk_identity_invalid")
            tree_identities[source] = {"device": a.st_dev, "inode": a.st_ino}
        return {"hard_capacity_bytes": capacity, "maximum_bytes": config["disk_mib"] * 1024 * 1024,
                "filesystem": selected[0]["fstype"], "control_filesystem_separate": True,
                "writable_trees_bound": True, "kernel_filesystem_capacity_verified": True,
                "device": volume_stat.st_dev, "tree_identities": tree_identities}
    except ResourceError:
        raise
    except (OSError, SetupError, ValueError):
        raise ResourceError("disk_target_required") from None
    finally:
        for fd in reversed(handles):
            os.close(fd)


def inspect(value):
    validate_config(value["config"], value["identity"])
    disk = check_disk(value)
    fd = _cgroup_handle(value["config"]["cgroup_path"])
    try:
        expected = expected_limits(value["config"])
        actual = {key: _read_at(fd, key) for key in expected}
        return {"kind": KIND, "configured": True, "status": "configured", "disk": disk,
                "kernel_limits_match": actual == expected, "expected_limits": expected,
                "actual_limits": actual, "process_membership_verified": False,
                "host_resource_quotas_enforced": False}
    finally:
        os.close(fd)


def prepare(value):
    """Apply only this dedicated group's limits, before any tenant code starts."""
    validate_config(value["config"], value["identity"])
    disk = check_disk(value)
    fd = _cgroup_handle(value["config"]["cgroup_path"])
    try:
        expected = expected_limits(value["config"])
        actual = {key: _read_at(fd, key) for key in expected}
        if actual != expected:
            events = dict(line.split() for line in _read_at(fd, "cgroup.events").splitlines())
            if events.get("populated") != "0" or _read_at(fd, "cgroup.procs"):
                raise ResourceError("cgroup_busy")
            try:
                for key, text in expected.items():
                    _write_at(fd, key, text)
                if any(_read_at(fd, key) != text for key, text in expected.items()):
                    raise ResourceError("cgroup_limits_unavailable")
            except (OSError, ResourceError):
                # A partial set remains in the unused dedicated group. Never
                # loosen limits or start a workload after a partial write.
                raise ResourceError("cgroup_limits_unavailable") from None
        membership = os.open("cgroup.procs", os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
        info = os.fstat(membership)
        if not stat.S_ISREG(info.st_mode) or info.st_uid not in {0, os.geteuid()} or info.st_mode & 0o022:
            os.close(membership)
            raise ResourceError("cgroup_untrusted")
        return membership, {"disk": disk, "kernel_limits_match": True,
                            "expected_limits": expected, "cgroup_path": cgroup_relative(value["config"]),
                            "process_membership_verified": False}
    except ResourceError:
        raise
    except OSError:
        raise ResourceError("cgroup_limits_unavailable") from None
    finally:
        os.close(fd)


def join_and_close(membership_fd, expected_path):
    """Called in the fixed child immediately before exec; descendants inherit it."""
    try:
        if os.write(membership_fd, b"0\n") != 2:
            raise ResourceError("cgroup_limits_unavailable")
        os.lseek(membership_fd, 0, os.SEEK_SET)
        members = os.read(membership_fd, 65537)
        if len(members) > 65536 or str(os.getpid()).encode() not in members.split():
            raise ResourceError("cgroup_limits_unavailable")
        with open("/proc/self/cgroup", "rb") as source:
            raw = source.read(16385)
        paths = [row[3:].decode("utf-8") for row in raw.splitlines() if row.startswith(b"0::")]
        if len(raw) > 16384 or paths != [expected_path]:
            raise ResourceError("cgroup_limits_unavailable")
        return {"pid": os.getpid(), "cgroup_path": paths[0], "pid_observed_in_cgroup_procs": True}
    finally:
        os.close(membership_fd)


def verify_directory_fd(disk, name, fd):
    """Bind the fd actually passed to bubblewrap to the checked volume."""
    current = os.fstat(fd)
    if not stat.S_ISDIR(current.st_mode) or current.st_dev != disk["device"]:
        raise ResourceError("disk_identity_invalid")
    if name != "native-session":
        expected = disk["tree_identities"].get(name)
        if expected != {"device": current.st_dev, "inode": current.st_ino}:
            raise ResourceError("disk_identity_invalid")


def current_status(value):
    try:
        return inspect(value)
    except ResourceError as exc:
        return {"kind": KIND, "configured": True, "status": "blocked", "reason": exc.reason,
                "message": str(exc), "host_resource_quotas_enforced": False,
                "process_membership_verified": False}
