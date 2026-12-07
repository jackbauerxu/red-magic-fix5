"""One managed customer per operating-system user: a configuration guard.

This is deliberately not a sandbox. The operating-system user, its administrator
and processes running with the same UID remain trusted. The registry prevents
ordinary Red Magic entry points from accidentally sharing that UID between
different customers. It has no automatic reset or customer-transfer operation.

The scope includes the audit origin: two unrelated audit centers can both have
a customer named ``alice``. No provider, workspace or ingestion secret is saved.
"""
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import stat
import urllib.parse

from provisioning.common import SetupError, json_object, path, read_private


FORMAT = "red-magic-desk-os-user-binding-v1"
REGISTRY_PARTS = (".config", "red-magic", "desk-owner")
RECORD = "binding.json"
LOCK = ".binding.lock"
MAX_RECORD = 4096
NAME = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")
HEX = re.compile(r"[a-f0-9]{64}\Z")
MESSAGES = {
    "ordinary_user_required": "受管工作区需要专属普通系统用户，不能以 root 或混合身份运行。",
    "identity_unavailable": "无法核验当前系统用户的固定主目录，未登记客户。",
    "unsafe_registry": "系统用户绑定目录或文件的归属、权限、类型不安全，未继续。",
    "registry_changed": "系统用户绑定目录在操作期间发生变化，未确认登记结果。",
    "registry_busy": "另一个操作正在核验此系统用户的客户绑定，请稍后重试。",
    "registry_invalid": "系统用户客户绑定记录损坏或格式不受支持，未自动修复或重置。",
    "registry_incomplete": "发现未完成的系统用户客户绑定记录，请保留现场并交管理员核查。",
    "different_customer": "此系统用户已固定绑定另一客户或记录中心。请为该客户使用独立系统用户；不能用另一个目录代替系统隔离。",
    "invalid_customer": "受管工作区的客户标识或记录中心地址无效。",
    "instance_invalid": "工作区与私有记录配置的固定客户绑定不一致，未继续。",
    "registry_unavailable": "无法核验或持久保存系统用户客户绑定，未继续。",
}


class IsolationError(SetupError):
    def __init__(self, reason):
        self.reason = reason
        super().__init__(MESSAGES[reason])


def _uid():
    uid = os.geteuid()
    if uid == 0 or os.getuid() != uid:
        raise IsolationError("ordinary_user_required")
    return uid


def _home():
    """Fixed account database identity; never HOME or XDG_CONFIG_HOME.

    Tests replace this function with their private temporary directory. There is
    intentionally no command-line or environment override in the product.
    """
    try:
        value = pwd.getpwuid(_uid()).pw_dir
        if not isinstance(value, str) or not value.startswith("/") or ".." in Path(value).parts:
            raise ValueError()
        return path(value)
    except IsolationError:
        raise
    except (KeyError, ValueError, OSError, SetupError):
        raise IsolationError("identity_unavailable") from None


def _scope(customer_id, audit_url):
    if not isinstance(customer_id, str) or not NAME.fullmatch(customer_id):
        raise IsolationError("invalid_customer")
    try:
        if not isinstance(audit_url, str) or len(audit_url) > 4096 or any(ord(c) < 33 or ord(c) == 127 for c in audit_url):
            raise ValueError()
        url = urllib.parse.urlsplit(audit_url)
        if (url.scheme not in {"http", "https"} or not url.hostname or url.username or url.password
                or url.path not in {"", "/"} or url.query or url.fragment):
            raise ValueError()
        host = url.hostname.lower()
        if "%" in host:
            raise ValueError()
        if ":" in host:
            host = "[" + str(ipaddress.IPv6Address(host)) + "]"
        else:
            host = host.encode("idna").decode("ascii").lower().rstrip(".")
            if not host or len(host) > 253 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in host.split(".")):
                raise ValueError()
        if url.scheme == "http" and host not in {"127.0.0.1", "[::1]"}:
            raise ValueError()
        port = url.port
        if port is not None and not 1 <= port <= 65535:
            raise ValueError()
        default = 443 if url.scheme == "https" else 80
        origin = url.scheme + "://" + host + (":" + str(port) if port is not None and port != default else "")
    except (ValueError, UnicodeError):
        raise IsolationError("invalid_customer") from None
    return customer_id, hashlib.sha256(origin.encode("ascii")).hexdigest()


def _directory(info, uid, *, private):
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != uid
            or info.st_mode & (0o077 if private else 0o022)):
        raise IsolationError("unsafe_registry")


def _same(before, after):
    return (before.st_dev, before.st_ino, before.st_uid, stat.S_IMODE(before.st_mode)) == (
        after.st_dev, after.st_ino, after.st_uid, stat.S_IMODE(after.st_mode))


@contextlib.contextmanager
def _root(*, create):
    uid, home = _uid(), _home()
    fds, links = [], []
    try:
        # path() refuses linked ancestors as well as a linked home itself.
        home = path(home)
        before = home.lstat()
        _directory(before, uid, private=False)
        current = os.open(home, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        fds.append(current)
        if not _same(before, os.fstat(current)):
            raise IsolationError("registry_changed")
        for index, name in enumerate(REGISTRY_PARTS):
            try:
                child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=current)
            except FileNotFoundError:
                if not create:
                    yield None
                    return
                try:
                    os.mkdir(name, mode=0o700, dir_fd=current)
                    os.fsync(current)
                except FileExistsError:
                    pass
                child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=current)
            fds.append(child)
            info = os.fstat(child)
            _directory(info, uid, private=index == len(REGISTRY_PARTS) - 1)
            links.append((current, name, info))
            current = child
        yield current
        # A successful write into a renamed/detached directory is not reported
        # as a verified binding for the user's current account path.
        if not _same(before, home.lstat()):
            raise IsolationError("registry_changed")
        for parent, name, opened in links:
            if not _same(opened, os.stat(name, dir_fd=parent, follow_symlinks=False)):
                raise IsolationError("registry_changed")
    except IsolationError:
        raise
    except SetupError:
        raise IsolationError("unsafe_registry") from None
    except OSError:
        raise IsolationError("registry_unavailable") from None
    finally:
        close_failed = False
        for fd in reversed(fds):
            try:
                os.close(fd)
            except OSError:
                close_failed = True
        if close_failed:
            raise IsolationError("registry_unavailable") from None


def _file_info(info, *, lock=False):
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != _uid()
            or info.st_mode & 0o077 or info.st_nlink != 1
            or info.st_size > (0 if lock else MAX_RECORD)):
        raise IsolationError("unsafe_registry")


@contextlib.contextmanager
def _locked(root, *, create):
    fd = None
    try:
        flags = os.O_NOFOLLOW | os.O_NONBLOCK | (os.O_RDWR if create else os.O_RDONLY)
        try:
            fd = os.open(LOCK, flags, 0o600, dir_fd=root)
        except FileNotFoundError:
            if not create:
                yield False
                return
            if set(os.listdir(root)) - {LOCK}:
                raise IsolationError("registry_incomplete")
            try:
                fd = os.open(LOCK, flags | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=root)
            except FileExistsError:
                fd = os.open(LOCK, flags, dir_fd=root)
        opened = os.fstat(fd)
        _file_info(opened, lock=True)
        try:
            fcntl.flock(fd, (fcntl.LOCK_EX if create else fcntl.LOCK_SH) | fcntl.LOCK_NB)
        except BlockingIOError:
            raise IsolationError("registry_busy") from None
        if not _same(opened, os.stat(LOCK, dir_fd=root, follow_symlinks=False)):
            raise IsolationError("registry_changed")
        yield True
        if not _same(opened, os.stat(LOCK, dir_fd=root, follow_symlinks=False)):
            raise IsolationError("registry_changed")
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                raise IsolationError("registry_unavailable") from None


def _read(root, *, locked):
    entries = set(os.listdir(root))
    if entries - {RECORD, LOCK}:
        raise IsolationError("registry_incomplete")
    if RECORD not in entries:
        return None
    if not locked:
        raise IsolationError("registry_incomplete")
    fd = os.open(RECORD, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=root)
    try:
        before = os.fstat(fd)
        _file_info(before)
        raw = b""
        while len(raw) <= MAX_RECORD:
            part = os.read(fd, MAX_RECORD + 1 - len(raw))
            if not part:
                break
            raw += part
        after = os.fstat(fd)
        if (before.st_dev, before.st_ino, before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise IsolationError("registry_changed")
        _file_info(after)
        if not _same(after, os.stat(RECORD, dir_fd=root, follow_symlinks=False)) or len(raw) > MAX_RECORD:
            raise IsolationError("registry_changed")
    finally:
        try:
            os.close(fd)
        except OSError:
            raise IsolationError("registry_unavailable") from None
    try:
        value = json_object(raw)
    except SetupError:
        raise IsolationError("registry_invalid") from None
    fields = {"format", "schema", "uid", "customer_id", "audit_origin_sha256"}
    if (set(value) != fields or value.get("format") != FORMAT or type(value.get("schema")) is not int
            or value["schema"] != 1 or type(value.get("uid")) is not int or value["uid"] != _uid()
            or not isinstance(value.get("customer_id"), str) or not NAME.fullmatch(value["customer_id"])
            or not isinstance(value.get("audit_origin_sha256"), str) or not HEX.fullmatch(value["audit_origin_sha256"])):
        raise IsolationError("registry_invalid")
    return value


def _public(value, scope=None):
    matches = value is not None and (scope is None or (
        value["customer_id"] == scope[0] and value["audit_origin_sha256"] == scope[1]))
    result = {"product": "Red Magic", "scope": "managed_workspace_os_user_binding", "uid": _uid(),
              "status": "unbound" if value is None else ("bound" if matches else "different_customer"),
              "policy_guard_only": True, "os_sandbox_verified": False,
              "same_uid_processes_trusted": True, "credentials_recorded": False}
    if value is not None:
        result["customer_id"] = value["customer_id"]
    if scope is not None:
        result["requested_customer_id"] = scope[0]
    return result


def check_binding(customer_id=None, *, audit_url=None):
    """Inspect without creating a directory, lock, record or reservation."""
    scope = None if customer_id is None and audit_url is None else _scope(customer_id, audit_url)
    with _root(create=False) as root:
        if root is None:
            return _public(None, scope)
        with _locked(root, create=False) as locked:
            return _public(_read(root, locked=locked), scope)


def assert_available(customer_id, *, audit_url):
    """Read-only early rejection before downloads; ensure_binding closes races."""
    result = check_binding(customer_id, audit_url=audit_url)
    if result["status"] == "different_customer":
        raise IsolationError("different_customer")
    return result


def ensure_binding(customer_id, *, audit_url):
    """Durably reserve an unbound OS user, or verify its exact existing scope.

    Publication uses an exclusive hard link followed by directory fsync. A
    crash or I/O error leaving transfer residue blocks subsequent starts; it
    cannot silently replace a prior customer. The registry is never rewritten.
    """
    scope = _scope(customer_id, audit_url)
    with _root(create=True) as root, _locked(root, create=True) as locked:
        value = _read(root, locked=locked)
        if value is not None:
            result = _public(value, scope)
            if result["status"] != "bound":
                raise IsolationError("different_customer")
            return result
        value = {"format": FORMAT, "schema": 1, "uid": _uid(), "customer_id": scope[0],
                 "audit_origin_sha256": scope[1]}
        raw = (json.dumps(value, sort_keys=True, ensure_ascii=True) + "\n").encode("ascii")
        pending = ".binding-" + secrets.token_hex(16) + ".partial"
        fd = None
        try:
            fd = os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600, dir_fd=root)
            offset = 0
            while offset < len(raw):
                written = os.write(fd, raw[offset:])
                if written <= 0:
                    raise OSError()
                offset += written
            os.fsync(fd)
            os.close(fd)
            fd = None
            os.link(pending, RECORD, src_dir_fd=root, dst_dir_fd=root, follow_symlinks=False)
            os.fsync(root)
            os.unlink(pending, dir_fd=root)
            os.fsync(root)
        except OSError:
            # Keep evidence for manual reconciliation. Never erase a possibly
            # published customer or auto-adopt partial data after a failure.
            raise IsolationError("registry_incomplete") from None
        finally:
            if fd is not None:
                try:
                    os.close(fd)
                except OSError:
                    raise IsolationError("registry_incomplete") from None
        return _public(_read(root, locked=True), scope)


def _instance(instance_dir):
    try:
        instance = path(instance_dir)
        info = instance.lstat()
    except FileNotFoundError:
        return None
    except (OSError, SetupError):
        raise IsolationError("instance_invalid") from None
    _directory(info, _uid(), private=True)
    try:
        record = read_private(instance / "instance.json", missing=True)
        if record is None:
            return None
        record = json_object(record)
        config = json_object(read_private(instance / "secrets/audit.json"))
    except (OSError, SetupError):
        raise IsolationError("instance_invalid") from None
    if (record.get("format") != "red-magic-desk-instance-v1" or type(record.get("schema")) is not int
            or record["schema"] != 1 or any(not isinstance(record.get(key), str)
                or not NAME.fullmatch(record[key]) or record[key] != config.get(key)
                for key in ("customer_id", "binding_id"))):
        raise IsolationError("instance_invalid")
    return record["customer_id"], config.get("audit_url")


def check_instance(instance_dir):
    """Read-only instance binding report; missing state remains missing."""
    identity = _instance(instance_dir)
    if identity is None:
        result = _public(None)
        result["status"] = "not_prepared"
        return result
    return check_binding(identity[0], audit_url=identity[1])


def assert_instance(instance_dir):
    """Enforce after the caller has verified the instance's managed source."""
    identity = _instance(instance_dir)
    if identity is None:
        raise IsolationError("instance_invalid")
    return ensure_binding(identity[0], audit_url=identity[1])
