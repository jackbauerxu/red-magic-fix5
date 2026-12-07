"""Fixed, bounded SDK/vsock transport; guest paths never become host paths.

Only SDK byte streams and two controller-selected trees cross this protocol.
There is no command, mount, URL, key, archive extraction or remote-shell API.
The module is also installed in the reviewed guest image.
"""
from __future__ import annotations

import ctypes
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import socket
import stat
import struct
import tempfile
import threading
import time

PROTOCOL = "red-magic-sdk-vsock-v1"
SDK_PORT = 4050
MODEL_PORT = 4051
CID = 3
HOST_CID = 2
CHUNK = 65536
MAX_FRAME = 1024 * 1024
MAX_FILES = 4096
MAX_FILE = 64 * 1024 * 1024
MAX_TREE = 256 * 1024 * 1024
MAX_STREAM = 256 * 1024 * 1024
RUN_SECONDS = 3600
SCOPES = ("work", "history")
TYPES = {"hello": 1, "ready": 2, "run": 3, "stdin": 4, "eof": 5,
         "stdout": 6, "stderr": 7, "cancel": 8, "tree": 9, "data": 10,
         "tree-end": 11, "exit": 12, "stop": 13, "stopped": 14, "error": 15, "recover": 16, "input-end": 17}
NAMES = {value: key for key, value in TYPES.items()}
NAME = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")
HEX = re.compile(r"[a-f0-9]{64}\Z")


class ProtocolError(Exception):
    """No guest-provided bytes are included in exception messages."""


def document(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError()
            result[key] = value
        return result
    try:
        value = json.loads(raw, object_pairs_hook=unique,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        if not isinstance(value, dict):
            raise ValueError()
        return value
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise ProtocolError("invalid_document") from None


def encoded(value):
    try:
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise ProtocolError("invalid_document") from None


class Channel:
    def __init__(self, connection, *, seconds=RUN_SECONDS):
        self.socket = connection
        self.deadline = time.monotonic() + seconds
        self.writer = threading.Lock()
        self.sent = self.received = 0

    def _remaining(self):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise ProtocolError("protocol_timeout")
        return min(5, remaining)

    def _read(self, length):
        result = bytearray()
        while len(result) < length:
            self.socket.settimeout(self._remaining())
            try:
                chunk = self.socket.recv(length - len(result))
            except socket.timeout:
                continue
            if not chunk:
                raise ProtocolError("protocol_disconnected")
            result.extend(chunk)
        return bytes(result)

    def receive(self):
        kind, size = struct.unpack("!BI", self._read(5))
        if kind not in NAMES or size > MAX_FRAME or kind in {TYPES[k] for k in ("stdin", "stdout", "stderr", "data")} and size > CHUNK:
            raise ProtocolError("frame_limit")
        self.received += size
        # Two directions each carry at most two bounded trees plus SDK data.
        if self.received > 2 * MAX_TREE + MAX_STREAM + 8 * MAX_FRAME:
            raise ProtocolError("transfer_limit")
        return NAMES[kind], self._read(size)

    def send(self, kind, data=b""):
        if kind not in TYPES or not isinstance(data, bytes) or len(data) > MAX_FRAME:
            raise ProtocolError("invalid_frame")
        if kind in {"stdin", "stdout", "stderr", "data"} and len(data) > CHUNK:
            raise ProtocolError("frame_limit")
        with self.writer:
            self.sent += len(data)
            if self.sent > 2 * MAX_TREE + MAX_STREAM + 8 * MAX_FRAME:
                raise ProtocolError("transfer_limit")
            self.socket.settimeout(self._remaining())
            self.socket.sendall(struct.pack("!BI", TYPES[kind], len(data)) + data)

    def send_json(self, kind, value):
        self.send(kind, encoded(value))

    def expect_json(self, kind):
        actual, raw = self.receive()
        if actual != kind:
            raise ProtocolError("unexpected_frame")
        return document(raw)


def _relative(value):
    if (not isinstance(value, str) or not value or len(value.encode("utf-8")) > 1024
            or value.startswith("/") or "\\" in value or any(ord(c) < 32 or ord(c) == 127 for c in value)):
        raise ProtocolError("unsafe_tree_path")
    parts = value.split("/")
    if len(parts) > 32 or any(part in {"", ".", ".."} for part in parts) or PurePosixPath(value).as_posix() != value:
        raise ProtocolError("unsafe_tree_path")
    return parts


def _directory(file, expected_uid=None):
    # Walk from / instead of trusting resolved symlink paths.
    selected = Path(file)
    if not selected.is_absolute() or str(selected) != str(file) or ".." in selected.parts:
        raise ProtocolError("unsafe_tree_root")
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in selected.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd); fd = child
        info = os.fstat(fd)
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != (os.geteuid() if expected_uid is None else expected_uid) or info.st_mode & 0o077:
            raise ProtocolError("unsafe_tree_root")
        return fd
    except BaseException:
        os.close(fd)
        raise


def _file(root_fd, relative, expected_uid=None):
    parts = _relative(relative)
    fd = os.dup(root_fd)
    try:
        for part in parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd); fd = child
        result = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=fd)
        before = os.fstat(result)
        if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_uid != (os.geteuid() if expected_uid is None else expected_uid)
                or before.st_size > MAX_FILE or before.st_mode & 0o6000):
            os.close(result)
            raise ProtocolError("unsafe_tree_file")
        return result, before
    finally:
        os.close(fd)


def _identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def snapshot(root, *, expected_uid=None):
    expected_uid = os.geteuid() if expected_uid is None else expected_uid
    fd = _directory(root, expected_uid)
    entries, total = [], 0
    try:
        def walk(parent, prefix=""):
            nonlocal total
            for name in sorted(os.listdir(parent)):
                relative = prefix + name
                _relative(relative)
                if len(entries) >= MAX_FILES:
                    raise ProtocolError("tree_limit")
                info = os.stat(name, dir_fd=parent, follow_symlinks=False)
                if info.st_uid != expected_uid or info.st_mode & 0o6000:
                    raise ProtocolError("unsafe_tree_file")
                if stat.S_ISDIR(info.st_mode):
                    entries.append({"path": relative, "kind": "directory"})
                    child = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=parent)
                    try:
                        walk(child, relative + "/")
                    finally:
                        os.close(child)
                elif stat.S_ISREG(info.st_mode):
                    handle, before = _file(fd, relative, expected_uid)
                    digest, count = hashlib.sha256(), 0
                    try:
                        while raw := os.read(handle, CHUNK):
                            count += len(raw)
                            if count > MAX_FILE:
                                raise ProtocolError("tree_limit")
                            digest.update(raw)
                        if count != before.st_size or _identity(before) != _identity(os.fstat(handle)):
                            raise ProtocolError("tree_changed")
                    finally:
                        os.close(handle)
                    total += count
                    if total > MAX_TREE:
                        raise ProtocolError("tree_limit")
                    entries.append({"path": relative, "kind": "file", "bytes": count,
                                    "sha256": digest.hexdigest(), "executable": bool(before.st_mode & 0o100)})
                else:
                    raise ProtocolError("unsafe_tree_file")
        walk(fd)
        return {"entries": entries, "bytes": total, "inode": os.fstat(fd).st_ino, "device": os.fstat(fd).st_dev}
    finally:
        os.close(fd)


def manifest(value, scope):
    if (not isinstance(value, dict) or set(value) != {"scope", "entries", "bytes"} or value["scope"] != scope
            or scope not in SCOPES or not isinstance(value["entries"], list) or len(value["entries"]) > MAX_FILES
            or type(value["bytes"]) is not int or not 0 <= value["bytes"] <= MAX_TREE):
        raise ProtocolError("invalid_manifest")
    seen, total = {}, 0
    for item in value["entries"]:
        if not isinstance(item, dict):
            raise ProtocolError("invalid_manifest")
        parts = _relative(item.get("path"))
        if item["path"] in seen or any(seen.get("/".join(parts[:n])) != "directory" for n in range(1, len(parts))):
            raise ProtocolError("invalid_manifest")
        if item.get("kind") == "directory" and set(item) == {"path", "kind"}:
            pass
        elif (item.get("kind") == "file" and set(item) == {"path", "kind", "bytes", "sha256", "executable"}
              and type(item["bytes"]) is int and 0 <= item["bytes"] <= MAX_FILE
              and isinstance(item["sha256"], str) and HEX.fullmatch(item["sha256"]) and type(item["executable"]) is bool):
            total += item["bytes"]
        else:
            raise ProtocolError("invalid_manifest")
        seen[item["path"]] = item["kind"]
    if total != value["bytes"]:
        raise ProtocolError("invalid_manifest")
    return value


def send_tree(channel, root, scope, *, expected=None, expected_uid=None):
    selected = snapshot(root, expected_uid=expected_uid)
    if expected is not None and selected != expected:
        raise ProtocolError("tree_changed")
    value = manifest({key: selected[key] for key in ("entries", "bytes")} | {"scope": scope}, scope)
    channel.send_json("tree", value)
    fd = _directory(root, expected_uid)
    try:
        for item in value["entries"]:
            if item["kind"] != "file":
                continue
            handle, before = _file(fd, item["path"], expected_uid)
            digest, count = hashlib.sha256(), 0
            try:
                while raw := os.read(handle, CHUNK):
                    count += len(raw)
                    if count > item["bytes"]:
                        raise ProtocolError("tree_changed")
                    digest.update(raw); channel.send("data", raw)
                if count != item["bytes"] or digest.hexdigest() != item["sha256"] or _identity(before) != _identity(os.fstat(handle)):
                    raise ProtocolError("tree_changed")
            finally:
                os.close(handle)
    finally:
        os.close(fd)
    channel.send_json("tree-end", {"scope": scope, "sha256": hashlib.sha256(encoded(value)).hexdigest()})
    return selected


def receive_tree(channel, root, scope, *, expected, expected_uid=None):
    """Validate in a private staging tree, then exchange one fixed destination.

    The host chooses root. Guest input can only choose confined relative files;
    no symlinks, hardlinks, special files, owners or arbitrary modes are accepted.
    Atomic exchange also leaves a complete tree if the controller is killed.
    """
    expected_uid = os.geteuid() if expected_uid is None else expected_uid
    root = Path(root)
    value = manifest(channel.expect_json("tree"), scope)
    parent = _directory(root.parent, expected_uid)
    temporary = Path(tempfile.mkdtemp(prefix=".vm-transfer-", dir=root.parent))
    if expected_uid != os.geteuid():
        os.chown(temporary, expected_uid, -1)
    try:
        for item in value["entries"]:
            target = temporary.joinpath(*_relative(item["path"]))
            if item["kind"] == "directory":
                target.mkdir(mode=0o700)
                if expected_uid != os.geteuid():
                    os.chown(target, expected_uid, -1)
                continue
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o700 if item["executable"] else 0o600)
            digest, total = hashlib.sha256(), 0
            try:
                while total < item["bytes"]:
                    kind, raw = channel.receive()
                    if kind != "data" or not raw or total + len(raw) > item["bytes"]:
                        raise ProtocolError("invalid_file_transfer")
                    total += len(raw); digest.update(raw)
                    offset = 0
                    while offset < len(raw):
                        written = os.write(fd, raw[offset:])
                        if written <= 0:
                            raise ProtocolError("invalid_file_transfer")
                        offset += written
                if digest.hexdigest() != item["sha256"]:
                    raise ProtocolError("file_digest_mismatch")
                if expected_uid != os.geteuid():
                    os.fchown(fd, expected_uid, -1)
                os.fsync(fd)
            finally:
                os.close(fd)
        end = channel.expect_json("tree-end")
        if end != {"scope": scope, "sha256": hashlib.sha256(encoded(value)).hexdigest()}:
            raise ProtocolError("invalid_tree_end")
        current = snapshot(root, expected_uid=expected_uid)
        already_applied = all(current[key] == value[key] for key in ("entries", "bytes"))
        if current != expected and not already_applied:
            raise ProtocolError("tree_changed")
        for directory, _, _ in os.walk(temporary, topdown=False, followlinks=False):
            stage = _directory(directory, expected_uid)
            try:
                os.fsync(stage)
            finally:
                os.close(stage)
        if not already_applied:
            libc = ctypes.CDLL(None, use_errno=True)
            exchange = getattr(libc, "renameat2", None)
            if exchange is None or exchange(parent, os.fsencode(root.name), parent, os.fsencode(temporary.name), 2) != 0:
                raise ProtocolError("atomic_tree_exchange_unavailable")
            os.fsync(parent)
        return {"scope": scope, "bytes": value["bytes"], "entries": len(value["entries"]),
                "manifest_sha256": hashlib.sha256(encoded(value)).hexdigest()}
    finally:
        os.close(parent)
        shutil.rmtree(temporary)


def arguments(value):
    if (not isinstance(value, list) or not value or len(value) > 256
            or any(not isinstance(arg, str) or "\x00" in arg or len(arg.encode()) > 65536 for arg in value)
            or sum(len(arg.encode()) for arg in value) > 128 * 1024):
        raise ProtocolError("invalid_sdk_arguments")
    return value


def instance_path(value):
    if (not isinstance(value, str) or len(value) > 2048 or not value.startswith(("/home/", "/workspace/", "/srv/"))
            or str(Path(value)) != value or any(part in {"", ".", ".."} for part in value.split("/")[1:])
            or any(ord(c) < 33 or ord(c) > 126 for c in value)):
        raise ProtocolError("unsupported_instance_path")
    return value
