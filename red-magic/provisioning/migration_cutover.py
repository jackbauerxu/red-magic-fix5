"""Recoverable audit-center cutover over pinned SSH and a scoped Caddy socket.

This intentionally does not migrate live Desk instances, DNS, arbitrary load
balancers, credentials or customer consent. The destination remains admission
fenced until its exact public identity is verified. A committed cutover must
be reversed through a new migration, never by enabling the stale source.
"""
from __future__ import annotations

import contextlib
import copy
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import re
import selectors
import shlex
import socket
import sqlite3
import stat
import subprocess
import sys
import tempfile
import time
import uuid

from provisioning.common import ActionRequired, SetupError, json_object, lock, path, private_dir, read_private, write_json, write_private

FORMAT = "red-magic-audit-cutover-v1"
PROTOCOL = "red-magic-audit-cutover-rpc-v1"
MAX_JSON = 1024 * 1024
MAX_RESPONSE = 65536
REMOTE_HELPER = '"$HOME/.config/red-magic/migration-target/Red-Magic-Migration.command"'
OP = re.compile(r"cutover-[0-9a-f]{32}\Z")
HEX = re.compile(r"[0-9a-f]{64}\Z")
TERMINAL = {"completed", "rolled_back"}
GATE_TIMEOUT = 5.0


class CutoverError(ActionRequired):
    def __init__(self, reason):
        self.reason = reason
        messages = {
            "invalid_configuration": "迁移登记配置、权限或身份不正确，未执行切换。",
            "generation_changed": "迁移目标、源安装或配置代际已变化，请按原操作编号由管理员处理。",
            "not_registered": "尚未登记固定迁移目标和受管入口。",
            "fenced": "记录中心正在迁移，暂不接受新工作；已有记录回传和结束仍可排空。",
            "start_fenced": "此记录中心被迁移事务停用，不能通过重启重新启用。",
            "busy": "已有迁移事务尚未关闭，不能创建第二个切换操作。",
            "unknown": "原迁移步骤的结果尚未确认；仅查询原操作，没有盲目重放。",
            "drain_pending": "仍有待处理执行或不完整回传，保留源服务排空，尚未生成最终迁移快照。",
            "service_unverified": "未确认受管服务的实际启停状态，迁移保持围栏并等待管理员处理。",
            "source_upgrade_required": "运行中的源记录中心尚未证明具备本版迁移围栏；请先通过GUI升级并重启源服务，再重新预览。",
            "readiness_failed": "目的记录中心尚未通过本机或公网身份就绪检查，尚未提交迁移。",
            "ingress_conflict": "受管入口已被其他操作修改，未覆盖其配置。",
            "target_required": "需要已登记的 SSH 目标与私有 Caddy 管理 socket，尚未完成真实环境验收。",
            "committed": "迁移已提交，旧源数据可能过时；请通过新的反向迁移处理，不能直接重新启用旧源。",
            "archive_invalid": "最终加密归档校验或目标恢复未完成，原操作保留供管理员核查。",
            "invalid_operation": "迁移操作编号或持久记录不正确。",
        }
        super().__init__(messages.get(reason, messages["unknown"]))


def _canonical(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def _digest(value):
    return hashlib.sha256(_canonical(value)).hexdigest()


def _identifier(value):
    if not isinstance(value, str) or not OP.fullmatch(value):
        raise CutoverError("invalid_operation")
    return value


def _generation(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{32}", value):
        raise CutoverError("invalid_configuration")
    return value


def _folder(state, create=False):
    state = path(state)
    folder = state / "migration-cutover"
    return private_dir(folder) if create else folder


def _load(filename, missing=False):
    raw = read_private(path(filename), missing=missing, maximum=MAX_JSON)
    return None if raw is None else json_object(raw)


def implementation_identity(toolkit=None):
    """Digest the immutable, verified code implementing the actual fences."""
    root = path(toolkit or Path(__file__).resolve().parents[1])
    hashes = {}
    for name in ("provisioning/migration_cutover.py", "provisioning/audit_service.py", "provisioning/audit_cli.py",
                 "provisioning/managed_services.py", "provisioning/managed_runtime_updates.py", "provisioning/common.py"):
        filename = path(root / name)
        info = filename.stat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in {0, os.geteuid()} or info.st_mode & 0o022
                or info.st_nlink != 1 or info.st_size > MAX_JSON):
            raise CutoverError("invalid_configuration")
        fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as handle:
            before = os.fstat(handle.fileno())
            raw = handle.read(MAX_JSON + 1)
            after = os.fstat(handle.fileno())
            signature = lambda item: (item.st_dev, item.st_ino, item.st_mode, item.st_uid, item.st_size, item.st_mtime_ns, item.st_ctime_ns)
            if len(raw) > MAX_JSON or signature(before) != signature(info) or signature(after) != signature(before):
                raise CutoverError("generation_changed")
        hashes[name] = hashlib.sha256(raw).hexdigest()
    return _digest(hashes)


def process_capability():
    # Captured when the HTTP process starts, never inferred from a newly copied
    # toolkit while a previous generation of Python is still serving requests.
    return {"protocol": PROTOCOL, "implementation_id": implementation_identity(),
            "boot_id": uuid.uuid4().hex, "process_id": os.getpid()}


def _local_capability(state):
    from provisioning import managed_readiness as readiness
    port, token = readiness._audit_config(path(state))
    connection = None
    try:
        nonce = uuid.uuid4().hex
        connection = readiness._Connection(port, time.monotonic() + 5)
        connection.send(("GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1:" + str(port)
            + "\r\nAuthorization: Bearer " + token + "\r\nX-Red-Magic-Probe: " + nonce
            + "\r\nConnection: close\r\nAccept: application/json\r\n\r\n").encode("ascii"))
        code, headers = connection.headers()
        length = headers.get("content-length", "")
        if (code != 200 or "transfer-encoding" in headers or not re.fullmatch(r"[0-9]{1,6}", length)
                or int(length) > MAX_RESPONSE or headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json"):
            raise CutoverError("source_upgrade_required")
        document = json_object(connection.receive(int(length)))
        readiness._audit_identity(document, nonce, path(state), {})
        capability = document["result"].get("cutover_capability")
        if (not isinstance(capability, dict) or set(capability) != {"protocol", "implementation_id", "boot_id", "process_id"}
                or capability["protocol"] != PROTOCOL or not isinstance(capability["implementation_id"], str)
                or not HEX.fullmatch(capability["implementation_id"]) or type(capability["process_id"]) is not int
                or capability["process_id"] <= 0):
            raise CutoverError("source_upgrade_required")
        _generation(capability["boot_id"])
        return capability
    except (SetupError, OSError, ValueError, KeyError, TypeError):
        raise CutoverError("source_upgrade_required") from None
    finally:
        if connection is not None:
            connection.close()


def _source_capability(state):
    from provisioning import managed_services
    try:
        record = managed_services._read(state, "audit")
        if not record or record.get("pending") is not None or not record.get("active"):
            raise CutoverError("source_upgrade_required")
        toolkit = managed_services._toolkit(record["active"]["toolkit_directory"])
        if toolkit != _load(path(state) / "installation.json").get("toolkit_directory"):
            raise CutoverError("source_upgrade_required")
        expected = implementation_identity(toolkit)
        if expected != implementation_identity():
            raise CutoverError("source_upgrade_required")
        capability = _local_capability(state)
        if capability["implementation_id"] != expected:
            raise CutoverError("source_upgrade_required")
        return capability
    except (SetupError, OSError, ValueError, KeyError, TypeError):
        raise CutoverError("source_upgrade_required") from None


def _registered_implementation(config):
    from provisioning import managed_services
    toolkit = managed_services._toolkit(config["toolkit_directory"])
    expected = implementation_identity(toolkit)
    if expected != config.get("implementation_id") or expected != implementation_identity():
        raise CutoverError("generation_changed")


def _ledger_identity(state):
    state = path(state)
    return _digest({"state": str(state), "uid": os.geteuid(),
        "owner": hashlib.sha256(read_private(state / "data/owner.json", maximum=8192)).hexdigest(),
        "key": hashlib.sha256(read_private(state / "data/encryption.key", maximum=128)).hexdigest()})


def _state_identity(state):
    state = path(state)
    config = _load(state / "installation.json")
    if (config.get("kind") != "red-magic-audit-installation-v1" or config.get("state_dir") != str(state)
            or type(config.get("port")) is not int or not 1024 <= config["port"] <= 65535):
        raise CutoverError("invalid_configuration")
    owner = read_private(state / "data/owner.json", maximum=8192)
    key = read_private(state / "data/encryption.key", maximum=128)
    return _digest({"state": str(state), "owner": hashlib.sha256(owner).hexdigest(),
                    "key": hashlib.sha256(key).hexdigest(), "uid": os.geteuid(),
                    "origin": config.get("public_origin"), "port": config["port"]})


def _secret(filename):
    raw = read_private(path(filename), maximum=4096)
    try:
        value = raw.decode("utf-8").rstrip("\r\n")
    except UnicodeError:
        raise CutoverError("invalid_configuration") from None
    if not 16 <= len(value) <= 1024 or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise CutoverError("invalid_configuration")
    return value


def _fence(state):
    value = _load(_folder(state) / "fence.json", missing=True)
    if value is None:
        return None
    if (set(value) != {"schema", "kind", "operation_id", "side", "generation", "start_allowed", "admission_allowed"}
            or type(value["schema"]) is not int or value["schema"] != 1 or value["kind"] != FORMAT or value["side"] not in {"source", "target"}
            or type(value["start_allowed"]) is not bool or type(value["admission_allowed"]) is not bool):
        raise CutoverError("generation_changed")
    _identifier(value["operation_id"])
    _generation(value["generation"])
    return value


@contextlib.contextmanager
def _gate(state, *, exclusive=False, legacy=True):
    """An unregistered installation is a read-only no-op; no directory creation."""
    if state is None:
        yield
        return
    primary = _folder(state) / "admission.lock"
    filename = primary
    if read_private(primary, missing=True, maximum=128) is None:
        if _fence(state) is not None:
            raise CutoverError("generation_changed")
        # Existing setup already owns this private lock. Reusing it read-only
        # bridges requests that began before the first migration registration;
        # configure holds it exclusively while publishing the new gate.
        previous = path(state) / "setup-lock/.installer.lock"
        if legacy and read_private(previous, missing=True, maximum=128) is not None:
            filename = previous
        else:
            yield
            return
    import fcntl
    fd = os.open(path(filename), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        before = filename.stat()
        info = os.fstat(fd)
        if (before.st_dev, before.st_ino) != (info.st_dev, info.st_ino):
            raise CutoverError("generation_changed")
        deadline = time.monotonic() + GATE_TIMEOUT
        while True:
            try:
                fcntl.flock(fd, (fcntl.LOCK_EX if exclusive else fcntl.LOCK_SH) | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise CutoverError("busy") from None
                time.sleep(.02)
        if filename != primary and read_private(primary, missing=True, maximum=128) is not None:
            with _gate(state, exclusive=exclusive, legacy=False):
                yield
        else:
            yield
    finally:
        os.close(fd)


@contextlib.contextmanager
def admission_guard(state, *, drain=False):
    with _gate(state):
        fence = _fence(state) if state is not None else None
        if fence and not fence["admission_allowed"] and not (drain and fence["side"] == "source"):
            raise CutoverError("fenced")
        yield


@contextlib.contextmanager
def setup_guard(state, operation_id=None):
    # The caller already holds setup-lock exclusively. Do not re-acquire that
    # legacy lock; a registered installation still takes the shared new gate.
    with _gate(state, legacy=False):
        fence = _fence(state)
        if operation_id is None:
            if fence and not fence["admission_allowed"]:
                raise CutoverError("fenced")
        elif (not fence or fence["side"] != "target" or fence["operation_id"] != _identifier(operation_id)
                or not fence["start_allowed"] or fence["admission_allowed"]):
            raise CutoverError("generation_changed")
        yield


def assert_start_allowed(state):
    value = _fence(state)
    if value and not value["start_allowed"]:
        raise CutoverError("start_fenced")


def assert_admission_allowed(state):
    with admission_guard(state):
        pass


def _set_fence(state, operation_id, side, generation, *, start=False, admit=False):
    folder = _folder(state, True)
    if read_private(folder / "admission.lock", missing=True, maximum=128) is None:
        write_private(folder / "admission.lock", b"red-magic-cutover-admission-v1\n")
    with _gate(state, exclusive=True):
        old = _fence(state)
        if old and old["operation_id"] != operation_id and not old["admission_allowed"]:
            raise CutoverError("busy")
        write_json(folder / "fence.json", {"schema": 1, "kind": FORMAT, "operation_id": _identifier(operation_id),
            "side": side, "generation": _generation(generation), "start_allowed": start, "admission_allowed": admit})


def _dial(value):
    from provisioning.remote_workspace import _host
    if not isinstance(value, str) or len(value) > 300:
        raise CutoverError("invalid_configuration")
    match = re.fullmatch(r"(?:\[([^\]]+)\]|([^:\s]+)):(\d{1,5})", value)
    if not match or not 1 <= int(match[3]) <= 65535:
        raise CutoverError("invalid_configuration")
    _host(match[1] or match[2])
    return value


def _origin(value):
    from provisioning.audit_cli import normalize_origin
    if not isinstance(value, str) or normalize_origin(value) != value or not value.startswith("https://"):
        raise CutoverError("invalid_configuration")
    return value


def _ssh_profile(value):
    from provisioning import remote_workspace as ssh
    fields = {"host", "user", "port", "identity_file", "known_hosts_file", "endpoint_id", "generation"}
    if not isinstance(value, dict) or set(value) != fields:
        raise CutoverError("invalid_configuration")
    result = dict(value)
    result.update(host=ssh._host(value["host"]), user=ssh._user(value["user"]), port=ssh._port(value["port"]),
                  identity_file=ssh._identity(value["identity_file"]))
    if not result["identity_file"]:
        raise CutoverError("invalid_configuration")
    result["known_hosts_file"] = str(path(value["known_hosts_file"]))
    if not read_private(path(result["known_hosts_file"]), maximum=MAX_JSON).strip():
        raise CutoverError("invalid_configuration")
    _generation(value["endpoint_id"])
    _generation(value["generation"])
    return result


def _ingress_profile(value):
    fields = {"kind", "socket_path", "handler_path", "source_dial", "target_dial", "exclusive_handler"}
    if not isinstance(value, dict) or set(value) != fields or value.get("kind") != "caddy-unix-v1" or value["exclusive_handler"] is not True:
        raise CutoverError("invalid_configuration")
    if not re.fullmatch(r"/config/apps/http/servers/[A-Za-z0-9_-]{1,64}/routes/\d{1,4}/handle/\d{1,4}", value["handler_path"]):
        raise CutoverError("invalid_configuration")
    result = {**value, "socket_path": str(path(value["socket_path"])),
              "source_dial": _dial(value["source_dial"]), "target_dial": _dial(value["target_dial"])}
    if result["source_dial"] == result["target_dial"]:
        raise CutoverError("invalid_configuration")
    return result


def configure(state_dir, config_file):
    state = path(state_dir)
    config = _load(config_file)
    if set(config) != {"schema", "target", "ingress", "passphrase_file", "drain_timeout_seconds"} or type(config["schema"]) is not int or config["schema"] != 1:
        raise CutoverError("invalid_configuration")
    timeout = config["drain_timeout_seconds"]
    if type(timeout) is not int or not 1 <= timeout <= 900:
        raise CutoverError("invalid_configuration")
    identity = _state_identity(state)
    installation = _load(state / "installation.json")
    _origin(installation.get("public_origin"))
    target = _ssh_profile(config["target"])
    ingress = _ingress_profile(config["ingress"])
    secret_path = path(config["passphrase_file"])
    _secret(secret_path)
    from provisioning import managed_services
    legacy_lock = state / "setup-lock/.installer.lock"
    if managed_services.status(state, "audit").get("active") is True:
        _source_capability(state)
        if not legacy_lock.exists():
            raise CutoverError("invalid_configuration")
    folder = _folder(state, True)
    with lock(state / "setup-lock"), lock(state / "operator-lock"), lock(folder):
        if _state_identity(state) != identity:
            raise CutoverError("generation_changed")
        old = _load(folder / "current.json", missing=True)
        if old and _job(state, old["operation_id"])["status"] not in TERMINAL:
            raise CutoverError("busy")
        if _fence(state) and not _fence(state)["start_allowed"]:
            raise CutoverError("busy")
        record = {"schema": 1, "kind": FORMAT, "generation": uuid.uuid4().hex, "source_id": identity,
                  "public_origin": installation["public_origin"], "target": target, "ingress": ingress,
                  "passphrase_file": str(secret_path), "passphrase_digest": hashlib.sha256(_secret(secret_path).encode()).hexdigest(),
                  "known_hosts_digest": hashlib.sha256(read_private(path(target["known_hosts_file"]), maximum=MAX_JSON)).hexdigest(),
                  "identity_file_stat": _identity_signature(target["identity_file"]), "drain_timeout_seconds": timeout}
        write_json(folder / "configuration.json", record)
        if read_private(folder / "admission.lock", missing=True, maximum=128) is None:
            write_private(folder / "admission.lock", b"red-magic-cutover-admission-v1\n")
    return {"schema": 1, "kind": FORMAT, "status": "configured", "source_id": identity,
            "generation": record["generation"], "scope": "audit_center_only", "target_environment_verified": False}


def _identity_signature(filename):
    from provisioning.remote_workspace import _identity
    _identity(filename)
    info = path(filename).stat()
    return [info.st_dev, info.st_ino, info.st_uid, info.st_mode, info.st_size, info.st_mtime_ns, info.st_ctime_ns]


def _config(state):
    value = _load(_folder(state) / "configuration.json", missing=True)
    if value is None:
        raise CutoverError("not_registered")
    if value.get("schema") != 1 or value.get("kind") != FORMAT or _state_identity(state) != value.get("source_id"):
        raise CutoverError("generation_changed")
    _generation(value.get("generation"))
    _ssh_profile(value["target"])
    _ingress_profile(value["ingress"])
    if (hashlib.sha256(read_private(path(value["target"]["known_hosts_file"]), maximum=MAX_JSON)).hexdigest() != value["known_hosts_digest"]
            or _identity_signature(value["target"]["identity_file"]) != value["identity_file_stat"]
            or hashlib.sha256(_secret(value["passphrase_file"]).encode()).hexdigest() != value["passphrase_digest"]):
        raise CutoverError("generation_changed")
    return value


def _job(state, operation_id):
    value = _load(_folder(state) / "operations" / (_identifier(operation_id) + ".json"))
    if value.get("schema") != 1 or value.get("kind") != FORMAT or value.get("operation_id") != operation_id:
        raise CutoverError("invalid_operation")
    return value


def _save(state, job, **changes):
    job.update(changes, updated_at=time.time())
    write_json(private_dir(_folder(state) / "operations") / (job["operation_id"] + ".json"), job)


def _public(job):
    return {key: job[key] for key in ("schema", "kind", "operation_id", "status", "stage", "reason", "generation",
        "scope", "source_fenced", "source_stopped", "destination_restored", "destination_ready", "ingress_switched",
        "public_identity_verified", "target_committed", "customers_require_reregistration", "drain", "created_at", "updated_at") if key in job} | {
        "automatic_request_replay": False, "live_desk_migrated": False, "production_acceptance": "target_environment_required"}


def status(state_dir, operation_id=None):
    state = path(state_dir)
    if operation_id is None:
        value = _load(_folder(state) / "current.json", missing=True)
        if value is None:
            return {"schema": 1, "kind": FORMAT, "status": "not_started", "source_id": _state_identity(state), "scope": "audit_center_only"}
        operation_id = value["operation_id"]
    return _public(_job(state, operation_id))


class _UnixHTTP(http.client.HTTPConnection):
    def __init__(self, socket_path):
        super().__init__("localhost", timeout=12)
        self.socket_path = socket_path

    def connect(self):
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self.socket_path)
        self.sock = sock


def _caddy_request(profile, method, body=None, etag=None):
    filename = path(profile["socket_path"])
    try:
        parent, info = filename.parent.stat(), filename.lstat()
        if (not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077
                or parent.st_uid != os.geteuid() or parent.st_mode & 0o077):
            raise CutoverError("invalid_configuration")
    except OSError:
        raise CutoverError("target_required") from None
    headers = {"Accept": "application/json", "Connection": "close"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    if etag is not None:
        if not isinstance(etag, str) or len(etag) > 1024 or any(ord(ch) < 32 for ch in etag):
            raise CutoverError("ingress_conflict")
        headers["If-Match"] = etag
    connection = _UnixHTTP(str(filename))
    try:
        connection.request(method, profile["handler_path"], body=None if body is None else _canonical(body), headers=headers)
        response = connection.getresponse()
        raw = response.read(MAX_JSON + 1)
        if len(raw) > MAX_JSON or response.status == 412:
            raise CutoverError("ingress_conflict")
        if response.status != 200:
            raise CutoverError("unknown" if method != "GET" else "target_required")
        return (json_object(raw) if method == "GET" else None), response.getheader("ETag")
    except (OSError, http.client.HTTPException, ValueError):
        raise CutoverError("unknown") from None
    finally:
        connection.close()


def _ingress_read(profile):
    node, etag = _caddy_request(profile, "GET")
    if (node.get("handler") != "reverse_proxy" or node.get("dynamic_upstreams") is not None
            or not isinstance(node.get("upstreams"), list) or len(node["upstreams"]) != 1
            or set(node["upstreams"][0]) != {"dial"} or not isinstance(etag, str)
            or not etag.startswith('"' + profile["handler_path"] + " ") or not etag.endswith('"')):
        raise CutoverError("invalid_configuration")
    transport = node.get("transport", {})
    tls = transport.get("tls", {}) if isinstance(transport, dict) else None
    if not isinstance(tls, dict) or tls.get("insecure_skip_verify") is True:
        raise CutoverError("invalid_configuration")
    # A remote plaintext upstream would expose complete conversations. Only
    # loopback (an already configured local secure tunnel) or verified TLS is
    # accepted; this workflow never installs a permissive TLS transport.
    import ipaddress
    target_host = profile["target_dial"].rsplit(":", 1)[0].strip("[]")
    try:
        loopback = ipaddress.ip_address(target_host).is_loopback
    except ValueError:
        loopback = False
    if not loopback and (not isinstance(transport, dict) or "tls" not in transport or transport.get("protocol") != "http"):
        raise CutoverError("invalid_configuration")
    _dial(node["upstreams"][0]["dial"])
    return node, etag


def _ingress_cas(profile, expected, etag, replacement):
    current, current_etag = _ingress_read(profile)
    if current != expected or current_etag != etag:
        raise CutoverError("ingress_conflict")
    _caddy_request(profile, "PATCH", replacement, etag)
    after, new_etag = _ingress_read(profile)
    if after != replacement:
        raise CutoverError("ingress_conflict")
    return new_etag


def _ssh_command(profile):
    from provisioning import remote_workspace as ssh
    return [ssh._executable("ssh"), "-F", "/dev/null", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
            "-o", "IdentitiesOnly=yes", "-o", "IdentityAgent=none", "-o", "ForwardAgent=no", "-o", "ForwardX11=no",
            "-o", "ClearAllForwardings=yes", "-o", "PermitLocalCommand=no", "-o", "EscapeChar=none",
            "-o", "ControlMaster=no", "-o", "ControlPath=none", "-o", "UpdateHostKeys=no",
            "-o", "GlobalKnownHostsFile=/dev/null", "-o", "UserKnownHostsFile=" + ssh._ssh_config_path(profile["known_hosts_file"]),
            "-o", "ConnectTimeout=12", "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3",
            "-p", str(profile["port"]), "-l", profile["user"], "-i", profile["identity_file"],
            profile["host"], "exec " + REMOTE_HELPER]


def _rpc(config, operation_id, action, archive=None, *, expected_archive=None):
    request = {"schema": 1, "protocol": PROTOCOL, "action": action, "endpoint_id": config["target"]["endpoint_id"],
               "generation": config["target"]["generation"], "source_id": config["source_id"], "operation_id": _identifier(operation_id)}
    if archive is not None:
        from provisioning.audit_recovery import _hash_file, _signature
        metadata, signature = _hash_file(archive)
        if expected_archive is not None and metadata != expected_archive:
            raise CutoverError("archive_invalid")
        request["archive"] = metadata
    # A private stream combines the bounded envelope with encrypted bytes.
    # No shell arguments, process environment or remote path carry the secret.
    with tempfile.TemporaryFile() as source:
        os.fchmod(source.fileno(), 0o600)
        source.write(_canonical(request) + b"\n")
        if archive is not None:
            fd = os.open(path(archive), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            digest, copied = hashlib.sha256(), 0
            with os.fdopen(fd, "rb") as incoming:
                if _signature(os.fstat(incoming.fileno())) != signature:
                    raise CutoverError("archive_invalid")
                while data := incoming.read(1024 * 1024):
                    copied += len(data)
                    if copied > metadata["size"]:
                        raise CutoverError("archive_invalid")
                    digest.update(data)
                    source.write(data)
                if (_signature(os.fstat(incoming.fileno())) != signature or copied != metadata["size"]
                        or digest.hexdigest() != metadata["sha256"]):
                    raise CutoverError("archive_invalid")
        source.seek(0)
        process = None
        try:
            import pwd
            env = {"PATH": os.defpath, "HOME": pwd.getpwuid(os.geteuid()).pw_dir, "LANG": "C.UTF-8"}
            process = subprocess.Popen(_ssh_command(config["target"]), stdin=source, stdout=subprocess.PIPE,
                                       stderr=subprocess.DEVNULL, env=env, start_new_session=True)
            deadline, raw = time.monotonic() + 600, bytearray()
            with selectors.DefaultSelector() as selector:
                selector.register(process.stdout, selectors.EVENT_READ)
                while True:
                    if time.monotonic() >= deadline:
                        raise CutoverError("unknown")
                    events = selector.select(min(1, deadline - time.monotonic()))
                    if events:
                        block = os.read(process.stdout.fileno(), 8192)
                        if not block:
                            break
                        raw.extend(block)
                        if len(raw) > MAX_RESPONSE:
                            raise CutoverError("unknown")
                if process.wait(timeout=max(.1, deadline - time.monotonic())) != 0:
                    raise CutoverError("unknown")
            reply = json_object(bytes(raw))
        except (OSError, ValueError, subprocess.SubprocessError):
            raise CutoverError("unknown") from None
        finally:
            if process is not None:
                if process.poll() is None:
                    process.kill()
                    process.wait()
                process.stdout.close()
    if (reply.get("schema") != 1 or reply.get("protocol") != PROTOCOL or reply.get("endpoint_id") != request["endpoint_id"]
            or reply.get("generation") != request["generation"] or reply.get("operation_id") != operation_id
            or reply.get("source_id") != config["source_id"]):
        raise CutoverError("generation_changed")
    return reply


def _service_stopped(state, *, uninstalled=False):
    from provisioning import managed_services
    value = managed_services.status(state, "audit")
    if uninstalled and value.get("status") == "not_installed":
        with lock(path(state) / "service-lock"):
            return value
    if (value.get("runtime_verified") is not True or value.get("active") is not False or value.get("process_id") != 0
            or value.get("enabled") is not False or value.get("status") != "disabled"):
        raise CutoverError("service_unverified")
    with lock(path(state) / "service-lock"):
        pass
    return value


def _drain(state):
    from provisioning.message_audit import AuditStore, TASK_RISK_KINDS
    with AuditStore(path(state) / "data") as store, store._guard:
        db = store._db
        db.execute("BEGIN")
        try:
            result = {"pending_events": db.execute("SELECT COUNT(*) FROM events WHERE status IN ('recorded','executing','unknown')").fetchone()[0],
                "unfinished_runs": db.execute("SELECT COUNT(*) FROM transcript_runs WHERE status!='complete' OR ended!=1").fetchone()[0],
                "unfinished_groups": db.execute("SELECT COUNT(*) FROM transcript_groups WHERE complete!=1").fetchone()[0],
                "missing_transcripts": db.execute("SELECT COUNT(*) FROM events e WHERE e.started_at IS NOT NULL AND e.kind IN (" + ",".join("?" for _ in TASK_RISK_KINDS) + ") AND NOT EXISTS (SELECT 1 FROM transcript_runs r WHERE r.customer_id=e.customer_id AND r.parent_event_id=COALESCE((SELECT a.root_event_id FROM transcript_admissions a WHERE a.customer_id=e.customer_id AND a.event_id=e.event_id),e.event_id) AND r.status='complete' AND r.ended=1)", TASK_RISK_KINDS).fetchone()[0]}
        finally:
            db.rollback()
    return {**result, "drained": not any(result.values()), "scope": "central_received_and_admitted_work"}


def preview(state_dir):
    from provisioning import managed_services, managed_proxy
    state = path(state_dir)
    config = _config(state)
    node, _ = _ingress_read(config["ingress"])
    if node["upstreams"][0]["dial"] != config["ingress"]["source_dial"]:
        raise CutoverError("ingress_conflict")
    service = managed_services.status(state, "audit")
    capability = _source_capability(state)
    proxy = managed_proxy.check(state, "audit")
    return {"schema": 1, "kind": FORMAT, "status": "ready" if service.get("runtime_verified") is True and service.get("active") is True
            and service.get("enabled") is True and proxy.get("public_proxy_verified") is True else "target_environment_required",
            "scope": "audit_center_only", "source_id": config["source_id"], "generation": config["generation"],
            "source_service_verified": service.get("runtime_verified") is True, "source_public_identity_verified": proxy.get("public_proxy_verified") is True,
            "preview_id": _preview_id(config, node, _, capability), "source_cutover_protocol_verified": True,
            "drain": _drain(state), "customers_require_reregistration": True, "live_desk_migrated": False,
            "target_environment_verified": False, "mutation_performed": False}


def _preview_id(config, node, etag, capability):
    return _digest({"config": config, "handler": node, "etag": etag, "source_capability": capability})


def _remote_step(state, config, job, action, *, archive=None):
    expected = {"reserve": {"reserved"}, "import": {"restored"}, "activate": {"ready"}, "public-check": {"public_verified"},
                "commit": {"committed"}, "deactivate": {"deactivated"}}
    if job.get("pending_remote"):
        if job["pending_remote"] != action:
            raise CutoverError("unknown")
        reply = _rpc(config, job["operation_id"], "status")
    else:
        _save(state, job, pending_remote=action, status="running", reason=None)
        reply = (_rpc(config, job["operation_id"], action, archive, expected_archive=job["archive"])
                 if archive is not None else _rpc(config, job["operation_id"], action))
    if reply.get("phase") not in expected[action]:
        reason = reply.get("reason")
        safe_reasons = {"readiness_failed", "archive_invalid", "generation_changed", "invalid_configuration", "source_upgrade_required"}
        raise CutoverError("committed" if reply.get("phase") == "committed" else reason if reason in safe_reasons else "unknown")
    _save(state, job, pending_remote=None, target_phase=reply["phase"])
    return reply


def apply(state_dir, *, confirm=False, expected_preview=None):
    from provisioning import managed_services, managed_proxy
    if confirm is not True or not isinstance(expected_preview, str) or not HEX.fullmatch(expected_preview):
        raise CutoverError("invalid_configuration")
    state = path(state_dir)
    config = _config(state)
    with lock(_folder(state)):
        current = _load(_folder(state) / "current.json", missing=True)
        if current and _job(state, current["operation_id"])["status"] not in TERMINAL:
            raise CutoverError("busy")
        assert_start_allowed(state)
        service = managed_services.status(state, "audit")
        if (service.get("runtime_verified") is not True or service.get("active") is not True
                or service.get("enabled") is not True or service.get("status") != "running"):
            raise CutoverError("service_unverified")
        if managed_proxy.check(state, "audit").get("public_proxy_verified") is not True:
            raise CutoverError("readiness_failed")
        capability = _source_capability(state)
        node, etag = _ingress_read(config["ingress"])
        if node["upstreams"][0]["dial"] != config["ingress"]["source_dial"]:
            raise CutoverError("ingress_conflict")
        if _preview_id(config, node, etag, capability) != expected_preview:
            raise CutoverError("generation_changed")
        operation_id = "cutover-" + uuid.uuid4().hex
        target_node = {**copy.deepcopy(node), "@id": "red-magic-" + operation_id,
                       "upstreams": [{"dial": config["ingress"]["target_dial"]}]}
        job = {"schema": 1, "kind": FORMAT, "operation_id": operation_id, "generation": config["generation"],
            "config_digest": _digest(config), "source_id": config["source_id"], "scope": "audit_center_only", "source_capability": capability,
            "status": "running", "stage": "reserve", "created_at": time.time(), "updated_at": time.time(),
            "source_fenced": False, "source_stopped": False, "destination_restored": False, "destination_ready": False,
            "ingress_switched": False, "public_identity_verified": False, "target_committed": False,
            "customers_require_reregistration": True, "pending_remote": None,
            "ingress_before": node, "ingress_before_etag": etag, "ingress_after": target_node,
            "toolkit_directory": _load(state / "installation.json")["toolkit_directory"]}
        _save(state, job)
        write_json(_folder(state) / "current.json", {"schema": 1, "operation_id": operation_id})
        return _advance(state, config, job)


def resume(state_dir, operation_id):
    state = path(state_dir)
    with lock(_folder(state)):
        config, job = _config(state), _job(state, operation_id)
        _bound(config, job)
        if job["status"] in TERMINAL:
            return _public(job)
        if job.get("rollback_started"):
            return _rollback(state, config, job)
        return _advance(state, config, job)


def _bound(config, job):
    if job.get("generation") != config["generation"] or job.get("config_digest") != _digest(config) or job.get("source_id") != config["source_id"]:
        raise CutoverError("generation_changed")


def _advance(state, config, job):
    from provisioning import managed_services, migration_bundle
    try:
        _bound(config, job)
        if job["stage"] == "reserve":
            _remote_step(state, config, job, "reserve")
            _save(state, job, stage="drain", drain_started_at=time.time())
        if job["stage"] == "drain":
            if _source_capability(state) != job["source_capability"]:
                raise CutoverError("source_upgrade_required")
            _set_fence(state, job["operation_id"], "source", job["generation"])
            _save(state, job, source_fenced=True)
            counts = _drain(state)
            _save(state, job, drain=counts)
            if not counts["drained"]:
                elapsed = time.time() - job["drain_started_at"]
                _save(state, job, status="needs_attention" if elapsed >= config["drain_timeout_seconds"] else "pending",
                      reason="drain_timeout" if elapsed >= config["drain_timeout_seconds"] else "drain_pending")
                return _public(job)
            _save(state, job, stage="stop", status="running", reason=None)
        if job["stage"] == "stop":
            # Disable is idempotent only after observation of the same source.
            current = managed_services.status(state, "audit")
            if current.get("active") is True or current.get("enabled") is True:
                if _source_capability(state) != job["source_capability"]:
                    raise CutoverError("source_upgrade_required")
                if job.get("stop_intent"):
                    raise CutoverError("unknown")
                _save(state, job, stop_intent=True)
                managed_services.disable(state, "audit", _guard=lambda: _bound(_config(state), job))
            _service_stopped(state)
            if not _drain(state)["drained"]:
                raise CutoverError("drain_pending")
            _save(state, job, source_stopped=True, stage="export")
        archive = _folder(state) / (job["operation_id"] + ".rmm")
        if job["stage"] == "export":
            _service_stopped(state)
            if not _drain(state)["drained"]:
                raise CutoverError("drain_pending")
            if job.get("export_intent"):
                if not archive.exists():
                    raise CutoverError("unknown")
            else:
                _save(state, job, export_intent=True)
                migration_bundle.create_bundle(archive, _secret(config["passphrase_file"]), audit_state_dir=state, purpose="migration")
            verified = migration_bundle.inspect_bundle(archive, _secret(config["passphrase_file"]))
            _save(state, job, archive=verified["archive"], stage="import")
        if job["stage"] == "import":
            _service_stopped(state)
            _remote_step(state, config, job, "import", archive=archive)
            _save(state, job, destination_restored=True, stage="activate")
        if job["stage"] == "activate":
            _service_stopped(state)
            _remote_step(state, config, job, "activate")
            _save(state, job, destination_ready=True, stage="switch")
        if job["stage"] == "switch":
            _service_stopped(state)
            if job.get("switch_intent"):
                node, etag = _ingress_read(config["ingress"])
                if node != job["ingress_after"]:
                    raise CutoverError("unknown")
            else:
                _save(state, job, switch_intent=True)
                etag = _ingress_cas(config["ingress"], job["ingress_before"], job["ingress_before_etag"], job["ingress_after"])
            _save(state, job, ingress_switched=True, ingress_after_etag=etag, stage="public-check")
        if job["stage"] == "public-check":
            _service_stopped(state)
            _remote_step(state, config, job, "public-check")
            _save(state, job, public_identity_verified=True, stage="commit")
        if job["stage"] == "commit":
            _service_stopped(state)
            node, etag = _ingress_read(config["ingress"])
            if node != job["ingress_after"] or etag != job["ingress_after_etag"]:
                raise CutoverError("ingress_conflict")
            _remote_step(state, config, job, "commit")
            _save(state, job, target_committed=True, status="completed", stage="completed", reason=None)
        return _public(job)
    except (SetupError, OSError, ValueError, sqlite3.Error) as error:
        _save(state, job, status="needs_attention", reason=getattr(error, "reason", "unknown"))
        return _public(job)


def rollback(state_dir, operation_id, *, confirm=False):
    if confirm is not True:
        raise CutoverError("invalid_configuration")
    state = path(state_dir)
    with lock(_folder(state)):
        config, job = _config(state), _job(state, operation_id)
        _bound(config, job)
        if job["status"] == "rolled_back":
            return _public(job)
        if job["target_committed"] or job["status"] == "completed":
            raise CutoverError("committed")
        _save(state, job, rollback_started=True, status="running", reason=None)
        return _rollback(state, config, job)


def _rollback(state, config, job):
    from provisioning import managed_services, managed_readiness, managed_proxy
    try:
        _bound(config, job)
        # Query the original transaction first, even when an earlier response
        # was lost. A committed destination cannot be stopped for stale restore.
        remote = _rpc(config, job["operation_id"], "status")
        if remote.get("phase") == "committed":
            _save(state, job, target_committed=True, rollback_started=False)
            raise CutoverError("committed")
        if not job.get("target_deactivated"):
            if job.get("rollback_deactivate_intent"):
                if remote.get("phase") != "deactivated":
                    raise CutoverError("unknown")
            else:
                _save(state, job, rollback_deactivate_intent=True)
                remote = _rpc(config, job["operation_id"], "deactivate")
                if remote.get("phase") != "deactivated":
                    raise CutoverError("unknown")
            _save(state, job, target_deactivated=True, pending_remote=None)
        node, etag = _ingress_read(config["ingress"])
        if node == job["ingress_after"]:
            if job.get("rollback_switch_intent"):
                raise CutoverError("unknown")
            expected_etag = job.get("ingress_after_etag", etag)
            _save(state, job, rollback_switch_intent=True)
            _ingress_cas(config["ingress"], job["ingress_after"], expected_etag, job["ingress_before"])
        elif node != job["ingress_before"]:
            raise CutoverError("ingress_conflict")
        _save(state, job, ingress_switched=False, ingress_restored=True)
        # Destination is verified disabled and the entry points to the source.
        _set_fence(state, job["operation_id"], "source", job["generation"], start=True, admit=True)
        current = managed_services.status(state, "audit")
        if not (current.get("runtime_verified") is True and current.get("active") is True and current.get("enabled") is True):
            if job.get("rollback_start_intent"):
                raise CutoverError("unknown")
            _save(state, job, rollback_start_intent=True)
            managed_services.install(state, job["toolkit_directory"], "audit")
        if (managed_readiness.check(state, "audit").get("application_ready_verified") is not True
                or managed_proxy.check(state, "audit").get("public_proxy_verified") is not True):
            raise CutoverError("readiness_failed")
        _save(state, job, source_fenced=False, source_stopped=False, status="rolled_back", stage="rolled_back", reason=None)
    except (SetupError, OSError, ValueError) as error:
        _save(state, job, status="needs_attention", reason=getattr(error, "reason", "unknown"))
    return _public(job)


def prepare_target(state_dir, config_file, installer):
    from provisioning import managed_services
    import pwd
    state = path(state_dir)
    # An endpoint registration is not an audit installation. Never create
    # control records inside an existing service or existing ledger.
    if any((state / name).exists() for name in ("installation.json", "data", "services", "admin.connection.json")):
        raise CutoverError("invalid_configuration")
    value = _load(config_file)
    fields = {"schema", "allowed_source_id", "restore_parent", "audit_port", "public_origin", "passphrase_file"}
    if (set(value) != fields or type(value["schema"]) is not int or value["schema"] != 1 or not isinstance(value["allowed_source_id"], str)
            or not HEX.fullmatch(value["allowed_source_id"]) or type(value["audit_port"]) is not int
            or not 1024 <= value["audit_port"] <= 65535):
        raise CutoverError("invalid_configuration")
    _origin(value["public_origin"])
    parent = path(value["restore_parent"])
    if parent == state or (parent / "installation.json").exists() or (parent / "data/audit.sqlite3").exists():
        raise CutoverError("invalid_configuration")
    normalized = {**value, "restore_parent": str(parent), "passphrase_file": str(path(value["passphrase_file"]))}
    _secret(normalized["passphrase_file"])
    helper_root = private_dir(Path(pwd.getpwuid(os.geteuid()).pw_dir) / ".config/red-magic/migration-target")
    helper = helper_root / "Red-Magic-Migration.command"
    # The helper is per account, so this lock also excludes competing endpoint
    # registrations in different folders. A pending record may be resumed only
    # for the exact same source/configuration and exact same fixed helper.
    with lock(helper_root):
        folder = _folder(state)
        old = _load(folder / "target.json", missing=True)
        existing_helper = read_private(helper, missing=True, maximum=32768)
        if old is None and existing_helper is not None:
            raise CutoverError("busy")
        if old is not None:
            if any(old.get(key) != normalized[key] for key in fields):
                raise CutoverError("generation_changed")
            record = old
        else:
            toolkit = managed_services._toolkit(installer.persist_source("client"))
            managed_services._program(sys.executable)
            record = {**normalized, "kind": FORMAT, "endpoint_id": uuid.uuid4().hex, "generation": uuid.uuid4().hex,
                      "passphrase_digest": hashlib.sha256(_secret(normalized["passphrase_file"]).encode()).hexdigest(),
                      "toolkit_directory": toolkit, "python": str(Path(sys.executable).absolute()), "registration_state": "pending",
                      "implementation_id": implementation_identity(toolkit)}
        command = [record["python"], "-E", "-s", str(Path(record["toolkit_directory"]) / "oneclick.py"),
                   "migration-cutover", "--action", "target-rpc", "--state-dir", str(state), "--no-prompt"]
        helper_bytes = ("#!/bin/sh\nset -eu\numask 077\nexec " + shlex.join(command) + "\n").encode()
        if existing_helper is not None and existing_helper != helper_bytes:
            raise CutoverError("generation_changed")
        private_dir(parent)
        private_dir(state)
        folder = _folder(state, True)
        with lock(folder):
            if old is None:
                write_json(folder / "target.json", record)
            if existing_helper is None:
                write_private(helper, helper_bytes)
            helper.chmod(0o700)
            if record.get("registration_state") != "ready":
                record["registration_state"] = "ready"
                write_json(folder / "target.json", record)
    return target_status(state)


def _target_config(state):
    value = _load(_folder(state) / "target.json")
    if value.get("schema") != 1 or value.get("kind") != FORMAT or value.get("registration_state") != "ready":
        raise CutoverError("invalid_configuration")
    _generation(value.get("endpoint_id"))
    _generation(value.get("generation"))
    _registered_implementation(value)
    if hashlib.sha256(_secret(value["passphrase_file"]).encode()).hexdigest() != value["passphrase_digest"]:
        raise CutoverError("generation_changed")
    return value


def target_status(state_dir):
    state = path(state_dir)
    config = _target_config(state)
    value = _load(_folder(state) / "target-operation.json", missing=True)
    active = [job for job in _target_jobs(state).values() if job["phase"] != "deactivated"]
    if len(active) > 1:
        raise CutoverError("busy")
    if active:
        value = active[0]
    return {"schema": 1, "kind": FORMAT, "status": "registered" if value is None else value["phase"],
            "endpoint_id": config["endpoint_id"], "generation": config["generation"],
            "allowed_source_id": config["allowed_source_id"], "operation_id": None if value is None else value["operation_id"],
            "scope": "audit_center_only", "target_environment_verified": False}


def _target_jobs(state):
    folder = _folder(state) / "target-operations"
    if not folder.exists():
        return {}
    files = list(folder.iterdir())
    if len(files) > 1024:
        raise CutoverError("busy")
    result = {}
    for filename in files:
        if filename.suffix != ".json" or not OP.fullmatch(filename.stem):
            raise CutoverError("invalid_operation")
        job = _load(filename)
        if job.get("schema") != 1 or job.get("kind") != FORMAT or job.get("operation_id") != filename.stem:
            raise CutoverError("invalid_operation")
        result[job["operation_id"]] = job
    return result


def _target_save(state, job, *, _make_current=False, **changes):
    job.update(changes, updated_at=time.time())
    folder = private_dir(_folder(state) / "target-operations")
    write_json(folder / (_identifier(job["operation_id"]) + ".json"), job)
    current = _load(_folder(state) / "target-operation.json", missing=True)
    if _make_current or current is None or current.get("operation_id") == job["operation_id"]:
        write_json(_folder(state) / "target-operation.json", job)


def _owned_target_fence(config, job, audit):
    fence = _fence(audit)
    if (not fence or fence["operation_id"] != job["operation_id"] or fence["side"] != "target"
            or fence["generation"] != config["generation"]):
        raise CutoverError("generation_changed")
    return fence


def _observe_activation(state, config, job, audit):
    from provisioning import managed_services, managed_readiness, managed_proxy
    if job["phase"] == "activating":
        fence = _owned_target_fence(config, job, audit)
        if fence["admission_allowed"] or not fence["start_allowed"] or _ledger_identity(audit) != job.get("restored_ledger_identity"):
            raise CutoverError("generation_changed")
        installed = _load(audit / "installation.json")
        service = managed_services.status(audit, "audit")
        if (installed.get("status") != "prepared" or installed.get("port") != config["audit_port"]
                or installed.get("public_origin") != config["public_origin"] or service.get("status") != "running"
                or service.get("runtime_verified") is not True or service.get("active") is not True or service.get("enabled") is not True
                or managed_readiness.check(audit, "audit").get("application_ready_verified") is not True):
            return
        try:
            capability = _source_capability(audit)
        except SetupError:
            return
        if capability["implementation_id"] != config["implementation_id"]:
            raise CutoverError("generation_changed")
        _target_save(state, job, phase="ready", activated_identity=_state_identity(audit), reason=None)
    if job["phase"] == "ready" and job.get("public_check_intent"):
        fence = _owned_target_fence(config, job, audit)
        if fence["admission_allowed"] or _state_identity(audit) != job.get("activated_identity"):
            raise CutoverError("generation_changed")
        if (managed_readiness.check(audit, "audit").get("application_ready_verified") is True
                and managed_proxy.check(audit, "audit").get("public_proxy_verified") is True):
            _target_save(state, job, phase="public_verified", reason=None)


def _observe_commit(state, config, job, audit):
    """Repair only the receipt after a durable admission fence was opened.

    No model, customer mutation, service start or ingress PATCH is replayed.
    If any identity/readiness proof is missing, keep the uncertain phase and
    leave the old source fenced for explicit administrator intervention.
    """
    if job["phase"] != "committing":
        return
    from provisioning import managed_readiness, managed_proxy, managed_services
    fence = _owned_target_fence(config, job, audit)
    if not fence["admission_allowed"] or not fence["start_allowed"]:
        return
    if _state_identity(audit) != job.get("activated_identity"):
        raise CutoverError("generation_changed")
    service = managed_services.status(audit, "audit")
    if (service.get("runtime_verified") is not True or service.get("active") is not True or service.get("enabled") is not True
            or managed_readiness.check(audit, "audit").get("application_ready_verified") is not True
            or managed_proxy.check(audit, "audit").get("public_proxy_verified") is not True):
        return
    if _source_capability(audit)["implementation_id"] != config["implementation_id"]:
        raise CutoverError("generation_changed")
    _target_save(state, job, phase="committed", reason=None)


def _target_reply(config, operation_id, job):
    return {"schema": 1, "protocol": PROTOCOL, "endpoint_id": config["endpoint_id"], "generation": config["generation"],
            "source_id": config["allowed_source_id"], "operation_id": operation_id,
            "phase": "absent" if job is None else job["phase"], "reason": None if job is None else job.get("reason")}


def _target_activate(config, audit):
    from provisioning import audit_cli, audit_runtime, managed_services, managed_readiness
    from types import SimpleNamespace
    class FixedInstaller:
        def persist_source(self, role):
            if role != "client":
                raise CutoverError("invalid_configuration")
            return managed_services._toolkit(config["toolkit_directory"])
    with contextlib.redirect_stdout(io.StringIO()):
        audit_runtime.ensure_runtime(audit, no_prompt=True)
        audit_cli.setup(SimpleNamespace(state_dir=str(audit), port=config["audit_port"], public_origin=config["public_origin"]),
                        FixedInstaller(), _cutover_operation=_fence(audit)["operation_id"])
    managed_services.install(audit, config["toolkit_directory"], "audit")
    if (managed_readiness.check(audit, "audit").get("application_ready_verified") is not True
            or _source_capability(audit)["implementation_id"] != config["implementation_id"]):
        raise CutoverError("readiness_failed")


def _receive_archive(stream, archive, expected):
    from provisioning.audit_recovery import MAX_TOTAL
    if (not isinstance(expected, dict) or set(expected) != {"size", "sha256"} or type(expected["size"]) is not int
            or not 0 < expected["size"] <= MAX_TOTAL + 16 * 1024 * 1024 or not isinstance(expected["sha256"], str)
            or not HEX.fullmatch(expected["sha256"])):
        raise CutoverError("archive_invalid")
    candidate = archive.with_name(archive.name + ".partial")
    fd = os.open(path(candidate), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    digest, remaining = hashlib.sha256(), expected["size"]
    try:
        with os.fdopen(fd, "wb") as output:
            while remaining:
                data = stream.read(min(1024 * 1024, remaining))
                if not data:
                    raise CutoverError("archive_invalid")
                digest.update(data)
                output.write(data)
                remaining -= len(data)
            if stream.read(1) or digest.hexdigest() != expected["sha256"]:
                raise CutoverError("archive_invalid")
            output.flush()
            os.fsync(output.fileno())
        os.link(candidate, archive)
        candidate.unlink()
        fd_dir = os.open(archive.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd_dir)
        finally:
            os.close(fd_dir)
    except (OSError, ValueError):
        raise CutoverError("archive_invalid") from None


def target_rpc(state_dir, stream):
    """One bounded JSON line, then exactly the declared ciphertext bytes.

    This is an SSH fixed-helper stdin protocol, never an HTTP listener or a
    generic command runner. Persist intent before side effects; interrupted
    mutations stay uncertain and are observed or explicitly deactivated.
    """
    from provisioning import migration_bundle, managed_services, managed_proxy, managed_readiness
    state = path(state_dir)
    line = stream.readline(MAX_RESPONSE + 1)
    if len(line) > MAX_RESPONSE or not line.endswith(b"\n"):
        raise CutoverError("invalid_configuration")
    request = json_object(line)
    fields = {"schema", "protocol", "action", "endpoint_id", "generation", "source_id", "operation_id"}
    action = request.get("action")
    if set(request) != fields | ({"archive"} if action == "import" else set()) or type(request.get("schema")) is not int or request.get("schema") != 1 or request.get("protocol") != PROTOCOL:
        raise CutoverError("invalid_configuration")
    operation_id = _identifier(request["operation_id"])
    if not isinstance(action, str) or action not in {"status", "reserve", "import", "activate", "public-check", "commit", "deactivate"}:
        raise CutoverError("invalid_configuration")
    if action != "import" and stream.read(1):
        raise CutoverError("invalid_configuration")
    with lock(_folder(state)):
        config = _target_config(state)
        if (request["endpoint_id"] != config["endpoint_id"] or request["generation"] != config["generation"]
                or request["source_id"] != config["allowed_source_id"]):
            raise CutoverError("generation_changed")
        jobs = _target_jobs(state)
        job = jobs.get(operation_id)
        if job and (job.get("generation") != config["generation"] or job.get("source_id") != config["allowed_source_id"]
                    or job.get("config_digest") != _digest(config)):
            raise CutoverError("generation_changed")
        destination = path(config["restore_parent"]) / operation_id
        audit = destination / "audit"
        archive = _folder(state) / (operation_id + ".rmm")
        if action == "status":
            if job is not None:
                _observe_activation(state, config, job, audit)
                _observe_commit(state, config, job, audit)
            return _target_reply(config, operation_id, job)
        if action in {"reserve", "deactivate"} and job is None:
            if action == "reserve" and any(old["phase"] != "deactivated" for old in jobs.values()):
                raise CutoverError("busy")
            # A cancellation tombstone fences a reserve request that may arrive
            # late after the source lost its SSH connection; it cannot activate.
            job = {"schema": 1, "kind": FORMAT, "operation_id": operation_id, "generation": config["generation"],
                   "source_id": config["allowed_source_id"], "phase": "reserved" if action == "reserve" else "deactivated",
                   "config_digest": _digest(config), "created_at": time.time()}
            _target_save(state, job, _make_current=action == "reserve")
        if job is None or job.get("config_digest") != _digest(config):
            raise CutoverError("generation_changed")
        try:
            if action == "reserve":
                if job["phase"] != "reserved":
                    raise CutoverError("unknown")
            elif action == "import":
                if job["phase"] != "reserved":
                    raise CutoverError("unknown")
                _target_save(state, job, phase="importing", archive=request["archive"])
                _receive_archive(stream, archive, request["archive"])
                result = migration_bundle.restore_bundle(archive, destination, _secret(config["passphrase_file"]), expected_archive=request["archive"])
                if result.get("status") != "restored_stopped":
                    raise CutoverError("archive_invalid")
                _set_fence(audit, operation_id, "target", config["generation"], start=True)
                _target_save(state, job, phase="restored", restored_identity=_state_identity(audit),
                             restored_ledger_identity=_ledger_identity(audit))
            elif action == "activate":
                if job["phase"] != "restored" or _state_identity(audit) != job["restored_identity"]:
                    raise CutoverError("unknown")
                _target_save(state, job, phase="activating")
                _target_activate(config, audit)
                _target_save(state, job, phase="ready", activated_identity=_state_identity(audit))
            elif action == "public-check":
                if job["phase"] != "ready" or _state_identity(audit) != job["activated_identity"]:
                    raise CutoverError("unknown")
                _target_save(state, job, public_check_intent=True)
                if managed_proxy.check(audit, "audit").get("public_proxy_verified") is not True:
                    raise CutoverError("readiness_failed")
                _target_save(state, job, phase="public_verified")
            elif action == "commit":
                if job["phase"] != "public_verified" or _state_identity(audit) != job["activated_identity"]:
                    raise CutoverError("unknown")
                if (managed_readiness.check(audit, "audit").get("application_ready_verified") is not True
                        or managed_proxy.check(audit, "audit").get("public_proxy_verified") is not True
                        or _source_capability(audit)["implementation_id"] != config["implementation_id"]):
                    raise CutoverError("readiness_failed")
                _target_save(state, job, phase="committing")
                _set_fence(audit, operation_id, "target", config["generation"], start=True, admit=True)
                _target_save(state, job, phase="committed")
            elif action == "deactivate":
                if job["phase"] == "committed":
                    raise CutoverError("committed")
                if job["phase"] == "committing" and _owned_target_fence(config, job, audit)["admission_allowed"]:
                    raise CutoverError("committed")
                _target_save(state, job, phase="deactivating")
                if audit.exists():
                    if job.get("restored_ledger_identity") and _ledger_identity(audit) != job["restored_ledger_identity"]:
                        raise CutoverError("generation_changed")
                    _set_fence(audit, operation_id, "target", config["generation"])
                    value = managed_services.status(audit, "audit")
                    if value.get("status") != "not_installed":
                        managed_services.disable(audit, "audit")
                    _service_stopped(audit, uninstalled=True)
                _target_save(state, job, phase="deactivated")
            else:
                raise CutoverError("invalid_configuration")
        except (SetupError, OSError, ValueError) as error:
            # Do not erase the in-flight phase: a lost commit cannot later be
            # treated as a harmless failure and roll the source back.
            _target_save(state, job, reason=getattr(error, "reason", "unknown"))
        return _target_reply(config, operation_id, job)
