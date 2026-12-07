"""Explicit S3-compatible encrypted backups with durable retry and verification.

No destination or credential is supplied by default. Configuration and status
are offline. Only complete encrypted migration artifacts are sent. Uploads use
SigV4 and conditional content-addressed keys; a verified server checksum or an
exact GET readback is required before success. Remote deletion is not supported.

Primary protocol references:
https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObject.html
https://docs.aws.amazon.com/AmazonS3/latest/API/API_HeadObject.html
https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_sigv-create-signed-request.html
"""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
import hmac
import http.client
import io
import ipaddress
import os
from pathlib import Path
import re
import socket
import ssl
import tempfile
import threading
import time
from urllib.parse import quote, urlsplit
import uuid

from provisioning import migration_bundle
from provisioning.common import SetupError, json_object, lock, path, private_dir, read_private, write_json


INPUT_KIND = "red-magic-offsite-backup-config"
CONFIG_KIND = "red-magic-offsite-backup-policy-v1"
JOB_KIND = "red-magic-offsite-backup-job-v1"
MAX_JOBS = 512
MAX_RESPONSE = 64 * 1024
MAX_LOCAL_BYTES = 4 * 1024 * 1024 * 1024
TRANSFER_TIMEOUT = 180
CHUNK = 64 * 1024
HEX = re.compile(r"[a-f0-9]{64}\Z")
GEN = re.compile(r"[a-f0-9]{32}\Z")
JOB_STATES = frozenset({"creating", "retry_snapshot", "pending", "uploading", "retry", "uploaded", "archived", "paused"})
MESSAGES = {
    "configuration_invalid": "异地备份配置无效；需要明确的 S3 目标与私有凭据。",
    "configuration_changed": "异地备份配置已改变或停用，本次传输停止，原密文保留。",
    "credentials_unavailable": "异地备份凭据或加密口令不可用，未发送数据。",
    "capacity_exceeded": "异地备份达到本地容量或登记数量上限，未删除待传副本。",
    "snapshot_failed": "本次加密快照未完成，保留原资料，稍后重试。",
    "archive_invalid": "待传加密文件改变或校验失败，未发送。",
    "transport_failed": "异地备份连接未完成，密文保留并等待重试。",
    "remote_unverified": "远端没有返回可核验的完整对象，未标记备份成功。",
    "remote_conflict": "远端同名对象与本地摘要不符，未覆盖远端或删除本地。",
    "state_invalid": "异地备份状态损坏或权限不正确，未自动重置。",
    "publication_uncertain": "目标密文文件已经写出，但持久保存尚未确认。请保留原文件并按原摘要核验，勿重复覆盖；原备份配置未重置。",
    "cancelled": "异地备份已停止，已生成的密文和操作编号保留。",
}


class OffsiteError(SetupError):
    def __init__(self, reason):
        self.reason = reason if reason in MESSAGES else "state_invalid"
        super().__init__(MESSAGES[self.reason])


def _canonical(value):
    from provisioning.audit_recovery import _canonical as encode
    return encode(value)


def _endpoint(value):
    if (not isinstance(value, str) or not 1 <= len(value) <= 2048
            or not value.isascii() or any(ord(c) < 33 or ord(c) > 126 for c in value)):
        raise OffsiteError("configuration_invalid")
    try:
        url = urlsplit(value)
        if (url.username or url.password or not url.hostname or url.path not in {"", "/"}
                or url.query or url.fragment):
            raise ValueError()
        host = url.hostname.lower()
        port = url.port
        if url.scheme == "http" and host in {"127.0.0.1", "::1"}:
            if port is None or not 1024 <= port <= 65535:
                raise ValueError()
            scope = "loopback"
        elif url.scheme == "https" and port in (None, 443):
            if len(host) > 253 or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in host.split(".")):
                raise ValueError()
            try:
                if not ipaddress.ip_address(host).is_global:
                    raise ValueError()
            except ValueError as error:
                if re.fullmatch(r"[0-9.]+", host):
                    raise error
            scope = "public_https"
        else:
            raise ValueError()
        host_text = "[" + host + "]" if ":" in host else host
        return url.scheme + "://" + host_text + ((":" + str(port)) if port and port != 443 else ""), scope
    except (ValueError, UnicodeError):
        raise OffsiteError("configuration_invalid") from None


def _text(value, maximum, *, empty=False):
    if (not isinstance(value, str) or not (0 if empty else 1) <= len(value) <= maximum
            or not value.isascii() or any(ord(c) < 33 or ord(c) > 126 for c in value)):
        raise OffsiteError("configuration_invalid")
    return value


def _sources(value):
    value = {} if value is None else value
    if not isinstance(value, dict) or set(value) - {"projects", "desk_state_dir"}:
        raise OffsiteError("configuration_invalid")
    selected = migration_bundle._selected(value.get("projects", []))
    desk = value.get("desk_state_dir")
    if desk is not None:
        desk = str(migration_bundle._directory(desk))
    return {"projects": [{"name": row["name"], "path": str(row["path"])} for row in selected], "desk_state_dir": desk}


def _input(value):
    required = {"schema", "kind", "provider", "endpoint", "region", "bucket", "prefix",
                "access_key_id", "secret_access_key", "backup_passphrase"}
    optional = {"session_token", "interval_seconds", "retain_local", "enabled", "sources"}
    if (not isinstance(value, dict) or not required <= set(value) or set(value) - required - optional
            or type(value.get("schema")) is not int or value["schema"] != 1 or value.get("kind") != INPUT_KIND
            or value.get("provider") != "s3"):
        raise OffsiteError("configuration_invalid")
    endpoint, scope = _endpoint(value["endpoint"])
    region = _text(value["region"], 64)
    bucket = _text(value["bucket"], 63)
    prefix = _text(value["prefix"], 256)
    if (not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", region)
            or not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]", bucket)
            or ".." in bucket or not re.fullmatch(r"[A-Za-z0-9_-]+(?:/[A-Za-z0-9_-]+)*", prefix)):
        raise OffsiteError("configuration_invalid")
    interval, retain, enabled = value.get("interval_seconds", 86400), value.get("retain_local", 7), value.get("enabled", True)
    if (type(interval) is not int or not 900 <= interval <= 604800
            or type(retain) is not int or not 1 <= retain <= 30 or type(enabled) is not bool):
        raise OffsiteError("configuration_invalid")
    from provisioning.audit_recovery import _password
    _password(value["backup_passphrase"])
    secret = {"access_key_id": _text(value["access_key_id"], 128),
              "secret_access_key": _text(value["secret_access_key"], 512),
              "session_token": _text(value.get("session_token", ""), 4096, empty=True),
              "backup_passphrase": value["backup_passphrase"]}
    placeholders = {"REPLACE_WITH_ACCESS_KEY_ID", "REPLACE_WITH_SECRET_ACCESS_KEY",
                    "REPLACE_WITH_A_LONG_UNIQUE_BACKUP_PASSPHRASE"}
    if any(item in placeholders for item in secret.values()):
        raise OffsiteError("configuration_invalid")
    config = {"endpoint": endpoint, "target_scope": scope, "provider": "s3", "region": region,
              "bucket": bucket, "prefix": prefix, "interval_seconds": interval, "retain_local": retain,
              "enabled": enabled, "sources": _sources(value.get("sources"))}
    return config, secret


def _folder(state):
    return path(state) / "offsite-backup"


def _load(state):
    folder = _folder(state)
    if not folder.exists():
        return None
    migration_bundle._directory(folder)
    raw = read_private(folder / "config.json", missing=True, maximum=128 * 1024)
    if raw is None:
        if any(row.name not in {"config-lock", "worker-lock"} for row in folder.iterdir()):
            raise OffsiteError("state_invalid")
        return None
    value = json_object(raw)
    fields = {"schema", "kind", "state_dir", "generation", "credentials_sha256", "endpoint", "target_scope",
              "provider", "region", "bucket", "prefix", "interval_seconds", "retain_local", "enabled", "sources"}
    if (set(value) != fields or type(value.get("schema")) is not int or value["schema"] != 1
            or value.get("kind") != CONFIG_KIND or value.get("state_dir") != str(path(state))
            or not isinstance(value.get("generation"), str) or not GEN.fullmatch(value["generation"])
            or not isinstance(value.get("credentials_sha256"), str) or not HEX.fullmatch(value["credentials_sha256"])):
        raise OffsiteError("state_invalid")
    # Validate saved nonsecret configuration without accessing credential bytes.
    template = {key: value[key] for key in ("endpoint", "provider", "region", "bucket", "prefix", "interval_seconds", "retain_local", "enabled", "sources")}
    template.update(schema=1, kind=INPUT_KIND, access_key_id="placeholder", secret_access_key="placeholder",
                    backup_passphrase="placeholder only never used")
    checked, _ = _input(template)
    if any(checked[key] != value[key] for key in checked):
        raise OffsiteError("state_invalid")
    return value


def _credentials(state, config):
    try:
        raw = read_private(_folder(state) / ("credentials-" + config["generation"] + ".json"), maximum=16384)
        if hashlib.sha256(raw).hexdigest() != config["credentials_sha256"]:
            raise OffsiteError("credentials_unavailable")
        secret = json_object(raw)
        if set(secret) != {"access_key_id", "secret_access_key", "session_token", "backup_passphrase"}:
            raise OffsiteError("credentials_unavailable")
        template = {key: config[key] for key in ("endpoint", "provider", "region", "bucket", "prefix", "interval_seconds", "retain_local", "enabled", "sources")}
        template.update(schema=1, kind=INPUT_KIND, **secret)
        _input(template)
        return secret
    except (OSError, ValueError, SetupError):
        raise OffsiteError("credentials_unavailable") from None


def configure(state_dir, private_json_file):
    return configure_value(state_dir, json_object(read_private(private_json_file, maximum=16384)))


def configure_value(state_dir, value):
    try:
        state = migration_bundle._directory(state_dir)
        config, secret = _input(value)
        if any(path(row["path"]).is_relative_to(state) or state.is_relative_to(path(row["path"]))
               for row in config["sources"]["projects"]):
            raise OffsiteError("configuration_invalid")
        # A configured center must already exist; this never initializes one.
        if not (state / "installation.json").is_file():
            raise OffsiteError("configuration_invalid")
        folder = private_dir(_folder(state))
        with lock(folder / "config-lock"):
            current = _load(state)
            if current and all(current[key] == config[key] for key in config) and _credentials(state, current) == secret:
                return status(state)
            if len(list(folder.glob("credentials-*.json"))) >= 64:
                raise OffsiteError("capacity_exceeded")
            generation = uuid.uuid4().hex
            from provisioning.common import write_private
            raw = _canonical(secret)
            write_private(folder / ("credentials-" + generation + ".json"), raw)
            value = {"schema": 1, "kind": CONFIG_KIND, "state_dir": str(state), "generation": generation,
                     "credentials_sha256": hashlib.sha256(raw).hexdigest(), **config}
            write_json(folder / "config.json", value)
        return status(state)
    except OffsiteError:
        raise
    except (OSError, ValueError, TypeError, SetupError):
        raise OffsiteError("configuration_invalid") from None


def disable(state_dir):
    config = _load(state_dir)
    if config is None:
        return status(state_dir)
    with lock(_folder(state_dir) / "config-lock"):
        config = _load(state_dir)
        if config is not None:
            config["enabled"] = False
            write_json(_folder(state_dir) / "config.json", config)
    return status(state_dir)


def _jobs(state):
    folder = _folder(state) / "jobs"
    if not folder.exists():
        return []
    migration_bundle._directory(folder)
    rows = list(folder.iterdir())
    if len(rows) > MAX_JOBS:
        raise OffsiteError("capacity_exceeded")
    result = []
    for file in rows:
        if not re.fullmatch(r"[a-f0-9]{32}\.json", file.name):
            raise OffsiteError("state_invalid")
        value = json_object(read_private(file, maximum=128 * 1024))
        if (value.get("schema") != 1 or value.get("kind") != JOB_KIND or value.get("job_id") != file.stem
                or not isinstance(value.get("generation"), str) or not GEN.fullmatch(value["generation"])
                or value.get("status") not in JOB_STATES
                or any(type(value.get(k)) is not int or value[k] < 0 for k in ("created_at", "updated_at", "attempts", "next_attempt_at"))
                or value.get("archive_name") != file.stem + ".rmm"
                or value.get("archive") is not None and (
                    not isinstance(value["archive"], dict) or set(value["archive"]) != {"size", "sha256"}
                    or type(value["archive"].get("size")) is not int or not 0 < value["archive"]["size"] <= migration_bundle.MAX_ENCRYPTED
                    or not isinstance(value["archive"].get("sha256"), str) or not HEX.fullmatch(value["archive"]["sha256"]))):
            raise OffsiteError("state_invalid")
        result.append(value)
    return sorted(result, key=lambda row: (row["created_at"], row["job_id"]))


def _save(state, job):
    job["updated_at"] = int(time.time())
    write_json(_folder(state) / "jobs" / (job["job_id"] + ".json"), job)


def status(state_dir):
    """Read-only, credential-free status. No directory creation or DNS."""
    base = {"schema": 1, "kind": "red-magic-offsite-backup-status-v1", "configured": False, "enabled": False,
            "status": "not_configured", "network_probed": False, "remote_deleted": False, "model_called": False}
    try:
        config = _load(state_dir)
        if config is None:
            return base
        rows = _jobs(state_dir)
        public = [{key: row.get(key) for key in ("job_id", "generation", "created_at", "updated_at", "status", "attempts",
                   "next_attempt_at", "archive", "error", "verification", "remote_version_id")} for row in rows[-32:]]
        current = [row for row in rows if row["generation"] == config["generation"]]
        next_due = max((row["created_at"] for row in current), default=0) + config["interval_seconds"] if current else 0
        return {**base, "configured": True, "enabled": config["enabled"],
                "status": "enabled" if config["enabled"] else "disabled", "generation": config["generation"],
                "destination": {key: config[key] for key in ("provider", "endpoint", "target_scope", "region", "bucket", "prefix")},
                "interval_seconds": config["interval_seconds"], "retain_local": config["retain_local"],
                "next_snapshot_due_at": next_due, "job_count": len(rows), "jobs": public,
                "pending_jobs": sum(row["status"] not in {"uploaded", "archived"} for row in current),
                "previous_generation_jobs": sum(row["generation"] != config["generation"] for row in rows),
                "central_received_only": True, "workspace_history_requires_stopped_empty_queues": True,
                "remote_deletion_supported": False}
    except (OSError, ValueError, TypeError, SetupError):
        return {**base, "status": "attention", "reason": "state_invalid"}


_UNSIGNED_HOP_BY_HOP = frozenset({"connection", "keep-alive", "proxy-connection", "te", "trailer", "transfer-encoding", "upgrade"})


def _sign(method, target, headers, payload_hash, secret, region, *, now=None):
    now = now or dt.datetime.now(dt.timezone.utc)
    timestamp = now.strftime("%Y%m%dT%H%M%SZ"); date = timestamp[:8]
    values = {name.lower(): value for name, value in headers.items()}
    values["x-amz-content-sha256"] = payload_hash
    values["x-amz-date"] = timestamp
    if secret["session_token"]:
        values["x-amz-security-token"] = secret["session_token"]
    # Hop-by-hop headers are rewritten by HTTP intermediaries (Cloudflare R2's edge
    # replaces "Connection: close"), so signing them makes valid requests fail with
    # SignatureDoesNotMatch. They are still sent; everything end-to-end stays signed.
    ordered = sorted(name for name in values if name not in _UNSIGNED_HOP_BY_HOP)
    canonical_headers = "".join(name + ":" + " ".join(values[name].strip().split()) + "\n" for name in ordered)
    signed_headers = ";".join(ordered)
    canonical = "\n".join((method, target, "", canonical_headers, signed_headers, payload_hash))
    scope = date + "/" + region + "/s3/aws4_request"
    string_to_sign = "AWS4-HMAC-SHA256\n" + timestamp + "\n" + scope + "\n" + hashlib.sha256(canonical.encode()).hexdigest()
    def digest(key, value):
        return hmac.new(key, value.encode(), hashlib.sha256).digest()
    key = digest(digest(digest(digest(("AWS4" + secret["secret_access_key"]).encode(), date), region), "s3"), "aws4_request")
    signature = hmac.new(key, string_to_sign.encode(), hashlib.sha256).hexdigest()
    values["authorization"] = "AWS4-HMAC-SHA256 Credential=" + secret["access_key_id"] + "/" + scope + ", SignedHeaders=" + signed_headers + ", Signature=" + signature
    return values


def _remaining(deadline, stop, is_current):
    if stop is not None and stop.is_set():
        raise OffsiteError("cancelled")
    if is_current is not None and not is_current():
        raise OffsiteError("configuration_changed")
    left = deadline - time.monotonic()
    if left <= 0:
        raise OffsiteError("transport_failed")
    return min(15, left)


class _Reader(io.RawIOBase):
    def __init__(self, connection, deadline, stop, is_current, maximum):
        super().__init__()
        self.connection, self.deadline, self.stop, self.is_current = connection, deadline, stop, is_current
        self.total, self.maximum = 0, maximum

    def readable(self):
        return True

    def readinto(self, buffer):
        self.connection.settimeout(_remaining(self.deadline, self.stop, self.is_current))
        count = self.connection.recv_into(buffer)
        self.total += count
        if self.total > self.maximum + 32768:
            raise OffsiteError("remote_unverified")
        return count


class _Socket:
    def __init__(self, connection, deadline, stop, is_current, maximum):
        self.args = (connection, deadline, stop, is_current, maximum)

    def makefile(self, mode):
        if mode != "rb":
            raise OffsiteError("remote_unverified")
        return io.BufferedReader(_Reader(*self.args))


def _request(config, secret, method, object_key, *, archive=None, expected=None, stop=None, is_current=None, sink=None):
    endpoint, _ = _endpoint(config["endpoint"]); url = urlsplit(endpoint)
    if method not in {"PUT", "HEAD", "GET"} or not isinstance(object_key, str) or not re.fullmatch(r"[A-Za-z0-9_/-]+\.rmm", object_key):
        raise OffsiteError("configuration_invalid")
    if sink is not None and method != "GET":
        raise OffsiteError("configuration_invalid")
    target = "/" + quote(config["bucket"], safe="") + "/" + quote(object_key, safe="/-_")
    empty = hashlib.sha256(b"").hexdigest()
    headers = {"host": url.netloc, "connection": "close", "user-agent": "Red-Magic-Backup/1"}
    if method == "PUT":
        headers.update({"content-type": "application/octet-stream", "content-length": str(expected["size"]),
                        "if-none-match": "*", "x-amz-checksum-sha256": base64.b64encode(bytes.fromhex(expected["sha256"])).decode(),
                        "x-amz-sdk-checksum-algorithm": "SHA256"})
    elif method == "HEAD":
        headers["x-amz-checksum-mode"] = "ENABLED"
    signed = _sign(method, target, headers, expected["sha256"] if method == "PUT" else empty, secret, config["region"])
    if any(not v.isascii() or any(ord(c) < 32 or ord(c) > 126 for c in v) for v in signed.values()):
        raise OffsiteError("configuration_invalid")
    raw = connection = response = None
    deadline = time.monotonic() + TRANSFER_TIMEOUT
    try:
        if url.scheme == "https":
            from provisioning.audit_notifications import _resolve, NotificationError
            try:
                family, kind, protocol, address = _resolve(url.hostname, deadline, stop)
            except NotificationError:
                raise OffsiteError("transport_failed") from None
        else:
            family = socket.AF_INET6 if url.hostname == "::1" else socket.AF_INET
            kind, protocol = socket.SOCK_STREAM, socket.IPPROTO_TCP
            address = (url.hostname, url.port) + ((0, 0) if family == socket.AF_INET6 else ())
        raw = socket.socket(family, kind, protocol)
        raw.settimeout(_remaining(deadline, stop, is_current)); raw.connect(address)
        connection = raw
        if url.scheme == "https":
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.load_default_certs(ssl.Purpose.SERVER_AUTH)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.set_alpn_protocols(["http/1.1"])
            raw.settimeout(_remaining(deadline, stop, is_current))
            connection = context.wrap_socket(raw, server_hostname=url.hostname); raw = None
        request = (method + " " + target + " HTTP/1.1\r\n" + "".join(k + ": " + v + "\r\n" for k, v in signed.items()) + "\r\n").encode("ascii")
        connection.settimeout(_remaining(deadline, stop, is_current)); connection.sendall(request)
        if method == "PUT":
            metadata, signature = migration_bundle._hash(archive)
            if metadata != expected:
                raise OffsiteError("archive_invalid")
            fd = os.open(archive, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            from provisioning.audit_recovery import _signature
            with os.fdopen(fd, "rb") as source:
                if _signature(os.fstat(source.fileno())) != signature:
                    raise OffsiteError("archive_invalid")
                total, digest = 0, hashlib.sha256()
                while data := source.read(CHUNK):
                    total += len(data)
                    if total > expected["size"]:
                        raise OffsiteError("archive_invalid")
                    digest.update(data)
                    connection.settimeout(_remaining(deadline, stop, is_current)); connection.sendall(data)
                if total != expected["size"] or digest.hexdigest() != expected["sha256"] or _signature(os.fstat(source.fileno())) != signature:
                    raise OffsiteError("archive_invalid")
        maximum = expected["size"] if method == "GET" else MAX_RESPONSE
        response = http.client.HTTPResponse(_Socket(connection, deadline, stop, is_current, maximum), method=method)
        response.begin()
        if sum(len(name) + len(value) + 4 for name, value in response.headers.items()) > 32768:
            raise OffsiteError("remote_unverified")
        if not 200 <= response.status < 300 and response.status != 412:
            raise OffsiteError("transport_failed" if response.status >= 500 or response.status == 429 else "remote_unverified")
        if response.getheader("Content-Encoding", "identity") != "identity":
            raise OffsiteError("remote_unverified")
        lengths = response.headers.get_all("Content-Length", [])
        if len(lengths) > 1 or lengths and (not lengths[0].isdigit() or int(lengths[0]) > migration_bundle.MAX_ENCRYPTED):
            raise OffsiteError("remote_unverified")
        transfer = response.getheader("Transfer-Encoding")
        if transfer is not None or method == "GET" and (not lengths or int(lengths[0]) != expected["size"]):
            raise OffsiteError("remote_unverified")
        digest, size = hashlib.sha256(), 0
        if method != "HEAD":
            while True:
                data = response.read1(min(CHUNK, maximum + 1 - size))
                if not data:
                    break
                size += len(data)
                if size > maximum:
                    raise OffsiteError("remote_unverified")
                digest.update(data)
                if sink is not None:
                    sink.write(data)
            if lengths and size != int(lengths[0]):
                raise OffsiteError("remote_unverified")
        returned = {}
        for key in ("content-length", "x-amz-checksum-sha256", "x-amz-version-id"):
            values = response.headers.get_all(key, [])
            if len(values) > 1 or values and (len(values[0]) > 1024 or any(ord(c) < 32 or ord(c) > 126 for c in values[0])):
                raise OffsiteError("remote_unverified")
            returned[key] = values[0] if values else None
        return {"status": response.status, "headers": returned, "size": size, "sha256": digest.hexdigest()}
    except OffsiteError:
        raise
    except (OSError, ValueError, UnicodeError, http.client.HTTPException, SetupError):
        raise OffsiteError("transport_failed") from None
    finally:
        if response is not None:
            response.close()
        if connection is not None:
            connection.close()
        if raw is not None and raw is not connection:
            raw.close()


def transfer(config, secret, archive, expected, *, stop=None, is_current=None):
    key = config["prefix"] + "/" + expected["sha256"] + ".rmm"
    put = _request(config, secret, "PUT", key, archive=archive, expected=expected, stop=stop, is_current=is_current)
    if put["status"] not in {200, 201, 204, 412}:
        raise OffsiteError("remote_unverified")
    head = _request(config, secret, "HEAD", key, expected=expected, stop=stop, is_current=is_current)
    if head["status"] != 200 or head["headers"]["content-length"] != str(expected["size"]):
        raise OffsiteError("remote_conflict")
    checksum = head["headers"]["x-amz-checksum-sha256"]
    if checksum is not None:
        if checksum != base64.b64encode(bytes.fromhex(expected["sha256"])).decode():
            raise OffsiteError("remote_conflict")
        verification = "head_sha256"
    else:
        downloaded = _request(config, secret, "GET", key, expected=expected, stop=stop, is_current=is_current)
        if downloaded["status"] != 200 or downloaded["size"] != expected["size"] or downloaded["sha256"] != expected["sha256"]:
            raise OffsiteError("remote_conflict")
        verification = "download_sha256"
    return {"status": "verified", "verification": verification, "object_key": key,
            "remote_version_id": head["headers"]["x-amz-version-id"], "archive": expected,
            "remote_deleted": False, "conditional_put": True}


def _recovery_selection(state, job_id):
    """Recovery reads a previously verified object; it never uploads or replays."""
    if not isinstance(job_id, str) or not GEN.fullmatch(job_id):
        raise OffsiteError("configuration_invalid")
    config = _load(state)
    if config is None:
        raise OffsiteError("configuration_invalid")
    matches = [row for row in _jobs(state) if row["job_id"] == job_id]
    if (len(matches) != 1 or matches[0]["generation"] != config["generation"]
            or matches[0]["status"] not in {"uploaded", "archived"} or not matches[0].get("archive")):
        raise OffsiteError("remote_unverified")
    return config, _credentials(state, config), matches[0]


def _recovery_current(state, config):
    """Disabling the automatic uploader does not disable explicit recovery."""
    current = _load(state)
    return current is not None and all(current.get(key) == value for key, value in config.items() if key != "enabled")


def recover_remote(state_dir, job_id, *, output_file=None, restore_dir=None, stop=None):
    """GET and authenticate an exact remote snapshot, optionally restoring it.

    No local cached artifact is used. A changed/truncated remote object is never
    published. Automatic scheduling may be disabled, but the destination and
    credentials must still match the original job generation.
    """
    state = path(state_dir)
    if output_file is not None and restore_dir is not None:
        raise OffsiteError("configuration_invalid")
    config, secret, job = _recovery_selection(state, job_id)
    expected = job["archive"]
    target = path(output_file if output_file is not None else restore_dir) if output_file is not None or restore_dir is not None else None
    if target is not None:
        migration_bundle._directory(target.parent)
        if target.exists() or target.is_symlink() or target.is_relative_to(state):
            raise OffsiteError("configuration_invalid")
    folder = target.parent if target is not None else _folder(state)
    migration_bundle._space(folder, expected["size"])
    operation_id = uuid.uuid4().hex
    key = config["prefix"] + "/" + expected["sha256"] + ".rmm"
    current = lambda: _recovery_current(state, config)
    with tempfile.TemporaryDirectory(prefix=".red-magic-remote-recovery-", dir=folder) as temporary:
        directory = Path(temporary)
        directory.chmod(0o700)
        archive = directory / "download.rmm"
        fd = os.open(archive, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as sink:
            result = _request(config, secret, "GET", key, expected=expected, stop=stop, is_current=current, sink=sink)
            sink.flush()
            os.fsync(sink.fileno())
        if (result["status"] != 200 or result["size"] != expected["size"]
                or result["sha256"] != expected["sha256"]):
            raise OffsiteError("remote_conflict")
        if not current():
            raise OffsiteError("configuration_changed")
        preview = migration_bundle.inspect_bundle(archive, secret["backup_passphrase"])
        if preview["archive"] != expected:
            raise OffsiteError("archive_invalid")
        report = {"schema": 1, "kind": "red-magic-offsite-recovery-v1",
                  "operation_id": operation_id, "job_id": job_id, "generation": config["generation"],
                  "status": "verified", "archive": expected, "target_scope": config["target_scope"],
                  "remote_get_verified": True, "encrypted_bundle_authenticated": True,
                  "local_cache_used": False, "remote_deleted": False, "model_replayed": False,
                  "service_started": False, "cross_machine_acceptance": False,
                  "content": preview, "verified_at": int(time.time())}
        if restore_dir is not None:
            if not current():
                raise OffsiteError("configuration_changed")
            restored = migration_bundle.restore_bundle(archive, target, secret["backup_passphrase"], expected_archive=expected)
            report.update(status="restored_stopped", restored=restored)
        elif output_file is not None:
            # Publish through an exclusive hard link in the same private parent.
            # The temporary directory is removed only after the link is durable.
            if not current():
                raise OffsiteError("configuration_changed")
            published = False
            try:
                os.link(archive, target, follow_symlinks=False)
                published = True
                migration_bundle._sync_dir(target.parent)
            except FileExistsError:
                raise OffsiteError("configuration_invalid") from None
            except OSError:
                raise OffsiteError("publication_uncertain" if published else "state_invalid") from None
            report.update(status="downloaded", output_file=str(target))
    return report


def _current(state, config):
    try:
        current = _load(state)
        return current is not None and current["enabled"] and current["generation"] == config["generation"] and current["credentials_sha256"] == config["credentials_sha256"]
    except (OSError, ValueError, SetupError):
        return False


def _local_bytes(state):
    folder = _folder(state) / "artifacts"
    if not folder.exists():
        return 0
    migration_bundle._directory(folder)
    total = 0
    for file in folder.iterdir():
        if not re.fullmatch(r"[a-f0-9]{32}\.rmm", file.name):
            raise OffsiteError("state_invalid")
        from provisioning.audit_recovery import _file_info
        total += _file_info(file, migration_bundle.MAX_ENCRYPTED).st_size
    return total


def _prune_verified_local(state, config):
    rows = [row for row in _jobs(state) if row["status"] == "uploaded" and row["generation"] == config["generation"]]
    removed = 0
    # The newest retain_local verified objects stay locally. No pending object,
    # prior-generation object, or remote object is ever removed by this policy.
    for job in rows[:-config["retain_local"]]:
        if job.get("verification") not in {"head_sha256", "download_sha256"}:
            continue
        file = _folder(state) / "artifacts" / job["archive_name"]
        if not file.exists():
            continue
        metadata, _ = migration_bundle._hash(file)
        if metadata != job["archive"]:
            raise OffsiteError("archive_invalid")
        file.unlink(); migration_bundle._sync_dir(file.parent)
        job["status"] = "archived"; _save(state, job); removed += 1
    return removed


def run_due(state_dir, *, force=False, stop=None, transport=None, now=None):
    """One durable snapshot/transfer attempt; startup and refresh are not retries."""
    if type(force) is not bool:
        raise OffsiteError("configuration_invalid")
    timestamp = int(time.time()) if now is None else now
    if type(timestamp) is not int or timestamp < 0:
        raise OffsiteError("configuration_invalid")
    try:
        config = _load(state_dir)
        if config is None or not config["enabled"]:
            return {"status": "disabled", "network_attempted": False}
        state = migration_bundle._directory(state_dir)
        with lock(_folder(state) / "worker-lock"):
            if not _current(state, config):
                return {"status": "disabled", "network_attempted": False}
            secret = _credentials(state, config)
            jobs = _jobs(state)
            current = [row for row in jobs if row["generation"] == config["generation"]]
            pending = [row for row in current if row["status"] not in {"uploaded", "archived"}]
            if pending:
                job = pending[0]
                if not force and job["next_attempt_at"] > timestamp:
                    return {"status": "not_due", "job_id": job["job_id"], "network_attempted": False}
            else:
                if not force and current and timestamp < max(row["created_at"] for row in current) + config["interval_seconds"]:
                    return {"status": "not_due", "network_attempted": False}
                if len(jobs) >= MAX_JOBS or _local_bytes(state) >= MAX_LOCAL_BYTES:
                    raise OffsiteError("capacity_exceeded")
                identifier = uuid.uuid4().hex
                job = {"schema": 1, "kind": JOB_KIND, "job_id": identifier, "generation": config["generation"],
                       "created_at": timestamp, "updated_at": timestamp, "status": "creating", "attempts": 0,
                       "next_attempt_at": timestamp, "archive_name": identifier + ".rmm", "archive": None,
                       "error": None, "verification": None, "remote_version_id": None}
                _save(state, job)
            file = private_dir(_folder(state) / "artifacts") / job["archive_name"]
            job["attempts"] += 1; network_attempted = False
            try:
                if stop is not None and stop.is_set():
                    raise OffsiteError("cancelled")
                if job["archive"] is None:
                    if file.exists():
                        snapshot = migration_bundle.inspect_bundle(file, secret["backup_passphrase"])
                    else:
                        snapshot = migration_bundle.create_bundle(file, secret["backup_passphrase"], audit_state_dir=state,
                            desk_state_dir=config["sources"]["desk_state_dir"], projects=config["sources"]["projects"], purpose="backup")
                    job["archive"] = snapshot["archive"]
                    job["snapshot_scope"] = {key: snapshot[key] for key in ("central", "workspace_history", "projects")}
                    job["status"] = "pending"; _save(state, job)
                metadata, _ = migration_bundle._hash(file)
                if metadata != job["archive"]:
                    raise OffsiteError("archive_invalid")
                if _local_bytes(state) > MAX_LOCAL_BYTES:
                    raise OffsiteError("capacity_exceeded")
                if not _current(state, config):
                    raise OffsiteError("configuration_changed")
                job["status"] = "uploading"; _save(state, job)
                network_attempted = True
                result = (transport or transfer)(config, secret, file, metadata, stop=stop, is_current=lambda: _current(state, config))
                if (not isinstance(result, dict) or result.get("status") != "verified" or result.get("archive") != metadata
                        or result.get("verification") not in {"head_sha256", "download_sha256"}
                        or result.get("conditional_put") is not True or result.get("remote_deleted") is not False):
                    raise OffsiteError("remote_unverified")
                if not _current(state, config):
                    raise OffsiteError("configuration_changed")
                job.update(status="uploaded", error=None, verification=result["verification"],
                           remote_version_id=result.get("remote_version_id"), next_attempt_at=0)
                _save(state, job)
                pruned = _prune_verified_local(state, config)
                return {"status": "uploaded", "job_id": job["job_id"], "archive": metadata,
                        "verification": result["verification"], "network_attempted": True,
                        "local_verified_copies_pruned": pruned, "remote_deleted": False}
            except (OSError, ValueError, TypeError, SetupError) as error:
                reason = error.reason if isinstance(error, OffsiteError) else "snapshot_failed" if job["archive"] is None else "state_invalid"
                job.update(status="paused" if reason in {"cancelled", "configuration_changed"} else "retry_snapshot" if job["archive"] is None else "retry",
                           error=reason, next_attempt_at=timestamp + min(3600, 30 * 2 ** min(job["attempts"] - 1, 7)))
                _save(state, job)
                return {"status": job["status"], "job_id": job["job_id"], "reason": reason,
                        "next_attempt_at": job["next_attempt_at"], "network_attempted": network_attempted,
                        "local_copy_preserved": file.exists(), "remote_deleted": False}
    except OffsiteError:
        raise
    except (OSError, ValueError, TypeError, SetupError):
        raise OffsiteError("state_invalid") from None


class OffsiteWorker:
    def __init__(self, state_dir):
        self.state = path(state_dir)
        self._stop = threading.Event()
        self._thread = None
        self._last = {"status": "not_started", "network_attempted": False}

    def start(self):
        if self._thread is None:
            self._thread = threading.Thread(target=self._run, name="red-magic-offsite-backup", daemon=True)
            self._thread.start()
        return self

    def _run(self):
        while not self._stop.is_set():
            try:
                self._last = run_due(self.state, stop=self._stop)
            except OffsiteError as error:
                self._last = {"status": "attention", "reason": error.reason}
            if self._stop.wait(30):
                break

    def status(self):
        return {"running": self._thread is not None and self._thread.is_alive(), "last_attempt": dict(self._last)}

    def close(self):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=20)
        return {"stopped": self._thread is None or not self._thread.is_alive()}
