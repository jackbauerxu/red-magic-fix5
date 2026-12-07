"""Bounded, credentialed loopback checks for Red Magic managed services.

This verifies a live local control protocol, not a provider account, model
generation, public tunnel, host sandbox, or hardware identity. It never sends
session/account/model operations. Native workspace auth briefly receives local
session metadata; that data is discarded and never included in a result/log.
No environment proxy, redirect, DNS lookup, download, or runtime installation
is involved. Audit uses the dedicated admin health protocol; desk uses the
already-reviewed native protocol 28 without patching the upstream sources.
Network operations share one monotonic deadline (five seconds from the start
by default). File reads are size-bounded but cannot be force-cancelled by a
socket timeout; this is not a hard wall-clock limit for filesystem operations.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import secrets
import socket
import stat
import struct
import time

from provisioning.common import SetupError, json_object, path, read_private


PROTOCOL = 28
MAX_HEADER = 16 * 1024
MAX_BODY = 256 * 1024
MAX_FRAMES = 32
WS_GUID = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
_MESSAGES = {
    "not_prepared": "请先准备这个记录中心或工作区。",
    "configuration_invalid": "安装记录或私有连接文件不完整，未发起检查。",
    "build_incomplete": "工作区构建尚未完成，请先继续准备工作区。",
    "frontend_missing": "工作区浏览器文件缺失，请重新构建后再检查。",
    "connection_failed": "本机服务未连接成功，请先查看后台状态或前台启动记录。",
    "check_timed_out": "本机服务检查超时；未重发模型请求，请检查后台状态。",
    "authentication_failed": "本机服务未接受此安装的凭据，请核对原安装目录和凭据。",
    "service_unavailable": "本机服务暂未就绪，请查看记录中心或工作区状态。",
    "health_protocol_unavailable": "当前服务尚未提供本版健康接口，请更新并重新启动记录中心。",
    "protocol_mismatch": "本机返回的协议或应用身份与此安装不一致。",
    "response_invalid": "本机服务返回无法核验的响应，没有报告就绪。",
    "response_too_large": "本机服务返回超过检查上限的响应，没有报告就绪。",
    "maintenance_degraded": "记录中心可以鉴权，但最近的到期清理尚未确认成功。",
    "ready": "已核验本机服务的鉴权与控制协议；模型和公网连接仍需单独验收。",
}


class ReadinessError(SetupError):
    def __init__(self, reason):
        self.reason = reason if reason in _MESSAGES else "response_invalid"
        super().__init__(_MESSAGES[self.reason])


def installation_id(state_dir):
    return hashlib.sha256(str(path(state_dir)).encode()).hexdigest()


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ReadinessError("check_timed_out")
    return remaining


class _Connection:
    def __init__(self, port, deadline):
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.deadline = deadline
        self.buffer = bytearray()
        try:
            self.socket.settimeout(_remaining(deadline))
            self.socket.connect(("127.0.0.1", port))
        except BaseException:
            self.socket.close()
            raise

    def close(self):
        self.socket.close()

    def send(self, data):
        self.socket.settimeout(_remaining(self.deadline))
        self.socket.sendall(data)

    def receive(self, count):
        while len(self.buffer) < count:
            self.socket.settimeout(_remaining(self.deadline))
            chunk = self.socket.recv(min(65536, count - len(self.buffer)))
            if not chunk:
                raise ReadinessError("response_invalid")
            self.buffer.extend(chunk)
        result = bytes(self.buffer[:count])
        del self.buffer[:count]
        return result

    def headers(self):
        while b"\r\n\r\n" not in self.buffer:
            if len(self.buffer) >= MAX_HEADER:
                raise ReadinessError("response_too_large")
            self.socket.settimeout(_remaining(self.deadline))
            chunk = self.socket.recv(min(4096, MAX_HEADER - len(self.buffer)))
            if not chunk:
                raise ReadinessError("response_invalid")
            self.buffer.extend(chunk)
        raw, rest = bytes(self.buffer).split(b"\r\n\r\n", 1)
        self.buffer = bytearray(rest)
        lines = raw.split(b"\r\n")
        match = re.fullmatch(rb"HTTP/1\.[01] ([0-9]{3})(?: [\x20-\x7e]*)?", lines[0])
        if not match or len(lines) > 101:
            raise ReadinessError("response_invalid")
        headers = {}
        for line in lines[1:]:
            key, separator, value = line.partition(b":")
            if not separator or not re.fullmatch(rb"[A-Za-z0-9!#$%&'*+.^_`|~-]+", key):
                raise ReadinessError("response_invalid")
            if any(byte < 32 and byte != 9 or byte == 127 for byte in value):
                raise ReadinessError("response_invalid")
            key = key.decode("ascii").lower()
            if key in headers:
                raise ReadinessError("response_invalid")
            headers[key] = value.strip().decode("latin-1")
        return int(match.group(1)), headers


def _private_directory(folder):
    try:
        value = folder.stat()
    except FileNotFoundError:
        raise ReadinessError("not_prepared") from None
    if not stat.S_ISDIR(value.st_mode) or value.st_uid != os.geteuid() or value.st_mode & 0o077:
        raise ReadinessError("configuration_invalid")


def _port(value):
    if type(value) is not int or not 1024 <= value <= 65535:
        raise ReadinessError("configuration_invalid")
    return value


def _audit_config(state):
    if not (state / "installation.json").exists():
        raise ReadinessError("not_prepared")
    config = json_object(read_private(state / "installation.json", maximum=65536))
    if (type(config.get("schema")) is not int or config["schema"] != 1
            or config.get("kind") != "red-magic-audit-installation-v1"
            or config.get("state_dir") != str(state) or config.get("status") != "prepared"):
        raise ReadinessError("configuration_invalid")
    credential = json_object(read_private(state / "admin.connection.json", maximum=65536))
    token = credential.get("token")
    if (type(credential.get("schema")) is not int or credential["schema"] != 1
            or credential.get("kind") != "red-magic-audit-admin"
            or not isinstance(token, str) or not re.fullmatch(r"rm_admin_[A-Za-z0-9_-]{43}", token)):
        raise ReadinessError("configuration_invalid")
    return _port(config.get("port")), token


def _desk_config(state):
    folder = path(state / "instance")
    _private_directory(folder)
    config = json_object(read_private(folder / "instance.json", maximum=2 * 1024 * 1024))
    from integrations.cc_desk import COMMIT
    if (type(config.get("schema")) is not int or config["schema"] != 1
            or config.get("format") != "red-magic-desk-instance-v1" or config.get("commit") != COMMIT):
        raise ReadinessError("configuration_invalid")
    if config.get("build_complete") is not True:
        raise ReadinessError("build_incomplete")
    # This is a presence check only, not another costly full source hash walk.
    index = path(folder / "source/apps/server/web/index.html")
    try:
        info = index.stat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o022 or info.st_nlink != 1 or not 0 < info.st_size <= MAX_BODY * 16):
            raise ReadinessError("frontend_missing")
    except FileNotFoundError:
        raise ReadinessError("frontend_missing") from None
    token = read_private(folder / "secrets/workspace.key", maximum=512).decode("ascii").strip()
    if not 24 <= len(token) <= 512 or any(not 33 <= ord(char) <= 126 for char in token):
        raise ReadinessError("configuration_invalid")
    return _port(config.get("port")), token


def _audit(connection, port, token, state, result):
    nonce = secrets.token_hex(16)
    connection.send(("GET /v1/health HTTP/1.1\r\nHost: 127.0.0.1:" + str(port)
        + "\r\nAuthorization: Bearer " + token + "\r\nX-Red-Magic-Probe: " + nonce
        + "\r\nConnection: close\r\nAccept: application/json\r\n\r\n").encode("ascii"))
    code, headers = connection.headers()
    result["local_http_responded"] = True
    if code in {401, 403}:
        raise ReadinessError("authentication_failed")
    if code == 404:
        raise ReadinessError("health_protocol_unavailable")
    if code != 200:
        raise ReadinessError("service_unavailable" if code in {429, 503} else "response_invalid")
    length = headers.get("content-length", "")
    if ("transfer-encoding" in headers or not re.fullmatch(r"0|[1-9][0-9]{0,8}", length)
            or headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json"):
        raise ReadinessError("response_invalid")
    if int(length) > MAX_BODY:
        raise ReadinessError("response_too_large")
    # Keep transport/deadline failures distinct from malformed JSON. A
    # ReadinessError is also a SetupError and must not be rewritten here.
    raw = connection.receive(int(length))
    try:
        document = json_object(raw)
    except SetupError:
        raise ReadinessError("response_invalid") from None
    _audit_identity(document, nonce, state, result)


def _audit_identity(document, nonce, state, result):
    """Validate the same dedicated read-only health receipt on either route."""
    value = document.get("result")
    if isinstance(value, dict) and not isinstance(value.get("status"), str):
        raise ReadinessError("response_invalid")
    if (document.get("ok") is not True or not isinstance(value, dict)
            or type(value.get("schema")) is not int or value["schema"] != 1
            or value.get("service") != "red-magic-audit" or value.get("nonce") != nonce
            or value.get("installation_id") != installation_id(state)
            or value.get("admin_authenticated") is not True or value.get("storage_readable") is not True
            or value.get("status") not in {"ready", "degraded"}
            or type(value.get("retention_ok")) is not bool
            or (value["status"] == "ready") != value["retention_ok"]):
        raise ReadinessError("protocol_mismatch")
    result.update(authenticated=True, protocol_verified=True, installation_identity_verified=True,
                  storage_readable=True, retention_ok=value["retention_ok"])
    if not value["retention_ok"]:
        raise ReadinessError("maintenance_degraded")


def _send_frame(connection, opcode, data=b""):
    mask = secrets.token_bytes(4)
    length = len(data)
    if length > MAX_BODY:
        raise ReadinessError("response_too_large")
    header = bytes([0x80 | opcode])
    if length < 126:
        header += bytes([0x80 | length])
    elif length <= 65535:
        header += b"\xfe" + struct.pack("!H", length)
    else:
        header += b"\xff" + struct.pack("!Q", length)
    connection.send(header + mask + bytes(byte ^ mask[index % 4] for index, byte in enumerate(data)))


def _message(connection):
    payload = bytearray()
    fragmented = False
    for _ in range(MAX_FRAMES):
        first, second = connection.receive(2)
        final, opcode = bool(first & 0x80), first & 0x0f
        if first & 0x70 or second & 0x80:
            raise ReadinessError("response_invalid")
        length = second & 0x7f
        if length == 126:
            length = struct.unpack("!H", connection.receive(2))[0]
            if length < 126:
                raise ReadinessError("response_invalid")
        elif length == 127:
            length = struct.unpack("!Q", connection.receive(8))[0]
            if length < 65536:
                raise ReadinessError("response_invalid")
        if length > MAX_BODY or len(payload) + length > MAX_BODY:
            raise ReadinessError("response_too_large")
        if opcode >= 8:
            if not final or length > 125 or opcode not in {8, 9, 10}:
                raise ReadinessError("response_invalid")
            control = connection.receive(length)
            if opcode == 8:
                raise ReadinessError("authentication_failed")
            if opcode == 9:
                _send_frame(connection, 10, control)
            continue
        if opcode == 1 and not fragmented:
            fragmented = True
        elif opcode != 0 or not fragmented:
            raise ReadinessError("response_invalid")
        payload.extend(connection.receive(length))
        if final:
            try:
                # RFC 6455 text messages are UTF-8. Passing bytes straight to
                # json.loads would also accept UTF-16/32 by autodetection.
                return json_object(bytes(payload).decode("utf-8"))
            except (SetupError, UnicodeError):
                raise ReadinessError("response_invalid") from None
    raise ReadinessError("response_invalid")


def _desk(connection, port, token, result, *, host=None, origin=None):
    # Public diagnostics supply only a separately validated saved HTTPS host.
    # Local readiness retains its existing loopback request and auth sequence.
    if host is None:
        host = "127.0.0.1:" + str(port)
    if (not isinstance(host, str) or any(ord(c) < 33 or ord(c) > 126 for c in host)
            or origin is not None and (not isinstance(origin, str)
                or any(ord(c) < 33 or ord(c) > 126 for c in origin))):
        raise ReadinessError("configuration_invalid")
    nonce = base64.b64encode(secrets.token_bytes(16))
    connection.send(("GET /ws HTTP/1.1\r\nHost: " + host
        + ("\r\nOrigin: " + origin if origin is not None else "")
        + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: "
        + nonce.decode("ascii") + "\r\n\r\n").encode("ascii"))
    code, headers = connection.headers()
    result["local_http_responded"] = True
    if code in {401, 403}:
        raise ReadinessError("authentication_failed")
    if code != 101:
        raise ReadinessError("service_unavailable" if code in {429, 503} else "protocol_mismatch")
    expected = base64.b64encode(hashlib.sha1(nonce + WS_GUID).digest()).decode("ascii")
    accepted = headers.get("sec-websocket-accept", "")
    if not accepted.isascii():
        raise ReadinessError("response_invalid")
    if (headers.get("upgrade", "").lower() != "websocket"
            or "upgrade" not in [item.strip().lower() for item in headers.get("connection", "").split(",")]
            or not hmac.compare_digest(accepted, expected)
            or any(name in headers for name in ("sec-websocket-extensions", "sec-websocket-protocol", "transfer-encoding"))
            or headers.get("content-length") not in {None, "0"}):
        raise ReadinessError("protocol_mismatch")
    frame = {"type": "auth", "protocolVersion": PROTOCOL, "token": token,
             "deviceName": "Red Magic readiness", "tunnel": False}
    _send_frame(connection, 1, json.dumps(frame, separators=(",", ":")).encode("ascii"))
    value = _message(connection)
    if value.get("type") == "connection.error":
        raise ReadinessError("authentication_failed" if value.get("code") == "unauthorized" else "protocol_mismatch")
    if (value.get("type") != "ready" or type(value.get("protocolVersion")) is not int
            or value["protocolVersion"] != PROTOCOL or value.get("adapter") != "claude-code"
            or not isinstance(value.get("connectionId"), str) or not value["connectionId"]
            or len(value["connectionId"]) > 128):
        raise ReadinessError("protocol_mismatch")
    result.update(authenticated=True, protocol_verified=True, native_protocol=PROTOCOL,
                  frontend_index_present=True)
    # No device/session/account/tunnel command is sent. This connection owns no
    # workspace execution seat, so leaving cannot stop another device's runs.
    _send_frame(connection, 1, b'{"type":"leave"}')
    _send_frame(connection, 8, struct.pack("!H", 1000))


def check(state_dir, role, *, timeout=5):
    """Return a point-in-time local check; missing state remains untouched."""
    if role not in {"audit", "desk"}:
        raise SetupError("就绪检查角色无效。")
    if type(timeout) not in {int, float} or not math.isfinite(timeout) or not 0.1 <= timeout <= 15:
        raise SetupError("就绪检查超时范围应为 0.1–15 秒。")
    started = time.monotonic()
    result = {"product": "Red Magic", "role": role, "checked_at": time.time(),
        "status": "not_ready", "reason": None, "application_ready_verified": False,
        "scope": "local_authenticated_control_protocol", "local_http_responded": False,
        "authenticated": False, "protocol_verified": False, "installation_identity_verified": False,
        "source_integrity_checked": False, "runtime_checked": False, "engine_checked": False,
        "provider_checked": False, "model_called": False, "public_endpoint_checked": False,
        "customer_consent_checked": False, "service_manager_checked": False,
        "server_attestation_verified": False, "persistent_check_record_written": False}
    connection = None
    try:
        try:
            state = path(state_dir)
            _private_directory(state)
            port, token = _audit_config(state) if role == "audit" else _desk_config(state)
        except ReadinessError:
            raise
        except (SetupError, OSError, ValueError, UnicodeError, TypeError, OverflowError):
            raise ReadinessError("configuration_invalid") from None
        connection = _Connection(port, started + timeout)
        (_audit(connection, port, token, state, result) if role == "audit"
         else _desk(connection, port, token, result))
        # Buffered bytes and JSON parsing may finish after the last socket
        # call. Do not publish a successful snapshot after its budget expired.
        _remaining(connection.deadline)
        result.update(status="ready", reason="ready", application_ready_verified=True)
    except ReadinessError as error:
        result["reason"] = error.reason
    except (TimeoutError, socket.timeout):
        result["reason"] = "check_timed_out"
    except OSError:
        result["reason"] = "connection_failed"
    except (SetupError, ValueError, UnicodeError, TypeError, OverflowError):
        result["reason"] = "configuration_invalid"
    finally:
        if connection is not None:
            connection.close()
    result["message"] = _MESSAGES[result["reason"]]
    result["elapsed_seconds"] = round(time.monotonic() - started, 3)
    return result
