"""Read-only checks of an explicitly saved public reverse-proxy origin.

The local application check remains separate. Only HTTPS on the saved domain
and port 443 is used. Resolve once, reject every non-public answer, pin one
address for the whole check, and verify TLS with the original host. No proxy,
redirect, browser login, model operation, configuration write or retry occurs.
All network steps share one monotonic deadline. A stalled DNS lookup occupies
at most one daemon thread per process. No response text or credential escapes.

Desk uses anonymous WebGate state, an unauthenticated /api/ws refusal, an
untrusted Origin refusal, then the existing native auth/leave protocol. This
does not create a browser session, bypass TOTP, or attest a tenant sandbox.
Cloudflare's documented cf-mitigated: challenge header is classified without
reading a challenge page: https://developers.cloudflare.com/cloudflare-challenges/challenge-types/challenge-pages/detect-response/
"""
from __future__ import annotations

import base64
import hmac
import ipaddress
import math
import queue
import re
import secrets
import socket
import ssl
import threading
import time
from urllib.parse import urlsplit

from provisioning import managed_readiness as readiness
from provisioning.common import SetupError, json_object, path, read_private


MAX_JSON = 64 * 1024
MAX_CHUNKS = 1024
_DNS_GATE = threading.Lock()
MESSAGES = {
    "not_prepared": "尚无可核验的原安装记录，未连接公开地址。",
    "not_configured": "此安装未配置公开 HTTPS 入口，本次只使用本机检查结果。",
    "offline": "离线诊断未连接已配置的公开入口。",
    "local_not_ready": "本机应用尚未就绪，未向公开入口发送控制凭据。",
    "prerequisite_failed": "原源码、运行时或客户绑定尚未通过，未向公开入口发送控制凭据。",
    "configuration_invalid": "公开入口或私有连接文件不一致，未发送控制凭据。",
    "configuration_changed": "诊断期间原配置或凭据改变，请重新检查。",
    "build_incomplete": "工作区尚未完成构建，未检查公开入口。",
    "frontend_missing": "工作区本机页面文件缺失，未检查公开入口。",
    "dns_busy": "上次域名解析尚未结束，请稍后再检查。",
    "dns_failed": "已配置公开域名未获得可核验的 DNS 结果。",
    "non_public_address": "公开域名解析含非公网地址，未连接该目标。",
    "connection_failed": "无法连接已配置公开入口的固定地址。",
    "check_timed_out": "公开入口诊断超过本次总网络时限，未重试。",
    "tls_failed": "公开入口的 TLS 证书、主机名或握手未通过核验。",
    "redirect_refused": "公开入口返回跳转，未跟随或向跳转目标发送凭据。",
    "edge_challenge": "公开入口返回 Cloudflare 挑战，应用健康协议尚未抵达。",
    "proxy_forbidden": "公开入口返回 403；需核对入口访问策略与 Host、Origin 转发。",
    "route_missing": "公开入口未提供当前安装所需的固定 HTTP 或 WebSocket 路径。",
    "rate_limited": "公开入口暂时限流，本次不自动重试。",
    "service_unavailable": "公开入口暂时无法连通应用服务。",
    "authentication_bypassed": "应受保护的健康或浏览器连接未拒绝匿名访问，未继续发送凭据。",
    "authentication_failed": "公开入口未接受原安装的控制凭据。",
    "origin_policy_failed": "工作区未明确拒绝不可信 Origin，未继续发送凭据。",
    "origin_mismatch": "页面回传的公开地址或 HTTPS 代理模式与原配置不一致。",
    "websocket_unavailable": "公开入口未建立要求的 WebSocket Upgrade。",
    "protocol_mismatch": "公开入口的应用身份或控制协议与原安装不符。",
    "response_invalid": "公开入口响应格式无法安全核验。",
    "response_too_large": "公开入口响应超过诊断大小或分块上限。",
    "cache_policy_invalid": "公开入口的健康或登录状态缺少禁止缓存策略。",
    "maintenance_degraded": "公开入口已鉴权，但记录中心到期清理尚未确认成功。",
    "ready": "已核验已配置公开入口的 TLS、HTTP 鉴权边界与对应控制协议。",
}


class ProxyError(SetupError):
    def __init__(self, reason):
        self.reason = reason if reason in MESSAGES else "response_invalid"
        super().__init__(MESSAGES[self.reason])


def _remaining(deadline):
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise ProxyError("check_timed_out")
    return remaining


def _origin(value):
    # Existing installation writers canonicalize to this exact HTTPS origin.
    if not isinstance(value, str) or not 1 <= len(value) <= 300 or not value.isascii():
        raise ProxyError("configuration_invalid")
    parsed = urlsplit(value)
    host = parsed.hostname
    if (parsed.scheme != "https" or not host or value != "https://" + host
            or parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment
            or parsed.port is not None or "." not in host or host.endswith(".")
            or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in host.split("."))
            or all(label.isdecimal() for label in host.split("."))):
        raise ProxyError("configuration_invalid")
    return value


def _unchanged(saved):
    try:
        for filename, raw in saved.items():
            if not hmac.compare_digest(raw, read_private(filename, maximum=2 * 1024 * 1024)):
                raise ProxyError("configuration_changed")
    except (OSError, SetupError):
        raise ProxyError("configuration_changed") from None


def _configuration(state, role):
    readiness._private_directory(state)
    record_file = state / ("installation.json" if role == "audit" else "instance/instance.json")
    if not record_file.exists():
        raise ProxyError("not_prepared")
    raw = read_private(record_file, maximum=2 * 1024 * 1024)
    record = json_object(raw)
    saved = {record_file: raw}
    if role == "audit":
        if (type(record.get("schema")) is not int or record["schema"] != 1
                or record.get("kind") != "red-magic-audit-installation-v1"
                or record.get("state_dir") != str(state) or record.get("status") != "prepared"):
            raise ProxyError("configuration_invalid")
        origin = record.get("public_origin")
        if origin is None:
            return None
        origin = _origin(origin)
        credential_file = state / "admin.connection.json"
        saved[credential_file] = read_private(credential_file, maximum=65536)
        credential = json_object(saved[credential_file])
        port, token = readiness._audit_config(state)
        if credential.get("portal_url") != origin or credential.get("token") != token:
            raise ProxyError("configuration_invalid")
    else:
        from integrations import cc_desk
        if (type(record.get("schema")) is not int or record["schema"] != 1
                or record.get("format") != cc_desk.FORMAT or record.get("commit") != cc_desk.COMMIT):
            raise ProxyError("configuration_invalid")
        host = record.get("public_host", "")
        if host == "":
            return None
        if not isinstance(host, str):
            raise ProxyError("configuration_invalid")
        origin = _origin("https://" + host)
        credential_file = state / "instance/secrets/workspace.key"
        client_file = state / "instance/Red-Magic.desk.json"
        saved[credential_file] = read_private(credential_file, maximum=512)
        saved[client_file] = read_private(client_file, maximum=65536)
        client = json_object(saved[client_file])
        port, token = readiness._desk_config(state)
        if (type(client.get("schema")) is not int or client["schema"] != 1 or client.get("kind") != "red-magic-desk"
                or client.get("workspace_url") != origin or client.get("workspace_token") != token
                or any(not isinstance(record.get(name), str) or not cc_desk.NAME.fullmatch(record[name])
                       or client.get(name) != record[name] for name in ("customer_id", "binding_id"))):
            raise ProxyError("configuration_invalid")
    _unchanged(saved)
    return origin, port, token, saved


def _resolve(host, deadline):
    if not _DNS_GATE.acquire(blocking=False):
        raise ProxyError("dns_busy")
    result = queue.Queue(maxsize=1)

    def resolve():
        try:
            result.put(socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP))
        except Exception:
            result.put(None)
        finally:
            _DNS_GATE.release()

    try:
        threading.Thread(target=resolve, daemon=True, name="red-magic-proxy-dns").start()
    except Exception:
        _DNS_GATE.release()
        raise ProxyError("dns_failed") from None
    try:
        answers = result.get(timeout=_remaining(deadline))
    except queue.Empty:
        raise ProxyError("check_timed_out") from None
    _remaining(deadline)
    if not isinstance(answers, list) or not 1 <= len(answers) <= 64:
        raise ProxyError("dns_failed")
    choices = []
    for answer in answers:
        if not isinstance(answer, tuple) or len(answer) != 5:
            raise ProxyError("dns_failed")
        family, kind, protocol, _, address = answer
        if (family not in {socket.AF_INET, socket.AF_INET6} or kind != socket.SOCK_STREAM
                or protocol != socket.IPPROTO_TCP or not isinstance(address, tuple)
                or len(address) != (4 if family == socket.AF_INET6 else 2) or address[1] != 443
                or family == socket.AF_INET6 and address[2:] != (0, 0)):
            raise ProxyError("dns_failed")
        try:
            number = ipaddress.ip_address(address[0])
        except ValueError:
            raise ProxyError("dns_failed") from None
        if (not number.is_global or number.is_multicast or number.is_reserved or number.is_unspecified
                or (family == socket.AF_INET) != (number.version == 4)):
            raise ProxyError("non_public_address")
        choices.append((family, address))
    # No second DNS resolution and no address fallback can change this target.
    return choices[0]


class _TLSConnection(readiness._Connection):
    def __init__(self, host, address, deadline, result):
        self.deadline, self.buffer, self.result = deadline, bytearray(), result
        family, target = address
        self.socket = socket.socket(family, socket.SOCK_STREAM, socket.IPPROTO_TCP)
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.load_default_certs(ssl.Purpose.SERVER_AUTH)
            context.check_hostname = True
            context.verify_mode = ssl.CERT_REQUIRED
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.set_alpn_protocols(["http/1.1"])
            self.socket.settimeout(_remaining(deadline))
            self.socket.connect(target)
            self.socket.settimeout(_remaining(deadline))
            self.socket = context.wrap_socket(self.socket, server_hostname=host)
            result["tls_verified"] = True
        except BaseException:
            self.socket.close()
            raise

    def headers(self):
        code, headers = super().headers()
        self.result["http_responded"] = True
        # Never retain Location, a challenge body or other external text.
        if headers.get("cf-mitigated", "").lower() == "challenge":
            raise ProxyError("edge_challenge")
        if 300 <= code <= 399:
            raise ProxyError("redirect_refused")
        if getattr(self, "require_upgrade", False) and code != 101:
            if 200 <= code <= 299:
                raise ProxyError("websocket_unavailable")
            _status(code, 101)
        return code, headers


def _status(code, expected):
    if code == expected:
        return
    raise ProxyError({401: "authentication_failed", 403: "proxy_forbidden", 404: "route_missing",
                      429: "rate_limited", 500: "service_unavailable", 502: "service_unavailable",
                      503: "service_unavailable", 504: "service_unavailable"}.get(code, "response_invalid"))


def _json(connection, headers):
    if (headers.get("content-type", "").split(";", 1)[0].strip().lower() != "application/json"
            or headers.get("content-encoding", "identity").lower() != "identity"):
        raise ProxyError("response_invalid")
    if "no-store" not in [item.strip().lower() for item in headers.get("cache-control", "").split(",")]:
        raise ProxyError("cache_policy_invalid")
    length, transfer = headers.get("content-length"), headers.get("transfer-encoding")
    if transfer is None:
        if not isinstance(length, str) or not re.fullmatch(r"0|[1-9][0-9]{0,8}", length):
            raise ProxyError("response_invalid")
        if not 1 <= int(length) <= MAX_JSON:
            raise ProxyError("response_too_large")
        raw = connection.receive(int(length))
    else:
        if transfer.lower() != "chunked" or length is not None:
            raise ProxyError("response_invalid")
        raw = bytearray()
        for _ in range(MAX_CHUNKS):
            line = bytearray()
            while not line.endswith(b"\r\n"):
                if len(line) >= 32:
                    raise ProxyError("response_invalid")
                line.extend(connection.receive(1))
            if not re.fullmatch(rb"[0-9A-Fa-f]{1,8}\r\n", bytes(line)):
                raise ProxyError("response_invalid")
            amount = int(line[:-2], 16)
            if len(raw) + amount > MAX_JSON:
                raise ProxyError("response_too_large")
            raw.extend(connection.receive(amount))
            if connection.receive(2) != b"\r\n":
                raise ProxyError("response_invalid")
            if amount == 0:
                break
        else:
            raise ProxyError("response_too_large")
    if connection.buffer:
        raise ProxyError("response_invalid")
    try:
        return json_object(bytes(raw).decode("utf-8"))
    except (SetupError, UnicodeError):
        raise ProxyError("response_invalid") from None


def _request(connection, origin, route, *, token=None, nonce=None, websocket=False, request_origin=None):
    headers = ["GET " + route + " HTTP/1.1", "Host: " + urlsplit(origin).netloc,
               "Origin: " + (request_origin or origin), "User-Agent: Red-Magic-Proxy-Diagnostics/1",
               "Accept: application/json", "Accept-Encoding: identity", "Cache-Control: no-store"]
    if token is not None:
        headers.append("Authorization: Bearer " + token)
    if nonce is not None:
        headers.append("X-Red-Magic-Probe: " + nonce)
    if websocket:
        headers += ["Upgrade: websocket", "Connection: Upgrade", "Sec-WebSocket-Version: 13",
                    "Sec-WebSocket-Key: " + base64.b64encode(secrets.token_bytes(16)).decode("ascii")]
    else:
        headers.append("Connection: close")
    connection.send(("\r\n".join(headers) + "\r\n\r\n").encode("ascii"))
    return connection.headers()


def check(state_dir, role, *, offline=False, timeout=5):
    """Check only the saved public origin; never create state or attest a model."""
    if role not in {"audit", "desk"} or type(offline) is not bool:
        raise SetupError("反向代理诊断角色或离线选项无效。")
    if type(timeout) not in {int, float} or not math.isfinite(timeout) or not .1 <= timeout <= 15:
        raise SetupError("反向代理诊断总网络时限应为 0.1–15 秒。")
    started = time.monotonic()
    result = {"schema": 1, "role": role, "scope": "configured_public_reverse_proxy", "checked_at": time.time(),
              "status": "not_ready", "reason": "response_invalid", "configured": False, "origin": None,
              "public_endpoint_checked": False, "public_proxy_verified": False, "tls_verified": False,
              "http_responded": False, "http_verified": False, "anonymous_rejected": False,
              "origin_verified": False, "untrusted_origin_rejected": False, "authenticated": False,
              "protocol_verified": False, "installation_identity_verified": False,
              "websocket_required": role == "desk", "websocket_verified": False,
              "source_integrity_checked": False, "server_attestation_verified": False,
              "model_called": False, "provider_checked": False, "browser_session_created": False,
              "configuration_modified": False, "persistent_check_record_written": False,
              "production_acceptance": False, "plain_http_checked": False}
    try:
        try:
            state = path(state_dir)
            config = _configuration(state, role)
        except (ProxyError, readiness.ReadinessError):
            raise
        except (OSError, SetupError, ValueError, TypeError, KeyError, UnicodeError, OverflowError):
            raise ProxyError("configuration_invalid") from None
        if config is None:
            result.update(status="not_configured", reason="not_configured")
        else:
            origin, port, token, saved = config
            result.update(configured=True, origin=origin)
            if offline:
                result.update(status="not_checked", reason="offline")
            else:
                deadline = time.monotonic() + timeout
                host = urlsplit(origin).hostname
                result["public_endpoint_checked"] = True
                address = _resolve(host, deadline)

                def connect():
                    _remaining(deadline)
                    _unchanged(saved)
                    connection = _TLSConnection(host, address, deadline, result)
                    try:
                        _unchanged(saved)
                    except BaseException:
                        connection.close()
                        raise
                    return connection

                if role == "audit":
                    connection = connect()
                    try:
                        # Audit requires the header syntactically. An empty
                        # Bearer proof yields its protocol-level 401, without
                        # looking up a token or recording a rejected identity.
                        code, _ = _request(connection, origin, "/v1/health", token="", nonce=secrets.token_hex(16))
                        if 200 <= code <= 299:
                            raise ProxyError("authentication_bypassed")
                        _status(code, 401)
                        result["anonymous_rejected"] = True
                    finally:
                        connection.close()
                    connection = connect()
                    try:
                        nonce = secrets.token_hex(16)
                        code, headers = _request(connection, origin, "/v1/health", token=token, nonce=nonce)
                        _status(code, 200)
                        readiness._audit_identity(_json(connection, headers), nonce, state, result)
                        result.update(authenticated=True, protocol_verified=True, installation_identity_verified=True,
                                      http_verified=True, origin_verified=True)
                    finally:
                        connection.close()
                else:
                    connection = connect()
                    try:
                        code, headers = _request(connection, origin, "/api/session")
                        _status(code, 200)
                        value = _json(connection, headers)
                        if value.get("authenticated") is not False or "session" in value:
                            raise ProxyError("authentication_bypassed")
                        if (value.get("url") != origin + "/" or value.get("selfSigned") is not False):
                            raise ProxyError("origin_mismatch")
                        if type(value.get("totpEnabled")) is not bool:
                            raise ProxyError("response_invalid")
                        result.update(http_verified=True, origin_verified=True)
                    finally:
                        connection.close()
                    connection = connect()
                    try:
                        code, _ = _request(connection, origin, "/api/ws", websocket=True)
                        if code == 101 or 200 <= code <= 299:
                            raise ProxyError("authentication_bypassed")
                        _status(code, 401)
                        result["anonymous_rejected"] = True
                    finally:
                        connection.close()
                    connection = connect()
                    try:
                        code, _ = _request(connection, origin, "/ws", websocket=True,
                                           request_origin="https://probe-" + secrets.token_hex(8) + ".invalid")
                        if code != 403:
                            if code == 101 or 200 <= code <= 299:
                                raise ProxyError("origin_policy_failed")
                            _status(code, 403)
                        result["untrusted_origin_rejected"] = True
                    finally:
                        connection.close()
                    connection = connect()
                    try:
                        connection.require_upgrade = True
                        proof = {}
                        readiness._desk(connection, port, token, proof, host=host, origin=origin)
                        result.update(authenticated=True, protocol_verified=True, websocket_verified=True)
                    finally:
                        connection.close()
                _remaining(deadline)
                _unchanged(saved)
                result.update(status="ready", reason="ready", public_proxy_verified=True)
    except (ProxyError, readiness.ReadinessError) as error:
        result["reason"] = error.reason if error.reason in MESSAGES else "response_invalid"
    except (TimeoutError, socket.timeout):
        result["reason"] = "check_timed_out"
    except ssl.SSLError:
        result["reason"] = "tls_failed"
    except OSError:
        result["reason"] = "connection_failed"
    except (SetupError, ValueError, TypeError, KeyError, UnicodeError, OverflowError):
        result["reason"] = "configuration_invalid"
    result["message"] = MESSAGES[result["reason"]]
    result["elapsed_seconds"] = round(time.monotonic() - started, 3)
    return result
