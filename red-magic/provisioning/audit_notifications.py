"""Optional, admin-configured HTTPS or Telegram audit alert notifications.

Configuration is a private JSON file: schema=1, kind=red-magic-alert-webhook,
url=https://alerts.example.com/path, signing_secret=32--256 printable non-space
ASCII characters. The shared secret is stored separately from the destination.
First enable, re-enable, and destination/key changes start at the current alert
watermark; previous alerts remain in the local dashboard without being sent.

Only fixed alert metadata is sent. X-Red-Magic-Signature is ``v1=`` followed by
HMAC-SHA256(secret, ascii(timestamp) + b'.' + exact_body). Receivers should verify
it with compare_digest, bound timestamp age, and deduplicate the stable delivery
id in X-Red-Magic-Delivery / body.delivery_id. Delivery is at-least-once: a server
can accept a request before a local receipt is committed. HTTP 2xx is the only
success signal; redirects are never followed and response bodies are ignored.
Telegram is an explicit alternative channel. Its schema-2 runtime configuration
keeps the token in the same private generation-specific key store. Only a
validated Bot API message receipt counts as platform acceptance, not user read.

The direct TLS transport resolves once, rejects every non-public answer, connects
to a vetted numeric address, and verifies TLS against the original DNS name.
It does not use environment proxies. DNS and response parsing have total bounds.
References: https://docs.python.org/3/library/ssl.html
            https://docs.python.org/3/library/socket.html
            https://docs.python.org/3/library/hmac.html
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import json
import math
import queue
import re
import secrets
import socket
import ssl
import threading
import time
from urllib.parse import unquote, urlsplit

from provisioning.common import SetupError, json_object, lock, path, private_dir, read_private, write_json, write_private
from provisioning.message_audit import AuditError, AuditStore


FORMAT = "red-magic-alert-notification-v1"
INPUT_KIND = "red-magic-alert-webhook"
MAX_CONFIG = 8192
MAX_RESPONSE_HEADER = 16384
MAX_PAYLOAD = 4096
REQUEST_TIMEOUT = 8.0
MAX_BATCH = 4
_DNS_GATE = threading.Lock()
_GENERATION = re.compile(r"[a-f0-9]{32}\Z")
_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
_RULES = frozenset({"binding_mismatch", "event_id_conflict", "revoked_credential", "disabled_customer",
                    "credential_scope", "audit_ingest_rate_exceeded", "request_rate_exceeded",
                    "concurrency_exceeded", "many_sessions", "authorization_rejection_burst",
                    "suspected_credential_relay", "suspected_credential_relay_high",
                    "content_policy_alert", "content_policy_block", "semantic_content_review"})
_RESULTS = frozenset({"unconfigured", "disabled", "configured", "idle", "delivered", "retry_pending",
                     "configuration_invalid", "destination_invalid", "admin_invalid", "delivery_busy", "dns_blocked", "dns_failed",
                     "dns_timeout", "transport_failed", "response_rejected", "state_invalid", "cancelled",
                     "worker_unavailable", "rate_limited"})
_MESSAGES = {
    "configuration_invalid": "Red Magic 告警通知配置无效；请导入当前用户持有的私有配置文件。",
    "destination_invalid": "Red Magic 告警地址须为标准 HTTPS 域名和路径，不含账号、查询参数或特殊端口。",
    "admin_invalid": "Red Magic 告警通知需要有效的本机管理员凭据。",
    "state_invalid": "Red Magic 告警通知状态或归属不正确，未发送通知。",
    "delivery_busy": "Red Magic 正在投递或修改告警通知，请稍后重试。",
    "dns_blocked": "Red Magic 告警地址解析到非公开地址，已阻止连接。",
    "dns_failed": "Red Magic 告警地址暂时无法解析，稍后自动重试。",
    "dns_timeout": "Red Magic 告警地址解析超时，稍后自动重试。",
    "transport_failed": "Red Magic 告警通知未收到有效 HTTPS 回执，稍后自动重试。",
    "response_rejected": "Red Magic 告警接收端未返回成功回执，稍后自动重试。",
    "rate_limited": "Red Magic Telegram 通知暂受平台限流，已保存等待时间，稍后自动重试。",
    "cancelled": "Red Magic 告警投递已停止；未确认的通知仍保留。",
}


class NotificationError(SetupError):
    def __init__(self, reason):
        self.reason = reason if reason in _MESSAGES else "state_invalid"
        super().__init__(_MESSAGES[self.reason])


def _number(value):
    return type(value) in {int, float} and math.isfinite(value) and value >= 0


def normalize_url(value):
    if (not isinstance(value, str) or len(value) > 2048 or not value.isascii()
            or any(ord(char) <= 32 or ord(char) >= 127 for char in value) or "\\" in value):
        raise NotificationError("destination_invalid")
    try:
        parsed = urlsplit(value)
        host = parsed.hostname
        if (parsed.scheme != "https" or not host or parsed.port not in {None, 443}
                or parsed.username is not None or parsed.password is not None or parsed.query or parsed.fragment
                or "?" in value or "#" in value or parsed.netloc not in {host, host + ":443"}
                or len(host) > 253 or "." not in host or not all(_LABEL.fullmatch(x) for x in host.split("."))
                or host.rsplit(".", 1)[1].isdigit()):
            raise ValueError()
        # Reject address literals and local naming conventions before any DNS work.
        try:
            ipaddress.ip_address(host)
        except ValueError:
            pass
        else:
            raise ValueError()
        if host.endswith((".localhost", ".local", ".internal", ".invalid", ".test", ".home", ".lan")):
            raise ValueError()
        target = parsed.path or "/"
        if not target.startswith("/") or target.startswith("//"):
            raise ValueError()
        if re.search(r"%(?![0-9a-fA-F]{2})", target):
            raise ValueError()
        decoded = unquote(target, errors="strict")
        if any(ord(c) <= 32 or ord(c) == 127 for c in decoded) or "\\" in decoded:
            raise ValueError()
    except (ValueError, UnicodeError):
        raise NotificationError("destination_invalid") from None
    return "https://" + host + target


def _secret(value):
    if (not isinstance(value, str) or not 32 <= len(value) <= 256
            or any(not 33 <= ord(char) <= 126 for char in value)):
        raise NotificationError("configuration_invalid")
    return value.encode("ascii")


def _folder(state):
    return path(path(state) / "notifications")


def _store_matches(state, store):
    if path(state / "data") != store.directory:
        raise NotificationError("state_invalid")


def _read_config(folder):
    raw = read_private(folder / "config.json", missing=True, maximum=MAX_CONFIG)
    if raw is None:
        return None, None
    config = json_object(raw)
    common = {"format", "schema", "enabled", "generation", "after_alert_id", "configured_at", "key_sha256"}
    telegram = config.get("schema") == 2
    expected = common | ({"channel", "chat_id"} if telegram else {"url"})
    if (set(config) != expected or config["format"] != FORMAT or type(config["schema"]) is not int
            or config["schema"] not in {1, 2} or type(config["enabled"]) is not bool
            or not isinstance(config["generation"], str) or not _GENERATION.fullmatch(config["generation"])
            or type(config["after_alert_id"]) is not int or not 0 <= config["after_alert_id"] < 2**63
            or not _number(config["configured_at"])
            or not isinstance(config["key_sha256"], str) or not re.fullmatch(r"[a-f0-9]{64}", config["key_sha256"])):
        raise NotificationError("configuration_invalid")
    raw_key = read_private(folder / "keys" / (config["generation"] + ".key"), maximum=256)
    if telegram:
        from provisioning import audit_telegram
        if config["channel"] != "telegram" or audit_telegram.normalize_chat_id(config["chat_id"]) != config["chat_id"]:
            raise NotificationError("configuration_invalid")
        key = audit_telegram.token_bytes(raw_key.decode("ascii"))
    else:
        if normalize_url(config["url"]) != config["url"]:
            raise NotificationError("configuration_invalid")
        key = _secret(raw_key.decode("ascii"))
    if not hmac.compare_digest(hashlib.sha256(key).hexdigest(), config["key_sha256"]):
        raise NotificationError("configuration_invalid")
    return config, key


def _read_receipt(folder, config):
    empty = {"last_result": "configured" if config["enabled"] else "disabled",
             "last_attempt_at": None, "last_success_at": None}
    base_keys = {"generation", *empty}
    if config["schema"] == 2:
        empty["retry_not_before"] = None
    raw = read_private(folder / "delivery.json", missing=True, maximum=MAX_CONFIG)
    if raw is None:
        return empty
    receipt = json_object(raw)
    if (set(receipt) not in (base_keys, base_keys | {"retry_not_before"})
            or not isinstance(receipt.get("generation"), str) or not _GENERATION.fullmatch(receipt["generation"])
            or receipt.get("last_result") not in _RESULTS
            or any(receipt.get(name) is not None and not _number(receipt[name])
                   for name in ("last_attempt_at", "last_success_at", "retry_not_before"))):
        raise NotificationError("state_invalid")
    if receipt["generation"] != config["generation"]:
        return empty
    if set(receipt) != {"generation", *empty}:
        raise NotificationError("state_invalid")
    if (config["schema"] == 2 and receipt["retry_not_before"] is not None
            and (receipt["last_attempt_at"] is None
                 or not 0 <= receipt["retry_not_before"] - receipt["last_attempt_at"] <= 86400)):
        raise NotificationError("state_invalid")
    return {key: receipt[key] for key in empty}


def status(state_dir):
    """Read-only and credential-free; an unknown path is never created."""
    empty = {"configured": False, "configuration_valid": True, "enabled": False, "destination_host": None,
             "new_alerts_after": None, "last_result": "unconfigured", "last_attempt_at": None,
             "last_success_at": None}
    try:
        folder = _folder(state_dir)
        config, _ = _read_config(folder)
        if config is None:
            return empty
        receipt = _read_receipt(folder, config)
        destination = ({"destination_host": "api.telegram.org", "channel": "telegram"}
                       if config["schema"] == 2 else {"destination_host": urlsplit(config["url"]).hostname})
        return {**empty, "configured": True, "enabled": config["enabled"],
                **destination, "new_alerts_after": config["after_alert_id"],
                **receipt, **({"last_result": "disabled"} if not config["enabled"] else {})}
    except (SetupError, OSError, UnicodeError, ValueError, TypeError):
        return {**empty, "configured": True, "configuration_valid": False, "last_result": "configuration_invalid"}


def _authorization(store, principal):
    try:
        return store.notification_watermark(principal)
    except AuditError:
        raise NotificationError("admin_invalid") from None


def configure(state_dir, store, principal, config_file):
    """Explicit local admin operation. Same enabled configuration is idempotent."""
    state = path(state_dir)
    _store_matches(state, store)
    _authorization(store, principal)
    try:
        value = json_object(read_private(config_file, maximum=MAX_CONFIG))
        if type(value.get("schema")) is not int or value["schema"] != 1:
            raise NotificationError("configuration_invalid")
        if value.get("kind") == INPUT_KIND:
            if set(value) != {"schema", "kind", "url", "signing_secret"}:
                raise NotificationError("configuration_invalid")
            destination = {"schema": 1, "url": normalize_url(value["url"])}
            key = _secret(value["signing_secret"])
        else:
            from provisioning import audit_telegram
            if value.get("kind") != audit_telegram.INPUT_KIND or set(value) != {"schema", "kind", "bot_token", "chat_id"}:
                raise NotificationError("configuration_invalid")
            destination = {"schema": 2, "channel": "telegram", "chat_id": audit_telegram.normalize_chat_id(value["chat_id"])}
            key = audit_telegram.token_bytes(value["bot_token"])
        folder = private_dir(_folder(state))
        with lock(folder / "operation-lock"):
            previous, old_key = _read_config(folder)
            if (previous and previous["enabled"] and all(previous.get(name) == value for name, value in destination.items())
                    and hmac.compare_digest(old_key, key)):
                return status(state)
            watermark = _authorization(store, principal)
            generation = secrets.token_hex(16)
            keys = private_dir(folder / "keys")
            # Generation-specific key then atomic config: a crash never pairs an
            # old destination with a replacement key. Unreferenced keys are safe.
            write_private(keys / (generation + ".key"), key)
            config = {"format": FORMAT, **destination, "enabled": True, "generation": generation,
                      "after_alert_id": watermark, "configured_at": store.clock(),
                      "key_sha256": hashlib.sha256(key).hexdigest()}
            write_json(folder / "config.json", config)
            for candidate in keys.iterdir():
                if candidate.name != generation + ".key" and re.fullmatch(r"[a-f0-9]{32}\.key", candidate.name):
                    read_private(candidate, maximum=256)
                    candidate.unlink()
            return status(state)
    except NotificationError:
        raise
    except (SetupError, OSError, UnicodeError, ValueError, TypeError):
        raise NotificationError("configuration_invalid") from None


def disable(state_dir, store, principal):
    state = path(state_dir)
    _store_matches(state, store)
    _authorization(store, principal)
    try:
        folder = _folder(state)
        if read_private(folder / "config.json", missing=True, maximum=MAX_CONFIG) is None:
            return status(state)
        with lock(folder / "operation-lock"):
            config, _ = _read_config(folder)
            _authorization(store, principal)
            config["enabled"] = False
            write_json(folder / "config.json", config)
        return status(state)
    except NotificationError:
        raise
    except (SetupError, OSError, UnicodeError, ValueError, TypeError):
        raise NotificationError("configuration_invalid") from None


def _public_address(value):
    try:
        address = ipaddress.ip_address(value)
        if (not address.is_global or address.is_multicast or address.is_reserved or address.is_loopback
                or address.is_link_local or address.is_unspecified):
            return False
        if isinstance(address, ipaddress.IPv6Address):
            if (address.ipv4_mapped or address.sixtofour or address.teredo
                    or address in ipaddress.ip_network("64:ff9b::/96")
                    or address in ipaddress.ip_network("64:ff9b:1::/48")):
                return False
        return True
    except ValueError:
        return False


def _remaining(deadline, stop):
    if stop is not None and stop.is_set():
        raise NotificationError("cancelled")
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise NotificationError("transport_failed")
    return remaining


def _resolve(host, deadline, stop=None):
    # A stuck system resolver cannot be killed portably. Permit at most one
    # bounded daemon lookup per process; repeated failures cannot leak threads.
    if not _DNS_GATE.acquire(blocking=False):
        raise NotificationError("dns_timeout")
    result = queue.Queue(maxsize=1)

    def lookup():
        try:
            result.put(socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP))
        except Exception:
            result.put(None)
        finally:
            _DNS_GATE.release()

    try:
        threading.Thread(target=lookup, name="red-magic-alert-dns", daemon=True).start()
    except Exception:
        _DNS_GATE.release()
        raise NotificationError("dns_failed") from None
    while True:
        try:
            remaining = _remaining(deadline, stop)
            answers = result.get(timeout=min(0.1, remaining))
            break
        except queue.Empty:
            continue
        except NotificationError as error:
            if error.reason == "cancelled":
                raise
            raise NotificationError("dns_timeout") from None
    if not isinstance(answers, list) or not 1 <= len(answers) <= 64:
        raise NotificationError("dns_failed")
    validated = []
    for item in answers:
        try:
            family, kind, protocol, _, address = item
            if (family not in {socket.AF_INET, socket.AF_INET6} or kind != socket.SOCK_STREAM
                    or protocol not in {0, socket.IPPROTO_TCP} or address[1] != 443
                    or not _public_address(address[0]) or "%" in address[0]
                    or (family == socket.AF_INET6 and (len(address) != 4 or address[2:] != (0, 0)))
                    or (family == socket.AF_INET and len(address) != 2)):
                raise ValueError()
        except (ValueError, TypeError, IndexError):
            raise NotificationError("dns_blocked") from None
        validated.append((family, socket.SOCK_STREAM, socket.IPPROTO_TCP, address))
    return validated[0]


def _send_https(url, body, headers, *, stop=None):
    """No redirects, proxies, DNS re-resolution, response body, or raw errors."""
    parsed = urlsplit(normalize_url(url))
    if len(body) > MAX_PAYLOAD:
        raise NotificationError("state_invalid")
    deadline = time.monotonic() + REQUEST_TIMEOUT
    family, kind, protocol, address = _resolve(parsed.hostname, deadline, stop)
    raw = secure = None
    try:
        # Unlike create_default_context(), constructing SSLContext directly
        # does not enable environment-controlled TLS key logging.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_default_certs(ssl.Purpose.SERVER_AUTH)
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.set_alpn_protocols(["http/1.1"])
        raw = socket.socket(family, kind, protocol)
        raw.settimeout(_remaining(deadline, stop))
        raw.connect(address)
        # The socket is already connected to the validated numeric address.
        # server_hostname controls SNI and certificate hostname verification.
        raw.settimeout(_remaining(deadline, stop))
        secure = context.wrap_socket(raw, server_hostname=parsed.hostname)
        raw = None
        fields = {"Host": parsed.hostname, "Content-Type": "application/json", "Content-Length": str(len(body)),
                  "Connection": "close", "User-Agent": "Red-Magic-Alerts/1", **headers}
        if any(not re.fullmatch(r"[A-Za-z0-9-]+", name) or not isinstance(value, str)
               or not value.isascii() or any(ord(c) < 32 or ord(c) >= 127 for c in value)
               for name, value in fields.items()):
            raise NotificationError("state_invalid")
        request = ("POST " + parsed.path + " HTTP/1.1\r\n" + "".join(name + ": " + value + "\r\n"
                   for name, value in fields.items()) + "\r\n").encode("ascii") + body
        secure.settimeout(_remaining(deadline, stop))
        secure.sendall(request)
        response = bytearray()
        while b"\r\n\r\n" not in response:
            if len(response) >= MAX_RESPONSE_HEADER:
                raise NotificationError("response_rejected")
            secure.settimeout(min(0.25, _remaining(deadline, stop)))
            try:
                part = secure.recv(min(1024, MAX_RESPONSE_HEADER - len(response)))
            except (socket.timeout, TimeoutError):
                continue
            if not part:
                raise NotificationError("response_rejected")
            response.extend(part)
        header = bytes(response).split(b"\r\n\r\n", 1)[0]
        lines = header.split(b"\r\n")
        match = re.fullmatch(rb"HTTP/1\.[01] ([0-9]{3})(?: [\x20-\x7e]*)?", lines[0])
        if (match is None or len(lines) > 101 or any(b":" not in line or line[:1] in {b" ", b"\t"}
                                                   for line in lines[1:])):
            raise NotificationError("response_rejected")
        code = int(match.group(1))
        if not 200 <= code <= 299:
            raise NotificationError("response_rejected")
        return code
    except NotificationError:
        raise
    except (OSError, ssl.SSLError, ValueError, UnicodeError):
        raise NotificationError("transport_failed") from None
    finally:
        if secure is not None:
            secure.close()
        if raw is not None:
            raw.close()


def _metadata(config, alert):
    if (type(alert.get("id")) is not int or alert["id"] <= config["after_alert_id"]
            or alert.get("rule") not in _RULES or alert.get("severity") not in {"high", "review"}
            or (alert.get("customer_id") is not None and not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", alert["customer_id"]))
            or type(alert.get("count")) is not int or alert["count"] <= 0
            or not _number(alert.get("created_at")) or not _number(alert.get("last_seen"))):
        raise NotificationError("state_invalid")
    delivery_id = "rm-alert-" + hashlib.sha256((config["generation"] + ":" + str(alert["id"])).encode()).hexdigest()
    metadata = {name: alert[name] for name in ("id", "customer_id", "rule", "severity", "created_at", "last_seen", "count")}
    return {"schema": 1, "type": "red-magic.alert", "delivery_id": delivery_id, "alert": metadata}


def _payload(config, alert, timestamp, key):
    value = _metadata(config, alert)
    delivery_id = value["delivery_id"]
    body = json.dumps(value,
                      sort_keys=True, separators=(",", ":"), allow_nan=False).encode("ascii")
    signed = str(timestamp).encode("ascii") + b"." + body
    return body, {"X-Red-Magic-Event": "alert", "X-Red-Magic-Delivery": delivery_id,
                  "X-Red-Magic-Timestamp": str(timestamp), "X-Red-Magic-Signature": "v1=" + hmac.new(key, signed, hashlib.sha256).hexdigest()}


def dispatch_once(state_dir, store, *, stop=None):
    """Send a bounded pending batch; commit only channel-validated receipts."""
    state = path(state_dir)
    _store_matches(state, store)
    folder = _folder(state)
    summary = {"attempted": 0, "delivered": 0, "failed": 0, "result": "idle"}
    try:
        config, _ = _read_config(folder)
        if config is None or not config["enabled"]:
            return {**summary, "result": "unconfigured" if config is None else "disabled"}
        try:
            guard = lock(folder / "operation-lock")
            guard.__enter__()
        except SetupError:
            raise NotificationError("delivery_busy") from None
        try:
            config, key = _read_config(folder)
            if not config["enabled"]:
                return {**summary, "result": "disabled"}
            saved = json_object(read_private(state / "admin.connection.json", maximum=MAX_CONFIG))
            if saved.get("kind") != "red-magic-audit-admin" or saved.get("schema") != 1:
                raise NotificationError("admin_invalid")
            try:
                principal = store.authenticate(saved.get("token"), roles={"admin"})
            except AuditError:
                raise NotificationError("admin_invalid") from None
            receipt = _read_receipt(folder, config)
            telegram = config["schema"] == 2
            if telegram and (receipt["retry_not_before"] or 0) > store.clock():
                return {**summary, "result": "rate_limited"}
            alerts = store.pending_alert_deliveries(principal, limit=MAX_BATCH, after=config["after_alert_id"])
            for alert in alerts:
                if stop is not None and stop.is_set():
                    return {**summary, "result": "cancelled"}
                timestamp = int(store.clock())
                reason, delivered, retry_at = "delivered", False, None
                try:
                    if telegram:
                        from provisioning import audit_telegram
                        proof = audit_telegram.send_message(key, config["chat_id"], _metadata(config, alert), stop=stop)
                        delivered = (isinstance(proof, dict) and set(proof) == {"accepted", "message_id"}
                                     and proof["accepted"] is True and type(proof["message_id"]) is int and proof["message_id"] > 0)
                    else:
                        body, headers = _payload(config, alert, timestamp, key)
                        code = _send_https(config["url"], body, headers, stop=stop)
                        delivered = type(code) is int and 200 <= code <= 299
                    if not delivered:
                        reason = "response_rejected"
                except NotificationError as error:
                    if error.reason == "cancelled":
                        return {**summary, "result": "cancelled"}
                    reason = error.reason
                    delay = getattr(error, "retry_after", None)
                    if telegram and reason == "rate_limited" and type(delay) is int and 1 <= delay <= 86400:
                        retry_at = store.clock() + delay
                if stop is not None and stop.is_set():
                    return {**summary, "result": "cancelled"}
                if telegram:
                    receipt["retry_not_before"] = retry_at
                receipt.update(last_result=reason, last_attempt_at=store.clock())
                if retry_at is not None:
                    # Persist channel-wide cooldown first; a later database
                    # failure must not make another alert bypass Telegram's wait.
                    write_json(folder / "delivery.json", {"generation": config["generation"], **receipt})
                store.record_alert_delivery(principal, alert["id"], delivered=delivered,
                                            **({"next_attempt_at": retry_at} if retry_at is not None else {}))
                summary["attempted"] += 1
                summary["delivered" if delivered else "failed"] += 1
                if delivered:
                    receipt["last_success_at"] = store.clock()
                write_json(folder / "delivery.json", {"generation": config["generation"], **receipt})
                if retry_at is not None:
                    return {**summary, "result": "rate_limited"}
            summary["result"] = "retry_pending" if summary["failed"] else ("delivered" if summary["delivered"] else "idle")
            return summary
        finally:
            guard.__exit__(None, None, None)
    except NotificationError:
        raise
    except (SetupError, OSError, UnicodeError, ValueError, TypeError):
        raise NotificationError("state_invalid") from None


class NotificationWorker:
    """Optional daemon; its private DB connection never uses the HTTP store.

    close() is bounded even if DNS stalls. An in-flight attempt retains its own
    connection until it stops and never accesses the caller's closed store.
    """
    def __init__(self, state_dir, store, interval=5):
        self.state = path(state_dir)
        _store_matches(self.state, store)
        if type(interval) not in {int, float} or not 0.05 <= interval <= 60:
            raise NotificationError("state_invalid")
        self.directory = store.directory
        self.interval = interval
        self.stop_event = threading.Event()
        self.thread = None
        self.worker_result = "idle"

    def start(self):
        if self.thread is not None or self.stop_event.is_set():
            return self.status()

        def run():
            while not self.stop_event.is_set():
                current = status(self.state)
                if current["enabled"] and current["configuration_valid"]:
                    try:
                        # A separate store is intentional: closing HTTP server
                        # state cannot race a still-ending network attempt.
                        with AuditStore(self.directory) as own_store:
                            self.worker_result = dispatch_once(self.state, own_store, stop=self.stop_event)["result"]
                    except NotificationError as error:
                        self.worker_result = error.reason
                    except Exception:
                        self.worker_result = "state_invalid"
                else:
                    self.worker_result = current["last_result"]
                if self.stop_event.wait(self.interval):
                    break

        try:
            self.thread = threading.Thread(target=run, name="red-magic-alert-delivery", daemon=True)
            self.thread.start()
        except Exception:
            self.thread = None
            self.worker_result = "worker_unavailable"
        return self.status()

    def status(self):
        return {**status(self.state), "worker_running": bool(self.thread and self.thread.is_alive()),
                "worker_result": self.worker_result, "check_interval_seconds": self.interval}

    def close(self):
        self.stop_event.set()
        if self.thread is not None and self.thread is not threading.current_thread():
            self.thread.join(timeout=1)
        return self.status()
