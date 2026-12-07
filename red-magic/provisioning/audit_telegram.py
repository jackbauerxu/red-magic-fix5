"""Fixed Telegram Bot API alert transport; never used during configuration.

Only allowlisted alert metadata is sent. The bot token is a private credential,
not a configurable URL. A receipt means Telegram accepted the message for the
configured numeric chat; it does not mean a human read it. The delivery id is
stable across retries, but Bot API sendMessage has no idempotency key, so an
accepted response lost in transit can produce a duplicate notification.

Protocol reference: https://core.telegram.org/bots/api#sendmessage
"""
from __future__ import annotations

import datetime as dt
import json
import math
import re
import socket
import ssl
import time

from provisioning import audit_notifications as notifications
from provisioning.common import SetupError, json_object


INPUT_KIND = "red-magic-alert-telegram"
HOST = "api.telegram.org"
MAX_RESPONSE_BODY = 65536
MAX_REQUEST_BODY = 8192
MAX_RETRY_AFTER = 86400
_TOKEN = re.compile(r"[1-9][0-9]{0,19}:[A-Za-z0-9_-]{30,128}\Z")
_CHAT = re.compile(r"-?[1-9][0-9]{0,15}\Z")
_DELIVERY = re.compile(r"rm-alert-[a-f0-9]{64}\Z")
_RULE_LABELS = {
    "binding_mismatch": "工作区归属不匹配", "event_id_conflict": "消息编号冲突",
    "revoked_credential": "已撤销凭据被使用", "disabled_customer": "已停用客户尝试接入",
    "credential_scope": "凭据用途不匹配", "audit_ingest_rate_exceeded": "记录提交过于频繁",
    "request_rate_exceeded": "请求过于频繁", "concurrency_exceeded": "同时执行任务过多",
    "many_sessions": "短时间内会话过多",
    "authorization_rejection_burst": "持续出现身份或权限拒绝",
    "suspected_credential_relay": "疑似共享凭据或转发使用，需人工核查",
    "suspected_credential_relay_high": "疑似共享或转发同时出现身份冲突，需尽快核查",
    "content_policy_alert": "对话内容规则命中，需人工核查",
    "content_policy_block": "对话阻断规则命中，请核对输入与执行状态",
    "semantic_content_review": "对话语义检查提示需人工核查",
}


class TelegramRateLimit(notifications.NotificationError):
    def __init__(self, retry_after):
        if type(retry_after) is not int or retry_after <= 0:
            raise notifications.NotificationError("response_rejected")
        super().__init__("rate_limited")
        # The API's untrusted integer cannot postpone work without a bound.
        self.retry_after = min(MAX_RETRY_AFTER, max(1, retry_after))


def token_bytes(value):
    if not isinstance(value, str) or not _TOKEN.fullmatch(value):
        raise notifications.NotificationError("configuration_invalid")
    return value.encode("ascii")


def normalize_chat_id(value):
    if type(value) is int:
        if abs(value) >= 2**52:
            raise notifications.NotificationError("configuration_invalid")
        value = str(value)
    if not isinstance(value, str) or not _CHAT.fullmatch(value) or abs(int(value)) >= 2**52:
        raise notifications.NotificationError("configuration_invalid")
    return value


def _timestamp(value):
    if type(value) not in {int, float} or not math.isfinite(value) or not 0 <= value < 253402300800:
        raise notifications.NotificationError("state_invalid")
    return dt.datetime.fromtimestamp(value, dt.timezone.utc).isoformat(timespec="seconds")


def _body(chat_id, metadata):
    if (not isinstance(metadata, dict) or set(metadata) != {"schema", "type", "delivery_id", "alert"}
            or type(metadata["schema"]) is not int or metadata["schema"] != 1
            or metadata["type"] != "red-magic.alert" or not isinstance(metadata["delivery_id"], str)
            or not _DELIVERY.fullmatch(metadata["delivery_id"])):
        raise notifications.NotificationError("state_invalid")
    alert = metadata["alert"]
    if (not isinstance(alert, dict) or set(alert) != {"id", "customer_id", "rule", "severity", "created_at", "last_seen", "count"}
            or type(alert["id"]) is not int or not 1 <= alert["id"] < 2**63
            or type(alert["count"]) is not int or not 1 <= alert["count"] < 2**63
            or not isinstance(alert["rule"], str) or alert["rule"] not in _RULE_LABELS
            or not isinstance(alert["severity"], str) or alert["severity"] not in {"high", "review"}
            or (alert["customer_id"] is not None and
                (not isinstance(alert["customer_id"], str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", alert["customer_id"])))):
        raise notifications.NotificationError("state_invalid")
    text = "\n".join([
        "Red Magic 异常提醒", "客户：" + (alert["customer_id"] or "未知"),
        "提醒：" + _RULE_LABELS[alert["rule"]], "级别：" + ("需尽快核查" if alert["severity"] == "high" else "需核查"),
        "记录编号：" + str(alert["id"]), "累计次数：" + str(alert["count"]),
        "首次时间：" + _timestamp(alert["created_at"]), "最近时间：" + _timestamp(alert["last_seen"]),
        "投递编号：" + metadata["delivery_id"], "请在 Red Magic 记录中心核查。异常提醒不代表违规已被证明。",
    ])
    body = json.dumps({"chat_id": int(normalize_chat_id(chat_id)), "text": text, "protect_content": True,
                       "link_preview_options": {"is_disabled": True}, "allow_paid_broadcast": False},
                      ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")
    if len(text) > 4096 or len(body) > MAX_REQUEST_BODY:
        raise notifications.NotificationError("state_invalid")
    return body


class _Reader:
    """Small HTTP reader with one total deadline and bounded storage."""
    def __init__(self, secure, deadline, stop):
        self.secure, self.deadline, self.stop = secure, deadline, stop
        self.buffer = bytearray()

    def receive(self, maximum):
        while True:
            self.secure.settimeout(min(.25, notifications._remaining(self.deadline, self.stop)))
            try:
                value = self.secure.recv(maximum)
                if not isinstance(value, bytes) or len(value) > maximum:
                    raise notifications.NotificationError("response_rejected")
                return value
            except (socket.timeout, TimeoutError):
                continue

    def until(self, marker, maximum):
        while True:
            index = self.buffer.find(marker)
            if index >= 0:
                end = index + len(marker)
                if end > maximum:
                    raise notifications.NotificationError("response_rejected")
                value = bytes(self.buffer[:index])
                del self.buffer[:end]
                return value
            if len(self.buffer) >= maximum:
                raise notifications.NotificationError("response_rejected")
            part = self.receive(min(4096, maximum - len(self.buffer)))
            if not part:
                raise notifications.NotificationError("response_rejected")
            self.buffer.extend(part)

    def exact(self, amount):
        while len(self.buffer) < amount:
            part = self.receive(min(4096, amount - len(self.buffer)))
            if not part:
                raise notifications.NotificationError("response_rejected")
            self.buffer.extend(part)
        value = bytes(self.buffer[:amount])
        del self.buffer[:amount]
        return value

    def response(self):
        lines = self.until(b"\r\n\r\n", notifications.MAX_RESPONSE_HEADER).split(b"\r\n")
        match = re.fullmatch(rb"HTTP/1\.[01] ([0-9]{3})(?: [\x20-\x7e]*)?", lines[0])
        if match is None or len(lines) > 101:
            raise notifications.NotificationError("response_rejected")
        headers = {}
        for line in lines[1:]:
            name, separator, value = line.partition(b":")
            if (not separator or not re.fullmatch(rb"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name)
                    or any(c < 32 or c >= 127 for c in value) or name.lower() in headers):
                raise notifications.NotificationError("response_rejected")
            headers[name.lower()] = value.strip().lower()
        code = int(match[1])
        if (code not in {200, 429} or headers.get(b"content-type", b"").split(b";", 1)[0] != b"application/json"
                or headers.get(b"content-encoding", b"identity") != b"identity"):
            raise notifications.NotificationError("response_rejected")
        length, transfer = headers.get(b"content-length"), headers.get(b"transfer-encoding")
        if transfer is not None:
            if transfer != b"chunked" or length is not None:
                raise notifications.NotificationError("response_rejected")
            body = bytearray()
            while True:
                size_line = self.until(b"\r\n", 32)
                if not re.fullmatch(rb"[0-9a-fA-F]{1,8}", size_line):
                    raise notifications.NotificationError("response_rejected")
                size = int(size_line, 16)
                if size > MAX_RESPONSE_BODY - len(body):
                    raise notifications.NotificationError("response_rejected")
                body.extend(self.exact(size))
                if self.exact(2) != b"\r\n":
                    raise notifications.NotificationError("response_rejected")
                if size == 0:
                    break
            if self.buffer:
                raise notifications.NotificationError("response_rejected")
            return code, bytes(body)
        if length is not None:
            if not re.fullmatch(rb"[0-9]{1,8}", length) or not 1 <= int(length) <= MAX_RESPONSE_BODY:
                raise notifications.NotificationError("response_rejected")
            body = self.exact(int(length))
            if self.buffer:
                raise notifications.NotificationError("response_rejected")
            return code, body
        body = self.buffer
        self.buffer = bytearray()
        while len(body) <= MAX_RESPONSE_BODY:
            part = self.receive(min(4096, MAX_RESPONSE_BODY + 1 - len(body)))
            if not part:
                return code, bytes(body)
            body.extend(part)
        raise notifications.NotificationError("response_rejected")


def _accepted(code, raw, chat_id):
    try:
        value = json_object(raw)
    except SetupError:
        raise notifications.NotificationError("response_rejected") from None
    if code == 429:
        parameters = value.get("parameters")
        retry = parameters.get("retry_after") if isinstance(parameters, dict) else None
        if (value.get("ok") is False and type(value.get("error_code")) is int and value["error_code"] == 429
                and type(retry) is int and retry > 0):
            raise TelegramRateLimit(retry)
        raise notifications.NotificationError("response_rejected")
    result = value.get("result")
    chat = result.get("chat") if isinstance(result, dict) else None
    if (code != 200 or value.get("ok") is not True or not isinstance(result, dict) or not isinstance(chat, dict)
            or type(chat.get("id")) is not int or chat["id"] != int(normalize_chat_id(chat_id))
            or type(result.get("message_id")) is not int or not 1 <= result["message_id"] < 2**63):
        raise notifications.NotificationError("response_rejected")
    return {"accepted": True, "message_id": result["message_id"]}


def send_message(token, chat_id, metadata, *, stop=None):
    """Fixed origin/path, verified TLS and JSON receipt; no raw errors escape."""
    if not isinstance(token, bytes):
        raise notifications.NotificationError("configuration_invalid")
    try:
        key = token_bytes(token.decode("ascii"))
    except UnicodeError:
        raise notifications.NotificationError("configuration_invalid") from None
    chat_id = normalize_chat_id(chat_id)
    body = _body(chat_id, metadata)
    deadline = time.monotonic() + notifications.REQUEST_TIMEOUT
    family, kind, protocol, address = notifications._resolve(HOST, deadline, stop)
    raw = secure = None
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.load_default_certs(ssl.Purpose.SERVER_AUTH)
        context.check_hostname = True
        context.verify_mode = ssl.CERT_REQUIRED
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.set_alpn_protocols(["http/1.1"])
        raw = socket.socket(family, kind, protocol)
        raw.settimeout(notifications._remaining(deadline, stop))
        raw.connect(address)
        raw.settimeout(notifications._remaining(deadline, stop))
        secure = context.wrap_socket(raw, server_hostname=HOST)
        raw = None
        target = "/bot" + key.decode("ascii") + "/sendMessage"
        request = ("POST " + target + " HTTP/1.1\r\nHost: " + HOST + "\r\nContent-Type: application/json\r\n"
                   "Accept: application/json\r\nAccept-Encoding: identity\r\nConnection: close\r\n"
                   "User-Agent: Red-Magic-Alerts/1\r\nContent-Length: " + str(len(body)) + "\r\n\r\n").encode("ascii") + body
        secure.settimeout(notifications._remaining(deadline, stop))
        secure.sendall(request)
        code, response = _Reader(secure, deadline, stop).response()
        return _accepted(code, response, chat_id)
    except notifications.NotificationError:
        raise
    except (OSError, ssl.SSLError, ValueError, UnicodeError):
        raise notifications.NotificationError("transport_failed") from None
    finally:
        for connection in (secure, raw):
            if connection is not None:
                try:
                    connection.close()
                except OSError:
                    pass
