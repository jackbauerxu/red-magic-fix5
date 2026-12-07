"""Telegram alert configuration, durable delivery and fixed TLS transport.

No test contacts Telegram. Database/configuration tests replace the sender;
transport tests replace DNS, sockets and TLS with explicit protocol fixtures.
"""
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

from provisioning import audit_notifications as notifications, audit_telegram as telegram, audit_ui
from provisioning.common import write_json, write_private
from provisioning.message_audit import AuditError, AuditStore
from test_audit_notifications import NotificationFixture


TOKEN = "123456789:" + "A" * 35
CHAT = "-1001234567890"
ACCEPTED = {"accepted": True, "message_id": 123}


class TelegramFixture(NotificationFixture):
    def setUp(self):
        super().setUp()
        self.input = {"schema": 1, "kind": telegram.INPUT_KIND, "bot_token": TOKEN, "chat_id": CHAT}
        write_json(self.input_file, self.input)
        for name in ("getaddrinfo", "socket"):
            patcher = mock.patch.object(socket, name, side_effect=AssertionError("Tests must not use external networking"))
            patcher.start()
            self.addCleanup(patcher.stop)


class TelegramConfigurationTests(TelegramFixture):
    def test_explicit_private_import_and_status_never_send_or_resolve(self):
        with mock.patch.object(telegram, "send_message") as send, mock.patch.object(notifications, "_send_https") as hook:
            status = self.configure()
            self.assertEqual(status, notifications.status(self.state))
        send.assert_not_called()
        hook.assert_not_called()
        socket.getaddrinfo.assert_not_called()
        socket.socket.assert_not_called()
        self.assertTrue(status["enabled"])
        self.assertEqual(status["destination_host"], "api.telegram.org")
        self.assertEqual(status["channel"], "telegram")
        self.assertNotIn(TOKEN, json.dumps(status))
        self.assertNotIn(CHAT, json.dumps(status))
        config = self.read_config()
        self.assertEqual(config["schema"], 2)
        self.assertEqual(config["chat_id"], CHAT)
        self.assertNotIn("url", config)
        self.assertNotIn(TOKEN, json.dumps(config))
        key = self.state / "notifications/keys" / (config["generation"] + ".key")
        self.assertEqual(key.read_bytes(), TOKEN.encode())
        self.assertEqual(key.stat().st_mode & 0o777, 0o600)
        self.assertEqual(key.parent.stat().st_mode & 0o777, 0o700)
        self.assertEqual(config["key_sha256"], hashlib.sha256(TOKEN.encode()).hexdigest())

    def test_customer_forged_admin_and_foreign_store_cannot_configure(self):
        for who in (self.customer, self.ingest, {"role": "admin"}, dict(self.customer, role="admin")):
            with self.subTest(role=who.get("role")), self.assertRaises(notifications.NotificationError) as caught:
                notifications.configure(self.state, self.store, who, self.input_file)
            self.assertEqual(caught.exception.reason, "admin_invalid")
        with self.assertRaises(notifications.NotificationError) as caught:
            notifications.configure(self.state / "other", self.store, self.admin, self.input_file)
        self.assertEqual(caught.exception.reason, "state_invalid")
        self.assertFalse((self.state / "notifications").exists())

    def test_public_linked_duplicate_or_unknown_configuration_is_rejected_before_state(self):
        self.input_file.chmod(0o644)
        with self.assertRaises(notifications.NotificationError):
            notifications.configure(self.state, self.store, self.admin, self.input_file)
        self.input_file.chmod(0o600)
        alias = self.input_file.with_name("linked.json")
        alias.symlink_to(self.input_file)
        with self.assertRaises(notifications.NotificationError):
            notifications.configure(self.state, self.store, self.admin, alias)
        for extra in ({"url": "https://evil.example.com/"}, {"include_prompts": True}, {"parse_mode": "HTML"}):
            write_json(self.input_file, {**self.input, **extra})
            with self.assertRaises(notifications.NotificationError):
                notifications.configure(self.state, self.store, self.admin, self.input_file)
        write_private(self.input_file, b'{"schema":1,"schema":1,"kind":"red-magic-alert-telegram"}')
        with self.assertRaises(notifications.NotificationError):
            notifications.configure(self.state, self.store, self.admin, self.input_file)
        self.assertFalse((self.state / "notifications").exists())

    def test_invalid_token_or_noncanonical_target_never_creates_configuration(self):
        for token in (None, True, "123:short", "bot" + TOKEN, TOKEN + "/sendPhoto", TOKEN + "\r\nHost: evil", "0:" + "A" * 35):
            write_json(self.input_file, {**self.input, "bot_token": token})
            with self.subTest(kind="token"), self.assertRaises(notifications.NotificationError):
                notifications.configure(self.state, self.store, self.admin, self.input_file)
        for target in (None, True, 0, 1.0, "@mychannel", "01", "-0", "+123", " 123", "1\n2", 2**52, -(2**52)):
            write_json(self.input_file, {**self.input, "chat_id": target})
            with self.subTest(target=target), self.assertRaises(notifications.NotificationError):
                notifications.configure(self.state, self.store, self.admin, self.input_file)
        self.assertFalse((self.state / "notifications").exists())

    def test_numeric_integer_target_normalizes_and_same_import_preserves_pending(self):
        self.configure(chat_id=int(CHAT))
        before = self.read_config()
        self.alert()
        self.configure(chat_id=CHAT)
        self.assertEqual(before, self.read_config())
        with mock.patch.object(telegram, "send_message", return_value=ACCEPTED):
            self.assertEqual(notifications.dispatch_once(self.state, self.store)["delivered"], 1)

    def test_token_target_disable_and_reenable_changes_start_at_current_watermark(self):
        old = self.alert()
        self.assertEqual(self.configure()["new_alerts_after"], old["id"])
        first = self.read_config()
        old = self.alert()
        self.assertEqual(self.configure(bot_token="987654321:" + "B" * 35)["new_alerts_after"], old["id"])
        second = self.read_config()
        self.assertNotEqual(first["generation"], second["generation"])
        self.configure(chat_id="12345678")
        third = self.read_config()
        self.assertNotEqual(second["generation"], third["generation"])
        self.assertEqual(len(list((self.state / "notifications/keys").iterdir())), 1)
        self.assertFalse(notifications.disable(self.state, self.store, self.admin)["enabled"])
        old = self.alert()
        with mock.patch.object(telegram, "send_message") as send:
            self.assertEqual(notifications.dispatch_once(self.state, self.store)["result"], "disabled")
            self.assertEqual(self.configure()["new_alerts_after"], old["id"])
            self.assertEqual(notifications.dispatch_once(self.state, self.store)["attempted"], 0)
        send.assert_not_called()

    def test_switch_between_legacy_webhook_and_telegram_preserves_compatibility(self):
        self.configure()
        self.alert()
        with mock.patch.object(telegram, "send_message", return_value=ACCEPTED):
            notifications.dispatch_once(self.state, self.store)
        webhook = {"schema": 1, "kind": notifications.INPUT_KIND, "url": "https://alerts.example.com/hook", "signing_secret": "S" * 48}
        write_json(self.input_file, webhook)
        hook_status = notifications.configure(self.state, self.store, self.admin, self.input_file)
        self.assertTrue(hook_status["configuration_valid"])
        self.assertEqual(self.read_config()["schema"], 1)
        self.assertEqual(set(self.read_config()), {"format", "schema", "enabled", "generation", "url", "after_alert_id", "configured_at", "key_sha256"})
        self.alert()
        with mock.patch.object(notifications, "_send_https", return_value=204):
            self.assertEqual(notifications.dispatch_once(self.state, self.store)["delivered"], 1)
        self.assertTrue(self.configure()["configuration_valid"])
        self.assertEqual(self.read_config()["schema"], 2)

    def test_tampered_token_blocks_network(self):
        self.configure()
        config = self.read_config()
        write_private(self.state / "notifications/keys" / (config["generation"] + ".key"), ("98765:" + "Z" * 35).encode())
        self.assertFalse(notifications.status(self.state)["configuration_valid"])
        self.alert()
        with mock.patch.object(telegram, "send_message") as send, self.assertRaises(notifications.NotificationError):
            notifications.dispatch_once(self.state, self.store)
        send.assert_not_called()

    def test_unknown_runtime_channel_and_unbounded_cooldown_block_network(self):
        self.configure()
        config = self.read_config()
        write_json(self.state / "notifications/config.json", {**config, "channel": "other"})
        self.assertFalse(notifications.status(self.state)["configuration_valid"])
        with mock.patch.object(telegram, "send_message") as send, self.assertRaises(notifications.NotificationError):
            notifications.dispatch_once(self.state, self.store)
        send.assert_not_called()
        write_json(self.state / "notifications/config.json", config)
        write_json(self.state / "notifications/delivery.json", {"generation": config["generation"], "last_result": "rate_limited",
                   "last_attempt_at": self.now, "last_success_at": None, "retry_not_before": self.now + 86401})
        self.assertFalse(notifications.status(self.state)["configuration_valid"])
        with mock.patch.object(telegram, "send_message") as send, self.assertRaises(notifications.NotificationError):
            notifications.dispatch_once(self.state, self.store)
        send.assert_not_called()


class TelegramDeliveryTests(TelegramFixture):
    def test_only_new_allowlisted_metadata_is_sent_and_acceptance_is_committed(self):
        self.alert()
        self.configure()
        fresh = self.alert()
        with mock.patch.object(telegram, "send_message", return_value=ACCEPTED) as send:
            self.assertEqual(notifications.dispatch_once(self.state, self.store)["delivered"], 1)
        key, target, payload = send.call_args.args
        self.assertEqual(key, TOKEN.encode())
        self.assertEqual(target, CHAT)
        self.assertEqual(payload["alert"]["id"], fresh["id"])
        self.assertEqual(set(payload["alert"]), {"id", "customer_id", "rule", "severity", "created_at", "last_seen", "count"})
        body = telegram._body(CHAT, payload)
        message = json.loads(body)
        self.assertTrue(message["protect_content"])
        self.assertTrue(message["link_preview_options"]["is_disabled"])
        self.assertFalse(message["allow_paid_broadcast"])
        self.assertNotIn("parse_mode", message)
        self.assertIn(payload["delivery_id"], message["text"])
        for forbidden in ("DO NOT SEND THIS PROMPT", self.admin_token, self.customer_keys["ingest_token"], TOKEN, "wrong-vm"):
            self.assertNotIn(forbidden, body.decode())
        status = notifications.status(self.state)
        self.assertEqual(status["last_result"], "delivered")
        self.assertNotIn(TOKEN, json.dumps(status))
        self.assertNotIn(CHAT, json.dumps(status))
        self.assertEqual(self.store.list_alerts(self.admin)[0]["delivery_status"], "delivered")

    def test_transport_failure_retries_after_restart_with_same_delivery_id(self):
        self.configure()
        self.alert()
        with mock.patch.object(telegram, "send_message", side_effect=notifications.NotificationError("transport_failed")) as failed:
            self.assertEqual(notifications.dispatch_once(self.state, self.store)["failed"], 1)
        delivery = failed.call_args.args[2]["delivery_id"]
        pending = self.store.list_alerts(self.admin)[0]
        self.assertEqual(pending["delivery_attempts"], 1)
        self.now = pending["next_attempt_at"] + 1
        self.store.close()
        with AuditStore(self.state / "data", clock=lambda: self.now) as reopened:
            with mock.patch.object(telegram, "send_message", return_value=ACCEPTED) as send:
                self.assertEqual(notifications.dispatch_once(self.state, reopened)["delivered"], 1)
        self.assertEqual(send.call_args.args[2]["delivery_id"], delivery)

    def test_no_commit_or_platform_proof_is_not_success_and_never_leaks_details(self):
        self.configure()
        self.alert()
        for proof in (200, {"accepted": False, "message_id": 1}, {"accepted": True, "message_id": True}, {"accepted": True, "message_id": 0}):
            with mock.patch.object(telegram, "send_message", return_value=proof):
                self.assertEqual(notifications.dispatch_once(self.state, self.store)["failed"], 1)
            row = self.store.list_alerts(self.admin)[0]
            self.assertEqual(row["delivery_status"], "pending")
            self.now = row["next_attempt_at"] + 1
        with mock.patch.object(telegram, "send_message", return_value=ACCEPTED) as send:
            with mock.patch.object(self.store, "record_alert_delivery", side_effect=AuditError("audit_unavailable", 503)):
                with self.assertRaises(notifications.NotificationError):
                    notifications.dispatch_once(self.state, self.store)
            delivery = send.call_args.args[2]["delivery_id"]
            self.assertEqual(notifications.dispatch_once(self.state, self.store)["delivered"], 1)
            self.assertEqual(send.call_args.args[2]["delivery_id"], delivery)
        receipt = (self.state / "notifications/delivery.json").read_text()
        for value in (TOKEN, CHAT, self.admin_token, "DO NOT SEND THIS PROMPT"):
            self.assertNotIn(value, receipt)

    def test_rate_limit_prefers_server_delay_and_cools_entire_channel_across_restart(self):
        self.configure()
        self.alert()
        self.alert()
        start = self.now
        with mock.patch.object(telegram, "send_message", side_effect=telegram.TelegramRateLimit(90)) as limited:
            result = notifications.dispatch_once(self.state, self.store)
        self.assertEqual(result, {"attempted": 1, "delivered": 0, "failed": 1, "result": "rate_limited"})
        self.assertEqual(limited.call_count, 1)
        delivery = limited.call_args.args[2]["delivery_id"]
        self.assertEqual(notifications.status(self.state)["retry_not_before"], start + 90)
        row = next(x for x in self.store.list_alerts(self.admin) if x["delivery_attempts"])
        self.assertEqual(row["next_attempt_at"], start + 90)
        self.store.close()
        with AuditStore(self.state / "data", clock=lambda: self.now) as reopened:
            with mock.patch.object(telegram, "send_message", return_value=ACCEPTED) as send:
                self.now = start + 89
                self.assertEqual(notifications.dispatch_once(self.state, reopened)["attempted"], 0)
                send.assert_not_called()
                self.now = start + 91
                self.assertEqual(notifications.dispatch_once(self.state, reopened)["delivered"], 2)
                self.assertEqual(send.call_args_list[0].args[2]["delivery_id"], delivery)
        self.assertIsNone(notifications.status(self.state)["retry_not_before"])

    def test_rate_limit_cooldown_survives_database_receipt_failure(self):
        self.configure()
        self.alert()
        with mock.patch.object(telegram, "send_message", side_effect=telegram.TelegramRateLimit(120)):
            with mock.patch.object(self.store, "record_alert_delivery", side_effect=AuditError("audit_unavailable", 503)):
                with self.assertRaises(notifications.NotificationError):
                    notifications.dispatch_once(self.state, self.store)
        with mock.patch.object(telegram, "send_message") as send:
            self.assertEqual(notifications.dispatch_once(self.state, self.store)["result"], "rate_limited")
        send.assert_not_called()

    def test_reconfigured_target_does_not_replay_old_rate_limited_alerts(self):
        self.configure()
        self.alert()
        with mock.patch.object(telegram, "send_message", side_effect=telegram.TelegramRateLimit(3600)):
            notifications.dispatch_once(self.state, self.store)
        new = self.configure(chat_id="12345678")
        self.assertIsNone(new["retry_not_before"])
        with mock.patch.object(telegram, "send_message", return_value=ACCEPTED) as send:
            self.assertEqual(notifications.dispatch_once(self.state, self.store)["attempted"], 0)
            send.assert_not_called()
            self.alert()
            self.assertEqual(notifications.dispatch_once(self.state, self.store)["delivered"], 1)
        self.assertEqual(send.call_args.args[1], "12345678")

    def test_invalid_admin_and_stopped_worker_never_send(self):
        self.configure()
        self.alert()
        stop = threading.Event()
        stop.set()
        with mock.patch.object(telegram, "send_message") as send:
            self.assertEqual(notifications.dispatch_once(self.state, self.store, stop=stop)["result"], "cancelled")
            write_json(self.state / "admin.connection.json", {"schema": 1, "kind": "red-magic-audit-admin", "token": self.customer_keys["customer_token"]})
            with self.assertRaises(notifications.NotificationError) as caught:
                notifications.dispatch_once(self.state, self.store)
            self.assertEqual(caught.exception.reason, "admin_invalid")
        send.assert_not_called()


def metadata():
    return {"schema": 1, "type": "red-magic.alert", "delivery_id": "rm-alert-" + "a" * 64,
            "alert": {"id": 1, "customer_id": "alice", "rule": "binding_mismatch", "severity": "high",
                      "created_at": 1795300000, "last_seen": 1795300001, "count": 2}}


def packet(payload=None, *, code=200, body=None, extra=b""):
    if body is None:
        body = json.dumps(payload if payload is not None else {"ok": True, "result": {"message_id": 123, "chat": {"id": int(CHAT)}}}).encode()
    return (b"HTTP/1.1 " + str(code).encode() + b" Response\r\nContent-Type: application/json\r\nContent-Length: "
            + str(len(body)).encode() + b"\r\n" + extra + b"\r\n" + body)


class TelegramTransportTests(unittest.TestCase):
    def transport(self, response):
        received = bytearray(response)
        raw, secure, context = mock.Mock(), mock.Mock(), mock.Mock()
        def recv(maximum):
            value = bytes(received[:maximum])
            del received[:maximum]
            return value
        secure.recv.side_effect = recv
        context.wrap_socket.return_value = secure
        answers = [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("8.8.8.8", 443))]
        with mock.patch.object(socket, "getaddrinfo", return_value=answers) as dns, \
                mock.patch.object(socket, "socket", return_value=raw) as opened, \
                mock.patch.object(ssl, "SSLContext", return_value=context) as factory:
            result = telegram.send_message(TOKEN.encode(), CHAT, metadata())
        return result, raw, secure, context, dns, opened, factory

    def test_fixed_vetted_ip_tls_hostname_and_minimal_protected_message(self):
        with mock.patch.dict(os.environ, {"HTTPS_PROXY": "http://127.0.0.1:8888", "SSLKEYLOGFILE": "/do-not-write"}):
            result, raw, secure, context, dns, opened, factory = self.transport(packet())
        self.assertEqual(result, ACCEPTED)
        dns.assert_called_once_with("api.telegram.org", 443, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
        raw.connect.assert_called_once_with(("8.8.8.8", 443))
        context.wrap_socket.assert_called_once_with(raw, server_hostname="api.telegram.org")
        factory.assert_called_once_with(ssl.PROTOCOL_TLS_CLIENT)
        context.load_default_certs.assert_called_once_with(ssl.Purpose.SERVER_AUTH)
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)
        request = secure.sendall.call_args.args[0]
        head, body = request.split(b"\r\n\r\n", 1)
        self.assertTrue(head.startswith(("POST /bot" + TOKEN + "/sendMessage HTTP/1.1\r\n").encode()))
        self.assertIn(b"Host: api.telegram.org\r\n", head)
        self.assertEqual(json.loads(body)["chat_id"], int(CHAT))
        self.assertNotIn(TOKEN.encode(), body)
        secure.close.assert_called_once()

    def test_http_200_requires_ok_true_exact_numeric_chat_and_positive_message_id(self):
        variants = [{"ok": False, "description": TOKEN}, {}, {"ok": 1}, {"ok": True, "result": None}]
        for field, value in (("message_id", 0), ("message_id", True), ("message_id", "123"), ("chat", {"id": "-1001234567890"}), ("chat", {"id": 12345}), ("chat", {})):
            current = {"ok": True, "result": {"message_id": 123, "chat": {"id": int(CHAT)}}}
            current["result"][field] = value
            variants.append(current)
        for value in variants:
            with self.subTest(value=value), self.assertRaises(notifications.NotificationError) as caught:
                self.transport(packet(value))
            self.assertEqual(caught.exception.reason, "response_rejected")
            self.assertNotIn(TOKEN, str(caught.exception))

    def test_429_retry_after_is_strict_bounded_and_never_treated_as_acceptance(self):
        for supplied, expected in ((45, 45), (999999999, 86400)):
            with self.assertRaises(telegram.TelegramRateLimit) as caught:
                self.transport(packet({"ok": False, "error_code": 429, "parameters": {"retry_after": supplied}, "description": TOKEN}, code=429))
            self.assertEqual(caught.exception.retry_after, expected)
            self.assertNotIn(TOKEN, str(caught.exception))
        for supplied in (True, "45", 0, -1, None):
            with self.assertRaises(notifications.NotificationError) as caught:
                self.transport(packet({"ok": False, "error_code": 429, "parameters": {"retry_after": supplied}}, code=429))
            self.assertEqual(caught.exception.reason, "response_rejected")

    def test_accepted_platform_response_retains_only_receipt_fields(self):
        body = {"ok": True, "result": {"message_id": 123, "chat": {"id": int(CHAT), "title": TOKEN}, "text": TOKEN}}
        proof = self.transport(packet(body))[0]
        self.assertEqual(proof, ACCEPTED)
        self.assertNotIn(TOKEN, json.dumps(proof))
        self.assertNotIn(CHAT, json.dumps(proof))

    def test_invalid_json_duplicate_keys_and_bounded_bodies_never_succeed(self):
        for raw in (b"not json", b"[]", b'{"ok":true,"ok":false}', b'{"ok":NaN}', b"\xff", b"[" * 2000):
            with self.subTest(raw=raw[:25]), self.assertRaises(notifications.NotificationError) as caught:
                self.transport(packet(body=raw))
            self.assertEqual(caught.exception.reason, "response_rejected")
        with self.assertRaises(notifications.NotificationError):
            self.transport(packet(body=b"x" * (telegram.MAX_RESPONSE_BODY + 1)))

    def test_redirect_compression_duplicate_length_and_truncated_framing_are_rejected(self):
        invalid = [packet(code=302), packet(extra=b"Content-Encoding: gzip\r\n"), packet(extra=b"Content-Length: 1\r\n"),
                   packet(extra=b"Transfer-Encoding: chunked\r\n"), packet()[:-1],
                   b"HTTP/1.1 200 OK\r\n Content-Type: application/json\r\n\r\n{}",
                   b"A" * notifications.MAX_RESPONSE_HEADER]
        for response in invalid:
            with self.subTest(length=len(response)), self.assertRaises(notifications.NotificationError):
                self.transport(response)

    def test_chunked_and_connection_close_json_are_supported_with_bounds(self):
        body = packet().split(b"\r\n\r\n", 1)[1]
        header = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n"
        chunked = header + b"Transfer-Encoding: chunked\r\n\r\n" + hex(len(body))[2:].encode() + b"\r\n" + body + b"\r\n0\r\n\r\n"
        self.assertEqual(self.transport(chunked)[0], ACCEPTED)
        self.assertEqual(self.transport(header + b"\r\n" + body)[0], ACCEPTED)
        for tail in (b"100000\r\n", b"zz\r\n", b"1\r\nxwrong", b"0\r\nSecret: value\r\n\r\n"):
            with self.assertRaises(notifications.NotificationError):
                self.transport(header + b"Transfer-Encoding: chunked\r\n\r\n" + tail)

    def test_mixed_private_dns_and_bad_tls_never_connect_or_fall_back(self):
        answers = [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (address, 443)) for address in ("8.8.8.8", "127.0.0.1")]
        with mock.patch.object(socket, "getaddrinfo", return_value=answers), mock.patch.object(socket, "socket") as opened:
            with self.assertRaises(notifications.NotificationError) as caught:
                telegram.send_message(TOKEN.encode(), CHAT, metadata())
            self.assertEqual(caught.exception.reason, "dns_blocked")
        opened.assert_not_called()
        raw, context = mock.Mock(), mock.Mock()
        context.wrap_socket.side_effect = ssl.SSLCertVerificationError(TOKEN)
        with mock.patch.object(socket, "getaddrinfo", return_value=answers[:1]), mock.patch.object(socket, "socket", return_value=raw) as opened, \
                mock.patch.object(ssl, "SSLContext", return_value=context):
            with self.assertRaises(notifications.NotificationError) as caught:
                telegram.send_message(TOKEN.encode(), CHAT, metadata())
        self.assertEqual(caught.exception.reason, "transport_failed")
        self.assertNotIn(TOKEN, str(caught.exception))
        self.assertEqual(opened.call_count, 1)
        raw.sendall.assert_not_called()
        raw.close.assert_called_once()

    def test_untrusted_metadata_extra_body_or_excess_size_is_refused_before_dns(self):
        invalid = []
        value = metadata();value["alert"]["text"] = "private prompt";invalid.append(value)
        value = metadata();value["alert"]["customer_id"] = TOKEN;invalid.append(value)
        value = metadata();value["alert"]["rule"] = "unknown";invalid.append(value)
        value = metadata();value["alert"]["created_at"] = float("inf");invalid.append(value)
        value = metadata();value["alert"]["count"] = True;invalid.append(value)
        with mock.patch.object(socket, "getaddrinfo") as dns:
            for value in invalid:
                with self.assertRaises(notifications.NotificationError):
                    telegram.send_message(TOKEN.encode(), CHAT, value)
            with mock.patch.object(telegram, "MAX_REQUEST_BODY", 16), self.assertRaises(notifications.NotificationError):
                telegram.send_message(TOKEN.encode(), CHAT, metadata())
        dns.assert_not_called()


@unittest.skipUnless(shutil.which("node"), "Node is required for the delivered notification status UI.")
class TelegramStatusUITests(unittest.TestCase):
    def test_delivered_channel_uses_platform_acceptance_and_rate_limit_is_explicit(self):
        source = audit_ui.PAGE.split("function showNotifications(info)", 1)[1].split("\n", 1)[0]
        script = r'''
const assert=require('node:assert/strict'),box={textContent:''};
const $=()=>box,moment=value=>'time:'+String(value);
''' + "function showNotifications(info)" + source + r'''
showNotifications({configuration_valid:true,enabled:true,channel:'telegram',destination_host:'api.telegram.org',last_result:'delivered',last_success_at:123});
assert.match(box.textContent,/Telegram 受理/);assert.match(box.textContent,/不代表已阅读/);
showNotifications({configuration_valid:true,enabled:true,channel:'telegram',destination_host:'api.telegram.org',last_result:'rate_limited',retry_not_before:456});
assert.match(box.textContent,/暂时限流/);assert.match(box.textContent,/time:456/);
showNotifications({configuration_valid:true,enabled:false,configured:false});
assert.match(box.textContent,/HTTPS 或 Telegram/);
process.stdout.write('PASS notification status\n');
'''
        result = subprocess.run([shutil.which("node"), "-e", script], capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.strip(), "PASS notification status")


if __name__ == "__main__":
    unittest.main()
