"""Real durable audit notifications with stub transport, never external sends."""
import hashlib
import hmac
import json
import os
from pathlib import Path
import socket
import ssl
import tempfile
import threading
import time
import unittest
from unittest import mock

from provisioning import audit_notifications as notifications
from provisioning.common import lock, write_json, write_private
from provisioning.message_audit import AuditError, AuditStore


class NotificationFixture(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.state = Path(self.temporary.name) / "audit"
        self.state.mkdir(mode=0o700)
        self.now = 1795300000.0
        self.store = AuditStore(self.state / "data", create=True, clock=lambda: self.now)
        self.addCleanup(self.store.close)
        self.admin_token = self.store.create_admin_token()
        self.admin = self.store.authenticate(self.admin_token)
        self.customer_keys = self.store.create_customer("alice", "Alice", "vm-alice")
        self.customer = self.store.authenticate(self.customer_keys["customer_token"])
        self.ingest = self.store.authenticate(self.customer_keys["ingest_token"])
        self.store.consent(self.customer, self.store.policy(self.customer)["policy_hash"], True)
        write_json(self.state / "admin.connection.json", {"schema": 1, "kind": "red-magic-audit-admin", "token": self.admin_token})
        self.input_file = Path(self.temporary.name) / "notifications.json"
        self.input = {"schema": 1, "kind": "red-magic-alert-webhook", "url": "https://alerts.example.com/private-hook", "signing_secret": "a" * 48}
        write_json(self.input_file, self.input)

    def configure(self, **updates):
        self.input.update(updates)
        write_json(self.input_file, self.input)
        return notifications.configure(self.state, self.store, self.admin, self.input_file)

    def alert(self, *, window=True):
        if window:
            self.now += 301
        with self.assertRaises(AuditError):
            self.store.ingest(self.ingest, {"event_id": "event-" + str(int(self.now)), "session_id": "one",
                                           "kind": "message", "binding_id": "wrong-vm", "text": "DO NOT SEND THIS PROMPT",
                                           "capture_protocol": "red-magic-visible-transcript-v1"})
        return self.store.list_alerts(self.admin)[0]

    def read_config(self):
        return json.loads((self.state / "notifications/config.json").read_bytes())


class ConfigurationTests(NotificationFixture):
    def test_status_unknown_path_is_read_only(self):
        absent = Path(self.temporary.name) / "missing"
        value = notifications.status(absent)
        self.assertEqual(value["last_result"], "unconfigured")
        self.assertFalse(value["enabled"])
        self.assertFalse(absent.exists())

    def test_private_configuration_separates_key_and_sanitizes_status(self):
        value = self.configure()
        self.assertTrue(value["enabled"])
        self.assertEqual(value["destination_host"], "alerts.example.com")
        self.assertNotIn("private-hook", json.dumps(value))
        self.assertNotIn("a" * 48, json.dumps(value))
        config = self.read_config()
        self.assertNotIn("signing_secret", config)
        key = self.state / "notifications/keys" / (config["generation"] + ".key")
        self.assertEqual(key.read_bytes(), b"a" * 48)
        self.assertEqual(key.stat().st_mode & 0o777, 0o600)
        self.assertEqual(key.parent.stat().st_mode & 0o777, 0o700)

    def test_new_destination_skips_existing_alerts(self):
        old = self.alert()
        value = self.configure()
        self.assertEqual(value["new_alerts_after"], old["id"])
        with mock.patch.object(notifications, "_send_https") as transport:
            self.assertEqual(notifications.dispatch_once(self.state, self.store)["attempted"], 0)
        transport.assert_not_called()
        self.assertEqual(self.store.list_alerts(self.admin)[0]["delivery_status"], "pending")

    def test_same_enabled_configuration_keeps_generation_and_pending_alerts(self):
        self.configure()
        before = self.read_config()
        self.alert()
        self.configure()
        self.assertEqual(before, self.read_config())
        with mock.patch.object(notifications, "_send_https", return_value=204):
            self.assertEqual(notifications.dispatch_once(self.state, self.store)["delivered"], 1)

    def test_destination_or_key_change_starts_new_generation_and_watermark(self):
        self.configure()
        previous = self.read_config()
        old = self.alert()
        value = self.configure(signing_secret="b" * 48)
        changed = self.read_config()
        self.assertNotEqual(previous["generation"], changed["generation"])
        self.assertEqual(value["new_alerts_after"], old["id"])
        self.assertEqual(len(list((self.state / "notifications/keys").iterdir())), 1)
        self.configure(url="https://other.example.com/notify")
        self.assertNotEqual(changed["generation"], self.read_config()["generation"])

    def test_disable_preserves_audit_alerts_and_reenable_skips_disabled_period(self):
        self.configure()
        disabled = notifications.disable(self.state, self.store, self.admin)
        self.assertEqual(disabled["last_result"], "disabled")
        self.assertFalse(disabled["enabled"])
        old = self.alert()
        with mock.patch.object(notifications, "_send_https") as transport:
            self.assertEqual(notifications.dispatch_once(self.state, self.store)["result"], "disabled")
        transport.assert_not_called()
        self.assertEqual(self.configure()["new_alerts_after"], old["id"])
        self.assertEqual(self.store.stats(self.admin)["open_alerts"], 1)

    def test_only_authenticated_local_admin_can_configure_or_disable(self):
        for who in (self.customer, self.ingest, {"role": "admin"}, dict(self.customer, role="admin")):
            with self.subTest(who=who.get("role")):
                with self.assertRaises(notifications.NotificationError) as caught:
                    notifications.configure(self.state, self.store, who, self.input_file)
                self.assertEqual(caught.exception.reason, "admin_invalid")
                with self.assertRaises(notifications.NotificationError):
                    notifications.disable(self.state, self.store, who)
        self.assertFalse((self.state / "notifications").exists())

    def test_configuration_rejects_public_input_and_unknown_fields(self):
        self.input_file.chmod(0o644)
        with self.assertRaises(notifications.NotificationError):
            notifications.configure(self.state, self.store, self.admin, self.input_file)
        self.input_file.chmod(0o600)
        self.input["include_prompts"] = True
        write_json(self.input_file, self.input)
        with self.assertRaises(notifications.NotificationError):
            notifications.configure(self.state, self.store, self.admin, self.input_file)
        self.assertFalse((self.state / "notifications").exists())

    def test_corrupt_or_missing_signing_key_never_sends(self):
        self.configure()
        config = self.read_config()
        key = self.state / "notifications/keys" / (config["generation"] + ".key")
        write_private(key, b"b" * 48)
        self.assertFalse(notifications.status(self.state)["configuration_valid"])
        self.alert()
        with mock.patch.object(notifications, "_send_https") as transport:
            with self.assertRaises(notifications.NotificationError):
                notifications.dispatch_once(self.state, self.store)
        transport.assert_not_called()

    def test_mismatched_state_is_not_reused(self):
        with self.assertRaises(notifications.NotificationError) as caught:
            notifications.configure(Path(self.temporary.name) / "other", self.store, self.admin, self.input_file)
        self.assertEqual(caught.exception.reason, "state_invalid")

    def test_concurrent_reconfiguration_cannot_change_inflight_destination(self):
        self.configure()
        self.alert()
        seen = []

        def transport(url, body, headers, **kwargs):
            seen.append(url)
            with self.assertRaises(notifications.NotificationError):
                self.configure(url="https://other.example.com/notify")
            return 204

        with mock.patch.object(notifications, "_send_https", side_effect=transport):
            self.assertEqual(notifications.dispatch_once(self.state, self.store)["delivered"], 1)
        self.assertEqual(seen, ["https://alerts.example.com/private-hook"])
        self.assertEqual(self.read_config()["url"], seen[0])


class DeliveryTests(NotificationFixture):
    def test_signed_payload_contains_only_allowlisted_metadata(self):
        self.configure()
        alert = self.alert()
        with mock.patch.object(notifications, "_send_https", return_value=204) as transport:
            result = notifications.dispatch_once(self.state, self.store)
        self.assertEqual(result["delivered"], 1)
        url, body, headers = transport.call_args.args
        payload = json.loads(body)
        self.assertEqual(payload["alert"]["id"], alert["id"])
        self.assertEqual(set(payload["alert"]), {"id", "customer_id", "rule", "severity", "created_at", "last_seen", "count"})
        self.assertEqual(payload["delivery_id"], headers["X-Red-Magic-Delivery"])
        signed = headers["X-Red-Magic-Timestamp"].encode() + b"." + body
        expected = "v1=" + hmac.new(b"a" * 48, signed, hashlib.sha256).hexdigest()
        self.assertTrue(hmac.compare_digest(expected, headers["X-Red-Magic-Signature"]))
        for forbidden in ("DO NOT SEND THIS PROMPT", self.admin_token, self.customer_keys["ingest_token"], "a" * 48, "wrong-vm"):
            self.assertNotIn(forbidden.encode(), body)
            self.assertNotIn(forbidden, json.dumps(headers))
        self.assertEqual(self.store.list_alerts(self.admin)[0]["delivery_status"], "delivered")

    def test_retry_is_durable_bounded_and_has_stable_delivery_id(self):
        self.configure()
        self.alert()
        with mock.patch.object(notifications, "_send_https", side_effect=notifications.NotificationError("transport_failed")) as failed:
            first = notifications.dispatch_once(self.state, self.store)
        self.assertEqual(first["failed"], 1)
        original_id = failed.call_args.args[2]["X-Red-Magic-Delivery"]
        old_timestamp = failed.call_args.args[2]["X-Red-Magic-Timestamp"]
        pending = self.store.list_alerts(self.admin)[0]
        self.assertEqual(pending["delivery_attempts"], 1)
        self.assertGreater(pending["next_attempt_at"], self.now)
        with mock.patch.object(notifications, "_send_https") as immediate:
            self.assertEqual(notifications.dispatch_once(self.state, self.store)["attempted"], 0)
        immediate.assert_not_called()
        self.now = pending["next_attempt_at"] + 1
        self.store.close()
        with AuditStore(self.state / "data", clock=lambda: self.now) as reopened:
            with mock.patch.object(notifications, "_send_https", return_value=200) as accepted:
                self.assertEqual(notifications.dispatch_once(self.state, reopened)["delivered"], 1)
            self.assertEqual(accepted.call_args.args[2]["X-Red-Magic-Delivery"], original_id)
            self.assertNotEqual(accepted.call_args.args[2]["X-Red-Magic-Timestamp"], old_timestamp)
        self.assertEqual(notifications.status(self.state)["last_success_at"], self.now)

    def test_receipt_commit_failure_does_not_claim_delivered_and_can_deduplicate(self):
        self.configure()
        self.alert()
        with mock.patch.object(notifications, "_send_https", return_value=204) as accepted:
            with mock.patch.object(self.store, "record_alert_delivery", side_effect=AuditError("audit_unavailable", 503)):
                with self.assertRaises(notifications.NotificationError):
                    notifications.dispatch_once(self.state, self.store)
            first_id = accepted.call_args.args[2]["X-Red-Magic-Delivery"]
            self.assertEqual(self.store.list_alerts(self.admin)[0]["delivery_status"], "pending")
            self.assertEqual(notifications.dispatch_once(self.state, self.store)["delivered"], 1)
            self.assertEqual(accepted.call_args.args[2]["X-Red-Magic-Delivery"], first_id)

    def test_cancelled_delivery_never_commits_ack_or_uses_another_connection(self):
        self.configure()
        self.alert()
        stop = threading.Event()

        def transport(*args, **kwargs):
            stop.set()
            return 204

        with mock.patch.object(notifications, "_send_https", side_effect=transport):
            result = notifications.dispatch_once(self.state, self.store, stop=stop)
        self.assertEqual(result["result"], "cancelled")
        self.assertEqual(self.store.list_alerts(self.admin)[0]["delivery_status"], "pending")

    def test_one_dispatcher_lock_prevents_duplicate_parallel_delivery(self):
        self.configure()
        self.alert()
        with lock(self.state / "notifications/operation-lock"):
            with mock.patch.object(notifications, "_send_https") as transport:
                with self.assertRaises(notifications.NotificationError) as caught:
                    notifications.dispatch_once(self.state, self.store)
        self.assertEqual(caught.exception.reason, "delivery_busy")
        transport.assert_not_called()

    def test_batch_cap_and_failure_do_not_starve_later_alerts(self):
        self.configure()
        for _ in range(notifications.MAX_BATCH + 1):
            self.alert()
        responses = [notifications.NotificationError("dns_failed")] + [204] * (notifications.MAX_BATCH - 1)
        with mock.patch.object(notifications, "_send_https", side_effect=responses):
            value = notifications.dispatch_once(self.state, self.store)
        self.assertEqual(value["attempted"], notifications.MAX_BATCH)
        self.assertEqual(value["failed"], 1)
        self.assertEqual(value["delivered"], notifications.MAX_BATCH - 1)
        with mock.patch.object(notifications, "_send_https", return_value=204):
            self.assertEqual(notifications.dispatch_once(self.state, self.store)["delivered"], 1)

    def test_missing_or_wrong_admin_file_never_uses_customer_credential(self):
        self.configure()
        self.alert()
        write_json(self.state / "admin.connection.json", {"schema": 1, "kind": "red-magic-audit-admin", "token": self.customer_keys["customer_token"]})
        with mock.patch.object(notifications, "_send_https") as transport:
            with self.assertRaises(notifications.NotificationError) as caught:
                notifications.dispatch_once(self.state, self.store)
        self.assertEqual(caught.exception.reason, "admin_invalid")
        transport.assert_not_called()

    def test_status_and_receipts_do_not_expose_receiver_error_details(self):
        self.configure()
        self.alert()
        with mock.patch.object(notifications, "_send_https", side_effect=notifications.NotificationError("response_rejected")):
            notifications.dispatch_once(self.state, self.store)
        value = notifications.status(self.state)
        self.assertEqual(value["last_result"], "response_rejected")
        raw = (self.state / "notifications/delivery.json").read_text()
        self.assertNotIn("private-hook", raw)
        self.assertNotIn("a" * 48, raw)
        self.assertNotIn(self.admin_token, raw)


class TransportTests(unittest.TestCase):
    def test_url_requires_https_plain_dns_and_no_secret_query_or_credentials(self):
        invalid = ["http://alerts.example.com/h", "https://127.0.0.1/h", "https://[::1]/h", "https://localhost/h",
                   "https://public.local/h", "https://example.com:444/h", "https://user:secret@example.com/h",
                   "https://example.com/h?key=secret", "https://example.com/h#secret", "https://example.com/h?",
                   "https://example.com/h#", "https://example.com/%0d%0aHost:x", "https://example.com/\\a",
                   "https://example.com//evil", "https://example.com/has space", "https://example.com/%q0",
                   "https://EXAMPLE.com/h", "https://2130706433/h", "https://example.com./h"]
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(notifications.NotificationError):
                notifications.normalize_url(value)
        self.assertEqual(notifications.normalize_url("https://example.com:443"), "https://example.com/")

    def test_private_reserved_transition_and_multicast_addresses_are_denied(self):
        for value in ("127.0.0.1", "10.0.0.1", "172.16.0.1", "192.168.1.1", "100.64.0.1", "169.254.169.254",
                      "0.0.0.0", "192.0.2.1", "224.0.0.1", "255.255.255.255", "::1", "::", "fc00::1", "fe80::1",
                      "ff02::1", "2001:db8::1", "::ffff:8.8.8.8", "64:ff9b::a00:1", "2002:7f00:1::1"):
            with self.subTest(value=value):
                self.assertFalse(notifications._public_address(value))
        self.assertTrue(notifications._public_address("8.8.8.8"))
        self.assertTrue(notifications._public_address("2606:4700:4700::1111"))

    def test_mixed_public_and_private_dns_answers_are_denied(self):
        answers = [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("8.8.8.8", 443)),
                   (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", 443))]
        with mock.patch.object(socket, "getaddrinfo", return_value=answers), mock.patch.object(socket, "socket") as connection:
            with self.assertRaises(notifications.NotificationError) as caught:
                notifications._send_https("https://alerts.example.com/notify", b"{}", {})
        self.assertEqual(caught.exception.reason, "dns_blocked")
        connection.assert_not_called()

    def test_stalled_resolver_is_bounded_and_does_not_accumulate_threads(self):
        release = threading.Event()
        finished = threading.Event()

        def slow(*args, **kwargs):
            release.wait(2)
            finished.set()
            return []

        try:
            with mock.patch.object(socket, "getaddrinfo", side_effect=slow) as resolver:
                for _ in range(2):
                    with self.assertRaises(notifications.NotificationError) as caught:
                        notifications._resolve("alerts.example.com", time.monotonic() + 0.05)
                    self.assertEqual(caught.exception.reason, "dns_timeout")
                self.assertEqual(resolver.call_count, 1)
        finally:
            release.set()
            self.assertTrue(finished.wait(1))
            with notifications._DNS_GATE:
                pass

    def run_transport(self, response, **extra):
        answers = [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("8.8.8.8", 443))]
        raw = mock.Mock()
        secure = mock.Mock()
        secure.recv.side_effect = response if isinstance(response, list) else [response]
        context = mock.Mock()
        context.wrap_socket.return_value = secure
        with mock.patch.object(socket, "getaddrinfo", return_value=answers) as resolver, \
                mock.patch.object(socket, "socket", return_value=raw) as created, \
                mock.patch.object(ssl, "SSLContext", return_value=context) as factory:
            result = notifications._send_https("https://alerts.example.com/private-hook", b"{}", {"X-Red-Magic-Timestamp": "12"}, **extra)
        return result, raw, secure, context, resolver, created, factory

    def test_connects_vetted_numeric_ip_once_and_verifies_original_tls_hostname(self):
        with mock.patch.dict(os.environ, {"HTTPS_PROXY": "http://127.0.0.1:8888", "SSLKEYLOGFILE": "/do-not-write"}):
            result, raw, secure, context, resolver, created, factory = self.run_transport(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
        self.assertEqual(result, 204)
        raw.connect.assert_called_once_with(("8.8.8.8", 443))
        resolver.assert_called_once_with("alerts.example.com", 443, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP)
        context.wrap_socket.assert_called_once_with(raw, server_hostname="alerts.example.com")
        factory.assert_called_once_with(ssl.PROTOCOL_TLS_CLIENT)
        context.load_default_certs.assert_called_once_with(ssl.Purpose.SERVER_AUTH)
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)
        secure.close.assert_called_once()
        request = secure.sendall.call_args.args[0]
        self.assertIn(b"POST /private-hook HTTP/1.1\r\n", request)
        self.assertIn(b"Host: alerts.example.com\r\n", request)

    def test_redirects_error_status_malformed_and_oversize_headers_never_succeed(self):
        responses = [b"HTTP/1.1 302 Found\r\nLocation: https://127.0.0.1/\r\n\r\n",
                     b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\r\n",
                     b"HTTP/1.1 500 Failed\r\nContent-Length: 0\r\n\r\n",
                     b"HTTP/1.1 200 OK\r\nInvalid\r\n\r\n", b"HTTP/1.1 200 OK\r\n Folded: value\r\n\r\n",
                     b"HTTP/2 200\r\n\r\n", [b"A" * 1024] * 16]
        for response in responses:
            with self.subTest(response=str(response)[:50]), self.assertRaises(notifications.NotificationError) as caught:
                self.run_transport(response)
            self.assertEqual(caught.exception.reason, "response_rejected")

    def test_tls_failure_never_falls_back_to_plaintext_or_unverified_context(self):
        answers = [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("8.8.8.8", 443))]
        raw = mock.Mock()
        context = mock.Mock()
        context.wrap_socket.side_effect = ssl.SSLCertVerificationError("private receiver detail")
        with mock.patch.object(socket, "getaddrinfo", return_value=answers), \
                mock.patch.object(socket, "socket", return_value=raw) as created, \
                mock.patch.object(ssl, "SSLContext", return_value=context):
            with self.assertRaises(notifications.NotificationError) as caught:
                notifications._send_https("https://alerts.example.com/path", b"{}", {})
        self.assertEqual(caught.exception.reason, "transport_failed")
        self.assertNotIn("private receiver detail", str(caught.exception))
        self.assertEqual(created.call_count, 1)
        raw.sendall.assert_not_called()
        raw.close.assert_called_once()

    def test_actual_tls_context_ignores_environment_keylog_file(self):
        answers = [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("8.8.8.8", 443))]
        contexts = []
        secure = mock.Mock()
        secure.recv.return_value = b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n"

        def wrap_socket(context, raw, *, server_hostname):
            contexts.append(context)
            self.assertEqual(server_hostname, "alerts.example.com")
            return secure

        with tempfile.TemporaryDirectory() as directory:
            keylog = Path(directory) / "tls-secrets.txt"
            with mock.patch.dict(os.environ, {"SSLKEYLOGFILE": str(keylog)}), \
                    mock.patch.object(socket, "getaddrinfo", return_value=answers), \
                    mock.patch.object(socket, "socket", return_value=mock.Mock()), \
                    mock.patch.object(ssl.SSLContext, "wrap_socket", autospec=True, side_effect=wrap_socket):
                self.assertEqual(notifications._send_https("https://alerts.example.com/hook", b"{}", {}), 204)
            self.assertFalse(keylog.exists())
            self.assertIsNone(contexts[0].keylog_filename)
            self.assertEqual(contexts[0].verify_mode, ssl.CERT_REQUIRED)
            self.assertTrue(contexts[0].check_hostname)


class WorkerTests(NotificationFixture):
    def test_unconfigured_worker_remains_lightweight_and_stops(self):
        worker = notifications.NotificationWorker(self.state, self.store, interval=0.05)
        with mock.patch.object(notifications, "AuditStore") as opened:
            worker.start()
            worker.close()
        opened.assert_not_called()
        self.assertFalse(worker.status()["worker_running"])
        self.assertFalse((self.state / "notifications").exists())

    def test_worker_picks_up_configuration_and_never_uses_http_store_for_dispatch(self):
        worker = notifications.NotificationWorker(self.state, self.store, interval=0.05)
        done = threading.Event()
        dispatched = []

        def dispatch(state, store, **kwargs):
            dispatched.append(store)
            self.assertIsNot(store, self.store)
            self.assertEqual(store.directory, self.store.directory)
            done.set()
            return {"result": "idle"}

        with mock.patch.object(notifications, "dispatch_once", side_effect=dispatch):
            worker.start()
            self.configure()
            self.assertTrue(done.wait(2))
            worker.close()
        self.assertTrue(dispatched)
        self.assertFalse(worker.status()["worker_running"])

    def test_worker_close_is_bounded_and_http_store_can_close_during_delivery(self):
        self.configure()
        self.alert()
        entered, release, finished = threading.Event(), threading.Event(), threading.Event()

        def dispatch(state, store, **kwargs):
            entered.set()
            release.wait(3)
            self.assertFalse(store._db is None)
            self.assertTrue(kwargs["stop"].is_set())
            finished.set()
            return {"result": "cancelled"}

        worker = notifications.NotificationWorker(self.state, self.store, interval=0.05)
        try:
            with mock.patch.object(notifications, "dispatch_once", side_effect=dispatch):
                worker.start()
                self.assertTrue(entered.wait(2))
                started = time.monotonic()
                worker.close()
                self.assertLess(time.monotonic() - started, 1.5)
                self.store.close()
                release.set()
                self.assertTrue(finished.wait(1))
                worker.close()
        finally:
            release.set()
            worker.close()
        self.assertFalse(worker.status()["worker_running"])

    def test_thread_start_failure_is_safe_and_nonfatal(self):
        worker = notifications.NotificationWorker(self.state, self.store)
        with mock.patch.object(threading.Thread, "start", side_effect=RuntimeError("internal detail")):
            result = worker.start()
        self.assertFalse(result["worker_running"])
        self.assertEqual(result["worker_result"], "worker_unavailable")
        worker.close()


if __name__ == "__main__":
    unittest.main()
