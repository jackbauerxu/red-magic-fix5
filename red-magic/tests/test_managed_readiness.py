"""Real loopback protocol checks without a model, provider or public network."""
import base64
import hashlib
import json
import os
from pathlib import Path
import socket
import socketserver
import struct
import tempfile
import threading
import time
import unittest
from unittest import mock

from integrations.cc_desk import COMMIT
from provisioning import managed_readiness as readiness
from provisioning.common import private_dir, write_json, write_private


def _exact(connection, count):
    result = bytearray()
    while len(result) < count:
        data = connection.recv(count - len(result))
        if not data:
            raise EOFError()
        result.extend(data)
    return bytes(result)


def _request(connection):
    raw = bytearray()
    while b"\r\n\r\n" not in raw:
        raw.extend(_exact(connection, 1))
        if len(raw) > 16384:
            raise ValueError()
    lines = bytes(raw).decode("ascii").split("\r\n")
    return lines[0], dict(line.split(": ", 1) for line in lines[1:] if line)


def _receive_frame(connection):
    first, second = _exact(connection, 2)
    length = second & 0x7f
    if length == 126:
        length = struct.unpack("!H", _exact(connection, 2))[0]
    elif length == 127:
        length = struct.unpack("!Q", _exact(connection, 8))[0]
    if length > 4096:
        raise ValueError()
    mask = _exact(connection, 4) if second & 0x80 else None
    raw = _exact(connection, length)
    if mask:
        raw = bytes(value ^ mask[index % 4] for index, value in enumerate(raw))
    return first & 0x0f, raw, mask is not None


def _frame(body, *, opcode=1, final=True):
    first = bytes([(0x80 if final else 0) | opcode])
    if len(body) < 126:
        return first + bytes([len(body)]) + body
    if len(body) <= 65535:
        return first + b"\x7e" + struct.pack("!H", len(body)) + body
    return first + b"\x7f" + struct.pack("!Q", len(body)) + body


class _Server(socketserver.ThreadingTCPServer):
    daemon_threads = True
    block_on_close = False
    allow_reuse_address = False

    def handle_error(self, request, client_address):
        # Test fixtures intentionally observe client refusal/early shutdown.
        pass


class ReadinessFixture(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.state = private_dir(Path(self.temporary.name) / "state")
        self.token = "rm_admin_" + "a" * 43
        self.workspace_token = "workspace-private-fixture-" + "x" * 40
        self.requests = []
        self.frames = []

    def server(self, operation):
        class Handler(socketserver.BaseRequestHandler):
            def handle(inner):
                inner.request.settimeout(2)
                operation(inner.request)
        server = _Server(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=lambda: server.serve_forever(poll_interval=.01), daemon=True)
        thread.start()
        def close():
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
        self.addCleanup(close)
        return server.server_address[1]

    def audit_config(self, port):
        write_json(self.state / "installation.json", {"schema": 1, "kind": "red-magic-audit-installation-v1",
            "state_dir": str(self.state), "status": "prepared", "port": port})
        write_json(self.state / "admin.connection.json", {"schema": 1, "kind": "red-magic-audit-admin",
            "token": self.token, "portal_url": "https://public-audit.example.com"})

    def desk_config(self, port, *, built=True):
        private_dir(self.state / "instance")
        write_json(self.state / "instance/instance.json", {"schema": 1, "format": "red-magic-desk-instance-v1",
            "commit": COMMIT, "port": port, "build_complete": built})
        write_private(self.state / "instance/secrets/workspace.key", self.workspace_token + "\n")
        write_private(self.state / "instance/source/apps/server/web/index.html", "<!doctype html><title>Red Magic</title>")

    def audit_response(self, *, code=200, changes=None, malformed=None, raw_headers=None):
        def handle(connection):
            line, headers = _request(connection)
            self.requests.append((line, headers))
            value = {"schema": 1, "service": "red-magic-audit", "status": "ready",
                "nonce": headers.get("X-Red-Magic-Probe"), "installation_id": readiness.installation_id(self.state),
                "admin_authenticated": True, "storage_readable": True, "retention_ok": True}
            value.update(changes or {})
            body = malformed if malformed is not None else json.dumps({"ok": True, "result": value}).encode()
            response = raw_headers or ("Content-Type: application/json\r\nContent-Length: " + str(len(body)) + "\r\n").encode()
            connection.sendall(("HTTP/1.1 " + str(code) + " Test\r\n").encode() + response + b"Connection: close\r\n\r\n" + body)
        return handle

    def ws_response(self, *, changes=None, error=None, fragments=False, before=None, wrong_accept=False, accept_bytes=None, extra_headers=b"", response_frame=None):
        def handle(connection):
            line, headers = _request(connection)
            self.requests.append((line, headers))
            accept = base64.b64encode(hashlib.sha1(headers["Sec-WebSocket-Key"].encode() + readiness.WS_GUID).digest())
            if wrong_accept:
                accept = b"not-the-client-challenge"
            if accept_bytes is not None:
                accept = accept_bytes
            connection.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "
                + accept + b"\r\n" + extra_headers + b"\r\n")
            kind, raw, masked = _receive_frame(connection)
            value = json.loads(raw)
            self.frames.append((kind, value, masked))
            self.assertEqual(value["token"], self.workspace_token)
            reply = error or {"type": "ready", "protocolVersion": 28, "adapter": "claude-code",
                "connectionId": "private-connection-id", "sessions": [{"title": "DO-NOT-DISCLOSE", "secret": "PRIVATE_SESSION"}],
                "historyId": "do-not-disclose-history-id"}
            reply.update(changes or {})
            encoded = json.dumps(reply).encode()
            if before:
                connection.sendall(before)
                if before[0] & 0x0f == 9:
                    pong_kind, pong, _ = _receive_frame(connection)
                    self.frames.append((pong_kind, pong.decode(), True))
            if response_frame is not None:
                connection.sendall(response_frame)
            elif fragments:
                connection.sendall(_frame(encoded[:15], final=False) + _frame(encoded[15:], opcode=0))
            else:
                connection.sendall(_frame(encoded))
            try:
                kind, raw, masked = _receive_frame(connection)
                self.frames.append((kind, json.loads(raw), masked))
                kind, raw, masked = _receive_frame(connection)
                self.frames.append((kind, raw.hex(), masked))
            except (OSError, EOFError, ValueError):
                pass
        return handle


class AuditReadinessTests(ReadinessFixture):
    def test_real_http_health_auth_identity_and_nonce(self):
        self.audit_config(self.server(self.audit_response()))
        result = readiness.check(self.state, "audit")
        self.assertEqual(result["status"], "ready", result)
        self.assertTrue(result["application_ready_verified"])
        self.assertTrue(result["authenticated"])
        self.assertTrue(result["installation_identity_verified"])
        self.assertTrue(result["storage_readable"])
        line, headers = self.requests[0]
        self.assertEqual(line, "GET /v1/health HTTP/1.1")
        self.assertEqual(headers["Authorization"], "Bearer " + self.token)
        self.assertRegex(headers["X-Red-Magic-Probe"], "^[a-f0-9]{32}$")
        self.assertNotIn(self.token, json.dumps(result))
        for field in ("runtime_checked", "model_called", "provider_checked", "public_endpoint_checked", "customer_consent_checked", "source_integrity_checked"):
            self.assertFalse(result[field])

    def test_bare_health_success_cannot_substitute_for_authenticated_health(self):
        self.audit_config(self.server(self.audit_response(malformed=b'{"status":"ok"}')))
        result = readiness.check(self.state, "audit")
        self.assertFalse(result["application_ready_verified"])
        self.assertEqual(result["reason"], "protocol_mismatch")

    def test_nonce_and_installation_must_both_match(self):
        for changes in ({"nonce": "0" * 32}, {"installation_id": "0" * 64}):
            with self.subTest(changes=changes):
                self.audit_config(self.server(self.audit_response(changes=changes)))
                result = readiness.check(self.state, "audit")
                self.assertFalse(result["authenticated"])
                self.assertEqual(result["reason"], "protocol_mismatch")

    def test_authorized_but_failed_retention_is_degraded(self):
        self.audit_config(self.server(self.audit_response(changes={"status": "degraded", "retention_ok": False})))
        result = readiness.check(self.state, "audit")
        self.assertEqual(result["reason"], "maintenance_degraded")
        self.assertTrue(result["authenticated"])
        self.assertFalse(result["application_ready_verified"])

    def test_inconsistent_health_booleans_are_not_trusted(self):
        for changes in ({"storage_readable": False}, {"admin_authenticated": 1}, {"retention_ok": 1}, {"status": "ready", "retention_ok": False}):
            with self.subTest(changes=changes):
                self.audit_config(self.server(self.audit_response(changes=changes)))
                result = readiness.check(self.state, "audit")
                self.assertEqual(result["reason"], "protocol_mismatch")

    def test_malformed_health_status_types_are_response_errors_not_local_config_errors(self):
        for status in ([], {}, None, 0, True):
            with self.subTest(status=status):
                self.audit_config(self.server(self.audit_response(changes={"status": status})))
                result = readiness.check(self.state, "audit")
                self.assertEqual(result["reason"], "response_invalid", result)
                self.assertFalse(result["application_ready_verified"])

    def test_body_deadline_failure_is_not_rewritten_as_json_error(self):
        self.audit_config(self.server(self.audit_response()))
        with mock.patch.object(readiness._Connection, "receive",
                               side_effect=readiness.ReadinessError("check_timed_out")):
            result = readiness.check(self.state, "audit")
        self.assertEqual(result["reason"], "check_timed_out", result)
        self.assertFalse(result["application_ready_verified"])

    def test_budget_expiring_during_successful_json_parse_cannot_report_ready(self):
        self.audit_config(self.server(self.audit_response()))
        real_clock, real_json = time.monotonic, readiness.json_object
        offset = [0]
        def parse_then_advance_clock(raw):
            value = real_json(raw)
            if isinstance(value.get("result"), dict) and value["result"].get("service") == "red-magic-audit":
                # Simulate processing consuming the remaining network budget,
                # without an actual sleep or additional remote request.
                offset[0] += 10
            return value
        with mock.patch.object(readiness, "json_object", side_effect=parse_then_advance_clock), \
                mock.patch.object(readiness.time, "monotonic", side_effect=lambda: real_clock() + offset[0]):
            result = readiness.check(self.state, "audit")
        self.assertEqual(offset[0], 10)
        self.assertTrue(result["authenticated"])
        self.assertTrue(result["protocol_verified"])
        self.assertEqual(result["reason"], "check_timed_out", result)
        self.assertFalse(result["application_ready_verified"])

    def test_auth_refusal_and_old_service_are_distinct(self):
        for code, reason in ((401, "authentication_failed"), (403, "authentication_failed"), (404, "health_protocol_unavailable"), (503, "service_unavailable")):
            with self.subTest(code=code):
                self.audit_config(self.server(self.audit_response(code=code)))
                self.assertEqual(readiness.check(self.state, "audit")["reason"], reason)

    def test_redirect_never_sends_admin_credential_elsewhere(self):
        self.audit_config(self.server(self.audit_response(code=302, raw_headers=b"Location: https://unrelated.example/secret\r\nContent-Length: 0\r\n")))
        with mock.patch("socket.getaddrinfo", side_effect=AssertionError("no DNS")):
            result = readiness.check(self.state, "audit")
        self.assertFalse(result["application_ready_verified"])
        self.assertEqual(len(self.requests), 1)

    def test_duplicate_json_headers_chunked_and_oversized_bodies_are_rejected(self):
        responses = [self.audit_response(malformed=b'{"ok":true,"ok":true}'),
            self.audit_response(raw_headers=b"Content-Type: application/json\r\nContent-Length: 2\r\nContent-Length: 2\r\n"),
            self.audit_response(raw_headers=b"Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n"),
            self.audit_response(raw_headers=b"Content-Type: application/json\r\nContent-Length: 99999999\r\n")]
        for response in responses:
            self.audit_config(self.server(response))
            result = readiness.check(self.state, "audit")
            self.assertIn(result["reason"], {"response_invalid", "response_too_large"})
            self.assertFalse(result["application_ready_verified"])


class DeskReadinessTests(ReadinessFixture):
    def test_native_auth_only_no_device_or_model_and_no_session_disclosure(self):
        self.desk_config(self.server(self.ws_response()))
        result = readiness.check(self.state, "desk")
        self.assertEqual(result["status"], "ready", result)
        self.assertTrue(result["authenticated"])
        self.assertEqual(result["native_protocol"], 28)
        self.assertFalse(result["installation_identity_verified"])
        self.assertFalse(result["server_attestation_verified"])
        self.assertEqual(self.requests[0][0], "GET /ws HTTP/1.1")
        self.assertNotIn("Authorization", self.requests[0][1])
        # Allow the fixture to collect the final deliberate close frame.
        for _ in range(20):
            if len(self.frames) == 3:
                break
            time.sleep(.005)
        self.assertEqual([item[0] for item in self.frames], [1, 1, 8])
        self.assertEqual(self.frames[0][1], {"type": "auth", "protocolVersion": 28,
            "token": self.workspace_token, "deviceName": "Red Magic readiness", "tunnel": False})
        self.assertEqual(self.frames[1][1], {"type": "leave"})
        self.assertTrue(all(item[2] for item in self.frames))
        for secret in (self.workspace_token, "PRIVATE_SESSION", "DO-NOT-DISCLOSE", "do-not-disclose-history-id", "private-connection-id"):
            self.assertNotIn(secret, json.dumps(result))

    def test_fragmented_ready_and_ping_are_supported(self):
        self.desk_config(self.server(self.ws_response(fragments=True, before=_frame(b"probe", opcode=9))))
        result = readiness.check(self.state, "desk")
        self.assertTrue(result["application_ready_verified"], result)
        self.assertIn((10, "probe", True), self.frames)

    def test_wrong_native_token_cannot_be_ready(self):
        self.desk_config(self.server(self.ws_response(error={"type": "connection.error", "code": "unauthorized", "message": "private remote detail"})))
        result = readiness.check(self.state, "desk")
        self.assertEqual(result["reason"], "authentication_failed")
        self.assertNotIn("private remote", json.dumps(result))

    def test_simulation_or_incompatible_protocol_is_not_native_readiness(self):
        for changes in ({"adapter": "simulation"}, {"protocolVersion": 29}, {"protocolVersion": True}, {"type": "devices"}):
            with self.subTest(changes=changes):
                self.desk_config(self.server(self.ws_response(changes=changes)))
                result = readiness.check(self.state, "desk")
                self.assertEqual(result["reason"], "protocol_mismatch")

    def test_wrong_upgrade_challenge_does_not_receive_credential(self):
        self.desk_config(self.server(self.ws_response(wrong_accept=True)))
        result = readiness.check(self.state, "desk")
        self.assertEqual(result["reason"], "protocol_mismatch")
        self.assertEqual(self.frames, [])

    def test_non_ascii_upgrade_accept_is_a_response_error_before_credential_send(self):
        self.desk_config(self.server(self.ws_response(accept_bytes=b"\xff" + b"a" * 27)))
        result = readiness.check(self.state, "desk")
        self.assertEqual(result["reason"], "response_invalid", result)
        self.assertFalse(result["application_ready_verified"])
        self.assertEqual(self.frames, [])

    def test_native_text_frames_must_be_utf8_even_when_json_autodetection_would_accept(self):
        value = {"type": "ready", "protocolVersion": 28, "adapter": "claude-code", "connectionId": "fixture"}
        for encoding in ("utf-16", "utf-32"):
            with self.subTest(encoding=encoding):
                data = json.dumps(value).encode(encoding)
                self.desk_config(self.server(self.ws_response(response_frame=_frame(data))))
                result = readiness.check(self.state, "desk")
                self.assertEqual(result["reason"], "response_invalid", result)
                self.assertFalse(result["application_ready_verified"])

    def test_unsolicited_compression_or_subprotocol_is_refused_before_auth(self):
        for header in (b"Sec-WebSocket-Extensions: permessage-deflate\r\n", b"Sec-WebSocket-Protocol: unwanted\r\n"):
            self.desk_config(self.server(self.ws_response(extra_headers=header)))
            result = readiness.check(self.state, "desk")
            self.assertEqual(result["reason"], "protocol_mismatch")
        self.assertEqual(self.frames, [])

    def test_bare_http200_never_claims_workspace_authentication(self):
        self.desk_config(self.server(self.audit_response(malformed=b'{"status":"ok","protocolVersion":28}')))
        result = readiness.check(self.state, "desk")
        self.assertFalse(result["authenticated"])
        self.assertEqual(result["reason"], "protocol_mismatch")

    def test_invalid_binary_masked_or_huge_frame_is_refused(self):
        for frame in (_frame(b"{}", opcode=2), b"\x81\x80", b"\x81\x7f" + struct.pack("!Q", readiness.MAX_BODY + 1)):
            self.desk_config(self.server(self.ws_response(response_frame=frame)))
            result = readiness.check(self.state, "desk")
            self.assertIn(result["reason"], {"response_invalid", "response_too_large"})
            self.assertFalse(result["application_ready_verified"])


class BoundaryTests(ReadinessFixture):
    def test_missing_state_is_read_only(self):
        missing = Path(self.temporary.name) / "missing"
        for role in ("audit", "desk"):
            result = readiness.check(missing, role)
            self.assertEqual(result["reason"], "not_prepared")
            self.assertFalse(missing.exists())

    def test_no_environment_proxy_or_dns_used(self):
        self.audit_config(self.server(self.audit_response()))
        with mock.patch.dict(os.environ, {"HTTP_PROXY": "http://wrong.local:1", "HTTPS_PROXY": "http://wrong.local:1", "ALL_PROXY": "socks5://wrong.local:1"}), \
                mock.patch("socket.getaddrinfo", side_effect=AssertionError("no DNS")):
            self.assertTrue(readiness.check(self.state, "audit")["application_ready_verified"])

    def test_timeout_is_total_even_for_partial_headers(self):
        stop = threading.Event()
        self.addCleanup(stop.set)
        def stall(connection):
            _request(connection)
            connection.sendall(b"HTTP/1.1 200 ")
            stop.wait(1)
        self.audit_config(self.server(stall))
        started = time.monotonic()
        result = readiness.check(self.state, "audit", timeout=.1)
        stop.set()
        self.assertLess(time.monotonic() - started, .8)
        self.assertEqual(result["reason"], "check_timed_out")

    def test_readiness_does_not_read_provider_or_ingest_credentials(self):
        self.desk_config(self.server(self.ws_response()))
        original = readiness.read_private
        def guarded(filename, **kwargs):
            self.assertNotIn(Path(filename).name, {"anthropic.key", "audit.json"})
            return original(filename, **kwargs)
        with mock.patch.object(readiness, "read_private", side_effect=guarded):
            self.assertTrue(readiness.check(self.state, "desk")["application_ready_verified"])

    def test_relocated_audit_record_or_untrusted_key_never_connects(self):
        self.audit_config(17645)
        config = json.loads((self.state / "installation.json").read_text())
        config["state_dir"] = "/different/installation"
        write_json(self.state / "installation.json", config)
        with mock.patch.object(readiness.socket, "socket", side_effect=AssertionError("no connection")):
            self.assertEqual(readiness.check(self.state, "audit")["reason"], "configuration_invalid")
        self.audit_config(17645)
        key = self.state / "admin.connection.json"
        key.chmod(0o644)
        with mock.patch.object(readiness.socket, "socket", side_effect=AssertionError("no connection")):
            self.assertEqual(readiness.check(self.state, "audit")["reason"], "configuration_invalid")

    def test_symlink_and_hardlinked_key_are_refused(self):
        self.audit_config(17645)
        secret = self.state / "admin.connection.json"
        original = self.state / "original.json"
        secret.rename(original)
        secret.symlink_to(original)
        self.assertEqual(readiness.check(self.state, "audit")["reason"], "configuration_invalid")
        secret.unlink()
        os.link(original, secret)
        self.assertEqual(readiness.check(self.state, "audit")["reason"], "configuration_invalid")

    def test_invalid_input_types_are_bounded(self):
        for role in ("server", "", None):
            with self.assertRaises(Exception):
                readiness.check(self.state, role)
        for timeout in (True, 0, float("nan"), float("inf"), 1000):
            with self.assertRaises(Exception):
                readiness.check(self.state, "audit", timeout=timeout)

    def test_port_cannot_be_boolean_string_or_remote_address(self):
        for port in (True, "17645", "example.com:443", 80, 65536):
            self.audit_config(port)
            with mock.patch.object(readiness.socket, "socket", side_effect=AssertionError("no connection")):
                self.assertEqual(readiness.check(self.state, "audit")["reason"], "configuration_invalid")

    def test_unbuilt_or_missing_browser_files_are_explicit(self):
        self.desk_config(17877, built=False)
        self.assertEqual(readiness.check(self.state, "desk")["reason"], "build_incomplete")
        self.desk_config(17877)
        (self.state / "instance/source/apps/server/web/index.html").unlink()
        self.assertEqual(readiness.check(self.state, "desk")["reason"], "frontend_missing")

    def test_changed_native_commit_is_not_adopted(self):
        self.desk_config(17877)
        filename = self.state / "instance/instance.json"
        record = json.loads(filename.read_text()); record["commit"] = "0" * 40
        write_json(filename, record)
        with mock.patch.object(readiness.socket, "socket", side_effect=AssertionError("no connection")):
            self.assertEqual(readiness.check(self.state, "desk")["reason"], "configuration_invalid")


if __name__ == "__main__":
    unittest.main()
