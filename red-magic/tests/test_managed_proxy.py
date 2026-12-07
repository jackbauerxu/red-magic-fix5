"""Real loopback TLS/HTTP/WS fixtures; no public connection or model call."""
from __future__ import annotations

import base64
import contextlib
import datetime
import hashlib
import io
import json
import os
from pathlib import Path
import socket
import ssl
import threading
import time
import types
import unittest
from unittest import mock

from provisioning import managed_operations, managed_proxy as proxy, managed_readiness as readiness
from provisioning.common import ActionRequired, SetupError, json_object, read_private, write_json, write_private
import test_managed_readiness as protocols


PUBLIC_IP = "8.8.8.8"


class ProxyFixture(protocols.ReadinessFixture):
    def setUp(self):
        super().setUp()
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        identity = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Red Magic proxy test")])
        now = datetime.datetime.now(datetime.timezone.utc)
        certificate = (x509.CertificateBuilder().subject_name(identity).issuer_name(identity)
            .public_key(private.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(minutes=1)).not_valid_after(now + datetime.timedelta(days=1))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("audit.example.test"), x509.DNSName("desk.example.test")]), critical=False)
            .sign(private, hashes.SHA256()))
        self.certificate = Path(self.temporary.name) / "test-ca.pem"
        key = Path(self.temporary.name) / "test-key.pem"
        write_private(self.certificate, certificate.public_bytes(serialization.Encoding.PEM))
        write_private(key, private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        self.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.tls.load_cert_chain(str(self.certificate), str(key))
        self.sni = []
        self.tls.set_servername_callback(lambda _, hostname, __: self.sni.append(hostname))
        self.phase_hooks = {}
        self.overrides = {}
        self.native_changes = {}
        self.bad_accept = False
        self.native_frame = None
        self.targets = []
        self.role = "audit"
        self.origin = "https://audit.example.test"
        self.native_closed = threading.Event()

    def configuration(self, role="audit", *, public=True):
        self.role = role
        self.origin = "https://" + role + ".example.test"
        if role == "audit":
            self.audit_config(17645)
            record = json_object(read_private(self.state / "installation.json"))
            write_json(self.state / "installation.json", {**record, "public_origin": self.origin if public else None})
            write_json(self.state / "admin.connection.json", {"schema": 1, "kind": "red-magic-audit-admin",
                       "token": self.token, "portal_url": self.origin if public else "http://127.0.0.1:17645"})
        else:
            self.desk_config(17877)
            record = json_object(read_private(self.state / "instance/instance.json"))
            write_json(self.state / "instance/instance.json", {**record, "public_host": "desk.example.test" if public else "",
                       "customer_id": "alice", "binding_id": "desk-alice"})
            write_json(self.state / "instance/Red-Magic.desk.json", {"schema": 1, "kind": "red-magic-desk",
                "customer_id": "alice", "binding_id": "desk-alice", "workspace_url": self.origin,
                "workspace_token": self.workspace_token, "audit_portal_url": "https://audit.example.test"})

    def snapshot(self):
        return {str(file.relative_to(self.state)): (file.read_bytes(), file.stat().st_mtime_ns)
                for file in self.state.rglob("*") if file.is_file()}

    def response(self, channel, *, code=200, value=None, body=None, headers=None, chunked=False):
        raw = json.dumps(value if value is not None else {}).encode() if body is None else body
        fields = {"Content-Type": "application/json", "Cache-Control": "no-store", "Connection": "close"}
        fields.update({"Transfer-Encoding": "chunked"} if chunked else {"Content-Length": str(len(raw))})
        fields.update(headers or {})
        if chunked:
            raw = (f"{len(raw):x}\r\n".encode() + raw + b"\r\n0\r\n\r\n")
        channel.sendall(("HTTP/1.1 " + str(code) + " Fixture\r\n" + "".join(
            name + ": " + value + "\r\n" for name, value in fields.items() if value is not None) + "\r\n").encode() + raw)

    def serve(self, raw):
        try:
            with self.tls.wrap_socket(raw, server_side=True) as channel:
                line, headers = protocols._request(channel)
                self.requests.append((line, headers))
                route = line.split(" ")[1]
                if self.role == "audit":
                    phase = "audit_authenticated" if headers.get("Authorization") == "Bearer " + self.token else "audit_anonymous"
                elif route == "/api/session":
                    phase = "desk_session"
                elif route == "/api/ws":
                    phase = "desk_anonymous_ws"
                else:
                    phase = "desk_native" if headers.get("Origin") == self.origin else "desk_bad_origin"
                if phase in self.phase_hooks:
                    self.phase_hooks[phase]()
                if phase in self.overrides:
                    self.response(channel, **self.overrides[phase])
                    return
                if phase in {"audit_anonymous", "desk_anonymous_ws"}:
                    self.response(channel, code=401)
                elif phase == "audit_authenticated":
                    value = {"schema": 1, "service": "red-magic-audit", "status": "ready", "retention_ok": True,
                             "nonce": headers["X-Red-Magic-Probe"], "installation_id": readiness.installation_id(self.state),
                             "admin_authenticated": True, "storage_readable": True}
                    value.update(self.native_changes)
                    self.response(channel, value={"ok": True, "result": value})
                elif phase == "desk_session":
                    self.response(channel, chunked=True, value={"authenticated": False, "selfSigned": False,
                                  "totpEnabled": True, "url": self.origin + "/"})
                elif phase == "desk_bad_origin":
                    self.response(channel, code=403)
                else:
                    accepted = (b"wrong-challenge" if self.bad_accept else
                        base64.b64encode(hashlib.sha1(headers["Sec-WebSocket-Key"].encode() + readiness.WS_GUID).digest()))
                    channel.sendall(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: "
                                    + accepted + b"\r\n\r\n")
                    kind, payload, masked = protocols._receive_frame(channel)
                    self.frames.append((kind, json.loads(payload), masked))
                    value = {"type": "ready", "protocolVersion": 28, "adapter": "claude-code", "connectionId": "private-connection-id",
                             "sessions": [{"title": "PRIVATE_SESSION", "secret": "DO-NOT-DISCLOSE"}]}
                    value.update(self.native_changes)
                    channel.sendall(self.native_frame if self.native_frame is not None else protocols._frame(json.dumps(value).encode()))
                    try:
                        kind, payload, masked = protocols._receive_frame(channel)
                        self.frames.append((kind, json.loads(payload), masked))
                        kind, payload, masked = protocols._receive_frame(channel)
                        self.frames.append((kind, payload.hex(), masked))
                    finally:
                        self.native_closed.set()
        except (ssl.SSLError, EOFError, OSError):
            pass

    @contextlib.contextmanager
    def transport(self, *, trust=True, answers=None, server_port=None):
        port = server_port if server_port is not None else self.server(self.serve)
        original_connect = socket.socket.connect
        original_load = ssl.SSLContext.load_default_certs
        def connect(channel, target):
            self.targets.append(target)
            if target != (PUBLIC_IP, 443):
                raise AssertionError("fixture forbids every other destination")
            return original_connect(channel, ("127.0.0.1", port))
        def load(context, purpose=ssl.Purpose.SERVER_AUTH):
            original_load(context, purpose)
            if trust:
                context.load_verify_locations(cafile=str(self.certificate))
        answers = answers if answers is not None else [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (PUBLIC_IP, 443))]
        with mock.patch.object(socket.socket, "connect", connect), \
                mock.patch.object(ssl.SSLContext, "load_default_certs", load), \
                mock.patch.object(socket, "getaddrinfo", return_value=answers) as resolve:
            yield resolve

    def run_probe(self, *, timeout=3, trust=True):
        with self.transport(trust=trust):
            return proxy.check(self.state, self.role, timeout=timeout)

    def assert_private(self, value):
        encoded = json.dumps(value)
        for secret in (self.token, self.workspace_token, "PRIVATE_SESSION", "DO-NOT-DISCLOSE",
                       "private-connection-id", "external-body-secret", "redirect-secret"):
            self.assertNotIn(secret, encoded)
        for field in ("model_called", "provider_checked", "browser_session_created", "configuration_modified",
                      "persistent_check_record_written", "production_acceptance", "server_attestation_verified"):
            self.assertIs(value[field], False)


class PublicProxyTests(ProxyFixture):
    def test_audit_real_tls_nonce_identity_anonymous_refusal_and_no_proxy_keylog_or_writes(self):
        self.configuration()
        before = self.snapshot()
        keylog = Path(self.temporary.name) / "keylog-must-not-exist"
        with self.transport() as resolve, mock.patch.dict(os.environ, {
                "HTTPS_PROXY": "http://127.0.0.1:1", "ALL_PROXY": "http://127.0.0.1:1", "SSLKEYLOGFILE": str(keylog)}):
            value = proxy.check(self.state, "audit")
        self.assertEqual(value["status"], "ready", value)
        self.assertTrue(all(value[name] for name in ("tls_verified", "http_verified", "anonymous_rejected",
                        "authenticated", "protocol_verified", "installation_identity_verified", "public_proxy_verified")))
        self.assertFalse(value["websocket_required"])
        self.assertEqual(resolve.call_count, 1)
        self.assertEqual(resolve.call_args.args, ("audit.example.test", 443))
        self.assertEqual(self.targets, [(PUBLIC_IP, 443)] * 2)
        self.assertEqual(self.sni, ["audit.example.test"] * 2)
        self.assertEqual([row[0] for row in self.requests], ["GET /v1/health HTTP/1.1"] * 2)
        self.assertEqual(self.requests[0][1]["Authorization"].strip(), "Bearer")
        self.assertEqual(self.requests[1][1]["Authorization"], "Bearer " + self.token)
        self.assertTrue(all(row[1]["Origin"] == self.origin and row[1]["Host"] == "audit.example.test" for row in self.requests))
        self.assertEqual(self.snapshot(), before)
        self.assertFalse(keylog.exists())
        self.assert_private(value)

    def test_actual_audit_http_server_behind_tls_accepts_the_probe_without_ledger_writes(self):
        from provisioning import audit_service
        from provisioning.message_audit import AuditStore
        self.configuration()
        store = AuditStore(self.state / "data", create=True)
        self.addCleanup(store.close)
        self.token = store.create_admin_token()
        write_json(self.state / "admin.connection.json", {"schema": 1, "kind": "red-magic-audit-admin",
                   "token": self.token, "portal_url": self.origin})
        with mock.patch.object(audit_service.AuditHTTPServer, "start_maintenance"):
            server = audit_service.create_server(store, port=0, public_origin=self.origin, installation_dir=self.state)
        server.retention["retention_ok"] = True
        server.socket = self.tls.wrap_socket(server.socket, server_side=True)
        observed = []
        class Handler(audit_service.AuditHandler):
            def _get(inner):
                observed.append((inner.route, inner._header("Authorization")))
                return super()._get()
        server.RequestHandlerClass = Handler
        thread = threading.Thread(target=lambda: server.serve_forever(poll_interval=.01), daemon=True)
        thread.start()
        def close():
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)
        self.addCleanup(close)
        changes = store._db.total_changes
        with self.transport(server_port=server.server_address[1]):
            value = proxy.check(self.state, "audit")
        self.assertEqual(value["status"], "ready", value)
        self.assertEqual(len(observed), 2)
        self.assertEqual(observed[0][0], "/v1/health")
        self.assertEqual(observed[0][1].strip(), "Bearer")
        self.assertEqual(observed[1], ("/v1/health", "Bearer " + self.token))
        self.assertEqual(store._db.total_changes, changes)
        self.assert_private(value)

    def test_desk_real_tls_chunked_webgate_origin_rejection_and_native_auth_only(self):
        self.configuration("desk")
        before = self.snapshot()
        with self.transport() as resolve:
            value = proxy.check(self.state, "desk")
        self.assertEqual(value["status"], "ready", value)
        self.assertTrue(self.native_closed.wait(1))
        self.assertEqual(resolve.call_count, 1)
        self.assertEqual(self.targets, [(PUBLIC_IP, 443)] * 4)
        self.assertTrue(all(value[name] for name in ("tls_verified", "http_verified", "anonymous_rejected",
                        "untrusted_origin_rejected", "origin_verified", "websocket_verified", "public_proxy_verified")))
        self.assertEqual([row[0] for row in self.requests], ["GET /api/session HTTP/1.1", "GET /api/ws HTTP/1.1",
                         "GET /ws HTTP/1.1", "GET /ws HTTP/1.1"])
        self.assertTrue(all("Authorization" not in row[1] and "Cookie" not in row[1] for row in self.requests))
        self.assertNotEqual(self.requests[2][1]["Origin"], self.origin)
        self.assertEqual(self.requests[3][1]["Origin"], self.origin)
        self.assertEqual([item[0] for item in self.frames], [1, 1, 8])
        self.assertEqual(self.frames[0][1], {"type": "auth", "protocolVersion": 28,
            "token": self.workspace_token, "deviceName": "Red Magic readiness", "tunnel": False})
        self.assertEqual(self.frames[1][1], {"type": "leave"})
        self.assertEqual(self.snapshot(), before)
        self.assert_private(value)

    def test_no_public_origin_or_offline_never_resolves_or_opens_socket(self):
        for role in ("audit", "desk"):
            with self.subTest(role=role):
                self.configuration(role, public=False)
                before = self.snapshot()
                with mock.patch.object(socket, "getaddrinfo", side_effect=AssertionError("offline")), \
                        mock.patch.object(socket, "socket", side_effect=AssertionError("offline")):
                    value = proxy.check(self.state, role)
                self.assertEqual(value["status"], "not_configured")
                self.assertEqual(self.snapshot(), before)
                self.configuration(role)
                with mock.patch.object(socket, "getaddrinfo", side_effect=AssertionError("offline")), \
                        mock.patch.object(socket, "socket", side_effect=AssertionError("offline")):
                    value = proxy.check(self.state, role, offline=True)
                self.assertEqual(value["reason"], "offline")
                self.assertFalse(value["public_endpoint_checked"])

    def test_invalid_origins_or_inconsistent_private_connection_do_not_send_credentials(self):
        for origin in ("http://audit.example.test", "https://user:secret@audit.example.test", "https://audit.example.test/path",
                       "https://audit.example.test:8443", "https://127.0.0.1", "https://audit.example.test/?token=secret",
                       "https://audit.example.test\r\nInjected: secret", [], 1):
            self.configuration()
            file = self.state / "installation.json"
            write_json(file, {**json_object(read_private(file)), "public_origin": origin})
            with self.subTest(origin=origin), mock.patch.object(proxy, "_resolve") as dns:
                value = proxy.check(self.state, "audit")
            self.assertEqual(value["reason"], "configuration_invalid")
            dns.assert_not_called()
            self.assertIsNone(value["origin"])
        self.configuration("desk")
        file = self.state / "instance/Red-Magic.desk.json"
        write_json(file, {**json_object(read_private(file)), "binding_id": "other-workspace"})
        with mock.patch.object(proxy, "_resolve") as dns:
            value = proxy.check(self.state, "desk")
        self.assertEqual(value["reason"], "configuration_invalid")
        dns.assert_not_called()

    def test_world_readable_symlink_or_missing_private_files_block_before_dns(self):
        for kind in ("public", "symlink", "missing"):
            self.configuration()
            file = self.state / "admin.connection.json"
            if kind == "public":
                file.chmod(0o644)
            elif kind == "symlink":
                other = self.state / "other.json"
                file.rename(other)
                file.symlink_to(other)
            else:
                file.unlink()
            with self.subTest(kind=kind), mock.patch.object(proxy, "_resolve") as dns:
                value = proxy.check(self.state, "audit")
            self.assertEqual(value["reason"], "configuration_invalid")
            dns.assert_not_called()
            if file.is_symlink():
                file.unlink()
            elif file.exists():
                file.chmod(0o600)

    def test_mixed_or_private_dns_answers_never_connect(self):
        self.configuration()
        good = (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (PUBLIC_IP, 443))
        for target in ("127.0.0.1", "10.2.3.4", "169.254.169.254", "192.0.2.1", "224.0.0.1", "100.64.0.1", "0.0.0.0"):
            answers = [good, (socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", (target, 443))]
            with self.subTest(target=target), mock.patch.object(socket, "getaddrinfo", return_value=answers), \
                    mock.patch.object(socket, "socket") as sockets:
                value = proxy.check(self.state, "audit")
            self.assertEqual(value["reason"], "non_public_address")
            sockets.assert_not_called()

    def test_untrusted_certificate_or_hostname_mismatch_sends_no_http_or_credential(self):
        self.configuration()
        value = self.run_probe(trust=False)
        self.assertEqual(value["reason"], "tls_failed")
        self.assertEqual(self.requests, [])
        self.configuration()
        for file, key in ((self.state / "installation.json", "public_origin"), (self.state / "admin.connection.json", "portal_url")):
            write_json(file, {**json_object(read_private(file)), key: "https://other.example.test"})
        value = self.run_probe()
        self.assertEqual(value["reason"], "tls_failed")
        self.assertEqual(self.requests, [])
        self.assert_private(value)

    def test_redirect_forbidden_challenge_and_route_failures_are_fixed_before_auth(self):
        self.configuration()
        cases = [(301, {"Location": "https://elsewhere.invalid/redirect-secret"}, "redirect_refused"),
                 (403, {}, "proxy_forbidden"), (403, {"cf-mitigated": "challenge"}, "edge_challenge"),
                 (200, {"cf-mitigated": "challenge"}, "edge_challenge"), (404, {}, "route_missing"),
                 (429, {}, "rate_limited"), (502, {}, "service_unavailable")]
        for code, headers, expected in cases:
            self.requests.clear()
            self.overrides["audit_anonymous"] = {"code": code, "headers": headers, "body": b"external-body-secret"}
            with self.subTest(code=code, expected=expected):
                value = self.run_probe()
            self.assertEqual(value["reason"], expected, value)
            self.assertEqual(len(self.requests), 1)
            self.assertEqual(self.requests[0][1]["Authorization"].strip(), "Bearer")
            self.assert_private(value)

    def test_unauthenticated_success_is_failure_and_never_receives_token(self):
        for role, phase, code in (("audit", "audit_anonymous", 200), ("desk", "desk_anonymous_ws", 101)):
            self.configuration(role)
            self.requests.clear()
            self.overrides = {phase: {"code": code}}
            value = self.run_probe()
            self.assertEqual(value["reason"], "authentication_bypassed", value)
            self.assertTrue(all(self.token not in headers.get("Authorization", "") for _, headers in self.requests))
            self.assertEqual(self.frames, [])

    def test_audit_nonce_identity_and_authentication_must_match(self):
        self.configuration()
        for change in ({"nonce": "0" * 32}, {"installation_id": "another-installation"}, {"admin_authenticated": False}):
            self.native_changes = change
            value = self.run_probe()
            self.assertEqual(value["reason"], "protocol_mismatch", value)
            self.assertFalse(value["public_proxy_verified"])
        self.native_changes = {}
        self.overrides["audit_authenticated"] = {"code": 401, "body": b"external-body-secret"}
        value = self.run_probe()
        self.assertEqual(value["reason"], "authentication_failed")
        self.assert_private(value)

    def test_desk_public_url_tls_mode_and_untrusted_origin_are_required(self):
        self.configuration("desk")
        for change in ({"url": "http://127.0.0.1:17877/"}, {"selfSigned": True}, {"url": self.origin + "/prefix/"}):
            self.overrides = {"desk_session": {"value": {"authenticated": False, "totpEnabled": False,
                               "selfSigned": False, "url": self.origin + "/", **change}}}
            value = self.run_probe()
            self.assertEqual(value["reason"], "origin_mismatch")
            self.assertEqual(self.frames, [])
        self.overrides = {"desk_bad_origin": {"code": 101}}
        value = self.run_probe()
        self.assertEqual(value["reason"], "origin_policy_failed")
        self.assertEqual(self.frames, [])

    def test_native_upgrade_wrong_accept_http200_forbidden_and_redirect_never_get_token(self):
        self.configuration("desk")
        self.bad_accept = True
        value = self.run_probe()
        self.assertEqual(value["reason"], "protocol_mismatch")
        self.assertEqual(self.frames, [])
        self.bad_accept = False
        for code, reason in ((200, "websocket_unavailable"), (403, "proxy_forbidden"), (301, "redirect_refused")):
            self.overrides = {"desk_native": {"code": code}}
            value = self.run_probe()
            self.assertEqual(value["reason"], reason, value)
            self.assertEqual(self.frames, [])

    def test_native_wrong_protocol_and_malformed_frames_never_count_as_public_success(self):
        self.configuration("desk")
        for change in ({"protocolVersion": 29}, {"adapter": "simulation"}, {"type": "connection.error", "code": "unauthorized"}):
            self.native_changes = change
            value = self.run_probe()
            self.assertIn(value["reason"], {"protocol_mismatch", "authentication_failed"})
            self.assertFalse(value["public_proxy_verified"])
            self.assert_private(value)
        self.native_changes = {}
        self.native_frame = b"\x81\x80"
        value = self.run_probe()
        self.assertEqual(value["reason"], "response_invalid")

    def test_invalid_oversize_compressed_uncached_or_conflicting_json_is_rejected(self):
        self.configuration("desk")
        cases = [({"body": b"{broken"}, "response_invalid"),
                 ({"body": b"x", "headers": {"Content-Length": str(proxy.MAX_JSON + 1)}}, "response_too_large"),
                 ({"headers": {"Content-Encoding": "gzip"}}, "response_invalid"),
                 ({"headers": {"Cache-Control": "public"}}, "cache_policy_invalid"),
                 ({"headers": {"Transfer-Encoding": "chunked"}}, "response_invalid"),
                 ({"body": b"80\r\n", "headers": {"Content-Length": None, "Transfer-Encoding": "chunked"}}, "response_invalid")]
        for response, expected in cases:
            self.overrides = {"desk_session": response}
            with self.subTest(expected=expected, response=response):
                value = self.run_probe()
            self.assertEqual(value["reason"], expected, value)
            self.assertFalse(value["authenticated"])

    def test_changed_private_config_between_anonymous_and_credentialed_steps_blocks_send(self):
        self.configuration()
        def rotate():
            file = self.state / "admin.connection.json"
            write_json(file, {**json_object(read_private(file)), "token": "rm_admin_" + "b" * 43})
        self.phase_hooks["audit_anonymous"] = rotate
        value = self.run_probe()
        self.assertEqual(value["reason"], "configuration_changed")
        self.assertEqual(len(self.requests), 1)
        self.assertEqual(self.requests[0][1]["Authorization"].strip(), "Bearer")

    def test_slow_response_exhausts_one_total_deadline_without_retry(self):
        self.configuration()
        self.phase_hooks["audit_anonymous"] = lambda: time.sleep(.4)
        started = time.monotonic()
        value = self.run_probe(timeout=.1)
        self.assertEqual(value["reason"], "check_timed_out", value)
        self.assertLess(time.monotonic() - started, .7)
        self.assertEqual(len(self.targets), 1)
        self.assertTrue(all(self.token not in row[1].get("Authorization", "") for row in self.requests))

    def test_stalled_dns_has_a_single_bounded_worker_and_no_socket(self):
        self.configuration()
        entered, release = threading.Event(), threading.Event()
        def lookup(*args, **kwargs):
            entered.set()
            release.wait(2)
            return []
        try:
            with mock.patch.object(socket, "getaddrinfo", side_effect=lookup) as resolve, \
                    mock.patch.object(socket, "socket") as sockets:
                first = proxy.check(self.state, "audit", timeout=.1)
                self.assertTrue(entered.is_set())
                second = proxy.check(self.state, "audit", timeout=.1)
            self.assertEqual(first["reason"], "check_timed_out")
            self.assertEqual(second["reason"], "dns_busy")
            self.assertEqual(resolve.call_count, 1)
            sockets.assert_not_called()
        finally:
            release.set()
            self.assertTrue(proxy._DNS_GATE.acquire(timeout=1))
            proxy._DNS_GATE.release()

    def test_missing_state_and_bad_options_do_not_create_anything(self):
        missing = self.state / "missing"
        value = proxy.check(missing, "audit")
        self.assertEqual(value["reason"], "not_prepared")
        self.assertFalse(missing.exists())
        for options in ({"timeout": 0}, {"timeout": True}, {"timeout": float("nan")}, {"offline": "yes"}):
            with self.subTest(options=options), self.assertRaises(SetupError):
                proxy.check(missing, "audit", **options)


class HealthEntryProxyTests(unittest.TestCase):
    def test_explicit_health_keeps_local_and_public_results_separate_and_blocks_failed_public(self):
        output = io.StringIO()
        local = {"status": "ready", "application_ready_verified": True, "model_called": False}
        public = {"status": "not_ready", "configured": True, "reason": "tls_failed", "public_proxy_verified": False}
        with mock.patch.object(readiness, "check", return_value=local), mock.patch.object(proxy, "check", return_value=public) as check, \
                contextlib.redirect_stdout(output), self.assertRaises(ActionRequired):
            managed_operations.execute("health", "/fixture/state", types.SimpleNamespace(), "desk")
        check.assert_called_once_with(Path("/fixture/state"), "desk", offline=False)
        result = json.loads(output.getvalue())
        self.assertEqual(result["local_readiness"], local)
        self.assertEqual(result["public_proxy"], public)

    def test_unready_local_application_requests_only_offline_public_configuration_check(self):
        local = {"status": "not_ready", "application_ready_verified": False}
        public = {"status": "not_checked", "configured": True, "reason": "offline"}
        output = io.StringIO()
        with mock.patch.object(readiness, "check", return_value=local), mock.patch.object(proxy, "check", return_value=public) as check, \
                contextlib.redirect_stdout(output), self.assertRaises(ActionRequired):
            managed_operations.execute("health", "/fixture/state", types.SimpleNamespace(), "audit")
        check.assert_called_once_with(Path("/fixture/state"), "audit", offline=True)
        self.assertEqual(json.loads(output.getvalue())["public_proxy"]["reason"], "local_not_ready")

    def test_unconfigured_public_origin_preserves_successful_local_only_health(self):
        with mock.patch.object(readiness, "check", return_value={"application_ready_verified": True}), \
                mock.patch.object(proxy, "check", return_value={"status": "not_configured", "configured": False}), \
                contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(managed_operations.execute("health", "/fixture/state", types.SimpleNamespace(), "audit"), 0)


if __name__ == "__main__":
    unittest.main()
