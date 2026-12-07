"""No-model doctor checks over actual private files and loopback protocols."""
import datetime
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

from integrations import cc_desk
from provisioning import audit_service, desk_doctor as doctor, desk_isolation, desk_source_upgrade, desk_runtime
from provisioning.common import SetupError, private_dir, write_json, write_private
from provisioning.message_audit import POLICY_VERSION
from tests import test_audit_service as audit_fixtures
from tests import test_managed_readiness as protocol_fixtures


def _health(probe_nonce, **changes):
    return {"schema": 1, "service": "red-magic-audit-ingest", "status": "ready",
            "scope": "ingest_permission_snapshot", "nonce": probe_nonce, "customer_id": "alice", "binding_id": "desk-alice",
            "ingest_authenticated": True, "customer_active": True, "consented": True,
            "policy_version": POLICY_VERSION, "storage_readable": True, "recording_available": True,
            "ingest_rate_available": True, "max_concurrency": 2, "active_tasks": 0, "available_slots": 2,
            "rpm": 30, "recent_starts": 0, "available_requests": 30,
            "admission_reserved": False, "message_recorded": False, "model_called": False, **changes}


class DoctorTransportTests(unittest.TestCase):
    def setUp(self):
        self.fx = protocol_fixtures.ReadinessFixture("runTest")
        self.addCleanup(self.fx.doCleanups)
        self.fx.setUp()
        self.config = {"audit_url": "http://127.0.0.1:17846", "customer_id": "alice",
                       "binding_id": "desk-alice", "ingest_token": "rm_ingest_" + "s" * 43}

    def response(self, *, code=200, changes=None, body=None, raw_headers=None):
        def handle(connection):
            line, headers = protocol_fixtures._request(connection)
            self.fx.requests.append((line, headers))
            data = json.dumps({"ok": True, "result": _health(headers.get("X-Red-Magic-Probe"), **(changes or {}))}).encode() if body is None else body
            fields = raw_headers if raw_headers is not None else (b"Content-Type: application/json\r\nContent-Length: " + str(len(data)).encode() + b"\r\n")
            connection.sendall(("HTTP/1.1 " + str(code) + " Test\r\n").encode() + fields + b"Connection: close\r\n\r\n" + data)
        return handle

    def probe(self, operation=None, timeout=1):
        port = self.fx.server(operation or self.response())
        config = {**self.config, "audit_url": "http://127.0.0.1:" + str(port)}
        return doctor._audit_probe(config, timeout=timeout)

    def test_actual_http_uses_fixed_health_route_nonce_and_no_environment_proxy(self):
        with mock.patch.dict(os.environ, {"HTTP_PROXY": "http://unrelated.invalid:9090", "HTTPS_PROXY": "http://unrelated.invalid:9090", "ALL_PROXY": "http://unrelated.invalid:9090"}), \
                mock.patch.object(socket, "getaddrinfo", side_effect=AssertionError("numeric loopback needs no DNS")):
            value = self.probe()
        self.assertTrue(value["verified"])
        self.assertEqual(value["reason"], "ready")
        line, headers = self.fx.requests[0]
        self.assertEqual(line, "GET /v1/ingest/health HTTP/1.1")
        self.assertEqual(headers["Authorization"], "Bearer " + self.config["ingest_token"])
        self.assertRegex(headers["X-Red-Magic-Probe"], "^[a-f0-9]{32}$")
        self.assertNotIn(self.config["ingest_token"], json.dumps(value))

    def test_nonce_customer_and_binding_all_must_match(self):
        for change in ({"nonce": "0" * 32}, {"customer_id": "bob"}, {"binding_id": "desk-bob"}):
            with self.subTest(change=change):
                value = self.probe(self.response(changes=change))
                self.assertFalse(value["verified"])
                self.assertEqual(value["reason"], "identity_mismatch")

    def test_ready_claim_cannot_hide_missing_consent_capacity_or_quota(self):
        for change in ({"consented": False}, {"recording_available": False}, {"available_slots": 0},
                       {"available_requests": 0}, {"ingest_rate_available": False}, {"active_tasks": True},
                       {"schema": True}, {"model_called": True}, {"admission_reserved": True}):
            with self.subTest(change=change):
                value = self.probe(self.response(changes=change))
                self.assertFalse(value["verified"])
                self.assertEqual(value["reason"], "response_invalid")

    def test_verified_nonready_snapshot_is_distinct_from_unauthenticated_failure(self):
        value = self.probe(self.response(changes={"consented": False, "status": "consent_required"}))
        self.assertTrue(value["verified"])
        self.assertFalse(value["consented"])
        self.assertEqual(value["reason"], "consent_required")
        value = self.probe(self.response(code=401))
        self.assertFalse(value["verified"])
        self.assertEqual(value["reason"], "credential_rejected")

    def test_redirect_is_not_followed_or_given_the_credential(self):
        value = self.probe(self.response(code=302, raw_headers=b"Location: http://unrelated.invalid/steal\r\nContent-Length: 0\r\n"))
        self.assertEqual(value["reason"], "redirect_refused")
        self.assertEqual(len(self.fx.requests), 1)

    def test_response_framing_encoding_duplicates_and_oversize_are_bounded(self):
        headers = (b"Content-Type: application/json\r\nContent-Length: 999999\r\n",
                   b"Content-Type: application/json\r\nTransfer-Encoding: chunked\r\n",
                   b"Content-Type: application/json\r\nContent-Length: 2\r\nContent-Length: 2\r\n",
                   b"Content-Type: application/json\r\nContent-Length: 2\r\nContent-Encoding: gzip\r\n",
                   b"Content-Type: text/html\r\nContent-Length: 2\r\n")
        for fields in headers:
            with self.subTest(headers=fields):
                value = self.probe(self.response(body=b"{}", raw_headers=fields))
                self.assertFalse(value["verified"])
                self.assertIn(value["reason"], {"response_invalid", "response_too_large"})
        for data in (b'{"ok":true,"ok":true,"result":{}}', b'{"ok":true,"result":NaN}', b"<html>ok</html>"):
            self.assertFalse(self.probe(self.response(body=data))["verified"])

    def test_old_endpoint_or_unavailable_service_is_not_reported_as_ready(self):
        for code, expected in ((404, "health_protocol_unavailable"), (503, "service_unavailable"), (403, "credential_rejected")):
            value = self.probe(self.response(code=code))
            self.assertFalse(value["verified"])
            self.assertEqual(value["reason"], expected)

    def test_partial_response_cannot_reset_the_total_network_deadline(self):
        def delayed(connection):
            protocol_fixtures._request(connection)
            connection.sendall(b"HTTP/1.1 200 Test\r\nContent-T")
            threading.Event().wait(.35)
        started = time.monotonic()
        value = self.probe(delayed, timeout=.1)
        self.assertEqual(value["reason"], "check_timed_out")
        self.assertLess(time.monotonic() - started, .6)

    def test_dns_timeout_does_not_accumulate_resolver_threads(self):
        release = threading.Event()
        completed = threading.Event()
        def blocked(*args, **kwargs):
            try:
                release.wait(2)
                return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("127.0.0.1", 443))]
            finally:
                completed.set()
        try:
            with mock.patch.object(socket, "getaddrinfo", side_effect=blocked) as resolve:
                with self.assertRaises(doctor.DoctorError) as failure:
                    doctor._resolve("audit.example.com", 443, time.monotonic() + .1)
                self.assertEqual(failure.exception.reason, "check_timed_out")
                for _ in range(3):
                    with self.assertRaises(doctor.DoctorError) as failure:
                        doctor._resolve("audit.example.com", 443, time.monotonic() + .1)
                    self.assertEqual(failure.exception.reason, "dns_busy")
                self.assertEqual(resolve.call_count, 1)
        finally:
            release.set()
            self.assertTrue(completed.wait(1))
            # Worker releases the gate after returning the result to its queue.
            self.assertTrue(doctor._DNS_GATE.acquire(timeout=1))
            doctor._DNS_GATE.release()

    def test_https_rejects_untrusted_certificate_and_does_not_write_keylog(self):
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        identity = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Red Magic test")])
        now = datetime.datetime.now(datetime.timezone.utc)
        certificate = (x509.CertificateBuilder().subject_name(identity).issuer_name(identity)
                       .public_key(private.public_key()).serial_number(x509.random_serial_number())
                       .not_valid_before(now - datetime.timedelta(minutes=1)).not_valid_after(now + datetime.timedelta(days=1))
                       .add_extension(x509.SubjectAlternativeName([x509.IPAddress(ipaddress.ip_address("127.0.0.1"))]), critical=False)
                       .sign(private, hashes.SHA256()))
        root = Path(self.fx.temporary.name)
        cert = root / "fixture-cert.pem"; key = root / "fixture-key.pem"; keylog = root / "must-not-exist.log"
        write_private(cert, certificate.public_bytes(serialization.Encoding.PEM))
        write_private(key, private.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(str(cert), str(key))
        received = []
        def handler(raw):
            try:
                with context.wrap_socket(raw, server_side=True) as channel:
                    received.append(channel.recv(4096))
            except ssl.SSLError:
                pass
        port = self.fx.server(handler)
        with mock.patch.dict(os.environ, {"SSLKEYLOGFILE": str(keylog)}):
            value = doctor._audit_probe({**self.config, "audit_url": "https://127.0.0.1:" + str(port)}, timeout=1)
        self.assertEqual(value["reason"], "tls_failed")
        self.assertFalse(value["verified"])
        self.assertEqual(received, [])
        self.assertFalse(keylog.exists())


class DoctorOverviewTests(unittest.TestCase):
    def setUp(self):
        self.fx = audit_fixtures.AuditFixture("runTest")
        self.addCleanup(self.fx.doCleanups)
        with mock.patch.object(audit_service.AuditHTTPServer, "start_maintenance"):
            self.fx.setUp()
        self.state = private_dir(Path(self.fx.temp.name) / "workspace")
        self.instance = private_dir(self.state / "instance")
        self.home = private_dir(Path(self.fx.temp.name) / "account-home")
        home = mock.patch.object(desk_isolation, "_home", return_value=self.home)
        home.start(); self.addCleanup(home.stop)
        self.config = {"schema": 1, "audit_url": self.fx.server.origin, "customer_id": "alice", "binding_id": "desk-alice",
                       "ingest_token": self.fx.alice["ingest_token"], "outbox": str(self.instance / "outbox"),
                       "public_host": "", **cc_desk._transcript_configuration(self.instance)}
        write_json(self.instance / "secrets/audit.json", self.config)
        private_dir(self.instance / "outbox")
        private_dir(self.instance / "source")
        index = self.instance / "source/apps/server/web/index.html"
        write_private(index, "<!doctype html><title>Red Magic</title>")
        expected = desk_source_upgrade._expected()
        self.record = {"schema": 1, "format": cc_desk.FORMAT, "version": expected["version"], "commit": cc_desk.COMMIT,
                       "source_adapter": expected["adapter_sha256"], "customer_id": "alice", "binding_id": "desk-alice",
                       "build_complete": True, "port": 17877, "public_host": "", "claude_path": "claude",
                       "source_hashes": {"apps/server/web/index.html": hashlib.sha256(index.read_bytes()).hexdigest()}}
        write_json(self.instance / "instance.json", self.record)
        write_private(self.instance / "secrets/workspace.key", "workspace-secret-" + "w" * 40)
        desk_isolation.ensure_binding("alice", audit_url=self.config["audit_url"])
        self.customer = self.fx.store.authenticate(self.fx.alice["customer_token"])
        self.fx.store.consent(self.customer, self.fx.store.policy(self.customer)["policy_hash"])
        self.runtime = mock.patch.object(doctor.runtime_repair, "check", return_value={"status": "ready", "runtime_ready": True, "managed": True, "recovery_required": False})
        self.runtime_mock = self.runtime.start(); self.addCleanup(self.runtime.stop)
        node = shutil.which("node")
        if node is None:
            self.skipTest("Actual Node runtime is required for encrypted transcript diagnostics")
        # The runtime readiness boundary is already a fixture; exercise the real
        # read-only Node inspector against real private files with that runtime.
        selection = mock.patch.object(desk_runtime, "managed_runtime", return_value={"node": node})
        selection.start(); self.addCleanup(selection.stop)
        self.service = mock.patch.object(doctor.managed_services, "status", return_value={"status": "running", "active": True, "enabled": True, "runtime_verified": True})
        self.service_mock = self.service.start(); self.addCleanup(self.service.stop)

    def run_check(self, **kwargs):
        return doctor.check(self.state, **kwargs)

    def item(self, result, identifier):
        return next(item for item in result["checks"] if item["id"] == identifier)

    def local_ready(self):
        return mock.patch.object(doctor.managed_readiness, "check", return_value={"status": "ready", "reason": "ready", "application_ready_verified": True, "authenticated": True, "protocol_verified": True})

    def snapshot(self):
        return {str(file.relative_to(self.state)): (file.read_bytes(), file.stat().st_mtime_ns)
                for file in self.state.rglob("*") if file.is_file()}

    def test_real_http_and_native_auth_are_operational_snapshot_not_model_acceptance(self):
        ws = protocol_fixtures.ReadinessFixture("runTest")
        self.addCleanup(ws.doCleanups); ws.setUp()
        port = ws.server(ws.ws_response())
        write_private(self.instance / "secrets/workspace.key", ws.workspace_token)
        write_json(self.instance / "instance.json", {**self.record, "port": port})
        before = self.snapshot()
        changes = self.fx.store._db.total_changes
        # No upstream key exists: a healthy control-plane check cannot need one.
        self.assertFalse((self.instance / "secrets/anthropic.key").exists())
        result = self.run_check()
        self.assertEqual(result["status"], "ready", result)
        self.assertTrue(result["local_application_ready"])
        self.assertTrue(result["audit_ingress_ready"])
        self.assertEqual(self.snapshot(), before)
        self.assertEqual(self.fx.store._db.total_changes, changes)
        self.assertEqual(len(ws.requests), 1)
        self.assertEqual([frame[1].get("type") for frame in ws.frames if isinstance(frame[1], dict)], ["auth", "leave"])
        for field in ("model_called", "provider_verified", "public_workspace_verified", "production_acceptance",
                      "configuration_modified", "customer_messages_created", "admission_reserved", "persistent_check_record_written"):
            self.assertIs(result[field], False)
        serialized = json.dumps(result)
        for secret in (ws.workspace_token, self.config["ingest_token"], "PRIVATE_SESSION", "DO-NOT-DISCLOSE"):
            self.assertNotIn(secret, serialized)

    def test_offline_disables_all_network_and_creates_no_state(self):
        before = self.snapshot()
        with mock.patch.object(socket, "socket", side_effect=AssertionError("offline")), \
                mock.patch.object(socket, "getaddrinfo", side_effect=AssertionError("offline")):
            result = self.run_check(offline=True)
        self.assertEqual(result["status"], "attention")
        self.assertIsNone(result["local_application_ready"])
        self.assertIsNone(result["audit_ingress_ready"])
        self.assertEqual(self.item(result, "local_auth")["details"]["reason"], "offline")
        self.assertEqual(self.item(result, "audit_ingress")["details"]["reason"], "offline")
        self.assertEqual(self.snapshot(), before)

    def test_public_proxy_success_is_separate_from_local_and_model_acceptance(self):
        from provisioning import managed_proxy
        public = {"status": "ready", "configured": True, "reason": "ready", "message": managed_proxy.MESSAGES["ready"],
                  "public_proxy_verified": True, "tls_verified": True, "http_verified": True, "websocket_verified": True}
        with self.local_ready(), mock.patch.object(managed_proxy, "check", return_value=public) as check:
            result = self.run_check()
        check.assert_called_once_with(self.state, "desk", offline=False, timeout=5)
        self.assertTrue(result["local_application_ready"])
        self.assertTrue(result["public_workspace_verified"])
        self.assertEqual(self.item(result, "public_proxy")["status"], "pass")
        self.assertIs(result["public_proxy"], public)
        self.assertFalse(result["model_called"])
        self.assertFalse(result["production_acceptance"])

    def test_public_proxy_failure_blocks_doctor_despite_local_and_ingress_success(self):
        from provisioning import managed_proxy
        with self.local_ready(), mock.patch.object(managed_proxy, "check", return_value={
                "status": "not_ready", "configured": True, "reason": "tls_failed", "message": managed_proxy.MESSAGES["tls_failed"],
                "public_proxy_verified": False}):
            result = self.run_check()
        self.assertTrue(result["local_application_ready"])
        self.assertTrue(result["audit_ingress_ready"])
        self.assertFalse(result["public_workspace_verified"])
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(self.item(result, "public_proxy")["details"]["reason"], "tls_failed")

    def test_public_proxy_is_offline_when_source_prerequisite_or_local_auth_failed(self):
        from provisioning import managed_proxy
        for source_failed in (False, True):
            public = {"status": "not_checked", "configured": True, "reason": "offline", "message": managed_proxy.MESSAGES["offline"]}
            source = {"status": "state_invalid"} if source_failed else {"status": "current", "source_verified": True}
            with self.subTest(source_failed=source_failed), \
                    mock.patch.object(doctor.desk_source_upgrade, "check", return_value=source), \
                    mock.patch.object(doctor.managed_readiness, "check", return_value={"status": "not_ready", "application_ready_verified": False}), \
                    mock.patch.object(managed_proxy, "check", return_value=public) as check:
                result = self.run_check()
            check.assert_called_once_with(self.state, "desk", offline=True, timeout=5)
            self.assertEqual(result["public_proxy"]["reason"], "prerequisite_failed" if source_failed else "local_not_ready")

    def test_missing_directory_does_not_install_or_start_anything(self):
        missing = self.state / "missing"
        with mock.patch.object(doctor.managed_readiness, "check") as local, mock.patch.object(doctor, "_audit_probe") as remote:
            result = doctor.check(missing)
        self.assertEqual(result["status"], "not_prepared")
        self.assertFalse(missing.exists())
        local.assert_not_called(); remote.assert_not_called()
        self.runtime_mock.assert_not_called(); self.service_mock.assert_not_called()

    def test_changed_source_blocks_credentialed_probes(self):
        write_private(self.instance / "source/apps/server/web/index.html", "changed")
        with mock.patch.object(doctor.managed_readiness, "check") as local, mock.patch.object(doctor, "_audit_probe") as remote:
            result = self.run_check()
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(self.item(result, "source")["status"], "blocked")
        local.assert_not_called(); remote.assert_not_called()

    def test_mismatched_fixed_binding_blocks_credentialed_probes(self):
        write_json(self.instance / "secrets/audit.json", {**self.config, "customer_id": "bob"})
        with mock.patch.object(doctor.managed_readiness, "check") as local, mock.patch.object(doctor, "_audit_probe") as remote:
            result = self.run_check()
        self.assertEqual(self.item(result, "isolation")["status"], "blocked")
        self.assertEqual(self.item(result, "audit_ingress")["details"]["reason"], "configuration_invalid")
        local.assert_not_called(); remote.assert_not_called()

    def test_pending_source_recovery_blocks_auth_without_auto_repair(self):
        before = self.snapshot()
        with mock.patch.object(doctor.desk_source_upgrade, "check", return_value={"status": "recovery_required", "recovery_required": True}), \
                mock.patch.object(doctor.managed_readiness, "check") as local, mock.patch.object(doctor, "_audit_probe") as remote:
            result = self.run_check()
        self.assertTrue(self.item(result, "source")["details"]["recovery_required"])
        self.assertEqual(result["status"], "blocked")
        local.assert_not_called(); remote.assert_not_called()
        self.assertEqual(self.snapshot(), before)

    def test_pending_runtime_repair_blocks_local_auth_and_preserves_audit_diagnosis(self):
        self.runtime_mock.return_value = {"status": "recovery_required", "runtime_ready": False, "recovery_required": True}
        with mock.patch.object(doctor.managed_readiness, "check") as local:
            result = self.run_check()
        self.assertEqual(result["status"], "blocked")
        self.assertTrue(self.item(result, "runtime")["details"]["recovery_required"])
        self.assertTrue(result["audit_ingress_ready"])
        local.assert_not_called()

    def test_pending_receipts_validate_metadata_without_customer_message_read_or_replay(self):
        event = "a" * 64
        write_json(self.instance / ("outbox/" + event + ".json"), {"event_id": event, "status": "completed"})
        actual_read = doctor.read_private
        def guarded(file, **kwargs):
            self.assertNotIn("outbox", Path(file).parts)
            self.assertNotEqual(Path(file).name, "anthropic.key")
            return actual_read(file, **kwargs)
        before = self.snapshot()
        with self.local_ready(), mock.patch.object(doctor, "read_private", side_effect=guarded):
            result = self.run_check()
        self.assertEqual(result["status"], "attention")
        self.assertEqual(self.item(result, "pending_receipts")["details"]["pending_count"], 1)
        details = self.item(result, "pending_receipts")["details"]
        self.assertTrue(details["receipt_metadata_read"])
        self.assertTrue(details["queue_snapshot_complete"])
        self.assertFalse(details["customer_messages_read"])
        self.assertFalse(details["central_delivery_verified"])
        self.assertFalse(details["requests_replayed"])
        self.assertEqual(self.snapshot(), before)

    def test_invalid_receipt_body_is_blocked_instead_of_counted_as_valid_pending(self):
        write_private(self.instance / ("outbox/" + "b" * 64 + ".json"), "PRIVATE-RECEIPT-CONTENT")
        before = self.snapshot()
        with self.local_ready():
            result = self.run_check()
        item = self.item(result, "pending_receipts")
        self.assertEqual(item["status"], "blocked")
        self.assertEqual(item["details"]["valid_pending"], 0)
        self.assertEqual(item["details"]["invalid_entries"], 1)
        self.assertNotIn("PRIVATE-RECEIPT-CONTENT", json.dumps(result))
        self.assertEqual(self.snapshot(), before)

    def test_changing_receipt_snapshot_is_not_treated_as_an_empty_healthy_queue(self):
        from provisioning import desk_outbox
        with self.local_ready(), mock.patch.object(desk_outbox, "status", return_value={
                "status": "changing", "valid_pending": 0, "queue_snapshot_complete": False, "reason": "queue_changing"}):
            result = self.run_check()
        item = self.item(result, "pending_receipts")
        self.assertEqual(item["status"], "warning")
        self.assertFalse(item["details"]["queue_snapshot_complete"])
        self.assertFalse(item["details"]["central_delivery_verified"])

    def test_missing_background_service_does_not_hide_healthy_foreground_app(self):
        self.service_mock.return_value = {"status": "not_installed", "active": False, "runtime_verified": False}
        with self.local_ready():
            result = self.run_check()
        self.assertEqual(result["status"], "attention")
        self.assertTrue(result["local_application_ready"])
        self.assertEqual(self.item(result, "system_service")["status"], "warning")

    def test_low_disk_and_pending_receipt_symlink_have_clear_actions(self):
        (self.instance / "outbox/unsafe.json").symlink_to(self.instance / "secrets/audit.json")
        disk = types.SimpleNamespace(f_bavail=1, f_frsize=4096, f_flag=0, f_files=1000, f_favail=1000)
        with self.local_ready(), mock.patch.object(os, "statvfs", return_value=disk):
            result = self.run_check()
        self.assertEqual(self.item(result, "disk")["status"], "blocked")
        self.assertEqual(self.item(result, "pending_receipts")["status"], "blocked")
        self.assertTrue(result["next_actions"])
        self.assertEqual(len(result["next_actions"]), len(set(result["next_actions"])))

    def test_remote_consent_and_disabled_identity_are_separate_clear_failures(self):
        self.fx.store.consent(self.customer, self.fx.store.policy(self.customer)["policy_hash"], False)
        with self.local_ready():
            result = self.run_check()
        self.assertEqual(self.item(result, "audit_ingress")["details"]["reason"], "consent_required")
        self.assertIs(result["audit_ingress_ready"], False)
        self.fx.store.set_customer_active(self.fx.admin, "alice", False)
        with self.local_ready():
            result = self.run_check()
        self.assertEqual(self.item(result, "audit_ingress")["details"]["reason"], "credential_rejected")

    def test_credential_rotation_during_check_never_claims_current_readiness(self):
        actual = doctor._audit_probe
        def rotate(config, **kwargs):
            result = actual(config, **kwargs)
            write_json(self.instance / "secrets/audit.json", {**config, "ingest_token": "rm_ingest_" + "n" * 43})
            return result
        with self.local_ready(), mock.patch.object(doctor, "_audit_probe", side_effect=rotate):
            result = self.run_check()
        self.assertFalse(result["audit_ingress_ready"])
        self.assertEqual(self.item(result, "audit_ingress")["details"]["reason"], "configuration_changed")

    def test_invalid_private_files_and_malicious_error_text_do_not_leak(self):
        write_json(self.instance / "secrets/audit.json", {**self.config, "audit_url": "https://api.example.com?secret=NEVER-DISCLOSE"})
        self.runtime_mock.side_effect = RuntimeError("NEVER-DISCLOSE-RUNTIME")
        self.service_mock.side_effect = RuntimeError("NEVER-DISCLOSE-SERVICE")
        with mock.patch.object(doctor, "_audit_probe") as remote:
            result = self.run_check()
        remote.assert_not_called()
        self.assertEqual(result["status"], "blocked")
        self.assertNotIn("NEVER-DISCLOSE", json.dumps(result))

    def test_invalid_options_are_rejected_before_any_probe(self):
        for options in ({"timeout": True}, {"timeout": float("nan")}, {"timeout": 0}, {"timeout": 16}, {"offline": "yes"}):
            with self.subTest(options=options), self.assertRaises(SetupError):
                self.run_check(**options)
        self.runtime_mock.assert_not_called()


if __name__ == "__main__":
    unittest.main()
