"""Exercise the shipped readiness client against the real audit HTTP/store.

Wire corruption and native WS framing live in test_managed_readiness. These
tests keep the real HTTP handler, authentication and encrypted SQLite store;
only an explicit retention I/O failure and forbidden outbound paths are faked.
"""
from __future__ import annotations

import http.client
import json
from pathlib import Path
import socket
import tempfile
import threading
import unittest
from unittest import mock

from provisioning import audit_service, managed_readiness
from provisioning.common import private_dir, write_json
from provisioning.message_audit import AuditStore


class AuditReadinessIntegrationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="redmagic-readiness-integration-")
        self.addCleanup(temporary.cleanup)
        self.root = private_dir(Path(temporary.name) / "audit")
        self.store = AuditStore(self.root / "data", create=True)
        self.addCleanup(self.store.close)
        self.admin_token = self.store.create_admin_token()
        self.admin = self.store.authenticate(self.admin_token)
        self.customer = self.store.create_customer("alice", "Readiness fixture", "desk-alice")

    def start(self, *, explicit_identity=True):
        # The real factory starts retention before accepting any health check.
        # A private installation record is written only after the dynamic port
        # is bound. The optional operations coordinator is outside this test.
        server = audit_service.create_server(self.store, port=0,
            installation_dir=self.root if explicit_identity else None)
        self.addCleanup(server.server_close)
        self.port = server.server_address[1]
        write_json(self.root / "installation.json", {
            "schema": 1, "kind": "red-magic-audit-installation-v1",
            "state_dir": str(self.root), "status": "prepared", "port": self.port,
        })
        self.credential(self.admin_token)
        thread = threading.Thread(target=lambda: server.serve_forever(poll_interval=.01), daemon=True)
        thread.start()
        def stop():
            server.shutdown()
            server.server_close()
            thread.join(timeout=3)
            self.assertFalse(thread.is_alive())
        self.addCleanup(stop)
        self.server = server
        return server

    def credential(self, token):
        write_json(self.root / "admin.connection.json", {
            "schema": 1, "kind": "red-magic-audit-admin", "token": token,
        })

    def request_health(self, token):
        client = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        try:
            client.request("GET", "/v1/health", headers={
                "Authorization": "Bearer " + token, "X-Red-Magic-Probe": "a" * 32,
            })
            response = client.getresponse()
            return response.status, json.loads(response.read(65536))
        finally:
            client.close()

    def test_factory_health_accepts_real_admin_and_reads_real_store(self):
        self.start()
        with mock.patch.object(self.store, "stats", wraps=self.store.stats) as actual_stats:
            result = managed_readiness.check(self.root, "audit")
        actual_stats.assert_called_once()
        self.assertEqual(actual_stats.call_args.args[0]["role"], "admin")
        self.assertEqual(result["status"], "ready", result)
        for flag in ("application_ready_verified", "authenticated", "protocol_verified",
                     "installation_identity_verified", "storage_readable", "retention_ok"):
            self.assertTrue(result[flag], flag)
        for secret in (self.admin_token, self.customer["customer_token"],
                       self.customer["ingest_token"], str(self.root)):
            self.assertNotIn(secret, json.dumps(result))

    def test_retention_failure_degrades_then_recovers_without_hiding_authentication(self):
        self.start()
        with mock.patch.object(self.store, "purge_expired", side_effect=OSError("private retention detail")):
            self.assertFalse(self.server.check_retention())
        result = managed_readiness.check(self.root, "audit")
        self.assertEqual(result["reason"], "maintenance_degraded", result)
        self.assertEqual(result["status"], "not_ready")
        self.assertFalse(result["application_ready_verified"])
        self.assertFalse(result["retention_ok"])
        self.assertTrue(result["authenticated"])
        self.assertTrue(result["storage_readable"])
        self.assertNotIn("private retention detail", json.dumps(result))
        self.assertTrue(self.server.check_retention())
        self.assertEqual(managed_readiness.check(self.root, "audit")["status"], "ready")

    def test_unknown_retention_is_not_ready_even_when_credential_is_accepted(self):
        self.start()
        self.server.retention = {"retention_ok": None, "last_attempt_at": None, "last_success_at": None}
        result = managed_readiness.check(self.root, "audit")
        self.assertEqual(result["reason"], "maintenance_degraded", result)
        self.assertTrue(result["authenticated"])
        self.assertFalse(result["retention_ok"])
        self.assertFalse(result["application_ready_verified"])

    def test_customer_and_ingest_credentials_cannot_use_admin_health(self):
        self.start()
        for name in ("customer_token", "ingest_token"):
            with self.subTest(role=name):
                code, document = self.request_health(self.customer[name])
                self.assertEqual(code, 403, document)
                self.assertFalse(document["ok"])
                self.assertNotIn("result", document)
                self.assertNotIn(self.customer[name], json.dumps(document))
        self.assertEqual(self.store.stats(self.admin)["events"], 0)

    def test_unknown_admin_token_is_not_authenticated(self):
        self.start()
        self.credential("rm_admin_" + "z" * 43)
        result = managed_readiness.check(self.root, "audit")
        self.assertEqual(result["reason"], "authentication_failed", result)
        self.assertTrue(result["local_http_responded"])
        self.assertFalse(result["authenticated"])
        self.assertFalse(result["application_ready_verified"])

    def test_server_without_explicit_installation_identity_cannot_report_ready(self):
        self.start(explicit_identity=False)
        result = managed_readiness.check(self.root, "audit")
        self.assertEqual(result["reason"], "service_unavailable", result)
        self.assertFalse(result["installation_identity_verified"])
        self.assertFalse(result["application_ready_verified"])

    def test_readiness_neither_grants_consent_nor_starts_model_or_external_requests(self):
        self.start()
        principal = self.store.authenticate(self.customer["customer_token"])
        before_policy = self.store.policy(principal)
        before_stats = self.store.stats(self.admin)
        self.assertFalse(before_policy["consented"])
        original_connect = socket.socket.connect
        connections = []
        def only_this_loopback(sock, address):
            self.assertEqual(address, ("127.0.0.1", self.port))
            connections.append(address)
            return original_connect(sock, address)
        with mock.patch("socket.socket.connect", new=only_this_loopback), \
                mock.patch("socket.getaddrinfo", side_effect=AssertionError("unexpected DNS")), \
                mock.patch("subprocess.Popen", side_effect=AssertionError("unexpected model process")):
            result = managed_readiness.check(self.root, "audit")
        self.assertEqual(result["status"], "ready", result)
        self.assertEqual(connections, [("127.0.0.1", self.port)])
        self.assertEqual(self.store.policy(principal), before_policy)
        self.assertEqual(self.store.stats(self.admin), before_stats)
        for flag in ("model_called", "provider_checked", "public_endpoint_checked",
                     "customer_consent_checked", "persistent_check_record_written"):
            self.assertFalse(result[flag], flag)


if __name__ == "__main__":
    unittest.main()
