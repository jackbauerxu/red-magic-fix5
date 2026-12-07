"""Offline export, exact proxy boundaries and executable-free planning."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

from provisioning import server_configuration as config, offsite_backup
from provisioning.common import SetupError


class MessageServerConfigurationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.destination = self.root / "server-config"

    def test_export_creates_reviewable_private_files_without_network_or_services(self):
        with mock.patch("socket.socket", side_effect=AssertionError("export may not use network")), \
             mock.patch("subprocess.run", side_effect=AssertionError("export may not execute commands")):
            result = config.export(self.destination, "https://audit.example.test", "redmagic")
        self.assertEqual(result["status"], "exported")
        self.assertFalse(result["server_deployed"])
        self.assertFalse(result["service_started"])
        self.assertFalse(result["network_contacted"])
        expected = {"README.md", "prepare-server.sh", "nginx-red-magic-audit.conf", "offsite-backup.example.json",
                    "s3-minimum-policy.json", "server-plan.json", "SHA256SUMS"}
        self.assertEqual({p.name for p in self.destination.iterdir()}, expected)
        self.assertEqual(self.destination.stat().st_mode & 0o777, 0o700)
        for file in self.destination.iterdir(): self.assertEqual(file.stat().st_mode & 0o777, 0o600)
        for row in result["files"]:
            data = (self.destination / row["path"]).read_bytes()
            self.assertEqual(len(data), row["bytes"])
            self.assertEqual(hashlib.sha256(data).hexdigest(), row["sha256"])
        script = self.destination / "prepare-server.sh"
        syntax = subprocess.run(["bash", "-n", str(script)], capture_output=True, timeout=5)
        self.assertEqual(syntax.returncode, 0)
        self.assertIn("--public-origin 'https://audit.example.test'", script.read_text())

    def test_proxy_preserves_origin_and_auth_and_only_large_existing_import_path(self):
        config.export(self.destination, "https://audit.example.test")
        nginx = (self.destination / "nginx-red-magic-audit.conf").read_text()
        self.assertIn("listen 443 ssl;", nginx)
        self.assertIn("location = /api/backups/import", nginx)
        self.assertEqual(nginx.count("client_max_body_size 523m;"), 1)
        self.assertEqual(nginx.count("client_max_body_size 1m;"), 1)
        self.assertNotIn("proxy_set_header Origin", nginx)
        self.assertNotIn("proxy_set_header Authorization", nginx)
        self.assertEqual(nginx.count('proxy_set_header Host "audit.example.test";'), 2)
        self.assertEqual(nginx.count("proxy_next_upstream off;"), 2)
        self.assertEqual(nginx.count("proxy_pass http://127.0.0.1:17645;"), 2)
        self.assertNotIn("17647", nginx)
        self.assertNotIn("proxy_ssl_verify off", nginx)

    def test_secret_placeholders_are_disabled_and_rejected_as_real_config(self):
        config.export(self.destination, "https://audit.example.test")
        value = json.loads((self.destination / "offsite-backup.example.json").read_text())
        self.assertFalse(value["enabled"])
        with self.assertRaises(offsite_backup.OffsiteError): offsite_backup._input(value)
        value.update(access_key_id="test-access-key", secret_access_key="test-secret-key-123456",
                     backup_passphrase="private test recovery phrase 123456")
        parsed, secret = offsite_backup._input(value)
        self.assertEqual(parsed["interval_seconds"], 86400)
        self.assertEqual(parsed["retain_local"], 7)
        self.assertNotIn("secret_access_key", parsed)
        policy = json.loads((self.destination / "s3-minimum-policy.json").read_text())
        self.assertEqual(policy["Statement"][0]["Action"], ["s3:PutObject", "s3:GetObject"])

    def test_injected_domain_user_and_existing_directory_are_rejected(self):
        for origin in ("http://audit.example.test", "https://user:pass@audit.example.test", "https://audit.example.test/path",
                       "https://audit.example.test?secret=key", "https://audit.example.test:8443", "https://aud\nit.example.test",
                       "https://audit.example.test;return200", "https://audit.example.test#fragment"):
            with self.subTest(origin=origin), self.assertRaises(SetupError): config.export(self.destination, origin)
        for user in ("root", "bad;id", "../other", "-start", "a b", "a\nb"):
            with self.subTest(user=user), self.assertRaises(SetupError): config.export(self.destination, "https://audit.example.test", user)
        self.assertFalse(self.destination.exists())
        config.export(self.destination, "https://audit.example.test")
        original = (self.destination / "server-plan.json").read_bytes()
        with self.assertRaises(SetupError): config.export(self.destination, "https://different.example.test")
        self.assertEqual((self.destination / "server-plan.json").read_bytes(), original)

    def test_capacity_arithmetic_does_not_claim_database_limit_or_load_test_removed(self):
        plan = config.capacity_plan()
        self.assertEqual(plan["estimated_ledger_bytes"], 20 * 20 * 16 * 1024 * 14 * 4)
        self.assertEqual(plan["ledger_protection_limit_bytes"], 512 * 1024 * 1024)
        self.assertFalse(plan["load_tested"])
        larger = config.capacity_plan(customers=100, turns_per_customer_per_day=50, visible_kib_per_turn=20)
        self.assertTrue(larger["exceeds_current_database_limit"])
        with self.assertRaises(SetupError): config.capacity_plan(retention_days=366)
        with self.assertRaises(SetupError): config.capacity_plan(customers=True)

    def test_real_nginx_accepts_generated_tls_proxy_configuration(self):
        binary = os.environ.get("GATEWAY_TEST_NGINX")
        if not binary or not Path(binary).is_file():
            self.skipTest("real nginx binary was not supplied; no syntax assertion ran")
        import datetime as dt
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID
        config.export(self.destination, "https://audit.example.test")
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "audit.example.test")])
        now = dt.datetime.now(dt.timezone.utc)
        certificate = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
                       .serial_number(x509.random_serial_number()).not_valid_before(now - dt.timedelta(days=1))
                       .not_valid_after(now + dt.timedelta(days=1)).sign(key, hashes.SHA256()))
        cert_file, key_file = self.root / "fixture-cert.pem", self.root / "fixture-key.pem"
        cert_file.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
        key_file.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        key_file.chmod(0o600)
        site = (self.destination / "nginx-red-magic-audit.conf").read_text()
        site = site.replace("/etc/letsencrypt/live/audit.example.test/fullchain.pem", str(cert_file))
        site = site.replace("/etc/letsencrypt/live/audit.example.test/privkey.pem", str(key_file))
        site = site.replace("/var/log/nginx/red-magic-audit-error.log", str(self.root / "site-error.log"))
        # Keep every proxy/TLS directive but use ordinary-user loopback ports
        # in this fixture; neither test nor export acquires privileged binds.
        import socket
        sockets = [socket.socket(), socket.socket()]
        try:
            for sock in sockets: sock.bind(("127.0.0.1", 0))
            ports = [sock.getsockname()[1] for sock in sockets]
        finally:
            for sock in sockets: sock.close()
        site = site.replace("listen 80;", "listen 127.0.0.1:" + str(ports[0]) + ";")
        site = site.replace("listen 443 ssl;", "listen 127.0.0.1:" + str(ports[1]) + " ssl;")
        (self.root / "logs").mkdir(mode=0o700)
        configuration = self.root / "nginx.conf"
        configuration.write_text("error_log " + str(self.root / "error.log") + ";\npid " + str(self.root / "nginx.pid")
                                 + ";\nevents {}\nhttp {\nclient_body_temp_path " + str(self.root / "body")
                                 + ";\nproxy_temp_path " + str(self.root / "proxy") + ";\n" + site + "\n}\n")
        result = subprocess.run([binary, "-t", "-p", str(self.root), "-c", str(configuration)],
                                capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
