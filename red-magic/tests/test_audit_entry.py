import contextlib
import io
import json
import os
from pathlib import Path
import tempfile
import types
import unittest
from unittest import mock

import oneclick
from provisioning import audit_cli, audit_runtime
from provisioning.common import SetupError, read_private, write_json, write_private
from provisioning.message_audit import AuditStore, AuditError


class AuditEntryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.state = Path(self.temp.name) / "audit"
        self.output = io.StringIO()
        self.installer = types.SimpleNamespace(persist_source=lambda role: str(Path(self.temp.name) / "toolkit"),
            ask=lambda *a, **k: k.get("default") or (a[1] if len(a) > 1 else "alice"))

    def args(self, action, *args):
        return oneclick.parser().parse_args(["audit", "--state-dir", str(self.state), "--action", action, "--no-prompt", *args])

    def call(self, action, *args):
        with mock.patch.object(audit_runtime, "in_managed_runtime", return_value=True), contextlib.redirect_stdout(self.output):
            return audit_cli.run(self.args(action, *args), self.installer)

    def test_setup_is_repeatable_and_does_not_leak_credentials(self):
        self.call("setup")
        original = read_private(self.state / "admin.connection.json")
        self.call("setup")
        self.assertEqual(original, read_private(self.state / "admin.connection.json"))
        document = json.loads(original)
        self.assertNotIn(document["token"], self.output.getvalue())
        self.assertEqual((self.state / "Red-Magic-Audit.command").stat().st_mode & 0o777, 0o700)

    def test_customer_export_role_separation_rotation_and_revocation(self):
        self.call("setup")
        self.call("add-customer", "--customer", "alice", "--display-name", "测试客户")
        customer = json.loads(read_private(self.state / "customers/alice/alice.customer.json"))
        ingest = json.loads(read_private(self.state / "customers/alice/alice.ingest.json"))
        self.assertNotIn("ingest_token", customer)
        self.assertNotIn("customer_token", ingest)
        with AuditStore(self.state / "data") as store:
            principal = store.authenticate(customer["customer_token"], roles={"customer"})
            self.assertFalse(store.policy(principal)["consented"])
            with self.assertRaises(AuditError):
                store.authenticate(ingest["ingest_token"], roles={"customer"})
        self.call("rotate", "--customer", "alice")
        changed = json.loads(read_private(self.state / "customers/alice/alice.customer.json"))
        self.assertNotEqual(changed["customer_token"], customer["customer_token"])
        with AuditStore(self.state / "data") as store:
            with self.assertRaises(AuditError):
                store.authenticate(customer["customer_token"])
            store.authenticate(changed["customer_token"])
        self.call("revoke", "--customer", "alice")
        with AuditStore(self.state / "data") as store:
            with self.assertRaises(AuditError):
                store.authenticate(changed["customer_token"])
        self.assertNotIn(customer["customer_token"], self.output.getvalue())
        self.assertNotIn(ingest["ingest_token"], self.output.getvalue())

    def test_setup_refuses_silent_public_address_change(self):
        self.call("setup", "--public-origin", "https://audit.example.com")
        with self.assertRaises(SetupError):
            self.call("setup", "--public-origin", "https://other.example.com")

    def test_status_missing_is_read_only(self):
        with mock.patch.object(audit_runtime, "ensure_runtime") as install:
            self.call("status")
        install.assert_not_called()
        self.assertFalse(self.state.exists())

    def test_public_origin_matches_server_validation(self):
        self.assertEqual(audit_cli.normalize_origin("https://Audit.Example.com/"), "https://audit.example.com")
        for bad in ("https://localhost", "https://127.0.0.1", "https://a..example.com", "https://u:p@example.com", "http://example.com", "https://example.com/x"):
            with self.subTest(bad=bad), self.assertRaises(SetupError):
                audit_cli.normalize_origin(bad)

    def test_pending_export_recovered_without_changing_tokens(self):
        self.call("setup")
        folder = self.state / "customers/alice"
        customer = {"customer_token": "fixture", "portal_url": "http://127.0.0.1:17645"}
        service = {"ingest_token": "different-fixture", "audit_url": "http://127.0.0.1:17645"}
        write_json(folder / "pending-export.json", {"customer": customer, "service": service})
        self.call("setup")
        self.assertEqual(json.loads(read_private(folder / "alice.customer.json")), customer)
        self.assertFalse((folder / "pending-export.json").exists())

    def test_subprocess_arguments_never_include_access_credentials(self):
        args = self.args("serve")
        with mock.patch.object(audit_runtime, "runtime_python", return_value=Path("/private/runtime/bin/python")), \
                mock.patch.object(audit_cli.subprocess, "run", return_value=types.SimpleNamespace(returncode=0)) as launch:
            self.assertEqual(audit_cli._reexecute(args, self.state), 0)
        command = launch.call_args.args[0]
        self.assertIn("serve", command)
        self.assertFalse(any("token" in word.lower() or "password" in word.lower() for word in command))

    def test_runtime_env_discards_provider_secrets_and_package_index_injection(self):
        with mock.patch.dict(os.environ, {"ANTHROPIC_API_KEY": "fixture-secret", "PYTHONPATH": "/untrusted",
                "PIP_INDEX_URL": "https://bad.invalid", "HTTPS_PROXY": "http://configured-proxy.invalid"}):
            environment = audit_runtime._environment()
        self.assertNotIn("ANTHROPIC_API_KEY", environment)
        self.assertNotIn("PYTHONPATH", environment)
        self.assertNotIn("PIP_INDEX_URL", environment)
        self.assertEqual(environment["HTTPS_PROXY"], "http://configured-proxy.invalid")

    def test_backup_restore_cli_stays_stopped_and_reissues_reviewed_origin(self):
        self.call("setup", "--public-origin", "https://audit.example.com")
        self.call("add-customer", "--customer", "alice")
        old = json.loads(read_private(self.state / "customers/alice/alice.customer.json"))
        password_file = Path(self.temp.name) / "backup.passphrase"
        write_private(password_file, "a private test passphrase only\n")
        self.call("backup", "--passphrase-file", str(password_file))
        backups = list((self.state / "backups").glob("*.rma"))
        self.assertEqual(len(backups), 1)
        restored = Path(self.temp.name) / "restored"
        self.call("restore", "--backup-file", str(backups[0]), "--restore-dir", str(restored),
                  "--passphrase-file", str(password_file))
        original_state = self.state
        self.state = restored
        with self.assertRaises(SetupError):
            self.call("serve")
        self.call("setup", "--public-origin", "https://restored.example.com", "--port", "17699")
        admin = json.loads(read_private(restored / "admin.connection.json"))
        self.assertEqual(admin["portal_url"], "https://restored.example.com")
        self.call("rotate", "--customer", "alice")
        self.call("enable", "--customer", "alice")
        new = json.loads(read_private(restored / "customers/alice/alice.customer.json"))
        with AuditStore(restored / "data") as store:
            with self.assertRaises(AuditError):
                store.authenticate(old["customer_token"])
            principal = store.authenticate(new["customer_token"])
            self.assertFalse(store.policy(principal)["consented"])
        self.assertTrue((original_state / "installation.json").is_file())


if __name__ == "__main__":
    unittest.main()
