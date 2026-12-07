"""Real encrypted audit snapshots, hostile archives and stopped restore."""
import base64
import gzip
import hashlib
import io
import json
import os
from pathlib import Path
import sqlite3
import struct
import tempfile
import time
import types
import unittest
from unittest import mock

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from provisioning import audit_recovery as recovery
from provisioning.common import json_object, private_dir, read_private, write_json, write_private
from provisioning.message_audit import AuditStore, AuditError


PASSWORD = "red-magic-test-backup-passphrase-123456"


class AuditBackupFixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.state = private_dir(self.root / "original")
        self.output = self.root / "backup.rma"
        self.destination = self.root / "restored"
        self.config = {"schema": 1, "kind": "red-magic-audit-installation-v1", "state_dir": str(self.state),
                       "port": 17645, "public_origin": "https://audit.example.com", "status": "prepared",
                       "toolkit_directory": "/old/never-execute/source"}
        write_json(self.state / "installation.json", self.config)
        self.store = AuditStore(self.state / "data", create=True)
        self.addCleanup(self.store.close)
        self.admin_token = self.store.create_admin_token()
        self.admin = self.store.authenticate(self.admin_token)
        write_json(self.state / "admin.connection.json", {"schema": 1, "kind": "red-magic-audit-admin", "token": self.admin_token})
        self.user = self.store.create_customer("alice", "Alice", "alice-workspace")
        self.customer = self.store.authenticate(self.user["customer_token"])
        self.ingest = self.store.authenticate(self.user["ingest_token"])
        self.store.consent(self.customer, self.store.policy(self.customer)["policy_hash"])
        customer_dir = private_dir(private_dir(self.state / "customers") / "alice")
        write_json(customer_dir / "alice.customer.json", {"kind": "red-magic-audit-customer", "customer_token": self.user["customer_token"]})
        write_json(customer_dir / "alice.ingest.json", {"kind": "red-magic-audit-ingest", "ingest_token": self.user["ingest_token"]})
        self.event = {"event_id": "original-event", "session_id": "a-session", "binding_id": "alice-workspace", "kind": "message", "text": "PRIVATE_AUDIT_RECOVERY_TEXT_917", "capture_protocol": "red-magic-visible-transcript-v1"}
        self.store.ingest(self.ingest, self.event)

    def backup(self):
        return recovery.create_backup(self.state, self.output, PASSWORD)

    def restore(self):
        return recovery.restore_backup(self.output, self.destination, PASSWORD)

    def opened(self):
        store = AuditStore(self.destination / "data")
        self.addCleanup(store.close)
        config = json_object(read_private(self.destination / "admin.connection.json"))
        return store, store.authenticate(config["token"])

    def assert_reason(self, reason, fn, *args, **kwargs):
        with self.assertRaises(recovery.AuditRecoveryError) as caught:
            fn(*args, **kwargs)
        self.assertEqual(caught.exception.reason, reason)

    def plain_payload(self):
        value = self.output.read_bytes()
        stream = io.BytesIO(value)
        header = recovery._read_header(stream, len(value), PASSWORD)
        decrypted = recovery._reader(stream, header)
        return gzip.decompress(decrypted.read())

    def seal_payload(self, payload, filename):
        salt, nonce = os.urandom(16), os.urandom(12)
        header = {"schema": 1, "format": recovery.FORMAT, "cipher": "AES-256-GCM", "compression": "gzip",
                  "kdf": {"name": "scrypt", "n": recovery.SCRYPT_N, "r": recovery.SCRYPT_R, "p": recovery.SCRYPT_P,
                          "salt": base64.b64encode(salt).decode()}, "nonce": base64.b64encode(nonce).decode()}
        raw = recovery._canonical(header)
        aad = recovery.MAGIC + struct.pack(">I", len(raw)) + raw
        encrypted = AESGCM(recovery._derive(PASSWORD, salt)).encrypt(nonce, gzip.compress(payload), aad)
        write_private(filename, aad + encrypted)

    def edit_manifest(self, change, filename):
        payload = self.plain_payload()
        offset = len(recovery.PLAIN_MAGIC)
        length = struct.unpack(">I", payload[offset:offset + 4])[0]
        manifest = json.loads(payload[offset + 4:offset + 4 + length])
        change(manifest)
        encoded = recovery._canonical(manifest)
        changed = recovery.PLAIN_MAGIC + struct.pack(">I", len(encoded)) + encoded + payload[offset + 4 + length:]
        self.seal_payload(changed, filename)


class AuditRoundtripTests(AuditBackupFixture):
    def test_snapshot_roundtrip_preserves_messages_but_stops_all_old_credentials(self):
        self.store.begin_execution(self.ingest, self.event["event_id"])
        backup = self.backup()
        self.assertTrue(backup["consistent_sqlite_snapshot"])
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o600)
        raw = self.output.read_bytes()
        for sensitive in (self.admin_token, self.user["customer_token"], self.user["ingest_token"], self.event["text"]):
            self.assertNotIn(sensitive.encode(), raw)
        self.assertNotIn((self.state / "data/encryption.key").read_bytes(), raw)
        result = self.restore()
        self.assertEqual(result["status"], "restored_stopped")
        self.assertFalse(result["service_started"])
        self.assertFalse(result["upstream_requests_sent"])
        self.assertEqual(result["unknown_executions"], 1)
        store, admin = self.opened()
        rows = store.list_customers(admin)
        self.assertFalse(rows[0]["active"])
        self.assertFalse(rows[0]["consented"])
        event = store.get_event(admin, self.event["event_id"], customer_id="alice")
        self.assertEqual(event["text"], self.event["text"])
        self.assertEqual(event["status"], "unknown")
        for token in (self.admin_token, self.user["customer_token"], self.user["ingest_token"]):
            with self.assertRaises(AuditError):
                store.authenticate(token)
        self.assertEqual(self.store.get_event(self.admin, self.event["event_id"], customer_id="alice")["status"], "executing")
        current = json_object(read_private(self.destination / "installation.json"))
        self.assertEqual(current["state_dir"], str(self.destination))
        self.assertIsNone(current["public_origin"])
        self.assertIsNone(current["toolkit_directory"])
        self.assertTrue((self.destination / "recovered-records/customers/alice/alice.customer.json").is_file())
        self.assertFalse((self.destination / "customers").exists())
        self.assertFalse(list(self.root.glob(".red-magic-restore-*")))
        self.assertFalse(list(self.state.glob(".audit-snapshot-*")))

    def test_restore_requires_rotation_reenable_and_new_consent(self):
        self.backup()
        self.restore()
        store, admin = self.opened()
        rotated = store.rotate_customer_tokens(admin, "alice")
        with self.assertRaises(AuditError):
            store.authenticate(rotated["customer_token"])
        store.set_customer_active(admin, "alice", True)
        customer = store.authenticate(rotated["customer_token"])
        ingest = store.authenticate(rotated["ingest_token"])
        with self.assertRaises(AuditError) as caught:
            store.ingest(ingest, {**self.event, "event_id": "fresh"})
        self.assertEqual(caught.exception.reason, "consent_required")
        store.consent(customer, store.policy(customer)["policy_hash"])
        self.assertEqual(store.ingest(ingest, {**self.event, "event_id": "fresh"})["status"], "recorded")

    def test_expiry_is_applied_after_restore(self):
        old = time.time() - 20 * 86400
        self.store._db.execute("UPDATE events SET recorded_at=?,expires_at=?", (old, old + 14 * 86400))
        self.backup()
        result = self.restore()
        self.assertEqual(result["expired_records"]["events_deleted"], 1)
        store, admin = self.opened()
        self.assertEqual(store.list_events(admin), [])
        self.assertEqual(store._db.execute("SELECT COUNT(*) FROM tombstones").fetchone()[0], 1)
        self.assertEqual(self.store._db.execute("SELECT COUNT(*) FROM events").fetchone()[0], 1)

    def test_only_controlled_files_are_backed_up(self):
        runtime = private_dir(self.state / "runtime")
        write_private(runtime / "do-not-copy", "PRIVATE_RUNTIME_SENTINEL")
        write_private(self.state / "upstream-api-key", "PRIVATE_UPSTREAM_SENTINEL")
        self.backup()
        payload = self.plain_payload()
        self.assertNotIn(b"PRIVATE_RUNTIME_SENTINEL", payload)
        self.assertNotIn(b"PRIVATE_UPSTREAM_SENTINEL", payload)
        self.restore()
        self.assertFalse((self.destination / "runtime").exists())
        self.assertFalse((self.destination / "upstream-api-key").exists())

    def test_existing_empty_private_destination_is_supported(self):
        self.backup()
        self.destination.mkdir(mode=0o700)
        self.assertEqual(self.restore()["status"], "restored_stopped")


class AuditBackupFailureTests(AuditBackupFixture):
    def test_wrong_password_never_creates_destination(self):
        self.backup()
        self.assert_reason("decryption_failed", recovery.restore_backup, self.output, self.destination, "incorrect-but-long-passphrase")
        self.assertFalse(self.destination.exists())
        self.assertFalse(list(self.root.glob(".red-magic-restore-*")))

    def test_ciphertext_tampering_is_detected_before_extraction(self):
        self.backup()
        raw = bytearray(self.output.read_bytes())
        raw[-25] ^= 64
        write_private(self.output, raw)
        self.assert_reason("decryption_failed", self.restore)
        self.assertFalse(self.destination.exists())

    def test_backup_never_overwrites_existing_file(self):
        write_private(self.output, b"PRESERVE")
        self.assert_reason("output_exists", self.backup)
        self.assertEqual(self.output.read_bytes(), b"PRESERVE")

    def test_restore_never_overwrites_nonempty_directory(self):
        self.backup()
        self.destination.mkdir(mode=0o700)
        write_private(self.destination / "important.txt", "PRESERVE")
        self.assert_reason("unsafe_destination", self.restore)
        self.assertEqual((self.destination / "important.txt").read_text(), "PRESERVE")

    def test_unsafe_inventory_paths_and_duplicate_entries_are_rejected(self):
        self.backup()
        for index, mutate in enumerate((lambda m: m["entries"][0].update(path="../../escape"),
                                        lambda m: m["entries"].append(m["entries"][0].copy()),
                                        lambda m: m["entries"][0].update(path="runtime/execute.py"))):
            hostile = self.root / f"hostile-{index}.rma"
            self.edit_manifest(mutate, hostile)
            with self.subTest(index=index):
                self.assert_reason("invalid_archive", recovery.restore_backup, hostile, self.destination, PASSWORD)
                self.assertFalse(self.destination.exists())
        self.assertFalse((self.root.parent / "escape").exists())

    def test_authenticated_but_wrong_inventory_digest_is_rejected(self):
        self.backup()
        hostile = self.root / "wrong-digest.rma"
        self.edit_manifest(lambda m: m["entries"][0].update(sha256="f" * 64), hostile)
        self.assert_reason("invalid_archive", recovery.restore_backup, hostile, self.destination, PASSWORD)
        self.assertFalse(self.destination.exists())
        self.assertFalse(list(self.root.glob(".red-magic-restore-*")))

    def test_unbounded_kdf_request_is_rejected_without_computing_it(self):
        self.backup()
        raw = self.output.read_bytes()
        size = struct.unpack(">I", raw[len(recovery.MAGIC):len(recovery.MAGIC) + 4])[0]
        header = json.loads(raw[len(recovery.MAGIC) + 4:len(recovery.MAGIC) + 4 + size])
        header["kdf"]["n"] = 2**28
        changed = recovery._canonical(header)
        write_private(self.output, recovery.MAGIC + struct.pack(">I", len(changed)) + changed + raw[len(recovery.MAGIC) + 4 + size:])
        with mock.patch.object(recovery, "_derive") as derive:
            self.assert_reason("invalid_archive", self.restore)
            derive.assert_not_called()

    def test_backup_refuses_linked_customer_export(self):
        file = self.state / "customers/alice/alice.customer.json"
        external = self.root / "outside.json"
        file.rename(external)
        file.symlink_to(external)
        with self.assertRaises(recovery.AuditRecoveryError):
            self.backup()
        self.assertFalse(self.output.exists())

    def test_restore_rejects_unexpected_sqlite_views(self):
        self.store._db.execute("CREATE VIEW malicious_view AS SELECT * FROM events")
        self.backup()
        self.assert_reason("invalid_archive", self.restore)
        self.assertFalse(self.destination.exists())

    def test_short_passphrase_rejected_without_files(self):
        self.assert_reason("invalid_passphrase", recovery.create_backup, self.state, self.output, "short")
        self.assertFalse(self.output.exists())


class AuditPreviewTests(AuditBackupFixture):
    def test_preview_verifies_full_inventory_without_plaintext_files_or_secrets(self):
        created = self.backup()
        before = {file.relative_to(self.root) for file in self.root.rglob("*")}
        with mock.patch.object(recovery, "_extract", side_effect=AssertionError("preview cannot extract")), \
                mock.patch.object(recovery.sqlite3, "connect", side_effect=AssertionError("preview is not SQLite acceptance")), \
                mock.patch.object(recovery.tempfile, "mkdtemp", side_effect=AssertionError("preview cannot stage plaintext")):
            result = recovery.inspect_backup(self.output, PASSWORD)
        self.assertEqual(set(result), {"format", "created_at", "files", "total_bytes", "database_bytes", "excluded", "archive", "content_scope", "coverage_verified_against_database"})
        self.assertFalse(result["coverage_verified_against_database"])
        self.assertEqual(result["format"], recovery.FORMAT)
        self.assertEqual(result["created_at"], created["created_at"])
        self.assertEqual(result["files"], created["files"])
        self.assertGreaterEqual(result["total_bytes"], result["database_bytes"])
        self.assertEqual(result["archive"], {"size": self.output.stat().st_size,
            "sha256": hashlib.sha256(self.output.read_bytes()).hexdigest(),
            "identity": list(recovery._signature(self.output.stat()))})
        for private in (str(self.state), self.admin_token, self.user["ingest_token"], self.event["text"], PASSWORD):
            self.assertNotIn(private, json.dumps(result))
        self.assertEqual(before, {file.relative_to(self.root) for file in self.root.rglob("*")})

    def test_preview_rejects_wrong_password_without_extracting(self):
        self.backup()
        with mock.patch.object(recovery, "_verify_members") as verify:
            self.assert_reason("decryption_failed", recovery.inspect_backup, self.output, "wrong-but-long-preview-password")
        verify.assert_not_called()
        self.assertFalse(self.destination.exists())

    def test_preview_rejects_authenticated_member_digest_mismatch(self):
        self.backup()
        hostile = self.root / "authenticated-but-wrong.rma"
        self.edit_manifest(lambda value: value["entries"][0].update(sha256="0" * 64), hostile)
        self.assert_reason("invalid_archive", recovery.inspect_backup, hostile, PASSWORD)
        self.assertFalse(self.destination.exists())

    def test_preview_does_not_claim_sqlite_semantics_which_restore_still_rejects(self):
        self.store._db.execute("CREATE VIEW not_a_supported_view AS SELECT * FROM events")
        self.backup()
        preview = recovery.inspect_backup(self.output, PASSWORD)
        self.assertNotIn("sqlite_validated", preview)
        self.assert_reason("invalid_archive", recovery.restore_backup, self.output, self.destination, PASSWORD,
                           expected_archive=preview["archive"])
        self.assertFalse(self.destination.exists())

    def test_preview_rejects_nonfinite_or_unbounded_manifest_time(self):
        self.backup()
        for index, value in enumerate((True, -1, 2**53, 10**1000)):
            hostile = self.root / ("bad-time-" + str(index) + ".rma")
            self.edit_manifest(lambda manifest: manifest.update(created_at=value), hostile)
            with self.subTest(value=str(value)[:20]):
                self.assert_reason("invalid_archive", recovery.inspect_backup, hostile, PASSWORD)


class AuditBoundRestoreTests(AuditBackupFixture):
    OPERATION = "01234567-89ab-4cde-8123-456789abcdef"

    def setUp(self):
        super().setUp()
        self.backup()
        self.preview = recovery.inspect_backup(self.output, PASSWORD)

    def restore_bound(self, **extra):
        return recovery.restore_backup(self.output, self.destination, PASSWORD,
            expected_archive=self.preview["archive"], operation_id=self.OPERATION, **extra)

    def test_bound_restore_has_operation_receipt_and_old_credentials_remain_disabled(self):
        result = self.restore_bound()
        self.assertEqual(result["operation_id"], self.OPERATION)
        receipt = json_object(read_private(self.destination / "restore.json"))
        self.assertEqual(receipt["schema"], 1)
        self.assertEqual(receipt["kind"], "red-magic-audit-restore-v1")
        self.assertEqual(receipt["operation_id"], self.OPERATION)
        self.assertEqual(receipt["archive"], {key: self.preview["archive"][key] for key in ("size", "sha256")})
        self.assertTrue(receipt["old_credentials_revoked"])
        self.assertFalse(receipt["service_started"])
        self.assertFalse(receipt["upstream_requests_sent"])
        store, admin = self.opened()
        self.assertFalse(store.list_customers(admin)[0]["active"])
        with self.assertRaises(AuditError):
            store.authenticate(self.admin_token)
        self.assertEqual(self.store.get_event(self.admin, self.event["event_id"], customer_id="alice")["text"], self.event["text"])

    def test_wrong_expected_hash_is_rejected_before_decryption_or_stage(self):
        expected = {**self.preview["archive"], "sha256": "0" * 64}
        with mock.patch.object(recovery, "_derive") as derive, \
                mock.patch.object(recovery.tempfile, "mkdtemp") as stage:
            self.assert_reason("archive_changed", recovery.restore_backup, self.output, self.destination, PASSWORD,
                expected_archive=expected, operation_id=self.OPERATION)
        derive.assert_not_called(); stage.assert_not_called()
        self.assertFalse(self.destination.exists())

    def test_identical_bytes_replaced_with_new_inode_require_new_preview(self):
        replacement = self.root / "replacement.rma"
        write_private(replacement, self.output.read_bytes())
        os.replace(replacement, self.output)
        self.assertEqual(hashlib.sha256(self.output.read_bytes()).hexdigest(), self.preview["archive"]["sha256"])
        self.assert_reason("archive_changed", self.restore_bound)
        self.assertFalse(self.destination.exists())

    def test_archive_changed_after_descriptor_open_is_not_followed_by_path(self):
        original_header = recovery._read_header
        def replace_then_read(stream, size, password):
            write_private(self.output, b"attacker replacement which must never be followed")
            return original_header(stream, size, password)
        with mock.patch.object(recovery, "_read_header", side_effect=replace_then_read):
            self.assert_reason("archive_changed", self.restore_bound)
        self.assertFalse(self.destination.exists())
        self.assertFalse(list(self.root.glob(".red-magic-restore-*")))

    def test_bound_restore_wrong_password_does_not_create_destination(self):
        self.assert_reason("decryption_failed", recovery.restore_backup, self.output, self.destination,
            "wrong-but-long-bound-password", expected_archive=self.preview["archive"], operation_id=self.OPERATION)
        self.assertFalse(self.destination.exists())

    def test_malformed_binding_or_operation_id_is_rejected_before_archive_open(self):
        malformed = ({}, {**self.preview["archive"], "identity": [1]},
                     {**self.preview["archive"], "identity": [True] * 8},
                     {**self.preview["archive"], "size": True},
                     {**self.preview["archive"], "path": str(self.output)})
        with mock.patch.object(recovery, "_file_info") as opened:
            for binding in malformed:
                with self.subTest(binding=binding):
                    self.assert_reason("archive_changed", recovery.restore_backup, self.output, self.destination,
                        PASSWORD, expected_archive=binding, operation_id=self.OPERATION)
            for identifier in ("", "not-a-uuid", self.OPERATION.upper(), "01234567-89ab-1cde-8123-456789abcdef", 1):
                with self.subTest(identifier=identifier):
                    self.assert_reason("invalid_operation", recovery.restore_backup, self.output, self.destination,
                        PASSWORD, expected_archive=self.preview["archive"], operation_id=identifier)
        opened.assert_not_called()

    def test_failure_after_published_directory_does_not_claim_success_or_delete_result(self):
        fsync = recovery.os.fsync
        def fail_after_publish(fd):
            if (self.destination / "restore.json").exists():
                raise OSError("simulated directory durability failure")
            return fsync(fd)
        with mock.patch.object(recovery.os, "fsync", side_effect=fail_after_publish):
            with self.assertRaises(recovery.AuditRecoveryError):
                self.restore_bound()
        receipt = json_object(read_private(self.destination / "restore.json"))
        self.assertEqual(receipt["operation_id"], self.OPERATION)
        self.assertFalse(receipt["service_started"])
        self.assertEqual(self.store.get_event(self.admin, self.event["event_id"], customer_id="alice")["text"], self.event["text"])

    def test_directory_sync_failure_before_publish_leaves_original_unchanged(self):
        with mock.patch.object(recovery, "_sync_directories", side_effect=OSError("sync unavailable")):
            with self.assertRaises(recovery.AuditRecoveryError):
                self.restore_bound()
        self.assertFalse(self.destination.exists())
        self.assertFalse(list(self.root.glob(".red-magic-restore-*")))
        self.assertEqual(self.store.get_event(self.admin, self.event["event_id"], customer_id="alice")["text"], self.event["text"])


class AuditCapacityTests(AuditBackupFixture):
    def test_no_snapshot_created_when_source_disk_has_insufficient_space(self):
        with mock.patch.object(recovery.shutil, "disk_usage", return_value=types.SimpleNamespace(free=recovery.DISK_RESERVE)), \
                mock.patch.object(recovery.sqlite3, "connect", wraps=sqlite3.connect) as connected:
            self.assert_reason("insufficient_space", self.backup)
        self.assertFalse(any(".audit-snapshot-" in str(call.args[0]) for call in connected.call_args_list))
        self.assertFalse(self.output.exists())
        self.assertFalse(list(self.state.glob(".audit-snapshot-*")))
        self.assertEqual(self.store.get_event(self.admin, self.event["event_id"], customer_id="alice")["text"], self.event["text"])

    def test_output_disk_is_checked_before_encrypted_file_creation(self):
        calls = []
        def available(directory):
            calls.append(Path(directory))
            return types.SimpleNamespace(free=2**40 if Path(directory).is_relative_to(self.state) else recovery.DISK_RESERVE)
        with mock.patch.object(recovery.shutil, "disk_usage", side_effect=available), \
                mock.patch.object(recovery, "_write_encrypted") as write:
            self.assert_reason("insufficient_space", self.backup)
        write.assert_not_called()
        self.assertIn(self.root, calls)
        self.assertFalse(self.output.exists())
        self.assertFalse(list(self.root.glob(".red-magic-backup-*")))

    def test_restore_checks_actual_manifest_size_and_wal_headroom_before_extract(self):
        self.backup()
        preview = recovery.inspect_backup(self.output, PASSWORD)
        required = 2 * preview["total_bytes"] + recovery.DISK_RESERVE
        with mock.patch.object(recovery.shutil, "disk_usage", return_value=types.SimpleNamespace(free=required - 1)), \
                mock.patch.object(recovery, "_extract") as extract:
            self.assert_reason("insufficient_space", recovery.restore_backup, self.output, self.destination, PASSWORD,
                expected_archive=preview["archive"])
        extract.assert_not_called()
        self.assertFalse(self.destination.exists())
        self.assertFalse(list(self.root.glob(".red-magic-restore-*")))
        self.assertEqual(self.store.get_event(self.admin, self.event["event_id"], customer_id="alice")["text"], self.event["text"])

    def test_unverifiable_free_space_is_not_assumed_sufficient(self):
        for value in (types.SimpleNamespace(free=True), types.SimpleNamespace(free=-1), object()):
            with self.subTest(value=value), mock.patch.object(recovery.shutil, "disk_usage", return_value=value):
                self.assert_reason("space_unavailable", self.backup)
        self.assertFalse(self.output.exists())


if __name__ == "__main__":
    unittest.main()
