"""Actual HTTP download, authenticated recovery, failure and no-overwrite gates."""
import hashlib
import json
import os
from unittest import mock

from provisioning import offsite_backup as offsite
from provisioning.common import private_dir, write_private, read_private, json_object
from provisioning.message_audit import AuditStore
from tests.test_audit_recovery import AuditBackupFixture, PASSWORD
from tests.test_offsite_backup import S3Fixture, ACCESS, SECRET


class RemoteRecoveryTests(AuditBackupFixture):
    def setUp(self):
        super().setUp()
        self.remote = S3Fixture()
        self.addCleanup(self.remote.close)
        self.value = {"schema": 1, "kind": offsite.INPUT_KIND, "provider": "s3",
                      "endpoint": self.remote.endpoint, "region": "us-east-1",
                      "bucket": "red-magic-test", "prefix": "daily/central",
                      "access_key_id": ACCESS, "secret_access_key": SECRET,
                      "backup_passphrase": PASSWORD, "interval_seconds": 900, "retain_local": 1}
        offsite.configure_value(self.state, self.value)
        self.job = offsite.run_due(self.state)
        self.other = private_dir(self.root / "recovery-target")

    def test_download_uses_real_get_and_validates_ciphertext_without_local_cache(self):
        local = self.state / "offsite-backup/artifacts" / (self.job["job_id"] + ".rmm")
        local.unlink()
        before = len(self.remote.requests)
        result = offsite.recover_remote(self.state, self.job["job_id"], output_file=self.other / "saved.rmm")
        self.assertEqual(result["status"], "downloaded")
        self.assertFalse(result["local_cache_used"])
        self.assertTrue(result["encrypted_bundle_authenticated"])
        self.assertEqual([x[0] for x in self.remote.requests[before:]], ["GET"])
        self.assertEqual(hashlib.sha256((self.other / "saved.rmm").read_bytes()).hexdigest(), self.job["archive"]["sha256"])
        self.assertEqual((self.other / "saved.rmm").stat().st_mode & 0o777, 0o600)
        self.assertEqual((self.other / "saved.rmm").stat().st_nlink, 1)
        for secret in (ACCESS, SECRET, PASSWORD, self.event["text"]):
            self.assertNotIn(secret, json.dumps(result, ensure_ascii=False))

    def test_remote_restore_authenticates_records_and_does_not_reactivate_credentials(self):
        target = self.other / "restored"
        result = offsite.recover_remote(self.state, self.job["job_id"], restore_dir=target)
        self.assertEqual(result["status"], "restored_stopped")
        self.assertFalse(result["model_replayed"])
        self.assertFalse(result["service_started"])
        self.assertFalse(result["cross_machine_acceptance"])
        connection = json_object(read_private(target / "audit/admin.connection.json"))
        with AuditStore(target / "audit/data") as store:
            admin = store.authenticate(connection["token"])
            self.assertEqual(store.get_event(admin, self.event["event_id"], customer_id="alice")["text"], self.event["text"])
            self.assertFalse(store.list_customers(admin)[0]["active"])

    def test_explicit_remote_verification_works_when_automatic_uploader_disabled(self):
        offsite.disable(self.state)
        result = offsite.recover_remote(self.state, self.job["job_id"])
        self.assertEqual(result["status"], "verified")
        self.assertFalse(offsite.status(self.state)["enabled"])
        self.assertFalse(list((self.state / "offsite-backup").glob(".red-magic-remote-recovery-*")))

    def test_changed_remote_bytes_never_publish_or_restore(self):
        key = next(iter(self.remote.objects))
        raw = bytearray(self.remote.objects[key]); raw[-1] ^= 1
        self.remote.objects[key] = bytes(raw)
        for option, name in (("output_file", "download.rmm"), ("restore_dir", "restore")):
            target = self.other / name
            with self.subTest(option=option), self.assertRaises(offsite.OffsiteError):
                offsite.recover_remote(self.state, self.job["job_id"], **{option: target})
            self.assertFalse(target.exists())
        self.assertFalse(list(self.other.glob(".red-magic-remote-recovery-*")))

    def test_existing_output_is_not_overwritten_and_no_request_is_sent(self):
        target = self.other / "keep.rmm"
        write_private(target, "preserve")
        before = len(self.remote.requests)
        with self.assertRaises(offsite.OffsiteError):
            offsite.recover_remote(self.state, self.job["job_id"], output_file=target)
        self.assertEqual(target.read_text(), "preserve")
        self.assertEqual(len(self.remote.requests), before)

    def test_failed_directory_sync_preserves_published_file_with_uncertain_result(self):
        target = self.other / "already-published.rmm"
        with mock.patch.object(offsite.migration_bundle, "_sync_dir", side_effect=OSError("synthetic fsync failure")):
            with self.assertRaises(offsite.OffsiteError) as error:
                offsite.recover_remote(self.state, self.job["job_id"], output_file=target)
        self.assertEqual(error.exception.reason, "publication_uncertain")
        self.assertTrue(target.is_file())
        self.assertEqual(hashlib.sha256(target.read_bytes()).hexdigest(), self.job["archive"]["sha256"])
        self.assertTrue(offsite.status(self.state)["enabled"])
        before = len(self.remote.requests)
        with self.assertRaises(offsite.OffsiteError):
            offsite.recover_remote(self.state, self.job["job_id"], output_file=target)
        self.assertEqual(len(self.remote.requests), before)
        self.assertEqual(offsite.migration_bundle.inspect_bundle(target, PASSWORD)["status"], "verified")

    def test_wrong_job_or_old_generation_never_uses_current_destination(self):
        before = len(self.remote.requests)
        with self.assertRaises(offsite.OffsiteError):
            offsite.recover_remote(self.state, "../escape")
        offsite.configure_value(self.state, {**self.value, "prefix": "new/target"})
        with self.assertRaises(offsite.OffsiteError):
            offsite.recover_remote(self.state, self.job["job_id"])
        self.assertEqual(len(self.remote.requests), before)

    def test_archived_local_job_can_be_recovered_from_remote(self):
        first_created = offsite.status(self.state)["jobs"][0]["created_at"]
        offsite.run_due(self.state, force=True, now=first_created + 1)
        self.assertEqual(next(x for x in offsite.status(self.state)["jobs"] if x["job_id"] == self.job["job_id"])["status"], "archived")
        result = offsite.recover_remote(self.state, self.job["job_id"])
        self.assertEqual(result["status"], "verified")

    def test_configuration_change_cancels_download_before_publication(self):
        real = offsite._request
        def change_after_read(*args, **kwargs):
            value = real(*args, **kwargs)
            offsite.configure_value(self.state, {**self.value, "prefix": "changed/target"})
            return value
        with mock.patch.object(offsite, "_request", side_effect=change_after_read):
            with self.assertRaises(offsite.OffsiteError):
                offsite.recover_remote(self.state, self.job["job_id"], output_file=self.other / "unpublished.rmm")
        self.assertFalse((self.other / "unpublished.rmm").exists())
