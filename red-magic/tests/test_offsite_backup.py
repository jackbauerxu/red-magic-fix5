"""Real local HTTP S3 protocol, SigV4, encrypted snapshots and durable retry."""
import base64
import datetime as dt
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import socket
import threading
import time
from unittest import mock

from provisioning import offsite_backup as offsite, migration_bundle
from provisioning.common import json_object, private_dir, read_private, write_private, write_json
from tests.test_audit_recovery import AuditBackupFixture, PASSWORD


ACCESS = "SYNTHETICACCESSKEY"
SECRET = "synthetic-private-s3-key-123456789"


class S3Fixture:
    def __init__(self):
        self.objects, self.requests = {}, []
        self.auth_verified = 0
        self.fail_next = False
        self.drop_next = False
        self.checksum_header = True
        self.corrupt_head = False
        self.redirect = False
        self.owner = self
        outer = self
        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *args):
                pass
            def answer(self, status, content=b"", headers=None):
                self.send_response(status)
                for key, value in (headers or {}).items(): self.send_header(key, value)
                if not headers or "Content-Length" not in headers: self.send_header("Content-Length", str(len(content)))
                self.send_header("Connection", "close"); self.end_headers()
                if self.command != "HEAD" and content: self.wfile.write(content)
                self.close_connection = True
            def authorized(self, body):
                # Independently reconstruct SigV4 from the received request.
                authorization = self.headers.get("Authorization", "")
                fields = dict(part.strip().split("=", 1) for part in authorization.removeprefix("AWS4-HMAC-SHA256 ").split(", "))
                access, scope = fields["Credential"].split("/", 1)
                date, region, service, terminal = scope.split("/")
                signed = fields["SignedHeaders"].split(";")
                canonical_headers = "".join(key + ":" + " ".join(self.headers[key].strip().split()) + "\n" for key in signed)
                body_hash = hashlib.sha256(body).hexdigest()
                canonical = "\n".join((self.command, self.path, "", canonical_headers, ";".join(signed), body_hash))
                message = "AWS4-HMAC-SHA256\n" + self.headers["x-amz-date"] + "\n" + scope + "\n" + hashlib.sha256(canonical.encode()).hexdigest()
                key = ("AWS4" + SECRET).encode()
                for part in (date, region, service, terminal): key = hmac.new(key, part.encode(), hashlib.sha256).digest()
                signature = hmac.new(key, message.encode(), hashlib.sha256).hexdigest()
                valid = (access == ACCESS and service == "s3" and terminal == "aws4_request"
                         and self.headers["x-amz-content-sha256"] == body_hash
                         and hmac.compare_digest(signature, fields["Signature"]))
                if valid: outer.auth_verified += 1
                return valid
            def do_PUT(self):
                length = int(self.headers.get("Content-Length", "0")); body = self.rfile.read(length)
                outer.requests.append(("PUT", self.path, len(body)))
                if not self.authorized(body): return self.answer(403)
                if outer.redirect: return self.answer(307, headers={"Location": "http://127.0.0.1:1/never"})
                if outer.fail_next:
                    outer.fail_next = False; return self.answer(503)
                if self.path in outer.objects: return self.answer(412)
                if (self.headers.get("If-None-Match") != "*" or self.headers.get("x-amz-checksum-sha256") != base64.b64encode(hashlib.sha256(body).digest()).decode()): return self.answer(400)
                outer.objects[self.path] = body
                if outer.drop_next:
                    outer.drop_next = False
                    self.connection.shutdown(socket.SHUT_RDWR); self.connection.close(); self.close_connection = True
                    return
                self.answer(200)
            def do_HEAD(self):
                outer.requests.append(("HEAD", self.path, 0))
                if not self.authorized(b""): return self.answer(403)
                if self.path not in outer.objects: return self.answer(404)
                content = outer.objects[self.path]
                headers = {"Content-Length": str(len(content)), "x-amz-version-id": "synthetic-version-1"}
                if outer.checksum_header:
                    headers["x-amz-checksum-sha256"] = base64.b64encode(hashlib.sha256(content).digest() if not outer.corrupt_head else bytes(32)).decode()
                self.answer(200, headers=headers)
            def do_GET(self):
                outer.requests.append(("GET", self.path, 0))
                if not self.authorized(b""): return self.answer(403)
                if self.path not in outer.objects: return self.answer(404)
                self.answer(200, outer.objects[self.path])
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True); self.thread.start()
        self.endpoint = "http://127.0.0.1:" + str(self.server.server_port)
    def close(self):
        self.server.shutdown(); self.server.server_close(); self.thread.join(timeout=3)


class OffsiteTests(AuditBackupFixture):
    def setUp(self):
        super().setUp()
        self.remote = S3Fixture(); self.addCleanup(self.remote.close)
        self.value = {"schema": 1, "kind": offsite.INPUT_KIND, "provider": "s3", "endpoint": self.remote.endpoint,
                      "region": "us-east-1", "bucket": "red-magic-test", "prefix": "daily/central",
                      "access_key_id": ACCESS, "secret_access_key": SECRET, "backup_passphrase": PASSWORD,
                      "interval_seconds": 900, "retain_local": 2}

    def configure(self):
        return offsite.configure_value(self.state, self.value)

    def test_sigv4_canonical_request_signs_end_to_end_headers_but_not_hop_by_hop(self):
        # Regression for real Cloudflare R2: a signed "connection" header gave SignatureDoesNotMatch.
        headers = {"host": "bucket-host.example", "connection": "close", "user-agent": "Red-Magic-Backup/1",
                   "content-type": "application/octet-stream", "content-length": "3", "if-none-match": "*",
                   "x-amz-checksum-sha256": base64.b64encode(hashlib.sha256(b"abc").digest()).decode(),
                   "x-amz-sdk-checksum-algorithm": "SHA256"}
        payload = hashlib.sha256(b"abc").hexdigest()
        now = dt.datetime(2026, 12, 6, 10, 0, 0, tzinfo=dt.timezone.utc)
        secret = {"access_key_id": ACCESS, "secret_access_key": SECRET, "session_token": ""}
        signed = offsite._sign("PUT", "/bucket/p/k.rmm", headers, payload, secret, "auto", now=now)
        names = ["content-length", "content-type", "host", "if-none-match", "user-agent", "x-amz-checksum-sha256",
                 "x-amz-content-sha256", "x-amz-date", "x-amz-sdk-checksum-algorithm"]
        self.assertEqual(signed["connection"], "close")
        self.assertIn("SignedHeaders=" + ";".join(names) + ",", signed["authorization"])
        self.assertEqual(signed["x-amz-date"], "20261206T100000Z")
        self.assertEqual(signed["x-amz-content-sha256"], payload)
        canonical = "\n".join(("PUT", "/bucket/p/k.rmm", "", "".join(n + ":" + signed[n] + "\n" for n in names), ";".join(names), payload))
        scope = "20261206/auto/s3/aws4_request"
        message = "AWS4-HMAC-SHA256\n20261206T100000Z\n" + scope + "\n" + hashlib.sha256(canonical.encode()).hexdigest()
        key = ("AWS4" + SECRET).encode()
        for part in ("20261206", "auto", "s3", "aws4_request"): key = hmac.new(key, part.encode(), hashlib.sha256).digest()
        self.assertTrue(signed["authorization"].endswith("Signature=" + hmac.new(key, message.encode(), hashlib.sha256).hexdigest()))
        self.assertTrue(signed["authorization"].startswith("AWS4-HMAC-SHA256 Credential=" + ACCESS + "/" + scope + ", "))
        # Any change to a signed end-to-end header changes the signature; a hop-by-hop rewrite does not.
        tampered = offsite._sign("PUT", "/bucket/p/k.rmm", dict(headers, **{"if-none-match": "x"}), payload, secret, "auto", now=now)
        hop = offsite._sign("PUT", "/bucket/p/k.rmm", dict(headers, connection="keep-alive"), payload, secret, "auto", now=now)
        self.assertNotEqual(tampered["authorization"], signed["authorization"])
        self.assertEqual(hop["authorization"], signed["authorization"])

    def test_unconfigured_status_worker_and_disable_create_no_state_or_network(self):
        missing = self.root / "missing"
        self.assertEqual(offsite.status(missing)["status"], "not_configured")
        self.assertEqual(offsite.run_due(missing)["status"], "disabled")
        self.assertEqual(offsite.disable(missing)["status"], "not_configured")
        worker = offsite.OffsiteWorker(missing).start()
        self.assertTrue(worker.close()["stopped"])
        self.assertFalse(missing.exists())
        self.assertFalse(self.remote.requests)

    def test_configuration_is_private_idempotent_offline_and_status_never_returns_secrets(self):
        first = self.configure(); again = self.configure()
        self.assertEqual(first["generation"], again["generation"])
        raw = json.dumps(again)
        for secret in (ACCESS, SECRET, PASSWORD): self.assertNotIn(secret, raw)
        folder = self.state / "offsite-backup"
        for file in folder.glob("*.json"): self.assertEqual(file.stat().st_mode & 0o777, 0o600)
        config = (folder / "config.json").read_text()
        for secret in (ACCESS, SECRET, PASSWORD): self.assertNotIn(secret, config)
        self.assertFalse(self.remote.requests)

    def test_real_sigv4_upload_and_head_verify_exact_ciphertext_then_restore_on_other_machine(self):
        self.configure()
        with mock.patch.dict(os.environ, {"HTTP_PROXY": "http://127.0.0.1:1", "HTTPS_PROXY": "http://127.0.0.1:1"}):
            result = offsite.run_due(self.state)
        self.assertEqual(result["status"], "uploaded")
        self.assertEqual(result["verification"], "head_sha256")
        self.assertEqual(self.remote.auth_verified, 2)
        self.assertEqual([row[0] for row in self.remote.requests], ["PUT", "HEAD"])
        raw = next(iter(self.remote.objects.values()))
        self.assertEqual(hashlib.sha256(raw).hexdigest(), result["archive"]["sha256"])
        self.assertNotIn(self.event["text"].encode(), raw)
        self.assertNotIn(SECRET.encode(), raw)
        other = private_dir(self.root / "other-machine")
        write_private(other / "download.rmm", raw)
        restored = migration_bundle.restore_bundle(other / "download.rmm", other / "restored", PASSWORD, expected_archive=result["archive"])
        self.assertEqual(restored["status"], "restored_stopped")
        self.assertFalse((other / "restored/audit/offsite-backup").exists())
        self.assertEqual(offsite.run_due(self.state)["status"], "not_due")

    def test_missing_remote_checksum_falls_back_to_real_get_and_hash(self):
        self.configure(); self.remote.checksum_header = False
        result = offsite.run_due(self.state)
        self.assertEqual(result["status"], "uploaded")
        self.assertEqual(result["verification"], "download_sha256")
        self.assertEqual([row[0] for row in self.remote.requests], ["PUT", "HEAD", "GET"])
        self.assertEqual(self.remote.auth_verified, 3)

    def test_lost_success_response_retries_same_ciphertext_and_conditional_key(self):
        self.configure(); self.remote.drop_next = True
        first = offsite.run_due(self.state)
        self.assertEqual(first["status"], "retry")
        self.assertTrue(first["local_copy_preserved"])
        self.assertEqual(len(self.remote.objects), 1)
        self.assertEqual(offsite.run_due(self.state)["status"], "not_due")
        second = offsite.run_due(self.state, force=True)
        self.assertEqual(second["status"], "uploaded")
        self.assertEqual(first["job_id"], second["job_id"])
        self.assertEqual(len(self.remote.objects), 1)
        puts = [row for row in self.remote.requests if row[0] == "PUT"]
        self.assertEqual(puts[0][1:], puts[1][1:])

    def test_server_failure_and_bad_checksum_are_not_success_and_keep_local_archive(self):
        self.configure(); self.remote.fail_next = True
        first = offsite.run_due(self.state)
        self.assertEqual(first["status"], "retry")
        self.remote.corrupt_head = True
        second = offsite.run_due(self.state, force=True)
        self.assertEqual(second["status"], "retry")
        self.assertEqual(second["reason"], "remote_conflict")
        self.assertTrue(second["local_copy_preserved"])
        self.assertEqual(offsite.status(self.state)["jobs"][0]["verification"], None)

    def test_redirect_is_not_followed(self):
        self.configure(); self.remote.redirect = True
        result = offsite.run_due(self.state)
        self.assertEqual(result["status"], "retry")
        self.assertEqual(len(self.remote.requests), 1)
        self.assertFalse(self.remote.objects)

    def test_disable_and_change_configuration_prevent_replay_to_new_destination(self):
        first = self.configure(); self.remote.fail_next = True
        result = offsite.run_due(self.state)
        self.assertEqual(result["status"], "retry")
        offsite.disable(self.state)
        self.assertEqual(offsite.run_due(self.state, force=True)["status"], "disabled")
        self.value["prefix"] = "new/explicit"
        second = self.configure()
        self.assertNotEqual(first["generation"], second["generation"])
        self.assertEqual(second["previous_generation_jobs"], 1)
        next_result = offsite.run_due(self.state)
        self.assertEqual(next_result["status"], "uploaded")
        self.assertNotEqual(result["job_id"], next_result["job_id"])
        self.assertTrue((self.state / "offsite-backup/artifacts" / (result["job_id"] + ".rmm")).exists())

    def test_disabling_during_transfer_cancels_before_actual_request(self):
        self.configure()
        def before_transfer(config, secret, archive, expected, **kwargs):
            offsite.disable(self.state)
            return offsite.transfer(config, secret, archive, expected, **kwargs)
        result = offsite.run_due(self.state, transport=before_transfer)
        self.assertEqual(result["status"], "paused")
        self.assertEqual(result["reason"], "configuration_changed")
        self.assertFalse(self.remote.requests)

    def test_missing_credentials_never_creates_snapshot_or_sends(self):
        configured = self.configure()
        (self.state / "offsite-backup" / ("credentials-" + configured["generation"] + ".json")).unlink()
        with self.assertRaises(offsite.OffsiteError) as error:
            offsite.run_due(self.state)
        self.assertEqual(error.exception.reason, "credentials_unavailable")
        self.assertFalse(self.remote.requests)
        self.assertFalse((self.state / "offsite-backup/artifacts").exists())

    def test_retention_only_removes_old_verified_local_copies_and_never_remote(self):
        self.configure()
        results = [offsite.run_due(self.state, force=True, now=1000 + n) for n in range(3)]
        self.assertTrue(all(row["status"] == "uploaded" for row in results))
        self.assertEqual(len(self.remote.objects), 3)
        self.assertEqual(len(list((self.state / "offsite-backup/artifacts").glob("*.rmm"))), 2)
        self.assertEqual(offsite.status(self.state)["jobs"][0]["status"], "archived")
        self.assertTrue(all(row[0] != "DELETE" for row in self.remote.requests))

    def test_invalid_endpoint_path_credentials_and_bounds_fail_before_state_creation(self):
        for change in ({"endpoint": "http://example.com"}, {"endpoint": "https://127.0.0.1"},
                       {"endpoint": "https://example.com/path"}, {"endpoint": "https://user:password@example.com"},
                       {"endpoint": "https://example.com:8443"}, {"prefix": "../outside"},
                       {"access_key_id": "bad\r\nHeader:x"}, {"interval_seconds": 10}, {"retain_local": 0}):
            with self.subTest(change=change), self.assertRaises(offsite.OffsiteError):
                offsite.configure_value(self.state, {**self.value, **change})
        self.assertFalse((self.state / "offsite-backup").exists())

    def test_snapshot_failure_has_backoff_and_does_not_send_placeholder(self):
        self.configure()
        with mock.patch.object(migration_bundle, "create_bundle", side_effect=migration_bundle.MigrationError("source_changed")):
            result = offsite.run_due(self.state, now=1000)
        self.assertEqual(result["status"], "retry_snapshot")
        self.assertEqual(result["next_attempt_at"], 1030)
        self.assertFalse(result["network_attempted"])
        self.assertFalse(self.remote.requests)

    def test_archive_tampering_before_retry_is_not_sent(self):
        self.configure(); self.remote.fail_next = True
        result = offsite.run_due(self.state)
        file = self.state / "offsite-backup/artifacts" / (result["job_id"] + ".rmm")
        write_private(file, b"changed ciphertext")
        calls = len(self.remote.requests)
        retried = offsite.run_due(self.state, force=True)
        self.assertEqual(retried["reason"], "archive_invalid")
        self.assertEqual(len(self.remote.requests), calls)

    def test_inflight_journal_after_restart_reconciles_same_remote_object(self):
        self.configure()
        result = offsite.run_due(self.state)
        file = self.state / "offsite-backup/jobs" / (result["job_id"] + ".json")
        job = json_object(read_private(file)); job.update(status="uploading", verification=None, next_attempt_at=0)
        write_json(file, job)
        replay = offsite.run_due(self.state, force=True)
        self.assertEqual(replay["status"], "uploaded")
        self.assertEqual(replay["job_id"], result["job_id"])
        self.assertEqual(len(self.remote.objects), 1)
