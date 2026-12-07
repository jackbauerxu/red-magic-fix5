"""Real encrypted receipts, filesystem guards and shipped bridge retry semantics."""
import copy
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import struct
import tempfile
import time
import unittest
from unittest import mock

from integrations import cc_desk
from provisioning import desk_isolation, desk_outbox as outbox
from provisioning.common import lock, private_dir, write_json, write_private


PASSWORD = "private receipt recovery phrase 247!"


class OutboxTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        account = private_dir(self.root / "account")
        patch = mock.patch.object(desk_isolation, "_home", return_value=account)
        patch.start(); self.addCleanup(patch.stop)
        desk_isolation.ensure_binding("alice", audit_url="https://audit.example.test")
        patch = mock.patch.object(outbox.guard.managed_services, "status", return_value={"status": "not_installed"})
        self.service = patch.start(); self.addCleanup(patch.stop)
        self.state = private_dir(self.root / "desk")
        self.instance = private_dir(self.state / "instance")
        for folder in ("source", "secrets", "data", "home", "claude-config", "outbox"):
            private_dir(self.instance / folder)
        write_private(self.instance / "source/server.py", "fixed adapter source\n")
        write_json(self.instance / "instance.json", {"schema": 1, "format": cc_desk.FORMAT, "version": "4.20.0",
                   "commit": cc_desk.COMMIT, "customer_id": "alice", "binding_id": "alice-env", "port": 17877,
                   "public_host": "", "claude_path": "/trusted/claude", "build_complete": False,
                   "real_model_tested": False,
                   "source_hashes": {"server.py": hashlib.sha256(b"fixed adapter source\n").hexdigest()}})
        write_json(self.instance / "secrets/audit.json", {"schema": 1, "customer_id": "alice", "binding_id": "alice-env",
                   "audit_url": "https://audit.example.test", "ingest_token": "PRIVATE_INGEST_CREDENTIAL_" * 2})
        write_private(self.instance / "secrets/anthropic.key", "PRIVATE_API_CREDENTIAL_" * 3)
        write_private(self.instance / "data/history.json", "CONVERSATION_TEXT_NEVER_EXPORT")
        self.queue = self.instance / "outbox"
        self.backup = self.root / "receipts.rmo"

    def add(self, digit="a", status="completed"):
        target = self.queue / (digit * 64 + ".json")
        write_json(target, {"event_id": digit * 64, "status": status})
        return target

    def contents(self, directory):
        return {str(file.relative_to(directory)): file.read_bytes() for file in directory.rglob("*") if file.is_file()}

    def create(self):
        self.add()
        return outbox.create_backup(self.state, self.backup, PASSWORD)

    def restore(self, preview=None):
        preview = preview or outbox.inspect_backup(self.backup, PASSWORD)
        return outbox.restore_backup(self.state, self.backup, PASSWORD, expected_archive=preview["archive"])

    def assert_error(self, reason, function, *args, **kwargs):
        with self.assertRaises(outbox.OutboxError) as caught:
            function(*args, **kwargs)
        self.assertEqual(caught.exception.reason, reason)
        return caught.exception

    def payload(self):
        with outbox._archive(self.backup, PASSWORD) as (manifest, rows, archive):
            return {"manifest": manifest, "receipts": rows}

    def seal(self, value, name="altered.rmo"):
        target = self.root / name
        outbox._write_encrypted(target, PASSWORD, value)
        return target

    def test_status_is_read_only_validates_schema_and_exposes_no_credentials_or_text(self):
        first = self.add()
        self.add("b", "failed"); self.add("c", "unknown")
        old = int(time.time()) - 3600
        os.utime(first, (old, old))
        before = self.contents(self.state)
        value = outbox.status(self.state, details=True)
        self.assertEqual(value["status"], "pending")
        self.assertEqual(value["valid_pending"], 3)
        self.assertEqual(value["counts"], {"completed": 1, "failed": 1, "unknown": 1})
        self.assertGreaterEqual(value["oldest_age_seconds"], 3600)
        self.assertTrue(value["queue_snapshot_complete"])
        self.assertFalse(value["network_probed"])
        self.assertFalse(value["central_delivery_verified"])
        self.assertEqual(before, self.contents(self.state))
        self.assertNotIn("PRIVATE_", json.dumps(value))
        self.assertNotIn("CONVERSATION_TEXT", json.dumps(value))
        self.assertNotIn("receipts", outbox.status(self.state))

    def test_empty_queue_is_not_central_delivery_proof_and_has_no_backup(self):
        value = outbox.status(self.state)
        self.assertEqual(value["status"], "clear")
        self.assertFalse(value["central_delivery_verified"])
        self.assertIsNone(value["oldest_age_seconds"])
        self.assert_error("nothing_to_backup", outbox.create_backup, self.state, self.backup, PASSWORD)
        self.assertFalse(self.backup.exists())

    def test_missing_instance_is_attention_without_creating_state(self):
        missing = self.root / "not-created"
        result = outbox.status(missing)
        self.assertEqual(result["status"], "attention")
        self.assertEqual(result["reason"], "not_prepared")
        self.assertFalse(result["queue_snapshot_complete"])
        self.assertFalse(missing.exists())

    def test_invalid_and_unexpected_entries_are_retained_and_never_silently_backed_up(self):
        first = self.add()
        write_json(first, {"event_id": "a" * 64, "status": "completed", "token": "DO_NOT_EXPORT"})
        write_private(self.queue / ".pending-failed-write", "UNCONFIRMED_PRIVATE_TEXT")
        before = self.contents(self.queue)
        value = outbox.status(self.state, details=True)
        self.assertEqual(value["status"], "attention")
        self.assertEqual(value["invalid_entries"], 1)
        self.assertEqual(value["unexpected_entries"], 1)
        self.assertEqual(value["receipts"], [])
        self.assertNotIn("DO_NOT_EXPORT", json.dumps(value))
        self.assert_error("queue_invalid", outbox.create_backup, self.state, self.backup, PASSWORD)
        self.assertEqual(before, self.contents(self.queue))
        self.assertFalse(self.backup.exists())

    def test_duplicate_fields_non_final_status_wrong_identifier_and_oversize_fail(self):
        target = self.add()
        values = [b'{"event_id":"' + b"a" * 64 + b'","status":"completed","status":"failed"}',
                  json.dumps({"event_id": "a" * 64, "status": "executing"}).encode(),
                  json.dumps({"event_id": "b" * 64, "status": "completed"}).encode(), b"x" * (outbox.MAX_ENTRY + 1)]
        for raw in values:
            with self.subTest(raw=raw[:20]):
                write_private(target, raw)
                value = outbox.status(self.state)
                self.assertEqual(value["status"], "attention")
                self.assertEqual(value["invalid_entries"], 1)

    def test_queue_file_links_and_permissions_rejected(self):
        target = self.add()
        original = target.read_bytes()
        target.chmod(0o644)
        self.assertEqual(outbox.status(self.state)["invalid_entries"], 1)
        target.chmod(0o600)
        linked = self.root / "hard-link"
        os.link(target, linked)
        self.assertEqual(outbox.status(self.state)["invalid_entries"], 1)
        linked.unlink(); target.unlink()
        external = self.root / "external"
        write_private(external, original)
        target.symlink_to(external)
        self.assertEqual(outbox.status(self.state)["invalid_entries"], 1)
        target.unlink(); self.add()
        self.queue.chmod(0o755)
        self.assertEqual(outbox.status(self.state)["reason"], "invalid_state")
        self.queue.chmod(0o700)

    def test_read_time_queue_change_is_never_reported_clear_or_a_complete_snapshot(self):
        target = self.add()
        original = outbox._read_at
        def removed_after_read(directory, name, maximum):
            result = original(directory, name, maximum)
            target.unlink()
            return result
        with mock.patch.object(outbox, "_read_at", side_effect=removed_after_read):
            value = outbox.status(self.state)
        self.assertEqual(value["status"], "changing")
        self.assertFalse(value["queue_snapshot_complete"])

    def test_bounded_directory_count_is_attention(self):
        self.add(); self.add("b")
        with mock.patch.object(outbox, "MAX_ENTRIES", 1):
            value = outbox.status(self.state)
            self.assertEqual(value["reason"], "capacity_exceeded")
            self.assert_error("capacity_exceeded", outbox.create_backup, self.state, self.backup, PASSWORD)
        self.assertFalse(self.backup.exists())

    def test_inplace_edit_of_earlier_file_during_scan_is_reported_changing(self):
        first = self.add()
        self.add("b")
        original = outbox._read_at
        def edit_earlier(directory, name, maximum):
            result = original(directory, name, maximum)
            if name.startswith("b"):
                with first.open("ab") as stream:
                    stream.write(b" ")
            return result
        with mock.patch.object(outbox, "_read_at", side_effect=edit_earlier):
            value = outbox.status(self.state)
        self.assertEqual(value["status"], "changing")
        self.assertFalse(value["queue_snapshot_complete"])

    def test_real_aes_round_trip_is_inert_and_preserves_queue_credentials_and_data(self):
        self.add(); self.add("b", "unknown")
        before = self.contents(self.instance)
        preview = outbox.create_backup(self.state, self.backup, PASSWORD)
        self.assertEqual(preview["receipt_count"], 2)
        self.assertEqual(self.backup.stat().st_mode & 0o777, 0o600)
        self.assertEqual(hashlib.sha256(self.backup.read_bytes()).hexdigest(), preview["archive"]["sha256"])
        plain = outbox._canonical(self.payload())
        self.assertNotIn(b"PRIVATE_", plain)
        self.assertNotIn(b"CONVERSATION_TEXT", plain)
        self.assertNotIn(b"a" * 64, self.backup.read_bytes())
        result = self.restore(preview)
        self.assertEqual(result["status"], "restored_inert")
        location = Path(result["archive_dir"])
        self.assertEqual(location, self.state / "outbox-restores" / preview["archive"]["sha256"])
        self.assertEqual({p.name for p in location.iterdir()}, outbox.RESTORED_FILES)
        self.assertEqual(location.stat().st_mode & 0o777, 0o700)
        for filename, raw in before.items():
            self.assertEqual((self.instance / filename).read_bytes(), raw, filename)
        for field in ("contains_conversation_text", "service_started", "requests_replayed", "credentials_restored",
                      "live_queue_modified", "network_probed", "central_delivery_verified"):
            self.assertIs(result[field], False)
        verified = outbox.verify_restore(self.state, self.backup, PASSWORD)
        self.assertEqual(verified["status"], "verified_inert")
        self.assertTrue(verified["authenticated_against_backup"])

    def test_each_encrypted_backup_has_unique_salt_nonce_and_no_plain_ids(self):
        first = self.create()
        later = outbox.create_backup(self.state, self.root / "second.rmo", PASSWORD)
        self.assertNotEqual(first["archive"]["sha256"], later["archive"]["sha256"])
        self.assertEqual(first["receipts_sha256"], later["receipts_sha256"])

    def test_wrong_passphrase_tampering_and_truncation_never_restore(self):
        self.create()
        self.assert_error("decryption_failed", outbox.inspect_backup, self.backup, PASSWORD + "wrong")
        raw = self.backup.read_bytes()
        corrupt = self.root / "corrupt.rmo"
        write_private(corrupt, raw[:-1] + bytes([raw[-1] ^ 1]))
        self.assert_error("decryption_failed", outbox.inspect_backup, corrupt, PASSWORD)
        write_private(corrupt, raw[:-20])
        with self.assertRaises(outbox.OutboxError):
            outbox.inspect_backup(corrupt, PASSWORD)
        self.assertFalse((self.state / "outbox-restores").exists())

    def test_untrusted_kdf_header_is_rejected_before_key_derivation(self):
        self.create()
        raw = self.backup.read_bytes()
        length = struct.unpack(">I", raw[len(outbox.MAGIC):len(outbox.MAGIC) + 4])[0]
        offset = len(outbox.MAGIC) + 4 + length
        header = json.loads(raw[len(outbox.MAGIC) + 4:offset])
        header["kdf"]["n"] = 2 ** 50
        value = outbox._canonical(header)
        corrupt = self.root / "hostile-kdf.rmo"
        write_private(corrupt, outbox.MAGIC + struct.pack(">I", len(value)) + value + raw[offset:])
        with mock.patch.object(outbox.crypto, "_derive") as derive:
            self.assert_error("invalid_archive", outbox.inspect_backup, corrupt, PASSWORD)
        derive.assert_not_called()

    def test_authenticated_malformed_payloads_are_rejected(self):
        self.create()
        original = self.payload()
        changes = [lambda v: v["manifest"].update(scope="live_queue"),
                   lambda v: v["receipts"][0].update(token="PRIVATE_SECRET"),
                   lambda v: v["receipts"][0].update(status="executing"),
                   lambda v: v["manifest"].update(receipt_count=True),
                   lambda v: v["manifest"]["counts"].update(completed=False),
                   lambda v: v["receipts"].append(copy.deepcopy(v["receipts"][0])),
                   lambda v: v["manifest"].update(receipts_sha256="0" * 64)]
        for index, change in enumerate(changes):
            with self.subTest(index=index):
                value = copy.deepcopy(original)
                change(value)
                target = self.seal(value, f"malformed-{index}.rmo")
                self.assert_error("invalid_archive", outbox.inspect_backup, target, PASSWORD)

    def test_scope_requires_same_customer_center_and_environment(self):
        self.create()
        original = self.payload()
        for key, value in (("customer_id", "bob"), ("binding_id", "other-env"), ("audit_origin_sha256", "0" * 64)):
            with self.subTest(key=key):
                payload = copy.deepcopy(original)
                payload["manifest"][key] = value
                target = self.seal(payload, key + ".rmo")
                preview = outbox.inspect_backup(target, PASSWORD)
                self.assert_error("scope_mismatch", outbox.restore_backup, self.state, target, PASSWORD,
                                  expected_archive=preview["archive"])
        self.assertFalse((self.state / "outbox-restores").exists())

    def test_running_or_locked_service_refused_before_output(self):
        self.add()
        self.service.return_value = {"status": "running", "active": True, "process_id": 77}
        self.assert_error("service_running", outbox.create_backup, self.state, self.backup, PASSWORD)
        self.service.return_value = {"status": "not_installed"}
        with lock(self.instance):
            self.assert_error("operation_busy", outbox.create_backup, self.state, self.backup, PASSWORD)
        self.assertFalse(self.backup.exists())

    def test_preview_is_required_and_changed_file_cannot_be_substituted(self):
        preview = self.create()
        self.assert_error("preview_required", outbox.restore_backup, self.state, self.backup, PASSWORD)
        raw = self.backup.read_bytes()
        write_private(self.backup, raw)
        self.assert_error("archive_changed", self.restore, preview)
        self.assertFalse((self.state / "outbox-restores").exists())

    def test_backup_and_restore_never_overwrite_existing_outputs(self):
        preview = self.create()
        original = self.backup.read_bytes()
        self.assert_error("output_exists", outbox.create_backup, self.state, self.backup, PASSWORD)
        result = self.restore(preview)
        before = self.contents(Path(result["archive_dir"]))
        self.assert_error("output_exists", self.restore, preview)
        self.assertEqual(original, self.backup.read_bytes())
        self.assertEqual(before, self.contents(Path(result["archive_dir"])))

    def test_backup_destinations_inside_instance_are_rejected_without_any_writes(self):
        self.add()
        before_files = self.contents(self.state)
        before_paths = sorted(str(item.relative_to(self.state)) for item in self.state.rglob("*"))
        destinations = [self.queue / ("b" * 64 + ".json"), self.instance / "secrets/accidental.rmo",
                        self.instance / "source/accidental.rmo", self.instance / "new-folder/accidental.rmo",
                        self.instance]
        for destination in destinations:
            with self.subTest(destination=destination):
                self.assert_error("unsafe_destination", outbox.preflight, self.state,
                                  require_receipts=True, output_file=destination)
                with mock.patch.object(outbox.guard, "_stopped_instance") as locks:
                    self.assert_error("unsafe_destination", outbox.create_backup, self.state, destination, PASSWORD)
                locks.assert_not_called()
                self.assertEqual(self.contents(self.state), before_files)
                self.assertEqual(sorted(str(item.relative_to(self.state)) for item in self.state.rglob("*")), before_paths)
        self.assertFalse((self.state / "services").exists())
        self.assertFalse((self.instance / ".installer.lock").exists())

    def test_independent_verification_detects_simultaneously_changed_manifest_and_rows(self):
        self.create()
        result = self.restore()
        folder = Path(result["archive_dir"])
        rows = [json.loads(line) for line in (folder / "pending-results.jsonl").read_text().splitlines()]
        rows[0]["status"] = "failed"
        raw = outbox._rows_bytes(rows)
        recovery = json.loads((folder / "recovery.json").read_text())
        recovery["manifest"]["counts"] = {"completed": 0, "failed": 1, "unknown": 0}
        recovery["manifest"]["receipts_sha256"] = hashlib.sha256(raw).hexdigest()
        write_private(folder / "pending-results.jsonl", raw)
        write_private(folder / "recovery.json", outbox._canonical(recovery) + b"\n")
        self.assert_error("invalid_restore", outbox.verify_restore, self.state, self.backup, PASSWORD)

    def test_independent_verification_rejects_extra_files_and_does_not_need_stopped_service(self):
        self.create()
        result = self.restore()
        self.service.return_value = {"status": "running", "active": True, "process_id": 77}
        self.assertEqual(outbox.verify_restore(self.state, self.backup, PASSWORD)["status"], "verified_inert")
        write_private(Path(result["archive_dir"]) / "credential.json", "NEVER_ACCEPT")
        self.assert_error("invalid_restore", outbox.verify_restore, self.state, self.backup, PASSWORD)

    def test_failure_after_backup_publication_is_uncertain_and_preserves_valid_file(self):
        self.add()
        original = os.link
        def link_then_fail(*args, **kwargs):
            original(*args, **kwargs)
            raise OSError("simulated failure after publication")
        with mock.patch.object(outbox.os, "link", side_effect=link_then_fail):
            error = self.assert_error("publication_uncertain", outbox.create_backup, self.state, self.backup, PASSWORD)
        self.assertEqual(error.published_path, str(self.backup))
        self.assertEqual(outbox.inspect_backup(self.backup, PASSWORD)["receipt_count"], 1)
        self.assertEqual(len(list(self.queue.iterdir())), 1)

    def test_changed_candidate_after_preview_cannot_be_reported_successfully_backed_up(self):
        self.add()
        original = os.link
        def damage_then_publish(source, *args, **kwargs):
            with Path(source).open("r+b") as stream:
                stream.seek(-1, 2)
                value = stream.read(1)
                stream.seek(-1, 2)
                stream.write(bytes([value[0] ^ 1]))
            return original(source, *args, **kwargs)
        with mock.patch.object(outbox.os, "link", side_effect=damage_then_publish):
            self.assert_error("publication_uncertain", outbox.create_backup, self.state, self.backup, PASSWORD)
        self.assert_error("decryption_failed", outbox.inspect_backup, self.backup, PASSWORD)
        self.assertEqual(len(list(self.queue.iterdir())), 1)

    def test_failure_after_restore_publication_is_uncertain_and_independently_verifiable(self):
        self.create()
        original = outbox.guard._publish_directory
        def publish_then_fail(*args, **kwargs):
            original(*args, **kwargs)
            raise OSError("simulated failure after publication")
        with mock.patch.object(outbox.guard, "_publish_directory", side_effect=publish_then_fail):
            self.assert_error("publication_uncertain", self.restore)
        self.assertEqual(outbox.verify_restore(self.state, self.backup, PASSWORD)["status"], "verified_inert")

    @unittest.skipUnless(shutil.which("node"), "Node.js required for the actual shipped audit bridge")
    def test_actual_bridge_offline_receipt_survives_restart_backup_and_retry_without_admission_replay(self):
        transcript_dir = self.queue.parent / "transcript-outbox"
        transcript_dir.mkdir(mode=0o700)
        transcript_key = self.queue.parent / "secrets/transcript.key"
        write_private(transcript_key, bytes(range(32)))
        config = {"schema": 1, "audit_url": "https://audit.example.test", "ingest_token": "i" * 48,
                  "customer_id": "alice", "binding_id": "alice-env", "outbox": str(self.queue),
                  "transcript_outbox": str(transcript_dir), "transcript_key_file": str(transcript_key)}
        prefix = ("import assert from 'node:assert/strict'; import {readdirSync} from 'node:fs';\n"
                  "import {createRedMagicAudit} from " + json.dumps((cc_desk.RESOURCE / "red_magic_audit.mjs").as_uri()) + ";\n"
                  "const config=" + json.dumps(config) + "; const calls=[]; let online=true;\n"
                  "async function fetcher(url,options){calls.push(url); if(!online)throw new Error('offline');"
                  "const body=JSON.parse(options.body); if(url.endsWith('/v1/transcripts/capabilities'))return new Response(JSON.stringify({ok:true,result:{schema:1,protocol:'red-magic-visible-transcript-v1',customer_id:'alice',binding_id:'alice-env'}})); const id=body.event_id||url.split('/').at(-2);"
                  "const result={event_id:id,customer_id:'alice',binding_id:'alice-env',"
                  "status:url.endsWith('/finish')?body.status:url.endsWith('/begin')?'executing':'recorded'};"
                  "return new Response(JSON.stringify({ok:true,result}));}\n"
                  "const audit=createRedMagicAudit(config,{fetch:fetcher});try{\n")
        first = """
          const command={type:'message.send',requestId:'offline-1',sessionId:'session-1',text:'NEVER_EXPORT_PROMPT'};
          const event=await audit.admit(command); online=false; await audit.finish(event,'completed');
          assert.equal(readdirSync(config.outbox).length,1);
          assert.equal(calls.filter(x=>x.endsWith('/v1/events')).length,1);
          assert.equal(calls.filter(x=>x.endsWith('/begin')).length,1);
        """
        second = """
          for(let n=0;n<100 && readdirSync(config.outbox).length;n++)await new Promise(r=>setTimeout(r,10));
          assert.equal(readdirSync(config.outbox).length,0);
          assert.equal(calls.length,1); assert.ok(calls[0].endsWith('/finish'));
          assert.equal(calls.filter(x=>x.endsWith('/v1/events')||x.endsWith('/begin')).length,0);
        """
        def run(body):
            result = subprocess.run(["node", "--input-type=module", "-e", prefix + body + "\n}finally{audit.close();}"],
                                    capture_output=True, text=True, timeout=20)
            self.assertEqual(result.returncode, 0, result.stderr[-3000:])
        run(first)
        self.assertEqual(outbox.status(self.state)["valid_pending"], 1)
        outbox.create_backup(self.state, self.backup, PASSWORD)
        restored = self.restore()
        self.assertNotIn("NEVER_EXPORT_PROMPT", Path(restored["receipts_file"]).read_text())
        run(second)
        self.assertEqual(outbox.status(self.state)["status"], "clear")
        self.assertEqual(outbox.verify_restore(self.state, self.backup, PASSWORD)["status"], "verified_inert")


if __name__ == "__main__":
    unittest.main()
