"""Synthetic two-endpoint cutover: real ciphertext, DB restore, fences and CAS.

OS service managers, SSH delivery, public TLS and the Caddy process are explicit
fixture boundaries. The Unix HTTP transport is exercised independently where
this environment permits sockets. No real customer or external target is used.
"""
from __future__ import annotations

import copy
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from provisioning import migration_cutover as cutover, managed_services, audit_service
from provisioning.common import json_object, private_dir, read_private, write_json, write_private
from provisioning.message_audit import AuditStore, AuditError
from tests.test_audit_recovery import AuditBackupFixture, PASSWORD
from tests.test_audit_transcript_http import transcript_record, transcript_end, TranscriptHTTPFixture


class CutoverFixture(AuditBackupFixture):
    real_rpc = staticmethod(cutover._rpc)

    def setUp(self):
        super().setUp()
        self.target = private_dir(self.root / "target-endpoint")
        self.restore_parent = private_dir(self.root / "target-data")
        self.password_file = self.root / "migration.passphrase"
        write_private(self.password_file, PASSWORD)
        self.key = self.root / "ssh-key"
        write_private(self.key, "PRIVATE SYNTHETIC SSH IDENTITY")
        self.known = self.root / "known-hosts"
        write_private(self.known, "target.example.test ssh-ed25519 SYNTHETIC_PINNED_HOST\n")
        self.source_id = cutover._state_identity(self.state)
        self.target_config = {"schema": 1, "kind": cutover.FORMAT, "allowed_source_id": self.source_id,
            "restore_parent": str(self.restore_parent), "audit_port": 18765, "public_origin": self.config["public_origin"],
            "passphrase_file": str(self.password_file), "passphrase_digest": hashlib.sha256(PASSWORD.encode()).hexdigest(),
            "endpoint_id": "1" * 32, "generation": "2" * 32, "toolkit_directory": "/fixed/verified/toolkit", "python": "/usr/bin/python3", "registration_state": "ready", "implementation_id": "a" * 64}
        write_json(cutover._folder(self.target, True) / "target.json", self.target_config)
        self.input_config = {"schema": 1, "target": {"host": "target.example.test", "user": "redmagic", "port": 22,
            "identity_file": str(self.key), "known_hosts_file": str(self.known),
            "endpoint_id": self.target_config["endpoint_id"], "generation": self.target_config["generation"]},
            "ingress": {"kind": "caddy-unix-v1", "socket_path": str(self.root / "caddy.sock"),
                "handler_path": "/config/apps/http/servers/audit/routes/0/handle/0", "source_dial": "127.0.0.1:17645",
                "target_dial": "10.0.0.2:18765", "exclusive_handler": True},
            "passphrase_file": str(self.password_file), "drain_timeout_seconds": 1}
        self.config_file = self.root / "source-profile.json"
        write_json(self.config_file, self.input_config)
        cutover.configure(self.state, self.config_file)
        self.node = {"handler": "reverse_proxy", "upstreams": [{"dial": "127.0.0.1:17645"}], "flush_interval": -1, "transport": {"protocol": "http", "tls": {}}}
        self.services = {str(self.state): {"runtime_verified": True, "active": True, "enabled": True, "process_id": 234, "status": "running"}}
        self.calls, self.patch_calls, self.service_calls = [], [], []
        self.patches = [mock.patch.object(cutover, "_rpc", side_effect=self.rpc),
            mock.patch.object(cutover, "_caddy_request", side_effect=self.caddy),
            mock.patch.object(cutover, "_target_activate", side_effect=self.activate),
            mock.patch.object(cutover, "_source_capability", return_value={"protocol": cutover.PROTOCOL,
                "implementation_id": "a" * 64, "boot_id": "b" * 32, "process_id": 234}),
            mock.patch.object(cutover, "_registered_implementation"),
            mock.patch("provisioning.managed_services.status", side_effect=self.service_status),
            mock.patch("provisioning.managed_services.disable", side_effect=self.disable),
            mock.patch("provisioning.managed_services.install", side_effect=self.install),
            mock.patch("provisioning.managed_readiness.check", return_value={"application_ready_verified": True}),
            mock.patch("provisioning.managed_proxy.check", return_value={"public_proxy_verified": True})]
        for patch in self.patches:
            patch.start()
            self.addCleanup(patch.stop)

    def service_status(self, state, role):
        return dict(self.services.get(str(state), {"status": "not_installed"}))

    def disable(self, state, role, **kwargs):
        if kwargs.get("_guard"):
            kwargs["_guard"]()
        self.service_calls.append(("disable", str(state)))
        self.services[str(state)] = {"runtime_verified": True, "active": False, "enabled": False, "process_id": 0, "status": "disabled"}
        return self.service_status(state, role)

    def install(self, state, toolkit, role):
        cutover.assert_start_allowed(state)
        self.service_calls.append(("install", str(state)))
        self.services[str(state)] = {"runtime_verified": True, "active": True, "enabled": True, "process_id": 456, "status": "running"}
        return self.service_status(state, role)

    def activate(self, config, audit):
        # The lifecycle boundary is synthetic. The restore, regenerated admin
        # credentials, disabled customers and persisted admission fence are real.
        self.assertTrue((audit / "data/audit.sqlite3").is_file())
        with self.assertRaises(cutover.CutoverError):
            cutover.assert_admission_allowed(audit)
        value = json_object(read_private(audit / "installation.json"))
        value.update(port=config["audit_port"], public_origin=config["public_origin"], status="prepared")
        write_json(audit / "installation.json", value)
        self.install(audit, config["toolkit_directory"], "audit")

    def etag(self):
        return '"' + self.input_config["ingress"]["handler_path"] + " " + hashlib.sha256(cutover._canonical(self.node)).hexdigest() + '"'

    def caddy(self, profile, method, body=None, etag=None):
        if method == "GET":
            return copy.deepcopy(self.node), self.etag()
        self.assertEqual(method, "PATCH")
        self.assertEqual(etag, self.etag())
        self.patch_calls.append(copy.deepcopy(body))
        self.node = copy.deepcopy(body)
        return None, None

    def rpc(self, config, operation_id, action, archive=None, **kwargs):
        self.calls.append((operation_id, action))
        request = {"schema": 1, "protocol": cutover.PROTOCOL, "action": action,
            "endpoint_id": config["target"]["endpoint_id"], "generation": config["target"]["generation"],
            "source_id": config["source_id"], "operation_id": operation_id}
        data = b""
        if archive is not None:
            from provisioning.audit_recovery import _hash_file
            request["archive"] = _hash_file(archive)[0]
            data = Path(archive).read_bytes()
        return cutover.target_rpc(self.target, io.BytesIO(cutover._canonical(request) + b"\n" + data))

    def complete_run(self):
        # Preserve the unused old event as a blocked request, not an active task.
        self.store._db.execute("UPDATE events SET status='blocked' WHERE event_id=?", (self.event["event_id"],))
        run = hashlib.sha256(b"cutover-bidirectional-records").hexdigest()
        self.store.ingest(self.ingest, {**self.event, "event_id": run, "text": "客户原文 PRIVATE_CUTOVER_USER"})
        self.store.begin_execution(self.ingest, run)
        rows = []
        for kind, payload in [("message.user", {"text": "客户原文 PRIVATE_CUTOVER_USER", "admission_event_id": run}),
                              ("text.delta", {"messageId": "reply", "text": "AI完整回复 PRIVATE_CUTOVER_AI"})]:
            row = transcript_record(run, len(rows) + 1, rows[-1]["entry_id"] if rows else None, kind,
                                    session="a-session", binding="alice-workspace", **payload)
            rows.append(row)
        rows.append(transcript_end(rows, binding="alice-workspace", complete=True))
        self.store.ingest_transcripts(self.ingest, {"schema": 1, "binding_id": "alice-workspace", "records": rows})
        self.store.finish_execution(self.ingest, run, "completed")
        return rows

    def apply(self):
        return cutover.apply(self.state, confirm=True, expected_preview=cutover.preview(self.state)["preview_id"])


class CutoverIntegrationTests(CutoverFixture):
    def test_real_two_endpoint_encrypted_restore_and_scoped_ingress_commit(self):
        rows = self.complete_run()
        result = self.apply()
        self.assertEqual(result["status"], "completed", result)
        self.assertTrue(result["source_stopped"])
        self.assertTrue(result["public_identity_verified"])
        self.assertTrue(result["target_committed"])
        self.assertTrue(result["customers_require_reregistration"])
        self.assertFalse(result["live_desk_migrated"])
        self.assertEqual(result["production_acceptance"], "target_environment_required")
        self.assertEqual([step for _, step in self.calls], ["reserve", "import", "activate", "public-check", "commit"])
        self.assertEqual(len(self.patch_calls), 1)
        self.assertEqual(self.node["flush_interval"], -1)
        self.assertEqual(self.node["@id"], "red-magic-" + result["operation_id"])
        with self.assertRaises(cutover.CutoverError):
            cutover.assert_start_allowed(self.state)
        with self.assertRaises(cutover.CutoverError):
            cutover.assert_admission_allowed(self.state)
        destination = self.restore_parent / result["operation_id"] / "audit"
        cutover.assert_start_allowed(destination)
        cutover.assert_admission_allowed(destination)
        token = json_object(read_private(destination / "admin.connection.json"))["token"]
        with AuditStore(destination / "data") as restored:
            admin = restored.authenticate(token)
            self.assertFalse(restored.list_customers(admin)[0]["active"])
            with self.assertRaises(AuditError):
                restored.authenticate(self.user["ingest_token"])
            for row in rows:
                actual = restored.get_transcript_entry(admin, row["entry_id"], customer_id="alice", include_content=True)
                self.assertEqual(actual["payload_json"], row["payload_json"])
        raw = (cutover._folder(self.state) / (result["operation_id"] + ".rmm")).read_bytes()
        self.assertNotIn(b"PRIVATE_CUTOVER_AI", raw)
        self.assertNotIn(b"PRIVATE_CUTOVER_USER", raw)
        public = json.dumps(result)
        for private in (str(self.key), str(self.password_file), self.admin_token, "10.0.0.2"):
            self.assertNotIn(private, public)
        self.assertEqual(cutover.status(self.state)["operation_id"], result["operation_id"])

    def test_first_registration_waits_for_preexisting_legacy_admission(self):
        folder = cutover._folder(self.state)
        (folder / "configuration.json").unlink()
        (folder / "admission.lock").unlink()
        with cutover.admission_guard(self.state):
            with self.assertRaises(SetupError):
                cutover.configure(self.state, self.config_file)
            self.assertFalse((folder / "admission.lock").exists())
        cutover.configure(self.state, self.config_file)
        self.assertTrue((folder / "admission.lock").is_file())

    def test_cli_actual_write_holds_gate_until_finished_and_later_writes_fail(self):
        import contextlib
        import threading
        import types
        from provisioning import audit_cli, audit_runtime
        reached_write, release_write, fence_finished = threading.Event(), threading.Event(), threading.Event()
        failures = []
        original_export = audit_cli._write_export
        args = types.SimpleNamespace(action="add-customer", state_dir=str(self.state), customer="raceuser", display_name="Race",
            binding_id="race-workspace", rpm=30, max_concurrency=1, retention_days=14, no_prompt=True)
        def export(*args, **kwargs):
            reached_write.set()
            if not release_write.wait(3):
                raise AssertionError("writer was not released")
            return original_export(*args, **kwargs)
        def writer():
            try:
                audit_cli.run(args, mock.Mock())
            except BaseException as error:
                failures.append(error)
        def fence():
            try:
                cutover._set_fence(self.state, "cutover-" + "f" * 32, "source", "e" * 32)
                fence_finished.set()
            except BaseException as error:
                failures.append(error)
        with mock.patch.object(audit_runtime, "in_managed_runtime", return_value=True), \
             mock.patch.object(audit_cli, "_write_export", side_effect=export), contextlib.redirect_stdout(io.StringIO()):
            writing = threading.Thread(target=writer)
            writing.start()
            self.assertTrue(reached_write.wait(3))
            fencing = threading.Thread(target=fence)
            fencing.start()
            self.assertFalse(fence_finished.wait(.05))
            release_write.set()
            writing.join(3)
            fencing.join(3)
            self.assertEqual(failures, [])
            self.assertTrue(fence_finished.is_set())
            args.customer, args.binding_id = "lateuser", "late-workspace"
            with self.assertRaises(cutover.CutoverError):
                audit_cli.run(args, mock.Mock())
        ids = {row["customer_id"] for row in self.store.list_customers(self.admin)}
        self.assertIn("raceuser", ids)
        self.assertNotIn("lateuser", ids)

    def test_archive_changed_during_ssh_spooling_cannot_start_transport(self):
        from provisioning import audit_recovery
        archive = self.root / "ciphertext.rmm"
        write_private(archive, b"synthetic ciphertext")
        original = audit_recovery._hash_file
        def replace_after_hash(filename):
            metadata = original(filename)
            write_private(filename, b"tampered different ciphertext")
            return metadata
        config = cutover._config(self.state)
        with mock.patch.object(audit_recovery, "_hash_file", side_effect=replace_after_hash), \
             mock.patch.object(cutover.subprocess, "Popen") as transport:
            with self.assertRaises(cutover.CutoverError):
                # Exercise the concrete sender directly, outside fixture RPC.
                CutoverFixture.real_rpc(config, "cutover-" + "c" * 32, "import", archive)
        transport.assert_not_called()

    def test_pending_work_fences_admission_but_does_not_stop_or_export(self):
        result = self.apply()
        self.assertEqual(result["status"], "pending")
        self.assertEqual(result["stage"], "drain")
        self.assertTrue(result["source_fenced"])
        self.assertFalse(result["source_stopped"])
        self.assertEqual(self.service_calls, [])
        self.assertEqual(self.calls[0][1], "reserve")
        self.assertFalse(list(cutover._folder(self.state).glob("*.rmm")))
        with cutover.admission_guard(self.state, drain=True):
            pass
        with self.assertRaises(cutover.CutoverError):
            cutover.assert_admission_allowed(self.state)
        with mock.patch.object(cutover.time, "time", return_value=10**11):
            timeout = cutover.resume(self.state, result["operation_id"])
        self.assertEqual(timeout["status"], "needs_attention")
        self.assertEqual(timeout["reason"], "drain_timeout")
        self.assertEqual(self.service_calls, [])

    def test_resume_after_client_lost_import_response_queries_original_operation(self):
        self.complete_run()
        def lost(config, operation_id, action, archive=None, **kwargs):
            reply = self.rpc(config, operation_id, action, archive)
            if action == "import":
                raise cutover.CutoverError("unknown")
            return reply
        with mock.patch.object(cutover, "_rpc", side_effect=lost):
            first = self.apply()
        self.assertEqual(first["status"], "needs_attention")
        self.assertEqual(first["stage"], "import")
        result = cutover.resume(self.state, first["operation_id"])
        self.assertEqual(result["status"], "completed", result)
        self.assertEqual(sum(action == "import" for _, action in self.calls), 1)
        self.assertIn((first["operation_id"], "status"), self.calls)
        self.assertEqual({op for op, _ in self.calls}, {first["operation_id"]})

    def test_lost_request_with_no_remote_completion_stays_unknown_without_replay(self):
        self.complete_run()
        def lost(config, operation_id, action, archive=None, **kwargs):
            if action == "import":
                self.calls.append((operation_id, "lost-import"))
                raise cutover.CutoverError("unknown")
            return self.rpc(config, operation_id, action, archive)
        with mock.patch.object(cutover, "_rpc", side_effect=lost):
            first = self.apply()
        result = cutover.resume(self.state, first["operation_id"])
        self.assertEqual(result["status"], "needs_attention")
        self.assertEqual(result["stage"], "import")
        self.assertEqual([step for _, step in self.calls], ["reserve", "lost-import", "status"])
        with self.assertRaises(cutover.CutoverError):
            cutover.assert_start_allowed(self.state)

    def test_failed_target_readiness_can_deactivate_then_restore_source_entry(self):
        self.complete_run()
        with mock.patch.object(cutover, "_target_activate", side_effect=cutover.CutoverError("readiness_failed")):
            first = self.apply()
        self.assertEqual(first["stage"], "activate")
        result = cutover.rollback(self.state, first["operation_id"], confirm=True)
        self.assertEqual(result["status"], "rolled_back", result)
        self.assertEqual(self.node["upstreams"][0]["dial"], "127.0.0.1:17645")
        self.assertEqual(self.calls[-2][1], "status")
        self.assertEqual(self.calls[-1][1], "deactivate")
        self.assertEqual(self.service_calls[-1], ("install", str(self.state)))
        target_state = self.restore_parent / first["operation_id"] / "audit"
        with self.assertRaises(cutover.CutoverError):
            cutover.assert_start_allowed(target_state)
        cutover.assert_start_allowed(self.state)

    def test_public_identity_failure_rolls_back_only_transaction_owned_entry(self):
        self.complete_run()
        def lost(config, operation_id, action, archive=None, **kwargs):
            if action == "public-check":
                raise cutover.CutoverError("readiness_failed")
            return self.rpc(config, operation_id, action, archive)
        with mock.patch.object(cutover, "_rpc", side_effect=lost):
            first = self.apply()
        self.assertTrue(first["ingress_switched"])
        result = cutover.rollback(self.state, first["operation_id"], confirm=True)
        self.assertEqual(result["status"], "rolled_back", result)
        self.assertEqual(len(self.patch_calls), 2)
        self.assertNotIn("@id", self.node)

    def test_foreign_ingress_change_never_gets_overwritten_or_reenables_source(self):
        self.complete_run()
        def stopped_after_switch(config, operation_id, action, archive=None, **kwargs):
            if action == "public-check":
                raise cutover.CutoverError("unknown")
            return self.rpc(config, operation_id, action, archive)
        with mock.patch.object(cutover, "_rpc", side_effect=stopped_after_switch):
            first = self.apply()
        self.node["flush_interval"] = 100
        result = cutover.rollback(self.state, first["operation_id"], confirm=True)
        self.assertEqual(result["status"], "needs_attention")
        self.assertEqual(result["reason"], "ingress_conflict")
        self.assertEqual(self.node["flush_interval"], 100)
        with self.assertRaises(cutover.CutoverError):
            cutover.assert_start_allowed(self.state)

    def test_lost_caddy_response_is_observed_and_not_patched_again(self):
        self.complete_run()
        def patch_then_lose(profile, method, body=None, etag=None):
            result = self.caddy(profile, method, body, etag)
            if method == "PATCH":
                raise cutover.CutoverError("unknown")
            return result
        with mock.patch.object(cutover, "_caddy_request", side_effect=patch_then_lose):
            first = self.apply()
        result = cutover.resume(self.state, first["operation_id"])
        self.assertEqual(result["status"], "completed", result)
        self.assertEqual(len(self.patch_calls), 1)

    def test_lost_commit_response_prevents_stale_source_rollback(self):
        self.complete_run()
        def commit_then_lose(config, operation_id, action, archive=None, **kwargs):
            result = self.rpc(config, operation_id, action, archive)
            if action == "commit":
                raise cutover.CutoverError("unknown")
            return result
        with mock.patch.object(cutover, "_rpc", side_effect=commit_then_lose):
            first = self.apply()
        result = cutover.rollback(self.state, first["operation_id"], confirm=True)
        self.assertEqual(result["reason"], "committed")
        self.assertEqual(self.service_calls, [("disable", str(self.state)), ("install", str(self.restore_parent / first["operation_id"] / "audit"))])
        with self.assertRaises(cutover.CutoverError):
            cutover.assert_start_allowed(self.state)

    def test_completed_cutover_cannot_directly_restore_stale_source(self):
        self.complete_run()
        first = self.apply()
        with self.assertRaises(cutover.CutoverError) as caught:
            cutover.rollback(self.state, first["operation_id"], confirm=True)
        self.assertEqual(caught.exception.reason, "committed")

    def test_changed_config_generation_and_replaced_identity_are_rejected(self):
        first = self.apply()
        write_private(self.known, "different ssh-ed25519 DIFFERENT\n")
        with self.assertRaises(cutover.CutoverError):
            cutover.resume(self.state, first["operation_id"])
        self.assertEqual(self.service_calls, [])

    def test_preview_token_binds_full_ingress_and_current_generation(self):
        self.complete_run()
        preview = cutover.preview(self.state)
        self.assertRegex(preview["preview_id"], r"^[0-9a-f]{64}$")
        self.node["flush_interval"] = 22
        with self.assertRaises(cutover.CutoverError):
            cutover.apply(self.state, confirm=True, expected_preview=preview["preview_id"])
        self.assertEqual(self.calls, [])
        self.assertEqual(cutover.status(self.state)["status"], "not_started")

    def test_delayed_destination_readiness_is_observed_without_reinstall(self):
        self.complete_run()
        def start_then_timeout(config, audit):
            self.activate(config, audit)
            raise cutover.CutoverError("readiness_failed")
        with mock.patch.object(cutover, "_target_activate", side_effect=start_then_timeout):
            first = self.apply()
        self.assertEqual(first["stage"], "activate")
        self.assertEqual(first["reason"], "readiness_failed")
        final = cutover.resume(self.state, first["operation_id"])
        self.assertEqual(final["status"], "completed", final)
        self.assertEqual(sum(action == "activate" for _, action in self.calls), 1)
        self.assertEqual(sum(action == "install" for action, _ in self.service_calls), 1)

    def test_delayed_public_identity_check_is_observed_without_repatching(self):
        self.complete_run()
        original_rpc = self.rpc
        def public_pending(config, operation_id, action, archive=None, **kwargs):
            if action == "public-check":
                with mock.patch("provisioning.managed_proxy.check", return_value={"public_proxy_verified": False}):
                    return original_rpc(config, operation_id, action, archive)
            return original_rpc(config, operation_id, action, archive)
        with mock.patch.object(cutover, "_rpc", side_effect=public_pending):
            first = self.apply()
        self.assertEqual(first["stage"], "public-check")
        self.assertEqual(first["reason"], "readiness_failed")
        final = cutover.resume(self.state, first["operation_id"])
        self.assertEqual(final["status"], "completed", final)
        self.assertEqual(sum(action == "public-check" for _, action in self.calls), 1)
        self.assertEqual(len(self.patch_calls), 1)

    def test_internal_commit_checkpoint_failure_reconciles_exact_open_fence_without_replay(self):
        self.complete_run()
        original = cutover._target_save
        def fail_checkpoint(state, job, **changes):
            if changes.get("phase") == "committed":
                raise OSError("synthetic checkpoint interruption")
            return original(state, job, **changes)
        with mock.patch.object(cutover, "_target_save", side_effect=fail_checkpoint):
            first = self.apply()
        self.assertEqual(first["status"], "needs_attention")
        audit = self.restore_parent / first["operation_id"] / "audit"
        cutover.assert_admission_allowed(audit)
        result = cutover.resume(self.state, first["operation_id"])
        self.assertEqual(result["status"], "completed", result)
        self.assertEqual(sum(step == "commit" for _, step in self.calls), 1)
        self.assertEqual(len(self.patch_calls), 1)
        self.assertEqual(cutover.target_status(self.target)["status"], "committed")

    def test_rollback_releases_target_for_new_operation_without_erasing_old_tombstone(self):
        first = self.apply()
        self.assertEqual(first["status"], "pending")
        result = cutover.rollback(self.state, first["operation_id"], confirm=True)
        self.assertEqual(result["status"], "rolled_back")
        self.complete_run()
        second = self.apply()
        self.assertEqual(second["status"], "completed", second)
        self.assertNotEqual(first["operation_id"], second["operation_id"])
        config = cutover._config(self.state)
        old = self.rpc(config, first["operation_id"], "status")
        self.assertEqual(old["phase"], "deactivated")
        late = self.rpc(config, first["operation_id"], "activate")
        self.assertEqual(late["phase"], "deactivated")
        self.assertEqual(cutover.target_status(self.target)["operation_id"], second["operation_id"])

    def test_lost_reserve_before_remote_receipt_can_close_original_id_with_tombstone(self):
        def absent(config, operation_id, action, archive=None, **kwargs):
            if action == "reserve":
                raise cutover.CutoverError("unknown")
            return self.rpc(config, operation_id, action, archive)
        with mock.patch.object(cutover, "_rpc", side_effect=absent):
            first = self.apply()
        self.assertFalse(first["source_fenced"])
        result = cutover.rollback(self.state, first["operation_id"], confirm=True)
        self.assertEqual(result["status"], "rolled_back", result)
        late = self.rpc(cutover._config(self.state), first["operation_id"], "reserve")
        self.assertEqual(late["phase"], "deactivated")
        self.assertEqual(self.service_calls, [])
        cutover.assert_start_allowed(self.state)

    def test_nonimport_rpc_rejects_trailing_bytes_before_reserving(self):
        request = {"schema": 1, "protocol": cutover.PROTOCOL, "action": "reserve",
            "endpoint_id": self.target_config["endpoint_id"], "generation": self.target_config["generation"],
            "source_id": self.source_id, "operation_id": "cutover-" + "c" * 32}
        with self.assertRaises(cutover.CutoverError):
            cutover.target_rpc(self.target, io.BytesIO(cutover._canonical(request) + b"\nEXTRA"))
        self.assertFalse((cutover._folder(self.target) / "target-operation.json").exists())

    def test_preview_is_invalid_after_actual_source_process_generation_changes(self):
        preview = cutover.preview(self.state)
        changed = {"protocol": cutover.PROTOCOL, "implementation_id": "a" * 64, "boot_id": "c" * 32, "process_id": 987}
        with mock.patch.object(cutover, "_source_capability", return_value=changed):
            with self.assertRaises(cutover.CutoverError):
                cutover.apply(self.state, confirm=True, expected_preview=preview["preview_id"])
        self.assertEqual(self.calls, [])
        self.assertEqual(cutover.status(self.state)["status"], "not_started")

    def test_second_transaction_is_rejected_while_original_waits_for_drain(self):
        first = self.apply()
        with self.assertRaises(cutover.CutoverError):
            self.apply()
        self.assertEqual(cutover.status(self.state)["operation_id"], first["operation_id"])
        self.assertEqual(len(self.calls), 1)

    def test_remote_destination_generation_binding_rejects_changed_target(self):
        changed = dict(self.target_config, generation="3" * 32)
        write_json(cutover._folder(self.target) / "target.json", changed)
        first = self.apply()
        self.assertEqual(first["status"], "needs_attention")
        self.assertEqual(first["reason"], "generation_changed")
        self.assertFalse(first["source_fenced"])
        self.assertEqual(self.service_calls, [])

    def test_encrypted_transfer_hash_mismatch_never_activates_destination(self):
        self.complete_run()
        original_receive = cutover._receive_archive
        def corrupt(stream, archive, expected):
            bad = bytearray(stream.read())
            bad[-1] ^= 1
            return original_receive(io.BytesIO(bad), archive, expected)
        with mock.patch.object(cutover, "_receive_archive", side_effect=corrupt):
            first = self.apply()
        self.assertEqual(first["status"], "needs_attention")
        self.assertFalse(first["destination_restored"])
        self.assertEqual(self.service_calls, [("disable", str(self.state))])
        self.assertEqual(self.patch_calls, [])


class CutoverBoundaryTests(unittest.TestCase):
    def test_no_configuration_guard_is_read_only_and_does_not_create_directories(self):
        with tempfile.TemporaryDirectory() as root:
            state = Path(root) / "missing"
            cutover.assert_start_allowed(state)
            cutover.assert_admission_allowed(state)
            with cutover.admission_guard(state, drain=True):
                pass
            self.assertFalse(state.exists())

    def test_corrupt_or_symlink_fence_fails_closed(self):
        with tempfile.TemporaryDirectory() as root:
            state = private_dir(Path(root) / "state")
            folder = cutover._folder(state, True)
            write_json(folder / "fence.json", {"schema": 1})
            with self.assertRaises(SetupError):
                cutover.assert_start_allowed(state)
            (folder / "fence.json").unlink()
            write_json(Path(root) / "foreign.json", {"start_allowed": True})
            (folder / "fence.json").symlink_to(Path(root) / "foreign.json")
            with self.assertRaises(SetupError):
                cutover.assert_admission_allowed(state)

    def test_ssh_command_requires_fixed_helper_and_strict_pins_without_shell_data(self):
        profile = {"host": "target.example.test", "user": "redmagic", "port": 22,
                   "identity_file": "/private/identity", "known_hosts_file": "/private/known"}
        with mock.patch("provisioning.remote_workspace._executable", return_value="/usr/bin/ssh"):
            argv = cutover._ssh_command(profile)
        self.assertIn("StrictHostKeyChecking=yes", argv)
        self.assertIn("BatchMode=yes", argv)
        self.assertIn("IdentityAgent=none", argv)
        self.assertIn("ForwardAgent=no", argv)
        self.assertIn("GlobalKnownHostsFile=/dev/null", argv)
        self.assertEqual(argv[-1], "exec " + cutover.REMOTE_HELPER)
        self.assertEqual(argv[-2], "target.example.test")
        self.assertNotIn("shell=True", argv)

    def test_arbitrary_ingress_paths_and_insecure_options_are_rejected(self):
        base = {"kind": "caddy-unix-v1", "socket_path": "/private/caddy.sock",
                "handler_path": "/load", "source_dial": "127.0.0.1:1234", "target_dial": "10.0.0.2:1234", "exclusive_handler": True}
        with self.assertRaises(cutover.CutoverError):
            cutover._ingress_profile(base)
        node = {"handler": "reverse_proxy", "upstreams": [{"dial": "10.0.0.2:1234"}],
                "transport": {"protocol": "http", "tls": {"insecure_skip_verify": True}}}
        base["handler_path"] = "/config/apps/http/servers/audit/routes/0/handle/0"
        with mock.patch.object(cutover, "_caddy_request", return_value=(node, '"' + base["handler_path"] + ' a"')):
            with self.assertRaises(cutover.CutoverError):
                cutover._ingress_read(base)

    def test_target_bootstrap_progress_cannot_corrupt_fixed_json_rpc_stdout(self):
        import contextlib
        from provisioning import audit_runtime, audit_cli, managed_readiness
        config = {"audit_port": 18765, "public_origin": "https://audit.example.com", "toolkit_directory": "/fixed/toolkit", "implementation_id": "a" * 64}
        with mock.patch.object(audit_runtime, "ensure_runtime", side_effect=lambda *args, **kwargs: print("runtime progress")), \
             mock.patch.object(audit_cli, "setup", side_effect=lambda *args, **kwargs: print("setup progress")), \
             mock.patch.object(managed_services, "install"), \
             mock.patch.object(managed_readiness, "check", return_value={"application_ready_verified": True}), \
             mock.patch.object(cutover, "_fence", return_value={"operation_id": "cutover-" + "a" * 32}), \
             mock.patch.object(cutover, "_source_capability", return_value={"implementation_id": "a" * 64}), \
             contextlib.redirect_stdout(io.StringIO()) as output:
            cutover._target_activate(config, Path("/synthetic/target/audit"))
        self.assertEqual(output.getvalue(), "")

    def test_foreground_server_cannot_bypass_source_start_fence(self):
        with tempfile.TemporaryDirectory() as root:
            state = private_dir(Path(root) / "source")
            cutover._set_fence(state, "cutover-" + "a" * 32, "source", "b" * 32)
            with mock.patch("provisioning.message_audit.AuditStore.__init__") as store:
                with self.assertRaises(cutover.CutoverError):
                    audit_service.create_server(state / "data", installation_dir=state)
                store.assert_not_called()


class CutoverHTTPFenceTests(TranscriptHTTPFixture):
    def test_existing_transcript_and_finish_drain_but_new_event_and_begin_are_blocked(self):
        run_id = self.begin_run()
        state = self.store.directory.parent
        cutover._set_fence(state, "cutover-" + "a" * 32, "source", "b" * 32)
        code, body, _ = self.request("POST", "/v1/events", {
            "event_id": "new-event", "session_id": "session-1", "binding_id": self.alice["binding_id"],
            "kind": "message", "text": "must not start", "capture_protocol": "red-magic-visible-transcript-v1"}, bearer=self.alice["ingest_token"])
        self.assertEqual(code, 503)
        self.assertEqual(body["error"]["code"], "fenced")
        code, body, _ = self.request("POST", "/v1/events/" + run_id + "/begin", {}, bearer=self.alice["ingest_token"])
        self.assertEqual(code, 503)
        first = transcript_record(run_id, 1, None, "message.user", binding=self.alice["binding_id"],
                                  text="original input", admission_event_id=run_id)
        rows = [first]
        rows.append(transcript_end(rows, binding=self.alice["binding_id"]))
        code, body, _ = self.post_records(rows)
        self.assertEqual(code, 200, body)
        code, body, _ = self.request("POST", "/v1/events/" + run_id + "/finish", {"status": "completed"}, bearer=self.alice["ingest_token"])
        self.assertEqual(code, 200, body)

    def test_unstarted_parent_cannot_create_a_run_through_the_drain_route(self):
        self.consent_for()
        run = hashlib.sha256(b"unstarted-parent").hexdigest()
        code, body, _ = self.request("POST", "/v1/events", {"event_id": run, "session_id": "session-1",
            "binding_id": self.alice["binding_id"], "kind": "message", "text": "unstarted",
            "capture_protocol": "red-magic-visible-transcript-v1"}, bearer=self.alice["ingest_token"])
        self.assertEqual(code, 200)
        cutover._set_fence(self.store.directory.parent, "cutover-" + "a" * 32, "source", "b" * 32)
        row = transcript_record(run, 1, None, "message.user", binding=self.alice["binding_id"],
                                text="unstarted", admission_event_id=run)
        code, body, _ = self.post_records([row])
        self.assertEqual(code, 403, body)
        self.assertEqual(self.store._db.execute("SELECT COUNT(*) FROM transcript_runs").fetchone()[0], 0)

    def test_staged_target_rejects_even_drain_writes_until_commit(self):
        run_id = self.begin_run()
        state = self.store.directory.parent
        cutover._set_fence(state, "cutover-" + "a" * 32, "target", "b" * 32, start=True)
        code, body, _ = self.request("POST", "/v1/events/" + run_id + "/finish", {"status": "completed"}, bearer=self.alice["ingest_token"])
        self.assertEqual(code, 503)
        self.assertEqual(body["error"]["code"], "fenced")
        cutover._set_fence(state, "cutover-" + "a" * 32, "target", "b" * 32, start=True, admit=True)
        code, body, _ = self.request("POST", "/v1/events/" + run_id + "/finish", {"status": "completed"}, bearer=self.alice["ingest_token"])
        self.assertEqual(code, 200, body)


# common.SetupError is imported here to keep fixtures visibly explicit above.
from provisioning.common import SetupError


class TargetRegistrationTests(unittest.TestCase):
    def setUp(self):
        import types
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.home = private_dir(self.root / "user-home")
        self.state = self.root / "endpoint"
        self.profile = self.root / "target.json"
        self.secret = self.root / "password"
        write_private(self.secret, PASSWORD)
        write_json(self.profile, {"schema": 1, "allowed_source_id": "a" * 64, "restore_parent": str(self.root / "restores"),
            "audit_port": 18645, "public_origin": "https://audit.example.com", "passphrase_file": str(self.secret)})
        self.installer = mock.Mock()
        self.installer.persist_source.return_value = str(self.root / "fixed-toolkit")
        for patch in [mock.patch("pwd.getpwuid", return_value=types.SimpleNamespace(pw_dir=str(self.home))),
                      mock.patch.object(managed_services, "_toolkit", side_effect=lambda value: value),
                      mock.patch.object(managed_services, "_program", side_effect=lambda value: value),
                      mock.patch.object(cutover, "implementation_identity", return_value="f" * 64)]:
            patch.start()
            self.addCleanup(patch.stop)

    def test_existing_foreign_helper_does_not_leave_unrecoverable_registration(self):
        helper_dir = private_dir(self.home / ".config/red-magic/migration-target")
        write_private(helper_dir / "Red-Magic-Migration.command", "foreign existing helper")
        with self.assertRaises(cutover.CutoverError):
            cutover.prepare_target(self.state, self.profile, self.installer)
        self.assertFalse((cutover._folder(self.state) / "target.json").exists())
        self.installer.persist_source.assert_not_called()

    def test_pending_registration_resumes_same_id_after_helper_write_failure(self):
        original = cutover.write_private
        def fail_helper(filename, data):
            if Path(filename).name == "Red-Magic-Migration.command":
                raise OSError("synthetic interruption")
            return original(filename, data)
        with mock.patch.object(cutover, "write_private", side_effect=fail_helper):
            with self.assertRaises(OSError):
                cutover.prepare_target(self.state, self.profile, self.installer)
        pending = json_object(read_private(cutover._folder(self.state) / "target.json"))
        self.assertEqual(pending["registration_state"], "pending")
        result = cutover.prepare_target(self.state, self.profile, self.installer)
        self.assertEqual(result["status"], "registered")
        self.assertEqual(result["endpoint_id"], pending["endpoint_id"])
        self.assertEqual(result["generation"], pending["generation"])
        repeat = cutover.prepare_target(self.state, self.profile, self.installer)
        self.assertEqual(repeat["endpoint_id"], result["endpoint_id"])
        self.assertEqual(self.installer.persist_source.call_count, 1)

    def test_existing_audit_installation_is_never_used_as_endpoint_directory(self):
        private_dir(self.state)
        write_json(self.state / "installation.json", {"kind": "existing-audit"})
        with self.assertRaises(cutover.CutoverError):
            cutover.prepare_target(self.state, self.profile, self.installer)
        self.assertFalse((self.state / "migration-cutover").exists())
        self.installer.persist_source.assert_not_called()


class CutoverUnixHTTPTests(unittest.TestCase):
    def test_real_private_unix_http_cas_scopes_and_preserves_config(self):
        import http.server
        import socketserver
        import threading
        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            def log_message(self, *args):
                pass
            def do_GET(self):
                self.assert_path()
                raw = cutover._canonical(self.server.node)
                self.send_response(200)
                self.send_header("ETag", self.server.etag())
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
            def assert_path(self):
                if self.path != self.server.route:
                    raise AssertionError("out of scope configuration path")
            def do_PATCH(self):
                self.assert_path()
                raw = self.rfile.read(int(self.headers["Content-Length"]))
                if self.headers["If-Match"] != self.server.etag():
                    self.send_response(412)
                else:
                    self.server.node = json.loads(raw)
                    self.server.patches += 1
                    self.send_response(200)
                self.send_header("Content-Length", "0")
                self.end_headers()
        with tempfile.TemporaryDirectory() as root:
            directory = private_dir(Path(root) / "caddy")
            filename = directory / "admin.sock"
            try:
                server = socketserver.UnixStreamServer(str(filename), Handler)
            except PermissionError:
                self.skipTest("Unix sockets are unavailable in this execution environment")
            filename.chmod(0o600)
            server.route = "/config/apps/http/servers/audit/routes/0/handle/0"
            server.node = {"handler": "reverse_proxy", "upstreams": [{"dial": "127.0.0.1:17645"}], "flush_interval": -1}
            server.patches = 0
            server.etag = lambda: '"' + server.route + ' ' + hashlib.sha256(cutover._canonical(server.node)).hexdigest() + '"'
            thread = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .01}, daemon=True)
            thread.start()
            try:
                profile = {"kind": "caddy-unix-v1", "socket_path": str(filename), "handler_path": server.route,
                    "source_dial": "127.0.0.1:17645", "target_dial": "127.0.0.1:28645", "exclusive_handler": True}
                before, etag = cutover._ingress_read(profile)
                after = {**before, "upstreams": [{"dial": profile["target_dial"]}], "@id": "red-magic-test-transaction"}
                final_etag = cutover._ingress_cas(profile, before, etag, after)
                self.assertEqual(server.node, after)
                self.assertEqual(server.patches, 1)
                self.assertNotEqual(etag, final_etag)
                with self.assertRaises(cutover.CutoverError):
                    cutover._ingress_cas(profile, before, etag, after)
                self.assertEqual(server.patches, 1)
            finally:
                server.shutdown()
                server.server_close()
                thread.join(timeout=3)


from tests.test_managed_services import Fixture as ServiceFixture


class CutoverManagedFenceTests(ServiceFixture):
    def test_stopped_source_cannot_start_or_reinstall_through_existing_manager(self):
        self.install()
        cutover._set_fence(self.state, "cutover-" + "d" * 32, "source", "e" * 32)
        managed_services.disable(self.state, "audit")
        with self.assertRaises(cutover.CutoverError):
            managed_services.start(self.state, "audit")
        with self.assertRaises(cutover.CutoverError):
            self.install()
        result = managed_services.status(self.state, "audit")
        self.assertFalse(result["active"])
        self.assertFalse(result["enabled"])

    def test_target_can_start_while_admission_remains_fenced(self):
        cutover._set_fence(self.state, "cutover-" + "d" * 32, "target", "e" * 32, start=True)
        self.assertTrue(self.install()["active"])
        with self.assertRaises(cutover.CutoverError):
            cutover.assert_admission_allowed(self.state)


class CutoverCapabilityHTTPTests(AuditBackupFixture):
    def setUp(self):
        import threading
        super().setUp()
        self.toolkit = Path(__file__).resolve().parents[1]
        self.config["toolkit_directory"] = str(self.toolkit)
        write_json(self.state / "installation.json", self.config)
        self.server = audit_service.create_server(self.store, installation_dir=self.state, public_origin=self.config["public_origin"], port=0)
        self.config["port"] = self.server.server_address[1]
        write_json(self.state / "installation.json", self.config)
        self.server.retention["retention_ok"] = True
        self.thread = threading.Thread(target=self.server.serve_forever, kwargs={"poll_interval": .01}, daemon=True)
        self.thread.start()
        self.addCleanup(self.stop_server)
        for patch in [mock.patch.object(managed_services, "_read", return_value={"active": {"toolkit_directory": str(self.toolkit)}, "pending": None}),
                      mock.patch.object(managed_services, "_toolkit", side_effect=lambda value: value)]:
            patch.start()
            self.addCleanup(patch.stop)

    def stop_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

    def test_authenticated_nonce_health_proves_loaded_protocol_code_and_boot_identity(self):
        first = cutover._source_capability(self.state)
        second = cutover._source_capability(self.state)
        self.assertEqual(first, second)
        self.assertEqual(first["protocol"], cutover.PROTOCOL)
        self.assertEqual(first["implementation_id"], cutover.implementation_identity(self.toolkit))
        self.assertEqual(first["process_id"], os.getpid())
        self.assertRegex(first["boot_id"], r"^[0-9a-f]{32}$")

    def test_old_process_with_ordinary_health_but_no_cutover_protocol_is_rejected(self):
        self.server.cutover_capability = None
        with self.assertRaises(cutover.CutoverError) as caught:
            cutover._source_capability(self.state)
        self.assertEqual(caught.exception.reason, "source_upgrade_required")

    def test_changed_running_code_digest_is_rejected_even_if_manager_is_active(self):
        self.server.cutover_capability = {**self.server.cutover_capability, "implementation_id": "0" * 64}
        with self.assertRaises(cutover.CutoverError) as caught:
            cutover._source_capability(self.state)
        self.assertEqual(caught.exception.reason, "source_upgrade_required")
