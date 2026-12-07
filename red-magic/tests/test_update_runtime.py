"""Offline update applications: real private state, fake network and processes."""
import copy
from datetime import timedelta
import hashlib
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

import gateway
import multiuser
from integrations import agent_route, cc_gateway as ccg
from provisioning import claude_setup, route_prepare, update_runtime as update
from provisioning.common import private_dir, read_private, write_json, write_private
import test_agent_route_integration as route_fixtures
import test_multiuser as user_fixtures


class Fixture(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.runtime = self.root / "runtime"
        capacity = mock.patch.object(update.shutil, "disk_usage", return_value=mock.Mock(free=50 * 1024 ** 3))
        capacity.start()
        self.addCleanup(capacity.stop)


class RegistryTests(Fixture):
    def test_error_reason_is_stable_and_never_echoes_raw_diagnostics(self):
        self.assertEqual(update.RuntimeUpdateError("disk_space_unknown").reason, "disk_space_unknown")
        error = update.RuntimeUpdateError("raw endpoint cg_credential with spaces")
        self.assertEqual(error.reason, "runtime_update_failed")
        self.assertNotIn("credential", str(error))

    def test_space_check_combines_requirements_on_same_filesystem(self):
        with mock.patch.object(update.shutil, "disk_usage", return_value=mock.Mock(free=100)):
            result = update._space_guard("images", [(self.root, 60), (self.root, 60)])
        self.assertEqual(result["reason"], "insufficient_disk")
        self.assertEqual(result["required_bytes"], 120)

    def test_snapshot_estimate_never_follows_external_symlink(self):
        root = self.root / "gateway"
        (root / "state").mkdir(parents=True)
        outside = self.root / "outside"
        with outside.open("wb") as handle:
            handle.truncate(1024 ** 3)
        (root / "state/link").symlink_to(outside)
        self.assertLess(update._snapshot_bytes(root), 32768)

    def test_metadata_digest_verified_without_docker_pull(self):
        raw = b'{"schemaVersion":2,"manifests":[]}'
        digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        with mock.patch.object(update, "_registry_request", side_effect=[
                (b'{"token":"public-temporary-token"}', {}), (raw, {"Docker-Content-Digest": digest})]) as request, \
             mock.patch.object(gateway, "run") as run:
            result = update._image_candidate("edge", "nginx:stable-alpine")
        self.assertEqual(result, "nginx@" + digest)
        self.assertTrue(request.call_args_list[0].args[0].startswith("https://auth.docker.io/token?"))
        self.assertTrue(request.call_args_list[1].args[0].startswith("https://registry-1.docker.io/v2/library/nginx/"))
        run.assert_not_called()

    def test_ghcr_uses_only_fixed_auth_and_registry(self):
        raw = b'{"schemaVersion":2,"layers":[]}'
        digest = "sha256:" + hashlib.sha256(raw).hexdigest()
        with mock.patch.object(update, "_registry_request", side_effect=[
                (b'{"access_token":"token"}', {}), (raw, {"docker-content-digest": digest})]) as request:
            result = update._image_candidate("magpie", "ghcr.io/yetone/magpie:stable")
        self.assertEqual(result, "ghcr.io/yetone/magpie@" + digest)
        self.assertTrue(all(x.args[0].startswith("https://ghcr.io/") for x in request.call_args_list))

    def test_wrong_manifest_digest_rejected(self):
        with mock.patch.object(update, "_registry_request", side_effect=[
                (b'{"token":"token"}', {}), (b'{"schemaVersion":2}', {"Docker-Content-Digest": "sha256:" + "0" * 64})]), \
             self.assertRaisesRegex(update.RuntimeUpdateError, "digest_mismatch"):
            update._image_candidate("edge", "nginx:stable-alpine")

    def test_foreign_publisher_rejected_before_network(self):
        with mock.patch.object(update, "_registry_request") as request, self.assertRaises(update.RuntimeUpdateError):
            update._image_candidate("magpie", "evil.example/magpie:stable")
        request.assert_not_called()

    def test_explicit_immutable_digest_never_follows_channel(self):
        reference = "ghcr.io/yetone/magpie@sha256:" + "a" * 64
        with mock.patch.object(update, "_registry_request") as request:
            self.assertEqual(update._image_candidate("magpie", reference), reference)
        request.assert_not_called()

    def test_activity_probe_counts_only_established_inbound_port(self):
        header = "  sl  local_address rem_address st tx_queue rx_queue tr tm->when retrnsmt uid timeout inode\n"
        row = " 0: 00000000:1F90 0100007F:AAAA 01 00000000:00000000 00:00000000 00000000 101 0 1234\n"
        outgoing = row.replace("1F90", "A000")
        fake = mock.Mock()
        fake.compose.return_value = subprocess.CompletedProcess([], 0, (header + row + outgoing + header).encode(), b"")
        self.assertEqual(update._edge_connections(fake), 1)
        fake.compose.return_value.stdout = b"partial"
        with self.assertRaisesRegex(update.RuntimeUpdateError, "activity_unknown"):
            update._edge_connections(fake)


class ImageUpdateTests(Fixture):
    def setUp(self):
        super().setUp()
        self.g = gateway.Gateway(self.root / "gateway")
        private_dir(self.g.root)
        config = {"schema": 1, "mode": "tunnel", "domain": "api.example.test", "email": "",
                  "admin_port": 3430, "local_port": 18080, "metrics_port": 12000,
                  "images": copy.deepcopy(gateway.DEFAULT_IMAGES)}
        gateway.write_json(self.g.root / "config.json", config)
        gateway.atomic_write(self.g.root / ".gateway-kit", multiuser.MULTI_MARKER)
        self.record, self.native, self.native_file = user_fixtures.install_managed_user(self.g.root)
        self.old = {name: gateway.DEFAULT_IMAGES[name].rsplit(":", 1)[0] + "@sha256:" + "a" * 64
                    for name in gateway.service_set(config)}
        self.new = {name: value.replace("a" * 64, "b" * 64) for name, value in self.old.items()}
        gateway.write_json(self.g.root / "images.lock.json", self.old)
        self.saved_native = copy.deepcopy(self.native)
        self.events = []
        self.checkpoint = self.g.root / "checkpoints/20261114T000000Z-aabbcc.tar.gz"
        self.checkpoint.parent.mkdir(mode=0o700)
        self.checkpoint.write_bytes(b"offline checkpoint fixture")
        self.patches = [
            mock.patch.object(update.core, "Gateway", return_value=self.g),
            mock.patch.object(self.g, "running_services", return_value=list(self.old)),
            mock.patch.object(update, "discover_images", return_value=self.new),
            mock.patch.object(update, "_edge_connections", return_value=0),
            mock.patch.object(self.g, "compose", side_effect=self.compose),
            mock.patch.object(self.g, "render"),
            mock.patch.object(self.g, "checkpoint", return_value=self.checkpoint),
            mock.patch.object(self.g, "restore_checkpoint", side_effect=self.restore),
            mock.patch.object(update.core, "run", side_effect=self.command),
            mock.patch.object(update.core, "security_probe"),
            mock.patch.object(update.core, "http_request", return_value=(200, b'{"data":[{"id":"anthropic/test"}]}', {})),
            mock.patch.object(update.time, "sleep"),
        ]
        self.mocks = [p.start() for p in self.patches]
        for p in self.patches:
            self.addCleanup(p.stop)

    def compose(self, *args, **kwargs):
        self.events.append(args)
        return subprocess.CompletedProcess([], 0, b"", b"")

    def command(self, args, **kwargs):
        output = json.dumps(str(self.root)).encode() if args[:2] == ["docker", "info"] else b""
        return subprocess.CompletedProcess(args, 0, output, b"")

    def restore(self, *_args, **_kwargs):
        gateway.write_json(self.g.root / "images.lock.json", self.old)
        gateway.write_json(self.native_file, [self.saved_native])

    def apply(self, **kwargs):
        # Only the root-role guard is stubbed; POSIX state ownership stays real.
        with mock.patch.object(update, "_require_server_root", return_value=None):
            return update.update_images(self.runtime, self.g.root, **kwargs)

    def test_check_only_resolves_without_pull_or_restart(self):
        result = self.apply(apply=False)
        self.assertEqual(result["status"], "available")
        self.g.compose.assert_not_called()
        gateway.run.assert_not_called()
        self.assertEqual(gateway.read_json(self.g.root / "images.lock.json"), self.old)

    def test_fixed_candidate_never_rediscovers_a_floating_digest(self):
        with mock.patch.object(update, "discover_images", side_effect=AssertionError("must use fixed candidate")):
            result = self.apply(apply=False, expected_images=self.new, expected_current=self.old)
        self.assertEqual(result["candidate"], self.new)
        self.g.compose.assert_not_called()

    def test_changed_current_image_generation_blocks_before_any_mutation(self):
        result = self.apply(expected_images=self.new, expected_current=self.new)
        self.assertEqual(result["reason"], "image_target_changed_after_validation")
        self.g.compose.assert_not_called()
        gateway.run.assert_not_called()

    def test_unchanged_digest_never_stops_services(self):
        with mock.patch.object(update, "discover_images", return_value=self.old):
            result = self.apply()
        self.assertEqual(result["status"], "unchanged")
        self.g.compose.assert_not_called()

    def test_equivalent_dockerhub_publisher_names_are_unchanged(self):
        alias = dict(self.old, edge=self.old["edge"].replace("nginx@", "docker.io/library/nginx@"))
        gateway.write_json(self.g.root / "images.lock.json", alias)
        with mock.patch.object(update, "discover_images", return_value=self.old):
            result = self.apply()
        self.assertEqual(result["status"], "unchanged")
        self.g.compose.assert_not_called()

    def test_low_disk_defers_before_pull_checkpoint_or_stop(self):
        with mock.patch.object(update.shutil, "disk_usage", return_value=mock.Mock(free=512 * update.MIB)):
            result = self.apply()
        self.assertEqual(result["reason"], "insufficient_disk")
        self.assertEqual(gateway.read_json(self.g.root / "images.lock.json"), self.old)
        self.assertFalse(any(call.args[0][:2] == ["docker", "pull"] for call in gateway.run.call_args_list))
        self.g.checkpoint.assert_not_called()
        self.g.compose.assert_not_called()

    def test_space_consumed_during_pull_defers_before_closing_ingress(self):
        readings = [mock.Mock(free=50 * 1024 ** 3)] * 3 + [mock.Mock(free=128 * update.MIB)] * 3
        with mock.patch.object(update.shutil, "disk_usage", side_effect=readings):
            result = self.apply()
        self.assertEqual(result["reason"], "insufficient_disk")
        self.assertTrue(any(call.args[0][:2] == ["docker", "pull"] for call in gateway.run.call_args_list))
        self.assertFalse((self.runtime / "images/transaction.json").exists())
        self.g.compose.assert_not_called()
        self.assertEqual(gateway.read_json(self.g.root / "images.lock.json"), self.old)

    def test_busy_connections_defer_without_pulling_layers(self):
        with mock.patch.object(update, "_edge_connections", return_value=2):
            result = self.apply()
        self.assertEqual(result["reason"], "active_connections")
        self.g.compose.assert_not_called()
        gateway.run.assert_not_called()

    def test_unknown_activity_deferred(self):
        with mock.patch.object(update, "_edge_connections", side_effect=update.RuntimeUpdateError("unknown")):
            result = self.apply()
        self.assertEqual(result["reason"], "gateway_activity_unknown")
        self.g.compose.assert_not_called()

    def test_new_connection_during_pull_is_checked_before_stopping(self):
        with mock.patch.object(update, "_edge_connections", side_effect=[0, 1]):
            result = self.apply()
        self.assertEqual(result["reason"], "active_connections")
        self.g.compose.assert_not_called()
        self.assertTrue(gateway.run.called)
        self.assertFalse((self.runtime / "images/transaction.json").exists())

    def test_stopped_deployment_not_reenabled(self):
        self.g.running_services.return_value = ["magpie"]
        result = self.apply()
        self.assertEqual(result["reason"], "services_stopped_or_unhealthy")
        self.g.compose.assert_not_called()

    def test_success_keeps_user_identity_limits_and_data(self):
        before = (self.g.root / "users/alice.json").read_bytes()
        result = self.apply()
        self.assertEqual(result["status"], "updated")
        self.assertEqual(gateway.read_json(self.g.root / "images.lock.json"), self.new)
        self.assertEqual((self.g.root / "users/alice.json").read_bytes(), before)
        self.assertEqual(gateway.read_json(self.native_file), [self.saved_native])
        self.assertTrue(any(event[-1:] == ("magpie",) and "--no-deps" in event for event in self.events))
        self.assertTrue(any(event[-1:] == ("cloudflared",) for event in self.events))
        self.assertNotIn(self.record["token"], json.dumps(result))

    def test_prepublication_policy_change_restores_checkpoint(self):
        original = self.compose
        def changed(*args, **kwargs):
            if args[-1:] == ("magpie",) and args[:1] == ("up",):
                altered = dict(self.native, accounts=["anthropic/other-account"])
                gateway.write_json(self.native_file, [altered])
            return original(*args, **kwargs)
        self.g.compose.side_effect = changed
        result = self.apply()
        self.assertEqual(result["status"], "rolled_back")
        self.assertTrue(result["data_restored"])
        self.g.restore_checkpoint.assert_called_once()
        self.assertEqual(gateway.read_json(self.native_file), [self.saved_native])

    def test_same_failed_generation_held_on_next_run(self):
        with mock.patch.object(update, "_start_candidate", side_effect=RuntimeError("secret details")):
            first = self.apply()
        self.assertEqual(first["status"], "rolled_back")
        self.g.compose.reset_mock()
        second = self.apply()
        self.assertEqual(second["reason"], "failed_image_generation_held")
        self.g.compose.assert_not_called()

    def test_postpublication_failure_rolls_back_images_without_old_ledger(self):
        original = update._publish_connectors
        calls = 0
        def fail_once(instance):
            nonlocal calls
            calls += 1
            if calls == 1:
                value = gateway.read_json(self.native_file)
                value[0]["spentTokens"] = 12345
                gateway.write_json(self.native_file, value)
                raise RuntimeError("connector result unknown")
            return original(instance)
        with mock.patch.object(update, "_publish_connectors", side_effect=fail_once):
            result = self.apply()
        self.assertEqual(result["status"], "rolled_back")
        self.assertFalse(result["data_restored"])
        self.g.restore_checkpoint.assert_not_called()
        self.assertEqual(gateway.read_json(self.native_file)[0]["spentTokens"], 12345)

    def test_disabled_user_is_never_reenabled(self):
        self.record["status"] = "disabled"
        gateway.write_json(self.g.root / "users/alice.json", self.record)
        self.native["readOnly"] = True
        self.saved_native = copy.deepcopy(self.native)
        gateway.write_json(self.native_file, [self.native])
        self.assertEqual(self.apply()["status"], "updated")
        self.assertTrue(gateway.read_json(self.native_file)[0]["readOnly"])
        self.assertEqual(gateway.read_json(self.g.root / "users/alice.json")["status"], "disabled")

    def test_disabled_native_access_conflict_blocks_before_stop(self):
        self.record["status"] = "disabled"
        gateway.write_json(self.g.root / "users/alice.json", self.record)
        with self.assertRaises(update.RuntimeUpdateError):
            self.apply()
        self.g.compose.assert_not_called()


class RouteUpdateTests(Fixture):
    def setUp(self):
        super().setUp()
        self.release = route_fixtures.Release()
        sync = agent_route.sync
        self.patches = [
            mock.patch.object(agent_route, "_clock", return_value=route_fixtures.NOW),
            mock.patch.object(agent_route, "sync", side_effect=lambda directory, sha, **kwargs:
                              sync(directory, sha, fetch=self.release.fetch, **kwargs)),
        ]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)

    def apply(self, **kwargs):
        return update.update_routes(self.runtime, release_sha=self.release.sha, **kwargs)

    def test_check_only_does_not_download_or_publish_rules(self):
        result = self.apply(apply=False)
        self.assertEqual(result["status"], "available")
        agent_route.sync.assert_not_called()
        self.assertIsNone(update.current_routes(self.runtime))

    def test_new_release_updates_active_export_and_keeps_previous(self):
        first = self.apply()
        old_output = Path(first["output"])
        self.release = route_fixtures.Release("b" * 40)
        second = self.apply()
        current = update.current_routes(self.runtime)
        self.assertEqual(current["release_sha"], "b" * 40)
        self.assertEqual(current["output"], second["output"])
        self.assertTrue(old_output.is_dir())
        self.assertFalse(current["client_applied"])
        receipt = json.loads((self.runtime / "routes/active.json").read_text())
        self.assertEqual(receipt["previous"], "a" * 40)

    def test_failed_new_data_keeps_old_export(self):
        first = self.apply()
        self.release = route_fixtures.Release("b" * 40)
        self.release.files["mihomo/reject.yaml"] = b"tampered"
        with self.assertRaises(agent_route.AgentRouteError):
            self.apply()
        self.assertEqual(update.current_routes(self.runtime)["output"], first["output"])

    def test_low_disk_keeps_old_export_without_downloading(self):
        first = self.apply()
        self.release = route_fixtures.Release("b" * 40)
        with mock.patch.object(update.shutil, "disk_usage", return_value=mock.Mock(free=128 * update.MIB)):
            result = self.apply()
        self.assertEqual(result["reason"], "insufficient_disk")
        self.assertFalse(self.release.requests)
        self.assertEqual(update.current_routes(self.runtime)["output"], first["output"])

    def test_same_stale_publication_is_not_reported_current_without_override(self):
        self.release = route_fixtures.Release(when=route_fixtures.NOW - timedelta(days=3))
        self.apply(allow_stale=True)
        with self.assertRaisesRegex(update.RuntimeUpdateError, "route_publication_stale"):
            self.apply()
        self.assertEqual(self.apply(allow_stale=True)["status"], "unchanged")

    def test_existing_export_tampering_rejected_even_if_self_hash_updated(self):
        result = self.apply()
        file = Path(result["output"]) / "mihomo/reject.yaml"
        write_private(file, "changed")
        metadata_file = file.parents[1] / "export.json"
        metadata = json.loads(metadata_file.read_text())
        metadata["files"]["mihomo/reject.yaml"] = hashlib.sha256(b"changed").hexdigest()
        write_json(metadata_file, metadata)
        with self.assertRaisesRegex(update.RuntimeUpdateError, "export_changed"):
            update.current_routes(self.runtime)

    def test_pointer_commit_failure_preserves_old_active(self):
        first = self.apply()
        self.release = route_fixtures.Release("b" * 40)
        actual_write = update.write_json
        def fail_active(target, value):
            if Path(target).name == "active.json":
                raise OSError("fixture write failure")
            return actual_write(target, value)
        with mock.patch.object(update, "write_json", side_effect=fail_active), self.assertRaises(OSError):
            self.apply()
        self.assertEqual(update.current_routes(self.runtime)["output"], first["output"])

    def test_proxy_group_change_requires_explicit_new_configuration(self):
        self.apply()
        with self.assertRaisesRegex(update.RuntimeUpdateError, "proxy_group_changed"):
            self.apply(proxy_group="DIFFERENT")


class NativeUpdateTests(Fixture):
    def setUp(self):
        super().setUp()
        self.profile_state = self.root / "ccg"
        self.bin = self.root / "bin"
        self.old_cli = self.root / "old-claude"
        self.old_cli.write_bytes(self.binary("2.1.100"))
        self.old_cli.chmod(0o700)
        self.key = "cg_" + "A" * 48
        self.patches = [
            mock.patch.object(ccg, "_require_user"),
            mock.patch.object(ccg, "_check_policy"),
            mock.patch.object(ccg, "_probe", return_value=1),
            mock.patch.object(claude_setup, "_small", return_value=b"2.1.101"),
            mock.patch.object(claude_setup, "ensure_application", side_effect=self.application),
        ]
        for p in self.patches:
            p.start()
            self.addCleanup(p.stop)
        ccg.install(self.profile_state, "alice", "https://api.example.test", self.key,
                    "test/claude", self.old_cli, bin_dir=self.bin, privacy="strict", managed_cli=True)

    @staticmethod
    def binary(version):
        return ("#!/bin/sh\nprintf '%s\\n' '" + version + " (Claude Code)'\n").encode()

    def application(self, state_dir, **kwargs):
        directory = private_dir(state_dir)
        target = directory / "claude"
        target.write_bytes(self.binary(kwargs["version"]))
        target.chmod(0o700)
        return {"status": "application_ready", "binary": str(target), "version": kwargs["version"],
                "managed_installation": True}

    def apply(self, **kwargs):
        return update.update_native(self.runtime, self.profile_state, "alice", **kwargs)

    def profile(self):
        registry = ccg._registry(self.profile_state)
        value, _, _ = ccg._generation(self.profile_state, registry, "alice")
        return registry, value

    def test_check_only_never_downloads_or_changes_active_generation(self):
        before = self.profile()[0]
        result = self.apply(apply=False)
        self.assertEqual(result["status"], "available")
        claude_setup.ensure_application.assert_not_called()
        self.assertEqual(self.profile()[0], before)

    def test_signed_managed_update_preserves_key_privacy_and_other_default(self):
        ccg.install(self.profile_state, "bob", "https://api.example.test", "cg_" + "B" * 48,
                    "test/claude", self.old_cli, bin_dir=self.bin, managed_cli=True, make_default=True)
        before_registry, before = self.profile()
        result = self.apply()
        registry, after = self.profile()
        self.assertEqual(result["status"], "updated")
        self.assertEqual({k: v for k, v in before.items() if k != "binary"}, {k: v for k, v in after.items() if k != "binary"})
        self.assertEqual(registry["default"], "bob")
        self.assertEqual(registry["profiles"]["bob"], before_registry["profiles"]["bob"])
        self.assertNotEqual(after["binary"], str(self.old_cli))
        self.assertNotIn(self.key, json.dumps(result))

    def test_interrupted_before_profile_switch_resumes_same_candidate_without_stable_requery(self):
        with mock.patch.object(ccg, "install", side_effect=RuntimeError("simulated interruption")), self.assertRaises(RuntimeError):
            self.apply()
        claude_setup._small.reset_mock()
        claude_setup._small.return_value = b"2.1.999"
        result = self.apply()
        self.assertEqual(result["version"], "2.1.101")
        claude_setup._small.assert_not_called()

    def test_external_cli_not_taken_over(self):
        ccg.install(self.profile_state, "alice", "https://api.example.test", self.key,
                    "test/claude", self.old_cli, bin_dir=self.bin, privacy="strict", managed_cli=False)
        result = self.apply()
        self.assertEqual(result["status"], "external_managed")
        claude_setup._small.assert_not_called()
        claude_setup.ensure_application.assert_not_called()

    def test_current_newer_version_is_not_downgraded(self):
        claude_setup._small.return_value = b"2.0.99"
        result = self.apply()
        self.assertEqual(result["status"], "unchanged")
        self.assertTrue(result["downgrade_avoided"])
        claude_setup.ensure_application.assert_not_called()

    def test_installation_failure_leaves_original_generation(self):
        before = self.profile()[0]["profiles"]["alice"]["active"]
        claude_setup.ensure_application.side_effect = claude_setup.ClaudeSetupError("bad signature")
        with self.assertRaises(claude_setup.ClaudeSetupError):
            self.apply()
        self.assertEqual(self.profile()[0]["profiles"]["alice"]["active"], before)

    def test_low_disk_keeps_profile_and_does_not_download_cli(self):
        before = self.profile()[0]
        with mock.patch.object(update.shutil, "disk_usage", return_value=mock.Mock(free=512 * update.MIB)):
            result = self.apply()
        self.assertEqual(result["reason"], "insufficient_disk")
        claude_setup.ensure_application.assert_not_called()
        self.assertEqual(self.profile()[0], before)

    def test_failed_post_activation_authentication_rolls_back_only_this_profile(self):
        before = self.profile()[0]["profiles"]["alice"]["active"]
        with mock.patch.object(ccg, "status", side_effect=RuntimeError("secret body")):
            result = self.apply()
        self.assertEqual(result["status"], "rolled_back")
        self.assertEqual(self.profile()[0]["profiles"]["alice"]["active"], before)
        self.assertEqual(self.apply()["reason"], "failed_cli_version_held")

    def test_current_application_uses_verified_new_release_for_oneclick_resume(self):
        self.assertIsNone(update.resolve_native_application(self.runtime, self.profile_state, "alice"))
        self.apply()
        result = update.resolve_native_application(self.runtime, self.profile_state, "alice")
        self.assertEqual(result["version"], "2.1.101")
        self.assertEqual(result["binary"], self.profile()[1]["binary"])

    def test_receipt_mismatch_never_falls_back_to_old_pin(self):
        self.apply()
        ccg.rollback(self.profile_state, "alice")
        with self.assertRaisesRegex(update.RuntimeUpdateError, "active_profile_changed"):
            update.resolve_native_application(self.runtime, self.profile_state, "alice")

    def test_crash_after_activation_can_finish_without_rolling_key_back(self):
        actual_write = update.write_json
        def fail_active(target, value):
            if Path(target).name == "active.json":
                raise OSError("fixture stop after activation")
            return actual_write(target, value)
        with mock.patch.object(update, "write_json", side_effect=fail_active), self.assertRaises(OSError):
            self.apply()
        active = self.profile()[0]["profiles"]["alice"]["active"]
        result = self.apply()
        self.assertEqual(result["status"], "updated")
        self.assertEqual(self.profile()[0]["profiles"]["alice"]["active"], active)

    def test_cas_preserves_key_rotated_during_download(self):
        original = self.application
        fresh = "cg_" + "C" * 48
        def rotate_then_download(*args, **kwargs):
            ccg.update_key(self.profile_state, "alice", fresh)
            return original(*args, **kwargs)
        claude_setup.ensure_application.side_effect = rotate_then_download
        result = self.apply()
        self.assertEqual(result["reason"], "profile_changed_retry_next_run")
        self.assertEqual(self.profile()[1]["key"], fresh)
        self.assertEqual(self.profile()[1]["binary"], str(self.old_cli))

    def test_uninstall_during_download_is_not_reenabled_by_background_update(self):
        original = self.application
        launcher = Path(self.profile()[0]["launcher"]["path"])
        self.assertTrue(launcher.is_file())
        def uninstall_then_download(*args, **kwargs):
            ccg.uninstall(self.profile_state, "alice")
            return original(*args, **kwargs)
        claude_setup.ensure_application.side_effect = uninstall_then_download
        result = self.apply()
        self.assertEqual(result["reason"], "profile_disabled_during_update")
        registry = ccg._registry(self.profile_state)
        self.assertFalse(registry["profiles"]["alice"]["enabled"])
        self.assertIsNone(registry["default"])
        self.assertFalse(launcher.exists())

    def test_intervening_key_rotation_after_activation_is_preserved_when_receipt_recovers(self):
        actual_write = update.write_json
        def fail_active(target, value):
            if Path(target).name == "active.json":
                raise OSError("stop after activation")
            return actual_write(target, value)
        with mock.patch.object(update, "write_json", side_effect=fail_active), self.assertRaises(OSError):
            self.apply()
        fresh = "cg_" + "D" * 48
        ccg.update_key(self.profile_state, "alice", fresh)
        result = self.apply()
        self.assertEqual(result["status"], "updated")
        self.assertTrue(result["intervening_profile_changes_preserved"])
        self.assertEqual(self.profile()[1]["key"], fresh)

    def test_cage_reports_platform_upgrade_requirement(self):
        result = update.cage_runtime_status()
        self.assertEqual(result["status"], "needs_manual_upgrade")
        self.assertFalse(result["inference_tested"])


if __name__ == "__main__":
    unittest.main()
