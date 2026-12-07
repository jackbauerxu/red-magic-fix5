"""Private selector transactions with explicit signature/sandbox test doubles.

These tests exercise real records, locks and CAS recovery. The verification
doubles do not constitute official download or kernel isolation acceptance.
"""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from integrations import cc_desk
from provisioning import desk_engine_upgrade as upgrade, runtime_repair, managed_services
from provisioning.common import SetupError, private_dir, read_private, write_json, write_private


class Interrupted(BaseException):
    pass


class DeskEngineTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        self.state = private_dir(Path(temporary.name) / "desk")
        self.instance = private_dir(self.state / "instance")
        self.old_binary = self.state / "claude-engine/versions/2.1.321-linux-x64-aaaaaaaaaaaaaaaa/claude"
        self.value = {"schema": 1, "format": cc_desk.FORMAT, "version": "4.24.0", "commit": cc_desk.COMMIT,
            "customer_id": "alice", "binding_id": "binding", "port": 17877, "public_host": "",
            "claude_path": str(self.old_binary), "build_complete": True, "source_hashes": {"example.ts": "1" * 64}}
        write_json(self.instance / "instance.json", self.value)
        write_private(self.old_binary, "old authenticated fixture")
        self.original = read_private(self.instance / "instance.json")
        self.protected = {}
        for name in ("secrets/anthropic.key", "secrets/audit.json", "data/history.db", "claude-config/history.jsonl", "outbox/pending.json"):
            write_private(self.instance / name, "preserve " + name)
            self.protected[name] = read_private(self.instance / name)
        for patch in (mock.patch.object(upgrade, "_contract", return_value="c" * 64),
                      mock.patch.object(upgrade, "_application", side_effect=self.application),
                      mock.patch.object(managed_services, "status", return_value={"status": "not_installed"}),
                      mock.patch.object(upgrade.claude_setup, "_small", return_value=b"2.1.330\n"),
                      mock.patch.object(upgrade.shutil, "disk_usage", return_value=mock.Mock(free=4 * 1024**3))):
            patch.start(); self.addCleanup(patch.stop)
        patch = mock.patch.object(upgrade.claude_setup, "ensure_application", side_effect=self.prepare)
        self.installer = patch.start(); self.addCleanup(patch.stop)
        patch = mock.patch.object(upgrade.upstream_compatibility, "probe_native", return_value={"version": "2.1.330"})
        self.probe = patch.start(); self.addCleanup(patch.stop)

    def application(self, state, value):
        binary = Path(value["claude_path"])
        if binary == self.old_binary:
            return {"version": "2.1.321", "binary": str(binary), "artifact_sha256": "a" * 64,
                    "application_dir": str(state / "claude-engine"), "platform": "linux-x64"}
        if not binary.is_relative_to(upgrade._folder(state) / "applications"):
            return None
        parts = binary.relative_to(upgrade._folder(state) / "applications").parts
        self.assertTrue(binary.is_file())
        return {"version": parts[0], "binary": str(binary), "artifact_sha256": "b" * 64,
                "application_dir": str(upgrade._folder(state) / "applications" / parts[0]), "platform": "linux-x64"}

    def prepare(self, directory, *, version, install_missing, isolated_probe):
        self.assertTrue(install_missing)
        self.assertIs(isolated_probe, upgrade.upstream_compatibility.probe_native)
        binary = Path(directory) / "versions" / (version + "-linux-x64-bbbbbbbbbbbbbbbb") / "claude"
        write_private(binary, "new authenticated fixture")
        return {"status": "application_ready", "binary": str(binary), "version": version,
                "managed_installation": True, "manifest_signature_verified": True,
                "signature_method": "gpg_manifest", "artifact_sha256": "b" * 64}

    def preserved(self):
        for name, raw in self.protected.items():
            self.assertEqual(read_private(self.instance / name), raw, name)
        self.assertEqual(read_private(self.old_binary), b"old authenticated fixture")

    def test_check_fixes_stable_version_without_running_or_mutating_selector(self):
        result = upgrade.run(self.state, apply=False)
        self.assertEqual(result["status"], "available")
        self.assertEqual(result["candidate"], "2.1.330")
        self.assertEqual(read_private(self.instance / "instance.json"), self.original)
        self.assertFalse(upgrade._folder(self.state).exists())
        self.installer.assert_not_called(); self.probe.assert_not_called()

    def test_unchanged_signature_check_does_not_claim_actual_runtime_probe(self):
        with mock.patch.object(upgrade.claude_setup, "_small", return_value=b"2.1.321"):
            result = upgrade.run(self.state, apply=False)
        self.assertEqual(result['status'], 'unchanged')
        self.assertTrue(result['artifact_authenticated'])
        self.assertFalse(result['runtime_validation_passed'])
        self.assertFalse(result['isolated_probe_performed'])
        self.probe.assert_not_called(); self.installer.assert_not_called()

    def test_real_selector_switch_retains_history_and_never_replays_messages(self):
        result = upgrade.run(self.state)
        self.assertEqual(result["status"], "updated")
        self.assertTrue(result["publisher_signature_verified"])
        self.assertTrue(result["isolation_verified"])
        self.assertFalse(result["requests_replayed"])
        self.assertFalse(result["inference_tested"])
        current = json.loads(read_private(self.instance / "instance.json"))
        self.assertIn("/applications/2.1.330/versions/", current["claude_path"])
        self.assertEqual({k:v for k,v in current.items() if k != "claude_path"}, {k:v for k,v in self.value.items() if k != "claude_path"})
        record = upgrade._record(self.state)
        self.assertEqual(record["phase"], "complete")
        self.assertEqual(read_private(upgrade._places(self.state, record)["old"]), self.original)
        self.assertEqual(self.probe.call_count, 2)
        self.preserved()

    def test_failed_post_switch_health_restores_selector_and_holds_candidate(self):
        self.probe.side_effect = [None, SetupError("failure")]
        result = upgrade.run(self.state)
        self.assertEqual(result["status"], "rolled_back")
        self.assertEqual(read_private(self.instance / "instance.json"), self.original)
        self.assertEqual(upgrade.run(self.state)["reason"], "failed_cli_version_held")
        self.preserved()

    def test_interruption_after_selector_write_recovers_fixed_candidate(self):
        original = upgrade.write_private
        def write(file, raw):
            original(file, raw)
            if file == self.instance / "instance.json":
                raise Interrupted()
        with mock.patch.object(upgrade, "write_private", side_effect=write), self.assertRaises(Interrupted):
            upgrade.run(self.state)
        self.assertEqual(upgrade._record(self.state)["phase"], "prepared")
        with self.assertRaisesRegex(upgrade.EngineUpgradeError, "desk_engine_recovery_required"):
            upgrade.assert_start_allowed(self.state)
        with mock.patch.object(upgrade.claude_setup, "_small", side_effect=AssertionError("must not float during recovery")):
            self.assertEqual(upgrade.run(self.state)["status"], "updated")
        self.assertTrue(upgrade.assert_start_allowed(self.state)); self.preserved()

    def test_interface_upgrade_cannot_interleave_with_pending_engine_selector(self):
        original = upgrade.write_private
        def write(file, raw):
            original(file, raw)
            if file == self.instance / 'instance.json':
                raise Interrupted()
        with mock.patch.object(upgrade, 'write_private', side_effect=write), self.assertRaises(Interrupted):
            upgrade.run(self.state)
        current = read_private(self.instance / 'instance.json')
        source = upgrade.desk_source_upgrade
        with mock.patch.object(source, '_verify_source'), mock.patch.object(source, '_build_candidate') as builder, \
                self.assertRaises(source.DeskSourceUpgradeError):
            source.upgrade(self.state, no_prompt=True)
        builder.assert_not_called()
        self.assertEqual(read_private(self.instance / 'instance.json'), current)

    def test_unknown_version_unsigned_candidate_or_isolation_failure_never_switches(self):
        with mock.patch.object(upgrade.claude_setup, "_small", return_value=b"3.0.0"), self.assertRaises(SetupError):
            upgrade.run(self.state)
        self.installer.assert_not_called()
        self.installer.side_effect = lambda *a, **k: {"status": "application_ready", "managed_installation": True,
            "version": "2.1.330", "manifest_signature_verified": False, "signature_method": "https_manifest", "artifact_sha256": "b" * 64}
        with self.assertRaisesRegex(upgrade.EngineUpgradeError, "desk_engine_signed_isolated_candidate_required"):
            upgrade.run(self.state)
        self.assertEqual(read_private(self.instance / "instance.json"), self.original)
        self.probe.assert_not_called(); self.preserved()

    def test_intervening_configuration_is_not_overwritten_by_rollback(self):
        def probe(*a, **k):
            if json.loads(read_private(self.instance / "instance.json"))["claude_path"] != str(self.old_binary):
                current = json.loads(read_private(self.instance / "instance.json"))
                write_json(self.instance / "instance.json", {**current, "public_host": "admin-changed.invalid"})
                raise SetupError("failed post health")
        self.probe.side_effect = probe
        with self.assertRaisesRegex(upgrade.EngineUpgradeError, "desk_engine_instance_changed"):
            upgrade.run(self.state)
        self.assertEqual(json.loads(read_private(self.instance / "instance.json"))["public_host"], "admin-changed.invalid")
        self.preserved()

    def test_external_cli_is_not_adopted_or_replaced(self):
        write_json(self.instance / "instance.json", {**self.value, "claude_path": "/external/claude"})
        self.assertEqual(upgrade.run(self.state)["status"], "external_managed")
        self.installer.assert_not_called(); self.probe.assert_not_called()

    def test_running_service_is_not_stopped_for_update(self):
        with mock.patch.object(runtime_repair, "_stopped", side_effect=runtime_repair.RuntimeRepairError("service_running")), self.assertRaises(SetupError):
            upgrade.run(self.state)
        self.installer.assert_not_called(); self.probe.assert_not_called()
        self.assertEqual(read_private(self.instance / "instance.json"), self.original)


if __name__ == "__main__":
    unittest.main()
