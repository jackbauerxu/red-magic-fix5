"""New source generations must not silently migrate existing update choices."""
from __future__ import annotations

from pathlib import Path
import tempfile
import unittest
from unittest import mock

import updates
from provisioning import update_schedule, update_sources
from provisioning.common import write_json


class CleanupPolicyCompatibilityTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.state = self.root / "updates"
        self.toolkit = self.root / "toolkit"
        self.toolkit.mkdir(mode=0o700)
        (self.toolkit / "updates.py").write_text("# inert update registration fixture\n")
        self.target = {"profile_name": "alice", "profile_state": str(self.root / "profiles")}
        schedule = mock.patch.object(update_schedule, "install", return_value={
            "status": "enabled", "scheduler_active": True})
        self.schedule = schedule.start()
        self.addCleanup(schedule.stop)

    def configure(self):
        return updates.configure(self.state, role="native-client", identity="alice",
                                 target=self.target, toolkit_directory=self.toolkit, network=False)

    def legacy_policy(self):
        self.configure()
        policy = updates.load_policy(self.state)
        policy["components"] = list(update_sources.LEGACY_COMPONENTS)
        policy["kit_version"] = "4.7.0"
        write_json(self.state / "policy.json", policy)
        return policy

    def test_new_policy_includes_cleanup_among_all_integrated_sources(self):
        result = self.configure()
        self.assertEqual(result["source_repositories"], list(update_sources.ALL_COMPONENTS))
        self.assertIn("claude_cleanup", result["source_repositories"])
        self.assertEqual(updates.load_policy(self.state)["components"], result["source_repositories"])

    def test_channels_preserves_the_previously_saved_five_source_policy(self):
        self.configure()
        policy = updates.load_policy(self.state)
        policy["components"] = list(update_sources.PRE_CHANNEL_COMPONENTS)
        policy["kit_version"] = "4.8.0"
        write_json(self.state / "policy.json", policy)
        original = (self.state / "policy.json").read_bytes()
        with mock.patch.object(update_sources, "sync_sources", return_value={
                "status": "synced", "runtime_applied": False, "results": []}) as sync:
            report = updates.run_updates(self.state, action="sync")
        self.assertEqual(report["status"], "completed")
        sync.assert_called_once_with(self.state / "sources", list(update_sources.PRE_CHANNEL_COMPONENTS))
        self.assertEqual((self.state / "policy.json").read_bytes(), original)
        self.configure()
        self.assertEqual(updates.load_policy(self.state)["components"], list(update_sources.PRE_CHANNEL_COMPONENTS))
        self.assertIn("claude_channels", update_sources.DEFAULT_COMPONENTS)
        self.assertEqual(update_sources.DEFAULT_COMPONENTS[-1], "cc_desk")
        self.assertEqual(update_sources.CATALOG["claude_channels"]["repository"], "anthropics/claude-plugins-official")

    def test_legacy_policy_load_sync_and_reregistration_preserve_the_four_source_scope(self):
        original = self.legacy_policy()
        before = (self.state / "policy.json").read_bytes()
        self.assertEqual(updates.load_policy(self.state), original)
        with mock.patch.object(update_sources, "sync_sources", return_value={
                "status": "synced", "runtime_applied": False, "results": []}) as sync:
            report = updates.run_updates(self.state, action="sync")
        self.assertEqual(report["status"], "completed")
        sync.assert_called_once_with(self.state / "sources", list(update_sources.LEGACY_COMPONENTS))
        self.assertEqual((self.state / "policy.json").read_bytes(), before)
        self.configure()
        self.assertEqual(updates.load_policy(self.state)["components"], original["components"])
        updates.reconfigure(self.state, mode="check", hour=6, minute=15)
        policy = updates.load_policy(self.state)
        self.assertEqual(policy["components"], original["components"])
        self.assertEqual((policy["mode"], policy["hour"], policy["minute"]), ("check", 6, 15))


if __name__ == "__main__":
    unittest.main()
