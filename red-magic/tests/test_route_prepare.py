"""One-time release selection and independent export-integrity verification."""
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from provisioning import route_prepare, common
import test_agent_route_integration as fixtures


class RoutePrepareTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name) / "network"
        self.release = fixtures.Release()
        self.sync = route_prepare.agent_route.sync
        self.export = route_prepare.agent_route.export
        self.sync_patch = mock.patch.object(route_prepare.agent_route, "sync", side_effect=lambda directory, sha, **kw:
            self.sync(directory, sha, fetch=self.release.fetch, now=fixtures.NOW, **kw))
        self.export_patch = mock.patch.object(route_prepare.agent_route, "export", side_effect=lambda *args, **kw:
            self.export(*args, now=fixtures.NOW, **kw))
        self.sync_patch.start()
        self.export_patch.start()
        self.addCleanup(self.sync_patch.stop)
        self.addCleanup(self.export_patch.stop)

    def prepare(self, **kw):
        return route_prepare.prepare(self.root, **kw)

    def test_latest_is_resolved_once_and_never_changes_on_retry(self):
        with mock.patch.object(route_prepare, "latest_release", return_value=self.release.sha) as latest:
            first = self.prepare()
            second = self.prepare()
        latest.assert_called_once()
        self.assertEqual(first, second)
        self.assertFalse(first["client_applied"])
        self.assertFalse(first["cage_applied"])

    def test_explicit_revision_cannot_replace_saved_pin(self):
        self.prepare(release_sha=self.release.sha)
        with self.assertRaises(common.SetupError):
            self.prepare(release_sha="b" * 40)

    def test_failed_sync_still_pins_first_selected_release(self):
        with mock.patch.object(route_prepare, "latest_release", return_value=self.release.sha) as latest, \
             mock.patch.object(route_prepare.agent_route, "sync", side_effect=RuntimeError("offline")):
            with self.assertRaises(RuntimeError):
                self.prepare()
        latest.assert_called_once()
        with mock.patch.object(route_prepare, "latest_release") as latest:
            self.prepare()
        latest.assert_not_called()

    def test_empty_manifest_cannot_hide_corrupted_rule(self):
        result = self.prepare(release_sha=self.release.sha)
        export = Path(result["output"])
        metadata = common.json_object(common.read_private(export / "export.json"))
        metadata["files"] = {}
        common.write_json(export / "export.json", metadata)
        (export / "mihomo/reject.yaml").write_text("tampered")
        with self.assertRaises(common.SetupError):
            self.prepare(release_sha=self.release.sha)
        self.assertEqual((export / "mihomo/reject.yaml").read_text(), "tampered")

    def test_self_consistent_rehashed_tampering_is_rejected(self):
        result = self.prepare(release_sha=self.release.sha)
        export = Path(result["output"])
        altered = b"payload:\n  - changed.example\n"
        (export / "mihomo/reject.yaml").write_bytes(altered)
        metadata = common.json_object(common.read_private(export / "export.json"))
        metadata["files"]["mihomo/reject.yaml"] = hashlib.sha256(altered).hexdigest()
        common.write_json(export / "export.json", metadata)
        with self.assertRaises(common.SetupError):
            self.prepare(release_sha=self.release.sha)

    def test_added_file_or_symlink_is_not_adopted(self):
        result = self.prepare(release_sha=self.release.sha)
        export = Path(result["output"])
        (export / "unexpected").write_text("extra")
        with self.assertRaises(common.SetupError):
            self.prepare(release_sha=self.release.sha)
        (export / "unexpected").unlink()
        (export / "alias").symlink_to(export / "LICENSE")
        with self.assertRaises(common.SetupError):
            self.prepare(release_sha=self.release.sha)

    def test_failed_validation_cleans_verification_staging(self):
        result = self.prepare(release_sha=self.release.sha)
        export = Path(result["output"])
        (export / "mihomo.fragment.yaml").unlink()
        with self.assertRaises(common.SetupError):
            self.prepare(release_sha=self.release.sha)
        self.assertEqual(list(export.parent.glob(".verify-*")), [])

    def test_untrusted_proxy_group_is_rejected_before_download(self):
        with mock.patch.object(route_prepare.agent_route, "sync") as sync:
            with self.assertRaises(route_prepare.agent_route.AgentRouteError):
                route_prepare.prepare(self.root, "PROXY\nMATCH,DIRECT", release_sha=self.release.sha)
        sync.assert_not_called()


if __name__ == "__main__":
    unittest.main()
