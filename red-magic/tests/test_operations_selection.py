"""A running browser must lose write authority when its selection changes."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

from provisioning import operations_cli
from provisioning.common import ActionRequired, write_json, write_private


class SelectionGuardTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="red-magic-selection-")
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.state = self.root / "operations"
        self.selected = {"audit_state": str(self.root / "selected-center")}
        self.document = {"schema": 1, "product": "Red Magic", "kind": "operations-selection",
                         "targets": self.selected}
        self.file = self.state / "selection.json"
        write_json(self.file, self.document)

    def snapshot(self):
        return {str(p.relative_to(self.root)): (p.lstat().st_mode, p.read_bytes())
                for p in self.root.rglob("*") if p.is_file() and not p.is_symlink()}

    def test_repeated_guard_is_read_only_and_does_not_prepare_target(self):
        before = self.snapshot()
        guard = operations_cli._selection_guard(self.state, self.selected)
        self.assertIsNone(guard())
        self.assertIsNone(guard())
        self.assertEqual(before, self.snapshot())
        self.assertEqual(list(self.state.iterdir()), [self.file])
        self.assertFalse(Path(self.selected["audit_state"]).exists())

    def test_valid_reconfiguration_invalidates_previous_browser(self):
        guard = operations_cli._selection_guard(self.state, self.selected)
        changed = {**self.document, "targets": {"audit_state": str(self.root / "new-center")}}
        write_json(self.file, changed)
        before = self.snapshot()
        with self.assertRaises(ActionRequired):
            guard()
        self.assertEqual(before, self.snapshot())
        self.assertEqual(json.loads(self.file.read_bytes()), changed)

    def test_equal_content_file_replacement_requires_reopen(self):
        guard = operations_cli._selection_guard(self.state, self.selected)
        original = self.file.read_bytes()
        old = self.file.stat().st_ino
        write_private(self.file, original)
        self.assertNotEqual(self.file.stat().st_ino, old)
        with self.assertRaises(ActionRequired):
            guard()

    def test_equal_content_parent_replacement_does_not_keep_authority(self):
        guard = operations_cli._selection_guard(self.state, self.selected)
        self.state.rename(self.root / "previous-operations")
        write_json(self.file, self.document)
        before = self.snapshot()
        with self.assertRaises(ActionRequired):
            guard()
        self.assertEqual(before, self.snapshot())

    def test_missing_or_unsafe_selection_is_not_recreated_or_repaired(self):
        for change in ("missing", "public-file", "public-directory", "symlink"):
            with self.subTest(change=change):
                write_json(self.file, self.document)
                self.state.chmod(0o700)
                guard = operations_cli._selection_guard(self.state, self.selected)
                if change == "missing":
                    self.file.unlink()
                elif change == "public-file":
                    self.file.chmod(0o644)
                elif change == "public-directory":
                    self.state.chmod(0o755)
                else:
                    other = self.root / "unrelated.json"
                    write_json(other, self.document)
                    self.file.unlink()
                    self.file.symlink_to(other)
                before = self.snapshot()
                with self.assertRaises(ActionRequired):
                    guard()
                self.assertEqual(before, self.snapshot())
                self.state.chmod(0o700)
                if self.file.is_symlink():
                    self.file.unlink()
                elif self.file.exists():
                    self.file.chmod(0o600)

    def test_replacement_during_read_is_refused(self):
        guard = operations_cli._selection_guard(self.state, self.selected)
        reader = operations_cli.read_private

        def replacing_reader(*args, **kwargs):
            raw = reader(*args, **kwargs)
            write_private(self.file, raw)
            return raw

        with mock.patch.object(operations_cli, "read_private", side_effect=replacing_reader):
            with self.assertRaises(ActionRequired):
                guard()

    def test_initial_capture_must_match_the_scope_given_to_server(self):
        before = self.snapshot()
        other = {"audit_state": str(self.root / "other-center")}
        with self.assertRaises(ActionRequired):
            operations_cli._selection_guard(self.state, other)
        self.assertEqual(before, self.snapshot())


if __name__ == "__main__":
    unittest.main()
