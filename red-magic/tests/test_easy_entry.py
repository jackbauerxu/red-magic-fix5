"""Real private shortcut files and child process, without host installation."""
import hashlib
import json
import os
from pathlib import Path
import shlex
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from provisioning import easy_entry as entry
from provisioning.common import read_private, write_json


class ShortcutTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="cgk-shortcut-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self.releases = self.root / "releases"
        self.releases.mkdir(mode=0o700)
        self.target = self.root / "bin with spaces/cgk"
        self.state = self.root / "console"
        self.role = "server" if os.geteuid() == 0 else "native-client"
        # The development runtime's interpreter owner is not a target-host
        # system UID. Use an owned forwarding fixture, keeping production's
        # interpreter ownership check intact.
        self.python = self.root / "owned python"
        self.python.write_text('#!/bin/sh\nexec ' + shlex.quote(sys.executable) + ' "$@"\n')
        self.python.chmod(0o700)
        python_patch = mock.patch.object(entry.sys, "executable", str(self.python))
        python_patch.start()
        self.addCleanup(python_patch.stop)
        self.toolkit = self.release("4.3.0", "first")

    def release(self, version, marker):
        staging = self.releases / ("staging-" + marker)
        staging.mkdir(mode=0o700)
        contents = {name: b"# fixture\n" for name in entry.REQUIRED}
        contents["easy.py"] = ("import json, os, sys\nprint(json.dumps({'args':sys.argv[1:],"
            "'cwd':os.getcwd(),'marker':" + repr(marker) + "}))\n").encode()
        for name, data in contents.items():
            file = staging / name
            file.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            file.write_bytes(data)
            file.chmod(0o600)
        manifest = "".join(hashlib.sha256(data).hexdigest() + "  " + name + "\n"
                           for name, data in sorted(contents.items()))
        digest = hashlib.sha256(manifest.encode()).hexdigest()[:16]
        (staging / "SHA256SUMS").write_text(manifest)
        (staging / "SHA256SUMS").chmod(0o600)
        target = self.releases / (version + "-" + digest)
        staging.rename(target)
        return target

    def install(self, toolkit=None, **changes):
        values = dict(role=self.role, destination=self.target, state_dir=self.state)
        values.update(changes)
        return entry.ensure_shortcut(toolkit or self.toolkit, **values)

    def test_owned_wrapper_uses_persistent_source_and_preserves_arguments_and_cwd(self):
        result = self.install()
        self.assertEqual(result["status"], "ready", result)
        self.assertEqual(shlex.split(result["command"]), [str(self.target)])
        self.assertEqual(stat.S_IMODE(self.target.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((self.state / entry.RECEIPT).stat().st_mode), 0o600)
        args = ["--state-dir", "/private/中文 and quote ' path", "$(false)", ""]
        run = subprocess.run([str(self.target), *args], cwd=self.root, capture_output=True, text=True, timeout=10)
        self.assertEqual(run.returncode, 0, run.stderr)
        observed = json.loads(run.stdout)
        self.assertEqual(observed["args"], args)
        self.assertEqual(observed["cwd"], str(self.root))
        self.assertEqual(observed["marker"], "first")

    def test_command_name_only_when_path_resolves_this_exact_entry(self):
        with mock.patch.object(entry.shutil, "which", return_value=str(self.target)):
            self.assertEqual(self.install()["command"], "cgk")
        for found in (None, "./cgk", "/different/cgk"):
            with self.subTest(found=found), mock.patch.object(entry.shutil, "which", return_value=found):
                self.assertEqual(shlex.split(self.install()["command"]), [str(self.target)])

    def test_unknown_command_is_never_overwritten_or_adopted(self):
        self.target.parent.mkdir(mode=0o700)
        self.target.write_bytes(b"#!/bin/sh\n# someone's existing tool\n")
        self.target.chmod(0o700)
        before = self.target.read_bytes()
        result = self.install()
        self.assertEqual(result["status"], "action_required")
        self.assertEqual(self.target.read_bytes(), before)
        self.assertFalse((self.state / entry.RECEIPT).exists())

    def test_new_release_updates_only_owned_entry_and_preserves_identity(self):
        self.install()
        before = json.loads(read_private(self.state / entry.RECEIPT))
        newer = self.release("4.3.1", "second")
        result = self.install(newer)
        self.assertEqual(result["status"], "ready", result)
        after = json.loads(read_private(self.state / entry.RECEIPT))
        self.assertEqual(before["identity"], after["identity"])
        self.assertEqual(after["active"]["toolkit_directory"], str(newer))
        self.assertIsNone(after["pending"])
        run = subprocess.run([str(self.target)], capture_output=True, text=True, timeout=10)
        self.assertEqual(json.loads(run.stdout)["marker"], "second")

    def test_repeat_setup_is_idempotent(self):
        self.install()
        before = (self.target.read_bytes(), (self.state / entry.RECEIPT).read_bytes())
        with mock.patch.object(entry, "_write_wrapper") as write:
            self.assertEqual(self.install()["status"], "ready")
        write.assert_not_called()
        self.assertEqual(before, (self.target.read_bytes(), (self.state / entry.RECEIPT).read_bytes()))

    def test_modified_command_is_not_overwritten(self):
        self.install()
        self.target.write_bytes(b"#!/bin/sh\n# modified\n")
        before = (self.state / entry.RECEIPT).read_bytes()
        self.assertEqual(self.install()["status"], "action_required")
        self.assertEqual(self.target.read_bytes(), b"#!/bin/sh\n# modified\n")
        self.assertEqual((self.state / entry.RECEIPT).read_bytes(), before)

    def test_linked_wrapper_or_release_file_is_refused(self):
        self.target.parent.mkdir(mode=0o700)
        other = self.root / "other"
        other.write_bytes(b"do not change")
        other.chmod(0o700)
        self.target.symlink_to(other)
        self.assertEqual(self.install()["status"], "action_required")
        self.target.unlink()
        os.link(other, self.target)
        self.assertEqual(self.install()["status"], "action_required")
        self.assertEqual(other.read_bytes(), b"do not change")
        self.target.unlink()
        os.link(self.toolkit / "easy.py", self.root / "shared-easy.py")
        self.assertEqual(self.install()["status"], "action_required")
        self.assertFalse(self.target.exists())

    def test_tampered_source_or_unpersisted_directory_is_refused(self):
        before = (self.toolkit / "easy.py").read_bytes()
        (self.toolkit / "easy.py").write_bytes(before + b"# changed\n")
        self.assertEqual(self.install()["status"], "action_required")
        (self.toolkit / "easy.py").write_bytes(before)
        renamed = self.releases / "temporary-unpacked-source"
        self.toolkit.rename(renamed)
        self.assertEqual(self.install(renamed)["status"], "action_required")
        self.assertFalse(self.target.exists())

    def test_unsafe_directory_and_shared_wrapper_permissions_are_refused(self):
        self.target.parent.mkdir(mode=0o777)
        self.target.parent.chmod(0o777)
        self.assertEqual(self.install()["status"], "action_required")
        self.target.parent.chmod(0o700)
        self.install()
        self.target.chmod(0o755)
        self.assertEqual(self.install()["status"], "action_required")

    def test_receipt_failure_restores_previous_owned_command(self):
        self.install()
        original = self.target.read_bytes()
        previous_receipt = (self.state / entry.RECEIPT).read_bytes()
        newer = self.release("4.3.1", "second")
        real_write = entry.write_json
        calls = 0
        def fail_commit(destination, value):
            nonlocal calls
            calls += 1
            if calls == 2:
                raise OSError("PRIVATE_SECRET_MUST_NOT_LEAK")
            return real_write(destination, value)
        with mock.patch.object(entry, "write_json", side_effect=fail_commit):
            result = self.install(newer)
        self.assertEqual(result["status"], "action_required")
        self.assertNotIn("PRIVATE_SECRET", json.dumps(result))
        self.assertEqual(self.target.read_bytes(), original)
        self.assertEqual((self.state / entry.RECEIPT).read_bytes(), previous_receipt)
        self.assertEqual(self.install(newer)["status"], "ready")

    def test_interrupted_pending_wrapper_can_be_reconciled(self):
        self.install()
        receipt = json.loads(read_private(self.state / entry.RECEIPT))
        newer = self.release("4.3.1", "second")
        digest = newer.name.rsplit("-", 1)[1]
        candidate = {"toolkit_directory": str(newer), "python": receipt["active"]["python"], "manifest_id": digest}
        raw = entry._wrapper(receipt["identity"], candidate)
        candidate["sha256"] = hashlib.sha256(raw).hexdigest()
        write_json(self.state / entry.RECEIPT, {**receipt, "pending": candidate})
        self.target.write_bytes(raw)
        self.assertEqual(self.install(newer)["status"], "ready")
        repaired = json.loads(read_private(self.state / entry.RECEIPT))
        self.assertEqual(repaired["active"], candidate)
        self.assertIsNone(repaired["pending"])

    def test_ownership_receipt_cannot_be_rebound_to_different_destination(self):
        self.install()
        alternate = self.root / "different/cgk"
        result = self.install(destination=alternate)
        self.assertEqual(result["status"], "action_required")
        self.assertFalse(alternate.exists())

    def test_unowned_console_state_is_preserved(self):
        self.state.mkdir(mode=0o700)
        marker = self.state / "unrelated.txt"
        marker.write_text("keep")
        result = self.install()
        self.assertEqual(result["status"], "action_required")
        self.assertEqual(marker.read_text(), "keep")
        self.assertFalse(self.target.exists())

    def test_writable_python_is_not_installed_as_long_lived_launcher(self):
        self.python.chmod(0o777)
        result = self.install()
        self.assertEqual(result["status"], "action_required")
        self.assertEqual(result["reason"], "unsafe_python_executable")
        self.assertFalse(self.target.exists())

    def test_failed_new_wrapper_does_not_leave_false_ready_receipt(self):
        with mock.patch.object(entry, "_write_wrapper", side_effect=OSError("secret")):
            result = self.install()
        self.assertEqual(result["status"], "action_required")
        receipt = json.loads(read_private(self.state / entry.RECEIPT))
        self.assertIsNone(receipt["active"])
        self.assertIsNotNone(receipt["pending"])
        self.assertFalse(self.target.exists())
        self.assertEqual(self.install()["status"], "ready")


class BrandShortcutTests(unittest.TestCase):
    release = ShortcutTests.release

    def setUp(self):
        ShortcutTests.setUp(self)
        self.target = self.root / "bin ' $(touch unexpected)/cgk"
        self.alias = self.target.with_name("red-magic")
        self.alias_state = self.root / "console-brand"
        real_install = entry._install

        def isolated_defaults(toolkit, *, role, destination, state_dir):
            return real_install(toolkit, role=role,
                                destination=self.target if destination is None else destination,
                                state_dir=self.state if state_dir is None else state_dir)

        patch = mock.patch.object(entry, "_install", side_effect=isolated_defaults)
        patch.start()
        self.addCleanup(patch.stop)
        locations = mock.patch.object(entry, "_brand_paths", return_value=(self.alias, self.alias_state, self.state))
        locations.start()
        self.addCleanup(locations.stop)

    def install(self, toolkit=None, **changes):
        return entry.ensure_shortcut(toolkit or self.toolkit, role=self.role, **changes)

    def run_entry(self, target=None, args=()):
        completed = subprocess.run([str(target or self.alias), *args], cwd=self.root,
                                   capture_output=True, text=True, timeout=10)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        return json.loads(completed.stdout)

    def test_default_brand_entry_is_private_and_preserves_real_shell_arguments(self):
        result = self.install()
        self.assertEqual(result["status"], "ready", result)
        self.assertEqual(result["path"], str(self.alias))
        self.assertEqual(result["legacy_path"], str(self.target))
        self.assertEqual(shlex.split(result["command"]), [str(self.alias)])
        self.assertEqual(stat.S_IMODE(self.alias.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE(self.alias_state.stat().st_mode), 0o700)
        self.assertEqual(stat.S_IMODE((self.alias_state / entry.RECEIPT).stat().st_mode), 0o600)
        raw = self.alias.read_bytes()
        self.assertIn(b"# Red Magic console ", raw)
        self.assertNotIn(str(self.toolkit).encode(), raw)
        args = ["--state-dir", "/private/中文 and quote ' path", "$(touch argument-injection)", ""]
        observed = self.run_entry(args=args)
        self.assertEqual(observed["args"], args)
        self.assertEqual(observed["cwd"], str(self.root))
        self.assertEqual(observed["marker"], "first")
        self.assertFalse((self.root / "unexpected").exists())
        self.assertFalse((self.root / "argument-injection").exists())
        self.assertEqual(self.run_entry(self.target)["marker"], "first")

    def test_brand_entry_follows_legacy_switch_and_rollback_without_rewriting_alias(self):
        self.assertEqual(self.install()["status"], "ready")
        before = self.alias.read_bytes(), (self.alias_state / entry.RECEIPT).read_bytes()
        newer = self.release("4.3.1", "second")
        for toolkit, marker in ((newer, "second"), (self.toolkit, "first")):
            result = self.install(toolkit, destination=self.target, state_dir=self.state)
            self.assertEqual(result["status"], "ready", result)
            self.assertEqual(result["path"], str(self.target))
            self.assertEqual(self.run_entry()["marker"], marker)
            self.assertEqual(before, (self.alias.read_bytes(), (self.alias_state / entry.RECEIPT).read_bytes()))

    def test_repeat_default_install_keeps_both_entries_and_receipts_unchanged(self):
        self.assertEqual(self.install()["status"], "ready")
        files = [self.target, self.alias, self.state / entry.RECEIPT, self.alias_state / entry.RECEIPT]
        before = [file.read_bytes() for file in files]
        with mock.patch.object(entry, "_write_wrapper") as write:
            self.assertEqual(self.install()["status"], "ready")
        write.assert_not_called()
        self.assertEqual([file.read_bytes() for file in files], before)

    def test_unknown_brand_command_is_preserved_and_legacy_remains_usable(self):
        self.alias.parent.mkdir(mode=0o700)
        self.alias.write_bytes(b"#!/bin/sh\n# unrelated personal command\n")
        self.alias.chmod(0o700)
        before = self.alias.read_bytes()
        result = self.install()
        self.assertEqual(result["status"], "action_required")
        self.assertEqual(result["reason"], "existing_brand_command_not_owned")
        self.assertEqual(self.alias.read_bytes(), before)
        self.assertFalse((self.alias_state / entry.RECEIPT).exists())
        self.assertEqual(self.run_entry(self.target)["marker"], "first")

    def test_modified_owned_alias_is_not_overwritten(self):
        self.install()
        before = (self.alias_state / entry.RECEIPT).read_bytes()
        changed = b"#!/bin/sh\n# changed outside the installer\n"
        self.alias.write_bytes(changed)
        result = self.install()
        self.assertEqual(result["status"], "action_required")
        self.assertEqual(result["reason"], "existing_brand_command_changed")
        self.assertEqual(self.alias.read_bytes(), changed)
        self.assertEqual((self.alias_state / entry.RECEIPT).read_bytes(), before)
        self.assertEqual(self.run_entry(self.target)["marker"], "first")

    def test_brand_receipt_digest_target_and_identity_cannot_be_rebound(self):
        self.install()
        file = self.alias_state / entry.RECEIPT
        original = json.loads(read_private(file))
        wrapper = self.alias.read_bytes()
        changes = ({"target": str(self.root / "another/cgk")}, {"target_identity": "a" * 32},
                   {"active": {"sha256": "0" * 64}})
        for change in changes:
            with self.subTest(change=change):
                modified = {**original, **change}
                write_json(file, modified)
                result = self.install()
                self.assertEqual(result["status"], "action_required")
                self.assertEqual(result["reason"], "invalid_brand_shortcut_receipt")
                self.assertEqual(self.alias.read_bytes(), wrapper)
                self.assertEqual(json.loads(read_private(file)), modified)
        write_json(file, original)
        self.assertEqual(self.install()["status"], "ready")

    def test_alias_links_and_shared_permissions_are_refused_without_touching_other_files(self):
        self.install()
        wrapper = self.alias.read_bytes()
        other = self.root / "unrelated-command"
        other.write_bytes(b"keep private bytes")
        other.chmod(0o700)
        for mode in ("symlink", "hardlink", "permissions"):
            with self.subTest(mode=mode):
                self.alias.unlink()
                if mode == "symlink":
                    self.alias.symlink_to(other)
                elif mode == "hardlink":
                    os.link(other, self.alias)
                else:
                    self.alias.write_bytes(wrapper)
                    self.alias.chmod(0o755)
                result = self.install()
                self.assertEqual(result["status"], "action_required")
                self.assertEqual(other.read_bytes(), b"keep private bytes")
                self.assertEqual(self.run_entry(self.target)["marker"], "first")

    def test_pending_alias_recovers_before_or_after_wrapper_write(self):
        self.install()
        file = self.alias_state / entry.RECEIPT
        complete = json.loads(read_private(file))
        pending = {**complete, "active": None, "pending": complete["active"]}
        for wrapper_present in (True, False):
            with self.subTest(wrapper_present=wrapper_present):
                write_json(file, pending)
                if not wrapper_present:
                    self.alias.unlink()
                self.assertEqual(self.install()["status"], "ready")
                repaired = json.loads(read_private(file))
                self.assertEqual(repaired["identity"], complete["identity"])
                self.assertEqual(repaired["active"], complete["active"])
                self.assertIsNone(repaired["pending"])
                self.assertEqual(self.run_entry()["marker"], "first")

    def _failed_brand_commit(self, *, after_commit):
        real_write = entry.write_json
        failed = False

        def fail_once(destination, value):
            nonlocal failed
            if Path(destination) == self.alias_state / entry.RECEIPT and value["active"] is not None and not failed:
                failed = True
                if after_commit:
                    real_write(destination, value)
                raise OSError("PRIVATE_ALIAS_SECRET")
            return real_write(destination, value)

        with mock.patch.object(entry, "write_json", side_effect=fail_once):
            result = self.install()
        self.assertTrue(failed)
        self.assertEqual(result["status"], "action_required")
        self.assertNotIn("PRIVATE_ALIAS_SECRET", json.dumps(result))
        self.assertFalse(self.alias.exists())
        saved = json.loads(read_private(self.alias_state / entry.RECEIPT))
        self.assertIsNone(saved["active"])
        self.assertIsNotNone(saved["pending"])
        self.assertEqual(self.run_entry(self.target)["marker"], "first")
        self.assertEqual(self.install()["status"], "ready")
        self.assertEqual(self.run_entry()["marker"], "first")

    def test_failed_brand_receipt_commit_keeps_legacy_and_pending_recovery(self):
        self._failed_brand_commit(after_commit=False)

    def test_brand_commit_then_sync_failure_is_recoverable(self):
        self._failed_brand_commit(after_commit=True)

    def test_unowned_brand_state_is_preserved(self):
        self.alias_state.mkdir(mode=0o700)
        marker = self.alias_state / "personal-note"
        marker.write_text("keep")
        result = self.install()
        self.assertEqual(result["status"], "action_required")
        self.assertEqual(result["reason"], "unowned_brand_shortcut_state")
        self.assertEqual(marker.read_text(), "keep")
        self.assertFalse(self.alias.exists())
        self.assertEqual(self.run_entry(self.target)["marker"], "first")

    def test_either_explicit_override_retains_legacy_api_without_brand_install(self):
        for values in ({"destination": self.target}, {"state_dir": self.state},
                       {"destination": self.target, "state_dir": self.state}):
            with self.subTest(values=values), mock.patch.object(entry, "_install_brand") as brand:
                result = self.install(**values)
                self.assertEqual(result["status"], "ready")
                self.assertEqual(result["path"], str(self.target))
                brand.assert_not_called()
                self.assertFalse(self.alias.exists())

    def test_primary_changed_before_alias_registration_is_not_adopted(self):
        changed = b"#!/bin/sh\n# changed primary\n"

        def locations(scope):
            self.target.write_bytes(changed)
            return self.alias, self.alias_state, self.state

        with mock.patch.object(entry, "_brand_paths", side_effect=locations):
            result = self.install()
        self.assertEqual(result["status"], "action_required")
        self.assertEqual(result["reason"], "primary_shortcut_changed")
        self.assertFalse(self.alias.exists())
        self.assertEqual(self.target.read_bytes(), changed)


if __name__ == "__main__":
    unittest.main()
