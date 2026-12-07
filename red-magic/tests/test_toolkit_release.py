"""Real OpenPGP checks, bounded archives and isolated update transactions."""
import contextlib
import copy
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from unittest import mock

import oneclick
import updates
from provisioning import easy_entry, easy_state, toolkit_release as release, update_schedule
from provisioning.common import Journal, SetupError, read_private, write_json, write_private
from test_claude_setup import PUBLIC_KEY, SIGNED_MANIFEST, MANIFEST_SIGNATURE
from provisioning.claude_setup import SIGNING_FINGERPRINT

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("cgk_test_publisher", ROOT / "packaging/release_sign.py")
publisher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(publisher)


@unittest.skipUnless(shutil.which("gpg"), "GnuPG is required for signed release tests")
class SignedReleaseTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.gpg = shutil.which("gpg")
        cls.pin, cls.public, cls.other_pin = SIGNING_FINGERPRINT, PUBLIC_KEY, "0" * 40

    @staticmethod
    def fixture_signature(key, fingerprint, manifest, signature):
        # Transaction fixtures are deliberately NOT cryptographic signatures.
        # Real offline GPG verification is exercised separately below because
        # this CI runtime rejects gpg-agent's Unix-domain socket creation.
        expected = ("TEST-ONLY-SIGNATURE " + fingerprint + " " + release._sha(manifest)).encode()
        if signature != expected:
            raise release.ReleaseError("signature_invalid")

    def setUp(self):
        original_umask = os.umask(0o077)
        os.umask(original_umask)
        self.addCleanup(os.umask, original_umask)
        self.temp = tempfile.TemporaryDirectory(prefix="cgk-signed-test-")
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.addCleanup(mock.patch.stopall)
        mock.patch.object(release, "_gpg", return_value=self.gpg).start()
        mock.patch.object(release, "verify_signature", side_effect=self.fixture_signature).start()
        mock.patch.object(easy_state, "_is_root", return_value=False).start()
        mock.patch.object(easy_entry, "_scope", return_value="user").start()
        mock.patch.object(easy_entry, "_python", return_value=sys.executable).start()
        mock.patch.object(updates, "_role").start()
        mock.patch.object(update_schedule, "disable", return_value={"status": "disabled", "scheduler_active": False}).start()
        self.old = self.source("4.4.0", "old", persistent=True)
        self.source_new = self.source("9.0.1", "candidate")
        self.console = self.root / "console"
        self.entry = self.root / "bin/cgk"
        mock.patch.object(release, "_console_paths", return_value=(self.console, self.entry)).start()
        self.state = self.root / "installer"
        self.plan = {"schema": 1, "user": "alice", "url": "https://api.example.com", "model": "provider/claude",
            "privacy": "minimal", "network": False, "proxy_group": "PROXY", "route_release_sha": None,
            "claude_version": None, "profile_state": str(self.root / "profiles"), "bin_dir": str(self.root / "bin")}
        journal = Journal(self.state, "native-client", "alice", self.plan)
        journal.data["toolkit_directory"] = str(self.old)
        journal.complete({"user": "alice", "client_mode": "native", "endpoint": self.plan["url"],
                          "model": self.plan["model"], "profile_state": self.plan["profile_state"],
                          "toolkit_directory": str(self.old), "inference_tested": False})
        self.record = easy_state.read_installation(self.state)
        self.update_state = Path(self.record["updates_state_dir"])
        updates.configure(self.update_state, role="native-client", identity="alice", target=self.record["target"],
                          toolkit_directory=self.old, network=False, mode="off")
        result = easy_entry.ensure_shortcut(self.old, role="native-client", destination=self.entry, state_dir=self.console)
        self.assertEqual(result["status"], "ready", result)
        self.key = self.root / "publisher.asc"
        self.home, self.other_home = self.root / "publisher", self.root / "other-publisher"
        write_private(self.key, self.public)
        self.bundle = self.build()

    def source(self, version, label, *, persistent=False):
        source = self.root / label
        source.mkdir(mode=0o700)
        data = {name: b"# fixture\n" for name in release.REQUIRED}
        for name in ("oneclick.py", "easy.py", "updates.py", "gateway.py"):
            data[name] = ("VERSION = " + repr(version) + "\n").encode()
        for name, raw in data.items():
            write_private(source / name, raw)
        raw = "".join(hashlib.sha256(raw).hexdigest() + "  " + name + "\n" for name, raw in sorted(data.items())).encode()
        write_private(source / "SHA256SUMS", raw)
        if persistent:
            destination = self.root / "releases" / (version + "-" + hashlib.sha256(raw).hexdigest()[:16])
            destination.parent.mkdir(mode=0o700)
            source.rename(destination)
            return destination
        return source

    def build(self, *, name="signed", sequence=1, percent=100, home=None, pin=None):
        selected = pin or self.pin
        def signing(arguments, **kwargs):
            if "--export" in arguments:
                return self.public
            if "--detach-sign" in arguments:
                file = Path(arguments[-1])
                destination = Path(arguments[arguments.index("--output") + 1])
                write_private(destination, ("TEST-ONLY-SIGNATURE " + selected + " " + release._sha(file.read_bytes())).encode())
                return b""
            raise AssertionError("unexpected signing operation")
        with mock.patch.object(publisher, "fingerprint", return_value=selected), \
                mock.patch.object(publisher, "_signing_run", side_effect=signing):
            return publisher._build(self.source_new, self.root / name, home or self.home, selected,
                version="9.0.1", sequence=sequence, rollout_percent=percent, passphrase="fixture-only-secret")

    def configure(self, **changes):
        return release.configure(self.record, public_key_path=self.key, expected_fingerprint=self.pin, **changes)

    def check(self, bundle=None):
        bundle = bundle or self.bundle
        return release.check(self.record, manifest_path=bundle["manifest"], signature_path=bundle["signature"], archive_path=bundle["archive"])

    def test_guarded_configuration_holds_installation_lock_until_registration_finishes(self):
        guarded = {**self.record, "_expected_toolkit_directory": self.record["toolkit_directory"]}
        original = release._load
        checked = []
        def locked(*args, **kwargs):
            with self.assertRaises(SetupError):
                with release.lock(self.state):
                    self.fail("A program switch acquired the active registration lock")
            checked.append(True)
            return original(*args, **kwargs)
        with mock.patch.object(release, "_load", side_effect=locked):
            result = release.configure(guarded, public_key_path=self.key, expected_fingerprint=self.pin)
        self.assertEqual(result["status"], "configured")
        self.assertTrue(checked)
        self.assertNotIn("_expected_toolkit_directory", read_private(self.state / "installer.json").decode())

    def test_guarded_candidate_check_blocks_program_switch_during_verification(self):
        self.configure()
        guarded = {**self.record, "_expected_toolkit_directory": self.record["toolkit_directory"]}
        def locked(key, fingerprint, manifest, signature):
            with self.assertRaises(SetupError):
                with release.lock(self.state):
                    self.fail("A program switch acquired the candidate-check lock")
            return self.fixture_signature(key, fingerprint, manifest, signature)
        with mock.patch.object(release, "verify_signature", side_effect=locked):
            result = release.check(guarded, manifest_path=self.bundle["manifest"],
                signature_path=self.bundle["signature"], archive_path=self.bundle["archive"])
        self.assertEqual(result["status"], "available")

    def test_guarded_check_and_apply_reject_switch_after_initial_context_check(self):
        self.configure()
        receipt = self.check()
        guarded = {**self.record, "_expected_toolkit_directory": self.record["toolkit_directory"]}
        original = release.lock
        journal = json.loads(read_private(self.state / "installer.json"))
        policy_file = self.state / "toolkit-updates/policy.json"
        before = read_private(policy_file)
        @contextlib.contextmanager
        def switched(directory):
            with original(directory):
                if Path(directory) == self.state / "toolkit-updates":
                    changed = {**journal, "toolkit_directory": str(self.source_new)}
                    write_json(self.state / "installer.json", changed)
                yield
        for action in (lambda: release.check(guarded, manifest_path=self.bundle["manifest"],
                                             signature_path=self.bundle["signature"], archive_path=self.bundle["archive"]),
                       lambda: release.apply(guarded, receipt["check_id"])):
            write_json(self.state / "installer.json", journal)
            with mock.patch.object(release, "lock", side_effect=switched), \
                    mock.patch.object(release, "_publish") as publish, \
                    self.assertRaises(release.ReleaseError) as error:
                action()
            self.assertEqual(error.exception.reason, "restart_required")
            publish.assert_not_called()
            self.assertEqual(read_private(policy_file), before)

    def test_unconfigured_status_and_schedule_have_no_network_or_state_writes(self):
        before = sorted(str(p.relative_to(self.root)) for p in self.root.rglob("*"))
        with mock.patch.object(release, "_download") as download:
            self.assertEqual(release.status(self.record)["status"], "not_configured")
            self.assertEqual(release.maintain(self.update_state, apply=True)["status"], "not_configured")
        download.assert_not_called()
        self.assertEqual(before, sorted(str(p.relative_to(self.root)) for p in self.root.rglob("*")))

    def test_status_reports_registered_scheduler_version_before_and_after_migration(self):
        updater = updates.load_policy(self.update_state)
        updater.update(kit_version="4.4.0", hour=19, minute=47)
        write_json(self.update_state / "policy.json", updater)
        before = read_private(self.update_state / "policy.json")
        state = release.status(self.record)
        self.assertEqual(state["status"], "not_configured")
        self.assertEqual(state["scheduler_version"], "4.4.0")
        self.assertTrue(state["scheduler_upgrade_required"])
        self.configure(mode="auto")
        state = release.status(self.record)
        self.assertTrue(state["configured"])
        self.assertEqual(state["status"], "action_required")
        self.assertEqual(state["reason"], "scheduler_upgrade_required")
        self.assertEqual(read_private(self.update_state / "policy.json"), before)
        updater["kit_version"] = "4.5.0"
        write_json(self.update_state / "policy.json", updater)
        state = release.status(self.record)
        self.assertEqual(state["scheduler_version"], "4.5.0")
        self.assertFalse(state["scheduler_upgrade_required"])
        self.assertEqual(state["status"], "configured")
        self.assertEqual(updates.load_policy(self.update_state)["mode"], "off")
        self.assertEqual(updates.load_policy(self.update_state)["hour"], 19)
        self.assertEqual(updates.load_policy(self.update_state)["minute"], 47)

    def test_status_missing_scheduler_is_read_only_and_another_target_is_rejected(self):
        updater = updates.load_policy(self.update_state)
        (self.update_state / "policy.json").unlink()
        state = release.status(self.record)
        self.assertIsNone(state["scheduler_version"])
        self.assertTrue(state["scheduler_upgrade_required"])
        self.assertFalse((self.update_state / "policy.json").exists())
        updater["identity"] = "bob"
        updater["target"]["profile_name"] = "bob"
        write_json(self.update_state / "policy.json", updater)
        with self.assertRaises(release.ReleaseError) as error:
            release.status(self.record)
        self.assertEqual(error.exception.reason, "installation_changed")

    def test_signature_boundary_and_archive_verify_before_execution(self):
        self.configure()
        with mock.patch.object(release, "_probe") as probe:
            result = self.check()
        self.assertEqual(result["status"], "available")
        probe.assert_not_called()
        result = publisher.verify(self.bundle["manifest"], self.bundle["signature"], self.bundle["archive"], self.key, self.pin)
        self.assertEqual(result["status"], "verified")
        self.assertNotIn("fixture-only-secret", json.dumps(result))

    def test_signature_boundary_rejects_tampered_manifest_and_wrong_signer(self):
        self.configure()
        original = Path(self.bundle["manifest"]).read_bytes()
        write_private(self.bundle["manifest"], original.replace(b'"rollout_percent":100', b'"rollout_percent":99'))
        with self.assertRaises(release.ReleaseError) as error:
            self.check()
        self.assertEqual(error.exception.reason, "signature_invalid")
        other = self.build(name="other-signed", home=self.other_home, pin=self.other_pin)
        with self.assertRaises(release.ReleaseError):
            self.check(other)

    def test_mismatched_public_fingerprint_and_private_key_are_not_trusted(self):
        with self.assertRaises(release.ReleaseError):
            release.configure(self.record, public_key_path=self.key, expected_fingerprint=self.other_pin)
        private = self.root / "not-public.asc"
        write_private(private, b"-----BEGIN PGP PRIVATE KEY BLOCK-----\nnot public\n")
        with self.assertRaises(release.ReleaseError):
            release.configure(self.record, public_key_path=private, expected_fingerprint=self.pin)

    def test_publisher_refuses_key_inside_source_or_reuses_output(self):
        with self.assertRaises(ValueError):
            publisher._build(self.source_new, self.root / "bad-out", self.source_new / "keys", self.pin,
                version="9.0.1", sequence=1, passphrase="fixture-only-secret")
        with self.assertRaises(ValueError):
            self.build()

    def test_rollout_cohort_stable_and_zero_percent_does_not_download_archive(self):
        self.configure(manifest_url="https://updates.example.com/stable/manifest.json")
        before = release.status(self.record)["cohort"]
        bundle = self.build(name="paused", percent=0)
        with mock.patch.object(release, "_download", side_effect=[Path(bundle["manifest"]).read_bytes(), Path(bundle["signature"]).read_bytes()]) as download:
            result = release.check(self.record)
        self.assertEqual(result["reason"], "rollout_deferred")
        self.assertEqual(download.call_count, 2)
        self.assertEqual(before, result["cohort"])
        self.configure(manifest_url="https://updates.example.com/stable/manifest.json")
        self.assertEqual(before, release.status(self.record)["cohort"])

    def test_sequence_replay_and_same_sequence_different_signed_content_rejected(self):
        self.configure()
        self.check(self.build(name="second", sequence=2))
        with self.assertRaises(release.ReleaseError) as error:
            self.check()
        self.assertEqual(error.exception.reason, "downgrade_rejected")
        with self.assertRaises(release.ReleaseError) as error:
            self.check(self.build(name="conflict", sequence=2, percent=90))
        self.assertEqual(error.exception.reason, "sequence_conflict")

    def test_expiration_and_future_timestamps_rejected(self):
        raw = Path(self.bundle["manifest"]).read_bytes()
        value = json.loads(raw)
        with self.assertRaises(release.ReleaseError) as error:
            release.validate_manifest(raw, now=value["expires_at"])
        self.assertEqual(error.exception.reason, "release_expired")
        with self.assertRaises(release.ReleaseError):
            release.validate_manifest(raw, now=value["issued_at"] - 301)

    def test_manifest_duplicate_fields_bools_and_external_artifact_path_rejected(self):
        value = json.loads(Path(self.bundle["manifest"]).read_bytes())
        for field, changed in [("sequence", True), ("rollout_percent", 101), ("version", "01.2.3")]:
            with self.subTest(field=field), self.assertRaises(release.ReleaseError):
                release.validate_manifest(release._canonical({**value, field: changed}))
        invalid = copy.deepcopy(value)
        invalid["artifact"]["filename"] = "../secret"
        with self.assertRaises(release.ReleaseError):
            release.validate_manifest(release._canonical(invalid))
        with self.assertRaises(release.ReleaseError):
            release.validate_manifest(b'{"schema":1,"schema":1}')

    def malicious_archive(self, member):
        raw = io.BytesIO()
        with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tar:
            tar.addfile(member, io.BytesIO(b"x" * member.size) if member.isfile() else None)
        archive = gzip.compress(raw.getvalue())
        manifest = json.loads(Path(self.bundle["manifest"]).read_bytes())
        manifest["artifact"].update(size=len(archive), sha256=release._sha(archive))
        return archive, manifest

    def test_tar_traversal_symlink_hardlink_and_runtime_files_rejected(self):
        for name, kind in [("claude-gateway-kit/../outside.py", tarfile.REGTYPE),
                           ("claude-gateway-kit/easy.py", tarfile.SYMTYPE),
                           ("claude-gateway-kit/easy.py", tarfile.LNKTYPE),
                           ("claude-gateway-kit/secrets/key.json", tarfile.REGTYPE)]:
            member = tarfile.TarInfo(name)
            member.type, member.size, member.linkname = kind, 1 if kind == tarfile.REGTYPE else 0, "outside"
            raw, manifest = self.malicious_archive(member)
            with self.subTest(name=name, kind=kind), self.assertRaises(release.ReleaseError):
                release.unpack_verified(raw, manifest)

    def test_tampered_archive_fails_before_candidate_execution(self):
        self.configure()
        file = Path(self.bundle["archive"])
        write_private(file, file.read_bytes() + b"changed")
        with mock.patch.object(release, "_probe") as probe, self.assertRaises(release.ReleaseError):
            self.check()
        probe.assert_not_called()

    def test_apply_updates_all_program_pointers_without_changing_user_data(self):
        self.configure()
        candidate = self.check()
        private = self.root / "profiles/live-user.json"
        write_json(private, {"key": "CURRENT_USER_SECRET", "privacy": "strict"})
        before = private.read_bytes()
        with mock.patch.object(release, "_probe"):
            result = release.apply(self.record, candidate["check_id"])
        self.assertEqual(result["status"], "updated", result)
        target = result["toolkit_directory"]
        self.assertEqual(updates.load_policy(self.update_state)["toolkit_directory"], target)
        self.assertEqual(updates.load_policy(self.update_state)["kit_version"], "9.0.1")
        self.assertEqual(easy_state.read_installation(self.state)["toolkit_directory"], target)
        self.assertEqual(release._console(self.record)["active"]["toolkit_directory"], target)
        self.assertEqual(private.read_bytes(), before)
        self.assertEqual(updates.load_policy(self.update_state)["mode"], "off")

    def test_new_bootstrap_process_can_align_older_installed_pointer_to_its_signed_version(self):
        with mock.patch.object(oneclick, "VERSION", "9.0.1"):
            self.configure()
            self.assertEqual(self.check()["status"], "available")

    def test_same_installed_version_with_different_source_is_not_reported_unchanged(self):
        self.configure()
        candidate = self.check()
        with mock.patch.object(release, "_probe"):
            release.apply(self.record, candidate["check_id"])
        write_private(self.source_new / "provisioning/common.py", b"# changed source at reused version\n")
        changed = self.build(name="changed-code", sequence=2)
        with self.assertRaises(release.ReleaseError) as error:
            self.check(changed)
        self.assertEqual(error.exception.reason, "version_conflict")

    def test_failed_candidate_is_blocked_and_does_not_change_any_pointer(self):
        self.configure()
        candidate = self.check()
        before = release._snapshot(self.record)
        with mock.patch.object(release, "_probe", side_effect=release.ReleaseError("health_failed")):
            result = release.apply(self.record, candidate["check_id"])
        self.assertEqual(result["reason"], "health_failed")
        self.assertEqual(release._snapshot(self.record), before)
        self.assertEqual(self.check()["reason"], "release_blocked")

    def test_changed_candidate_or_expired_check_id_cannot_apply(self):
        self.configure()
        candidate = self.check()
        checked = self.state / "toolkit-updates/candidate/checked.json"
        receipt = json.loads(checked.read_bytes())
        receipt["created_at"] -= 86401
        write_json(checked, receipt)
        with mock.patch.object(release, "_probe") as probe, self.assertRaises(release.ReleaseError):
            release.apply(self.record, candidate["check_id"])
        probe.assert_not_called()

    def test_switch_failure_restores_previous_programs_and_blocks_artifact(self):
        self.configure()
        candidate = self.check()
        real_console = release._set_console
        calls = 0
        def fail_once(current, target):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise release.ReleaseError("activation_failed")
            return real_console(current, target)
        with mock.patch.object(release, "_probe"), mock.patch.object(release, "_set_console", side_effect=fail_once):
            result = release.apply(self.record, candidate["check_id"])
        self.assertEqual(result["status"], "rolled_back", result)
        self.assertEqual(updates.load_policy(self.update_state)["toolkit_directory"], str(self.old))
        self.assertEqual(release._console(self.record)["active"]["toolkit_directory"], str(self.old))
        self.assertEqual(self.check()["reason"], "release_blocked")

    def test_rollback_requires_fresh_preview_and_preserves_later_user_changes(self):
        self.configure()
        candidate = self.check()
        with mock.patch.object(release, "_probe"):
            self.assertEqual(release.apply(self.record, candidate["check_id"])["status"], "updated")
            preview = release.preview_rollback(self.record)
            self.assertTrue(release.status(self.record)["rollback_available"])
            private = self.root / "profiles/live-user.json"
            write_json(private, {"key": "LATEST_USER_KEY", "limit": 42})
            with self.assertRaises(release.ReleaseError):
                release.rollback(self.record, {**preview, "previous_toolkit": "/other"})
            result = release.rollback(self.record, preview)
        self.assertEqual(result["status"], "rolled_back")
        self.assertEqual(json.loads(private.read_bytes())["key"], "LATEST_USER_KEY")
        self.assertEqual(easy_state.read_installation(self.state)["toolkit_directory"], str(self.old))

    def test_rollback_cas_rejects_later_schedule_changes(self):
        self.configure()
        candidate = self.check()
        with mock.patch.object(release, "_probe"):
            release.apply(self.record, candidate["check_id"])
            preview = release.preview_rollback(self.record)
            policy = updates.load_policy(self.update_state)
            policy["minute"] = (policy["minute"] + 1) % 60
            write_json(self.update_state / "policy.json", policy)
            with self.assertRaises(release.ReleaseError):
                release.rollback(self.record, preview)
        self.assertEqual(updates.load_policy(self.update_state)["minute"], policy["minute"])

    def test_partial_rollback_failure_requires_restart_and_can_be_recovered(self):
        self.configure()
        candidate = self.check()
        with mock.patch.object(release, "_probe"):
            release.apply(self.record, candidate["check_id"])
            preview = release.preview_rollback(self.record)

            def partial_restore(current, transaction):
                before = transaction["before"]
                release._set_policy(current, before["policy"], before["policy"]["toolkit_directory"])
                raise release.ReleaseError("activation_failed")

            with mock.patch.object(release, "_restore_pointers", side_effect=partial_restore):
                result = release.rollback(self.record, preview)
            self.assertEqual(result["status"], "action_required")
            self.assertEqual(result["reason"], "rollback_failed")
            self.assertTrue(result["restart_required"])
            self.assertFalse(result["running_version_preserved"])
            self.assertEqual(updates.load_policy(self.update_state)["toolkit_directory"], str(self.old))
            self.assertNotEqual(easy_state.read_installation(self.state)["toolkit_directory"], str(self.old))
            self.assertEqual(self.check()["reason"], "interrupted_update")
            recovery = release.rollback(self.record, release.preview_rollback(self.record))
        self.assertEqual(recovery["reason"], "recovered")
        self.assertTrue(recovery["restart_required"])
        self.assertEqual(easy_state.read_installation(self.state)["toolkit_directory"], str(self.old))

    def test_maintain_only_applies_when_both_policies_are_auto(self):
        self.configure(mode="auto", manifest_url="https://updates.example.com/manifest.json")
        with mock.patch.object(release, "check", return_value={"status": "available", "check_id": "check"}), \
                mock.patch.object(release, "apply", return_value={"status": "updated"}) as apply:
            release.maintain(self.update_state, apply=True)
            apply.assert_not_called()
            policy = updates.load_policy(self.update_state)
            policy["mode"] = "auto"
            write_json(self.update_state / "policy.json", policy)
            self.assertEqual(release.maintain(self.update_state, apply=True)["status"], "updated")
            apply.assert_called_once()

    def test_changed_registration_target_cannot_run_another_installation(self):
        self.configure()
        registration = json.loads(read_private(self.update_state / release.REGISTRATION))
        registration["installation"]["identity"] = "bob"
        write_json(self.update_state / release.REGISTRATION, registration)
        with mock.patch.object(release, "check") as check, self.assertRaises(release.ReleaseError):
            release.maintain(self.update_state)
        check.assert_not_called()

    def test_interrupted_console_with_owned_pending_receipt_can_be_previewed_and_recovered(self):
        self.configure()
        checked = self.check()
        with mock.patch.object(release, "_probe"):
            release.apply(self.record, checked["check_id"])
            transaction_file = self.state / "toolkit-updates/transaction.json"
            transaction = json.loads(read_private(transaction_file, maximum=8 * 1024**2))
            transaction["phase"] = "console"
            write_json(transaction_file, transaction)
            current_console = json.loads(read_private(self.console / easy_entry.RECEIPT))
            current_console["pending"] = current_console["active"]
            current_console["active"] = transaction["before"]["console"]["active"]
            write_json(self.console / easy_entry.RECEIPT, current_console)
            self.assertEqual(release.check(self.record)["reason"], "interrupted_update")
            preview = release.preview_rollback(self.record)
            result = release.rollback(self.record, preview)
        self.assertEqual(result["reason"], "recovered")
        self.assertEqual(release.status(self.record)["current_version"], "4.4.0")
        self.assertEqual(release._console(self.record)["active"]["toolkit_directory"], str(self.old))


@unittest.skipUnless(shutil.which("gpg"), "GnuPG is required for real detached signature verification")
class RealSignatureTests(unittest.TestCase):
    """Public official fixtures, no private key, agent socket or live network."""
    def setUp(self):
        patch = mock.patch.object(release, "_gpg", return_value=shutil.which("gpg"))
        patch.start()
        self.addCleanup(patch.stop)

    def test_pinned_official_signature_is_cryptographically_verified(self):
        release.verify_signature(PUBLIC_KEY, SIGNING_FINGERPRINT, SIGNED_MANIFEST, MANIFEST_SIGNATURE)

    def test_real_gpg_rejects_changed_signed_bytes(self):
        with self.assertRaises(release.ReleaseError) as error:
            release.verify_signature(PUBLIC_KEY, SIGNING_FINGERPRINT, SIGNED_MANIFEST + b"changed", MANIFEST_SIGNATURE)
        self.assertEqual(error.exception.reason, "signature_invalid")

    def test_real_gpg_rejects_unknown_pinned_fingerprint(self):
        with self.assertRaises(release.ReleaseError) as error:
            release.verify_signature(PUBLIC_KEY, "0" * 40, SIGNED_MANIFEST, MANIFEST_SIGNATURE)
        self.assertEqual(error.exception.reason, "key_invalid")

    def test_real_gpg_rejects_malformed_detached_signature(self):
        with self.assertRaises(release.ReleaseError):
            release.verify_signature(PUBLIC_KEY, SIGNING_FINGERPRINT, SIGNED_MANIFEST, b"not a signature")

    def test_expired_or_revoked_status_cannot_be_overridden_by_an_otherwise_valid_signature(self):
        execute = release._execute
        for status in ("EXPKEYSIG", "EXPSIG", "REVKEYSIG"):
            def with_rejection(arguments, **kwargs):
                result = execute(arguments, **kwargs)
                if "--verify" in arguments:
                    result.stdout += ("\n[GNUPG:] " + status + " fixture\n").encode()
                return result
            with self.subTest(status=status), mock.patch.object(release, "_execute", side_effect=with_rejection), \
                    self.assertRaises(release.ReleaseError) as error:
                release.verify_signature(PUBLIC_KEY, SIGNING_FINGERPRINT, SIGNED_MANIFEST, MANIFEST_SIGNATURE)
            self.assertEqual(error.exception.reason, "signature_invalid")


class PublisherInteractionTests(unittest.TestCase):
    def test_candidate_command_output_is_bounded_while_process_is_running(self):
        with self.assertRaises(release.ReleaseError):
            release._execute([sys.executable, "-c", "import sys;sys.stdout.write('x'*3000000)"], timeout=5)

    def test_passphrase_is_passed_only_as_stdin_to_gpg(self):
        secret = "fixture-hidden-passphrase"
        result = subprocess.CompletedProcess([], 0, b"", b"")
        with mock.patch.object(publisher.subprocess, "run", return_value=result) as run:
            publisher._signing_run(["gpg", "--passphrase-fd", "0"], passphrase=secret)
        self.assertNotIn(secret, repr(run.call_args.args))
        self.assertEqual(run.call_args.kwargs["input"], (secret + "\n").encode())

    def test_gpg_failure_does_not_echo_secret_or_diagnostic_text(self):
        result = subprocess.CompletedProcess([], 2, b"", b"PRIVATE_DIAGNOSTIC_SENTINEL")
        with mock.patch.object(publisher.subprocess, "run", return_value=result), self.assertRaises(ValueError) as error:
            publisher._signing_run(["gpg"], passphrase="fixture-hidden-passphrase")
        self.assertNotIn("PRIVATE_DIAGNOSTIC_SENTINEL", str(error.exception))
        self.assertNotIn("fixture-hidden-passphrase", str(error.exception))


if __name__ == "__main__":
    unittest.main()
