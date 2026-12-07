"""Fail-closed handling for the real signing acceptance entry point.

These unit tests do not replace the actual GPG gate. The standalone
packaging/validate_release.py must pass on a normal release runner as well.
"""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("cgk_release_gate_test", ROOT / "packaging/validate_release.py")
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class ReleaseValidationTests(unittest.TestCase):
    def test_key_generation_failure_is_not_skipped_and_removes_partial_private_home(self):
        seen = {}
        def denied(home, identity, password):
            seen.update(home=home, password=password)
            self.assertIn("TEST ONLY", identity)
            self.assertGreaterEqual(len(password), 32)
            self.assertFalse(home.is_relative_to(ROOT))
            self.assertEqual(home.parent.stat().st_mode & 0o777, 0o700)
            home.mkdir(mode=0o700)
            (home / "private-fragment").write_text("PRIVATE_KEY_SENTINEL")
            print("PRIVATE_STDOUT_SENTINEL")
            raise RuntimeError("PRIVATE_ERROR_SENTINEL " + password)
        captured = io.StringIO()
        with mock.patch.object(gate.release, "_gpg", return_value="fixture-gpg"), \
                mock.patch.object(gate, "_gpgconf", return_value="fixture-gpgconf"), \
                mock.patch.object(gate, "_stop_agent", return_value=True) as stopped, \
                mock.patch.object(gate.publisher, "init_key", side_effect=denied), \
                contextlib.redirect_stdout(captured):
            report = gate.validate(ROOT)
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["reason"], "key_generation_failed")
        self.assertTrue(report["temporary_directory_removed"])
        self.assertTrue(report["agent_stopped"])
        self.assertFalse(seen["home"].parent.exists())
        stopped.assert_called_once_with("fixture-gpgconf", seen["home"])
        serialized = json.dumps(report) + captured.getvalue()
        self.assertNotIn("PRIVATE_", serialized)
        self.assertNotIn(seen["password"], serialized)

    def test_missing_gpg_fails_before_creating_key_or_temporary_material(self):
        with mock.patch.object(gate.release, "_gpg", side_effect=gate.release.ReleaseError("gpg_unavailable")), \
                mock.patch.object(gate.publisher, "init_key") as create, \
                mock.patch.object(gate.tempfile, "TemporaryDirectory") as directory:
            report = gate.validate(ROOT)
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["stage"], "prerequisites")
        create.assert_not_called()
        directory.assert_not_called()

    def test_invalid_source_cannot_execute_version_code_or_reach_signing(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory)
            sentinel = source / "executed"
            (source / "oneclick.py").write_text("VERSION = '4.5.0'\nVERSION = '4.5.1'\n"
                + "open(" + repr(str(sentinel)) + ", 'w').write('bad')\n")
            with mock.patch.object(gate.publisher, "init_key") as create:
                report = gate.validate(source)
            self.assertEqual(report["status"], "failed")
            self.assertEqual(report["stage"], "source")
            self.assertFalse(sentinel.exists())
            create.assert_not_called()

    def test_rejection_check_requires_a_relevant_validation_failure(self):
        accepted = lambda: {"status": "verified"}
        with self.assertRaises(gate.ValidationError):
            gate._must_reject(accepted, {"signature_invalid"})
        with self.assertRaises(gate.ValidationError):
            gate._must_reject(lambda: (_ for _ in ()).throw(gate.release.ReleaseError("network_unavailable")), {"signature_invalid"})
        with self.assertRaises(OSError):
            gate._must_reject(lambda: (_ for _ in ()).throw(OSError("not rejection evidence")), {"signature_invalid"})
        gate._must_reject(lambda: (_ for _ in ()).throw(gate.release.ReleaseError("signature_invalid")), {"signature_invalid"})

    def test_cleanup_failure_keeps_acceptance_failed_after_all_verification_steps(self):
        version = gate._version(ROOT)
        def created(home, identity, password):
            gate.write_private(home / "publisher.asc", b"TEST-ONLY UNIT FIXTURE")
            return {"status": "created", "fingerprint": "A" * 40}
        def built(source, output, home, pin, **kwargs):
            # Unit fixture for the report/cleanup boundary only. The real CLI
            # gate never loads this substitute or accepts these fake bytes.
            gate.write_private(output / "manifest.json", b'{"rollout_percent":10}')
            gate.write_private(output / "manifest.json.asc", b"NOT A SIGNATURE")
            gate.write_private(output / ("claude-gateway-kit-" + version + ".tar.gz"), b"NOT AN ARCHIVE")
            return {"status": "signed", "published_online": False}
        with mock.patch.object(gate.release, "_gpg", return_value="fixture-gpg"), \
                mock.patch.object(gate, "_gpgconf", return_value="fixture-gpgconf"), \
                mock.patch.object(gate.publisher, "init_key", side_effect=created), \
                mock.patch.object(gate.publisher, "_build", side_effect=built), \
                mock.patch.object(gate.publisher, "verify", side_effect=[
                    {"status": "verified", "version": version},
                    gate.release.ReleaseError("signature_invalid"),
                    gate.release.ReleaseError("archive_invalid"),
                    gate.release.ReleaseError("key_invalid"),
                    gate.release.ReleaseError("signature_invalid")]), \
                mock.patch.object(gate.release, "validate_manifest", return_value={"rollout_percent": 10}), \
                mock.patch.object(gate.release, "unpack_verified", return_value={"fixture": b"unit"}), \
                mock.patch.object(gate, "_stop_agent", return_value=False):
            report = gate.validate(ROOT)
        self.assertEqual(report["status"], "failed")
        self.assertEqual(report["stage"], "cleanup")
        self.assertEqual(report["reason"], "cleanup_failed")
        self.assertEqual(len(report["checks"]), 9)
        self.assertEqual(report["cleanup_status"], "failed")
        self.assertFalse(report["agent_stopped"])
        self.assertTrue(report["temporary_directory_removed"])

    def test_cli_returns_nonzero_for_failed_gate_and_restores_process_umask(self):
        previous = os.umask(0o022)
        self.addCleanup(os.umask, previous)
        captured = io.StringIO()
        failed = {"status": "failed", "reason": "key_generation_failed", "test_only": True}
        with mock.patch.object(gate, "validate", return_value=failed), contextlib.redirect_stdout(captured):
            code = gate.main(["--source", str(ROOT)])
        self.assertEqual(code, 1)
        self.assertEqual(json.loads(captured.getvalue()), failed)
        after = os.umask(0o022)
        self.assertEqual(after, 0o022)


if __name__ == "__main__":
    unittest.main()
