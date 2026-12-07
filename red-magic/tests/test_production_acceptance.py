"""Deployment-report policy, offline artifact validation and explicit actions.

Health responses and the release signature are controlled test fixtures. The
archive bytes, file permissions, manifest and inventory checks are real. These
tests neither submit a model task nor claim a production signer or deployment.
"""
import argparse
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import tarfile
import tempfile
import time
import types
import unittest
from unittest import mock

from integrations import cc_desk
from provisioning import (audit_semantic_review, desk_acceptance, managed_proxy,
    managed_readiness, managed_services, offsite_backup, production_acceptance as acceptance,
    tenant_boundary, toolkit_release as release)
from provisioning.common import ActionRequired, SetupError, write_private


class InspectionTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.state = self.root / "uncreated-installation"
        self.patches = {}
        for label, module, name, value in (
            ("service", managed_services, "status", {"status": "running", "runtime_verified": True, "active": True}),
            ("readiness", managed_readiness, "check", {"application_ready_verified": True}),
            ("proxy", managed_proxy, "check", {"status": "ready"}),
            ("boundary", tenant_boundary, "status", {"status": "configured", "runtime_verified": False}),
            ("history", desk_acceptance, "status", {"result": "user_acceptance_recorded"}),
            ("offsite", offsite_backup, "status", {"status": "configured"}),
            ("semantic", audit_semantic_review, "status", {"status": "configured"}),
        ):
            patch = mock.patch.object(module, name, autospec=True, return_value=value)
            self.patches[label] = patch.start(); self.addCleanup(patch.stop)

    def rows(self, report):
        return {row["name"]: row for row in report["checks"]}

    def assert_no_production_claim(self, report):
        self.assertNotEqual(report["status"], "passed")
        for field in ("production_acceptance_completed", "production_signing_key_used",
                      "model_request_submitted", "message_sent_to_third_party", "service_started"):
            self.assertIs(report[field], False, field)

    def test_desk_reads_original_acceptance_with_both_scope_arguments(self):
        with mock.patch.object(managed_services, "start") as start, \
                mock.patch.object(managed_services, "install") as install, \
                mock.patch.object(cc_desk, "start") as engine:
            report = acceptance.inspect(self.state, "desk")
        self.patches["service"].assert_called_once_with(self.state, "desk")
        self.patches["readiness"].assert_called_once_with(self.state, "desk")
        self.patches["proxy"].assert_called_once_with(self.state, "desk", offline=False)
        self.patches["boundary"].assert_called_once_with(self.state / "instance")
        self.patches["history"].assert_called_once_with(self.state, self.state / "acceptance")
        rows = self.rows(report)
        self.assertEqual(rows["real_task_reconnect_reboot"]["status"], "observed")
        self.assertEqual(rows["real_task_reconnect_reboot"]["result"]["result"], "user_acceptance_recorded")
        self.assertFalse(rows["real_task_reconnect_reboot"]["independent_production_proof"])
        self.assertEqual(rows["hostile_tenant_resource_and_kernel_boundary"]["status"], "target_required")
        self.patches["offsite"].assert_not_called(); self.patches["semantic"].assert_not_called()
        start.assert_not_called(); install.assert_not_called(); engine.assert_not_called()
        self.assertFalse(self.state.exists())
        self.assert_no_production_claim(report)

    def test_healthy_checks_and_saved_configuration_do_not_satisfy_external_gates(self):
        report = acceptance.inspect(self.state, "audit")
        rows = self.rows(report)
        for name in ("background_service", "local_application", "public_https"):
            self.assertEqual(rows[name]["status"], "passed")
        for name in ("offsite_backup", "semantic_review"):
            self.assertEqual(rows[name]["status"], "observed")
            self.assertTrue(rows[name]["configuration_is_not_external_acceptance"])
        for name in ("production_publisher_signature", "real_external_service_roundtrip"):
            self.assertEqual(rows[name]["status"], "target_required")
        self.patches["offsite"].assert_called_once_with(self.state)
        self.patches["semantic"].assert_called_once_with(self.state)
        self.patches["boundary"].assert_not_called(); self.patches["history"].assert_not_called()
        self.assertEqual(report["status"], "target_required")
        self.assert_no_production_claim(report)

    def test_offline_inspection_does_not_call_either_network_probe(self):
        self.patches["readiness"].side_effect = AssertionError("offline local network probe")
        self.patches["proxy"].side_effect = AssertionError("offline public network probe")
        for scope in ("desk", "audit"):
            with self.subTest(scope=scope):
                report = acceptance.inspect(self.state, scope, offline=True)
                rows = self.rows(report)
                for name in ("local_application", "public_https"):
                    self.assertEqual(rows[name], {"name": name, "status": "not_checked", "reason": "offline"})
                self.assertTrue(report["offline"])
                self.assert_no_production_claim(report)
        self.patches["readiness"].assert_not_called(); self.patches["proxy"].assert_not_called()

    def test_unverified_health_is_visible_and_never_promoted(self):
        for label, field, false_value in (
            ("service", "runtime_verified", False), ("service", "active", False),
            ("readiness", "application_ready_verified", 1), ("proxy", "status", "configured"),
        ):
            with self.subTest(label=label, field=field):
                original = self.patches[label].return_value
                self.patches[label].return_value = {**original, field: false_value}
                report = acceptance.inspect(self.state, "audit")
                name = {"service": "background_service", "readiness": "local_application", "proxy": "public_https"}[label]
                self.assertEqual(self.rows(report)[name]["status"], "target_required")
                self.assert_no_production_claim(report)
                self.patches[label].return_value = original

    def test_probe_failures_are_blocked_without_exception_or_secret_echo(self):
        for error in (SetupError("PRIVATE_SENTINEL"), OSError("PRIVATE_SENTINEL"), ValueError("PRIVATE_SENTINEL")):
            with self.subTest(error=type(error).__name__):
                self.patches["proxy"].side_effect = error
                report = acceptance.inspect(self.state, "desk")
                self.assertEqual(report["status"], "blocked")
                self.assertEqual(self.rows(report)["public_https"]["reason"], "original_installation_unverified")
                self.assertNotIn("PRIVATE_SENTINEL", json.dumps(report))
                self.assert_no_production_claim(report)

    def test_missing_optional_observation_stays_target_required(self):
        self.patches["history"].side_effect = ActionRequired("old record needs original machine")
        self.patches["offsite"].side_effect = SetupError("not configured")
        self.assertEqual(self.rows(acceptance.inspect(self.state, "desk"))["real_task_reconnect_reboot"]["status"], "target_required")
        self.assertEqual(self.rows(acceptance.inspect(self.state, "audit"))["offsite_backup"]["status"], "target_required")

    def test_invalid_scope_or_boolean_refuses_before_observing(self):
        for scope, offline in (("unknown", False), ("desk", "false"), ("audit", 0), ("desk", None)):
            with self.subTest(scope=scope, offline=offline), self.assertRaises(SetupError):
                acceptance.inspect(self.state, scope, offline=offline)
        for target in self.patches.values():
            target.assert_not_called()
        self.assertFalse(self.state.exists())


class OfflineReleasePolicyTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.pin = "ABCDEF0123456789" * 2 + "ABCDEF01"
        self.inputs = {name: self.root / (name + ".fixture") for name in ("manifest", "signature", "archive", "public_key")}
        self.inputs["fingerprint"] = self.pin.lower()
        files = {name: b"# controlled fixture; never execute\n" for name in release.REQUIRED}
        for name in ("oneclick.py", "easy.py", "gateway.py", "updates.py"):
            files[name] = b'VERSION = "9.8.7"\nraise AssertionError("candidate code must not execute")\n'
        files["SHA256SUMS"] = "".join(hashlib.sha256(data).hexdigest() + "  " + name + "\n"
                                      for name, data in sorted(files.items())).encode()
        out = io.BytesIO()
        with tarfile.open(fileobj=out, mode="w:gz") as archive:
            for name, data in sorted(files.items()):
                member = tarfile.TarInfo("claude-gateway-kit/" + name)
                member.size = len(data); member.mode = 0o600
                archive.addfile(member, io.BytesIO(data))
        self.bundle = out.getvalue()
        now = int(time.time())
        self.manifest = {"schema": 1, "kind": release.FORMAT, "version": "9.8.7", "sequence": 12,
                         "channel": "stable", "rollout_percent": 100, "issued_at": now, "expires_at": now + 3600,
                         "source_manifest_sha256": hashlib.sha256(files["SHA256SUMS"]).hexdigest(),
                         "artifact": {"filename": "claude-gateway-kit-9.8.7.tar.gz", "size": len(self.bundle),
                                      "sha256": hashlib.sha256(self.bundle).hexdigest()}}
        self.raw = json.dumps(self.manifest).encode()
        self.public = b"TEST-ONLY PUBLIC KEY; NOT A PRODUCTION IDENTITY"
        self.signature = b"TEST-ONLY SIGNATURE " + hashlib.sha256(self.raw).hexdigest().encode()
        for name, raw in (("manifest", self.raw), ("signature", self.signature), ("archive", self.bundle), ("public_key", self.public)):
            write_private(self.inputs[name], raw)
        patch = mock.patch.object(release, "verify_signature", side_effect=self.fixture_signature)
        self.verifier = patch.start(); self.addCleanup(patch.stop)

    def fixture_signature(self, key, pin, manifest, signature):
        if (key, pin, manifest, signature) != (self.public, self.pin, self.raw, self.signature):
            raise release.ReleaseError("signature_invalid")

    def test_explicit_valid_artifacts_validate_manifest_and_inventory_without_execution(self):
        with mock.patch.object(release, "_download", side_effect=AssertionError("offline network")), \
                mock.patch.object(release.subprocess, "Popen", side_effect=AssertionError("candidate execution")), \
                mock.patch.object(acceptance, "read_private", wraps=acceptance.read_private) as read:
            report = acceptance.verify_release(**self.inputs)
        self.verifier.assert_called_once_with(self.public, self.pin, self.raw, self.signature)
        self.assertEqual(report["status"], "verified")
        self.assertTrue(report["cryptographic_signature_verified"])
        self.assertEqual(report["selected_publisher_fingerprint"], self.pin)
        self.assertEqual(report["manifest_sha256"], hashlib.sha256(self.raw).hexdigest())
        self.assertEqual(report["archive_sha256"], hashlib.sha256(self.bundle).hexdigest())
        self.assertEqual((report["version"], report["sequence"]), ("9.8.7", 12))
        for field in ("production_identity_independently_attested", "production_acceptance_completed",
                      "production_signing_key_used", "release_code_executed", "service_started",
                      "model_request_submitted", "message_sent_to_third_party"):
            self.assertIs(report[field], False, field)
        self.assertEqual(read.call_args_list, [
            mock.call(self.inputs["manifest"], maximum=release.MAX_MANIFEST),
            mock.call(self.inputs["public_key"], maximum=release.MAX_KEY),
            mock.call(self.inputs["signature"], maximum=release.MAX_KEY),
            mock.call(self.inputs["archive"], maximum=release.MAX_ARCHIVE)])
        self.assertEqual(len(list(self.root.iterdir())), 4)

    def test_invalid_pin_is_rejected_before_any_artifact_read(self):
        with mock.patch.object(acceptance, "read_private") as read:
            for pin in (None, "", "A" * 39, "G" * 40, " A" * 20, "A" * 40 + "\n", "A" * 64):
                with self.subTest(pin=pin), self.assertRaises(SetupError):
                    acceptance.verify_release(**{**self.inputs, "fingerprint": pin})
            read.assert_not_called()
        self.verifier.assert_not_called()

    def test_signature_failure_precedes_manifest_parse_and_archive_read(self):
        write_private(self.inputs["signature"], b"tampered signature")
        self.inputs["archive"].unlink()
        with mock.patch.object(release, "validate_manifest") as validate, \
                mock.patch.object(release, "unpack_verified") as unpack, self.assertRaises(release.ReleaseError) as caught:
            acceptance.verify_release(**self.inputs)
        self.assertEqual(caught.exception.reason, "signature_invalid")
        validate.assert_not_called(); unpack.assert_not_called()

    def test_signature_does_not_bypass_manifest_expiry(self):
        value = {**self.manifest, "issued_at": int(time.time()) - 7200, "expires_at": int(time.time()) - 3600}
        self.raw = json.dumps(value).encode()
        self.signature = b"TEST-ONLY SIGNATURE " + hashlib.sha256(self.raw).hexdigest().encode()
        write_private(self.inputs["manifest"], self.raw); write_private(self.inputs["signature"], self.signature)
        with self.assertRaises(release.ReleaseError) as caught:
            acceptance.verify_release(**self.inputs)
        self.assertEqual(caught.exception.reason, "release_expired")

    def test_signature_does_not_bypass_archive_digest(self):
        write_private(self.inputs["archive"], self.bundle + b"changed")
        with self.assertRaises(release.ReleaseError) as caught:
            acceptance.verify_release(**self.inputs)
        self.assertEqual(caught.exception.reason, "archive_invalid")

    def test_foreign_or_linked_artifact_is_not_accepted(self):
        original = self.inputs["public_key"]
        alias = self.root / "key-link"; alias.symlink_to(original)
        with self.assertRaises(SetupError):
            acceptance.verify_release(**{**self.inputs, "public_key": alias})
        original.chmod(0o644)
        with self.assertRaises(SetupError):
            acceptance.verify_release(**self.inputs)
        self.verifier.assert_not_called()


class ProductionCommandTests(unittest.TestCase):
    def setUp(self):
        self.parser = argparse.ArgumentParser()
        acceptance.add_parser(self.parser.add_subparsers(dest="command", required=True))
        self.base = ["production-acceptance", "--state-dir", "/tmp/explicit-installation", "--scope", "desk"]

    def args(self, *extra):
        return self.parser.parse_args([*self.base, *extra])

    def test_default_inspection_prints_incomplete_result_and_requires_target(self):
        report = {**acceptance._base("desk"), "status": "target_required"}
        output = io.StringIO()
        with mock.patch.object(acceptance.platform, "system", return_value="Linux"), \
                mock.patch.object(acceptance.os, "geteuid", return_value=1000), \
                mock.patch.object(acceptance, "inspect", return_value=report) as inspect, \
                mock.patch.object(acceptance, "mac_backend") as mac, contextlib.redirect_stdout(output), \
                self.assertRaises(ActionRequired):
            acceptance.run(self.args(), None)
        inspect.assert_called_once_with("/tmp/explicit-installation", "desk", offline=False)
        mac.assert_not_called()
        self.assertEqual(json.loads(output.getvalue()), report)

    def test_mac_lifecycle_must_be_the_explicit_action(self):
        for action, exercise in (("mac-inspect", False), ("mac-lifecycle", True)):
            with self.subTest(action=action), \
                    mock.patch.object(acceptance.platform, "system", return_value="Darwin"), \
                    mock.patch.object(acceptance.os, "geteuid", return_value=1000), \
                    mock.patch.object(acceptance, "mac_backend", return_value={"status": "observed"}) as mac, \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(acceptance.run(self.args("--action", action), None), 0)
                mac.assert_called_once_with("/tmp/explicit-installation", Path(acceptance.__file__).resolve().parents[1],
                                            "desk", exercise=exercise)

    def test_incomplete_signature_inputs_or_unrelated_extra_flags_refuse_before_actions(self):
        cases = [("--action", "verify-release"), ("--manifest", "x"), ("--action", "mac-inspect", "--offline"),
                 ("--action", "verify-release", "--manifest", "m", "--signature", "s", "--archive", "a",
                  "--public-key", "k", "--fingerprint", "A" * 40, "--offline")]
        with mock.patch.object(acceptance.platform, "system", return_value="Linux"), \
                mock.patch.object(acceptance.os, "geteuid", return_value=1000), \
                mock.patch.object(acceptance, "verify_release") as verify, \
                mock.patch.object(acceptance, "inspect") as inspect, mock.patch.object(acceptance, "mac_backend") as mac:
            for extra in cases:
                with self.subTest(extra=extra), self.assertRaises(SetupError):
                    acceptance.run(self.args(*extra), None)
            verify.assert_not_called(); inspect.assert_not_called(); mac.assert_not_called()

    def test_unsupported_host_or_root_does_not_dispatch(self):
        for system, uid in (("Windows", 1000), ("Darwin", 0), ("Linux", 0)):
            with self.subTest(system=system, uid=uid), \
                    mock.patch.object(acceptance.platform, "system", return_value=system), \
                    mock.patch.object(acceptance.os, "geteuid", return_value=uid), \
                    mock.patch.object(acceptance, "inspect") as inspect, self.assertRaises(ActionRequired):
                acceptance.run(self.args(), None)
            inspect.assert_not_called()

    def test_mac_wrapper_calls_packaged_validator_and_default_is_readonly(self):
        loader = mock.Mock(); spec = types.SimpleNamespace(loader=loader)
        module = types.SimpleNamespace(run_acceptance=mock.Mock(return_value={"status": "target_required"}))
        with mock.patch.object(acceptance.importlib.util, "spec_from_file_location", return_value=spec) as make_spec, \
                mock.patch.object(acceptance.importlib.util, "module_from_spec", return_value=module):
            result = acceptance.mac_backend("/tmp/install", "/tmp/toolkit", "audit")
        make_spec.assert_called_once_with("red_magic_mac_backend_acceptance", Path("/tmp/toolkit/packaging/validate_macos_backend.py"))
        loader.exec_module.assert_called_once_with(module)
        module.run_acceptance.assert_called_once_with(Path("/tmp/install"), Path("/tmp/toolkit"), "audit", exercise_lifecycle=False)
        self.assertEqual(result, {"status": "target_required"})


if __name__ == "__main__":
    unittest.main()
