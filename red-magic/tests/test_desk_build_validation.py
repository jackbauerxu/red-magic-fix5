"""Receipt integrity for the fixed-source build coordinator (explicit stubs).

These tests never download packages or claim a native build. A separate invocation
of packaging/validate_desk_build.py is required for actual TypeScript/Vite evidence.
"""
import contextlib
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("rm_desk_build_validation", ROOT / "packaging/validate_desk_build.py")
build = importlib.util.module_from_spec(spec)
spec.loader.exec_module(build)


class DeskBuildValidationTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.output = self.root / "build"

    @contextlib.contextmanager
    def fixed_source_fixture(self, *, compile_error=None):
        lock = b'{"lockfileVersion":3}\n'
        import hashlib
        digest = hashlib.sha256(lock).hexdigest()
        source_hashes = {"package-lock.json": digest}

        def extract(raw, destination):
            (destination / "package-lock.json").write_bytes(lock)
            (destination / "package-lock.json").chmod(0o600)

        def compile_(source, home, **kwargs):
            if compile_error:
                raise compile_error
            web = source / "apps/server/web"
            web.mkdir(parents=True, mode=0o700)
            (web / "index.html").write_text("<title>explicit build fixture</title>")
            (web / "index.html").chmod(0o600)
            return "v24.0.0"

        with mock.patch.object(build.cc_desk, "_archive", return_value=b"explicit verified archive fixture"), \
                mock.patch.object(build.cc_desk, "_extract", side_effect=extract), \
                mock.patch.object(build.cc_desk, "patch_source", return_value=source_hashes), \
                mock.patch.object(build.cc_desk, "_build_source", side_effect=compile_) as command, \
                mock.patch.dict(build.cc_desk.METADATA, {"source_hashes": source_hashes}):
            yield command

    def test_existing_output_is_preserved_before_archive_or_command(self):
        self.output.mkdir(mode=0o700)
        (self.output / "original").write_text("retain evidence")
        with mock.patch.object(build.cc_desk, "_archive") as archive:
            with self.assertRaises(build.DeskBuildError):
                build.validate(output=self.output)
        archive.assert_not_called()
        self.assertEqual((self.output / "original").read_text(), "retain evidence")

    def test_source_and_nested_output_are_rejected_without_creation(self):
        with mock.patch.object(build.cc_desk, "_archive") as archive:
            for output in (ROOT, ROOT / "should-not-be-created-by-build"):
                with self.subTest(output=output), self.assertRaises(build.DeskBuildError):
                    build.validate(output=output)
        archive.assert_not_called()
        self.assertFalse((ROOT / "should-not-be-created-by-build").exists())

    def test_bad_pinned_archive_stops_before_patch_or_dependency_install(self):
        with mock.patch.object(build.cc_desk, "_archive", side_effect=build.cc_desk.DeskError("固定版本源码 SHA256 不匹配")), \
                mock.patch.object(build.cc_desk, "patch_source") as patch, \
                mock.patch.object(build.cc_desk, "_build_source") as command:
            record = build.validate(output=self.output)
        self.assertEqual(record["status"], "failed")
        self.assertFalse(record["archive_verified"])
        self.assertFalse(record["build_verified_this_release"])
        patch.assert_not_called()
        command.assert_not_called()
        self.assertEqual(json.loads((self.output / "result.json").read_bytes())["status"], "failed")

    def test_command_failure_cannot_produce_pass_or_claim_unknown_partial_stages(self):
        with self.fixed_source_fixture(compile_error=build.cc_desk.DeskError("类型检查未完成")):
            record = build.validate(output=self.output)
        self.assertEqual(record["status"], "failed")
        for name in ("npm_ci_executed", "typescript_executed", "vite_executed", "build_verified_this_release"):
            self.assertFalse(record[name])
        self.assertTrue(record["adapter_applied"])
        self.assertFalse(record["service_started"])
        self.assertFalse(record["model_called"])

    def test_adapter_changed_during_build_invalidates_otherwise_successful_commands(self):
        with self.fixed_source_fixture(), \
                mock.patch.object(build, "input_identity", side_effect=[{"adapter": "before"}, {"adapter": "after"}]):
            record = build.validate(output=self.output)
        self.assertEqual(record["status"], "failed")
        self.assertTrue(record["typescript_executed"])
        self.assertFalse(record["inputs_unchanged"])
        self.assertFalse(record["build_verified_this_release"])

    def test_fixture_receipt_binds_web_bytes_and_does_not_claim_customer_acceptance(self):
        with self.fixed_source_fixture() as command:
            record = build.validate(output=self.output)
        self.assertEqual(record["status"], "passed")
        self.assertTrue(record["build_verified_this_release"])
        command.assert_called_once()
        self.assertEqual([row["path"] for row in record["web_files"]], ["index.html"])
        self.assertIn("apps/server/web/index.html", record["source_and_web_hashes"])
        for name in ("package_lifecycle_scripts_executed", "customer_instance_prepared", "provider_credentials_read",
                     "model_called", "service_started", "electron_binary_built", "production_signed", "receipt_is_signed"):
            self.assertFalse(record[name])
        self.assertEqual((self.output / "result.json").stat().st_mode & 0o777, 0o600)
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o700)


if __name__ == "__main__":
    unittest.main()
