"""Candidate archive fidelity and failure boundaries; no signing is faked as acceptance."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock
import zipfile


ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("cgk_candidate_tests", ROOT / "packaging/build_candidate.py")
candidate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(candidate)


class CandidateBuildTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix="cgk-candidate-unit-")
        self.addCleanup(temporary.cleanup)
        self.folder = Path(temporary.name)
        self.source = self.folder / "source"
        self.source.mkdir(mode=0o700)
        for name in ("oneclick.py", "gateway.py", "easy.py"):
            (self.source / name).write_text('VERSION = "' + candidate.builder.VERSION + '"\n')
        for name in ("bootstrap.sh", "install.sh", "Start.command"):
            (self.source / name).write_text("#!/bin/sh\nexit 0\n")
        (self.source / "runtime").mkdir()
        (self.source / "runtime" / "private.py").write_text("NONSHIPPED_PRIVATE_SENTINEL")
        self.report_dir = self.folder / "report"
        self.report_dir.mkdir(mode=0o700)
        self.output = self.folder / "candidate"
        # Only archive/freshness boundaries use this stand-in gate result. The
        # actual verifier must separately finish real browser and signing work.
        self.report = {"status": "passed", "strict": True,
                       "source": candidate.verification.source_inventory(self.source)}

    def test_development_or_failed_report_cannot_build_candidate(self):
        for values in ({"status": "passed", "strict": False}, {"status": "failed", "strict": True}):
            file = self.report_dir / "report.json"
            file.write_text(json.dumps(values))
            file.chmod(0o600)
            with self.subTest(values=values), self.assertRaises(candidate.verification.VerificationError):
                candidate.build(self.source, self.report_dir, self.output)
            self.assertFalse(self.output.exists())

    def test_source_change_after_verification_refuses_candidate(self):
        (self.source / "easy.py").write_text("changed_after_validation = True\n")
        with mock.patch.object(candidate.verification, "read_verified_report", return_value=self.report), \
                self.assertRaises(candidate.verification.VerificationError):
            candidate.build(self.source, self.report_dir, self.output)
        self.assertFalse(self.output.exists())

    def test_source_changed_during_build_cannot_publish_old_evidence(self):
        original = candidate._zip
        def mutated(staged, output):
            original(staged, output)
            (self.source / "README.md").write_text("Added after validation\n")
        with mock.patch.object(candidate.verification, "read_verified_report", return_value=self.report), \
                mock.patch.object(candidate, "_zip", side_effect=mutated), \
                self.assertRaises(candidate.verification.VerificationError):
            candidate.build(self.source, self.report_dir, self.output)
        self.assertFalse(self.output.exists())
        self.assertFalse(list(self.folder.glob(".cgk-candidate-*")))

    def test_archive_bytes_match_and_ignored_runtime_data_is_never_bundled(self):
        with mock.patch.object(candidate.verification, "read_verified_report", return_value=self.report):
            result = candidate.build(self.source, self.report_dir, self.output)
        self.assertEqual(result["kind"], "unsigned-review-candidate")
        self.assertFalse(result["signed"])
        self.assertFalse(result["published_online"])
        self.assertEqual({file.name for file in self.output.iterdir()}, {
            "Red-Magic-Setup.run", "Red-Magic.zip", "SHA256SUMS", "candidate.json", "verification-report.json"})
        with zipfile.ZipFile(self.output / "Red-Magic.zip") as archive:
            for row in self.report["source"]["files"]:
                name = "red-magic/" + row["path"]
                self.assertEqual(archive.read(name), (self.source / row["path"]).read_bytes())
            self.assertFalse(any("runtime/" in name for name in archive.namelist()))
            self.assertTrue((archive.getinfo("red-magic/Start.command").external_attr >> 16) & 0o111)
        for file in self.output.iterdir():
            self.assertEqual(file.stat().st_nlink, 1)
        self.assertEqual(self.output.stat().st_mode & 0o777, 0o700)

    def test_existing_or_symlinked_destination_is_never_overwritten(self):
        self.output.mkdir(mode=0o700)
        preserved = self.output / "keep"
        preserved.write_text("existing")
        linked = self.folder / "linked"
        linked.symlink_to(self.output, target_is_directory=True)
        for output in (self.output, linked / "new-child", self.source / "nested"):
            with self.subTest(output=output), \
                    mock.patch.object(candidate.verification, "read_verified_report", return_value=self.report), \
                    self.assertRaises(candidate.CandidateError):
                candidate.build(self.source, self.report_dir, output)
        self.assertEqual(preserved.read_text(), "existing")
        self.assertFalse((self.output / "new-child").exists())


if __name__ == "__main__":
    unittest.main()
