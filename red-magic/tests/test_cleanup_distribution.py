"""Pinned cleanup resources survive both distribution formats and persistence."""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
from pathlib import Path
import shutil
import tarfile
import tempfile
import unittest
import zipfile

import oneclick


ROOT = Path(__file__).resolve().parents[1]
BUNDLE = ROOT / "integrations/claude_cleanup"
COMMIT = "5a6848ffd3c2b4f6705aa18547117ed1b1bf05cb"
PINNED = {
    "SKILL.md": "015609bd9307993a3e4c65c51922e28320e9a640ed123309bb3a8df9edc59ce5",
    "scripts/claude_cleanup.py": "82ab27aa14c83773a1d7246667f3d2f7019a2bba8ea2d5e59c859050171ad7de",
    "references/context-slim.md": "1e0589ed42262142d6ef33280b9e95484faea8eafdd049bb3d833e1729e2bdb9",
    "LICENSE": "789f881ee4ad00af42299de0d7af7c85443fa8280ec8048af1aedf117a035759",
    "upstream_tests/test_claude_cleanup.py": "aeb5d615a30d14b518cbf86bdc76a8c92172f77e7ffc8462f9c7f52520693e4d",
}


def _module(name, relative):
    spec = importlib.util.spec_from_file_location(name, ROOT / relative)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


_builder = _module("red_magic_cleanup_builder", "packaging/build_oneclick.py")
_candidate = _module("red_magic_cleanup_candidate", "packaging/build_candidate.py")


class CleanupDistributionTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.source = self.root / "source"
        self.source.mkdir(mode=0o700)
        for name in ("oneclick.py", "gateway.py", "bootstrap.sh", "install.sh", "easy.py"):
            (self.source / name).write_text("# non-executable test fixture\n")
        shutil.copytree(BUNDLE, self.source / "integrations/claude_cleanup",
                        ignore=shutil.ignore_patterns("__pycache__"))

    def test_original_resources_and_mit_notice_match_the_reviewed_commit(self):
        metadata = json.loads((BUNDLE / "source.json").read_text())
        self.assertEqual(metadata["repository"], "suyuan2022/suyuan-skill")
        self.assertEqual(metadata["commit"], COMMIT)
        self.assertEqual(metadata["license"], "MIT")
        self.assertIs(metadata["modified"], False)
        self.assertEqual({item["path"]: item["sha256"] for item in metadata["files"]}, PINNED)
        for item in metadata["files"]:
            with self.subTest(resource=item["path"]):
                data = (BUNDLE / item["path"]).read_bytes()
                self.assertEqual(len(data), item["bytes"])
                self.assertEqual(hashlib.sha256(data).hexdigest(), PINNED[item["path"]])
        self.assertIn("MIT License", (BUNDLE / "LICENSE").read_text())
        self.assertIn("Copyright", (BUNDLE / "LICENSE").read_text())

    def test_run_and_zip_preserve_all_pinned_resources_without_adjacent_private_files(self):
        for relative in ("private.json", "private.md", "references/private.md"):
            (self.source / "integrations/claude_cleanup" / relative).write_text("PRIVATE_NOT_SHIPPED")
        run = self.root / "Red-Magic-Setup.run"
        zipped = self.root / "Red-Magic.zip"
        _builder.build(self.source, run)
        _candidate._zip(self.source, zipped)
        payload = run.read_bytes().split(b"\n__CGK_PAYLOAD__\n", 1)[1]
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive, zipfile.ZipFile(zipped) as zip_archive:
            tar_names, zip_names = archive.getnames(), zip_archive.namelist()
            for relative in (*PINNED, "source.json"):
                name = "red-magic/integrations/claude_cleanup/" + relative
                expected = (BUNDLE / relative).read_bytes()
                with self.subTest(resource=relative):
                    with archive.extractfile(name) as member:
                        self.assertEqual(member.read(), expected)
                    self.assertEqual(zip_archive.read(name), expected)
            for relative in ("private.json", "private.md", "references/private.md"):
                name = "red-magic/integrations/claude_cleanup/" + relative
                self.assertNotIn(name, tar_names)
                self.assertNotIn(name, zip_names)

    def test_installer_persists_entire_skill_with_private_permissions(self):
        paths = _builder.source_files(self.source)
        manifest = "".join(hashlib.sha256((self.source / name).read_bytes()).hexdigest()
                           + "  " + name.as_posix() + "\n" for name in paths)
        (self.source / "SHA256SUMS").write_text(manifest)
        target = self.root / "installed"
        oneclick.persist_source("client", source=self.source, destination=target)
        # Reopening the same verified installation is idempotent.
        self.assertEqual(oneclick.persist_source("client", source=self.source, destination=target), str(target))
        for relative in (*PINNED, "source.json"):
            saved = target / "integrations/claude_cleanup" / relative
            with self.subTest(resource=relative):
                self.assertEqual(saved.read_bytes(), (BUNDLE / relative).read_bytes())
                self.assertEqual(saved.stat().st_mode & 0o777, 0o600)

    def test_partial_skill_bundle_cannot_be_published(self):
        license_file = self.source / "integrations/claude_cleanup/LICENSE"
        license_file.unlink()
        for build in (lambda: _builder.build(self.source, self.root / "incomplete.run"),
                      lambda: _candidate._zip(self.source, self.root / "incomplete.zip")):
            with self.assertRaisesRegex((_builder.BuildError, _candidate.builder.BuildError), "资源不完整"):
                build()


if __name__ == "__main__":
    unittest.main()
