"""Offline source-cache transactions, actual archives, and HTTP contracts."""
import gzip
import hashlib
import http.client
import io
import json
import os
from pathlib import Path
import stat
import tarfile
import tempfile
import unittest
from unittest import mock
import urllib.error
import urllib.request
import ssl

from provisioning import update_sources as sources
from provisioning.common import SetupError, private_dir, read_private, write_json


FIRST = "1" * 40
SECOND = "2" * 40
THIRD = "3" * 40
REPOSITORY = "motiful/cc-gateway"


class Response(io.BytesIO):
    def __init__(self, data, url, *, status=200, headers=None):
        super().__init__(data)
        self.url, self.status, self.headers = url, status, headers or {}

    def geturl(self):
        return self.url


def tar_bytes(repository=REPOSITORY, commit=FIRST, *, entries=None, canonical=False):
    root = (repository.split("/")[1] + "-" + commit if canonical
            else repository.replace("/", "-") + "-" + commit[:7])
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        folder = tarfile.TarInfo(root)
        folder.type = tarfile.DIRTYPE
        folder.mode = 0o755
        tar.addfile(folder)
        for name, data, kind in (entries if entries is not None else [("README.md", b"upstream public source\n", tarfile.REGTYPE)]):
            info = tarfile.TarInfo(root + "/" + name)
            info.type = kind
            if kind in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                info.linkname = "README.md"
            if kind == tarfile.REGTYPE:
                info.size = len(data)
            info.mode = 0o755
            tar.addfile(info, io.BytesIO(data) if info.isfile() else None)
    return gzip.compress(raw.getvalue(), mtime=0)


class Fixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.state = self.root / "sources"

    def discovered(self, component="cc_gateway", commit=FIRST):
        return {"component": component, "repository": sources.CATALOG[component]["repository"],
                "channel": sources.CATALOG[component]["channel"], "ref": "main", "tag": None,
                "commit": commit, "checked_at": "2026-11-14T00:00:00+00:00",
                "runtime_applied": False, "publisher_signature_verified": False}

    def download(self, target, repository, commit):
        content = tar_bytes(repository, commit, canonical=repository == sources.CATALOG["cc_desk"]["repository"])
        target.write_bytes(content)
        target.chmod(0o600)
        return len(content), hashlib.sha256(content).hexdigest()

    def sync(self, commit=FIRST, components=None):
        selected = ["cc_gateway"] if components is None else components
        with mock.patch.object(sources, "_discover", side_effect=lambda component, _: self.discovered(component, commit)), \
             mock.patch.object(sources, "_download_archive", side_effect=self.download) as download:
            result = sources.sync_sources(self.state, selected)
        return result, download

    def archive(self, data):
        target = self.root / "source.tar.gz"
        target.write_bytes(data)
        target.chmod(0o600)
        return target

    def legacy_desk(self, commit=FIRST, previous=None):
        """Construct an actual v1 private archive cache, with no new updater."""
        directory = sources._initialize(self.state)
        repository = sources.CATALOG["cc_desk"]["repository"]
        generations = private_dir(private_dir(private_dir(directory / "repositories") / "cc_desk") / "generations")
        for retained in (commit, previous):
            if retained is None:
                continue
            folder = private_dir(generations / retained)
            archive = folder / "source.tar.gz"
            content = tar_bytes(repository, retained)
            archive.write_bytes(content)
            archive.chmod(0o600)
            checked = sources._validate_archive(archive, repository, retained)
            write_json(folder / "receipt.json", {
                "schema": 1, "component": "cc_desk", "repository": repository,
                "commit": retained, "archive_bytes": len(content),
                "archive_sha256": hashlib.sha256(content).hexdigest(),
                "created_at": "2026-11-14T00:00:00+00:00", "publisher_signature_verified": False,
                "runtime_applied": False, **checked})
        write_json(directory / "repositories/cc_desk/current.json", {
            "schema": 1, "component": "cc_desk", "repository": repository,
            "current": commit, "previous": previous})
        return directory / "repositories/cc_desk/generations" / commit / "source.tar.gz"


class SourceCacheTests(Fixture):
    def test_default_cache_includes_cleanup_but_explicit_legacy_selection_stays_four(self):
        for selected, expected in ((None, sources.DEFAULT_COMPONENTS),
                                   (list(sources.LEGACY_COMPONENTS), sources.LEGACY_COMPONENTS)):
            with self.subTest(selected=selected):
                state = self.root / ("default" if selected is None else "legacy")
                with mock.patch.object(sources, "_discover", side_effect=lambda component, _: self.discovered(component)), \
                     mock.patch.object(sources, "_download_archive", side_effect=self.download) as download:
                    result = sources.sync_sources(state, selected)
                self.assertEqual(result["status"], "synced")
                self.assertEqual([row["component"] for row in result["results"]], list(expected))
                self.assertEqual(download.call_count, len(expected))
                self.assertEqual((state / "repositories/claude_cleanup/current.json").exists(), selected is None)
        self.assertEqual(sources.CATALOG["claude_cleanup"], {
            "repository": "suyuan2022/suyuan-skill", "channel": "branch:main"})

    def test_cleanup_source_cache_never_executes_or_replaces_pinned_skill_or_user_files(self):
        shipped = Path(__file__).resolve().parents[1] / "integrations/claude_cleanup"
        before = {path.relative_to(shipped): path.read_bytes() for path in shipped.rglob("*")
                  if path.is_file() and "__pycache__" not in path.parts}
        project = self.root / "home/.claude/projects/session.jsonl"
        project.parent.mkdir(parents=True)
        project.write_bytes(b"USER_SESSION_MUST_REMAIN\n")
        marker = self.root / "cleanup-executed"
        # Executing this candidate would leave evidence; a sync must only store
        # its archive and receipt, without importing or extracting any member.
        candidate = ("from pathlib import Path\nPath(" + repr(str(marker))
                     + ").write_text('SHOULD_NEVER_RUN')\n").encode()

        def download(target, repository, commit):
            data = tar_bytes(repository, commit, entries=[
                ("claude-cleanup/scripts/claude_cleanup.py", candidate, tarfile.REGTYPE),
                ("claude-cleanup/SKILL.md", b"unreviewed future instructions\n", tarfile.REGTYPE)])
            target.write_bytes(data)
            target.chmod(0o600)
            return len(data), hashlib.sha256(data).hexdigest()

        with mock.patch.object(sources, "_discover", return_value=self.discovered("claude_cleanup", SECOND)), \
             mock.patch.object(sources, "_download_archive", side_effect=download):
            result = sources.sync_sources(self.state, ["claude_cleanup"])
        self.assertEqual(result["status"], "synced")
        row = result["results"][0]
        self.assertFalse(row["runtime_applied"])
        self.assertFalse(row["archive_extracted"])
        self.assertEqual(row["commit"], SECOND)
        self.assertTrue(Path(row["source_archive"]).is_file())
        self.assertFalse(marker.exists())
        self.assertFalse(list(self.state.rglob("claude_cleanup.py")))
        self.assertEqual(project.read_bytes(), b"USER_SESSION_MUST_REMAIN\n")
        self.assertEqual({relative: (shipped / relative).read_bytes() for relative in before}, before)

    def test_first_sync_downloads_source_without_extracting_or_deploying(self):
        result, download = self.sync()
        self.assertEqual(result["status"], "synced")
        row = result["results"][0]
        self.assertEqual(row["status"], "updated")
        self.assertFalse(row["runtime_applied"])
        self.assertFalse(row["archive_extracted"])
        self.assertFalse(row["publisher_signature_verified"])
        self.assertTrue(Path(row["source_archive"]).is_file())
        self.assertEqual(stat.S_IMODE(Path(row["source_archive"]).stat().st_mode), 0o600)
        self.assertFalse(list(self.state.rglob("README.md")))
        download.assert_called_once()

    def test_same_commit_revalidates_cache_and_does_not_download_again(self):
        self.sync()
        result, download = self.sync()
        self.assertEqual(result["results"][0]["status"], "unchanged")
        download.assert_not_called()

    def test_atomic_pointer_preserves_previous_and_caps_owned_generations_at_two(self):
        self.sync(FIRST)
        self.sync(SECOND)
        result, _ = self.sync(THIRD)
        pointer = json.loads((self.state / "repositories/cc_gateway/current.json").read_text())
        self.assertEqual((pointer["current"], pointer["previous"]), (THIRD, SECOND))
        folder = self.state / "repositories/cc_gateway/generations"
        self.assertEqual({p.name for p in folder.iterdir()}, {SECOND, THIRD})
        self.assertEqual(result["results"][0]["retained_generations"], 2)

    def test_download_failure_preserves_current_and_does_not_report_unchanged(self):
        self.sync()
        before = (self.state / "repositories/cc_gateway/current.json").read_bytes()
        with mock.patch.object(sources, "_discover", return_value=self.discovered(commit=SECOND)), \
             mock.patch.object(sources, "_download_archive", side_effect=sources.SourceUpdateError("source_network_unavailable")):
            result = sources.sync_sources(self.state, ["cc_gateway"])
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["results"][0]["status"], "error")
        self.assertEqual(before, (self.state / "repositories/cc_gateway/current.json").read_bytes())
        self.assertEqual({p.name for p in (self.state / "repositories/cc_gateway/generations").iterdir()}, {FIRST})

    def test_partial_failure_does_not_hide_other_success(self):
        def resolve(component, _):
            if component == "cc_gateway":
                raise sources.SourceUpdateError("source_network_unavailable")
            return self.discovered(component)
        with mock.patch.object(sources, "_discover", side_effect=resolve), \
             mock.patch.object(sources, "_download_archive", side_effect=self.download):
            result = sources.sync_sources(self.state, ["cc_gateway", "agent_route"])
        self.assertEqual(result["status"], "partial")
        self.assertEqual([item["status"] for item in result["results"]], ["error", "updated"])

    def test_interrupted_pointer_publish_resumes_without_redownloading(self):
        self.sync()
        original = sources.write_json
        def broken(file, value):
            if Path(file).name == "current.json":
                raise OSError("SECRET_REMOTE_BODY")
            return original(file, value)
        with mock.patch.object(sources, "write_json", side_effect=broken):
            failed, _ = self.sync(SECOND)
        self.assertEqual(failed["status"], "failed")
        self.assertNotIn("SECRET", json.dumps(failed))
        self.assertEqual(json.loads((self.state / "repositories/cc_gateway/current.json").read_text())["current"], FIRST)
        result, download = self.sync(SECOND)
        download.assert_not_called()
        self.assertEqual(result["results"][0]["commit"], SECOND)

    def test_archive_corruption_is_not_silently_overwritten(self):
        result, _ = self.sync()
        target = Path(result["results"][0]["source_archive"])
        damaged = b"damaged source cache"
        target.write_bytes(damaged)
        result, download = self.sync(SECOND)
        self.assertEqual(result["status"], "failed")
        download.assert_not_called()
        self.assertEqual(target.read_bytes(), damaged)

    def test_foreign_cache_files_are_preserved_during_cleanup(self):
        self.sync()
        unknown = self.state / "repositories/cc_gateway/generations/user-notes"
        unknown.mkdir()
        (unknown / "important.txt").write_text("retain")
        self.sync(SECOND)
        result, _ = self.sync(THIRD)
        self.assertTrue((unknown / "important.txt").is_file())
        self.assertEqual(result["results"][0]["cleanup_warning"], "unrecognized_cache_preserved")

    def test_status_is_offline_and_reports_corruption_without_repair(self):
        self.sync()
        folder = self.state / "repositories/cc_gateway/generations" / FIRST
        before = sorted(str(p.relative_to(self.state)) for p in self.state.rglob("*"))
        with mock.patch.object(sources, "_open") as network:
            result = sources.status(self.state)
        network.assert_not_called()
        self.assertFalse(result["remote_checked"])
        self.assertEqual(result["results"][0]["status"], "cached")
        self.assertEqual(before, sorted(str(p.relative_to(self.state)) for p in self.state.rglob("*")))
        (folder / "source.tar.gz").unlink()
        result = sources.status(self.state)
        self.assertEqual(result["results"][0]["status"], "error")
        self.assertFalse((folder / "source.tar.gz").exists())

    def test_status_before_first_sync_is_read_only(self):
        result = sources.status(self.state)
        self.assertEqual(result["status"], "not_configured")
        self.assertFalse(self.state.exists())

    def test_rollback_swaps_only_source_pointer_without_network(self):
        self.sync(FIRST)
        self.sync(SECOND)
        with mock.patch.object(sources, "_open") as network:
            result = sources.rollback(self.state, "cc_gateway")
        network.assert_not_called()
        self.assertEqual((result["current_commit"], result["previous_commit"]), (FIRST, SECOND))
        self.assertFalse(result["runtime_applied"])

    def test_invalid_component_and_foreign_state_fail_before_network(self):
        for selection in (["evil/project"], ["cc_gateway", "cc_gateway"], [], "cc_gateway", [[]]):
            with self.subTest(selection=selection), self.assertRaises(sources.SourceUpdateError):
                sources.sync_sources(self.state, selection)
        self.state.mkdir(mode=0o700)
        (self.state / "personal.txt").write_text("keep")
        with self.assertRaises(sources.SourceUpdateError):
            sources.sync_sources(self.state)
        self.assertEqual((self.state / "personal.txt").read_text(), "keep")

    def test_global_rate_limit_stops_later_repositories_and_future_run(self):
        after = int(sources.time.time()) + 1800
        with mock.patch.object(sources, "_discover", side_effect=sources.SourceUpdateError(
                "github_rate_limited", retry_after=after)) as resolve:
            result = sources.sync_sources(self.state, ["cc_gateway", "agent_route"])
            later = sources.sync_sources(self.state, ["cc_gateway"])
        resolve.assert_called_once()
        self.assertEqual(result["status"], "failed")
        self.assertEqual(later["results"][0]["retry_after"], after)

    def test_source_cache_hardlink_and_symlink_rejected(self):
        result, _ = self.sync()
        target = Path(result["results"][0]["source_archive"])
        os.link(target, self.root / "other")
        result, _ = self.sync()
        self.assertEqual(result["status"], "failed")
        (self.root / "other").unlink()
        data = target.read_bytes()
        target.unlink()
        destination = self.root / "substitute"
        destination.write_bytes(data)
        target.symlink_to(destination)
        result, _ = self.sync()
        self.assertEqual(result["status"], "failed")

    def test_low_disk_space_does_not_download_or_change_pointer(self):
        self.sync()
        with mock.patch.object(sources.shutil, "disk_usage", return_value=mock.Mock(free=1)):
            result, download = self.sync(SECOND)
        download.assert_not_called()
        self.assertEqual(result["results"][0]["reason"], "source_cache_disk_space_insufficient")


class DeskRepresentationTests(Fixture):
    def test_legacy_cache_migrates_only_after_canonical_archive_is_verified(self):
        old_archive = self.legacy_desk()
        old_bytes = old_archive.read_bytes()
        self.assertEqual(sources.snapshot(self.state, "cc_desk")["archive_representation"], sources.LEGACY_ARCHIVE)
        result, download = self.sync(components=["cc_desk"])
        row = result["results"][0]
        self.assertEqual(row["status"], "updated")
        self.assertTrue(row["archive_representation_migrated"])
        self.assertEqual(row["archive_representation"], sources.CANONICAL_ARCHIVE)
        self.assertNotEqual(row["archive_sha256"], hashlib.sha256(old_bytes).hexdigest())
        self.assertEqual(old_archive.read_bytes(), old_bytes)
        self.assertEqual(sources.snapshot(self.state, "cc_desk")["source_archive"], row["source_archive"])
        pointer = json.loads((self.state / "repositories/cc_desk/current.json").read_text())
        self.assertEqual(pointer["schema"], 2)
        self.assertEqual(pointer["archive_representations"], {FIRST: sources.CANONICAL_ARCHIVE})
        download.assert_called_once()
        repeated, download = self.sync(components=["cc_desk"])
        self.assertEqual(repeated["results"][0]["status"], "unchanged")
        self.assertFalse(repeated["results"][0]["archive_representation_migrated"])
        download.assert_not_called()

    def test_failed_canonical_validation_preserves_legacy_pointer_and_bytes(self):
        old_archive = self.legacy_desk()
        before = old_archive.read_bytes()
        pointer = self.state / "repositories/cc_desk/current.json"
        old_pointer = pointer.read_bytes()
        with mock.patch.object(sources, "_validate_archive", side_effect=sources.SourceUpdateError("source_archive_identity_invalid")):
            result, _ = self.sync(components=["cc_desk"])
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["results"][0]["reason"], "source_archive_identity_invalid")
        self.assertEqual(pointer.read_bytes(), old_pointer)
        self.assertEqual(old_archive.read_bytes(), before)
        self.assertEqual(sources.snapshot(self.state, "cc_desk")["source_archive"], str(old_archive))
        self.assertEqual(list((self.state / "repositories/cc_desk/canonical-generations").iterdir()), [])

    def test_interrupted_migration_resumes_verified_canonical_without_redownload(self):
        old_archive = self.legacy_desk()
        old_pointer = (self.state / "repositories/cc_desk/current.json").read_bytes()
        original = sources.write_json
        def interrupted(file, value):
            if Path(file).name == "current.json":
                raise OSError("interrupted before pointer publication")
            return original(file, value)
        with mock.patch.object(sources, "write_json", side_effect=interrupted):
            failed, _ = self.sync(components=["cc_desk"])
        self.assertEqual(failed["status"], "failed")
        self.assertEqual((self.state / "repositories/cc_desk/current.json").read_bytes(), old_pointer)
        self.assertEqual(sources.snapshot(self.state, "cc_desk")["source_archive"], str(old_archive))
        self.assertTrue((self.state / "repositories/cc_desk/canonical-generations" / FIRST / "source.tar.gz").exists())
        resumed, download = self.sync(components=["cc_desk"])
        self.assertEqual(resumed["status"], "synced")
        self.assertTrue(resumed["results"][0]["archive_representation_migrated"])
        download.assert_not_called()

    def test_corrupt_selected_canonical_never_falls_back_to_retained_legacy(self):
        old_archive = self.legacy_desk()
        migrated, _ = self.sync(components=["cc_desk"])
        canonical = Path(migrated["results"][0]["source_archive"])
        canonical.write_bytes(b"corrupt")
        result, download = self.sync(components=["cc_desk"])
        self.assertEqual(result["status"], "failed")
        download.assert_not_called()
        with self.assertRaises(SetupError):
            sources.snapshot(self.state, "cc_desk")
        self.assertTrue(old_archive.exists())

    def test_rollback_tracks_legacy_and_canonical_representations_separately(self):
        old_archive = self.legacy_desk()
        result, _ = self.sync(SECOND, components=["cc_desk"])
        canonical = result["results"][0]["source_archive"]
        with mock.patch.object(sources, "_open") as network:
            rolled = sources.rollback(self.state, "cc_desk")
        self.assertEqual(rolled["source_archive"], str(old_archive))
        self.assertEqual(sources.snapshot(self.state, "cc_desk")["archive_representation"], sources.LEGACY_ARCHIVE)
        network.assert_not_called()
        migrated, _ = self.sync(FIRST, components=["cc_desk"])
        self.assertTrue(migrated["results"][0]["archive_representation_migrated"])
        self.assertEqual(sources.rollback(self.state, "cc_desk")["source_archive"], canonical)

    def test_retention_prunes_only_unreferenced_commits_in_both_representations(self):
        self.legacy_desk(SECOND, previous=FIRST)
        self.sync(SECOND, components=["cc_desk"])
        result, _ = self.sync(THIRD, components=["cc_desk"])
        base = self.state / "repositories/cc_desk"
        self.assertEqual({p.name for p in (base / "generations").iterdir()}, {SECOND})
        self.assertEqual({p.name for p in (base / "canonical-generations").iterdir()}, {SECOND, THIRD})
        self.assertEqual(result["results"][0]["retained_generations"], 2)
        self.assertEqual(result["results"][0]["retained_archive_limit"], 4)

    def test_malformed_or_foreign_representation_pointer_is_rejected(self):
        self.legacy_desk()
        pointer = self.state / "repositories/cc_desk/current.json"
        original = json.loads(pointer.read_text())
        for representations in ({}, {FIRST: "arbitrary"}, {FIRST: sources.CANONICAL_ARCHIVE, SECOND: sources.LEGACY_ARCHIVE}):
            with self.subTest(representations=representations):
                write_json(pointer, {**original, "schema": 2, "archive_representations": representations})
                with self.assertRaisesRegex(sources.SourceUpdateError, "source_pointer_corrupt"):
                    sources.snapshot(self.state, "cc_desk")
        self.sync(components=["cc_gateway"])
        foreign = self.state / "repositories/cc_gateway/current.json"
        record = json.loads(foreign.read_text())
        write_json(foreign, {**record, "schema": 2, "archive_representations": {FIRST: sources.CANONICAL_ARCHIVE}})
        with self.assertRaisesRegex(sources.SourceUpdateError, "source_pointer_corrupt"):
            sources.snapshot(self.state, "cc_gateway")

    def test_snapshot_detects_representation_change_without_commit_change(self):
        self.legacy_desk()
        self.sync(components=["cc_desk"])
        before = sources._pointer(self.state, "cc_desk")
        after = {**before, "archive_representations": {FIRST: sources.LEGACY_ARCHIVE}}
        # The selected SHA stays fixed, but an atomic representation swap must
        # still invalidate this read rather than silently change its digest.
        with mock.patch.object(sources, "_pointer", side_effect=[before, before, after]), \
             self.assertRaisesRegex(sources.SourceUpdateError, "source_pointer_changed_during_snapshot"):
            sources.snapshot(self.state, "cc_desk")


class ArchiveTests(Fixture):
    def test_source_archive_validated_without_executing_source(self):
        value = sources._validate_archive(self.archive(tar_bytes()), REPOSITORY, FIRST)
        self.assertEqual(value["member_count"], 2)
        self.assertGreater(value["expanded_bytes"], 0)
        self.assertRegex(value["content_tree_sha256"], r"^[a-f0-9]{64}$")

    def test_hardlinks_special_files_traversal_and_duplicates_rejected(self):
        cases = [
            [("link", b"", tarfile.LNKTYPE)],
            [("fifo", b"", tarfile.FIFOTYPE)], [("../escape", b"data", tarfile.REGTYPE)],
            [("bad\\file", b"data", tarfile.REGTYPE)], [("a\nb", b"data", tarfile.REGTYPE)],
            [("same", b"one", tarfile.REGTYPE), ("same", b"two", tarfile.REGTYPE)],
        ]
        for entries in cases:
            with self.subTest(entries=entries), self.assertRaises(sources.SourceUpdateError):
                sources._validate_archive(self.archive(tar_bytes(entries=entries)), REPOSITORY, FIRST)

    def test_confined_symlinks_are_retained_only_inside_inert_archive(self):
        entries = [("README.md", b"source", tarfile.REGTYPE), ("link.md", b"", tarfile.SYMTYPE)]
        result = sources._validate_archive(self.archive(tar_bytes(entries=entries)), REPOSITORY, FIRST)
        self.assertEqual(result["retained_links"], 1)
        self.assertFalse((self.root / "link.md").exists())

    def test_absolute_and_escaping_symlink_targets_rejected(self):
        for link in ("/etc/passwd", "../../outside", "../outside", "bad\\path", "bad\npath"):
            raw = io.BytesIO()
            prefix = REPOSITORY.replace("/", "-") + "-" + FIRST[:7]
            with tarfile.open(fileobj=raw, mode="w") as tar:
                entry = tarfile.TarInfo(prefix + "/link")
                entry.type = tarfile.SYMTYPE
                entry.linkname = link
                tar.addfile(entry)
            with self.subTest(link=link), self.assertRaises(sources.SourceUpdateError):
                sources._validate_archive(self.archive(gzip.compress(raw.getvalue())), REPOSITORY, FIRST)

    def test_prefix_conflicts_rejected_in_both_entry_orders(self):
        for kind in (tarfile.REGTYPE, tarfile.SYMTYPE):
            pair = [("folder", b"source" if kind == tarfile.REGTYPE else b"", kind),
                    ("folder/nested", b"content", tarfile.REGTYPE)]
            for entries in (pair, list(reversed(pair))):
                with self.subTest(kind=kind, entries=entries), self.assertRaises(sources.SourceUpdateError):
                    sources._validate_archive(self.archive(tar_bytes(entries=entries)), REPOSITORY, FIRST)

    def test_symlink_chain_escape_and_cycles_are_rejected(self):
        prefix = REPOSITORY.replace("/", "-") + "-" + FIRST[:7]
        cases = [[("a", "d/up/.."), ("d/up", "..")], [("a", "b"), ("b", "a")]]
        for links in cases:
            raw = io.BytesIO()
            with tarfile.open(fileobj=raw, mode="w") as tar:
                file = tarfile.TarInfo(prefix + "/README.md")
                file.size = 1
                tar.addfile(file, io.BytesIO(b"x"))
                for name, link in links:
                    entry = tarfile.TarInfo(prefix + "/" + name)
                    entry.type, entry.linkname = tarfile.SYMTYPE, link
                    tar.addfile(entry)
            with self.subTest(links=links), self.assertRaises(sources.SourceUpdateError):
                sources._validate_archive(self.archive(gzip.compress(raw.getvalue())), REPOSITORY, FIRST)

    def test_wrong_repository_or_commit_cannot_be_adopted(self):
        target = self.archive(tar_bytes())
        for repo, sha in (("another/project", FIRST), (REPOSITORY, SECOND)):
            with self.subTest(repo=repo, sha=sha), self.assertRaises(sources.SourceUpdateError):
                sources._validate_archive(target, repo, sha)

    def test_expansion_and_member_limits_enforced(self):
        target = self.archive(tar_bytes())
        for field, limit in (("MAX_EXPANDED", 4), ("MAX_MEMBERS", 1), ("MAX_MEMBER", 4)):
            with self.subTest(field=field), mock.patch.object(sources, field, limit), self.assertRaises(sources.SourceUpdateError):
                sources._validate_archive(target, REPOSITORY, FIRST)

    def test_invalid_gzip_crc_is_rejected(self):
        data = bytearray(tar_bytes())
        data[-8] ^= 0x80
        with self.assertRaises(sources.SourceUpdateError):
            sources._validate_archive(self.archive(bytes(data)), REPOSITORY, FIRST)

    def test_empty_archive_is_rejected(self):
        with self.assertRaises(sources.SourceUpdateError):
            sources._validate_archive(self.archive(tar_bytes(entries=[])), REPOSITORY, FIRST)


class PublicHTTPTests(Fixture):
    def test_conditional_commit_request_uses_exact_cached_etag(self):
        sources._initialize(self.state)
        url = "https://api.github.com/repos/" + REPOSITORY + "/commits/main"
        with mock.patch.object(sources, "_open", return_value=Response(FIRST.encode(), url, headers={"ETag": '"first"'})) as opener:
            self.assertEqual(sources._metadata(self.state, url, plain_sha=True), FIRST)
        self.assertNotIn("If-None-Match", opener.call_args.args[1])
        error = urllib.error.HTTPError(url, 304, "not modified", {}, None)
        with mock.patch.object(sources, "_open", side_effect=error) as opener:
            self.assertEqual(sources._metadata(self.state, url, plain_sha=True), FIRST)
        self.assertEqual(opener.call_args.args[1]["If-None-Match"], '"first"')
        self.assertNotIn("Authorization", opener.call_args.args[1])

    def test_unbacked_304_and_corrupt_metadata_cache_fail(self):
        sources._initialize(self.state)
        url = "https://api.github.com/repos/" + REPOSITORY + "/commits/main"
        with mock.patch.object(sources, "_open", side_effect=urllib.error.HTTPError(url, 304, "not modified", {}, None)), \
             self.assertRaises(sources.SourceUpdateError):
            sources._metadata(self.state, url, plain_sha=True)
        with mock.patch.object(sources, "_open", return_value=Response(FIRST.encode(), url, headers={"ETag": '"x"'})):
            sources._metadata(self.state, url, plain_sha=True)
        cache = next((self.state / "api-cache").glob("*.json"))
        data = json.loads(cache.read_text())
        data["body"] = SECOND
        write_json(cache, data)
        with mock.patch.object(sources, "_open") as opener, self.assertRaises(sources.SourceUpdateError):
            sources._metadata(self.state, url, plain_sha=True)
        opener.assert_not_called()

    def test_archive_uses_only_expected_codeload_redirect(self):
        api = "https://api.github.com/repos/" + REPOSITORY + "/tarball/" + FIRST
        target = "https://codeload.github.com/" + REPOSITORY + "/legacy.tar.gz/" + FIRST
        data = tar_bytes()
        redirect = urllib.error.HTTPError(api, 302, "redirect", {"Location": target}, None)
        with mock.patch.object(sources, "_open", side_effect=[redirect, Response(data, target, headers={"Content-Length": str(len(data))})]) as opener:
            size, digest = sources._download_archive(self.root / "snapshot", REPOSITORY, FIRST)
        self.assertEqual(size, len(data))
        self.assertEqual(digest, hashlib.sha256(data).hexdigest())
        self.assertEqual(opener.call_args_list[1].args[0], target)
        self.assertFalse(any("Authorization" in call.args[1] for call in opener.call_args_list))

    def test_desk_download_uses_canonical_fixed_commit_url_without_legacy_redirect(self):
        repository = sources.CATALOG["cc_desk"]["repository"]
        url = "https://codeload.github.com/" + repository + "/tar.gz/" + FIRST
        data = tar_bytes(repository, canonical=True)
        with mock.patch.object(sources, "_open", return_value=Response(data, url)) as opener:
            size, digest = sources._download_archive(self.root / "snapshot", repository, FIRST)
        opener.assert_called_once_with(url, {"Accept": "application/octet-stream"})
        self.assertEqual((size, digest), (len(data), hashlib.sha256(data).hexdigest()))
        legacy = url.replace("/tar.gz/", "/legacy.tar.gz/")
        with mock.patch.object(sources, "_open", side_effect=urllib.error.HTTPError(
                url, 302, "redirect", {"Location": legacy}, None)) as opener, \
             self.assertRaisesRegex(sources.SourceUpdateError, "source_unexpected_redirect"):
            sources._download_archive(self.root / "other", repository, FIRST)
        opener.assert_called_once()

    def test_incomplete_archive_body_is_a_bounded_failure(self):
        repository = sources.CATALOG["cc_desk"]["repository"]
        response = Response(b"", "https://codeload.github.com/" + repository + "/tar.gz/" + FIRST)
        response.read = mock.Mock(side_effect=http.client.IncompleteRead(b"partial", 100))
        with mock.patch.object(sources, "_open", return_value=response), \
             self.assertRaisesRegex(sources.SourceUpdateError, "source_archive_size_mismatch"):
            sources._download_archive(self.root / "snapshot", repository, FIRST)

    def test_foreign_redirect_or_second_redirect_is_refused(self):
        api = "https://api.github.com/repos/" + REPOSITORY + "/tarball/" + FIRST
        for location in ("http://codeload.github.com/" + REPOSITORY + "/legacy.tar.gz/" + FIRST,
                         "https://evil.example/source", "https://codeload.github.com/other/repo/legacy.tar.gz/" + FIRST,
                         "https://codeload.github.com/" + REPOSITORY + "/legacy.tar.gz/" + FIRST + "?secret=1"):
            with self.subTest(location=location), mock.patch.object(sources, "_open", side_effect=urllib.error.HTTPError(
                    api, 302, "redirect", {"Location": location}, None)) as opener, self.assertRaises(sources.SourceUpdateError):
                sources._download_archive(self.root / "snapshot", REPOSITORY, FIRST)
            opener.assert_called_once()

    def test_archive_size_header_and_actual_body_are_bounded(self):
        url = "https://api.github.com/repos/" + REPOSITORY + "/tarball/" + FIRST
        for headers, body in (({"Content-Length": "1000"}, b"x"), ({"Content-Length": "secret"}, b"x"), ({}, b"0123456789")):
            target = self.root / "snapshot"
            if target.exists():
                target.unlink()
            with mock.patch.object(sources, "MAX_ARCHIVE", 5), mock.patch.object(sources, "_open", return_value=Response(body, url, headers=headers)), \
                 self.assertRaises(sources.SourceUpdateError):
                sources._download_archive(target, REPOSITORY, FIRST)

    def test_rate_limit_retry_after_has_safe_bound_and_no_remote_body(self):
        error = urllib.error.HTTPError("https://api.github.com", 429, "SECRET_BODY", {"Retry-After": "99999999"}, None)
        with mock.patch.object(sources.time, "time", return_value=1000), self.assertRaises(sources.SourceUpdateError) as raised:
            sources._http_error(error)
        self.assertEqual(raised.exception.retry_after, 1000 + 86400)
        self.assertEqual(str(raised.exception), "github_rate_limited")

    def test_fixed_default_branches_include_agent_route_master(self):
        sources._initialize(self.state)
        with mock.patch.object(sources, "_metadata", return_value=FIRST) as meta:
            found = sources._discover("agent_route", self.state)
        self.assertTrue(meta.call_args.args[1].endswith("/commits/master"))
        self.assertEqual(found["commit"], FIRST)

    def test_latest_release_resolves_tag_to_commit_and_refuses_prerelease(self):
        sources._initialize(self.state)
        with mock.patch.object(sources, "_metadata", side_effect=[{"draft": False, "prerelease": False, "tag_name": "v1.2.3"}, FIRST]):
            found = sources._discover("cloudflared", self.state)
        self.assertEqual(found["tag"], "v1.2.3")
        with mock.patch.object(sources, "_metadata", return_value={"draft": False, "prerelease": True, "tag_name": "v2.0.0-beta"}), \
             self.assertRaises(sources.SourceUpdateError):
            sources._discover("cloudflared", self.state)

    def test_public_default_repo_identity_must_match(self):
        sources._initialize(self.state)
        with mock.patch.object(sources, "_metadata", return_value={"full_name": "other/nginx", "private": False, "default_branch": "master"}), \
             self.assertRaises(sources.SourceUpdateError):
            sources._discover("nginx", self.state)

    def test_invalid_metadata_is_a_remote_error_without_echoing_body(self):
        sources._initialize(self.state)
        url = "https://api.github.com/repos/" + REPOSITORY
        with mock.patch.object(sources, "_open", return_value=Response(b"SECRET INVALID JSON", url)), \
             self.assertRaises(sources.SourceUpdateError) as error:
            sources._metadata(self.state, url)
        self.assertEqual(error.exception.reason, "source_metadata_invalid")
        self.assertNotIn("SECRET", str(error.exception))

    def test_download_url_guard_rejects_external_or_unencrypted_hosts(self):
        for url in ("http://api.github.com/repos/x/y", "https://evil.example/source", "https://api.github.com@evil.example/x",
                    "https://api.github.com/x?token=x", "https://codeload.github.com:444/x"):
            with self.subTest(url=url), self.assertRaises(sources.SourceUpdateError):
                sources._open(url, {})


class NodeStableDiscoveryTests(Fixture):
    @staticmethod
    def release(version, *, date="2026-11-10", files=None):
        return {"version": version, "date": date, "files": ["src", "linux-x64"] if files is None else files,
                "lts": False, "security": False}

    def test_complete_official_index_selects_highest_stable_then_resolves_fixed_commit(self):
        sources._initialize(self.state)
        # Maintenance releases can be published later; neither index ordering,
        # publish date nor a v27 alpha may replace the highest stable semver.
        releases = [self.release("v24.14.0", date="2026-11-22"), self.release("v27.0.0-alpha.0.1.1"),
                    self.release("v26.9.0"), self.release("v26.13.1"), self.release("v0.12.0")]
        document = json.dumps(releases).encode()
        commit_url = "https://api.github.com/repos/nodejs/node/commits/v26.13.1"
        with mock.patch.object(sources, "_open", side_effect=[
                Response(document, sources.NODE_INDEX, headers={"Content-Length": str(len(document))}),
                Response(FIRST.encode(), commit_url)]) as opener:
            selected = sources._discover("node", self.state)
        self.assertEqual([call.args[0] for call in opener.call_args_list], [sources.NODE_INDEX, commit_url])
        self.assertEqual(selected["tag"], "v26.13.1")
        self.assertEqual(selected["commit"], FIRST)
        self.assertEqual(selected["release_selection"], "highest_stable_semver_from_complete_node_index")
        self.assertTrue(selected["release_catalog_complete"])
        self.assertEqual(selected["release_catalog_entries"], len(releases))
        self.assertFalse(selected["runtime_applied"])

    def test_official_index_etag_is_bound_to_complete_verified_array(self):
        sources._initialize(self.state)
        document = json.dumps([self.release("v26.13.1"), self.release("v27.0.0-rc.1")]).encode()
        with mock.patch.object(sources, "_open", return_value=Response(
                document, sources.NODE_INDEX, headers={"ETag": '"complete"'})):
            first = sources._node_stable_release(self.state)
        with mock.patch.object(sources, "_open", side_effect=urllib.error.HTTPError(
                sources.NODE_INDEX, 304, "not modified", {}, None)) as opener:
            self.assertEqual(sources._node_stable_release(self.state), first)
        opener.assert_called_once_with(sources.NODE_INDEX, {"Accept": "application/json", "If-None-Match": '"complete"'})

    def test_entry_bound_never_promotes_a_partial_catalog_to_latest(self):
        releases = [self.release("v26.1.0"), self.release("v26.2.0"), self.release("v26.3.0")]
        with mock.patch.object(sources, "_metadata", return_value=releases) as metadata, \
             mock.patch.object(sources, "MAX_NODE_RELEASES", 2), \
             mock.patch.object(sources, "_download_archive") as download:
            result = sources.sync_sources(self.state, ["node"])
        self.assertEqual(result["status"], "failed")
        self.assertEqual(result["results"][0]["reason"], "source_node_index_incomplete")
        self.assertEqual(metadata.call_count, 1)  # No commit lookup for an incomplete catalog.
        download.assert_not_called()
        self.assertFalse((self.state / "repositories/node/current.json").exists())

    def test_malformed_or_ambiguous_entries_block_entire_index(self):
        good = self.release("v26.13.1")
        cases = [[], [good, good], [good, "unexpected"], [good, self.release("v26.14.0+build")],
                 [good, self.release("v026.14.0")], [good, self.release("v27.0.0", date="2026-02-30")],
                 [good, self.release("v27.0.0", files=["src", "src"])],
                 [good, self.release("v27.0.0", files=["src", {"secret": "invalid"}])]]
        for releases in cases:
            with self.subTest(releases=releases), mock.patch.object(sources, "_metadata", return_value=releases) as metadata, \
                 self.assertRaises(sources.SourceUpdateError):
                sources._discover("node", self.state)
            metadata.assert_called_once()

    def test_no_stable_or_latest_without_source_never_silently_uses_older_release(self):
        cases = [([self.release("v27.0.0-alpha.1")], "source_node_stable_release_unavailable"),
                 ([self.release("v25.0.0"), self.release("v26.13.1", files=["linux-x64"])],
                  "source_node_latest_source_unavailable")]
        for releases, reason in cases:
            with self.subTest(reason=reason), mock.patch.object(sources, "_metadata", return_value=releases) as metadata, \
                 self.assertRaisesRegex(sources.SourceUpdateError, reason):
                sources._discover("node", self.state)
            metadata.assert_called_once()

    def test_truncated_oversized_or_duplicate_key_json_cannot_produce_a_selection(self):
        sources._initialize(self.state)
        cases = [(b"[]", {"Content-Length": "100"}, "source_metadata_size_mismatch"),
                 (b'[ {"version":"v26.0.0"}', {}, "source_metadata_invalid"),
                 (b'[{"version":"v26.0.0","version":"v27.0.0"}]', {}, "source_metadata_invalid"),
                 (b'[NaN]', {}, "source_metadata_invalid")]
        for data, headers, reason in cases:
            with self.subTest(reason=reason), mock.patch.object(sources, "_open", return_value=Response(
                    data, sources.NODE_INDEX, headers=headers)), self.assertRaisesRegex(sources.SourceUpdateError, reason):
                sources._node_stable_release(self.state)
        with mock.patch.object(sources, "MAX_METADATA", 10), mock.patch.object(sources, "_open", return_value=Response(
                b"[" + b" " * 20 + b"]", sources.NODE_INDEX)), \
             self.assertRaisesRegex(sources.SourceUpdateError, "source_metadata_too_large"):
            sources._node_stable_release(self.state)

    def test_unexpected_pagination_or_range_never_claims_complete_index(self):
        sources._initialize(self.state)
        data = json.dumps([self.release("v26.13.1")]).encode()
        for headers in ({"Link": '<https://nodejs.org/dist/index.json?page=2>; rel="next"'},
                        {"Content-Range": "items 0-0/883"}):
            with self.subTest(headers=headers), mock.patch.object(sources, "_open", return_value=Response(
                    data, sources.NODE_INDEX, headers=headers)) as opener, \
                 self.assertRaisesRegex(sources.SourceUpdateError, "source_node_index_incomplete"):
                sources._node_stable_release(self.state)
            opener.assert_called_once()

    def test_incomplete_http_read_never_reuses_an_unverified_prefix(self):
        sources._initialize(self.state)
        response = Response(b"", sources.NODE_INDEX)
        response.read = mock.Mock(side_effect=http.client.IncompleteRead(b"[]", 100))
        with mock.patch.object(sources, "_open", return_value=response), \
             self.assertRaisesRegex(sources.SourceUpdateError, "source_metadata_size_mismatch"):
            sources._node_stable_release(self.state)

    def test_fixed_node_branch_and_other_components_keep_existing_contracts(self):
        with mock.patch.object(sources, "_metadata", return_value=FIRST) as metadata:
            selected = sources._discover("node", self.state, "branch:v24.13.0")
        metadata.assert_called_once_with(self.state, "https://api.github.com/repos/nodejs/node/commits/v24.13.0", plain_sha=True)
        self.assertEqual(selected["ref"], "v24.13.0")
        self.assertNotIn("release_catalog_complete", selected)
        with mock.patch.object(sources, "_metadata", return_value={
                "draft": False, "prerelease": False, "tag_name": "v27.0.0-alpha.1"}), \
             self.assertRaisesRegex(sources.SourceUpdateError, "source_release_not_stable"):
            sources._discover("cloudflared", self.state)


class TransportTests(Fixture):
    def test_node_transport_extension_allows_only_exact_official_index(self):
        opener = mock.Mock()
        with mock.patch.object(urllib.request, "build_opener", return_value=opener):
            sources._open(sources.NODE_INDEX, {})
        self.assertEqual(opener.open.call_args.args[0].full_url, sources.NODE_INDEX)
        handler = sources._ConfiguredProxy({"https": "http://relay.invalid:3128"})
        request = urllib.request.Request(sources.NODE_INDEX)
        handler.proxy_open(request, "http://relay.invalid:3128", "https")
        self.assertEqual(request._tunnel_host, "nodejs.org")
        for url in ("https://nodejs.org/", "https://nodejs.org/dist/index.tab",
                    "https://nodejs.org/dist/index.json?next=1", "https://nodejs.org/dist/index.json#fragment",
                    "https://nodejs.org:443/dist/index.json", "http://nodejs.org/dist/index.json",
                    "https://nodejs.org.evil.invalid/dist/index.json"):
            with self.subTest(url=url):
                with self.assertRaises(sources.SourceUpdateError):
                    sources._open(url, {})
                with self.assertRaises(sources.SourceUpdateError):
                    handler.proxy_open(urllib.request.Request(url), "http://relay.invalid:3128", "https")

    def test_configuration_is_private_bound_and_redacted(self):
        proxy = "http://relay.invalid:4123"
        result = sources.configure_transport(self.state, proxy_url=proxy)
        self.assertEqual(result["mode"], "http_connect_proxy")
        self.assertNotIn("relay.invalid", json.dumps(result))
        self.assertNotIn("relay.invalid", json.dumps(sources.transport_status(self.state)))
        policy = self.state / "transport.json"
        self.assertEqual(stat.S_IMODE(policy.stat().st_mode), 0o600)
        value = json.loads(read_private(policy))
        self.assertEqual(value["state_dir"], str(self.state))
        self.assertEqual(value["uid"], os.geteuid())
        self.assertEqual(value["http_connect_proxy"], proxy)
        self.assertEqual(sources.configure_transport(self.state)["mode"], "direct")

    def test_unknown_status_does_not_create_state(self):
        self.assertEqual(sources.transport_status(self.state)["status"], "not_configured")
        self.assertFalse(self.state.exists())

    def test_proxy_rejects_credentials_paths_queries_or_unsupported_transports(self):
        for value in ("http://user:password@relay.invalid:3128", "http://user@relay.invalid:3128",
                      "https://relay.invalid:3128", "ftp://relay.invalid:3128", "http://relay.invalid",
                      "http://relay.invalid:0", "http://relay.invalid:65536", "http://relay.invalid:3128/a",
                      "http://relay.invalid:3128?secret=x", "http://relay.invalid:3128#fragment",
                      "http://relay.invalid:3128\n", "http://relay.invalid%00:3128"):
            with self.subTest(value=value), self.assertRaises(sources.SourceUpdateError):
                sources.configure_transport(self.state, proxy_url=value)
        self.assertFalse(self.state.exists())

    def test_explicit_proxy_is_not_bypassed_by_ambient_no_proxy_and_only_tunnels_fixed_hosts(self):
        handler = sources._ConfiguredProxy({"https": "http://relay.invalid:3128"})
        request = urllib.request.Request("https://api.github.com/repos/owner/repo")
        with mock.patch.dict(os.environ, {"NO_PROXY": "*", "no_proxy": "*"}, clear=False):
            self.assertIsNone(handler.proxy_open(request, "http://relay.invalid:3128", "https"))
        self.assertEqual(request.host, "relay.invalid:3128")
        self.assertEqual(request._tunnel_host, "api.github.com")
        self.assertNotIn("Proxy-Authorization", request.headers)
        for url in ("https://evil.invalid/a", "http://api.github.com/repos/a/b"):
            with self.subTest(url=url), self.assertRaises(sources.SourceUpdateError):
                handler.proxy_open(urllib.request.Request(url), "http://relay.invalid:3128", "https")

    def test_default_ignores_ambient_proxy_and_tls_verification_is_always_required(self):
        opener = mock.Mock()
        with mock.patch.dict(os.environ, {"HTTPS_PROXY": "http://ambient.invalid:3128"}), \
             mock.patch.object(urllib.request, "build_opener", return_value=opener) as build:
            sources._open("https://api.github.com/repos/owner/repo", {})
        proxy, https, redirect = build.call_args.args
        self.assertEqual(proxy.proxies, {})
        self.assertEqual(https._context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(https._context.check_hostname)
        self.assertIsInstance(redirect, sources._NoRedirect)

    def test_transport_context_does_not_escape_cache_or_failed_operation(self):
        sources.configure_transport(self.state, proxy_url="http://relay.invalid:3128")
        other = self.root / "other-cache"
        sources.configure_transport(other)
        self.assertIsNone(sources._CONFIGURED_PROXY.get())
        with self.assertRaises(RuntimeError):
            with sources._transport(self.state):
                self.assertEqual(sources._CONFIGURED_PROXY.get(), "http://relay.invalid:3128")
                with sources._transport(other):
                    self.assertIsNone(sources._CONFIGURED_PROXY.get())
                self.assertEqual(sources._CONFIGURED_PROXY.get(), "http://relay.invalid:3128")
                raise RuntimeError("test")
        self.assertIsNone(sources._CONFIGURED_PROXY.get())

    def test_rebound_or_public_transport_policy_is_rejected(self):
        sources.configure_transport(self.state, proxy_url="http://relay.invalid:3128")
        file = self.state / "transport.json"
        before = json.loads(read_private(file))
        for fields in ({"state_dir": "/wrong"}, {"uid": os.geteuid() + 1}, {"schema": True}, {"unknown": True}):
            write_json(file, {**before, **fields})
            with self.subTest(fields=fields), self.assertRaises(sources.SourceUpdateError):
                with sources._transport(self.state):
                    self.fail("invalid transport was used")
        write_json(file, before)
        file.chmod(0o644)
        with self.assertRaises(SetupError):
            sources.transport_status(self.state)


if __name__ == "__main__":
    unittest.main()
