"""Desktop sources survive archives, installation and verified upgrade staging.

These tests write only isolated temporary source directories; they do not start
Electron, install a service, sign a release or claim native runtime acceptance.
"""
import hashlib
import importlib.util
import io
from pathlib import Path
import tempfile
import tarfile
import unittest
import zipfile

import oneclick
from provisioning import toolkit_release
from provisioning.common import SetupError, private_dir, write_private

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("rm_desktop_source_builder", ROOT / "packaging/build_oneclick.py")
builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(builder)
spec = importlib.util.spec_from_file_location("rm_desktop_source_candidate", ROOT / "packaging/build_candidate.py")
candidate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(candidate)
spec = importlib.util.spec_from_file_location("rm_desktop_source_native", ROOT / "packaging/desktop_build.py")
native_builder = importlib.util.module_from_spec(spec)
spec.loader.exec_module(native_builder)


def with_manifest(files):
    result = {name: data for name, data in files.items() if name != "SHA256SUMS"}
    result["SHA256SUMS"] = "".join(hashlib.sha256(data).hexdigest() + "  " + name + "\n"
                                    for name, data in sorted(result.items())).encode()
    return result


def fixture_files(*, desktop=True, version=builder.VERSION):
    files = {name: b"# source-only fixture\n" for name in toolkit_release.REQUIRED}
    for name in ("oneclick.py", "easy.py", "updates.py", "gateway.py"):
        files[name] = ("VERSION = " + repr(version) + "\n").encode()
    if desktop:
        files.update({name: (ROOT / name).read_bytes() for name in builder.DESKTOP_RESOURCES})
    return with_manifest(files)


def write_fixture(root, files):
    private_dir(root)
    for name, raw in files.items():
        write_private(root / name, raw)


def source_archive(files, *, version=builder.VERSION):
    """Exercise the archive parser; this helper does not supply a signature."""
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w:gz", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in sorted(files.items()):
            entry = tarfile.TarInfo("claude-gateway-kit/" + name)
            entry.size = len(data)
            entry.mode = 0o600
            archive.addfile(entry, io.BytesIO(data))
    raw = output.getvalue()
    return raw, {
        "version": version,
        "artifact": {"size": len(raw), "sha256": hashlib.sha256(raw).hexdigest()},
        "source_manifest_sha256": hashlib.sha256(files["SHA256SUMS"]).hexdigest(),
    }


class DesktopDistributionTests(unittest.TestCase):
    def test_builder_updater_and_native_runtime_manifests_cannot_drift(self):
        self.assertEqual(builder.DESKTOP_RESOURCES, toolkit_release.DESKTOP_RESOURCES)
        self.assertEqual(builder.ROOT_FILES, toolkit_release.ROOT_FILES)
        self.assertEqual(builder.EXCLUDED_PARTS, toolkit_release.EXCLUDED)
        self.assertEqual({name for name in builder.EXACT_NESTED if not name.endswith(".py")},
                         toolkit_release.EXACT_RESOURCES)
        required_runtime = {"desktop/" + name for name in native_builder.APP_FILES}
        self.assertTrue(required_runtime <= builder.DESKTOP_RESOURCES,
                        sorted(required_runtime - builder.DESKTOP_RESOURCES))
        self.assertEqual([], [name.as_posix() for name in builder.source_files(ROOT)
                              if not toolkit_release._allowed(name.as_posix())])

    def test_source_payload_contains_all_desktop_entry_files_and_update_allowlist_accepts_them(self):
        payload, names = builder.make_payload(ROOT)
        self.assertTrue(builder.DESKTOP_RESOURCES <= set(names))
        with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
            for relative in builder.DESKTOP_RESOURCES:
                self.assertTrue(toolkit_release._allowed(relative), relative)
                with archive.extractfile("red-magic/" + relative) as stream:
                    self.assertEqual(stream.read(), (ROOT / relative).read_bytes())
            self.assertTrue(archive.getmember("red-magic/desktop/Build-Mac.command").mode & 0o100)

    def test_unlisted_desktop_files_and_binary_dependencies_never_enter_source_payload(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name in builder.REQUIRED:
                (root / name).write_text("fixture")
            for name in builder.DESKTOP_RESOURCES:
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("fixture")
            rejected = ["desktop/private-token.json", "desktop/secret.cjs", "desktop/electron",
                        "desktop/runtime/electron", "desktop/node_modules/library/index.js"]
            for name in rejected:
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("MUST NOT SHIP")
            payload, names = builder.make_payload(root)
            for name in rejected:
                self.assertNotIn(name, names)
                self.assertFalse(toolkit_release._allowed(name))
            with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive:
                for entry in archive.getmembers():
                    if entry.isfile():
                        with archive.extractfile(entry) as stream:
                            self.assertNotIn(b"MUST NOT SHIP", stream.read())
            (root / "desktop/policy.cjs").unlink()
            with self.assertRaises(builder.BuildError):
                builder.make_payload(root)

    def test_every_missing_desktop_resource_blocks_builder_and_candidate_inventory(self):
        files = fixture_files()
        with tempfile.TemporaryDirectory() as temporary:
            source = Path(temporary) / "source"
            write_fixture(source, files)
            for name in sorted(builder.DESKTOP_RESOURCES):
                with self.subTest(resource=name):
                    (source / name).unlink()
                    try:
                        with self.assertRaises(builder.BuildError):
                            builder.source_files(source)
                        # A self-consistent checksum list is insufficient when
                        # one required runtime/test resource was left out.
                        incomplete = with_manifest({key: value for key, value in files.items() if key != name})
                        with self.assertRaises(toolkit_release.ReleaseError) as caught:
                            toolkit_release._inventory(incomplete, version=builder.VERSION)
                        self.assertEqual(caught.exception.reason, "archive_invalid")
                    finally:
                        write_private(source / name, files[name])

    def test_archive_with_valid_hashes_but_missing_personal_runtime_is_rejected(self):
        files = fixture_files()
        del files["desktop/personal_runtime.cjs"]
        files = with_manifest(files)
        raw, manifest = source_archive(files)
        with self.assertRaises(toolkit_release.ReleaseError) as caught:
            toolkit_release.unpack_verified(raw, manifest)
        self.assertEqual(caught.exception.reason, "archive_invalid")

    def test_run_zip_and_fresh_source_persistence_keep_all_desktop_bytes(self):
        files = fixture_files()
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            write_fixture(source, files)
            run, zipped = root / "Red-Magic-Setup.run", root / "Red-Magic.zip"
            builder.build(source, run)
            candidate._zip(source, zipped)
            payload = run.read_bytes().split(b"\n__CGK_PAYLOAD__\n", 1)[1]
            with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as archive, zipfile.ZipFile(zipped) as zipped_archive:
                for name in sorted(builder.DESKTOP_RESOURCES):
                    with self.subTest(resource=name):
                        with archive.extractfile("red-magic/" + name) as member:
                            self.assertEqual(member.read(), files[name])
                        self.assertEqual(zipped_archive.read("red-magic/" + name), files[name])
            installed = root / "installed"
            self.assertEqual(oneclick.persist_source("client", source=source, destination=installed), str(installed))
            self.assertEqual(oneclick.persist_source("client", source=source, destination=installed), str(installed))
            for name, raw in files.items():
                self.assertEqual((installed / name).read_bytes(), raw, name)
            _, names = oneclick.source_manifest(installed)
            self.assertTrue(builder.DESKTOP_RESOURCES <= set(names))

    def test_old_desktop_layout_upgrades_completely_and_tampering_is_detected(self):
        # An existing release may predate personal mode. Its original inventory
        # remains valid, but the incoming candidate must carry the complete set.
        legacy_names = {
            "desktop/package.json", "desktop/electron.lock.json", "desktop/main.cjs", "desktop/policy.cjs",
            "desktop/preload.cjs", "desktop/welcome.html", "desktop/welcome.js", "desktop/welcome.css",
            "desktop/Build-Mac.command", "desktop/tests.cjs", "desktop/runtime_acceptance.cjs",
            "desktop/routing.cjs", "desktop/routing_storage.cjs", "desktop/mihomo.cjs",
            "desktop/mihomo_tests.cjs", "desktop/mihomo_native_acceptance.cjs", "desktop/claude-routing-preset.json",
        }
        old_files = fixture_files(desktop=False, version="4.25.0")
        old_files.update({name: (ROOT / name).read_bytes() for name in legacy_names})
        old_files = with_manifest(old_files)
        files = fixture_files()
        raw, manifest = source_archive(files)
        unpacked = toolkit_release.unpack_verified(raw, manifest)
        self.assertEqual(unpacked, files)
        with tempfile.TemporaryDirectory() as temporary:
            releases = Path(temporary) / "releases"
            private_dir(releases)
            digest = hashlib.sha256(old_files["SHA256SUMS"]).hexdigest()[:16]
            previous = releases / ("4.25.0-" + digest)
            write_fixture(previous, old_files)
            self.assertEqual(toolkit_release._source_directory(previous), previous)
            current = {"toolkit_directory": str(previous)}
            installed = toolkit_release._publish(current, manifest, unpacked)
            self.assertEqual(toolkit_release._source_directory(installed), installed)
            self.assertEqual(toolkit_release._publish(current, manifest, unpacked), installed)
            for name, data in files.items():
                self.assertEqual((installed / name).read_bytes(), data, name)
            for name, data in old_files.items():
                self.assertEqual((previous / name).read_bytes(), data, name)
            self.assertFalse((previous / "desktop/personal_runtime.cjs").exists())
            self.assertTrue((installed / "desktop/Build-Mac.command").stat().st_mode & 0o100)
            for name, mutation in (("desktop/personal_runtime.cjs", b"changed after publication\n"),
                                   ("desktop/windows_fs_helper.sha256.json", None)):
                with self.subTest(resource=name):
                    if mutation is None:
                        (installed / name).unlink()
                    else:
                        write_private(installed / name, mutation)
                    try:
                        with self.assertRaises((SetupError, toolkit_release.ReleaseError)):
                            toolkit_release._source_directory(installed)
                        with self.assertRaises((SetupError, toolkit_release.ReleaseError)):
                            toolkit_release._publish(current, manifest, unpacked)
                    finally:
                        write_private(installed / name, files[name])

    def test_headless_source_archives_remain_supported(self):
        files = fixture_files(desktop=False)
        raw, manifest = source_archive(files)
        self.assertEqual(toolkit_release.unpack_verified(raw, manifest), files)


if __name__ == "__main__":
    unittest.main()
