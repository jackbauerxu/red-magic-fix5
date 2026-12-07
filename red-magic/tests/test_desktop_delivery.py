"""Desktop connection-client policy and offline binary packaging boundaries.

Fixture Electron archives are explicitly synthetic. These cases verify package
construction and rejection behavior, not actual Electron/macOS runtime success.
The Node suite executes the shipped policy and main-process lifecycle with an
explicit Electron facade and no model or external service.
"""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
from pathlib import Path
import plistlib
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest import mock
import zipfile

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("red_magic_desktop_build", ROOT / "packaging/desktop_build.py")
builder = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(builder)
KIT_SPEC = importlib.util.spec_from_file_location("red_magic_desktop_mac_kit", ROOT / "packaging/desktop_mac_kit.py")
kit_builder = importlib.util.module_from_spec(KIT_SPEC)
with mock.patch.dict(sys.modules, {"desktop_build": builder}):
    KIT_SPEC.loader.exec_module(kit_builder)

# Header-only fixture, deliberately not a runnable Mach-O program. Runtime and
# Apple code-signing acceptance are separate from these packaging regressions.
MACHO_FIXTURE = struct.pack("<8I", 0xFEEDFACF, 0x0100000C, 0, 2, 0, 0, 0, 0) + b"synthetic fixture only\n"
MAC_HELPER_SUFFIXES = ("", " (GPU)", " (Plugin)", " (Renderer)")


class DesktopDeliveryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)
        self.root = self.base / "source"
        (self.root / "packaging").mkdir(parents=True)
        (self.root / "packaging/build_oneclick.py").write_text('VERSION = "4.20.0"\n')
        (self.root / "THIRD_PARTY_NOTICES.md").write_text("Fixture legal notice\n")
        shutil.copytree(ROOT / "desktop", self.root / "desktop")
        package_file = self.root / "desktop/package.json"
        package = json.loads(package_file.read_text())
        package["version"] = "4.25.1"
        package_file.write_text(json.dumps(package))

    def tearDown(self):
        self.temp.cleanup()

    def archive(self, members=None):
        target = self.base / "electron.zip"
        lock_file = self.root / "desktop/electron.lock.json"
        lock = json.loads(lock_file.read_text())
        with zipfile.ZipFile(target, "w") as archive:
            archive.writestr("version", lock["version"])
            binary = zipfile.ZipInfo("electron"); binary.external_attr = (stat.S_IFREG | 0o755) << 16
            archive.writestr(binary, b"\x7fELFfixture-not-a-runtime")
            archive.writestr("resources/default_app.asar", b"placeholder")
            for name, value, mode in members or []:
                info = zipfile.ZipInfo(name); info.external_attr = mode << 16
                archive.writestr(info, value)
        lock["targets"]["linux-x64"]["sha256"] = hashlib.sha256(target.read_bytes()).hexdigest()
        lock_file.write_text(json.dumps(lock))
        return target

    def build(self, archive, **kwargs):
        return builder.build(source_root=self.root, target="linux-x64", electron_archive=archive,
                             output=self.base / "output", **kwargs)

    def test_package_uses_current_version_exact_app_files_and_honest_unstarted_receipt(self):
        result = self.build(self.archive())
        app = self.base / "output/Red-Magic-Desktop/resources/app"
        self.assertEqual(set(file.name for file in app.iterdir()), set(builder.APP_FILES))
        self.assertEqual(json.loads((app / "package.json").read_text())["version"], "4.25.1")
        self.assertFalse((app.parent / "default_app.asar").exists())
        executable = self.base / "output/Red-Magic-Desktop/red-magic-desktop"
        self.assertTrue(executable.stat().st_mode & 0o111)
        self.assertFalse(result["runtime_started"])
        self.assertFalse(result["production_signed"])
        self.assertFalse(result["real_workspace_verified"])
        self.assertEqual(result["artifact"]["sha256"], hashlib.sha256(Path(result["artifact_path"]).read_bytes()).hexdigest())

    def test_bad_digest_refuses_before_output_or_staging(self):
        archive = self.archive(); archive.write_bytes(archive.read_bytes() + b"changed")
        with self.assertRaises(builder.DesktopBuildError):
            self.build(archive)
        self.assertFalse((self.base / "output").exists())
        self.assertEqual(list(self.base.glob(".red-magic-desktop-*")), [])

    def test_existing_output_is_not_overwritten(self):
        archive = self.archive(); output = self.base / "output"; output.mkdir()
        (output / "keep").write_text("keep")
        with self.assertRaises(builder.DesktopBuildError):
            self.build(archive)
        self.assertEqual((output / "keep").read_text(), "keep")

    def test_source_symlink_is_refused(self):
        archive = self.archive(); file = self.root / "desktop/main.cjs"
        file.unlink(); file.symlink_to(ROOT / "desktop/main.cjs")
        with self.assertRaises(builder.DesktopBuildError):
            self.build(archive)

    def test_archive_symlink_is_refused(self):
        archive = self.archive(); alias = self.base / "alias.zip"; alias.symlink_to(archive)
        with self.assertRaises(builder.DesktopBuildError):
            self.build(alias)

    def test_archive_traversal_is_rejected_without_external_write(self):
        archive = self.archive([("../outside", b"bad", stat.S_IFREG | 0o644)])
        with self.assertRaises(builder.DesktopBuildError):
            self.build(archive)
        self.assertFalse((self.base / "outside").exists())
        self.assertFalse((self.base / "output").exists())

    def test_framework_link_must_stay_inside_archive(self):
        archive = self.archive([("link", b"../../escape", stat.S_IFLNK | 0o777)])
        with self.assertRaises(builder.DesktopBuildError):
            self.build(archive)
        self.assertFalse((self.base / "output").exists())

    def test_cannot_write_files_through_archive_link(self):
        archive = self.archive([("alias", b"resources", stat.S_IFLNK | 0o777),
                                ("alias/overwrite", b"bad", stat.S_IFREG | 0o644)])
        with self.assertRaises(builder.DesktopBuildError):
            self.build(archive)

    def test_internal_framework_link_is_preserved(self):
        archive = self.archive([("resource-link", b"resources", stat.S_IFLNK | 0o777)])
        self.build(archive)
        alias = self.base / "output/Red-Magic-Desktop/resource-link"
        self.assertTrue(alias.is_symlink())
        self.assertEqual(alias.resolve(), self.base / "output/Red-Magic-Desktop/resources")

    def test_mac_build_refuses_cross_platform_or_missing_adhoc_flag(self):
        archive = self.archive()
        for target in ("darwin-arm64", "darwin-x64"):
            with mock.patch.object(builder.platform, "system", return_value="Linux"):
                with self.assertRaises(builder.DesktopBuildError):
                    builder.build(source_root=self.root, target=target, electron_archive=archive,
                                  output=self.base / "output", adhoc_macos=True)
            with mock.patch.object(builder.platform, "system", return_value="Darwin"):
                with self.assertRaises(builder.DesktopBuildError):
                    builder.build(source_root=self.root, target=target, electron_archive=archive,
                                  output=self.base / "output", adhoc_macos=False)
        self.assertFalse((self.base / "output").exists())

    def test_desktop_version_is_independent_of_backend_and_rejects_ambiguous_versions(self):
        self.assertEqual(builder._version(self.root), "4.25.1")
        self.assertIn('4.20.0', (self.root / "packaging/build_oneclick.py").read_text())
        package_file = self.root / "desktop/package.json"
        for version in ("4.25.1-beta", "04.25.1", "4.25", "4.25.1 ", True, None):
            with self.subTest(version=version):
                package_file.write_text(json.dumps({"version": version}))
                with self.assertRaises(builder.DesktopBuildError):
                    builder._version(self.root)

    def helper_fixture(self, directory, *, variant="valid"):
        bundle = directory / "Electron.app"
        (bundle / "Contents/MacOS").mkdir(parents=True)
        (bundle / "Contents/Resources").mkdir()
        (bundle / "Contents/MacOS/Electron").write_bytes(MACHO_FIXTURE)
        (bundle / "Contents/MacOS/Electron").chmod(0o755)
        (bundle / "Contents/Info.plist").write_bytes(plistlib.dumps({
            "CFBundleExecutable": "Electron", "CFBundleName": "Electron",
            "CFBundleIdentifier": "com.github.Electron"}))
        names = ("Electron Helper", "Electron Helper (GPU)", "Electron Helper (Plugin)", "Electron Helper (Renderer)")
        for name in names:
            helper = bundle / "Contents/Frameworks" / (name + ".app")
            executable_directory = helper / "Contents/MacOS"
            executable_directory.mkdir(parents=True)
            file = executable_directory / name
            file.write_bytes(MACHO_FIXTURE)
            file.chmod(0o755)
            # Match the real Electron 45 Helper shape: the executable key is
            # absent, while CFBundleName exactly names the sole binary.
            data = {"CFBundleName": name, "CFBundleIdentifier": "com.github.Electron.helper", "CFBundlePackageType": "APPL"}
            if name == "Electron Helper":
                if variant == "ambiguous":
                    (executable_directory / "extra").write_bytes(b"second")
                elif variant == "name_mismatch":
                    data["CFBundleName"] = "Unexpected Helper"
                elif variant == "traversal":
                    data["CFBundleName"] = "../Electron Helper"
                elif variant == "symlink":
                    file.unlink()
                    file.symlink_to(bundle / "Contents/MacOS/Electron")
                elif variant == "not_executable":
                    file.chmod(0o644)
            (helper / "Contents/Info.plist").write_bytes(plistlib.dumps(data))
        return names

    def test_mac_brand_handles_actual_electron_helper_missing_executable_shape(self):
        directory = self.base / "native-helper-fixture"
        names = self.helper_fixture(directory)
        resources, bundle = builder._mac_brand(directory, "4.25.1")
        self.assertEqual(bundle.name, "Red Magic.app")
        self.assertEqual(resources, bundle / "Contents/Resources")
        main_info = plistlib.loads((bundle / "Contents/Info.plist").read_bytes())
        for name in names:
            # Electron 45.4.1 GetApplicationName reads CFBundleName. Its native
            # lookup runs before JavaScript and does not use the main executable
            # filename or app.setName(). Derive the lookup from the shipped plist.
            renamed = main_info["CFBundleName"] + name.removeprefix("Electron")
            helper = bundle / "Contents/Frameworks" / (renamed + ".app")
            data = plistlib.loads((helper / "Contents/Info.plist").read_bytes())
            self.assertEqual(data["CFBundleExecutable"], renamed)
            self.assertEqual(data["CFBundleName"], renamed)
            executable = helper / "Contents/MacOS" / renamed
            self.assertEqual(executable.read_bytes(), MACHO_FIXTURE)
            self.assertTrue(executable.stat().st_mode & 0o111)
        self.assertEqual(len(builder._mac_validate_helpers(bundle)), 4)

    def test_mac_helper_discovery_rejects_the_delivered_4251_space_mismatch(self):
        directory = self.base / "previous-delivery-shape"
        names = self.helper_fixture(directory)
        bundle = directory / "Electron.app"
        info_file = bundle / "Contents/Info.plist"
        data = plistlib.loads(info_file.read_bytes())
        data.update(CFBundleName="Red Magic", CFBundleDisplayName="Red Magic", CFBundleExecutable="RedMagic")
        info_file.write_bytes(plistlib.dumps(data))
        (bundle / "Contents/MacOS/Electron").rename(bundle / "Contents/MacOS/RedMagic")
        for name in names:
            helper = bundle / "Contents/Frameworks" / (name + ".app")
            previous_name = name.replace("Electron", "RedMagic", 1)
            helper_info_file = helper / "Contents/Info.plist"
            helper_info = plistlib.loads(helper_info_file.read_bytes())
            helper_info.update(CFBundleName=previous_name, CFBundleExecutable=previous_name)
            helper_info_file.write_bytes(plistlib.dumps(helper_info))
            (helper / "Contents/MacOS" / name).rename(helper / "Contents/MacOS" / previous_name)
            helper.rename(helper.with_name(previous_name + ".app"))
        new_bundle = directory / "Red Magic.app"
        bundle.rename(new_bundle)
        # All four binaries exist with execute permission, yet neither the
        # original Electron path nor CFBundleName-derived path can find them.
        self.assertEqual(len(list((new_bundle / "Contents/Frameworks").glob("RedMagic Helper*.app"))), 4)
        with self.assertRaises(builder.DesktopBuildError):
            builder._mac_validate_helpers(new_bundle)

    def test_mac_helper_discovery_rejects_each_missing_variant(self):
        for index, suffix in enumerate(MAC_HELPER_SUFFIXES):
            with self.subTest(suffix=suffix or "generic"):
                directory = self.base / ("missing-branded-helper-" + str(index))
                self.helper_fixture(directory)
                _, bundle = builder._mac_brand(directory, "4.25.1")
                main_info = plistlib.loads((bundle / "Contents/Info.plist").read_bytes())
                helper = bundle / "Contents/Frameworks" / (main_info["CFBundleName"] + " Helper" + suffix + ".app")
                shutil.rmtree(helper)
                with self.assertRaises(builder.DesktopBuildError):
                    builder._mac_validate_helpers(bundle)

    def test_mac_helper_discovery_rejects_wrong_plist_mode_or_binary(self):
        for variant in ("executable_key", "bundle_name", "nonexecutable", "not_macho", "symlink"):
            with self.subTest(variant=variant):
                directory = self.base / ("broken-branded-helper-" + variant)
                self.helper_fixture(directory)
                _, bundle = builder._mac_brand(directory, "4.25.1")
                main_info = plistlib.loads((bundle / "Contents/Info.plist").read_bytes())
                name = main_info["CFBundleName"] + " Helper (Renderer)"
                helper = bundle / "Contents/Frameworks" / (name + ".app")
                info_file = helper / "Contents/Info.plist"
                data = plistlib.loads(info_file.read_bytes())
                executable = helper / "Contents/MacOS" / name
                if variant == "executable_key":
                    data["CFBundleExecutable"] = "RedMagic Helper (Renderer)"
                    info_file.write_bytes(plistlib.dumps(data))
                elif variant == "bundle_name":
                    data["CFBundleName"] = "RedMagic Helper (Renderer)"
                    info_file.write_bytes(plistlib.dumps(data))
                elif variant == "nonexecutable":
                    executable.chmod(0o644)
                elif variant == "not_macho":
                    executable.write_bytes(b"not a Mach-O executable")
                else:
                    executable.unlink()
                    executable.symlink_to(bundle / "Contents/MacOS" / main_info["CFBundleExecutable"])
                with self.assertRaises(builder.DesktopBuildError):
                    builder._mac_validate_helpers(bundle)

    def test_mac_build_blocks_missing_helper_before_signing_or_delivering(self):
        directory = self.base / "incomplete-upstream"
        self.helper_fixture(directory)
        shutil.rmtree(directory / "Electron.app/Contents/Frameworks/Electron Helper (GPU).app")
        lock_file = self.root / "desktop/electron.lock.json"
        lock = json.loads(lock_file.read_text())
        (directory / "version").write_text(lock["version"])
        (directory / "Electron.app/Contents/Resources/default_app.asar").write_bytes(b"fixture")
        archive_path = self.base / "missing-mac-helper.zip"
        with zipfile.ZipFile(archive_path, "w") as archive:
            for file in sorted(directory.rglob("*")):
                if file.is_file():
                    archive.write(file, file.relative_to(directory).as_posix())
        lock["targets"]["darwin-arm64"]["sha256"] = hashlib.sha256(archive_path.read_bytes()).hexdigest()
        lock_file.write_text(json.dumps(lock))
        with mock.patch.object(builder.platform, "system", return_value="Darwin"), \
                mock.patch.object(builder, "_seal_macos") as seal:
            with self.assertRaises(builder.DesktopBuildError):
                builder.build(source_root=self.root, target="darwin-arm64", electron_archive=archive_path,
                              output=self.base / "output", adhoc_macos=True)
        seal.assert_not_called()
        self.assertFalse((self.base / "output").exists())
        self.assertEqual(list(self.base.glob(".red-magic-desktop-*")), [])

    def test_mac_brand_missing_executable_does_not_guess_or_follow_links(self):
        for variant in ("ambiguous", "name_mismatch", "traversal", "symlink", "not_executable"):
            with self.subTest(variant=variant):
                directory = self.base / ("rejected-helper-" + variant)
                self.helper_fixture(directory, variant=variant)
                with self.assertRaises(builder.DesktopBuildError):
                    builder._mac_brand(directory, "4.25.1")

    def test_node_policy_and_main_process_boundaries(self):
        node = shutil.which("node")
        if node is None:
            self.skipTest("Node is required for the real desktop JavaScript policy suite")
        result = subprocess.run([node, "--test", "--test-reporter=tap", str(ROOT / "desktop/tests.cjs")],
                                capture_output=True, text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertRegex(result.stdout, r"# tests [1-9][0-9]*")
        self.assertIn("# fail 0", result.stdout)
        for required in ("remote window has no preload or IPC authority", "all routing IPC rejects other windows",
                         "dialog cancellation and invalid imports retain existing state", "native export writes only the exact generated fragment",
                         "private routing choices survive a fresh controller", "real loopback controller apply is one PUT",
                         "unconfirmed reload remains durable recovery-required"):
            self.assertIn(required, result.stdout)

    def mac_inputs(self):
        shutil.copyfile(ROOT / "packaging/desktop_build.py", self.root / "packaging/desktop_build.py")
        shutil.copyfile(ROOT / "packaging/validate_macos_backend.py", self.root / "packaging/validate_macos_backend.py")
        shutil.copyfile(ROOT / "packaging/macos_release.py", self.root / "packaging/macos_release.py")
        shutil.copyfile(ROOT / "MAC_RELEASE_zh.md", self.root / "MAC_RELEASE_zh.md")
        archives = self.base / "mac-archives"; archives.mkdir()
        lock_file = self.root / "desktop/electron.lock.json"
        value = json.loads(lock_file.read_text())
        for target in ("darwin-arm64", "darwin-x64"):
            raw = ("explicit-not-executable-mac-fixture-" + target).encode()
            item = value["targets"][target]
            (archives / item["archive"]).write_bytes(raw)
            item["sha256"] = hashlib.sha256(raw).hexdigest()
        lock_file.write_text(json.dumps(value))
        return archives

    def test_mac_kit_has_root_launcher_both_architectures_and_no_native_pass_claim(self):
        result = kit_builder.build_kit(source_root=self.root, archives=self.mac_inputs(), output=self.base / "kit")
        self.assertFalse(result["macos_app_built"])
        self.assertFalse(result["macos_runtime_started"])
        self.assertFalse(result["production_signed"])
        self.assertTrue(result["managed_backend_validator_included"])
        self.assertEqual(result["launchd_backend_native_acceptance"], "target_required")
        with zipfile.ZipFile(result["artifact_path"]) as archive:
            self.assertEqual(archive.read("Red-Magic-Mac-Build/packaging/validate_macos_backend.py"),
                             (ROOT / "packaging/validate_macos_backend.py").read_bytes())
            entry = archive.getinfo("Red-Magic-Mac-Build/Build-Mac.command")
            self.assertTrue((entry.external_attr >> 16) & 0o111)
            script = archive.read(entry).decode()
            self.assertIn('source_directory="$script_directory"', script)
            self.assertNotIn('$script_directory/..', script)
            # Execute the launcher's real lock resolver for both platforms.
            # A previous hard-coded Electron name broke otherwise valid kits.
            resolver = script.split("<<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
            for target in ("darwin-arm64", "darwin-x64"):
                chosen = subprocess.check_output(
                    [sys.executable, "-c", resolver, str(self.root / "desktop/electron.lock.json"), target],
                    text=True).strip()
                self.assertIn("Red-Magic-Mac-Build/vendor/" + chosen, archive.namelist())
            electron_version = json.loads((self.root / "desktop/electron.lock.json").read_text())["version"]
            self.assertTrue(all("Red-Magic-Mac-Build/vendor/electron-v" + electron_version + "-" + target + ".zip" in archive.namelist()
                                for target in ("darwin-arm64", "darwin-x64")))
            for module in ("routing_storage.cjs", "mihomo.cjs"):
                self.assertEqual(archive.read("Red-Magic-Mac-Build/desktop/" + module), (ROOT / "desktop" / module).read_bytes())
            self.assertEqual(archive.read("Red-Magic-Mac-Build/packaging/macos_release.py"), (ROOT / "packaging/macos_release.py").read_bytes())

    def test_mac_kit_refuses_changed_archive_before_output(self):
        archives = self.mac_inputs()
        next(archives.iterdir()).write_bytes(b"changed")
        with self.assertRaises(builder.DesktopBuildError):
            kit_builder.build_kit(source_root=self.root, archives=archives, output=self.base / "kit")
        self.assertFalse((self.base / "kit").exists())


if __name__ == "__main__":
    unittest.main()
