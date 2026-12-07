#!/usr/bin/env python3
"""Build an unsigned development connection client from an exact Electron archive.

No download, npm lifecycle, model command, production signing, or installation is
performed. macOS bundles must be assembled on macOS and locally ad-hoc sealed;
that is not a Developer ID signature or notarization.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import platform
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
APP_FILES = ("package.json", "main.cjs", "policy.cjs", "preload.cjs",
             "welcome.html", "welcome.js", "welcome.css", "routing.cjs", "routing_storage.cjs",
             "mihomo.cjs", "claude-routing-preset.json", "windows_fs.cjs", "windows_fs_helper.exe",
             "windows_fs_helper.sha256.json", "personal_runtime.cjs")
MAX_ARCHIVE = 500 * 1024 * 1024
MAX_EXPANDED = 2 * 1024 * 1024 * 1024
MAX_ENTRIES = 10000


class DesktopBuildError(ValueError):
    pass


def _version(root):
    file = root / "desktop/package.json"
    if file.is_symlink() or not file.is_file() or file.stat().st_size > 64 * 1024:
        raise DesktopBuildError("桌面版本清单无效。")
    try:
        package = json.loads(file.read_text())
    except (ValueError, UnicodeError):
        raise DesktopBuildError("桌面版本清单无效。") from None
    version = package.get("version") if isinstance(package, dict) else None
    if not isinstance(version, str) or len(version) > 32 or not re.fullmatch(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", version):
        raise DesktopBuildError("桌面版本必须是明确的三段发布版本。")
    return version


def _inputs(root):
    source = root / "desktop"
    files = {}
    for name in (*APP_FILES, "electron.lock.json"):
        file = source / name
        if file.is_symlink() or not file.is_file() or file.stat().st_size > 2 * 1024 * 1024:
            raise DesktopBuildError("桌面源码不完整或含链接。")
        files[name] = file.read_bytes()
    lock = json.loads(files["electron.lock.json"])
    if lock.get("schema") != 1 or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", lock.get("version", "")):
        raise DesktopBuildError("Electron 固定版本清单无效。")
    return files, lock


def _digest(handle):
    total, digest = 0, hashlib.sha256()
    while chunk := handle.read(1024 * 1024):
        total += len(chunk)
        if total > MAX_ARCHIVE:
            raise DesktopBuildError("Electron 归档超过大小限制。")
        digest.update(chunk)
    return digest.hexdigest()


def _members(archive):
    """Validate before extraction, preserving only internal framework links."""
    members = archive.infolist()
    names, links, expanded = set(), {}, 0
    if not members or len(members) > MAX_ENTRIES:
        raise DesktopBuildError("Electron 归档文件数量无效。")
    for info in members:
        name = info.filename.rstrip("/")
        item = PurePosixPath(name)
        mode = info.external_attr >> 16
        if (not name or name in names or item.is_absolute() or
                any(part in {"", ".", ".."} for part in item.parts) or
                "\\" in name or "\x00" in name or info.flag_bits & 1 or
                stat.S_IFMT(mode) not in {0, stat.S_IFREG, stat.S_IFDIR, stat.S_IFLNK}):
            raise DesktopBuildError("Electron 归档路径或文件类型无效。")
        names.add(name)
        expanded += info.file_size
        if info.file_size < 0 or info.file_size > MAX_ARCHIVE or expanded > MAX_EXPANDED:
            raise DesktopBuildError("Electron 归档展开大小超过限制。")
        if stat.S_ISLNK(mode):
            if info.file_size > 2048:
                raise DesktopBuildError("Electron 框架链接无效。")
            try:
                target = archive.read(info).decode("utf-8")
            except (UnicodeError, OSError):
                raise DesktopBuildError("Electron 框架链接无效。") from None
            if not target or "\\" in target or "\x00" in target or PurePosixPath(target).is_absolute():
                raise DesktopBuildError("Electron 框架链接越出归档。")
            joined = list(item.parent.parts)
            for part in PurePosixPath(target).parts:
                if part == "..":
                    if not joined:
                        raise DesktopBuildError("Electron 框架链接越出归档。")
                    joined.pop()
                elif part != ".":
                    joined.append(part)
            links[name] = target
    for name in names:
        if any(str(parent) in links for parent in PurePosixPath(name).parents):
            raise DesktopBuildError("Electron 归档向链接目录写入文件。")
    return members, links


def _extract(archive, destination):
    members, links = _members(archive)
    for info in members:
        name = info.filename.rstrip("/")
        if name in links:
            continue
        target = destination.joinpath(*PurePosixPath(name).parts)
        if info.is_dir():
            target.mkdir(parents=True, exist_ok=True, mode=0o755)
            continue
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        with archive.open(info) as src, target.open("xb") as dst:
            shutil.copyfileobj(src, dst)
        target.chmod(0o755 if (info.external_attr >> 16) & 0o111 else 0o644)
    for name, link in links.items():
        target = destination.joinpath(*PurePosixPath(name).parts)
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
        target.symlink_to(link)
    for name in links:
        try:
            final = (destination / name).resolve(strict=True)
        except (OSError, RuntimeError):
            raise DesktopBuildError("Electron 框架链接损坏。") from None
        if not final.is_relative_to(destination):
            raise DesktopBuildError("Electron 框架链接越出归档。")


def _mac_validate_helpers(bundle):
    """Validate Electron 45's CFBundleName-based native helper lookup paths.

    The main executable may use a different basename. Electron resolves each
    child executable as ``<CFBundleName> Helper<suffix>.app/Contents/MacOS/``
    followed by the same helper basename, before application JavaScript runs.
    """
    bundle = Path(bundle)

    def plain_directory(path):
        if path.is_symlink() or not path.is_dir():
            raise DesktopBuildError("macOS 应用或 Helper 目录无效。")

    def bundle_info(path):
        plain_directory(path)
        plain_directory(path / "Contents")
        info_path = path / "Contents/Info.plist"
        if info_path.is_symlink() or not info_path.is_file():
            raise DesktopBuildError("macOS 应用或 Helper 清单无效。")
        try:
            value = plistlib.loads(info_path.read_bytes())
        except (ValueError, plistlib.InvalidFileException):
            raise DesktopBuildError("macOS 应用或 Helper 清单无效。") from None
        if not isinstance(value, dict):
            raise DesktopBuildError("macOS 应用或 Helper 清单无效。")
        return value

    def basename(value):
        if (not isinstance(value, str) or value in {"", ".", ".."}
                or PurePosixPath(value).name != value or "\\" in value or "\x00" in value):
            raise DesktopBuildError("macOS 应用或 Helper 名称无效。")
        return value

    def executable(path):
        plain_directory(path.parent)
        if path.is_symlink() or not path.is_file() or not path.stat().st_mode & 0o111:
            raise DesktopBuildError("macOS 应用或 Helper 可执行文件无效。")
        with path.open("rb") as stream:
            if stream.read(4) not in {b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xcf"}:
                raise DesktopBuildError("macOS 应用或 Helper 必须是受支持的 Mach-O 文件。")

    info = bundle_info(bundle)
    name = basename(info.get("CFBundleName"))
    executable(bundle / "Contents/MacOS" / basename(info.get("CFBundleExecutable")))
    frameworks = bundle / "Contents/Frameworks"
    plain_directory(frameworks)
    results = []
    for suffix in ("", " (GPU)", " (Plugin)", " (Renderer)"):
        helper_name = name + " Helper" + suffix
        helper = frameworks / (helper_name + ".app")
        helper_info = bundle_info(helper)
        if (helper_info.get("CFBundleName") != helper_name
                or helper_info.get("CFBundleExecutable") != helper_name):
            raise DesktopBuildError("macOS Helper 清单与主 CFBundleName 解析路径不一致。")
        helper_binary = helper / "Contents/MacOS" / helper_name
        executable(helper_binary)
        results.append({"suffix": suffix, "bundle_path": str(helper.relative_to(bundle)),
                        "executable_path": str(helper_binary.relative_to(bundle)),
                        "cf_bundle_name": helper_name, "cf_bundle_executable": helper_name,
                        "is_regular_executable_macho": True, "lookup_path_exists": True})
    return results


def _mac_brand(root, version):
    bundle = root / "Electron.app"
    if not bundle.is_dir():
        raise DesktopBuildError("macOS Electron 应用缺失。")
    info_path = bundle / "Contents/Info.plist"
    info = plistlib.loads(info_path.read_bytes())
    info.update(CFBundleDisplayName="Red Magic", CFBundleName="Red Magic",
                CFBundleIdentifier="com.redmagic.workspace.development",
                CFBundleVersion=version, CFBundleShortVersionString=version,
                CFBundleExecutable="RedMagic", NSHumanReadableCopyright="Red Magic development client; includes Electron and Chromium.")
    info_path.write_bytes(plistlib.dumps(info))
    (bundle / "Contents/MacOS/Electron").rename(bundle / "Contents/MacOS/RedMagic")
    # Electron discovers helpers from the main CFBundleName, not its executable.
    # Preserve the space in "Red Magic" and each official helper suffix.
    frameworks = bundle / "Contents/Frameworks"
    for helper in sorted(frameworks.glob("Electron Helper*.app")):
        helper_info_path = helper / "Contents/Info.plist"
        helper_info = plistlib.loads(helper_info_path.read_bytes())
        old_executable = helper_info.get("CFBundleExecutable")
        helper_macos = helper / "Contents/MacOS"
        if old_executable is None:
            # Official Electron 45 helpers omit CFBundleExecutable.  Only use
            # CFBundleName when it exactly identifies the sole plain executable;
            # never guess a name or traverse a helper link.
            old_executable = helper_info.get("CFBundleName")
            if not helper_macos.is_dir() or helper_macos.is_symlink():
                raise DesktopBuildError("macOS Helper 可执行目录无效。")
            entries = list(helper_macos.iterdir())
            if len(entries) != 1 or entries[0].name != old_executable:
                raise DesktopBuildError("macOS Helper 缺少唯一明确的可执行文件。")
        if (not isinstance(old_executable, str) or old_executable in {"", ".", ".."}
                or PurePosixPath(old_executable).name != old_executable
                or "\\" in old_executable or "\x00" in old_executable):
            raise DesktopBuildError("macOS Helper 可执行文件名无效。")
        helper_binary = helper_macos / old_executable
        if helper_binary.is_symlink() or not helper_binary.is_file() or not helper_binary.stat().st_mode & 0o111:
            raise DesktopBuildError("macOS Helper 可执行文件无效。")
        new_executable = old_executable.replace("Electron", info["CFBundleName"], 1)
        helper_info.update(CFBundleDisplayName=new_executable, CFBundleName=new_executable,
                           CFBundleExecutable=new_executable,
                           CFBundleIdentifier=helper_info["CFBundleIdentifier"].replace("com.github.Electron", "com.redmagic.workspace.development"))
        helper_info_path.write_bytes(plistlib.dumps(helper_info))
        (helper / "Contents/MacOS" / old_executable).rename(helper / "Contents/MacOS" / new_executable)
        helper.rename(helper.with_name(new_executable + ".app"))
    new_bundle = root / "Red Magic.app"
    bundle.rename(new_bundle)
    _mac_validate_helpers(new_bundle)
    return new_bundle / "Contents/Resources", new_bundle


def _seal_macos(bundle):
    for command in (["/usr/bin/codesign", "--force", "--deep", "--sign", "-", str(bundle)],
                    ["/usr/bin/codesign", "--verify", "--deep", "--strict", str(bundle)]):
        result = subprocess.run(command, capture_output=True, timeout=180)
        if result.returncode:
            raise DesktopBuildError("macOS 本机开发签名或验证失败；未交付失效的 .app。")


def build(*, source_root=ROOT, target, electron_archive, output, adhoc_macos=False):
    source_root = Path(source_root).resolve()
    files, lock = _inputs(source_root)
    if target not in lock["targets"]:
        raise DesktopBuildError("未审核的 Electron 平台。")
    if target.startswith("darwin-") and (platform.system() != "Darwin" or not adhoc_macos):
        raise DesktopBuildError("macOS 应用须在 Mac 上使用 --adhoc-macos 构建和验证；开发签名不等于生产签名或公证。")
    version = _version(source_root)
    expected = lock["targets"][target]
    if not re.fullmatch(r"[a-f0-9]{64}", expected.get("sha256", "")):
        raise DesktopBuildError("Electron 固定摘要无效。")
    electron_archive, output = Path(electron_archive), Path(output).absolute()
    if electron_archive.is_symlink() or not electron_archive.is_file():
        raise DesktopBuildError("Electron 归档必须为普通文件。")
    if output.exists() or output.is_symlink() or not output.parent.is_dir():
        raise DesktopBuildError("请选择尚不存在的输出目录，其父目录需要已经存在。")
    # Verify one open file descriptor, then extract from that same descriptor.
    with electron_archive.open("rb") as handle:
        if _digest(handle) != expected["sha256"]:
            raise DesktopBuildError("Electron 官方固定 SHA256 不匹配，未解包。")
        handle.seek(0)
        stage = Path(tempfile.mkdtemp(prefix=".red-magic-desktop-", dir=output.parent))
        try:
            app_root = stage / "Red-Magic-Desktop"
            app_root.mkdir(mode=0o755)
            with zipfile.ZipFile(handle) as archive:
                _extract(archive, app_root)
            native_version = app_root / "version"
            if not native_version.is_file() or native_version.read_text().strip() != lock["version"]:
                raise DesktopBuildError("Electron 归档版本与固定清单不一致。")
            if target == "linux-x64":
                executable = app_root / "electron"
                if not executable.is_file() or executable.read_bytes()[:4] != b"\x7fELF":
                    raise DesktopBuildError("Linux Electron 可执行文件缺失。")
                executable.rename(app_root / "red-magic-desktop")
                resources = app_root / "resources"
                bundle = None
            else:
                resources, bundle = _mac_brand(app_root, version)
            (resources / "default_app.asar").unlink(missing_ok=True)
            packaged_app = resources / "app"
            if packaged_app.exists():
                raise DesktopBuildError("官方归档意外含有待覆盖应用。")
            packaged_app.mkdir(mode=0o755)
            package = json.loads(files["package.json"])
            package["version"] = version
            app_hashes = {}
            for name in APP_FILES:
                raw = (json.dumps(package, ensure_ascii=False, indent=2) + "\n").encode() if name == "package.json" else files[name]
                (packaged_app / name).write_bytes(raw)
                (packaged_app / name).chmod(0o644)
                app_hashes[name] = hashlib.sha256(raw).hexdigest()
            if bundle is not None:
                _seal_macos(bundle)
            shutil.copyfile(source_root / "THIRD_PARTY_NOTICES.md", app_root / "RED_MAGIC_THIRD_PARTY_NOTICES.md")
            note = ("Red Magic " + version + " desktop connection client\n\n"
                    "Unsigned development delivery. No Developer ID, notarization, or production signing.\n"
                    "Connects an administrator-prepared managed workspace. No local model runtime or account keys are bundled.\n"
                    "Linux: run ./red-magic-desktop as a normal user; sandbox must remain enabled.\n"
                    "macOS: locally ad-hoc sealed app; native device acceptance is still required.\n")
            (app_root / "READ_ME.txt").write_text(note)
            receipt = {"schema": 1, "product": "Red Magic", "version": version,
                "kind": "managed-workspace-connection-client", "target": target,
                "electron_version": lock["version"], "electron_archive_sha256": expected["sha256"],
                "desktop_source_sha256": {name: hashlib.sha256(raw).hexdigest() for name, raw in files.items()},
                "packaged_app_sha256": app_hashes,
                "runtime_started": False, "real_workspace_verified": False,
                "production_signed": False, "notarized": False,
                "macos_local_adhoc_verified": bundle is not None,
                "upstream_local_execution_bundled": False,
                "credential_persistence": "in-memory sessions; no persist partition",
                "routing_preferences_persisted": True,
            "mihomo_token_saved_as_preference": False,
            "original_config_backup_may_contain_existing_credentials": True,
                "limits": ["Requires an existing managed workspace server", "No actual model or customer account acceptance",
                           "Binary packaging is not runtime acceptance", "Not a hostile-tenant execution sandbox"]}
            (stage / "Desktop-Build.json").write_text(json.dumps(receipt, ensure_ascii=False, indent=2) + "\n")
            archive_name = f"Red-Magic-Desktop-{version}-{target}.tar.gz"
            archive_path = stage / archive_name
            # tar preserves the internal macOS framework symlinks and executable modes.
            with archive_path.open("wb") as raw, gzip.GzipFile(filename="", fileobj=raw, mode="wb", mtime=0) as gz:
                with tarfile.open(fileobj=gz, mode="w", dereference=False) as tar:
                    def normalize(info):
                        info.uid = info.gid = 0; info.uname = info.gname = ""; info.mtime = 0
                        return info
                    tar.add(app_root, arcname="Red-Magic-Desktop", filter=normalize)
            receipt["artifact"] = {"name": archive_name, "bytes": archive_path.stat().st_size,
                "sha256": hashlib.sha256(archive_path.read_bytes()).hexdigest()}
            (stage / "Desktop-Build.json").write_text(json.dumps(receipt, ensure_ascii=False, indent=2) + "\n")
            os.rename(stage, output)
            return {**receipt, "output": str(output), "artifact_path": str(output / archive_name)}
        except Exception:
            shutil.rmtree(stage)
            raise


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", required=True, choices=("linux-x64", "darwin-arm64", "darwin-x64"))
    parser.add_argument("--electron-archive", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--adhoc-macos", action="store_true")
    args = parser.parse_args(argv)
    try:
        print(json.dumps(build(target=args.target, electron_archive=args.electron_archive,
            output=args.output, adhoc_macos=args.adhoc_macos), ensure_ascii=False, indent=2))
    except (DesktopBuildError, OSError, ValueError, zipfile.BadZipFile) as exc:
        print("桌面构建未完成：" + str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
