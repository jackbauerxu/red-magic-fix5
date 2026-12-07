#!/usr/bin/env python3
"""Produce a Mac-native development-build kit; it is not an already built app."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import sys
import tempfile
import zipfile

from desktop_build import APP_FILES, ROOT, DesktopBuildError, _digest, _inputs, _version


def build_kit(*, source_root=ROOT, archives, output):
    root, archives, output = Path(source_root).resolve(), Path(archives), Path(output).absolute()
    files, lock = _inputs(root)
    version = _version(root)
    if output.exists() or output.is_symlink() or not output.parent.is_dir():
        raise DesktopBuildError("请选择尚不存在的套件输出目录。")
    sources = []
    for target in ("darwin-arm64", "darwin-x64"):
        item = lock["targets"][target]
        archive = archives / item["archive"]
        if archive.is_symlink() or not archive.is_file():
            raise DesktopBuildError("缺少 Mac 两种架构的固定官方归档。")
        with archive.open("rb") as handle:
            if _digest(handle) != item["sha256"]:
                raise DesktopBuildError("Mac 官方归档摘要不匹配。")
        sources.append((target, archive, item))
    stage = Path(tempfile.mkdtemp(prefix=".red-magic-mac-kit-", dir=output.parent))
    try:
        kit = stage / "Red-Magic-Mac-Build"
        (kit / "desktop").mkdir(parents=True)
        (kit / "packaging").mkdir()
        (kit / "vendor").mkdir()
        for name in (*APP_FILES, "electron.lock.json"):
            (kit / "desktop" / name).write_bytes(files[name])
        shutil.copyfile(root / "desktop/Build-Mac.command", kit / "Build-Mac.command")
        # The source entry lives one level below the toolkit; the kit entry is at its root.
        command = (kit / "Build-Mac.command").read_text().replace(
            'source_directory="$(CDPATH= cd -- "$script_directory/.." && pwd)"',
            'source_directory="$script_directory"')
        (kit / "Build-Mac.command").write_text(command)
        (kit / "Build-Mac.command").chmod(0o755)
        shutil.copyfile(root / "packaging/desktop_build.py", kit / "packaging/desktop_build.py")
        shutil.copyfile(root / "packaging/validate_macos_backend.py", kit / "packaging/validate_macos_backend.py")
        shutil.copyfile(root / "packaging/macos_release.py", kit / "packaging/macos_release.py")
        shutil.copyfile(root / "MAC_RELEASE_zh.md", kit / "MAC_RELEASE_zh.md")
        (kit / "packaging/build_oneclick.py").write_text(f'VERSION = "{version}"\n')
        shutil.copyfile(root / "THIRD_PARTY_NOTICES.md", kit / "THIRD_PARTY_NOTICES.md")
        (kit / "README_zh.txt").write_text(
            f"Red Magic {version} — Mac 本机开发构建套件\n\n"
            "这不是已经签名、公证和实机运行通过的 .app。\n"
            "1. 在 Mac 上完整解压本 ZIP，保留 desktop、packaging 和 vendor 文件夹。\n"
            "2. 需要已有 Python 3.10 或更高版本。\n"
            "3. 打开 Build-Mac.command；它按本机 Apple Silicon/Intel 架构选用已捆绑的官方 Electron 归档，核对固定SHA256。\n"
            "4. 脚本将生成 Red Magic.app，执行本机 ad-hoc 开发签名并用 codesign 验证，在 Builds 下保存新副本。\n"
            "5. 打开生成的应用，填写管理员已部署的 HTTPS 工作区地址；进入后导入本人连接文件，确认登录。\n\n"
            "脚本不下载依赖、不访问模型、不安装或重启服务、不保存API Key；不会关闭系统安全机制。\n"
            "本机 ad-hoc 签名不代表 Developer ID 生产签名或 Apple 公证；在用户设备实际运行、真实工作区与正式分发仍待验收。\n"
            "若系统要求管理员批准打开开发工具，请遵循该 Mac 的正常管理流程。\n"
            "桌面客户登录使用内存会话，断开/退出清除；消息审计仍由受管服务端执行。\n")
        with (kit / "README_zh.txt").open("a") as guide:
            guide.write("\nMac 托管后端另使用同批完整 Red-Magic.zip / RUN：普通用户可运行记录中心和受管工作区，后台由个人 LaunchAgent 管理。\n"
                        "本套件附 packaging/validate_macos_backend.py；先在完整工具包准备并登记所选后端，提供 --toolkit 完整工具包目录、--state-dir 原实例目录、--role audit或desk 即可只读查看。\n"
                        "显式添加 --exercise-lifecycle 才进行停启/停用检查；应选择空闲实例，并会尝试恢复原运行与登录启动设置。配置中的后台检查/备份任务可能随服务运行。\n"
                        "仅在真实 Mac、已登录桌面会话、真实 launchctl 和应用连接检查全部完成后才记录 lifecycle_verified；Linux 输出 target_required。\n"
                        "LaunchAgent 随该用户登录运行，注销会终止；不代表未登录开机服务、Mac 重启验收、Developer ID 签名或 Apple 公证完成。\n")
        for _target, archive, item in sources:
            destination = kit / "vendor" / item["archive"]
            shutil.copyfile(archive, destination)
            with destination.open("rb") as handle:
                if _digest(handle) != item["sha256"]:
                    raise DesktopBuildError("复制期间官方归档发生变化，未交付套件。")
        inventory = []
        for file in sorted(kit.rglob("*")):
            if file.is_file():
                with file.open("rb") as handle:
                    digest = hashlib.file_digest(handle, "sha256").hexdigest() if hasattr(hashlib, "file_digest") else hashlib.sha256(handle.read()).hexdigest()
                inventory.append({"path": str(file.relative_to(kit)), "bytes": file.stat().st_size, "sha256": digest})
        receipt = {"schema": 1, "kind": "mac-native-development-build-kit", "product": "Red Magic", "version": version,
            "electron_version": lock["version"], "targets": [x[0] for x in sources],
            "official_archives_hash_verified": True, "macos_app_built": False, "macos_runtime_started": False,
            "managed_backend_validator_included": True, "launchd_backend_native_acceptance": "target_required",
            "production_signed": False, "notarized": False, "native_python_required": ">=3.10", "files": inventory}
        (kit / "Kit-Manifest.json").write_text(json.dumps(receipt, ensure_ascii=False, indent=2) + "\n")
        filename = f"Red-Magic-Mac-Build-Kit-{version}.zip"
        zipped = stage / filename
        with zipfile.ZipFile(zipped, "w", compression=zipfile.ZIP_STORED, allowZip64=True) as archive:
            for file in sorted(kit.rglob("*")):
                if not file.is_file():
                    continue
                info = zipfile.ZipInfo("Red-Magic-Mac-Build/" + str(file.relative_to(kit)), (1980, 1, 1, 0, 0, 0))
                info.create_system = 3
                info.external_attr = (stat.S_IFREG | (0o755 if file.name.endswith(".command") else 0o644)) << 16
                with archive.open(info, "w") as destination, file.open("rb") as source:
                    shutil.copyfileobj(source, destination)
        with zipped.open("rb") as handle:
            digest = hashlib.file_digest(handle, "sha256").hexdigest() if hasattr(hashlib, "file_digest") else hashlib.sha256(handle.read()).hexdigest()
        receipt["artifact"] = {"name": filename, "bytes": zipped.stat().st_size, "sha256": digest}
        (stage / "Mac-Kit-Build.json").write_text(json.dumps(receipt, ensure_ascii=False, indent=2) + "\n")
        shutil.rmtree(kit)
        os.rename(stage, output)
        return {**receipt, "artifact_path": str(output / filename)}
    except Exception:
        shutil.rmtree(stage)
        raise


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archives", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        print(json.dumps(build_kit(archives=args.archives, output=args.output), ensure_ascii=False, indent=2))
    except (DesktopBuildError, OSError, ValueError) as exc:
        print("Mac 构建套件未完成：" + str(exc), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
