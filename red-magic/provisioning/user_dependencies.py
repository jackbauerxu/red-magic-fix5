"""Prepare the two optional user-workflow dependencies, on explicit demand.

Call only after the user selected an operation that needs the tool. This is
not a startup/status check. It does not install Homebrew, read passwords, or
run a shell command. System sudo owns its password prompt. A discovered
Homebrew tool may add its verified directory to this process's PATH only;
no shell profile or persistent configuration is changed.
"""
from __future__ import annotations

import os
from pathlib import Path
import platform
import shutil
import stat
import subprocess
import sys

from provisioning.common import ActionRequired, InputCancelled, SetupError


PACKAGES = {"tmux": "tmux", "gpg": "gnupg"}
BREW_PATHS = ("/opt/homebrew/bin/brew", "/usr/local/bin/brew")


def _executable(value, *, system=False):
    """Resolve ordinary executable files, permitting normal package symlinks."""
    try:
        candidate = Path(value)
        if not candidate.is_absolute():
            return None
        resolved = candidate.resolve(strict=True)
        info = resolved.stat()
        owners = {0} if system else {0, os.geteuid()}
        if (not stat.S_ISREG(info.st_mode) or info.st_uid not in owners
                or info.st_mode & 0o022 or not os.access(resolved, os.X_OK)):
            return None
        return str(resolved)
    except (OSError, RuntimeError, ValueError):
        return None


def _find_tool(name, system):
    selected = shutil.which(name)
    if selected:
        executable = _executable(selected)
        if executable is None:
            raise ActionRequired("已找到的 " + name + " 权限或归属不可靠；请修复系统工具后重试。")
        return executable
    # A normal Homebrew installation need not have modified this terminal's
    # PATH yet. No untrusted prefix or package name comes from user input.
    if system == "Darwin":
        for prefix in ("/opt/homebrew/bin", "/usr/local/bin"):
            executable = _executable(str(Path(prefix) / name))
            if executable:
                parent = str(Path(prefix))
                os.environ["PATH"] = parent + os.pathsep + os.environ.get("PATH", "/usr/bin:/bin")
                return executable
    return None


def _run(command):
    try:
        # Inherit the terminal; never collect, pipe, or store a sudo password.
        result = subprocess.run(command, check=False, shell=False)
    except KeyboardInterrupt:
        raise InputCancelled("依赖准备已中断；包管理可能已完成部分步骤，请检查后重试原操作。") from None
    except OSError:
        raise ActionRequired("无法启动系统包管理器；请检查其安装和权限后重试。") from None
    if result.returncode in {130, -2, 143, -15}:
        raise InputCancelled("依赖准备已取消；已完成的系统包管理步骤不会自动撤销。")
    if result.returncode != 0:
        raise ActionRequired("系统包管理未成功完成（退出码 " + str(result.returncode)
                             + "）；请处理终端显示的具体问题，再运行原操作。")


def _install_linux(name):
    try:
        distribution = platform.freedesktop_os_release().get("ID", "").lower()
    except OSError:
        distribution = ""
    if distribution not in {"debian", "ubuntu"}:
        raise ActionRequired("自动准备依赖仅支持 Ubuntu/Debian；请用本机软件管理器安装 "
                             + PACKAGES[name] + " 后重试。")
    sudo = _executable("/usr/bin/sudo", system=True)
    apt = _executable("/usr/bin/apt-get", system=True)
    if not sudo or not apt:
        raise ActionRequired("未找到可用的系统 sudo/apt-get；请让管理员安装 "
                             + PACKAGES[name] + "，然后以原普通用户重试。")
    print("正在准备 " + PACKAGES[name] + "。如需系统密码，请直接在 sudo 提示中输入；Red Magic 不读取密码。", flush=True)
    _run([sudo, "--", apt, "update"])
    _run([sudo, "--", apt, "install", "-y", "--", PACKAGES[name]])


def _install_macos(name):
    if name != "gpg":
        raise ActionRequired("个人远程工作区主机需要 Linux；请在 Linux 开发机准备 tmux。")
    brew = None
    for candidate in BREW_PATHS:
        found = _executable(candidate)
        if found and any(Path(found).is_relative_to(prefix) for prefix in ("/opt/homebrew", "/usr/local")):
            brew = found
            break
    if brew is None:
        raise ActionRequired("这台 Mac 尚未找到正常的 Homebrew。请按 https://brew.sh/ 的官方说明安装，"
                             "再重新运行本操作；也可自行安装 GnuPG 并确保 gpg 可用。Red Magic 不自动下载安装 Homebrew。")
    print("正在通过本机已有 Homebrew 准备 GnuPG；项目备份口令将在工具准备完成后单独询问。", flush=True)
    _run([brew, "install", "gnupg"])


def ensure_tool(name, *, no_prompt=False):
    """Return an absolute tool path, or an actionable failure; never guess success.

    Only tmux and gpg are supported. Missing dependencies may be installed in
    an ordinary user's interactive terminal. Callers must not use this helper
    from status/read-only operations. No inference or network-account action
    is performed here; apt/brew may download the requested system package.
    """
    if not isinstance(name, str) or name not in PACKAGES:
        raise SetupError("依赖引导仅支持 tmux 或 gpg。")
    if not hasattr(os, "geteuid") or os.geteuid() == 0:
        raise ActionRequired("请由实际使用者的普通用户准备依赖，不要使用 sudo 启动 Red Magic。")
    system = platform.system()
    if system not in {"Linux", "Darwin"}:
        raise ActionRequired("依赖引导支持 Linux/macOS；请在受支持的系统上继续。")
    existing = _find_tool(name, system)
    if existing:
        return existing
    if no_prompt or not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ActionRequired("缺少 " + name + "。请在普通用户的交互终端重新运行本操作以准备依赖，"
                             "或先安装 " + PACKAGES[name] + "；当前非交互流程没有执行包管理。")
    if system == "Linux":
        _install_linux(name)
    else:
        _install_macos(name)
    installed = _find_tool(name, system)
    if installed is None:
        raise ActionRequired("包管理已经返回，但仍未找到可用的 " + name
                             + "；请检查安装结果和 PATH 后重试，尚未继续原操作。")
    return installed
