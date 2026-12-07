"""Prepare a private, hash-pinned Python runtime for the optional audit hub.

Ordinary Red Magic entry points remain standard-library-only. This module
never changes system Python packages and never falls back to plaintext.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import platform
import shutil
import stat
import subprocess
import sys
import tempfile

from provisioning.common import ActionRequired, SetupError, json_object, lock, path, private_dir, read_private, write_json


VERSIONS = {"cryptography": "50.0.2", "cffi": "2.1.1", "pycparser": "3.0"}
FORMAT = "red-magic-audit-runtime-v1"
PROBE = """import json, sys
from importlib.metadata import version
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
key = AESGCM.generate_key(bit_length=256)
box = AESGCM(key)
nonce = bytes(range(12))
encrypted = box.encrypt(nonce, b'Red Magic runtime check', b'version-1')
assert box.decrypt(nonce, encrypted, b'version-1') == b'Red Magic runtime check'
try:
    box.decrypt(nonce, encrypted, b'changed')
except InvalidTag:
    pass
else:
    raise RuntimeError('authentication_failed')
print(json.dumps({name:version(name) for name in ('cryptography','cffi','pycparser')}))
"""


def _environment():
    # Do not pass caller-controlled PYTHON*/PIP* options, arbitrary indexes,
    # or provider secrets. Existing transport proxies remain usable; their
    # values are never printed and HTTPS certificate verification stays on.
    env = {"PATH": os.defpath, "HOME": str(Path.home()), "LANG": "C.UTF-8"}
    for key in ("SYSTEMROOT", "TMPDIR", "HTTPS_PROXY", "HTTP_PROXY", "ALL_PROXY", "NO_PROXY",
                "https_proxy", "http_proxy", "all_proxy", "no_proxy"):
        if key in os.environ:
            env[key] = os.environ[key]
    return env


def _valid_python(binary):
    try:
        result = subprocess.run([str(binary), "-I", "-c", PROBE], env=_environment(),
                                capture_output=True, timeout=25, check=False)
        return result.returncode == 0 and json.loads(result.stdout) == VERSIONS
    except (OSError, ValueError, subprocess.TimeoutExpired):
        return False


def runtime_python(state_dir):
    """Return only a verified managed runtime; read-only and never downloads."""
    state = path(state_dir)
    root = state / "runtime"
    raw = read_private(root / "runtime.json", missing=True)
    if raw is None:
        return None
    record = json_object(raw)
    expected = {"schema": 1, "kind": FORMAT, "versions": VERSIONS,
                "python_minor": list(sys.version_info[:2])}
    if record != expected:
        raise ActionRequired("消息记录组件版本不匹配；请先停止服务，再使用 runtime-repair 修复私有运行环境。原消息数据保留。")
    # venv's interpreter is intentionally a system interpreter symlink. Its
    # enclosing private directories and fixed marker belong to this installer.
    for directory in (root, root / "venv"):
        try:
            info = path(directory).stat()
        except OSError:
            raise ActionRequired("消息记录运行环境不完整；请先停止服务，再使用 runtime-repair。") from None
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise SetupError("消息记录运行环境目录必须属于当前用户且为私有目录。")
    binary = root / "venv/bin/python"
    if not _valid_python(binary):
        raise ActionRequired("消息记录组件加密自检未通过；请先停止服务，再使用 runtime-repair。不会降级为明文。")
    return binary


def _prepare_venv_support(*, no_prompt):
    if platform.system() == "Darwin":
        raise ActionRequired("此 Mac 的 Python 缺少 venv/ensurepip；请安装带 venv 的 Python 3.10 或更高版本，再用该解释器打开 Red Magic。不会改动系统 Python。")
    if no_prompt or not sys.stdin.isatty() or platform.system() != "Linux":
        raise ActionRequired("此 Python 缺少 venv/ensurepip；Ubuntu/Debian 请先安装 python3-venv，再重新准备消息记录中心。")
    try:
        distribution = platform.freedesktop_os_release().get("ID")
    except OSError:
        distribution = None
    if distribution not in {"ubuntu", "debian"}:
        raise ActionRequired("请用本机系统软件管理器安装 Python venv 支持后重试。")
    from provisioning.user_dependencies import _executable, _run
    apt = _executable("/usr/bin/apt-get", system=True)
    prefix = []
    if os.geteuid() != 0:
        sudo = _executable("/usr/bin/sudo", system=True)
        if not sudo:
            raise ActionRequired("请让管理员安装 python3-venv，然后以原用户重新准备。")
        prefix = [sudo, "--"]
    if not apt:
        raise ActionRequired("未找到系统 apt-get，请安装 Python venv 支持后重试。")
    print("正在准备 Python 的独立环境组件；系统密码由 sudo 自己读取。", flush=True)
    _run([*prefix, apt, "update"])
    _run([*prefix, apt, "install", "-y", "--", "python3-venv"])


def ensure_runtime(state_dir, *, no_prompt=False):
    state = private_dir(state_dir)
    try:
        current = runtime_python(state)
    except ActionRequired:
        # Never silently replace a damaged runtime or one created by another
        # interpreter; the operator can preserve it and retry deliberately.
        raise
    if current:
        return current
    target = state / "runtime"
    requirements = Path(__file__).with_name("audit-requirements.txt")
    if not requirements.is_file() or requirements.is_symlink():
        raise SetupError("安装包缺少消息记录组件的固定依赖清单。")
    with lock(state / "runtime-install"):
        # A repair could have moved the old target after the entry-point
        # check. Do not recreate that missing target until its transaction is
        # reconciled. Repair staging has its own root without this journal.
        from provisioning.runtime_repair import assert_start_allowed
        assert_start_allowed(state, "audit")
        if target.exists():
            raise SetupError("消息记录运行目录已有未确认内容，未覆盖。")
        with tempfile.TemporaryDirectory(prefix=".audit-runtime-", dir=state) as temp:
            stage = private_dir(temp)
            venv = stage / "venv"
            command = [sys.executable, "-I", "-m", "venv", str(venv)]
            made = subprocess.run(command, env=_environment(), capture_output=True, timeout=120, check=False)
            if made.returncode:
                _prepare_venv_support(no_prompt=no_prompt)
                if venv.exists():
                    shutil.rmtree(venv)
                made = subprocess.run(command, env=_environment(), capture_output=True, timeout=120, check=False)
            if made.returncode:
                raise ActionRequired("独立 Python 环境创建失败；原数据未变更。")
            venv.chmod(0o700)
            binary = venv / "bin/python"
            print("正在安装并校验消息记录组件的固定加密依赖。", flush=True)
            try:
                installed = subprocess.run([str(binary), "-I", "-m", "pip", "--isolated",
                    "--disable-pip-version-check", "install", "--no-input", "--only-binary=:all:",
                    "--require-hashes", "--no-cache-dir", "--index-url", "https://pypi.org/simple",
                    "-r", str(requirements)], env=_environment(), capture_output=True, timeout=600, check=False)
            except subprocess.TimeoutExpired:
                raise ActionRequired("固定依赖下载超时，重新运行可重试；未启动记录服务。") from None
            if installed.returncode or not _valid_python(binary):
                raise ActionRequired("固定依赖安装或加密自检失败，请检查 PyPI 网络和 Python 支持；未降级为明文。")
            write_json(stage / "runtime.json", {"schema": 1, "kind": FORMAT, "versions": VERSIONS,
                                               "python_minor": list(sys.version_info[:2])})
            # No executable console scripts are used after the move: invoke
            # the venv interpreter directly, so generated shebangs are irrelevant.
            os.rename(stage, target)
    return runtime_python(state)


def in_managed_runtime(state_dir):
    expected = path(state_dir) / "runtime/venv"
    return Path(sys.prefix).absolute() == expected and _valid_python(sys.executable)

