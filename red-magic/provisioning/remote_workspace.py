"""Owned remote workspaces over OpenSSH, with a retained tmux session.

The client transports terminal input, not subscription credentials or model API
requests. The remote helper runs the same verified Red Magic personal entry.
Connection files contain data only; no remote command, SSH option, private key,
OAuth credential, or public-listener configuration is accepted from them.
"""
from __future__ import annotations

import argparse
import datetime as dt
import getpass
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import platform
import pwd
import re
import secrets
import selectors
import shlex
import shutil
import stat
import subprocess
import sys
import time
from types import SimpleNamespace

from provisioning import personal_client
from provisioning.common import (ActionRequired, InputCancelled, Journal, SetupError,
                                 json_object, lock, path, private_dir, read_private,
                                 write_json, write_private)


DEFAULT_STATE = "~/.config/red-magic/workspaces"
DEFAULT_HOST_STATE = "~/.config/red-magic/workspace-host"
HOST_LAUNCHER = "Red-Magic-Workspace.command"
CLIENT_LAUNCHER = "Red-Magic-Remote.command"
REMOTE_HELPER = '"$HOME/.config/red-magic/workspace-host/Red-Magic-Workspace.command"'
CONNECTION_FIELDS = {"schema", "kind", "host", "user", "port", "workspace", "binding_id", "project"}
PROFILE_FIELDS = CONNECTION_FIELDS | {"identity_file", "state", "last_checked_at", "last_exit_code"}
WORKSPACE_FIELDS = {"schema", "workspace", "binding_id", "project", "personal_state", "created_at"}
STATUS_FIELDS = {"schema", "role", "workspace", "binding_id", "project", "personal_ready",
                 "session_running", "inference_tested"}
PROBE_OUTPUT_LIMIT = 32768
PROBE_TIMEOUT_SECONDS = 55


def add_parser(sub):
    p = sub.add_parser("workspace", help="打开自己的远程工作区（已有 VPS 或虚拟机）")
    p.add_argument("--action", choices=("connect", "configure", "status"), default="connect")
    p.add_argument("--profile", default="main", help="本机保存的工作区名称，默认 main")
    p.add_argument("--state-dir", help="本机工作区接入记录目录")
    p.add_argument("--connection", help="导入管理员在目标机器导出的 .workspace.json")
    p.add_argument("--host", help="自己的服务器或虚拟机 SSH 地址")
    p.add_argument("--user", help="目标机器上的普通系统用户名")
    p.add_argument("--port", type=int, help="SSH 端口，默认 22")
    p.add_argument("--workspace", help="远端工作区名称，默认 main")
    p.add_argument("--identity-file", help="本人明确选择的本机 SSH 私钥文件；不会复制或读取其内容")
    p.add_argument("--no-prompt", action="store_true")
    p.add_argument("--simple", action="store_true")
    return p


def add_host_parser(sub):
    p = sub.add_parser("workspace-host", help="在自己的 Linux 开发机准备远程工作区")
    p.add_argument("--action", choices=("prepare", "status", "attach", "export"), default="prepare")
    p.add_argument("--workspace", default="main", help="工作区名称，默认 main")
    p.add_argument("--project", help="工作区已有的项目目录")
    p.add_argument("--state-dir", help="目标机器安装记录；客户端固定入口使用默认目录")
    p.add_argument("--personal-state-dir", help="复用本人已有的 Red Magic 个人目录")
    p.add_argument("--claude-bin", help="首次准备时复用的官方客户端路径")
    p.add_argument("--claude-version", help="首次准备时固定的官方客户端版本")
    p.add_argument("--expect-binding", help="接入端固定核对的工作区身份")
    p.add_argument("--host", help="导出连接文件时填写实际可达的 SSH 地址")
    p.add_argument("--port", type=int, default=22)
    p.add_argument("--no-prompt", action="store_true")
    p.add_argument("--simple", action="store_true")
    return p


def _now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _name(value):
    if not isinstance(value, str) or not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", value):
        raise SetupError("工作区名称需以小写字母开头，最多 32 位，只能含小写字母、数字、下划线和短横线。")
    return value


def _host(value):
    if not isinstance(value, str) or not value or len(value) > 253:
        raise SetupError("SSH 地址格式不正确；只填写主机名或 IP，不含用户名、端口或网址前缀。")
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        if not all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                   for label in value.split(".")):
            raise SetupError("SSH 地址格式不正确；只填写主机名或 IP，不含用户名、端口或网址前缀。") from None
        return value.lower()


def _user(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_.-]{0,63}", value) or value == "root":
        raise SetupError("请使用目标机器上的普通系统用户；此入口不接受 root 或 SSH 命令选项。")
    return value


def _port(value):
    if type(value) is not int or not 1 <= value <= 65535:
        raise SetupError("SSH 端口必须在 1–65535。")
    return value


def _binding(value):
    if not isinstance(value, str) or not re.fullmatch(r"[0-9a-f]{32}", value):
        raise SetupError("远程工作区身份格式不正确。")
    return value


def _remote_path(value):
    if (not isinstance(value, str) or len(value) > 4096 or not value.startswith("/")
            or value == "/" or any(ord(c) < 32 or ord(c) == 127 or c in "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069" for c in value)
            or ".." in Path(value).parts or str(Path(value)) != value):
        raise SetupError("远程项目路径必须是有效的绝对路径。")
    return value


def _normal_user(*, host=False):
    if not hasattr(os, "geteuid") or os.geteuid() == 0 or platform.system() not in ({"Linux"} if host else {"Linux", "Darwin"}):
        raise ActionRequired("远程工作区请用普通系统用户运行，不要加 sudo。工作区主机需要 Linux，接入端支持 Linux/macOS。")


def _terminal(args):
    if getattr(args, "no_prompt", False) or not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ActionRequired("请在交互终端打开工作区，由 SSH 或官方客户端直接处理本人授权。")


def _ask(installer, args, prompt, default=None):
    if getattr(args, "no_prompt", False):
        if default is not None:
            return default
        raise ActionRequired("缺少远程工作区配置；请提供连接文件，或在交互终端填写。")
    try:
        value = installer.ask(prompt + "（0 返回）", default, no_prompt=False)
    except (EOFError, KeyboardInterrupt):
        raise InputCancelled("已返回，已有工作区与项目没有删除。") from None
    if str(value).lower() in {"0", "q", "quit", "退出", "返回"}:
        raise InputCancelled("已返回，已有工作区与项目没有删除。")
    return value


def _identity(value):
    if value is None:
        return None
    item = path(value)
    try:
        info = item.lstat()
    except OSError:
        raise SetupError("SSH 私钥文件不存在；也可不指定私钥，让 SSH 使用本人原有密钥或交互认证。") from None
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077
            or info.st_nlink != 1 or info.st_size > 128 * 1024):
        raise SetupError("所选 SSH 私钥需属于本人，且仅本人可读写；程序没有读取或复制其内容。")
    return str(item)


def _connection(value, *, profile=False):
    fields = PROFILE_FIELDS if profile else CONNECTION_FIELDS
    if (not isinstance(value, dict) or set(value) != fields or type(value.get("schema")) is not int
            or value["schema"] != 1 or value.get("kind") != "red-magic-workspace"):
        raise SetupError("工作区连接记录不是受支持的格式；不会执行文件中的命令或 SSH 选项。")
    if _host(value["host"]) != value["host"]:
        raise SetupError("工作区主机地址不规范。")
    _user(value["user"])
    _port(value["port"])
    _name(value["workspace"])
    pending = profile and value.get("state") == "pending"
    if value["binding_id"] is not None or not pending:
        _binding(value["binding_id"])
    if value["project"] is not None or not pending:
        _remote_path(value["project"])
    if profile:
        if not isinstance(value["state"], str) or value["state"] not in {"pending", "ready"}:
            raise SetupError("工作区接入状态不正确。")
        identity = value.get("identity_file")
        if identity is not None and (not isinstance(identity, str) or str(path(identity)) != identity):
            raise SetupError("SSH 私钥路径记录不正确。")
        if value["last_checked_at"] is not None and not isinstance(value["last_checked_at"], str):
            raise SetupError("工作区检查时间记录不正确。")
        if value["last_exit_code"] is not None and (type(value["last_exit_code"]) is not int or not -255 <= value["last_exit_code"] <= 255):
            raise SetupError("工作区连接退出记录不正确。")
    return value


def _import_connection(value):
    # Only the explicitly selected ordinary file is tightened, then read via
    # the standard no-symlink/private-file reader. Content is never evaluated.
    raw_value = str(value)
    candidate = Path(raw_value).expanduser()
    if not candidate.exists():
        try:
            parts = shlex.split(raw_value)
        except ValueError:
            parts = []
        if len(parts) != 1:
            raise SetupError("请拖入一个完整的 .workspace.json 文件。")
        candidate = Path(parts[0]).expanduser()
    item = path(candidate)
    try:
        before = item.lstat()
        if not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid() or before.st_nlink != 1 or before.st_size > 32768:
            raise SetupError("请选择本人持有的普通工作区连接文件。")
        fd = os.open(item, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        try:
            after = os.fstat(fd)
            if (not stat.S_ISREG(after.st_mode) or after.st_uid != os.geteuid() or after.st_nlink != 1
                    or after.st_size > 32768 or (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino)):
                raise SetupError("工作区连接文件在读取期间改变。")
            os.fchmod(fd, 0o600)
        finally:
            os.close(fd)
        return _connection(json_object(read_private(item, maximum=32768)))
    except OSError:
        raise SetupError("工作区连接文件暂时无法读取，请检查路径和权限。") from None


def _profile_dir(root, name):
    return path(path(root) / _name(name))


def read_profile(name="main", state=None):
    folder = _profile_dir(state or DEFAULT_STATE, name)
    raw = read_private(folder / "connection.json", missing=True, maximum=32768)
    return None if raw is None else _connection(json_object(raw), profile=True)


def list_profiles(state=None):
    root = path(state or DEFAULT_STATE)
    if not root.exists():
        return []
    private_dir(root)
    result = []
    for item in sorted(root.iterdir()):
        if item.name.startswith(".") or not re.fullmatch(r"[a-z][a-z0-9_-]{0,31}", item.name):
            continue
        data = read_profile(item.name, root)
        if data is not None:
            result.append({"profile": item.name, "host": data["host"], "workspace": data["workspace"],
                           "project": data["project"], "state": data["state"]})
    return result


def _executable(name):
    selected = shutil.which(name)
    if not selected:
        if name == "tmux":
            raise ActionRequired("这台 Linux 开发机尚未安装 tmux。请让管理员运行 sudo apt install tmux，再继续准备；程序没有代替你执行提权安装。")
        raise ActionRequired("这台电脑缺少 OpenSSH 客户端，请通过系统软件管理器安装后重试。")
    item = Path(selected).resolve(strict=True)
    info = item.stat()
    if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022 or info.st_uid not in {0, os.geteuid()} or not os.access(item, os.X_OK):
        raise SetupError("系统连接组件的权限或归属不符合要求。")
    return str(item)


def _known_hosts(folder):
    target = path(folder / "known_hosts")
    if not target.exists():
        write_private(target, b"")
    read_private(target, maximum=1024 * 1024)
    return target


def _ssh_config_path(value):
    """Quote for OpenSSH's config parser, not a shell, and retain literal %."""
    value = str(value)
    if any(ord(c) < 32 or ord(c) == 127 for c in value) or "${" in value:
        raise SetupError("工作区接入目录含有 SSH 不支持的控制字符或环境变量表达式，请选择普通目录。")
    return '"' + value.replace("%", "%%").replace("\\", "\\\\").replace('"', '\\"') + '"'


def _ssh_command(record, folder, action, *, interactive=False, no_prompt=False):
    _connection(record, profile=True)
    known = _known_hosts(folder)
    identity = _identity(record.get("identity_file"))
    cmd = [_executable("ssh"), "-F", "/dev/null", "-tt" if interactive else "-T",
           "-o", "ForwardAgent=no", "-o", "ForwardX11=no", "-o", "ClearAllForwardings=yes",
           "-o", "PermitLocalCommand=no", "-o", "EscapeChar=none", "-o", "ControlMaster=no",
           "-o", "ControlPath=none", "-o", "UpdateHostKeys=no", "-o", "GlobalKnownHostsFile=/dev/null",
           "-o", "UserKnownHostsFile=" + _ssh_config_path(known),
           "-o", "StrictHostKeyChecking=" + ("yes" if record["state"] == "ready" or no_prompt else "ask"),
           "-o", "BatchMode=" + ("yes" if no_prompt else "no"), "-o", "ConnectTimeout=12",
           "-o", "ServerAliveInterval=15", "-o", "ServerAliveCountMax=3",
           "-p", str(record["port"]), "-l", record["user"]]
    if identity:
        cmd += ["-o", "IdentitiesOnly=yes", "-i", identity]
    remote_args = ["--action", action, "--workspace", record["workspace"]]
    if record["binding_id"] is not None:
        remote_args += ["--expect-binding", record["binding_id"]]
    # The executable path is fixed and HOME expands only on the remote host.
    # Every variable part is data quoted exactly once for its POSIX shell.
    remote = "exec " + REMOTE_HELPER + " " + shlex.join(remote_args)
    return cmd + [record["host"], remote]


def _checked_status(value, record):
    if (not isinstance(value, dict) or set(value) != STATUS_FIELDS or type(value.get("schema")) is not int
            or value["schema"] != 1 or value.get("role") != "workspace-host"
            or value.get("workspace") != record["workspace"]
            or any(type(value.get(k)) is not bool for k in ("personal_ready", "session_running", "inference_tested"))
            or value["inference_tested"]):
        raise SetupError("目标机器未返回受支持的工作区检查结果，未标记为已接通。")
    _binding(value["binding_id"])
    _remote_path(value["project"])
    if record["binding_id"] is not None and record["binding_id"] != value["binding_id"]:
        raise SetupError("同名远程工作区的身份已经变化，已停止；不会自动连接另一个工作区。")
    if record["project"] is not None and record["project"] != value["project"]:
        raise SetupError("远程项目目录与原连接记录不一致，已停止。")
    return value


def _stop_probe(process):
    """Reap only the SSH probe that this process started; never a session."""
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=2)


def _capture_probe(command):
    """Bound output as it arrives, including a host that never closes stdout.

    communicate()/run(capture_output=True) would keep an unlimited response in
    memory before a post-hoc size check. Read at most limit+1 bytes, then stop
    this probe. Native SSH continues to own password/host-key prompts on tty.
    """
    process = None
    selector = None
    payload = bytearray()
    deadline = time.monotonic() + PROBE_TIMEOUT_SECONDS
    try:
        process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=None)
        selector = selectors.DefaultSelector()
        selector.register(process.stdout, selectors.EVENT_READ)
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise subprocess.TimeoutExpired(command, PROBE_TIMEOUT_SECONDS)
            if not selector.select(remaining):
                raise subprocess.TimeoutExpired(command, PROBE_TIMEOUT_SECONDS)
            part = os.read(process.stdout.fileno(), min(4096, PROBE_OUTPUT_LIMIT + 1 - len(payload)))
            if not part:
                break
            payload.extend(part)
            if len(payload) > PROBE_OUTPUT_LIMIT:
                raise SetupError("远端检查输出超出限制，已停止本次探测；未保存原始内容。")
        code = process.wait(timeout=max(0.001, deadline - time.monotonic()))
        return code, bytes(payload)
    except KeyboardInterrupt:
        raise InputCancelled("已取消本次连接检查，工作区连接记录已保留。") from None
    except subprocess.TimeoutExpired:
        raise ActionRequired("工作区检查超时。请检查机器是否在线；已有配置已保留。") from None
    except OSError:
        raise ActionRequired("SSH 连接检查无法完成，请检查系统 SSH 客户端。") from None
    finally:
        if selector is not None:
            selector.close()
        if process is not None:
            _stop_probe(process)
            if process.stdout is not None:
                process.stdout.close()


def _probe(record, folder, *, no_prompt):
    code, output = _capture_probe(_ssh_command(record, folder, "status", no_prompt=no_prompt))
    if code != 0:
        raise ActionRequired("未接通已准备的工作区。请检查 SSH 地址、用户、主机指纹与登录权限；目标机器需先运行安装包 --workspace-host。原配置已保留。")
    return _checked_status(json_object(output), record)


def _new_profile(args, installer):
    connection = getattr(args, "connection", None)
    supplied = any(getattr(args, field, None) is not None for field in ("host", "user", "port", "workspace"))
    if connection is None and not supplied and not getattr(args, "no_prompt", False):
        print("\n连接自己已准备好的 VPS 或虚拟机。首次优先导入 .workspace.json；它不包含账号密码或 API Key。")
        choice = _ask(installer, args, "1 导入工作区连接文件；2 填写 SSH 地址", "1")
        if choice == "1":
            connection = _ask(installer, args, "工作区连接文件（可拖入终端）")
        elif choice != "2":
            raise ActionRequired("请选择 1 或 2 后继续。")
    if connection is not None:
        record = _import_connection(connection)
        for field in ("host", "user", "port", "workspace"):
            explicit = getattr(args, field, None)
            if explicit is not None and explicit != record[field]:
                raise SetupError("连接文件与命令中的目标不一致，未自动改绑。")
    else:
        host = _host(getattr(args, "host", None) or _ask(installer, args, "SSH 主机名或 IP"))
        user = _user(getattr(args, "user", None) or _ask(installer, args, "远端普通系统用户名", getpass.getuser()))
        record = {"schema": 1, "kind": "red-magic-workspace", "host": host, "user": user,
                  "port": _port(22 if getattr(args, "port", None) is None else args.port),
                  "workspace": _name(getattr(args, "workspace", None) or "main"),
                  "binding_id": None, "project": None}
    record.update({"identity_file": _identity(getattr(args, "identity_file", None)), "state": "pending",
                   "last_checked_at": None, "last_exit_code": None})
    return _connection(record, profile=True)


def _compare_arguments(record, args):
    if getattr(args, "connection", None):
        incoming = _import_connection(args.connection)
        if any(incoming[k] != record[k] for k in CONNECTION_FIELDS):
            raise SetupError("此名称已绑定另一份连接配置，请使用新的 --profile 名称。")
    for field in ("host", "user", "port", "workspace"):
        explicit = getattr(args, field, None)
        if explicit is not None and explicit != record[field]:
            raise SetupError("已有工作区的连接目标不能静默更换，请使用新的 --profile 名称。")
    identity = getattr(args, "identity_file", None)
    if identity is not None and _identity(identity) != record["identity_file"]:
        raise SetupError("此配置的 SSH 身份文件不同，请使用新的 --profile 名称明确配置。")


def _persist_client_launcher(folder, profile, root, installer):
    manifest_file = folder / "launcher.json"
    previous_raw = read_private(manifest_file, missing=True)
    previous = json_object(previous_raw) if previous_raw is not None else None
    toolkit, digest = personal_client._toolkit(installer, installer.persist_source("client"))
    interpreter = str(Path(sys.executable).resolve(strict=True))
    command = [interpreter, "-E", "-s", str(toolkit / "oneclick.py"), "workspace", "--profile", profile,
               "--state-dir", str(root), "--simple"]
    content = "#!/bin/sh\nset -eu\nunset BASH_ENV ENV CDPATH PYTHONPATH PYTHONHOME\nexec " + shlex.join(command) + " \"$@\"\n"
    target = folder / CLIENT_LAUNCHER
    current = read_private(target, missing=True, maximum=65536)
    if current is not None and (previous is None or hashlib.sha256(current).hexdigest() != previous.get("sha256")):
        raise SetupError("工作区快捷入口被其他内容替换，未覆盖。")
    write_private(target, content)
    target.chmod(0o700)
    write_json(manifest_file, {"schema": 1, "sha256": hashlib.sha256(content.encode()).hexdigest(),
                               "toolkit_directory": str(toolkit), "toolkit_manifest": digest})
    return target


def _client(args, installer):
    _normal_user()
    root = private_dir(getattr(args, "state_dir", None) or DEFAULT_STATE)
    profile = _name(getattr(args, "profile", "main"))
    folder = _profile_dir(root, profile)
    action = args.action
    # An explicit status check never creates a new target or prompts for one.
    if action == "status" and read_profile(profile, root) is None:
        raise ActionRequired("尚未配置这个远程工作区，请先选择“打开我的远程工作区”完成接入。")
    if action == "connect":
        _terminal(args)
    with lock(folder):
        record = read_profile(profile, root)
        if record is None:
            record = _new_profile(args, installer)
            write_json(folder / "connection.json", record)
        else:
            _compare_arguments(record, args)
        if record["state"] == "pending" and not getattr(args, "no_prompt", False):
            print("首次连接请核对 SSH 显示的主机指纹。密码或密钥口令由 SSH 直接读取，Red Magic 不保存。", flush=True)
        status = _probe(record, folder, no_prompt=action == "status" or getattr(args, "no_prompt", False))
        record.update({"state": "ready", "binding_id": status["binding_id"], "project": status["project"],
                       "last_checked_at": _now()})
        write_json(folder / "connection.json", record)
        launcher = None if action == "status" else _persist_client_launcher(folder, profile, root, installer)
    if action == "status":
        print(json.dumps({"profile": profile, "connection_checked": True, **status}, ensure_ascii=False, indent=2))
        return 0
    if action == "configure":
        print("\nRed Magic 远程工作区已接通。项目：" + record["project"])
        print("下次打开：" + shlex.quote(str(launcher)))
        print("这里只核对连接和工作区身份；尚未执行真实模型任务。")
        return 0
    print("正在打开自己的远程项目。临时离开：Ctrl+B 后按 D；再次打开会连接同一工作区。", flush=True)
    try:
        result = subprocess.run(_ssh_command(record, folder, "attach", interactive=True), check=False)
        code = result.returncode
    except KeyboardInterrupt:
        code = 130
    except OSError:
        raise ActionRequired("连接程序未能启动；原配置已保留。") from None
    with lock(folder):
        current = read_profile(profile, root)
        if current is None or any(current[k] != record[k] for k in CONNECTION_FIELDS | {"identity_file"}):
            raise SetupError("连接期间本机工作区配置改变，未覆盖新记录。")
        current["last_exit_code"] = code
        write_json(folder / "connection.json", current)
    if code in {130, -2}:
        raise InputCancelled("已离开远程连接，原工作区和接入记录已保留；再次打开可核对并连接原会话。")
    if code == 255:
        raise ActionRequired("SSH 连接中断。远端进程是否继续取决于主机状态；重新打开此入口会核对并连接原工作区。")
    if code != 0:
        raise ActionRequired("远程会话未正常完成；配置已保留。请检查目标机上的个人登录、项目和 tmux 状态后重试。")
    return 0


def _project(value):
    if value is None:
        raise ActionRequired("请选择远程开发机上的项目文件夹。")
    candidate = Path(str(value)).expanduser()
    if not candidate.is_dir():
        try:
            parts = shlex.split(str(value))
        except ValueError:
            parts = []
        if len(parts) == 1:
            candidate = Path(parts[0]).expanduser()
    item = path(candidate)
    try:
        info = item.stat()
    except OSError:
        raise ActionRequired("项目文件夹不存在，请先在这台开发机创建或下载自己的项目。") from None
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022
            or item in {Path("/"), Path.home()}
            or item == Path(__file__).resolve().parents[1]
            or path(DEFAULT_HOST_STATE) == item or path(personal_client.DEFAULT_STATE) == item):
        raise SetupError("请选择本人持有、其他人不可写的具体项目目录，不要选择整个主目录、系统根目录或程序配置目录。")
    return _remote_path(str(item))


def _workspace(root, name):
    raw = read_private(path(root / "workspaces" / (_name(name) + ".json")), missing=True)
    if raw is None:
        return None
    value = json_object(raw)
    if (set(value) != WORKSPACE_FIELDS or type(value.get("schema")) is not int or value["schema"] != 1
            or value.get("workspace") != name or not isinstance(value.get("created_at"), str)):
        raise SetupError("远端工作区记录格式不正确。")
    _binding(value["binding_id"])
    _remote_path(value["project"])
    if str(path(value["personal_state"])) != value["personal_state"]:
        raise SetupError("远端个人环境目录记录不正确。")
    return value


def _check_expected(record, args):
    expected = getattr(args, "expect_binding", None)
    if expected is not None and _binding(expected) != record["binding_id"]:
        raise SetupError("远端工作区身份与接入端固定绑定不同，已拒绝连接。")
    supplied = getattr(args, "project", None)
    if supplied is not None and _project(supplied) != record["project"]:
        raise SetupError("工作区已经绑定其他项目，请为新项目使用新的 --workspace 名称。")


def _host_program(root, installer, *, prepare=False):
    record_file, launcher = root / "program.json", root / HOST_LAUNCHER
    raw = read_private(record_file, missing=True)
    previous = json_object(raw) if raw is not None else None
    current = read_private(launcher, missing=True, maximum=65536)
    if current is not None and (previous is None or hashlib.sha256(current).hexdigest() != previous.get("launcher_sha256")):
        raise SetupError("远程工作区启动器已被其他内容替换，未执行或覆盖。")
    if not prepare:
        if previous is None or current is None:
            raise ActionRequired("目标机器尚未准备工作区入口，请先运行 --workspace-host。")
        personal_client._toolkit(installer, previous.get("toolkit_directory", ""), previous.get("toolkit_manifest"))
        return launcher
    folder, digest = personal_client._toolkit(installer, installer.persist_source("client"))
    interpreter = str(Path(sys.executable).resolve(strict=True))
    command = [interpreter, "-E", "-s", str(folder / "oneclick.py"), "workspace-host", "--state-dir", str(root)]
    content = "#!/bin/sh\nset -eu\nunset BASH_ENV ENV CDPATH PYTHONPATH PYTHONHOME\nexec " + shlex.join(command) + " \"$@\"\n"
    write_private(launcher, content)
    launcher.chmod(0o700)
    write_json(record_file, {"schema": 1, "toolkit_directory": str(folder), "toolkit_manifest": digest,
                             "launcher_sha256": hashlib.sha256(content.encode()).hexdigest()})
    return launcher


def _personal_args(record, args, action):
    return SimpleNamespace(action=action, state_dir=record["personal_state"], project=record["project"],
                           claude_bin=getattr(args, "claude_bin", None),
                           claude_version=getattr(args, "claude_version", None),
                           no_prompt=getattr(args, "no_prompt", False), simple=True)


def _personal_status(record):
    state = path(record["personal_state"])
    previous = personal_client.read_installation(state)
    if previous is None:
        return False
    journal = Journal(state, "personal", str(state))
    application = personal_client._application(journal, install=False)
    return personal_client._status(application, journal.plan)["loggedIn"]


def _socket(root):
    target = path(root / "session.sock")
    if len(os.fsencode(target)) > 100:
        raise SetupError("工作区目录过长，无法创建私有会话套接字；请使用默认的较短主目录。")
    if target.exists():
        info = target.lstat()
        # tmux normally creates a 0660 socket. Its entire parent is 0700;
        # accepting its group bits does not grant another user traversal.
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o007:
            raise SetupError("工作区会话套接字归属或权限不正确。")
    return target


def _tmux(root, *args, interactive=False):
    command = [_executable("tmux"), "-S", str(_socket(root)), "-f", "/dev/null", *args]
    try:
        return subprocess.run(command, check=False, stdout=None if interactive else subprocess.PIPE,
                              stderr=None if interactive else subprocess.PIPE,
                              timeout=None if interactive else 15)
    except KeyboardInterrupt:
        raise InputCancelled("已离开本次工作区连接，项目和原会话记录已保留。") from None
    except subprocess.TimeoutExpired:
        raise ActionRequired("工作区会话组件检查超时；没有终止任何现有会话。") from None
    except OSError:
        raise ActionRequired("工作区会话组件无法启动。") from None


def _session_name(record):
    return "rmw-" + _binding(record["binding_id"])


def _session_running(root, record):
    session = _session_name(record)
    existing = _tmux(root, "has-session", "-t", "=" + session)
    if existing.returncode == 1:
        return False
    if existing.returncode != 0:
        raise ActionRequired("无法核对远端会话状态，未创建替代会话。")
    marker = _tmux(root, "show-options", "-qv", "-t", "=" + session, "@red-magic-binding")
    if marker.returncode != 0 or marker.stdout.decode("ascii", "replace").strip() != record["binding_id"]:
        raise SetupError("同名 tmux 会话不属于此工作区，未接管。")
    return True


def _export(root, record, args, installer):
    host = getattr(args, "host", None)
    if host is None:
        host = _ask(installer, args, "其他电脑实际可达的 SSH 主机名或 IP（不自动猜测公网地址）")
    exported = {"schema": 1, "kind": "red-magic-workspace", "host": _host(host),
                "user": _user(pwd.getpwuid(os.geteuid()).pw_name), "port": _port(getattr(args, "port", 22)),
                "workspace": record["workspace"], "binding_id": record["binding_id"], "project": record["project"]}
    _connection(exported)
    target = private_dir(root / "connections") / (record["workspace"] + ".workspace.json")
    write_json(target, exported)
    return target


def _host_run(args, installer):
    _normal_user(host=True)
    root = private_dir(getattr(args, "state_dir", None) or DEFAULT_HOST_STATE)
    name = _name(getattr(args, "workspace", "main"))
    action = args.action
    _executable("tmux")
    record = _workspace(root, name)
    if action != "prepare" and record is None:
        raise ActionRequired("目标机器尚未准备这个工作区，请先运行安装包 --workspace-host。")
    if record is not None:
        _check_expected(record, args)
    if action == "prepare":
        # Preparation preserves the official personal login and never starts a
        # model task. Its new shortest-flow action is deliberately not used.
        personal_state = path(getattr(args, "personal_state_dir", None)
                              or (record["personal_state"] if record else personal_client.DEFAULT_STATE))
        if record is not None and str(personal_state) != record["personal_state"]:
            raise SetupError("原工作区的个人授权目录不同，未改绑。")
        temporary = record or {"personal_state": str(personal_state), "project": None}
        if personal_client.run(_personal_args(temporary, args, "install"), installer) != 0:
            raise ActionRequired("个人官方登录尚未准备好，请从原入口继续。")
        project_value = getattr(args, "project", None)
        if record is None and project_value is None:
            project_value = _ask(installer, args, "项目文件夹（可拖入这台开发机上的目录）")
        project = _project(record["project"] if record is not None else project_value)
        with lock(root):
            current = _workspace(root, name)
            if current != record:
                raise SetupError("准备期间工作区配置发生变化，请重新核对。")
            _host_program(root, installer, prepare=True)
            if record is None:
                record = {"schema": 1, "workspace": name, "binding_id": secrets.token_hex(16),
                          "project": project, "personal_state": str(personal_state), "created_at": _now()}
                private_dir(root / "workspaces")
                write_json(root / "workspaces" / (name + ".json"), record)
        print("\nRed Magic 远程工作区已准备好。项目：" + project)
        if path(DEFAULT_HOST_STATE) != root:
            print("使用了自定义工作区目录；标准远程入口只连接默认目录，请在默认目录准备后再向其他电脑交付。")
            return 0
        target = _export(root, record, args, installer)
        print("把这份私有连接文件交给自己另一台电脑，在 Red Magic 中导入：" + str(target))
        print("尚未执行真实模型任务，也没有自动创建 VPS、改变网络出口或发布公网端口。")
        return 0
    _host_program(root, installer)
    _project(record["project"])
    if action == "export":
        target = _export(root, record, args, installer)
        print("私有工作区连接文件：" + str(target))
        return 0
    if action == "status":
        ready = _personal_status(record)
        running = _session_running(root, record)
        print(json.dumps({"schema": 1, "role": "workspace-host", "workspace": name,
                          "binding_id": record["binding_id"], "project": record["project"],
                          "personal_ready": ready, "session_running": running, "inference_tested": False},
                         ensure_ascii=False))
        return 0
    _terminal(args)
    if not _personal_status(record):
        if personal_client.run(_personal_args(record, args, "login"), installer) != 0:
            raise ActionRequired("工作区需要本人重新登录，项目和会话记录已保留。")
    session = _session_name(record)
    with lock(root):
        if _workspace(root, name) != record:
            raise SetupError("工作区绑定在连接期间改变，未启动。")
        if not _session_running(root, record):
            # The verified personal launcher starts the chosen project without
            # reading, copying or translating official credentials.
            personal_state = path(record["personal_state"])
            journal = Journal(personal_state, "personal", str(personal_state))
            launcher = personal_client._launcher(journal, installer, install=False)
            command = shlex.join([str(launcher), "--project", record["project"]])
            created = _tmux(root, "new-session", "-d", "-s", session, "-c", record["project"], command)
            if created.returncode != 0:
                raise ActionRequired("无法启动项目会话；没有替换或终止其他会话。")
            marked = _tmux(root, "set-option", "-t", "=" + session, "@red-magic-binding", record["binding_id"])
            if marked.returncode != 0 or not _session_running(root, record):
                raise ActionRequired("项目进程没有保持运行，请在开发机检查个人登录与启动器后重试。")
    print("已进入远程项目；Ctrl+B 后按 D 暂时离开。再次连接会恢复同一活动会话。", flush=True)
    result = _tmux(root, "attach-session", "-t", "=" + session, interactive=True)
    return result.returncode


def run(args, installer):
    if args.role == "workspace":
        return _client(args, installer)
    if args.role == "workspace-host":
        return _host_run(args, installer)
    raise SetupError("不支持的远程工作区入口。")
