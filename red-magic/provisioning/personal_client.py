"""Personal Red Magic entry using the unmodified official CLI's own sign-in.

This module never opens credential files or intermediates an OAuth exchange.
Only the official CLI talks to the login service and owns its isolated profile.
``auth status`` is metadata, not a remote entitlement or inference check.
"""
from __future__ import annotations

import hashlib
import datetime as dt
import json
import os
from pathlib import Path
import platform
import re
import shlex
import stat
import subprocess
import sys

from provisioning import claude_setup
from provisioning.common import (ActionRequired, InputCancelled, Journal, SetupError,
                                 json_object, lock, path, private_dir, read_private,
                                 write_private)


DEFAULT_STATE = "~/.config/red-magic/personal"
MINIMUM_VERSION = (2, 1, 268)
LAUNCHER_NAME = "Red-Magic-Personal.command"
PLAN_FIELDS = {"schema", "config_directory", "anthropic_directory", "application_directory",
               "requested_binary", "claude_version"}
AUTH_METHODS = {"none", "claude.ai", "oauth_token", "api_key", "api_key_helper", "third_party"}
SUBSCRIPTIONS = {"free", "pro", "max", "ultra", "team", "enterprise"}
# Retain ordinary terminal, desktop, networking and development-agent plumbing.
# Credentials and provider selectors are not inherited from a gateway shell.
ENVIRONMENT_KEYS = {
    "HOME", "PATH", "USER", "LOGNAME", "SHELL", "TERM", "COLORTERM", "TERM_PROGRAM",
    "TERM_PROGRAM_VERSION", "LANG", "LANGUAGE", "TZ", "NO_COLOR", "FORCE_COLOR",
    "DISPLAY", "WAYLAND_DISPLAY", "XAUTHORITY", "XDG_RUNTIME_DIR", "XDG_SESSION_TYPE",
    "XDG_CURRENT_DESKTOP", "XDG_DATA_DIRS", "DBUS_SESSION_BUS_ADDRESS", "BROWSER",
    "SSH_AUTH_SOCK", "SSH_AGENT_PID", "SSH_TTY", "SSH_CONNECTION", "SSH_CLIENT",
    "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "http_proxy", "https_proxy",
    "all_proxy", "no_proxy", "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE",
    "CURL_CA_BUNDLE", "TMPDIR", "TMP", "TEMP", "EDITOR", "VISUAL",
    "WSL_DISTRO_NAME", "WSL_INTEROP", "WSLENV",
}
ROUTE_SETTINGS = {"apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh"}
ROUTE_PREFIXES = ("ANTHROPIC_", "CLAUDE_", "CAGE_", "AWS_", "GOOGLE_", "AZURE_", "NODE_")
CHANNEL_PLUGINS = ("telegram@claude-plugins-official", "discord@claude-plugins-official")


def local_session_arguments():
    """Ordinary personal use never opts in to a messaging plugin's MCP server."""
    return ["--setting-sources", "user", "--settings", json.dumps(
        {"enabledPlugins": {name: False for name in CHANNEL_PLUGINS}}, separators=(",", ":"))]


def add_parser(sub):
    parser = sub.add_parser("personal", help="Red Magic 个人使用：直接登录本人的官方订阅")
    parser.add_argument("--action", choices=("use", "choose-project", "install", "start", "login", "status"), default="use")
    parser.add_argument("--state-dir", help="个人安装记录，默认 ~/.config/red-magic/personal")
    parser.add_argument("--claude-bin", help="复用现有官方开发组件的路径")
    parser.add_argument("--claude-version", help="首次安装时固定的官方组件版本")
    parser.add_argument("--project", help="开始使用时打开的项目文件夹")
    parser.add_argument("--no-prompt", action="store_true", help="只准备或检查；不启动交互式登录或会话")
    parser.add_argument("--simple", action="store_true", help="显示简洁结果和下一步")
    return parser


def _normal_user():
    if platform.system() not in {"Linux", "Darwin"} or not hasattr(os, "geteuid") or os.geteuid() == 0:
        raise ActionRequired("Red Magic 个人使用需要 Linux/macOS 普通用户，请在个人终端运行，不要使用 sudo。")


def _plain_path(value, *, links=False):
    value = str(value)
    if not value or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise SetupError("本地路径含有无效字符。")
    expanded = Path(os.path.abspath(os.path.expanduser(value)))
    return expanded if links else path(value)


def _version(value):
    if not isinstance(value, str) or not re.fullmatch(r"(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)", value):
        raise SetupError("开发组件版本必须是明确的数字版本。")
    return tuple(int(part) for part in value.split("."))


def _validate_plan(plan, state):
    if (not isinstance(plan, dict) or set(plan) != PLAN_FIELDS
            or type(plan.get("schema")) is not int or plan["schema"] != 1):
        raise SetupError("个人安装计划格式无效，未接管其他环境。")
    for key, child in (("config_directory", "claude-config"), ("anthropic_directory", "anthropic-profiles"),
                       ("application_directory", "application")):
        if plan[key] != str(state / child) or _plain_path(plan[key]) != state / child:
            raise SetupError("个人安装目录与记录不一致，未改用其他配置。")
    binary = plan["requested_binary"]
    if binary is not None and (not isinstance(binary, str) or not Path(binary).is_absolute()
                               or str(_plain_path(binary, links=True)) != binary):
        raise SetupError("个人开发组件路径无效。")
    if plan["claude_version"] is not None:
        _version(plan["claude_version"])
    return plan


def read_installation(state=None):
    """Return only our previous progress; never read official auth credentials.

    A prior ``complete`` result is useful for menus, not fresh proof of sign-in.
    ``run(... action=status/start ...)`` performs a new official status check.
    """
    directory = _plain_path(state or DEFAULT_STATE)
    raw = read_private(directory / "installer.json", missing=True)
    if raw is None:
        return None
    data = json_object(raw)
    if (type(data.get("schema")) is not int or data["schema"] != 1 or data.get("role") != "personal"
            or data.get("identity") != str(directory) or not isinstance(data.get("stages"), dict)):
        raise SetupError("该目录不是 Red Magic 个人安装记录，未接管。")
    _validate_plan(data.get("plan"), directory)
    status = data.get("status")
    if not isinstance(status, str) or status not in {"planned", "running", "complete", "action_required", "failed"}:
        raise SetupError("个人安装状态格式无效。")
    last_project = data.get("last_project")
    if last_project is not None:
        if (not isinstance(last_project, str) or not Path(last_project).is_absolute()
                or str(_plain_path(last_project, links=True)) != last_project):
            raise SetupError("个人项目记录格式无效，请保留原记录并检查。")
    available = False
    if last_project is not None:
        try:
            available = _project_path(last_project).is_dir()
        except (SetupError, OSError):
            pass
    return {"role": "personal", "state_directory": str(directory), "status": status,
            "previously_ready": status == "complete",
            "launcher": str(directory / LAUNCHER_NAME),
            "last_project": last_project, "project_available": available}


def _plan(args, state):
    previous = read_installation(state)
    binary = getattr(args, "claude_bin", None)
    binary = str(_plain_path(binary, links=True)) if binary is not None else None
    version = getattr(args, "claude_version", None)
    if version is not None:
        _version(version)
    if previous is not None:
        saved = json_object(read_private(state / "installer.json"))["plan"]
        for key, supplied in (("requested_binary", binary), ("claude_version", version)):
            if supplied is not None and saved[key] != supplied:
                raise SetupError("输入与原个人安装计划不同；请继续原任务，不会静默更换程序或配置。")
        return saved
    if getattr(args, "action", "install") not in {"install", "use"}:
        raise ActionRequired("尚未准备个人入口，请先选择“我自己使用”完成安装。")
    if state.exists() and any(p.name != ".installer.lock" for p in state.iterdir()):
        raise SetupError("个人目录已有内容但没有本工具的安装记录；未接管或覆盖。")
    return {"schema": 1, "config_directory": str(state / "claude-config"),
            "anthropic_directory": str(state / "anthropic-profiles"),
            "application_directory": str(state / "application"),
            "requested_binary": binary, "claude_version": version}


def _check_isolation(plan):
    config = private_dir(plan["config_directory"])
    profiles = private_dir(plan["anthropic_directory"])
    # Federation profiles have precedence outside CLAUDE_CONFIG_DIR. This
    # dedicated directory must remain empty; do not inspect its credentials.
    if any(profiles.iterdir()):
        raise ActionRequired("个人入口检测到额外的账户路由配置，已暂停；请保留原文件并恢复个人入口的空路由目录。")
    raw = read_private(config / "settings.json", missing=True, maximum=2 * 1024 * 1024)
    if raw is not None:
        settings = json_object(raw)
        env = settings.get("env", {})
        if not isinstance(env, dict) or any(not isinstance(k, str) or not isinstance(v, str) for k, v in env.items()):
            raise ActionRequired("个人设置中的环境变量格式有误，未启动。")
        if (any(key in settings for key in ROUTE_SETTINGS)
                or settings.get("forceLoginMethod") == "console"
                or any(k.upper().startswith(ROUTE_PREFIXES) for k in env)):
            raise ActionRequired("个人设置包含 API 或账户路由选项，已暂停以免使用错误计费方式；未修改这些设置。")
    return config


def child_environment(plan, original=None):
    """Build child-only environment; never mutate os.environ or global files."""
    source = os.environ if original is None else original
    clean = {key: value for key, value in source.items()
             if key in ENVIRONMENT_KEYS or re.fullmatch(r"LC_[A-Z_]+", key)}
    clean.update({"CLAUDE_CONFIG_DIR": plan["config_directory"],
                  "ANTHROPIC_CONFIG_DIR": plan["anthropic_directory"],
                  "DISABLE_AUTOUPDATER": "1", "DISABLE_UPDATES": "1"})
    return clean


def _cached_application(plan):
    """Refuse missing local inputs before a status/start could trigger repair."""
    directory = _plain_path(plan["application_directory"])
    selection = json_object(read_private(directory / "selection.json"))
    application = json_object(read_private(directory / "application.json"))
    binary = application.get("binary")
    if not isinstance(binary, str) or not Path(binary).is_absolute():
        raise SetupError("个人开发组件安装记录无效。")
    claude_setup._executable(binary)
    if selection.get("source") == "managed":
        version = selection.get("version")
        _version(version)
        metadata = directory / "metadata" / version
        required = [metadata / "manifest.json", directory / "release.json", Path(binary).parent / "release.json"]
        if claude_setup._gpg() is not None:
            required.extend((metadata / "manifest.json.sig", metadata / "claude-code.asc"))
        for entry in required:
            if read_private(entry, missing=True) is None:
                raise ActionRequired("个人开发组件的本地校验文件不完整，请选择“继续安装”修复后再启动。")
    elif selection.get("source") != "existing":
        raise SetupError("个人开发组件选择记录无效。")


def _application(journal, *, install):
    plan = journal.plan
    try:
        if not install:
            _cached_application(plan)
        application = claude_setup.ensure_application(
            plan["application_directory"], binary=plan["requested_binary"],
            version=plan["claude_version"], install_missing=install, progress=print)
    except claude_setup.ClaudeSetupError:
        raise ActionRequired("Red Magic 开发组件未通过校验；请恢复原组件或通过原安装方式更新后重试。") from None
    if not isinstance(application, dict) or application.get("status") != "application_ready":
        reason = application.get("reason") if isinstance(application, dict) else None
        if reason == "native_claude_requires_gnupg":
            raise ActionRequired("此 Linux 系统缺少 GnuPG，尚不能验证官方安装包；请先用系统软件中心安装 GnuPG 后重试。")
        raise ActionRequired("Red Magic 开发组件尚未准备好；请恢复原安装或重试“继续安装”。")
    if _version(application.get("version")) < MINIMUM_VERSION:
        raise ActionRequired("现有开发组件低于 2.1.268，无法确认个人配置目录；请通过原安装方式升级后重试。原程序未被替换。")
    claude_setup._executable(application["binary"])
    return application


def _toolkit(installer, directory, expected=None):
    folder = _plain_path(directory)
    if not folder.is_dir():
        raise SetupError("可维护的 Red Magic 程序目录不存在。")
    info = folder.stat()
    if info.st_uid != os.geteuid() or info.st_mode & 0o022:
        raise SetupError("Red Magic 程序目录的所有者或写权限不正确。")
    digest, _ = installer.source_manifest(folder)
    if (not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{16}", digest)
            or expected is not None and digest != expected):
        raise SetupError("Red Magic 程序完整性与安装记录不一致。")
    return folder, digest


def _launcher(journal, installer, *, install):
    directory, expected = journal.data.get("toolkit_directory"), journal.data.get("toolkit_manifest")
    if not isinstance(directory, str) or not isinstance(expected, str):
        raise ActionRequired("个人启动程序还未保存完整，请先继续安装。")
    folder, digest = _toolkit(installer, directory, expected)
    interpreter = Path(sys.executable).resolve(strict=True)
    info = interpreter.stat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid not in {0, os.geteuid()}
            or info.st_mode & 0o022 or not os.access(interpreter, os.X_OK)):
        raise SetupError("个人启动程序的 Python 解释器不可安全使用。")
    command = [str(interpreter), "-E", "-s", str(folder / "oneclick.py"), "personal", "--action", "use",
               "--state-dir", str(journal.directory), "--simple"]
    content = ("#!/bin/sh\nset -eu\nunset BASH_ENV ENV CDPATH PYTHONPATH PYTHONHOME\nexec "
               + shlex.join(command) + " \"$@\"\n")
    target = journal.directory / LAUNCHER_NAME
    existing = read_private(target, missing=True, maximum=65536)
    expected_launcher = journal.data.get("launcher_sha256")
    if existing is not None and existing != content.encode():
        if not install or hashlib.sha256(existing).hexdigest() != expected_launcher:
            raise SetupError("个人启动器已被其他内容替换，未覆盖或执行。")
    if not install and existing is None:
        raise ActionRequired("个人快捷入口已缺失，请选择“继续安装”恢复。")
    if install:
        write_private(target, content)
        target.chmod(0o700)
        journal.data.update({"toolkit_directory": str(folder), "toolkit_manifest": digest,
                             "launcher_sha256": hashlib.sha256(content.encode()).hexdigest()})
        journal.save()
    return target


def _status(application, plan):
    config = _check_isolation(plan)
    selected, _ = claude_setup._executable(application["binary"])
    # Global options precede the auth subcommand. Unsupported versions fail
    # closed; there is no fallback that loads the user's gateway settings.
    try:
        code, raw, _ = claude_setup._execute(
            [selected, "--setting-sources", "user", "auth", "status"],
            env=child_environment(plan), cwd=config, timeout=30)
    except claude_setup.ClaudeSetupError:
        raise ActionRequired("官方登录状态暂时无法检查；请稍后重试。未启动会话。") from None
    try:
        status = json_object(raw)
    except SetupError:
        raise ActionRequired("官方组件未返回受支持的登录状态；请通过原安装方式更新后重试。未保存原始输出。") from None
    logged_in, method = status.get("loggedIn"), status.get("authMethod")
    if (type(logged_in) is not bool or not isinstance(method, str) or method not in AUTH_METHODS
            or code not in {0, 1} or code != (0 if logged_in else 1)
            or status.get("configDirectory") != str(config)):
        raise ActionRequired("官方登录状态或配置目录未通过验证，尚不能标为可用。")
    # Whitelist values as well as keys, so an unexpected string cannot print
    # an email, organization, credential or terminal escape sequence.
    subscription = status.get("subscriptionType")
    public = {"loggedIn": logged_in, "authMethod": method,
              "subscriptionType": subscription if isinstance(subscription, str) and subscription in SUBSCRIPTIONS else None}
    if method not in {"none", "claude.ai"} or logged_in and method != "claude.ai":
        raise ActionRequired("当前登录方式不是个人订阅登录，已暂停。请在个人入口选择“重新登录”，通过官方页面使用本人的订阅账户。")
    return public


def _interactive(argv, plan, cwd):
    _check_isolation(plan)
    try:
        # Inherit terminal descriptors: Red Magic does not read login codes,
        # login URLs, browser responses, tokens, or interactive transcripts.
        result = subprocess.run([str(x) for x in argv], env=child_environment(plan),
                                cwd=cwd, check=False)
    except KeyboardInterrupt:
        raise InputCancelled("已取消本次操作；安装记录已保留，可从原入口继续。") from None
    except OSError:
        raise ActionRequired("官方组件未能启动，请检查原安装后重试。") from None
    if result.returncode in {130, -2}:
        raise InputCancelled("已取消本次操作；安装记录已保留，可从原入口继续。")
    return result.returncode


def _require_terminal(args):
    if getattr(args, "no_prompt", False) or not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ActionRequired("个人入口已保留，请在交互终端打开快捷入口，由本人完成官方登录或开始使用。")


def _authenticate(application, plan, args):
    # Explicit login remains a recovery path if the previous method was an
    # accidental Console sign-in. Ordinary install never forces a re-login.
    explicit = args.action == "login"
    current = None if explicit else _status(application, plan)
    if current is not None and current["loggedIn"]:
        return current
    _require_terminal(args)
    print("接下来由官方登录页面完成授权；请选择本人的订阅账户。\n登录完成后会自动检查；不需要粘贴 API Key。", flush=True)
    selected, _ = claude_setup._executable(application["binary"])
    result = _interactive([selected, "--setting-sources", "user", "auth", "login"],
                          plan, _plain_path(plan["config_directory"]))
    if result != 0:
        raise ActionRequired("官方登录尚未完成；个人入口已保留，稍后可继续。")
    verified = _status(application, plan)
    if not verified["loggedIn"]:
        raise ActionRequired("官方登录命令已结束，但尚未验证到登录成功；请从原入口继续。")
    return verified


def _project_path(value):
    """Validate one explicit project directory without following directory links.

    Project contents belong to the user and retain their normal permissions.
    The entry only rejects a broad filesystem/home root and a foreign or linked
    directory; it does not rewrite a project's files or trust settings.
    """
    if not isinstance(value, str) or len(value) > 4096:
        raise SetupError("项目路径格式无效。")
    project = _plain_path(value)
    if project == Path(project.anchor) or project == Path.home().absolute():
        raise ActionRequired("请选择具体项目文件夹，不要选择整个个人主目录或系统根目录。")
    if not project.is_dir():
        raise ActionRequired("项目文件夹不存在，请选择已有文件夹后重试。")
    if project.stat().st_uid != os.geteuid():
        raise ActionRequired("请选择属于当前用户的项目文件夹。")
    return project


def _parse_project(value):
    if not isinstance(value, str):
        raise SetupError("项目路径格式无效。")
    direct = _plain_path(value, links=True)
    # Prefer a literal existing path; terminal quoting is parsed only as data.
    if direct.exists() or direct.is_symlink():
        return _project_path(str(direct))
    try:
        pieces = shlex.split(value)
    except ValueError:
        pieces = []
    if len(pieces) != 1:
        raise ActionRequired("请每次只选择一个项目文件夹，可以把文件夹拖入终端。")
    return _project_path(str(_plain_path(pieces[0], links=True)))


def _project(args, journal, installer):
    _require_terminal(args)
    value = getattr(args, "project", None)
    previous = journal.data.get("last_project")
    if value is None and getattr(args, "action", "start") == "use" and isinstance(previous, str):
        try:
            return _project_path(previous)
        except (SetupError, OSError):
            print("上次使用的项目目前不可用，请重新选择项目文件夹。", flush=True)
    if value is None:
        default = None
        if isinstance(previous, str):
            try:
                default = str(_project_path(previous))
            except (SetupError, OSError):
                pass
        # Never use the extraction directory, source tree, or entire home as
        # the automatic project just because that is the launcher's cwd.
        starter = _plain_path(Path.home() / "Projects" / "Red-Magic", links=True)
        if default is None:
            default = str(starter)
        create_starter = default == str(starter) and not starter.exists()
        prompt = ("项目文件夹（可拖入已有目录；回车创建显示的新项目，0/q 返回）"
                  if create_starter else "项目文件夹（可拖入目录；回车使用显示的文件夹，0/q 返回）")
        try:
            value = installer.ask(prompt, default, no_prompt=False)
        except (EOFError, KeyboardInterrupt):
            raise InputCancelled("已返回，个人安装和登录记录已保留。") from None
        if isinstance(value, str) and value.lower() in {"0", "q", "quit", "退出", "返回"}:
            raise InputCancelled("已返回，个人安装和登录记录已保留。")
        if create_starter and value == str(starter):
            # The prompt explicitly offers this one directory. Arbitrary
            # missing --project arguments are never created automatically.
            private_dir(starter)
    project = _parse_project(value)
    journal.data["last_project"] = str(project)
    journal.save()
    return project


def _refresh_toolkit(journal, installer, *, verify_previous):
    if verify_previous:
        directory = journal.data.get("toolkit_directory")
        expected = journal.data.get("toolkit_manifest")
        if isinstance(directory, str) and isinstance(expected, str):
            _toolkit(installer, directory, expected)
        launcher = read_private(journal.directory / LAUNCHER_NAME, missing=True, maximum=65536)
        if launcher is not None and hashlib.sha256(launcher).hexdigest() != journal.data.get("launcher_sha256"):
            raise SetupError("个人启动器已被其他内容替换，未覆盖或执行。")
        old_version, current_version = journal.data.get("toolkit_version"), getattr(installer, "VERSION", None)
        if isinstance(old_version, str) and isinstance(current_version, str) and _version(current_version) < _version(old_version):
            raise ActionRequired("个人入口已经使用较新的 Red Magic，请使用原快捷入口或更新的安装包。")
    folder, digest = _toolkit(installer, installer.persist_source("client"))
    journal.data.update({"toolkit_directory": str(folder), "toolkit_manifest": digest})
    version = getattr(installer, "VERSION", None)
    if isinstance(version, str):
        _version(version)
        journal.data["toolkit_version"] = version
    journal.save()
    return folder, digest


def _session_outcome(state, project, code=None, *, status="exited"):
    """Record process outcome, never infer that an actual model task passed."""
    try:
        with lock(state):
            read_installation(state)
            journal = Journal(state, "personal", str(state))
            journal.data["last_session"] = {
                "status": status, "exit_code": code, "project": str(project),
                "finished_at": dt.datetime.now(dt.timezone.utc).isoformat(),
                "inference_verified": False,
            }
            journal.save()
    except (SetupError, OSError):
        print("会话已经结束，但暂时无法保存本次退出记录；原登录和项目文件保持原状。", flush=True)


def run(args, installer):
    """Prepare/check or explicitly open personal use, without sending a prompt."""
    _normal_user()
    state = _plain_path(getattr(args, "state_dir", None) or DEFAULT_STATE)
    action = getattr(args, "action", "install")
    previous = read_installation(state)
    # Status on a missing install is not an installation request.
    if action not in {"install", "use"} and previous is None:
        raise ActionRequired("尚未准备个人入口，请先选择“我自己使用”完成安装。")
    refresh_toolkit = action in {"install", "use"}
    prepare_components = action == "install" or action == "use" and (previous is None or previous["status"] != "complete")
    session = None
    with lock(state):
        journal = Journal(state, "personal", str(state), _plan(args, state))
        journal.data.pop("summary", None)
        journal.save()
        ready_summary = None
        try:
            # Preserve source before any download/login. The launcher is made
            # after the verified component is ready, before opening login.
            if refresh_toolkit:
                journal.stage("保存 Red Magic 个人入口", lambda: _refresh_toolkit(journal, installer, verify_previous=action == "use"))
            application = journal.stage("准备 Red Magic 官方开发组件", lambda: _application(journal, install=prepare_components))
            launcher = journal.stage("核验 Red Magic 个人快捷入口", lambda: _launcher(journal, installer, install=refresh_toolkit))
            journal.stage("检查个人配置隔离", lambda: _check_isolation(journal.plan))
            auth = journal.stage("检查个人官方登录", lambda: (
                _status(application, journal.plan) if action == "status"
                else _authenticate(application, journal.plan, args)))
            if not auth["loggedIn"]:
                raise ActionRequired("个人开发组件已准备，但尚未完成官方登录；请选择“继续安装”完成本人授权。")
            summary = {"status": "ready", "mode": "personal", "launcher": str(launcher),
                       "version": application["version"], "authentication": auth,
                       "inference_tested": False, "remote_entitlement_checked": False}
            ready_summary = summary
            if action in {"start", "use", "choose-project"}:
                project = _project(args, journal, installer)
                selected, _ = claude_setup._executable(application["binary"])
                session = ([selected, *local_session_arguments()], dict(journal.plan), project)
                summary["project"] = str(project)
            journal.complete(summary)
        except (ActionRequired, SetupError) as error:
            if isinstance(error, InputCancelled) and ready_summary is not None:
                journal.complete(ready_summary)
                raise
            journal.data["status"] = "action_required" if isinstance(error, ActionRequired) else "failed"
            journal.data["error_type"] = type(error).__name__
            journal.data.pop("summary", None)
            journal.save()
            raise
    if session is not None:
        print("正在打开 Red Magic 个人工作区。", flush=True)
        # Do not hold the installation lock for the user's entire session.
        # No initial prompt, --print, API request or inference smoke test.
        try:
            code = _interactive(*session)
        except InputCancelled:
            _session_outcome(state, session[2], status="interrupted")
            raise
        except SetupError:
            _session_outcome(state, session[2], status="failed")
            raise
        _session_outcome(state, session[2], code, status="exited" if code == 0 else "failed")
        return code
    print("\nRed Magic 个人使用已准备好。")
    print("已确认个人目录中的官方登录；账号可用额度以官方页面为准。")
    print("开始使用：" + shlex.join([str(launcher)]))
    if not getattr(args, "simple", False):
        print(json.dumps(summary, ensure_ascii=False, indent=2))
    return 0
