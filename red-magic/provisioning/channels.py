"""Optional official chat channels for the isolated personal subscription.

Setup writes local bot configuration, never sends a message and never starts
an MCP server. Only an explicit start opens a foreground official CLI session.
"""
from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import fcntl
import getpass
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import signal
import stat
import subprocess
import sys
import threading
import time
import types
import warnings
import urllib.error
import urllib.parse
import urllib.request

from provisioning import claude_setup, personal_client, pre_use_cleanup
from provisioning.common import (ActionRequired, InputCancelled, SetupError, json_object,
                                 lock, path, private_dir, read_private, write_json, write_private)


PROVIDERS = ("telegram", "discord")
FORMAT = "red-magic-channels-v1"
LAUNCHER = "Red-Magic-Channels.command"
MAX_API = 1024 * 1024


def add_parser(sub):
    parser = sub.add_parser("channels", help="Red Magic 消息通道：可选 Telegram / Discord 官方插件")
    parser.add_argument("--action", choices=("menu", "setup", "start", "status", "disable"), default="menu")
    parser.add_argument("--provider", choices=PROVIDERS, default="telegram")
    parser.add_argument("--state-dir", help="个人安装记录目录，默认 ~/.config/red-magic/personal")
    parser.add_argument("--project", help="消息会话可以操作的项目文件夹")
    parser.add_argument("--token-file", help="当前用户持有的 0600 纯文本 Bot Token 文件")
    parser.add_argument("--owner-id", help="明确允许的本人数字用户 ID；Telegram 也可由向导用随机码绑定")
    parser.add_argument("--no-prompt", action="store_true", help="不读取交互输入，不启动消息会话")
    parser.add_argument("--simple", action="store_true")
    return parser


def _now():
    return dt.datetime.now(dt.timezone.utc).isoformat()


def _provider(value):
    if value not in PROVIDERS:
        raise SetupError("仅支持官方 Telegram 和 Discord 消息插件。")
    return value


def _paths(state, provider):
    state = path(state)
    provider = _provider(provider)
    directory = path(state / "channels" / provider)
    return directory, path(directory / "state")


def _terminal(args):
    if getattr(args, "no_prompt", False) or not sys.stdin.isatty() or not sys.stdout.isatty():
        raise ActionRequired("请在本人交互终端打开 Red Magic 消息通道；自动化模式没有启动会话。")


def _input(prompt):
    try:
        value = input(prompt).strip()
    except (EOFError, KeyboardInterrupt):
        raise InputCancelled("已返回，尚未开始新的消息会话。") from None
    if value.lower() in {"0", "q", "quit", "退出", "返回"}:
        raise InputCancelled("已返回，尚未开始新的消息会话。")
    return value


def _owner(value):
    if not isinstance(value, str) or not re.fullmatch(r"[1-9][0-9]{0,24}", value):
        raise SetupError("本人用户 ID 必须是正整数数字串，请使用用户 ID，不是机器人或群组 ID。")
    return value


def _token(value, provider):
    if not isinstance(value, str):
        raise SetupError("Bot Token 格式不正确，未保存。")
    value = value.strip()
    pattern = r"[1-9][0-9]{4,24}:[A-Za-z0-9_-]{20,256}" if provider == "telegram" else r"[A-Za-z0-9_.-]{20,512}"
    if not re.fullmatch(pattern, value):
        raise SetupError("Bot Token 格式不正确，未保存；请从官方机器人管理页面重新复制。")
    return value


def _token_digest(token):
    return hashlib.sha256(token.encode("ascii")).hexdigest()


def _load_token(state, provider):
    _, directory = _paths(state, provider)
    raw = read_private(directory / ".env", maximum=4096)
    prefix = provider.upper() + "_BOT_TOKEN="
    try:
        text = raw.decode("ascii")
    except UnicodeError:
        raise SetupError("消息凭据文件格式不正确。") from None
    if not text.startswith(prefix) or text.count("\n") != 1 or not text.endswith("\n"):
        raise SetupError("消息凭据文件含有未识别的设置，未启动。")
    return _token(text[len(prefix):-1], provider)


def _read_config(state, provider, *, missing=False):
    directory, runtime_state = _paths(state, provider)
    raw = read_private(directory / "config.json", missing=missing, maximum=65536)
    if raw is None:
        return None
    data = json_object(raw)
    if (type(data.get("schema")) is not int or data["schema"] != 1 or data.get("kind") != FORMAT
            or data.get("provider") != provider or data.get("personal_state") != str(state)
            or data.get("state_directory") != str(runtime_state) or type(data.get("enabled")) is not bool
            or not isinstance(data.get("lifecycle"), str) or data["lifecycle"] not in {"preparing", "configured"}
            or data.get("plugin_id") != provider + "@claude-plugins-official"
            or data.get("billing") != "personal_claude_ai_subscription"
            or not isinstance(data.get("token_sha256"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", data["token_sha256"])
            or not isinstance(data.get("reviewed_commit"), str)
            or not re.fullmatch(r"[0-9a-f]{40}", data["reviewed_commit"])
            or not isinstance(data.get("launcher_sha256"), str)
            or not re.fullmatch(r"[0-9a-f]{64}", data["launcher_sha256"])
            or not isinstance(data.get("toolkit_directory"), str)
            or not isinstance(data.get("toolkit_manifest"), str)
            or not re.fullmatch(r"[0-9a-f]{16}", data["toolkit_manifest"])):
        raise SetupError("消息通道安装记录无效，未接管其他环境。")
    _owner(data.get("owner_id"))
    old_hash = data.get("previous_launcher_sha256")
    if old_hash is not None and (not isinstance(old_hash, str) or not re.fullmatch(r"[0-9a-f]{64}", old_hash)):
        raise SetupError("消息入口恢复记录无效。")
    path(data["toolkit_directory"])
    return data


def _access(owner):
    return {"dmPolicy": "allowlist", "allowFrom": [_owner(owner)], "groups": {},
            "pending": {}, "mentionPatterns": [], "ackReaction": ""}


def _verify_binding(state, provider, config):
    token = _load_token(state, provider)
    if _token_digest(token) != config["token_sha256"]:
        raise ActionRequired("消息凭据与本人绑定记录不一致，请重新配置，未启动。")
    _, runtime_state = _paths(state, provider)
    data = json_object(read_private(runtime_state / "access.json", maximum=65536))
    if data != _access(config["owner_id"]):
        raise ActionRequired("消息允许列表已变化。请通过 Red Magic 重新配置本人绑定；未启用群组或其他发送者。")
    return token


def _lock_path(digest):
    if not re.fullmatch(r"[0-9a-f]{64}", digest):
        raise SetupError("消息会话锁标识无效。")
    return path(Path.home() / ".config/red-magic/channels-sessions" / (digest + ".lock"))


@contextlib.contextmanager
def _session_lock_digest(digest):
    """One token per OS user, including across custom personal directories."""
    target = _lock_path(digest)
    private_dir(target.parent)
    fd = os.open(target, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o077 or info.st_nlink != 1):
            raise SetupError("消息会话锁的权限或类型不正确。")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise ActionRequired("这个机器人的 Red Magic 会话或绑定向导已经在运行；请先关闭原窗口，避免重复接收。") from None
        yield
    finally:
        os.close(fd)


@contextlib.contextmanager
def _session_lock(token):
    with _session_lock_digest(_token_digest(token)):
        yield


@contextlib.contextmanager
def _configuration_locks(token, previous):
    # Rotation changes one shared .env. Hold both identities until commit so
    # an old session cannot start between its early check and the replacement.
    # A receipt hash suffices even when an interrupted setup left no old token.
    digests = {_token_digest(token)}
    if previous is not None:
        digests.add(previous["token_sha256"])
    with contextlib.ExitStack() as locks:
        for digest in sorted(digests):
            locks.enter_context(_session_lock_digest(digest))
        yield


def _running(config):
    target = _lock_path(config["token_sha256"])
    if read_private(target, missing=True, maximum=4096) is None:
        return False
    fd = os.open(target, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    try:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            return True
        return False
    finally:
        os.close(fd)


def _prepare_telegram_pid(state):
    """Do not let the upstream's broad stale-poller test signal another app.

    Its PID file is only a hint. Refuse every live/unknown PID, and remove a
    strictly validated dead hint before the plugin can see a recycled PID.
    The caller must hold the bot's session lock.
    """
    _, runtime_state = _paths(state, "telegram")
    target = path(runtime_state / "bot.pid")
    raw = read_private(target, missing=True, maximum=64)
    if raw is None:
        return
    private_dir(runtime_state)
    if not re.fullmatch(rb"[1-9][0-9]{0,9}\n?", raw):
        raise SetupError("旧机器人进程记录格式异常，未删除或据此终止进程。")
    pid = int(raw)
    if pid <= 1 or pid > 2147483647:
        raise SetupError("旧机器人进程记录无效，未删除或据此终止进程。")
    before = target.lstat()
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        pass
    except (PermissionError, OSError):
        raise ActionRequired("无法确认旧机器人进程已退出，尚未启动或改动凭据；请检查原窗口后重试。") from None
    else:
        raise ActionRequired("旧机器人进程记录指向仍在运行的进程。请回原窗口正常退出后重试；Red Magic 不会据此终止其他程序。")
    again = read_private(target, maximum=64)
    after = target.lstat()
    fields = ("st_dev", "st_ino", "st_mode", "st_uid", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")
    if again != raw or any(getattr(before, key) != getattr(after, key) for key in fields):
        raise ActionRequired("旧机器人进程记录在检查期间变化，未继续。")
    target.unlink()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ActionRequired("机器人接口返回了重定向，未转发凭据。")


def _telegram(token, method, parameters=None):
    """Only the three read methods; URLs/responses never enter public logs."""
    if method not in {"getMe", "getWebhookInfo", "getUpdates"}:
        raise SetupError("此向导只允许读取机器人信息和本人绑定消息。")
    token = _token(token, "telegram")
    query = urllib.parse.urlencode(parameters or {})
    url = "https://api.telegram.org/bot" + token + "/" + method + ("?" + query if query else "")
    request = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "Red-Magic-Channels"})
    try:
        with urllib.request.build_opener(_NoRedirect()).open(request, timeout=25) as response:
            if response.status != 200 or urllib.parse.urlsplit(response.geturl()).hostname != "api.telegram.org":
                raise ActionRequired("Telegram 机器人信息暂时无法核验，请检查网络和 Token 后重试。")
            raw = response.read(MAX_API + 1)
    except (OSError, urllib.error.URLError, ValueError, TimeoutError):
        raise ActionRequired("Telegram 只读检查未成功，请检查网络、Token 或其他机器人接收程序后重试。") from None
    if len(raw) > MAX_API:
        raise ActionRequired("Telegram 返回的信息过大，未保存或处理。")
    try:
        data = json_object(raw)
    except SetupError:
        raise ActionRequired("Telegram 返回的信息格式无法核验。") from None
    if data.get("ok") is not True or "result" not in data:
        raise ActionRequired("Telegram 只读检查未成功；未修改机器人设置，也没有发送消息。")
    return data["result"]


def _telegram_identity(token):
    bot = _telegram(token, "getMe")
    if (not isinstance(bot, dict) or bot.get("is_bot") is not True or type(bot.get("id")) is not int
            or bot["id"] <= 0 or not isinstance(bot.get("username"), str)
            or not re.fullmatch(r"[A-Za-z0-9_]{5,64}", bot["username"])):
        raise ActionRequired("未核验到有效的 Telegram 机器人。")
    hook = _telegram(token, "getWebhookInfo")
    if not isinstance(hook, dict) or not isinstance(hook.get("url"), str):
        raise ActionRequired("Telegram Webhook 状态无法核验。")
    if hook["url"]:
        raise ActionRequired("这个机器人已有 Webhook，不能同时使用本地接收。请先在原服务中停用 Webhook，Red Magic 没有替你删除。")
    return {"bot_id": str(bot["id"]), "bot_username": bot["username"]}


def _match_owner(updates, code, since, now):
    if not isinstance(updates, list) or len(updates) > 100:
        raise ActionRequired("Telegram 消息列表无法核验。")
    owners = set()
    for update in updates:
        if not isinstance(update, dict):
            continue
        message = update.get("message")
        if not isinstance(message, dict) or message.get("text") != code:
            continue
        sender, chat, date = message.get("from"), message.get("chat"), message.get("date")
        entities = message.get("entities")
        if (not isinstance(sender, dict) or not isinstance(chat, dict) or sender.get("is_bot") is not False
                or chat.get("type") != "private" or type(sender.get("id")) is not int
                or sender["id"] <= 0 or type(chat.get("id")) is not int or chat["id"] != sender["id"]
                or type(date) is not int or not since - 5 <= date <= now + 30
                or not isinstance(entities, list) or not entities or not isinstance(entities[0], dict)
                or entities[0].get("type") != "bot_command" or type(entities[0].get("offset")) is not int
                or entities[0]["offset"] != 0 or type(entities[0].get("length")) is not int or entities[0]["length"] != 7
                or "forward_origin" in message or "forward_from" in message or "via_bot" in message):
            continue
        owners.add(str(sender["id"]))
    if len(owners) > 1:
        raise ActionRequired("多个账号发送了本次绑定码，未自动选择；请重新绑定或明确提供本人用户 ID。")
    return next(iter(owners)) if owners else None


def _bind_telegram(token, bot, args):
    _terminal(args)
    # The official plugin handles /status before its model-facing text route.
    # A plain nonce left in Telegram's queue would otherwise become a task on
    # the next explicit start. Do not acknowledge/drop the user's update queue.
    code, since = "/status RM-" + secrets.token_hex(10), int(time.time())
    print("打开 https://t.me/" + bot["bot_username"] + "，由本人私聊发送以下一次性绑定码：")
    print(code)
    print("请完整复制命令。向导只读取绑定消息，不发送回复；不要把绑定码交给其他人。")
    print("以后明确开始消息会话时，机器人可能回复这条状态命令；绑定码不会作为任务交给模型。")
    for attempt in range(3):
        _input("发出后回车继续，0/q 返回：" if attempt == 0 else "尚未收到匹配消息；确认已发送后回车重试，0/q 返回：")
        updates = _telegram(token, "getUpdates", {"limit": 100, "timeout": 15})
        owner = _match_owner(updates, code, since, int(time.time()))
        if owner:
            answer = _input("已找到发送绑定码的账号 " + owner + "。确认这是本人账号请回车，其他输入返回：")
            if answer:
                raise InputCancelled("未确认本人账号，尚未保存消息绑定。")
            return owner
    raise ActionRequired("暂未找到本次绑定消息，未开放访问；可重新运行向导，或使用 --owner-id 指定本人的数字用户 ID。")


def _context(state, installer):
    if personal_client.read_installation(state) is None:
        raise ActionRequired("请先完成 Red Magic 个人入口安装及本人官方订阅登录。")
    data = json_object(read_private(state / "installer.json"))
    plan = personal_client._validate_plan(data.get("plan"), state)
    folder, manifest = personal_client._toolkit(installer, data.get("toolkit_directory"), data.get("toolkit_manifest"))
    application = personal_client._application(types.SimpleNamespace(plan=plan), install=False)
    auth = personal_client._status(application, plan)
    if not auth["loggedIn"]:
        raise ActionRequired("个人订阅尚未登录，请先在个人入口完成官方登录；未启动消息会话。")
    return {"state": state, "plan": plan, "application": application, "toolkit": folder, "manifest": manifest}


def _dependencies(context, provider, *, install):
    from provisioning import bun_setup, channels_plugins
    runtime = bun_setup.ensure_runtime(context["state"] / "channels/runtime", install_missing=install, progress=print)
    if not isinstance(runtime, dict) or runtime.get("status") != "runtime_ready":
        raise ActionRequired("消息运行组件尚未准备好，请重新配置。")
    binary = path(runtime.get("binary", ""))
    info = binary.stat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid not in {0, os.geteuid()}
            or info.st_mode & 0o022 or not os.access(binary, os.X_OK)):
        raise SetupError("消息运行组件的路径或权限不正确。")
    env = _child_environment(context, binary)
    plugin = channels_plugins.ensure_plugin(context["application"], context["plan"], provider,
                                           install_missing=install, progress=print, env=env)
    if (not isinstance(plugin, dict) or plugin.get("status") != "plugin_ready" or plugin.get("verified") is not True
            or plugin.get("enabled") is not False or plugin.get("provider") != provider
            or plugin.get("plugin_id") != provider + "@claude-plugins-official"
            or not isinstance(plugin.get("reviewed_commit"), str)
            or not re.fullmatch(r"[0-9a-f]{40}", plugin["reviewed_commit"])):
        raise ActionRequired("官方消息插件未通过检查，尚未启动。")
    return runtime, plugin, env


def _child_environment(context, binary):
    plan = context["plan"]
    raw = read_private(Path(plan["config_directory"]) / "settings.json", missing=True, maximum=2 * 1024 * 1024)
    if raw is not None:
        settings_env = json_object(raw).get("env", {})
        if (not isinstance(settings_env, dict)
                or any(not isinstance(key, str) or not isinstance(value, str) for key, value in settings_env.items())
                or any(key.upper().startswith(("TELEGRAM_", "DISCORD_", "BUN_", "LD_", "DYLD_", "NPM_"))
                       or key.upper() in {"PATH", "HOME", "XDG_CONFIG_HOME", "BASH_ENV", "ENV",
                                          "FORCE_AUTOUPDATE_PLUGINS", "DISABLE_AUTOUPDATER", "DISABLE_UPDATES"}
                       for key in settings_env)):
            raise ActionRequired("个人设置含有会覆盖消息绑定或运行组件的环境选项，请先处理这些设置；未启动。")
    env = personal_client.child_environment(plan)
    env["PATH"] = str(binary.parent) + os.pathsep + env.get("PATH", os.defpath)
    for item in PROVIDERS:
        env[item.upper() + "_STATE_DIR"] = str(_paths(context["state"], item)[1])
        env[item.upper() + "_ACCESS_MODE"] = "static"
    env["CLAUDE_CODE_PLUGIN_CACHE_DIR"] = str(path(Path(context["plan"]["config_directory"]) / "plugins"))
    env["BUN_INSTALL_CACHE_DIR"] = str(private_dir(context["state"] / "channels/cache"))
    return env


def _launcher_bytes(context, provider):
    interpreter = Path(sys.executable).resolve(strict=True)
    info = interpreter.stat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid not in {0, os.geteuid()}
            or info.st_mode & 0o022 or not os.access(interpreter, os.X_OK)):
        raise SetupError("消息入口的 Python 解释器不可安全使用。")
    command = [str(interpreter), "-E", "-s", str(context["toolkit"] / "oneclick.py"), "channels", "--action", "start",
               "--provider", provider, "--state-dir", str(context["state"]), "--simple"]
    return ("#!/bin/sh\nset -eu\nunset BASH_ENV ENV CDPATH PYTHONPATH PYTHONHOME\nexec " + shlex.join(command) + " \"$@\"\n").encode()


def _verify_launcher(context, provider, config):
    directory, _ = _paths(context["state"], provider)
    actual = read_private(directory / LAUNCHER, maximum=65536)
    if (config["toolkit_directory"] != str(context["toolkit"]) or config["toolkit_manifest"] != context["manifest"]
            or hashlib.sha256(actual).hexdigest() != config["launcher_sha256"]
            or actual != _launcher_bytes(context, provider)):
        raise ActionRequired("消息快捷入口与当前程序不一致，请重新配置更新入口；未执行被替换的文件。")


def _token_input(state, provider, args, previous):
    filename = getattr(args, "token_file", None)
    if filename:
        raw = read_private(path(filename), maximum=4096)
        try:
            return _token(raw.decode("ascii"), provider)
        except UnicodeError:
            raise SetupError("Bot Token 文件必须是单行纯文本。") from None
    _terminal(args)
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            value = getpass.getpass("粘贴 Bot Token（输入隐藏" + ("，回车保留原值" if previous else "") + "）：")
    except getpass.GetPassWarning:
        raise ActionRequired("当前终端无法隐藏输入，请使用本人终端或私有 Token 文件；没有使用回显输入。") from None
    except (EOFError, KeyboardInterrupt):
        raise InputCancelled("已取消，尚未保存新的消息凭据。") from None
    if not value.strip() and previous:
        token = _load_token(state, provider)
        if _token_digest(token) != previous["token_sha256"]:
            raise ActionRequired("原 Token 与安装记录不一致，请重新粘贴本人机器人的 Token。")
        return token
    return _token(value, provider)


def _setup(args, installer, state, provider):
    pre_use_cleanup.ensure_before_use(args, installer)
    command = ["personal", "--simple", "--action", "install", "--state-dir", str(state)]
    if getattr(args, "no_prompt", False):
        command.append("--no-prompt")
    if getattr(args, "pre_use_cleanup", "auto") == "skip":
        command.extend(("--pre-use-cleanup", "skip"))
    if installer.main(command) != 0:
        raise ActionRequired("个人入口尚未完成，消息通道未继续；请先完成官方订阅登录。")
    context = _context(state, installer)
    directory, runtime_state = _paths(state, provider)
    previous = _read_config(state, provider, missing=True)
    if previous is None and directory.exists():
        allowed_empty = {".installer.lock", "state"}
        if (any(item.name not in allowed_empty for item in directory.iterdir())
                or runtime_state.exists() and (not runtime_state.is_dir() or any(runtime_state.iterdir()))):
            raise SetupError("消息目录已有未登记内容，未覆盖或接管。")
    if previous and _running(previous):
        raise ActionRequired("此消息通道正在运行，请先在原窗口退出后再更换凭据或允许列表。")
    if provider == "telegram":
        print("Telegram：打开 https://t.me/BotFather，发送 /newbot 创建机器人，复制返回的 Bot Token。")
        print("下面隐藏输入 Token，再按向导发送随机绑定码；Red Magic 不替你发送消息。")
    else:
        print("Discord：打开 https://discord.com/developers/applications，创建应用和 Bot，复制 Bot Token。")
        print("开启 Message Content Intent，并按官方插件说明将 Bot 邀请到自己的服务器。")
        print("说明：https://code.claude.com/docs/en/channels#supported-channels")
    token = _token_input(state, provider, args, previous)
    supplied = getattr(args, "owner_id", None)
    owner = _owner(supplied) if supplied is not None else None
    with _configuration_locks(token, previous):
        if provider == "telegram":
            _prepare_telegram_pid(state)
        bot = _telegram_identity(token) if provider == "telegram" else {}
        if owner is None and previous and previous["token_sha256"] == _token_digest(token):
            owner = previous["owner_id"]
        if owner is None:
            if provider == "telegram":
                owner = _bind_telegram(token, bot, args)
            else:
                _terminal(args)
                print("在 Discord 设置中开启开发者模式，点击自己的头像复制用户 ID。")
                owner = _owner(_input("粘贴本人数字用户 ID（0/q 返回）："))
        if owner == bot.get("bot_id"):
            raise SetupError("需要本人的用户 ID，不能使用机器人自身 ID。")
        runtime, plugin, _ = _dependencies(context, provider, install=True)
        private_dir(directory)
        private_dir(runtime_state)
        with lock(directory):
            current = _read_config(state, provider, missing=True)
            if current != previous:
                raise ActionRequired("消息配置在向导期间变化，请重新打开。")
            launcher = _launcher_bytes(context, provider)
            old_launcher = read_private(directory / LAUNCHER, missing=True, maximum=65536)
            allowed_hashes = {previous["launcher_sha256"], previous.get("previous_launcher_sha256")} if previous else set()
            if old_launcher is not None and hashlib.sha256(old_launcher).hexdigest() not in allowed_hashes:
                raise SetupError("消息启动器已被替换，未覆盖。")
            record = {"schema": 1, "kind": FORMAT, "provider": provider, "personal_state": str(state),
                      "state_directory": str(runtime_state), "enabled": False, "lifecycle": "preparing", "owner_id": owner,
                      "token_sha256": _token_digest(token), "plugin_id": plugin["plugin_id"],
                      "reviewed_commit": plugin["reviewed_commit"], "runtime_version": runtime["version"],
                      "toolkit_directory": str(context["toolkit"]), "toolkit_manifest": context["manifest"],
                      "launcher_sha256": hashlib.sha256(launcher).hexdigest(), "updated_at": _now(),
                      "billing": "personal_claude_ai_subscription", "message_delivery_tested": False,
                      "organization_channels_verified": False, **bot}
            if old_launcher is not None:
                record["previous_launcher_sha256"] = hashlib.sha256(old_launcher).hexdigest()
            # A failed write leaves a recognizable, disabled setup to resume.
            write_json(directory / "config.json", record)
            write_private(runtime_state / ".env", provider.upper() + "_BOT_TOKEN=" + token + "\n")
            write_json(runtime_state / "access.json", _access(owner))
            write_private(directory / LAUNCHER, launcher)
            (directory / LAUNCHER).chmod(0o700)
            record.update(enabled=True, lifecycle="configured")
            record.pop("previous_launcher_sha256", None)
            write_json(directory / "config.json", record)
    print("\nRed Magic 消息通道已配置，仅允许本人账号；当前没有启动接收或发送。")
    print("开始使用：" + shlex.join([str(directory / LAUNCHER)]))
    print("费用使用本人的 Claude 官方订阅；组织许可和真实消息收发尚未验收。")
    return 0


def _choose_project(args, context):
    _terminal(args)
    value = getattr(args, "project", None)
    if value is None:
        value = _input("项目文件夹（可拖入；回车使用当前目录；0/q 返回）：") or str(Path.cwd())
    project = personal_client._plain_path(value, links=True)
    if not project.is_dir():
        try:
            tokens = shlex.split(value)
        except ValueError:
            tokens = []
        if len(tokens) == 1:
            project = personal_client._plain_path(tokens[0], links=True)
    if not project.is_dir():
        raise ActionRequired("项目文件夹不存在，尚未启动消息会话。")
    return project


def _session_settings(provider):
    return json.dumps({"enabledPlugins": {item + "@claude-plugins-official": item == provider for item in PROVIDERS}},
                      separators=(",", ":"), sort_keys=True)


def _child_group():
    os.setpgrp()
    signal.signal(signal.SIGTTOU, signal.SIG_DFL)
    signal.signal(signal.SIGTTIN, signal.SIG_DFL)


def _finish_group(process):
    try:
        os.killpg(process.pid, signal.SIGTERM)
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        pass
    # The CLI can exit before its MCP grandchildren; target only the new group
    # we created, and give its members a brief opportunity for normal cleanup.
    deadline = time.monotonic() + 0.5
    while time.monotonic() < deadline:
        try:
            os.killpg(process.pid, 0)
        except ProcessLookupError:
            break
        time.sleep(0.05)
    try:
        os.killpg(process.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    process.wait(timeout=2)


def _launch(argv, env, project):
    """Keep the controlling terminal, foreground only our own process group."""
    if threading.current_thread() is not threading.main_thread() or threading.active_count() != 1:
        raise ActionRequired("消息会话需从 Red Magic 的独立命令行入口启动。")
    process = tty = foreground = None
    handed_over = False
    old_ttou = signal.getsignal(signal.SIGTTOU)
    old_shutdown = {sig: signal.getsignal(sig) for sig in (signal.SIGTERM, signal.SIGHUP)}
    def stop_session(signum, frame):
        raise InputCancelled("本次消息窗口正在关闭，正在停止它启动的会话。")
    try:
        tty = os.open("/dev/tty", os.O_RDWR | os.O_NOCTTY | os.O_CLOEXEC)
        foreground = os.tcgetpgrp(tty)
        if foreground != os.getpgrp():
            raise ActionRequired("请把 Red Magic 终端切到前台后再开始消息会话。")
        signal.signal(signal.SIGTTOU, signal.SIG_IGN)
        for sig in old_shutdown:
            signal.signal(sig, stop_session)
        # Only called from the single-threaded CLI. setpgrp keeps the session
        # and controlling tty, while allowing precise MCP-child cleanup.
        process = subprocess.Popen([str(value) for value in argv], env=env, cwd=project, preexec_fn=_child_group)
        os.tcsetpgrp(tty, process.pid)
        handed_over = True
        os.killpg(process.pid, signal.SIGCONT)
        code = process.wait()
    except KeyboardInterrupt:
        raise InputCancelled("已停止本次消息会话；本地配置保留。") from None
    except OSError:
        raise ActionRequired("官方消息会话未能启动，请检查本机运行组件。") from None
    finally:
        try:
            try:
                if tty is not None and handed_over:
                    os.tcsetpgrp(tty, foreground)
            finally:
                if process is not None:
                    _finish_group(process)
        finally:
            signal.signal(signal.SIGTTOU, old_ttou)
            for sig, handler in old_shutdown.items():
                signal.signal(sig, handler)
            if tty is not None:
                os.close(tty)
    if code in {130, -signal.SIGINT, -signal.SIGTERM}:
        raise InputCancelled("已停止本次消息会话；本地配置保留。")
    if code:
        raise ActionRequired("官方消息会话已退出且未报告正常结束；请查看终端提示。配置完成不代表消息收发已经通过验证。")
    return 0


def _start(args, installer, state, provider):
    _terminal(args)
    config = _read_config(state, provider, missing=True)
    if config is None or not config["enabled"]:
        raise ActionRequired("该消息通道尚未配置或已停用，请先选择配置；没有自动安装或联网收消息。")
    project = _choose_project(args, None)
    pre_use_cleanup.ensure_before_use(args, installer)
    context = _context(state, installer)
    _verify_launcher(context, provider, config)
    token = _verify_binding(state, provider, config)
    with _session_lock(token):
        current = _read_config(state, provider)
        if current != config or not current["enabled"]:
            raise ActionRequired("消息配置在启动期间变化，未继续启动。")
        _, plugin, env = _dependencies(context, provider, install=False)
        if plugin["reviewed_commit"] != config["reviewed_commit"]:
            raise ActionRequired("官方插件审核版本已变化，请重新配置核验后再启动。")
        if _read_config(state, provider) != config:
            raise ActionRequired("消息配置在组件检查期间变化，未继续启动。")
        _verify_binding(state, provider, config)
        if provider == "telegram":
            _prepare_telegram_pid(state)
        selected, _ = claude_setup._executable(context["application"]["binary"])
        argv = [selected, "--setting-sources", "user", "--settings", _session_settings(provider),
                "--channels", "plugin:" + plugin["plugin_id"]]
        print("正在打开 Red Magic 消息会话；关闭本窗口中的会话后停止接收。")
        print("只有绑定的本人账号可发送指令；保留官方工具权限确认。请查看官方启动提示确认组织许可和通道注册结果。")
        if provider == "telegram":
            print("启动会接收本人此前尚未处理的消息，也可能显示绑定状态命令的回复；配置向导没有清空消息队列。")
        print("尚未发送测试消息，真实消息收发未验收。", flush=True)
        return _launch(argv, env, project)


def read_status(state=None, provider="telegram"):
    state = path(state or personal_client.DEFAULT_STATE)
    config = _read_config(state, _provider(provider), missing=True)
    if config is None:
        return {"provider": provider, "status": "not_configured", "message_delivery_tested": False}
    if config["lifecycle"] == "preparing":
        return {"provider": provider, "status": "incomplete", "message_delivery_tested": False}
    _verify_binding(state, provider, config)
    return {"provider": provider, "status": "configured" if config["enabled"] else "disabled",
            "active_local_session_or_setup": _running(config), "allowed_sender_count": 1,
            "billing": "personal_claude_ai_subscription", "message_delivery_tested": False,
            "organization_channels_verified": False, "launcher": str(_paths(state, provider)[0] / LAUNCHER)}


def _status(state, provider):
    result = read_status(state, provider)
    names = {"not_configured": "尚未配置", "configured": "已配置，等待本人明确启动", "disabled": "已停用新的启动",
             "incomplete": "配置尚未完整结束，请选择配置继续"}
    print("Red Magic · " + provider.title() + "：" + names[result["status"]])
    if result.get("active_local_session_or_setup"):
        print("检测到本机有此机器人会话或绑定向导正在运行。")
    print("状态检查没有启动接收或发送；组织许可与真实消息收发尚未验收。")
    return 0


def _disable(state, provider):
    directory, _ = _paths(state, provider)
    config = _read_config(state, provider, missing=True)
    if config is None:
        print("Red Magic 消息通道尚未配置，无需停用。")
        return 0
    with lock(directory):
        current = _read_config(state, provider)
        current.update(enabled=False, updated_at=_now())
        write_json(directory / "config.json", current)
    print("已停用这个 Red Magic 消息通道的新启动；凭据和绑定记录保留。")
    if _running(config):
        print("已有会话仍在原窗口运行，请在该窗口按 Ctrl+C 或正常退出，以停止接收。")
    return 0


def _menu(args, installer, state):
    _terminal(args)
    print("\nRed Magic · 手机消息通道（可选）\n1. Telegram\n2. Discord\n0. 返回")
    try:
        selected = _input("选择平台 [1]：") or "1"
    except InputCancelled:
        return 0
    if selected not in {"1", "2"}:
        raise InputCancelled("已返回，没有更改消息通道。")
    provider = "telegram" if selected == "1" else "discord"
    try:
        _status(state, provider)
    except (SetupError, OSError):
        print("现有消息配置需要修复；可以选择配置或停用。开始会话前仍会严格重新核验。")
    print("1. 配置或更新入口\n2. 开始消息会话\n3. 检查状态\n4. 停用新启动\n0. 返回")
    try:
        selected = _input("选择操作：")
    except InputCancelled:
        return 0
    action = {"1": "setup", "2": "start", "3": "status", "4": "disable"}.get(selected)
    if action is None:
        raise InputCancelled("已返回，没有更改消息通道。")
    return run(argparse.Namespace(**{**vars(args), "action": action, "provider": provider}), installer)


def run(args, installer):
    personal_client._normal_user()
    provider = _provider(args.provider)
    state = path(getattr(args, "state_dir", None) or personal_client.DEFAULT_STATE)
    if args.action != "setup" and (getattr(args, "token_file", None) or getattr(args, "owner_id", None)):
        raise SetupError("Token 文件和本人 ID 只能用于明确的配置操作。")
    previous_umask = os.umask(0o077)
    try:
        if args.action == "menu":
            return _menu(args, installer, state)
        if args.action == "setup":
            return _setup(args, installer, state, provider)
        if args.action == "start":
            return _start(args, installer, state, provider)
        if args.action == "status":
            return _status(state, provider)
        if args.action == "disable":
            return _disable(state, provider)
        raise SetupError("未识别的消息通道操作。")
    finally:
        os.umask(previous_umask)
