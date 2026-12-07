"""Install reviewed official Channels plugins without starting a model or MCP.

The public CLI's plugin-management JSON is the only installation interface. We
do not edit its private registry, run an upstream configure skill, accept an
installation command, or execute the downloaded plugin. ``verified`` describes
the reviewed plugin sources, not Bun dependencies, channel registration, or an
end-to-end message. A separate explicit Channels session enables the plugin.

Reviewed sources: anthropics/claude-plugins-official at REVIEWED_COMMIT.
CLI contract: https://code.claude.com/docs/en/plugins/cli-reference
Cache/update contract: https://code.claude.com/docs/en/plugins/loading
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import stat
import subprocess
import tempfile

from provisioning import claude_setup, personal_client as personal
from provisioning.common import ActionRequired, SetupError, json_object, path, private_dir, read_private


REVIEWED_COMMIT = "b5b01ac4f889fec0c4c6bb89f27ca7c8574473f6"
MARKETPLACE = "claude-plugins-official"
REPOSITORY = "anthropics/claude-plugins-official"
# Exact Git blob, including the framing used by Git, from the reviewed tree.
CATALOG_BLOB = "58c2561c07bd7011bda48e5b15d361a480b3b9ec"
MINIMUM_VERSION = (2, 1, 287)
VERSIONS = {"telegram": "0.0.7", "discord": "0.0.4"}
MAX_OUTPUT = 2 * 1024 * 1024
MAX_FILE = 4 * 1024 * 1024
COMMAND_TIMEOUT = 180

# Complete tracked provider trees, not just their manifests. The reviewed
# original files remain unchanged, including their Apache-2.0 LICENSE.
FILE_HASHES = {
    "telegram": {
        ".claude-plugin/plugin.json": "6df50f47d8f57b50cedbf034e2a7a5ec5fe49295cd530ff4d351803490f2f0b0",
        ".mcp.json": "0ee637b9a76aa35b3b9eb9a76b4b8fb036bc61651711e1af72badedde5e3c875",
        ".npmrc": "3a951f66e7e0f3e2dd1832473a871357c4a507b51100636b73bcf6ff0dd78b6c",
        "ACCESS.md": "093616a1e8d23d84ab241c406ab6c183578f6c760d697d01976a6594fc901fc3",
        "LICENSE": "dfd016a63459229ceb791be757c3bede084fb22303c36b61342db1b8f58cc450",
        "README.md": "dc0acf9f6d784e711ac3b239506b7b9239f9bec82961aabf3115ad2621f8e085",
        "bun.lock": "39eac7ce248c09f338abcb6f682137ae4bf0dce19672b1c9be2fb7eb16bfcbe2",
        "package.json": "5e8b32eab6f4e168524204955a9458158401bc1c369816076b1a8dc9f9727c72",
        "server.ts": "d902d7195a527b579b889cfdbf251fc24fd224a68e319ac6b7c3b691515c3458",
        "skills/access/SKILL.md": "6c87f59841c55a4a4f1b732c7427959581e47234f1b8c6fd633e4a5256ce6a3c",
        "skills/configure/SKILL.md": "16b06bf2ac5ede250d0c620ce4e6cf3878c9704246b8f52390fde5f280a17f73",
    },
    "discord": {
        ".claude-plugin/plugin.json": "3e559b00317540f96fe3b24aee4a816af8b43d648f6e1dd9896e59aa835cd3d8",
        ".mcp.json": "01c15597e40a5999d7b1c15bd6f9656abc8a04d3a0956704a9dfd2df01b74960",
        ".npmrc": "3a951f66e7e0f3e2dd1832473a871357c4a507b51100636b73bcf6ff0dd78b6c",
        "ACCESS.md": "73a4078a35ab2d3feb5c27f53437acc4fe6c1a2040e58f6f52d3c0791bfdaa89",
        "LICENSE": "dfd016a63459229ceb791be757c3bede084fb22303c36b61342db1b8f58cc450",
        "README.md": "328fdbda672da357bb424d396b37fc60f2d6d4f24036ab80485f5c8ec8b3070a",
        "bun.lock": "c3d69584e51e46a758bd9c8a8bfef12b46fe9f2bb57a367f4deb073edd26c55e",
        "package.json": "fa2ece9108aca2ae17e7b1909f468ee8f055e53a45882eb25108a3e394f17e46",
        "server.ts": "6edc17d9e9d04930967361ba51c8e03b8f8508647a1dfc11d79ee6a0eb1010b7",
        "skills/access/SKILL.md": "4fc3da872e033c37576a904b15a1bcac6b1ce6c7bc43f1f96abd7cad4855ac7a",
        "skills/configure/SKILL.md": "9364d7895d6f38b917a711128e7b391884fb8b8d69a62c7d72a81e95b6e2b948",
    },
}


def _failure(message):
    return ActionRequired(message + " 原安装记录与文件已保留；请通过 Red Magic 的 Channels 设置处理后重试。")


def _array(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError()
            result[key] = value
        return result
    try:
        value = json.loads(raw, object_pairs_hook=unique,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
        if not isinstance(value, list) or any(not isinstance(item, dict) for item in value):
            raise ValueError()
        return value
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise _failure("官方组件没有返回受支持的插件清单。") from None


def _command(binary, arguments, *, config, env, result_command=None, plugin_id=None):
    """Read only the supported JSON surface; never display captured output."""
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        try:
            result = subprocess.run([str(binary), "--setting-sources", "user", *arguments],
                                    stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                    check=False, timeout=COMMAND_TIMEOUT, cwd=config, env=env)
        except (OSError, subprocess.TimeoutExpired):
            raise _failure("官方插件管理命令未完成或超时。") from None
        if out.tell() > MAX_OUTPUT or err.tell() > MAX_OUTPUT:
            raise _failure("官方插件管理输出超过可安全解析的范围。")
        out.seek(0)
        raw = out.read()
    if result_command is None:
        if result.returncode != 0:
            raise _failure("官方插件清单检查未成功。")
        return _array(raw)
    try:
        # Mutations may print a displayed install command before the JSON.
        # That text is deliberately neither executed nor forwarded to the UI.
        lines = raw.splitlines()
        value = json_object(lines[-1]) if lines else {}
    except SetupError:
        raise _failure("官方插件管理没有返回可验证的操作结果。") from None
    if (value.get("command") != result_command or value.get("outcome") not in ("ok", "failed")
            or not isinstance(value.get("message"), str)
            or "pluginId" in value and value["pluginId"] != plugin_id
            or "scope" in value and value["scope"] != "user"
            or "marketplace" in value and value["marketplace"] != MARKETPLACE):
        raise _failure("官方插件管理结果与请求不一致。")
    already_disabled = (result_command == "disable" and result.returncode == 1
                        and value.get("outcome") == "failed"
                        and value.get("failureCode") == "already_in_goal_state"
                        and value.get("alreadyInGoalState") is True)
    if not already_disabled and (result.returncode != 0 or value["outcome"] != "ok"):
        raise _failure("官方插件操作尚未成功；未批准任何额外安装命令。")
    return value


def _directory(value, *, root):
    item = path(value)
    if item != root and root not in item.parents:
        raise _failure("插件路径不属于个人隔离目录。")
    for directory in (item, *item.parents):
        if directory != root and root not in directory.parents:
            break
        try:
            info = directory.lstat()
        except OSError:
            raise _failure("官方插件目录不存在或无法读取。") from None
        if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_mode & 0o022):
            raise _failure("官方插件目录的类型、所有者或写权限不正确。")
    return item


def _file(value, *, root):
    item = path(value)
    _directory(item.parent, root=root)
    try:
        before = item.lstat()
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
                or before.st_nlink != 1 or before.st_mode & 0o022 or before.st_size > MAX_FILE):
            raise _failure("官方插件文件的类型、所有者或写权限不正确。")
        fd = os.open(item, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as handle:
            after = os.fstat(handle.fileno())
            if (not stat.S_ISREG(after.st_mode) or after.st_uid != os.geteuid()
                    or after.st_nlink != 1 or after.st_mode & 0o022
                    or (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino)):
                raise _failure("官方插件文件在检查期间发生变化。")
            raw = handle.read(MAX_FILE + 1)
        if len(raw) > MAX_FILE:
            raise _failure("官方插件文件超出大小限制。")
        return raw
    except OSError:
        raise _failure("官方插件文件不完整或无法读取。") from None


def _verify_tree(directory, provider, *, root):
    directory = _directory(directory, root=root)
    expected = FILE_HASHES[provider]
    expected_dirs = {str(p) for filename in expected for p in Path(filename).parents if str(p) != "."}
    seen = set()
    pending = [directory]
    while pending:
        folder = pending.pop()
        try:
            children = list(folder.iterdir())
        except OSError:
            raise _failure("官方插件目录无法完整检查。") from None
        for child in children:
            relative = str(child.relative_to(directory))
            # The official CLI/Bun install dependencies here. Their presence
            # is not a claim that dependencies or runtime were verified.
            if relative == "node_modules":
                _directory(child, root=root)
                continue
            if relative in expected_dirs:
                _directory(child, root=root)
                pending.append(child)
            elif relative in expected:
                raw = _file(child, root=root)
                if hashlib.sha256(raw).hexdigest() != expected[relative]:
                    raise _failure("官方插件文件与 Red Magic 审核的固定版本不一致。")
                seen.add(relative)
            else:
                raise _failure("官方插件目录出现未经审核的附加文件或组件。")
    if seen != set(expected):
        raise _failure("官方插件缺少审核版本必需的文件。")


def _marketplace(binary, *, config, env, cache):
    values = _command(binary, ["plugin", "marketplace", "list", "--json"], config=config, env=env)
    if any(not isinstance(value.get("name"), str) for value in values):
        raise _failure("官方来源清单格式不受支持。")
    matches = [value for value in values if value["name"].casefold() == MARKETPLACE]
    if not matches:
        return None
    if len(matches) != 1 or matches[0]["name"] != MARKETPLACE:
        raise _failure("同名插件来源存在歧义，未接管。")
    value = matches[0]
    official = ((value.get("source") == "github" and value.get("repo") == REPOSITORY)
                or (value.get("source") == "git" and value.get("url") in (
                    "https://github.com/" + REPOSITORY, "https://github.com/" + REPOSITORY + ".git")))
    if not official:
        raise _failure("已有同名插件来源并非指定的官方仓库，未接管。")
    # Official CLI may pre-register its own default main marketplace. An
    # unpinned registration is accepted only with identical reviewed contents
    # before AND after installation. It is never described as a pinned source.
    if value.get("ref") not in (None, "main", REVIEWED_COMMIT):
        raise _failure("已有官方来源固定在其他分支或版本，未自动更换。")
    location = value.get("installLocation")
    expected = cache / "marketplaces" / MARKETPLACE
    if not isinstance(location, str) or location != str(expected):
        raise _failure("官方来源缓存位置不属于本次个人配置。")
    _directory(expected, root=cache)
    return value


def _verify_marketplace(value, provider, *, cache):
    directory = Path(value["installLocation"])
    raw = _file(directory / ".claude-plugin/marketplace.json", root=cache)
    digest = hashlib.sha1(b"blob " + str(len(raw)).encode("ascii") + b"\0" + raw).hexdigest()
    if digest != CATALOG_BLOB:
        raise _failure("官方来源目录已变化，与 Red Magic 审核版本不一致。")
    try:
        catalog = json_object(raw)
        entries = catalog["plugins"]
        matches = [entry for entry in entries if isinstance(entry, dict) and entry.get("name") == provider]
        if (catalog.get("name") != MARKETPLACE or not isinstance(entries, list) or len(matches) != 1
                or matches[0].get("source") != "./external_plugins/" + provider
                or any(key in matches[0] for key in ("installCommand", "headersHelper"))):
            raise ValueError()
    except (SetupError, KeyError, TypeError, ValueError):
        raise _failure("官方来源不是已审核的直接目录插件。") from None
    _verify_tree(directory / "external_plugins" / provider, provider, root=cache)


def _plugin(binary, provider, *, config, env):
    values = _command(binary, ["plugin", "list", "--json"], config=config, env=env)
    identifier = provider + "@" + MARKETPLACE
    if any(not isinstance(value.get("id"), str) for value in values):
        raise _failure("官方插件清单格式不受支持。")
    related = [value for value in values if value["id"].split("@", 1)[0].casefold() == provider]
    if any(value["id"] != identifier and value.get("enabled") is not False for value in related):
        raise _failure("同名 Channels 插件由其他来源加载，未覆盖。")
    matches = [value for value in related if value["id"].casefold() == identifier]
    if not matches:
        return None
    if len(matches) != 1:
        raise _failure("Channels 插件存在多个安装范围，未自动选择。")
    value = matches[0]
    if (value["id"] != identifier or value.get("scope") != "user"
            or not isinstance(value.get("version"), str) or type(value.get("enabled")) is not bool
            or not isinstance(value.get("installPath"), str)
            or any(key in value for key in ("projectPath", "readFromFolder", "folderVersion"))):
        raise _failure("Channels 插件不是受支持的个人范围隔离安装。")
    return value


def _disabled(binary, provider, value, *, config, env, install_missing):
    if value is not None and value["enabled"]:
        if not install_missing:
            raise _failure("Channels 插件目前持续启用；请先在 Channels 设置中完成隔离配置。")
        _command(binary, ["plugin", "disable", provider + "@" + MARKETPLACE, "--scope", "user", "--json"],
                 config=config, env=env, result_command="disable", plugin_id=provider + "@" + MARKETPLACE)
        value = _plugin(binary, provider, config=config, env=env)
        if value is None or value["enabled"]:
            raise _failure("尚未确认 Channels 插件已保持禁用。")
    return value


def ensure_plugin(application, plan, provider, *, install_missing=False, progress=None, env=None):
    """Prepare one reviewed official plugin; default only checks existing state.

    ``install_missing=True`` authorizes marketplace/plugin installation and
    persistent disabling, never a model invocation, message, or plugin update.
    An existing official default marketplace may be unpinned; its catalog and
    source files must nevertheless equal the reviewed commit at every check.
    """
    if not isinstance(provider, str) or provider not in VERSIONS:
        raise SetupError("Channels 仅支持 Telegram 或 Discord。")
    if type(install_missing) is not bool:
        raise SetupError("Channels 安装选项必须明确为检查或安装。")
    personal._normal_user()
    if not isinstance(plan, dict) or not isinstance(plan.get("config_directory"), str):
        raise SetupError("个人 Channels 安装计划格式无效。")
    state = path(plan["config_directory"]).parent
    personal._validate_plan(plan, state)
    try:
        if not isinstance(application, dict):
            raise ValueError()
        version = personal._version(application.get("version"))
    except (ValueError, SetupError):
        raise _failure("官方开发组件的版本记录无法验证，请先通过原安装方式恢复组件。") from None
    if version < MINIMUM_VERSION:
        raise ActionRequired("Channels 需要官方开发组件 2.1.287 或更新版本。请先通过原安装方式升级，"
                             "再返回配置；现有程序未被替换。")
    try:
        selected = application["binary"]
        if not isinstance(selected, str) or not Path(selected).is_absolute():
            raise ValueError()
        binary, _ = claude_setup._executable(selected)
    except (KeyError, ValueError, SetupError, claude_setup.ClaudeSetupError):
        raise _failure("官方开发组件路径无法验证，请先通过原安装方式恢复组件。") from None
    config = personal._check_isolation(plan)
    settings_raw = read_private(config / "settings.json", missing=True, maximum=MAX_OUTPUT)
    if settings_raw is not None:
        settings = json_object(settings_raw)
        if any(key.upper().startswith(("TELEGRAM_", "DISCORD_", "BUN_", "NPM_", "LD_", "DYLD_"))
               or key.upper() in {"HOME", "PATH", "XDG_CONFIG_HOME", "BASH_ENV", "ENV", "ZDOTDIR",
                                  "FORCE_AUTOUPDATE_PLUGINS", "DISABLE_AUTOUPDATER", "DISABLE_UPDATES"}
               for key in settings.get("env", {})):
            raise _failure("个人设置包含其他 Channels 环境绑定，未自动覆盖。")
    cache = config / "plugins"
    if not cache.exists():
        private_dir(cache)
    _directory(cache, root=cache)
    child_env = personal.child_environment(plan, original=env)
    child_env.update({"CLAUDE_CODE_PLUGIN_CACHE_DIR": str(cache),
                      # Management-only. The documented flag also suppresses
                      # qualified install's automatic catalog refresh, while
                      # explicit marketplace add/install still work. Retain
                      # the post-install pin check rather than assuming it.
                      "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
                      "TELEGRAM_STATE_DIR": str(state / "channels/telegram/state"),
                      "DISCORD_STATE_DIR": str(state / "channels/discord/state"),
                      "BUN_INSTALL_CACHE_DIR": str(state / "channels/cache")})
    if progress is not None:
        progress("正在核验 Red Magic Channels 的官方来源和固定版本。")
    marketplace = _marketplace(binary, config=config, env=child_env, cache=cache)
    if marketplace is None:
        if not install_missing:
            raise _failure("尚未添加 Channels 所需的官方插件来源。")
        _command(binary, ["plugin", "marketplace", "add", REPOSITORY + "#" + REVIEWED_COMMIT,
                          "--scope", "user", "--json"], config=config, env=child_env,
                 result_command="marketplace-add")
        marketplace = _marketplace(binary, config=config, env=child_env, cache=cache)
        if marketplace is None:
            raise _failure("官方来源尚未出现在可验证的安装记录中。")
    _verify_marketplace(marketplace, provider, cache=cache)
    value = _plugin(binary, provider, config=config, env=child_env)
    identifier = provider + "@" + MARKETPLACE
    changed = False
    install_error = None
    if value is None:
        if not install_missing:
            raise _failure("尚未安装 Channels 官方插件。")
        if progress is not None:
            progress("正在准备 Red Magic Channels 组件，完成后保持禁用，等待你主动启动。")
        changed = True
        try:
            _command(binary, ["plugin", "install", identifier, "--scope", "user", "--json"],
                     config=config, env=child_env, result_command="install", plugin_id=identifier)
        except ActionRequired as error:
            install_error = error
        # A dependency/install failure can leave an enabled install record.
        # Disable that precise user-scope record before returning the failure.
        value = _plugin(binary, provider, config=config, env=child_env)
    if value is not None and value["enabled"] and install_missing:
        changed = True
    value = _disabled(binary, provider, value, config=config, env=child_env, install_missing=install_missing)
    if install_error is not None:
        raise install_error
    if value is None:
        raise _failure("官方插件没有出现在可验证的安装记录中。")
    if changed:
        # Qualified installation may refresh even when auto-update is off.
        marketplace = _marketplace(binary, config=config, env=child_env, cache=cache)
        if marketplace is None:
            raise _failure("安装后的官方来源记录缺失。")
        _verify_marketplace(marketplace, provider, cache=cache)
    expected_path = cache / "cache" / MARKETPLACE / provider / VERSIONS[provider]
    if value["version"] != VERSIONS[provider] or value["installPath"] != str(expected_path):
        raise _failure("Channels 安装版本或路径与审核记录不一致。")
    if value.get("errors") or value.get("errorDetails"):
        raise _failure("官方组件报告 Channels 插件尚不能正常加载。")
    _verify_tree(expected_path, provider, root=cache)
    return {"status": "plugin_ready", "provider": provider, "plugin_id": identifier,
            "version": VERSIONS[provider], "install_path": str(expected_path),
            "reviewed_commit": REVIEWED_COMMIT, "marketplace_ref": marketplace.get("ref"),
            "verified": True, "enabled": False}
