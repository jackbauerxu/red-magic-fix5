"""Resumable, local-only four-step Red Magic installation input wizard.

Collecting an input does not verify it with a provider. Network verification is
performed by the caller through the ready Cage guest, never by this module.
"""
from __future__ import annotations

import copy
import os
from pathlib import Path
import re
import sys
from urllib.parse import urlsplit
import webbrowser

from . import cloudflare, setup_inputs
from .common import (ActionRequired, SetupError, json_object, path, private_dir,
                     read_private, write_json, write_private)


CF_TOKENS_URL = "https://dash.cloudflare.com/profile/api-tokens"
CF_DOMAIN_HELP_URL = "https://developers.cloudflare.com/fundamentals/manage-domains/add-site/"
CF_TUNNEL_HELP_URL = "https://developers.cloudflare.com/cloudflare-one/networks/connectors/cloudflare-tunnel/configure-tunnels/remote-tunnel-permissions/"
ANTHROPIC_KEYS_URL = "https://platform.claude.com/settings/keys"
SECRET_LIMIT = 16384
PROXY_LIMIT = 8 * 1024 * 1024
FIELDS = {"cloudflare_api_token_file": "cloudflare-api-token",
          "tunnel_token_file": "tunnel-token",
          "anthropic_api_key_file": "anthropic-api-key", "proxy_file": "proxy-nodes.yaml"}
STEPS = ("domain", "cloudflare", "anthropic", "proxy")
_QUIT = {"0", "q", "quit", "exit", "退出", "稍后"}


def normalize_domain(value, *, mode="api"):
    """Accept pasted HTTPS addresses, but never paths or example domains."""
    if not isinstance(value, str) or mode not in {"root", "api"}:
        raise SetupError("请选择主域名或完整 API 地址。")
    value = value.strip()
    if not value or any(char.isspace() or ord(char) < 32 for char in value):
        raise SetupError("请输入你自己管理的域名，不要填空格或示例地址。")
    try:
        parsed = urlsplit(value if "://" in value else "https://" + value)
        if (parsed.scheme.lower() != "https" or not parsed.netloc
                or parsed.path not in {"", "/"} or "?" in value or "#" in value
                or "@" in parsed.netloc or ":" in parsed.netloc):
            raise ValueError()
        name = cloudflare.normalize_hostname(parsed.netloc)
        if name.endswith("-"):
            raise ValueError()
    except (ValueError, cloudflare.CloudflareError):
        raise SetupError("域名格式不正确：只填域名或 https://域名/，不带端口、路径、账号或参数。") from None
    blocked = {"example.com", "example.org", "example.net", "example.cn",
               "yourdomain.com", "your-domain.com", "yourdomain.cn"}
    if (any(name == item or name.endswith("." + item) for item in blocked)
            or name.rsplit(".", 1)[-1] in {"example", "invalid", "test", "localhost", "local", "internal", "onion"}):
        raise SetupError("这里是示例或本地域名；请改填你已托管到 Cloudflare 的真实域名。")
    name = "api." + name if mode == "root" else name
    try:
        return cloudflare.normalize_hostname(name)
    except cloudflare.CloudflareError:
        raise SetupError("生成的 API 域名太长；请改用较短的完整 API 地址。") from None


def _copy(args):
    return copy.copy(args)


def _interactive(args):
    return not getattr(args, "no_prompt", False) and sys.stdin.isatty()


def _locations(state):
    state = path(state)
    return state, state / "setup", state / "setup" / "secrets"


def _fresh(state):
    return {"schema": 1, "kind": "red-magic-local-setup", "installation": str(state),
            "domain": None, "domain_mode": "root", "cloudflare": "api",
            "status": "pending_guest_validation", "complete": {item: False for item in STEPS}}


def _load(state, *, create=False):
    state, directory, secrets = _locations(state)
    raw = read_private(directory / "draft.json", missing=True, maximum=16384)
    if raw is None:
        if not create:
            return None
        private_dir(state)
        private_dir(directory)
        private_dir(secrets)
        # Without a matching draft, existing credentials cannot be attributed to
        # this wizard. Do not silently adopt a foreign or damaged installation.
        if any(secrets.iterdir()):
            raise SetupError("Red Magic 配置目录已有文件但缺少草稿；请先恢复本次安装的草稿。")
        draft = _fresh(state)
        write_json(directory / "draft.json", draft)
        return draft
    draft = json_object(raw)
    expected = _fresh(state)
    if (set(draft) != set(expected) or type(draft.get("schema")) is not int
            or draft.get("schema") != 1 or draft.get("kind") != expected["kind"]
            or draft.get("installation") != str(state)
            or draft.get("status") != "pending_guest_validation"
            or not isinstance(draft.get("domain_mode"), str)
            or draft.get("domain_mode") not in {"root", "api"}
            or not isinstance(draft.get("cloudflare"), str)
            or draft.get("cloudflare") not in {"api", "token"}
            or not isinstance(draft.get("complete"), dict)
            or set(draft["complete"]) != set(STEPS)
            or any(type(value) is not bool for value in draft["complete"].values())):
        raise SetupError("Red Magic 配置草稿损坏或不属于本次安装；未读取其中的凭据路径。")
    domain = draft.get("domain")
    if domain is not None:
        try:
            if cloudflare.normalize_hostname(domain) != domain:
                raise ValueError()
        except (ValueError, cloudflare.CloudflareError):
            raise SetupError("Red Magic 配置草稿中的 API 域名不正确。") from None
    if draft["complete"]["domain"] and domain is None:
        raise SetupError("Red Magic 配置草稿缺少已填写的域名。")
    # Validate ownership and permissions even for read-only restoration.
    for directory_path in (state, directory, secrets):
        if not directory_path.is_dir():
            raise SetupError("Red Magic 配置草稿的私有目录不完整。")
        info = directory_path.stat()
        if info.st_uid != os.geteuid() or info.st_mode & 0o077:
            raise SetupError("Red Magic 配置草稿目录必须属于当前用户且为 0700。")
    return draft


def _save(state, draft):
    write_json(path(state) / "setup" / "draft.json", draft)


def _remove_pending(target, maximum):
    # A failed import must not unlink a pre-existing foreign, broad-permission,
    # hardlinked, or special file merely because it occupies a staging name.
    target = path(target)
    if read_private(target, missing=True, maximum=maximum) is not None:
        target.unlink()


def _secret_value(kind, value):
    if (not isinstance(value, str) or not 8 <= len(value) <= SECRET_LIMIT
            or any(ord(char) <= 32 or ord(char) >= 127 for char in value)):
        raise SetupError("凭据格式不正确；请只粘贴完整密钥，不带空格、引号或命令。")
    if kind == "anthropic" and not re.fullmatch(r"sk-ant-api[A-Za-z0-9_-]{20,230}", value):
        raise SetupError("需要 Console 中创建的 Anthropic API Key；请检查是否误用了订阅登录令牌。")
    if kind == "cloudflare" and (value.startswith("sk-ant-") or "://" in value):
        raise SetupError("这里需要 Cloudflare Token，请检查是否粘贴了网址或其他服务的密钥。")
    return value


def _available(state, field):
    destination = path(state) / "setup" / "secrets" / FIELDS[field]
    raw = read_private(destination, missing=True, maximum=PROXY_LIMIT if field == "proxy_file" else SECRET_LIMIT + 2)
    if raw is None:
        return None
    try:
        value = raw.decode("utf-8").strip()
    except UnicodeError:
        raise SetupError("Red Magic 私有配置文件不是受支持的文本。") from None
    if field == "proxy_file":
        if not value or "\x00" in value:
            raise SetupError("Red Magic 代理配置为空或损坏。")
    else:
        _secret_value("anthropic" if field == "anthropic_api_key_file" else "cloudflare", value)
    return destination


def restore(args, state, *, fields=None):
    """Fill missing file arguments from this installation; never change its plan."""
    result = _copy(args)
    try:
        selected = set(FIELDS) if fields is None else set(fields)
    except TypeError:
        raise SetupError("请选择有效的 Red Magic 配置文件字段。") from None
    if selected - set(FIELDS):
        raise SetupError("请选择有效的 Red Magic 配置文件字段。")
    if not selected:
        return result
    draft = _load(state)
    if draft is None:
        return result
    inferred = ("token" if getattr(result, "tunnel_token_file", None) else
                "api" if getattr(result, "cloudflare_api_token_file", None) else None)
    mode = getattr(result, "cloudflare", None) or inferred or draft["cloudflare"]
    cloudflare_field = "cloudflare_api_token_file" if mode == "api" else "tunnel_token_file"
    for field, step in ((cloudflare_field, "cloudflare"),
                        ("anthropic_api_key_file", "anthropic"), ("proxy_file", "proxy")):
        if field in selected and not getattr(result, field, None) and draft["complete"][step]:
            if step == "cloudflare" and mode != draft["cloudflare"]:
                continue
            target = _available(state, field)
            if target is not None:
                setattr(result, field, target)
    return result


def _cancel():
    raise ActionRequired("Red Magic 已保存已填写的配置；可重新运行同一命令继续。")


class _Wizard:
    def __init__(self, args, state, installer, *, draft=None):
        self.args = _copy(args)
        self.state = path(state)
        self.installer = installer
        self.draft = draft if draft is not None else _load(self.state, create=True)
        self.secrets = self.state / "setup" / "secrets"
        self.explicit = {name: getattr(args, name, None) for name in ("domain", "cloudflare", *FIELDS)}

    def ask(self, prompt, default=None, **_):
        try:
            value = self.installer.ask(prompt, default, no_prompt=False)
        except (EOFError, KeyboardInterrupt):
            _cancel()
        value = str(value or default or "").strip()
        if value.lower() in _QUIT:
            _cancel()
        return value

    def open_page(self, url):
        print("官方页面：" + url)
        try:
            opened = webbrowser.open(url)
        except (OSError, webbrowser.Error):
            opened = False
        if not opened:
            print("浏览器未能自动打开；可以复制上面的官方链接自行打开。")

    def done(self, step):
        self.draft["complete"][step] = True
        _save(self.state, self.draft)

    def domain(self, *, edit=False):
        print("\nRed Magic · 第 1/4 步：设置访问地址")
        supplied = self.explicit["domain"]
        if supplied:
            self.args.domain = normalize_domain(supplied)
            self.draft.update(domain=self.args.domain, domain_mode="api")
            print("已采用启动参数指定的 API 地址。")
            self.done("domain")
            return
        if not edit and self.draft["complete"]["domain"]:
            self.args.domain = self.draft["domain"]
            print("已恢复本次安装的访问地址。")
            return
        while True:
            print("1. 填写已托管到 Cloudflare 的主域名，自动加 api.（推荐）")
            print("2. 填写已经确定的完整 API 地址")
            print("3. 我还没有托管域名，查看官方接入帮助；0. 保存并退出")
            choice = self.ask("选择", "1")
            if choice == "3":
                self.open_page(CF_DOMAIN_HELP_URL)
                print("先准备自己管理的域名并在 Cloudflare 完成接入；安装器不会代买域名。")
                continue
            if choice not in {"1", "2"}:
                print("请输入 1、2 或 3。")
                continue
            try:
                mode = "root" if choice == "1" else "api"
                raw = self.ask("你的主域名（例如 example.com，仅为示例）" if mode == "root" else "完整 API 地址")
                self.args.domain = normalize_domain(raw, mode=mode)
            except SetupError as exc:
                if isinstance(exc, ActionRequired):
                    raise
                print(str(exc))
                continue
            self.draft.update(domain=self.args.domain, domain_mode=mode)
            self.done("domain")
            print("访问地址：https://" + self.args.domain + "（已填写，待连接验证）")
            return

    def read_secret(self, field, kind, label, url, *, edit=False):
        target = self.secrets / FIELDS[field]
        supplied = self.explicit[field]
        if supplied:
            return self.import_secret(supplied, target, kind)
        if not edit:
            existing = _available(self.state, field)
            if existing is not None:
                return existing
        while True:
            print("1. 隐藏粘贴（推荐）；2. 拖入或填写密钥文件路径；3. 打开官方页面；0. 保存并退出")
            choice = self.ask(label + "的输入方式", "1")
            if choice == "3":
                self.open_page(url)
                continue
            try:
                if choice == "1":
                    value = self.installer.credential(None, label, no_prompt=False)
                    write_private(target, _secret_value(kind, value) + "\n")
                elif choice == "2":
                    self.import_secret(self.ask("拖入私有密钥文件后回车"), target, kind)
                else:
                    print("请输入 1、2 或 3。")
                    continue
                return target
            except (EOFError, KeyboardInterrupt):
                _cancel()
            except ActionRequired:
                raise
            except SetupError as exc:
                print("输入未保存：" + str(exc) + " 可重新选择输入方式。")
            except (UnicodeError, OSError):
                print("输入未保存：密钥文件无法安全读取，请重新选择输入方式。密钥内容不会显示。")

    def import_secret(self, source, target, kind):
        pending = self.secrets / (".import-" + target.name)
        try:
            text = setup_inputs.import_selected_file(source, pending, maximum=SECRET_LIMIT + 2, kind="secret")
            write_private(target, _secret_value(kind, text.strip()) + "\n")
        finally:
            _remove_pending(pending, SECRET_LIMIT + 2)
        return target

    def cloudflare(self, *, edit=False):
        print("\nRed Magic · 第 2/4 步：连接 Cloudflare")
        supplied_mode = self.explicit["cloudflare"]
        api_file, tunnel_file = (self.explicit[name] for name in ("cloudflare_api_token_file", "tunnel_token_file"))
        if api_file and tunnel_file:
            raise SetupError("Cloudflare API Token 与 Tunnel Token 只能选择一种。")
        inferred_mode = "api" if api_file else "token" if tunnel_file else None
        if supplied_mode and inferred_mode and supplied_mode != inferred_mode:
            raise SetupError("启动参数的 Cloudflare 模式与凭据文件不一致。")
        mode = supplied_mode or inferred_mode
        if mode is None and not edit and self.draft["complete"]["cloudflare"]:
            mode = self.draft["cloudflare"]
        while mode is None:
            print("1. Cloudflare API Token：自动配置 Tunnel 与 DNS（推荐）")
            print("2. 已有 Tunnel Token（高级）：必须已有正确的域名路由与 Tunnel 配置")
            choice = self.ask("选择连接方式，或输入 0 保存退出", "1")
            if choice in {"1", "2"}:
                mode = "api" if choice == "1" else "token"
            else:
                print("请输入 1 或 2。")
        if mode not in {"api", "token"}:
            raise SetupError("不支持此 Cloudflare 配置方式。")
        if mode == "api":
            print("在官方页面创建自定义 API Token；只选择目标账户和目标域名。")
            print("账户 → Cloudflare Tunnel → 编辑（Account / Cloudflare Tunnel / Edit）")
            print("区域 → DNS → 编辑（Zone / DNS / Edit）")
            print("区域 → Zone → 读取（Zone / Zone / Read）")
            print("安装器会识别账户和域名，无需手填 Account ID 或 Zone ID。")
            print("官方入口：" + CF_TOKENS_URL)
            field, label = "cloudflare_api_token_file", "Cloudflare API Token"
            help_url = CF_TOKENS_URL
        else:
            print("此模式复用你已有的 Tunnel；不会自动创建 Tunnel 或 DNS。原 Tunnel 需允许本安装器连接，并路由到其网关。")
            print("官方控制台：Networking → Tunnels → 选择隧道 → Overview → Add a replica。只复制命令中的 Token 本身。")
            field, label = "tunnel_token_file", "Cloudflare Tunnel Token"
            help_url = CF_TUNNEL_HELP_URL
        unchanged = mode == self.draft["cloudflare"] and self.draft["complete"]["cloudflare"]
        target = self.read_secret(field, "cloudflare", label, help_url,
                                  edit=edit or not unchanged)
        self.args.cloudflare = mode
        setattr(self.args, field, target)
        setattr(self.args, "tunnel_token_file" if mode == "api" else "cloudflare_api_token_file", None)
        self.draft["cloudflare"] = mode
        self.done("cloudflare")

    def anthropic(self, *, edit=False):
        print("\nRed Magic · 第 3/4 步：接入首位用户的 API")
        print("使用获授权的 Anthropic Console API Key；Pro / Max 订阅登录令牌不能填在这里。")
        print("创建 API Key 时选择具体工作区（workspace），再复制密钥。")
        print("官方入口：" + ANTHROPIC_KEYS_URL)
        self.args.anthropic_api_key_file = self.read_secret("anthropic_api_key_file", "anthropic",
            "Anthropic Console API Key", ANTHROPIC_KEYS_URL,
            edit=edit or not self.draft["complete"]["anthropic"])
        self.done("anthropic")

    def proxy(self, *, edit=False):
        print("\nRed Magic · 第 4/4 步：导入虚拟机网络配置")
        print("可拖入已有的代理节点 YAML，或隐藏粘贴多行配置；节点名称稍后从虚拟机读取的列表中选择。")
        supplied = self.explicit["proxy_file"]
        target = self.secrets / FIELDS["proxy_file"]
        if not supplied and not edit and self.draft["complete"]["proxy"] and _available(self.state, "proxy_file"):
            self.args.proxy_file = target
            return
        pending = self.secrets / ".import-proxy-nodes.yaml"
        try:
            _remove_pending(pending, PROXY_LIMIT)
            selected = setup_inputs.collect_proxy(pending, ask=self.ask,
                no_prompt=False, supplied_path=supplied)
            raw = read_private(selected, maximum=PROXY_LIMIT)
            if not raw or b"\x00" in raw:
                raise SetupError("代理配置为空或损坏。")
            write_private(target, raw)
        finally:
            _remove_pending(pending, PROXY_LIMIT)
        self.args.proxy_file = target
        self.done("proxy")

    def summary(self):
        print("\nRed Magic · 四项配置已填写")
        print("1. 访问地址：https://" + self.args.domain + " · 待连接验证")
        print("2. Cloudflare 凭据：已填写 · 待连接验证")
        print("3. Anthropic Console API Key：已填写 · 待连接验证")
        print("4. 代理节点配置：已导入 · 待虚拟机验证并选择节点")
        print("这里只检查格式；虚拟机准备好后才检查真实连接、凭据权限和可用性。")


def prepare(args, state, installer):
    """Collect missing first-install inputs; Enter at the summary starts setup."""
    if not _interactive(args):
        return _copy(args)
    if path(Path(state) / "installer.json").exists():
        raise ActionRequired("Red Magic 已有安装记录；初始向导不会更改现有网关。请继续原安装记录。")
    wizard = _Wizard(args, state, installer)
    print("Red Magic 简单配置：共 4 步，随时输入 0 保存并退出。密钥不会回显。")
    try:
        for step in STEPS:
            getattr(wizard, step)()
        while True:
            wizard.summary()
            choice = wizard.ask("回车开始安装；输入 1–4 修改对应项目；输入 0 保存退出", "start")
            if choice.lower() in {"start", "开始", "继续"}:
                return wizard.args
            if choice in {"1", "2", "3", "4"}:
                getattr(wizard, STEPS[int(choice) - 1])(edit=True)
            else:
                print("请输入 start 开始，或 1–4 修改。")
    except (EOFError, KeyboardInterrupt):
        _cancel()


def repair(args, state, installer, *, step, allow_existing_empty=False):
    """Refill a step; caller must prove guest absence before relaxing the guard.

    This method never writes installer.json. The caller alone reconciles a
    not-yet-deployed plan after checking the guest's authoritative state.
    """
    if not _interactive(args):
        return _copy(args)
    if type(step) is not int or step not in range(1, 5):
        raise SetupError("请选择需要重新填写的第 1–4 项。")
    if path(Path(state) / "installer.json").exists() and not allow_existing_empty:
        raise ActionRequired("已有安装记录；必须先确认虚拟机尚未开始部署，才能重新填写配置。")
    wizard = _Wizard(restore(args, state), state, installer)
    # An explicit repair choice authorizes replacing this one step, including
    # file arguments returned by a previous pass through the wizard.
    if step == 1:
        wizard.explicit["domain"] = None
    elif step == 2:
        for field in ("cloudflare", "cloudflare_api_token_file", "tunnel_token_file"):
            wizard.explicit[field] = None
    elif step == 3:
        wizard.explicit["anthropic_api_key_file"] = None
    else:
        wizard.explicit["proxy_file"] = None
    try:
        getattr(wizard, STEPS[step - 1])(edit=True)
    except (EOFError, KeyboardInterrupt):
        _cancel()
    return wizard.args


def repair_credentials(args, state, installer, *, step):
    """Replace a failed credential without changing an existing gateway plan.

    The caller authorizes this only after checking the guest's authoritative
    failed/action_required status. This function independently binds the edit
    to the existing local-server journal and cannot change its domain or mode.
    """
    if not _interactive(args):
        return _copy(args)
    if type(step) is not int or step not in {2, 3}:
        raise SetupError("现有网关仅可在此更换 Cloudflare 凭据或 Anthropic API Key。")
    state = path(state)
    journal = json_object(read_private(state / "installer.json"))
    plan = journal.get("plan")
    if (type(journal.get("schema")) is not int or journal.get("schema") != 1
            or journal.get("role") != "local-server" or journal.get("identity") != str(state)
            or not isinstance(plan, dict) or not isinstance(plan.get("cloudflare"), str)
            or plan.get("cloudflare") not in {"api", "token"}):
        raise SetupError("现有安装记录不属于此 Red Magic 本地网关；未更换任何凭据。")
    try:
        if cloudflare.normalize_hostname(plan.get("domain")) != plan["domain"]:
            raise ValueError()
        supplied_domain = getattr(args, "domain", None)
        if supplied_domain is not None and cloudflare.normalize_hostname(supplied_domain) != plan["domain"]:
            raise ValueError()
    except (ValueError, cloudflare.CloudflareError):
        raise SetupError("凭据修复必须保留原安装记录中的 API 域名。") from None
    if getattr(args, "cloudflare", None) != plan["cloudflare"]:
        raise SetupError("凭据修复必须保留原安装记录中的 Cloudflare 连接方式。")
    draft = _load(state)
    if draft is None:
        draft = _load(state, create=True)
        draft.update(domain=plan["domain"], domain_mode="api", cloudflare=plan["cloudflare"])
        draft["complete"]["domain"] = True
        _save(state, draft)
    elif draft["domain"] != plan["domain"] or draft["cloudflare"] != plan["cloudflare"]:
        raise SetupError("配置草稿与已部署计划的域名或连接方式不一致；未改绑网关。")
    wizard = _Wizard(args, state, installer, draft=draft)
    print("Red Magic · 修复现有网关凭据，保留原访问地址与连接方式。")
    try:
        if step == 2:
            if plan["cloudflare"] == "api":
                field, label, url = "cloudflare_api_token_file", "Cloudflare API Token", CF_TOKENS_URL
            else:
                field, label, url = "tunnel_token_file", "Cloudflare Tunnel Token", CF_TUNNEL_HELP_URL
            wizard.explicit[field] = None
            target = wizard.read_secret(field, "cloudflare", label, url, edit=True)
            setattr(wizard.args, field, target)
            wizard.done("cloudflare")
        else:
            wizard.explicit["anthropic_api_key_file"] = None
            wizard.anthropic(edit=True)
    except (EOFError, KeyboardInterrupt):
        _cancel()
    return wizard.args
