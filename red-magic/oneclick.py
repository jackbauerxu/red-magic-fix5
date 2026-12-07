#!/usr/bin/env python3
"""One entry point for an owned multiuser server and an optional Cage client."""
from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import getpass
import hashlib
import hmac
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shlex
import shutil
import sys
from types import SimpleNamespace
import warnings

import gateway as core
import multiuser
from clients import configure_client
from integrations import cage, agent_route, cc_privacy
from provisioning import cloudflare, upstream_account, route_prepare, cage_setup
from provisioning.common import (ActionRequired, InputCancelled, Journal, SetupError, json_object, lock,
                                 path, private_dir, read_private, write_json, write_private)

VERSION = "4.26.4"
SOURCE = Path(__file__).resolve().parent


def _show_progress(message):
    """Brand known component progress without changing paths or task data."""
    labels = (
        ("正在下载并校验官方 Cage ", "正在下载并校验 Red Magic 工作台组件 "),
        ("安装官方 Cage 应用", "安装 Red Magic 工作台组件"),
        ("Cage 正在执行 ", "Red Magic 独立工作台正在执行 "),
        ("Cage：", "Red Magic 独立工作台："),
        ("Claude Code 已下载 ", "Red Magic 开发引擎已下载 "),
        ("下载官方 Claude Code ", "下载 Red Magic 开发引擎组件 "),
    )
    text = str(message)
    for old, new in labels:
        if text.startswith(old):
            text = new + text[len(old):]
            break
    print(text, flush=True)


@dataclass
class Credentials:
    cloudflare_api: str | None = field(default=None, repr=False)
    tunnel_token: str | None = field(default=None, repr=False)
    anthropic_api: str | None = field(default=None, repr=False)


def ask(prompt, default=None, *, no_prompt=False):
    if no_prompt or not sys.stdin.isatty():
        if default is not None:
            return default
        raise ActionRequired("缺少必填输入；请使用交互终端，或通过对应非敏感参数／私有凭证文件提供。")
    suffix = f" [{default}]" if default is not None else ""
    result = input(prompt + suffix + "：").strip()
    return result or default or ""


def credential(file, label, *, no_prompt=False):
    if file:
        value = read_private(file, maximum=16386).decode("ascii").rstrip("\r\n")
    else:
        if no_prompt or not sys.stdin.isatty():
            raise ActionRequired(label + "尚未提供；请使用私有文件参数或在交互终端隐藏输入。")
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            try:
                value = getpass.getpass(label + "（隐藏输入）：")
            except (EOFError, getpass.GetPassWarning):
                raise ActionRequired("无法安全读取凭证，未降级为明文回显。") from None
    if not value or len(value) > 16384 or any(ord(x) <= 32 or ord(x) >= 127 for x in value):
        raise SetupError("凭证格式不正确；未显示输入内容。")
    return value


def validate_plan(plan):
    if not isinstance(plan, dict) or type(plan.get("schema")) is not int or plan["schema"] != 1:
        raise SetupError("服务端安装计划格式无效。")
    g = core.Gateway(plan.get("root", ""))
    if str(g.root) != plan["root"] or plan.get("mode") not in {"tunnel", "private"}:
        raise SetupError("一键服务端支持 tunnel 或 private 模式及规范绝对路径。")
    toolkit = Path("/opt/claude-gateway-kit/releases")
    if g.root.is_relative_to(toolkit) or toolkit.is_relative_to(g.root):
        raise SetupError("部署数据目录不能与 /opt/claude-gateway-kit/releases 安装源码目录相互包含。")
    if plan["mode"] == "tunnel":
        if cloudflare.normalize_hostname(plan.get("domain", "")) != plan["domain"]:
            raise SetupError("域名格式不正确。")
    elif plan.get("domain") != "":
        raise SetupError("private 模式不应包含公网域名。")
    multiuser.name_ok(plan.get("user"))
    if plan.get("origin") not in {"new", "existing"} or plan.get("user_kind") not in {"new", "existing"}:
        raise SetupError("安装来源或用户策略格式无效。")
    if plan.get("cloudflare") not in {"api", "token", "existing", "none"}:
        raise SetupError("Cloudflare 配置模式无效。")
    for name, minimum, maximum in (("daily_tokens", 1, 10**12), ("max_concurrency", 1, 100), ("rpm", 1, 60000)):
        if type(plan.get(name)) is not int or not minimum <= plan[name] <= maximum:
            raise SetupError("用户限额参数超出支持范围。")
    multiuser.cost_value(plan.get("monthly_cost"))
    if type(plan.get("network")) is not bool:
        raise SetupError("规则准备开关必须为布尔值。")
    agent_route._proxy_group(plan.get("proxy_group", ""))
    if plan.get("route_release_sha") is not None and not re.fullmatch(r"[a-f0-9]{40}", str(plan["route_release_sha"])):
        raise SetupError("规则提交必须是完整 40 位 SHA。")
    if not re.fullmatch(r"[a-f0-9]{32}", str(plan.get("installation_id", ""))):
        raise SetupError("安装身份无效。")
    if plan.get("zone_id") is not None and not re.fullmatch(r"[a-f0-9]{32}", plan["zone_id"]):
        raise SetupError("Zone ID 应为 32 位十六进制。")
    if plan.get("model") is not None:
        configure_client.validate_model(plan["model"])
    port = plan.get("local_port", 18080)
    if type(port) is not int or not 1024 <= port <= 65535:
        raise SetupError("本机网关端口必须在 1024–65535。")
    if plan["origin"] == "new" and port in {3430, 12000}:
        raise SetupError("本机网关端口与管理或监控端口冲突。")
    protocol = plan.get("tunnel_protocol", "auto")
    if not isinstance(protocol, str) or protocol not in {"auto", "http2", "quic"} or (plan["mode"] != "tunnel" and protocol != "auto"):
        raise SetupError("Tunnel 协议设置无效。")
    return plan


def initial_plan(args, g):
    existing = (g.root / ".gateway-kit").exists()
    if existing:
        g.require_initialized()
        if not multiuser.enabled(g.root):
            raise ActionRequired("此目录是已有个人网关。一键安装不会直接撤销旧设备；先备份并按多用户手册启用多人入口。")
        c = g.c
        if c["mode"] not in {"tunnel", "private"}:
            raise ActionRequired("现有 direct 部署继续使用原管理入口；一键向导不自动改变其 DNS 或入口模式。")
        mode, domain = c["mode"], c["domain"]
        if args.mode is not None and args.mode != mode or args.domain is not None and args.domain != domain:
            raise SetupError("已有部署的模式或域名与新参数不同。")
        rows = multiuser.load_users(g.root)
        names = [r["name"] for r in rows if r["status"] == "active"]
        default_name = names[0] if names else "alice"
    else:
        if g.root.exists() and any(g.root.iterdir()):
            raise SetupError("目标目录非空且不是已初始化网关；不会覆盖。")
        mode = args.mode or "tunnel"
        domain = args.domain or (ask("API 子域名，例如 api.example.com", no_prompt=args.no_prompt) if mode == "tunnel" else "")
        if mode == "tunnel":
            domain = cloudflare.normalize_hostname(domain)
        rows, default_name = [], "alice"
    name = args.user or ask("首个用户名称", default_name, no_prompt=args.no_prompt)
    multiuser.name_ok(name)
    previous = next((r for r in rows if r["name"] == name), None)
    if previous and previous["status"] != "active":
        raise ActionRequired("选择的已有用户不是 active；安装器不会重新启用被停用或撤销的身份。")
    strategy = ("existing" if existing else (args.cloudflare or ("token" if args.tunnel_token_file else "api"))) if mode == "tunnel" else "none"
    limits = {"daily_tokens": 200000, "monthly_cost": "20.00", "max_concurrency": 2, "rpm": 30}
    for key in limits:
        supplied = getattr(args, key)
        if previous:
            limits[key] = previous[key]
            if supplied is not None and str(supplied) != str(previous[key]):
                raise SetupError("已有用户的限额不会由安装向导覆盖；请使用 set-user-limits。")
        elif supplied is not None:
            limits[key] = supplied
    limits["monthly_cost"] = multiuser.cost_value(limits["monthly_cost"])
    local_port = g.c["local_port"] if existing else (getattr(args, "local_port", None) or 18080)
    tunnel_protocol = g.c.get("tunnel_protocol", "auto") if existing else (getattr(args, "tunnel_protocol", None) or "auto")
    for field, value in (("local_port", local_port), ("tunnel_protocol", tunnel_protocol)):
        if getattr(args, field, None) is not None and getattr(args, field) != value:
            raise SetupError("已有部署的端口或 Tunnel 协议与输入不同；不会自动改变运行中的入口。")
    return validate_plan({"schema": 1, "root": str(g.root), "mode": mode, "domain": domain,
        "origin": "existing" if existing else "new", "user_kind": "existing" if previous else "new",
        "existing_account": previous["resolved_account"] if previous else None,
        "existing_models": previous["models"] if previous else None,
        "cloudflare": strategy, "zone_id": args.zone_id, "user": name, **limits,
        "network": not args.skip_network, "proxy_group": args.proxy_group or "PROXY",
        "route_release_sha": args.route_release_sha, "model": args.model,
        "installation_id": secrets.token_hex(16), "local_port": local_port,
        "tunnel_protocol": tunnel_protocol})


def check_repeated_arguments(plan, args):
    for argument, key in (("domain", "domain"), ("mode", "mode"), ("user", "user"),
                          ("daily_tokens", "daily_tokens"), ("monthly_cost", "monthly_cost"),
                          ("max_concurrency", "max_concurrency"), ("rpm", "rpm"),
                          ("model", "model"), ("zone_id", "zone_id"),
                          ("local_port", "local_port"), ("tunnel_protocol", "tunnel_protocol"),
                          ("proxy_group", "proxy_group"), ("route_release_sha", "route_release_sha")):
        value = getattr(args, argument, None)
        defaults = {"local_port": 18080, "tunnel_protocol": "auto"}
        if value is not None and str(value) != str(plan.get(key, defaults.get(key))):
            raise SetupError("断点续跑的输入与原计划不同；不会自动更换绑定、域名、模型或限额。")


def collect_credentials(plan, args, g, state):
    result = Credentials()
    initialized = (g.root / ".gateway-kit").exists()
    if not initialized and plan["mode"] == "tunnel":
        if read_private(state / "connector.token", missing=True) is None:
            if plan["cloudflare"] == "api":
                result.cloudflare_api = credential(args.cloudflare_api_token_file, "Cloudflare API Token", no_prompt=args.no_prompt)
            elif plan["cloudflare"] == "token":
                result.tunnel_token = credential(args.tunnel_token_file, "现有 Tunnel Token", no_prompt=args.no_prompt)
    receipt = g.root / "secrets/upstream-provisioning" / (plan["user"] + ".json")
    previous = json_object(read_private(receipt)) if receipt.exists() else None
    needs_key = previous is None or previous.get("status") == "prepared"
    if plan["user_kind"] == "new" and (needs_key or args.anthropic_api_key_file):
        result.anthropic_api = credential(args.anthropic_api_key_file, "该用户获授权的 Anthropic Console API Key", no_prompt=args.no_prompt)
        if not re.fullmatch(r"sk-ant-api[A-Za-z0-9_-]{20,230}", result.anthropic_api):
            raise SetupError("一键 API 账户录入需要 Anthropic Console API Key，不接受订阅 OAuth Token。")
    return result


def source_manifest(source=SOURCE):
    raw = (source / "SHA256SUMS").read_bytes()
    files = []
    for line in raw.decode("utf-8").splitlines():
        digest, separator, name = line.partition("  ")
        member = Path(name)
        if (not separator or not re.fullmatch(r"[a-f0-9]{64}", digest) or not name
                or member.is_absolute() or ".." in member.parts or "\\" in name
                or name in files or name == "SHA256SUMS"):
            raise SetupError("安装包文件清单格式错误。")
        target = path(source / member)
        if not target.is_file() or hashlib.sha256(target.read_bytes()).hexdigest() != digest:
            raise SetupError("安装包完整性检查失败。")
        files.append(name)
    if not {"oneclick.py", "gateway.py", "install.sh", "bootstrap.sh"}.issubset(files):
        raise SetupError("安装包缺少必要源文件。")
    return hashlib.sha256(raw).hexdigest()[:16], files


def persist_source(role, source=SOURCE, destination=None):
    digest, files = source_manifest(source)
    base = (Path("/opt/claude-gateway-kit/releases") if role == "server" else
            Path.home() / ".local/share/claude-gateway-kit/releases")
    target = path(destination if destination is not None else base / (VERSION + "-" + digest))
    if target.exists():
        if target.stat().st_uid != os.geteuid() or target.stat().st_mode & 0o022:
            raise SetupError("已安装源码目录的所有者或写权限不正确。")
        got, _ = source_manifest(target)
        if got != digest:
            raise SetupError("已有同版本源码目录的内容不一致；拒绝覆盖。")
        return str(target)
    private_dir(target.parent)
    staging = private_dir(target.parent / (".install-" + secrets.token_hex(8)))
    try:
        for name in [*files, "SHA256SUMS"]:
            output = staging / name
            output.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
            output.write_bytes((source / name).read_bytes())
            output.chmod(0o700 if name.endswith(".sh") or name == "Start.command" else 0o600)
        source_manifest(staging)
        if target.exists():
            raise SetupError("源码目标在安装期间出现，已停止覆盖。")
        os.rename(staging, target)
    finally:
        if staging.exists():
            shutil.rmtree(staging)
    return str(target)


def bootstrap_gateway(g, plan, journal, connector_token=None):
    """Construct fresh state privately, then atomically publish the directory."""
    if (g.root / ".gateway-kit").exists():
        g.require_initialized()
        if g.c["mode"] != plan["mode"] or g.c["domain"] != plan["domain"] or not multiuser.enabled(g.root):
            raise SetupError("已存在网关与安装计划不一致，或严格多用户策略缺失。")
        if (("local_port" in plan and g.c["local_port"] != plan["local_port"])
                or g.c.get("tunnel_protocol", "auto") != plan.get("tunnel_protocol", "auto")):
            raise SetupError("原网关的端口或 Tunnel 协议与安装记录不同；已停止接管。")
        if plan["origin"] == "new":
            owner = json_object(read_private(g.root / "installer-owner.json"))
            if owner != {"installation_id": plan["installation_id"], "root": plan["root"]}:
                raise SetupError("网关目录不属于此次安装，拒绝接管。")
            (journal.directory / "connector.token").unlink(missing_ok=True)
        return
    if plan["origin"] != "new":
        raise SetupError("原网关已丢失，安装器不会重建一套账户。请先恢复备份。")
    if g.root.exists() and any(g.root.iterdir()):
        raise SetupError("目标目录在安装期间出现未知文件，已停止。")
    stage = path(journal.directory / "gateway-stage")
    if stage.exists():
        # No service has ever run in this unpublished directory. Rebuilding only
        # our owned staging area also recovers crashes between the core marker,
        # strict policy, and ownership receipt writes. The live root is never
        # removed or rebuilt here.
        owner = json_object(read_private(journal.directory / "stage-owner.json"))
        if owner != {"installation_id": plan["installation_id"]} or not stage.is_dir():
            raise SetupError("暂存目录归属不明，未删除。")
        shutil.rmtree(stage)
    write_json(journal.directory / "stage-owner.json", {"installation_id": plan["installation_id"]})
    private_dir(stage)
    temp = core.Gateway(stage)
    token_file = None
    if plan["mode"] == "tunnel":
        if connector_token is None:
            raise SetupError("缺少已经验证的 Tunnel 连接凭证。")
        token_file = journal.directory / "connector.token"
        write_private(token_file, connector_token + "\n")
    temp.initialize(plan["mode"], plan["domain"], token_file=token_file,
                    local_port=plan.get("local_port", 18080),
                    tunnel_protocol=plan.get("tunnel_protocol", "auto"))
    # The first published ingress denies every caller until explicit users are
    # provisioned. These writes are complete before the atomic directory rename.
    core.private_dir(stage / "users")
    core.write_json(stage / "users" / multiuser.POLICY_NAME, {"schema": 1, "enabled": True})
    core.atomic_write(stage / ".gateway-kit", multiuser.MULTI_MARKER)
    write_json(stage / "installer-owner.json", {"installation_id": plan["installation_id"], "root": plan["root"]})
    staged = core.Gateway(stage)
    if (staged.c["mode"] != plan["mode"] or staged.c["domain"] != plan["domain"]
            or not multiuser.enabled(stage)
            or json_object(read_private(stage / "installer-owner.json")) != {
                "installation_id": plan["installation_id"], "root": plan["root"]}):
        raise SetupError("暂存网关与安装计划不一致，未发布。")
    if g.root.exists() and any(g.root.iterdir()):
        raise SetupError("安装目标已被其他进程使用，未覆盖。")
    os.rename(stage, g.root)
    for directory in (g.root.parent, journal.directory):
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    (journal.directory / "connector.token").unlink(missing_ok=True)


def ensure_cloudflare(g, plan, journal, credentials):
    if plan["mode"] != "tunnel" or (g.root / ".gateway-kit").exists():
        return None
    token_path = journal.directory / "connector.token"
    if token_path.exists():
        if plan["cloudflare"] == "api":
            status = cloudflare.read_status(journal.directory / "cloudflare.json", g.root, plan["domain"])
            if any(status.get(key) != value for key, value in {
                    "tunnel_stage": "created", "config_stage": "applied", "dns_stage": "created"}.items()):
                raise SetupError("Cloudflare 创建记录未完成，不能使用残留连接凭证。")
        return read_private(token_path).decode("ascii").strip()
    if plan["cloudflare"] == "token":
        if not credentials.tunnel_token:
            raise ActionRequired("缺少已有 Tunnel Token。")
        write_private(token_path, credentials.tunnel_token + "\n")
        return credentials.tunnel_token
    result = cloudflare.provision(journal.directory / "cloudflare.json", g.root,
                                  plan["domain"], credentials.cloudflare_api,
                                  zone_id=plan["zone_id"])
    write_private(token_path, result.token + "\n")
    journal.data["cloudflare"] = result.public()
    journal.save()
    return result.token


def account_scope(g, plan, credentials):
    if plan["user_kind"] == "existing":
        record = multiuser.Manager(g, core).record(plan["user"])
        if (record["status"] != "active" or record["resolved_account"] != plan["existing_account"]
                or record["models"] != plan["existing_models"]):
            raise SetupError("原用户被停用、撤销或改绑；安装器不会重新启用。")
        return {"account": record["account"], "models": record["models"], "model_ids": []}
    try:
        return upstream_account.ensure_anthropic(g, plan["user"], credentials.anthropic_api)
    except upstream_account.MissingCredential:
        raise ActionRequired("授权上游尚未保存，请通过 --anthropic-api-key-file 提供首次录入的私有 API Key 文件后续跑。") from None


def ensure_user(g, plan, scope, journal):
    manager = multiuser.Manager(g, core)
    models = scope["models"] if isinstance(scope["models"], list) else [scope["models"]]
    existing = g.root / "users" / (plan["user"] + ".json")
    if not existing.exists():
        if plan["user_kind"] != "new" or journal.data.get("user_was_completed"):
            raise SetupError("原用户记录已丢失；安装器不会重建或重置历史额度。")
        journal.data["user_creation_started"] = True
        journal.save()
        manager.add(SimpleNamespace(name=plan["user"], account=scope["account"], models=models,
                                   daily_tokens=plan["daily_tokens"], monthly_cost=plan["monthly_cost"],
                                   max_concurrency=plan["max_concurrency"], rpm=plan["rpm"]))
    record = manager.record(plan["user"])
    for key, desired in {"account": scope["account"], "models": models,
                         **{key: plan[key] for key in ("daily_tokens", "monthly_cost", "max_concurrency", "rpm")}}.items():
        if record[key] != desired:
            raise SetupError("用户的绑定或限额与安装计划不同；不会自动覆盖。")
    if record["status"] != "active":
        if (record["status"] == "revoked" or plan["user_kind"] != "new"
                or not journal.data.get("user_creation_started") or journal.data.get("user_was_completed")):
            raise SetupError("该用户不是活跃状态；安装器不会复活已完成后被停用的用户。")
        if record["key_id"] is None:
            values = multiuser._read(g.root / "state/magpie/magpie/caller-keys.json", maximum=16*1024*1024)
            if not isinstance(values, list):
                raise SetupError("无法核对中断前的用户 Key。")
            matches = [item for item in values if isinstance(item, dict) and item.get("name") == record["native_name"]]
            if len(matches) != 1 or not hmac.compare_digest(str(matches[0].get("secret", "")), record["token"]):
                raise ActionRequired("用户 Key 创建结果不明确；需要核验私有后台，安装器不会重复创建。")
            record["key_id"] = matches[0].get("id")
            manager.save(record)
        try:
            manager.native(record, "access", "read-only")
            manager.ensure_credential(record)
            manager.apply_policy(record)
            manager.native(record, "access", "full")
            manager.verify_policy(record, full=True)
            record["status"] = "active"
            manager.save(record)
            manager.refresh_ingress()
        except BaseException:
            manager.contain_failure(record)
            raise
    manager.verify_policy(record, full=True)
    manager.key_file(record)
    journal.data["user_was_completed"] = True
    journal.save()
    return record


def connection_bundle(g, plan, journal):
    record = multiuser.Manager(g, core).record(plan["user"])
    code, body, _ = core.http_request(f"http://127.0.0.1:{g.c['local_port']}/v1/models", token=record["token"])
    if code != 200:
        raise ActionRequired("合法用户未能读取模型列表；没有生成可用连接文件。")
    data = json_object(body).get("data")
    if not isinstance(data, list):
        raise SetupError("网关模型列表格式不正确。")
    ids = sorted({x["id"] for x in data if isinstance(x, dict) and isinstance(x.get("id"), str)
                  and cage.MODEL_RE.fullmatch(x["id"]) and x["id"].startswith(record["provider"] + "/")})
    if not ids:
        raise ActionRequired("用户没有非空的授权模型列表；请核对 API Key、余额和上游模型权限。")
    selected = plan["model"] or ids[0]
    if "/" not in selected:
        selected = record["provider"] + "/" + selected
    if selected not in ids:
        raise SetupError("所选模型不在此用户的实际模型列表中。")
    output = journal.directory / "clients" / (plan["user"] + ".connection.json")
    document = {"schema": 1, "kind": "claude-gateway-connection", "name": plan["user"],
                "url": core.public_url(g.c), "model": selected, "key": record["token"]}
    write_json(output, document)
    return {"endpoint": document["url"], "user": plan["user"], "model": selected,
            "cage_client_ready": plan["mode"] == "tunnel",
            "connection_scope": "public_https" if plan["mode"] == "tunnel" else "local_server_only",
            "connection_file": str(output), "gateway_root": str(g.root)}


def apply_server(g, journal, credentials, *, allow_stale_rules=False):
    plan = validate_plan(journal.plan)
    connector = journal.stage("Cloudflare 域名与 Tunnel", lambda: ensure_cloudflare(g, plan, journal, credentials))
    journal.stage("原子初始化严格多用户网关", lambda: bootstrap_gateway(g, plan, journal, connector))
    with g.lock():
        journal.stage("Docker 与网关服务", g.up)
        scope = journal.stage("授权上游账户", lambda: account_scope(g, plan, credentials))
        journal.stage("固定用户与限额", lambda: ensure_user(g, plan, scope, journal))
        journal.stage("本机入口与用户权限检查", lambda: g.doctor(user=plan["user"]))
        if plan["mode"] == "tunnel":
            journal.stage("公网 HTTPS 与用户连通检查", lambda: g.doctor(external=True, user=plan["user"]))
        bundle = journal.stage("生成私有客户端连接文件", lambda: connection_bundle(g, plan, journal))
    if plan["network"]:
        bundle["network"] = journal.stage("AgentRoute 校验与规则包", lambda: active_or_initial_routes(
            journal, allow_stale=allow_stale_rules))
    bundle["inference_tested"] = False
    bundle["toolkit_directory"] = journal.data.get("toolkit_directory")
    journal.complete(bundle)
    return bundle


CAGE_ACTIONS = {
    "cage_application_missing": "Red Magic 工作台组件尚未安装。",
    "installed_cage_agent_capability_check_failed": "已安装工作台组件的 Agent 能力不满足要求；原应用已保留，请核对版本。",
    "cage_account_credentials_required": "需要提供该工作台 profile 的本地保险箱密码。",
    "cage_proxy_input_required": "需要当前用户获授权的代理节点 YAML；使用 --proxy-file 指定私有文件。",
    "cage_proxy_node_selection_required": "代理配置含多个候选节点；请在交互向导选择，或使用 --node-name。",
    "cage_proxy_node_name_missing_or_ambiguous": "节点名称不存在或重复；请明确选择唯一节点。",
    "existing_cage_environment_start_not_selected": "已有工作台处于停止状态；确需启动时加 --resume-workspace。",
    "existing_cage_network_pause_preserved": "已有工作台网络已暂停；确需重新检查并放行时加 --resume-workspace。",
    "cage_job_still_running": "Red Magic 独立工作台的原任务仍在执行；再次运行同一安装命令会继续等待，不会另开任务。",
    "cage_environment_needs_system_action": "请在独立工作台完成显示的系统授权步骤，再运行同一安装命令继续。",
    "cage_network_checks_not_passed": "Red Magic 独立工作台的实际网络检查没有通过；保留原状态，请检查所选节点。",
    "cage_readiness_verification_failed": "Red Magic 独立工作台就绪检查未通过；尚未安装用户网关配置。",
    "previous_cage_operation_outcome_unknown": "上次独立工作台操作结果不明，请在工作台核验；安装器没有重复提交。",
    "cage_profile_directory_not_empty": "目标 profile 目录已有其他文件，未覆盖。",
    "cage_profile_config_missing_preserve_existing_data": "原 profile 配置已丢失，未重新初始化或删除持久环境。",
    "selected_linux_guest_not_available": "当前工作台组件没有所选 Linux 客机，请核对平台和版本。",
    "cage_gateway_adapter_requires_linux_guest": "网关启动器需要受支持的 Linux 客机。",
}


def require_cage_result(result, expected):
    if result.get("status") != expected:
        reason = result.get("reason", "unknown")
        message = CAGE_ACTIONS.get(reason, "Red Magic 独立工作台尚未完成所需步骤，请在工作台核验后重跑。")
        safe_code = reason if isinstance(reason, str) and re.fullmatch(r"[a-z_]{1,120}", reason) else "unknown"
        raise ActionRequired(message + "（" + safe_code + "）")
    return result


def load_connection(args):
    if args.connection:
        document = json_object(read_private(args.connection, maximum=32768))
        if (set(document) != {"schema", "kind", "name", "url", "model", "key"}
                or type(document["schema"]) is not int or document["schema"] != 1
                or document["kind"] != "claude-gateway-connection"):
            raise SetupError("客户端连接文件格式无效。")
        for argument, key in (("url", "url"), ("user", "name"), ("model", "model")):
            if getattr(args, argument) is not None and getattr(args, argument) != document[key]:
                raise SetupError("命令参数与连接文件不一致。")
    else:
        name = args.user or ask("网关用户名", "alice", no_prompt=args.no_prompt)
        url = args.url or ask("网关 HTTPS 地址", no_prompt=args.no_prompt)
        document = {"schema": 1, "kind": "claude-gateway-connection", "name": name,
                    "url": url, "model": args.model,
                    "key": credential(args.key_file, "该用户的网关 Key", no_prompt=args.no_prompt)}
    multiuser.name_ok(document["name"])
    native = getattr(args, "role", None) == "native-client"
    if not native and isinstance(document["url"], str) and document["url"].startswith("http://"):
        raise ActionRequired("独立工作台客机需要可访问的 HTTPS 网关入口；private 模式的本机连接文件不能直接用于独立工作台。请使用 Tunnel 部署。")
    document["url"] = configure_client.normalize_url(document["url"]) if native else cage.normalize_url(document["url"])
    configure_client.validate_key(document["key"])
    if document["model"] is not None:
        configure_client.validate_model(document["model"])
    return document


def choose_model(connection, *, no_prompt=False):
    models = configure_client.probe_models(connection["url"], connection["key"])
    models = [model for model in models if cage.MODEL_RE.fullmatch(model)]
    if not models:
        raise ActionRequired("此 Key 未返回可用模型；请先完成服务端账户、模型授权和公网检查。")
    if connection["model"]:
        if connection["model"] not in models:
            raise SetupError("连接文件或参数中的模型不在此用户的实际授权列表中。")
        return connection["model"]
    if len(models) == 1 or no_prompt:
        return models[0]
    if not sys.stdin.isatty():
        raise ActionRequired("需要选择模型；请在交互终端重新运行，或通过 --model 指定已获授权的完整模型名称。")
    print("可用模型（以下查询不会执行推理）：")
    for index, model in enumerate(models, 1):
        print(f"  {index}. {model}")
    while True:
        if not sys.stdin.isatty():
            raise ActionRequired("模型选择需要交互终端；请重新打开向导，或用 --model 指定完整模型名称。")
        try:
            value = ask("选择模型序号或完整名称，输入 q 返回", "1", no_prompt=no_prompt)
        except EOFError:
            raise ActionRequired("模型选择已结束，未安装新配置；重新打开向导后可以继续。") from None
        if value.lower() in {"q", "quit", "exit"}:
            raise ActionRequired("已退出模型选择，未安装新配置。")
        if value in models:
            return value
        if value.isdecimal() and len(value) <= 8 and 1 <= int(value) <= len(models):
            return models[int(value) - 1]
        print(f"没有这个选项。请输入 1–{len(models)}，也可以输入列表中的完整模型名称。")


def client_plan(args, connection, state):
    group = agent_route._proxy_group(args.proxy_group or "PROXY")
    if args.route_release_sha is not None and not re.fullmatch(r"[a-f0-9]{40}", args.route_release_sha):
        raise SetupError("规则提交必须是完整 40 位 SHA。")
    profile = path(args.cage_config or Path.home() / ".config/claude-gateway-cage-profiles" / connection["name"] / "config.json")
    binding_state = path(args.binding_state_dir or Path.home() / ".config/claude-gateway-integrations")
    # Official Linux packaging exposes /usr/bin/claude-cage as a symlink.
    # Resolve executables separately; data and profile paths still reject links.
    requested_binary = str(cage._binary(cage._absolute(args.cage_bin, explicit=True))) if args.cage_bin else None
    raw = read_private(state / "installer.json", missing=True)
    if raw is not None:
        saved = json_object(raw).get("plan")
        if not isinstance(saved, dict):
            raise SetupError("客户端安装计划已损坏。")
        for field, expected in {"user": connection["name"], "url": connection["url"],
                                "model": connection["model"], "config": str(profile),
                                "binding_state": str(binding_state)}.items():
            if saved.get(field) != expected:
                raise SetupError("客户端接入信息与原计划不同；请使用原绑定更新命令，不自动改绑。")
        if args.cage_bin and saved.get("requested_binary") != requested_binary:
            raise SetupError("独立工作台程序路径与原计划不同。")
        for option in ("proxy_group", "route_release_sha"):
            if getattr(args, option) is not None and getattr(args, option) != saved.get(option):
                raise SetupError("规则参数与已保存计划不同；升级请使用独立 network 命令。")
        return saved
    if (binding_state / cage.REGISTRY).exists():
        registry, _ = cage._load_registry(binding_state)
        existing = registry["bindings"].get(connection["name"])
        if existing and existing["config"] != str(profile):
            raise SetupError("该用户名已经绑定另一独立工作台 profile；未安装或覆盖新环境。")
    if profile.exists():
        read_private(profile, maximum=64*1024)
    elif profile.parent.exists() and any(profile.parent.iterdir()):
        raise SetupError("新独立工作台 profile 目录必须为空。")
    return {"schema": 1, "user": connection["name"], "url": connection["url"],
            "model": connection["model"], "config": str(profile), "binding_state": str(binding_state),
            "requested_binary": requested_binary,
            "vault_username": "cgk_" + hashlib.sha256(connection["name"].encode("utf-8")).hexdigest()[:20],
            "new_profile": not profile.exists(), "privacy": args.privacy or "minimal",
            "network": not args.skip_network,
            "route_release_sha": args.route_release_sha, "proxy_group": group}


def validate_vault_password(value, *, creating=False):
    """Match Cage's vault constraints without changing any password character."""
    try:
        encoded = value.encode("utf-8") if isinstance(value, str) else b""
    except UnicodeError:
        raise SetupError("工作台本地保险箱密码必须是有效的 UTF-8；未显示输入内容。") from None
    if not isinstance(value, str) or len(value) < 8 or len(encoded) > 1024 or "\0" in value:
        raise SetupError("工作台本地保险箱密码至少 8 个字符、最多 1024 个 UTF-8 字节，且不能含 NUL。")
    if (creating and platform.system() == "Darwin" and platform.machine().lower() in {"arm64", "aarch64"}
            and (len(value) > 256 or any(ord(c) < 32 or ord(c) > 126 for c in value))):
        raise SetupError("新 macOS 工作台保险箱密码须为 8–256 个英文键盘可输入字符，允许空格；未修改输入内容。")
    return value


def vault_password(file=None, *, no_prompt=False, creating=False):
    """Read a UTF-8 secret file verbatim, or use an actual hidden terminal input."""
    if file:
        try:
            value = read_private(file, maximum=1024).decode("utf-8")
        except UnicodeError:
            raise SetupError("工作台本地保险箱密码文件必须使用 UTF-8；未显示文件内容。") from None
    else:
        if no_prompt or not sys.stdin.isatty():
            raise ActionRequired("请通过 --cage-password-file 私有文件或交互终端提供已有工作台的本地保险箱密码。")
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            try:
                value = getpass.getpass("Red Magic 工作台本地保险箱密码（隐藏输入，保留空格）：")
            except (EOFError, getpass.GetPassWarning):
                raise ActionRequired("无法安全读取工作台密码，未降级为明文回显。") from None
    return validate_vault_password(value, creating=creating)


def client_inputs(args, journal):
    plan = journal.plan
    creating = plan["new_profile"] is True and journal.data.get("client_was_completed") is not True
    if "vault_username" not in plan:
        # Existing Cage accounts are only unlocked, never renamed. This stable
        # name is used solely if the chosen profile still needs account.create.
        plan["vault_username"] = "cgk_" + hashlib.sha256(plan["user"].encode("utf-8")).hexdigest()[:20]
        journal.save()
    username = plan["vault_username"]
    if not isinstance(username, str) or not username or len(username) > 40 or any(c in username for c in "\0\r\n"):
        raise SetupError("保存的工作台本地账户名称无效；未替换原身份。")
    secret_file = journal.directory / "secrets/cage-vault-password"
    saved = read_private(secret_file, missing=True, maximum=1024)
    if args.cage_password_file:
        password = vault_password(args.cage_password_file, no_prompt=args.no_prompt, creating=creating)
        if creating and saved is not None and saved != password.encode("utf-8"):
            raise SetupError("未完成的新 profile 已保存首次开户密码；请沿用该私有密码文件继续，未改选开户凭证。")
    elif saved is not None:
        try:
            password = validate_vault_password(saved.decode("utf-8"), creating=creating)
        except UnicodeError:
            raise SetupError("保存的工作台密码不是有效 UTF-8；未显示或替换其内容。") from None
    elif creating:
        password = validate_vault_password(secrets.token_urlsafe(32), creating=True)
    else:
        password = vault_password(no_prompt=args.no_prompt)
    if saved is None and creating:
        # Account creation may finish before its response arrives. Keep its
        # exact initial password durable before sending account.create.
        write_private(secret_file, password)
    proxy_file = args.proxy_file
    if proxy_file is None and creating and not journal.data.get("proxy_input_saved"):
        proxy_file = ask("代理节点 YAML 文件路径（Clash/Mihomo，文件权限 0600）", no_prompt=args.no_prompt)
    private_proxy = journal.directory / "secrets/proxy-nodes.yaml"
    if proxy_file:
        content = read_private(proxy_file, maximum=8*1024*1024)
        if not content:
            raise SetupError("代理节点文件为空。")
        write_private(private_proxy, content)
        journal.data["proxy_input_saved"] = True
        journal.save()
    raw = read_private(private_proxy, missing=True, maximum=8*1024*1024)
    try:
        proxy = {"content": raw.decode("utf-8")} if raw is not None else None
    except UnicodeError:
        raise SetupError("代理节点文件必须使用 UTF-8。") from None
    return {"username": username, "password": password}, proxy, str(secret_file)


def prepare_client_profile(journal, application, account, proxy, args):
    from provisioning import cage_setup
    plan = journal.plan
    node_id = (None if journal.data.get("client_was_completed") and not journal.data.get("proxy_change_pending")
               else journal.data.get("selected_node_id"))
    node_name = args.node_name
    if node_name:
        node_id = None
    if journal.data.get("client_was_completed") and not args.proxy_file:
        proxy = None
    for attempt in range(2):
        proxy_options = {}
        if journal.data.get("proxy_revision") is not None:
            proxy_options = {"proxy_revision": journal.data["proxy_revision"],
                             "force_node_selection": journal.data.get("proxy_change_pending") is True}
        result = cage_setup.prepare_profile(application["binary"], plan["config"],
            state_dir=journal.directory / "cage-setup", account=account, proxy=proxy,
            selected_node_id=node_id, selected_node_name=node_name,
            create_environment=(plan["new_profile"] is True and journal.data.get("client_was_completed") is not True),
            start_existing=args.resume_workspace,
            reopen_network=args.resume_workspace, guest_system="ubuntu-22.04",
            wait_seconds=args.wait_seconds, progress=_show_progress, **proxy_options)
        if result.get("status") == "ready":
            # A password supplied for an existing account is not trusted until
            # Cage actually unlocks and verifies the requested profile.
            password = validate_vault_password(account.get("password"))
            secret_file = journal.directory / "secrets/cage-vault-password"
            if read_private(secret_file, missing=True, maximum=1024) != password.encode("utf-8"):
                write_private(secret_file, password)
            return result
        if result.get("reason") in {"cage_proxy_node_selection_required", "cage_proxy_node_name_missing_or_ambiguous"} and attempt == 0:
            nodes = result.get("nodes", [])
            if not isinstance(nodes, list) or not nodes:
                return require_cage_result(result, "ready")
            if len(nodes) == 1 and not node_name:
                chosen = nodes[0]
            else:
                if args.no_prompt:
                    return require_cage_result(result, "ready")
                print("请选择此次工作台使用的代理节点：")
                for index, node in enumerate(nodes, 1):
                    print(f"  {index}. {_simple_text(node['name'])}")
                while True:
                    try:
                        choice = ask("节点序号（0 保存进度并退出）", no_prompt=args.no_prompt)
                    except (EOFError, KeyboardInterrupt):
                        raise InputCancelled("已保存安装进度，重新运行原安装命令即可继续选节点。") from None
                    if choice.strip().lower() in {"0", "q", "quit", "退出"}:
                        raise InputCancelled("已保存安装进度，重新运行原安装命令即可继续选节点。")
                    if choice.isdecimal() and len(choice) <= 6 and 1 <= int(choice) <= len(nodes):
                        break
                    print("请输入上面列表中的节点序号。")
                chosen = nodes[int(choice)-1]
            node_id, node_name = chosen["id"], None
            journal.data["selected_node_id"] = node_id
            journal.save()
            continue
        return require_cage_result(result, "ready")
    raise ActionRequired("尚未选择可用节点。")


def apply_client(journal, connection, account, proxy, vault_file, args):
    from provisioning import cage_setup
    plan = journal.plan
    application = journal.stage("Cage 官方应用与能力检查", lambda: require_cage_result(
        cage_setup.ensure_application(journal.directory / "application", binary=plan["requested_binary"],
                                      install_missing=True, progress=_show_progress),
        "application_ready"))
    journal.stage("Cage 工作台准备与出口检查", lambda: prepare_client_profile(journal, application, account, proxy, args))
    binding = journal.stage("固定用户与 Cage profile 绑定", lambda: cage.bind(
        Path(plan["binding_state"]), plan["user"], plan["config"], application["binary"]))
    journal.stage("独立网关启动器与用户 Key", lambda: cage.install(
        binding, plan["url"], plan["model"], connection["key"], privacy=plan.get("privacy")))
    def version_check():
        if cage.run(binding, ["--", "--version"]) != 0:
            raise ActionRequired("独立工作台开发引擎的版本检查未通过；尚未报告完整安装成功。")
    journal.stage("客机 Claude CLI 检查", version_check)
    result = {"user": plan["user"], "endpoint": plan["url"], "model": plan["model"],
              "cage_config": plan["config"], "vault_password_file": vault_file,
              "start_command": "claude-gateway", "inference_tested": False,
              "toolkit_directory": journal.data.get("toolkit_directory")}
    if plan.get("privacy") is not None:
        result["privacy"] = cc_privacy.describe(plan["privacy"])
    if plan["network"]:
        result["network"] = journal.stage("AgentRoute 校验与独立规则包", lambda: active_or_initial_routes(
            journal, allow_stale=args.allow_stale_rules))
    journal.data["client_was_completed"] = True
    journal.complete(result)
    return result


def native_plan(args, connection, state):
    """The native launcher consumes the same server-issued credential bundle."""
    profile_state = path(args.profile_state_dir or Path.home() / ".config/claude-gateway-ccg")
    bin_dir = path(args.bin_dir or Path.home() / ".local/bin")
    group = agent_route._proxy_group(args.proxy_group or "PROXY")
    if args.route_release_sha is not None and not re.fullmatch(r"[a-f0-9]{40}", args.route_release_sha):
        raise SetupError("规则提交必须是完整 40 位 SHA。")
    if args.claude_version is not None and not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", args.claude_version):
        raise SetupError("开发引擎版本应为明确的三段版本号；省略时首次解析官方 stable 并锁定。")
    binary = None
    if args.claude_bin:
        candidate = Path(args.claude_bin).expanduser()
        if not candidate.is_absolute():
            raise SetupError("--claude-bin 应为完整绝对路径。")
        # Keep an official stable launcher symlink rather than converting an
        # existing installation into a pin to its current version's target.
        binary = str(candidate.absolute())
    expected = {"user": connection["name"], "url": connection["url"], "model": connection["model"],
                "profile_state": str(profile_state), "bin_dir": str(bin_dir)}
    raw = read_private(state / "installer.json", missing=True)
    if raw is not None:
        saved = json_object(raw).get("plan")
        if not isinstance(saved, dict) or type(saved.get("schema")) is not int or saved.get("schema") != 1:
            raise SetupError("本机客户端安装计划已损坏。")
        if any(saved.get(key) != value for key, value in expected.items()):
            raise SetupError("本机客户端连接与原安装计划不同；请用 Red Magic 本机接入管理命令明确更新原 profile。")
        for key, supplied in (("requested_binary", binary), ("claude_version", args.claude_version),
                              ("proxy_group", args.proxy_group), ("route_release_sha", args.route_release_sha)):
            if supplied is not None and saved.get(key) != supplied:
                raise SetupError("本机安装版本或规则参数与已保存计划不同，未自动替换。")
        if saved.get("privacy") not in cc_privacy.MODES:
            raise SetupError("保存的隐私模式无效。")
        if type(saved.get("network")) is not bool:
            raise SetupError("保存的规则设置无效。")
        agent_route._proxy_group(saved.get("proxy_group"))
        if saved.get("route_release_sha") is not None and not re.fullmatch(r"[a-f0-9]{40}", str(saved["route_release_sha"])):
            raise SetupError("保存的规则版本无效。")
        if saved.get("claude_version") is not None and not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", str(saved["claude_version"])):
            raise SetupError("保存的开发引擎版本无效。")
        if saved.get("requested_binary") is not None and (not isinstance(saved["requested_binary"], str)
                or not Path(saved["requested_binary"]).is_absolute()):
            raise SetupError("保存的开发引擎程序路径无效。")
        return saved
    if profile_state == state or profile_state.is_relative_to(state) or state.is_relative_to(profile_state):
        raise SetupError("本机接入 profile 状态与安装状态应使用独立目录。")
    return {"schema": 1, **expected, "requested_binary": binary,
            "claude_version": args.claude_version, "privacy": args.privacy or "minimal",
            "network": not args.skip_network, "proxy_group": group,
            "route_release_sha": args.route_release_sha}


def apply_native_client(journal, connection, args):
    from integrations import cc_gateway
    from provisioning import claude_setup, update_runtime
    plan = journal.plan

    def application():
        current = update_runtime.resolve_native_application(journal.directory / "updates/runtime",
            Path(plan["profile_state"]), plan["user"])
        if current is not None:
            return current
        result = claude_setup.ensure_application(journal.directory / "application",
            binary=plan["requested_binary"], install_missing=True, version=plan["claude_version"],
            progress=_show_progress)
        if result.get("status") != "application_ready":
            reason = result.get("reason", "prerequisite_not_met")
            if not isinstance(reason, str) or not re.fullmatch(r"[a-z0-9_]{1,120}", reason):
                reason = "prerequisite_not_met"
            raise ActionRequired("Red Magic 开发引擎尚未通过安装与能力检查，请处理对应系统条件后续跑（" + reason + "）。")
        return result

    ready = journal.stage("官方 Claude Code 本机程序", application)
    installed = journal.stage("ccg 独立用户启动器", lambda: cc_gateway.install(
        Path(plan["profile_state"]), plan["user"], plan["url"], connection["key"], plan["model"], ready["binary"],
        bin_dir=Path(plan["bin_dir"]), privacy=plan["privacy"],
        toolkit_directory=journal.data["toolkit_directory"],
        managed_cli=ready.get("managed_installation", False), make_default=args.make_default))
    def verify():
        result = cc_gateway.status(Path(plan["profile_state"]), plan["user"], probe=True)
        if (result.get("status") != "ready" or result.get("gateway_authenticated") is not True
                or result.get("model_available") is not True):
            raise ActionRequired("Red Magic 本机开发环境尚未通过实际鉴权和模型检查，安装仍未完成。")
        return result
    journal.stage("ccg 实际鉴权与模型检查", verify)
    launch_command = installed["launch_command"]
    if not isinstance(launch_command, list) or not launch_command or any(not isinstance(value, str) for value in launch_command):
        raise SetupError("本机接入组件返回的启动命令格式无效。")
    result = {"user": plan["user"], "endpoint": plan["url"], "model": plan["model"],
              "client_mode": "native", "profile_state": plan["profile_state"],
              "launcher": installed["launcher"], "start_command": shlex.join(launch_command),
              "default_profile": installed.get("default_profile"), "privacy": cc_privacy.describe(plan["privacy"]),
              "claude": ready, "inference_tested": False,
              "toolkit_directory": journal.data["toolkit_directory"]}
    if plan["network"]:
        result["network"] = journal.stage("AgentRoute 校验与独立规则包", lambda: active_or_initial_routes(
            journal, allow_stale=args.allow_stale_rules))
    journal.complete(result)
    return result


def active_or_initial_routes(journal, *, allow_stale=False):
    from provisioning import update_runtime
    active = update_runtime.current_routes(journal.directory / "updates/runtime")
    if active is not None:
        if active.get("stale") is True and not allow_stale:
            raise SetupError("当前规则发布已过期；请先更新规则，或明确使用 --allow-stale-rules。")
        if active.get("overlay_current") is False:
            active = {**active, "routing_message": "已有导出尚未包含本版 Claude 专用规则；请通过自动更新或“立即更新”生成新版本。原导出保留。"}
        return active
    return route_prepare.prepare(journal.directory / "network", journal.plan["proxy_group"],
        release_sha=journal.plan["route_release_sha"], allow_stale=allow_stale)


def finalize_console(journal, result):
    """Provide a convenient entry without changing the installation outcome."""
    try:
        from provisioning import easy_entry
        entry = easy_entry.ensure_shortcut(journal.data["toolkit_directory"], role=journal.data["role"])
        if not isinstance(entry, dict) or entry.get("status") not in {"ready", "action_required"}:
            raise SetupError("管理入口没有返回明确状态。")
        console = {key: entry[key] for key in ("status", "command", "path", "message") if key in entry}
        for key in ("command", "path", "message"):
            if key in console and not isinstance(console[key], str):
                raise SetupError("管理入口信息格式不正确。")
        if console["status"] == "ready" and (not console.get("path") or not Path(console["path"]).is_absolute()):
            raise SetupError("管理入口没有返回完整路径。")
    except Exception:
        console = {"status": "action_required", "message": "简易管理入口尚未创建；已完成的安装结果保留，可重新打开安装程序重试。"}
    # The shared cgk wrapper discovers only standard installation roots.
    # Keep this exact target in the non-secret receipt so custom paths and
    # multiple installations can be reopened without guessing a default.
    console.update(state_dir=str(journal.directory), role=journal.data["role"])
    result["console"] = console
    journal.data["summary"] = result
    try:
        journal.save()
    except Exception:
        # Do not turn a convenience shortcut or its receipt into a service
        # failure. The ordinary finalization still records its real outcome.
        result["console"] = {**console, "status": "action_required",
            "message": "管理入口状态未能保存；已完成的安装结果保留，请稍后重新打开简易菜单检查。"}
        journal.data["summary"] = result
    if result["console"]["status"] != "ready":
        print("管理入口提示：" + _simple_text(result["console"].get("message", "请重新打开简易菜单检查。")))
    return result


def _simple_text(value):
    """Keep terminal control characters out of user-facing summary lines."""
    if not isinstance(value, (str, int, float)):
        return "未提供"
    return "".join(character if character.isprintable() else " " for character in str(value))[:4096]


def _console_command(result, *, role=None, state_dir=None, toolkit_directory=None):
    """Build a quoted, installation-specific entry from validated paths only.

    Saved command text is never evaluated or reused. A missing shortcut may
    fall back only to an owned, intact persistent release and safe interpreter;
    a self-extractor's temporary source is not a durable management entry.
    """
    from provisioning import easy_entry, easy_state
    result = result if isinstance(result, dict) else {}
    console = result.get("console", {})
    if not isinstance(console, dict):
        console = {}
    role = role if role is not None else console.get("role")
    if role not in {"server", "client", "native-client"}:
        return None
    try:
        directory = str(easy_state._absolute(state_dir if state_dir is not None else console.get("state_dir")))
    except (SetupError, OSError, TypeError, ValueError):
        return None
    command = None
    if console.get("status") == "ready":
        try:
            entry = str(easy_state._absolute(console.get("path")))
            command = [entry]
        except (SetupError, OSError, TypeError, ValueError):
            pass
    if command is None:
        try:
            candidate = toolkit_directory if toolkit_directory is not None else result.get("toolkit_directory")
            # The existing shortcut validator checks the content-addressed
            # directory, every manifest file, ownership and write permissions.
            toolkit, _ = easy_entry._toolkit(easy_state._absolute(candidate))
            python = str(easy_state._absolute(easy_entry._python()))
            command = [python, "-E", "-s", str(toolkit / "easy.py")]
        except Exception:
            return None
    # Direct-root VPS images need not have sudo installed. Match the current
    # operator's privileges rather than adding a new runtime dependency.
    if role == "server" and os.geteuid() != 0:
        command = ["sudo", "--", *command]
    return shlex.join([*command, "--state-dir", directory])


def show_simple_summary(role, result):
    titles = {"server": "Red Magic 服务器安装与连接检查已完成", "client": "Red Magic 独立工作台接入已完成",
              "native-client": "Red Magic 本机开发环境接入已完成"}
    print("\n" + titles[role])
    for label, key in (("使用用户", "user"), ("网关地址", "endpoint"), ("使用模型", "model")):
        if result.get(key) is not None:
            print(label + "：" + _simple_text(result[key]))
    if role == "server":
        print("用户连接文件：" + _simple_text(result.get("connection_file")))
        if result.get("connection_scope") == "local_server_only":
            print("下一步：此入口仅供服务器本机或已经建立的 SSH 转发使用。")
        else:
            print("下一步：把连接文件私下交给对应用户，在其电脑打开 Red Magic 安装器并选择本机使用或独立工作台。")
        print("连接文件含用户密钥，请只交给该用户本人。")
    elif role == "client":
        print("下一步：进入 Red Magic 独立工作台的终端，在项目目录运行：")
        print("  " + _simple_text(result.get("start_command", "claude-gateway")))
    else:
        print("下一步：在本机项目目录运行：")
        print("  " + _simple_text(result.get("start_command")))
    maintenance = result.get("updates", {})
    if not isinstance(maintenance, dict):
        maintenance = {}
    schedule = maintenance.get("schedule", {})
    if (maintenance.get("status") == "enabled" and isinstance(schedule, dict)
            and schedule.get("status") == "enabled" and schedule.get("scheduler_active") is True):
        mode = "自动更新" if maintenance.get("mode") == "auto" else "只检查新版本"
        print("定期维护：已核验启用（" + mode + "）；首次更新结果可在管理菜单查看。")
    elif maintenance.get("status") == "disabled":
        print("定期维护：已停用，仍可从管理菜单手动检查和更新。")
    else:
        print("定期维护：尚未核验启用，请从管理菜单检查更新设置。")
    command = _console_command(result, role=role)
    if command:
        print("以后查看状态或管理更新，运行：")
        print("  " + command)
    else:
        print("以后可重新打开同一个安装程序，进入简易管理菜单。")
    print("本次没有调用收费模型。实际开发从你主动启动客户端后开始。")


def show_simple_failure(journal):
    """Add a useful next step without turning an incomplete stage green."""
    from provisioning import easy_state
    data = journal.data if journal is not None else {}
    raw_stage = data.get("current_stage")
    stage = raw_stage if isinstance(raw_stage, str) and raw_stage in easy_state.STAGES else "其他安装步骤" if raw_stage is not None else None
    if stage:
        print("停在这一步：" + _simple_text(easy_state.stage_label(stage)), file=sys.stderr)
    if stage == "定期仓库与组件更新任务" and isinstance(data.get("summary"), dict):
        print("主要安装步骤已经完成；自动更新任务仍需处理，当前安装尚未标记全部完成。", file=sys.stderr)
    guidance = easy_state.installation_guidance(data)
    if guidance:
        print(guidance["message"], file=sys.stderr)
        print("下一步：" + guidance["next_step"], file=sys.stderr)
    command = _console_command(data.get("summary", {}), role=data.get("role"),
        state_dir=str(journal.directory) if journal is not None else None,
        toolkit_directory=data.get("toolkit_directory"))
    if command:
        print("处理上面的提示后，可从管理入口查看进度并继续：", file=sys.stderr)
        print("  " + command, file=sys.stderr)
    else:
        print("下一步：处理上面的提示后，重新打开安装程序并选择同一安装；已保存的进度可以继续。", file=sys.stderr)


def finalize_updates(journal, args, result, *, state_dir=None):
    import updates
    identity, target = updates.target_from_plan(journal.data["role"], journal.plan)
    maintenance = journal.stage("定期仓库与组件更新任务", lambda: updates.configure(
        state_dir if state_dir is not None else journal.directory / "updates", role=journal.data["role"], identity=identity, target=target,
        toolkit_directory=journal.data["toolkit_directory"], network=journal.plan["network"],
        proxy_group=journal.plan["proxy_group"], mode=args.updates,
        hour=args.update_hour, minute=args.update_minute))
    result["updates"] = maintenance
    if maintenance.get("status") not in {"enabled", "disabled"}:
        journal.data["summary"] = result
        journal.data["status"] = "action_required"
        journal.data["stages"]["定期仓库与组件更新任务"] = "action_required"
        journal.save()
        raise ActionRequired("运行环境已保留，但定期更新任务尚未实际启用。请按安装状态中 updates.schedule 的具体原因处理；也可明确使用 --updates off 仅保留手动更新。")
    journal.complete(result)
    if maintenance["status"] == "enabled":
        print("定期更新任务已核验启用；首次仓库同步和运行更新结果请用 updates.py status 查看。")
        if maintenance["mode"] == "auto":
            print("自动模式在维护时段同步已选择的仓库，并更新通过检查的受管理组件；Red Magic 独立工作台组件升级单独报告。")
        else:
            print("当前仅检查新版本；不会下载源码归档或切换正在运行的组件。")
    return result


def show_privacy(mode):
    if mode is None:
        print("保留此前启动器的隐私设置；可用 --privacy 明确选择。")
        return
    details = cc_privacy.describe(mode)
    print("当前进程的隐私模式：" + mode)
    for effect in details["effects"]:
        print("  " + effect)


def parser():
    from provisioning import local_gateway, personal_client, pre_use_cleanup, channels
    from provisioning import remote_workspace, project_recovery, acceptance, audit_cli, desk_cli, operations_cli, desk_acceptance_cli, continuity_cli, compatibility_cli, production_acceptance
    p = argparse.ArgumentParser(description="Red Magic 4.26.4：本机项目、个人远程工作区与可选团队网关")
    p.add_argument("--version", action="version", version=VERSION)
    sub = p.add_subparsers(dest="role", required=True)
    personal = personal_client.add_parser(sub)
    remote_workspace.add_parser(sub)
    remote_workspace.add_host_parser(sub)
    project_recovery.add_parser(sub)
    acceptance.add_parser(sub)
    audit_cli.add_parser(sub)
    desk_cli.add_parser(sub)
    operations_cli.add_parser(sub)
    desk_acceptance_cli.add_parser(sub)
    continuity_cli.add_parsers(sub)
    compatibility_cli.add_parser(sub)
    production_acceptance.add_parser(sub)
    pre_use_cleanup.add_parser(sub)
    channel = channels.add_parser(sub)
    server = sub.add_parser("server", help="自动部署严格多用户网关、域名、首用户和规则包")
    server.add_argument("--root", default=core.DEFAULT_ROOT)
    server.add_argument("--mode", choices=("tunnel", "private"))
    server.add_argument("--local-port", type=int, help="本机网关端口，默认 18080")
    server.add_argument("--tunnel-protocol", choices=("auto", "http2", "quic"), help="Tunnel 传输协议；仅 TCP 的工作台使用 http2")
    server.add_argument("--domain")
    server.add_argument("--cloudflare", choices=("api", "token"))
    server.add_argument("--zone-id")
    server.add_argument("--cloudflare-api-token-file", type=Path)
    server.add_argument("--tunnel-token-file", type=Path)
    server.add_argument("--anthropic-api-key-file", type=Path)
    server.add_argument("--user")
    server.add_argument("--daily-tokens", type=int)
    server.add_argument("--monthly-cost")
    server.add_argument("--max-concurrency", type=int)
    server.add_argument("--rpm", type=int)
    server.add_argument("--model")
    client = sub.add_parser("client", help="普通用户的一键 Red Magic 独立工作台安装与网关接入")
    client.add_argument("--connection", type=Path, help="服务端生成的私有 .connection.json")
    client.add_argument("--url")
    client.add_argument("--user")
    client.add_argument("--key-file", type=Path)
    client.add_argument("--model")
    client.add_argument("--cage-bin")
    client.add_argument("--cage-config")
    client.add_argument("--binding-state-dir")
    client.add_argument("--state-dir")
    client.add_argument("--cage-password-file", type=Path)
    client.add_argument("--proxy-file", type=Path)
    client.add_argument("--node-name")
    client.add_argument("--resume-workspace", action="store_true", help="明确允许重启已有工作台并重新检查暂停的网络")
    client.add_argument("--wait-seconds", type=int, default=1800)
    client.add_argument("--privacy", choices=cc_privacy.MODES, help="本次明确选择启动进程的隐私设置；新安装默认 minimal")
    native = sub.add_parser("native-client", help="在本机接入管理员已有网关，需连接文件或网关地址和 Key")
    native.add_argument("--connection", type=Path, help="同一服务端生成的私有 .connection.json")
    native.add_argument("--url")
    native.add_argument("--user")
    native.add_argument("--key-file", type=Path)
    native.add_argument("--model")
    native.add_argument("--state-dir", help="仅此用户的本机客户端安装记录目录")
    native.add_argument("--profile-state-dir", help="Red Magic 本机接入注册表目录，内含各自私有 profile")
    native.add_argument("--bin-dir", help="Red Magic 本机启动器目录，默认 ~/.local/bin")
    native.add_argument("--claude-bin", help="复用现有官方开发引擎的绝对路径")
    native.add_argument("--claude-version", help="首次下载指定明确版本；默认首次解析官方 stable 并锁定")
    native.add_argument("--privacy", choices=cc_privacy.MODES, help="minimal、strict 或 off，新安装默认 minimal")
    native.add_argument("--make-default", action="store_true", help="明确把本用户选为 Red Magic 本机默认 profile")
    local = local_gateway.add_parser(sub)
    for command in (personal, client, native, local, channel):
        command.add_argument("--pre-use-cleanup", choices=("auto", "skip"), default="auto",
                             help="macOS 首次使用前清理；skip 只跳过清理，不会免确认执行")
    for command in (server, client, native, local):
        command.add_argument("--simple", action="store_true", help="按角色显示简洁结果和下一步，保留原有验证")
        command.add_argument("--updates", choices=("auto", "check", "off"), help="定期更新策略；新任务默认 auto，已有任务省略则保留")
        command.add_argument("--update-hour", type=int, choices=range(24), metavar="0..23", help="目标机器本地更新小时，默认 3")
        command.add_argument("--update-minute", type=int, choices=range(60), metavar="0..59", help="目标机器本地更新分钟，默认 30")
        command.add_argument("--skip-network", action="store_true", help="本次安装不准备 Red Magic 独立路由数据包")
        command.add_argument("--proxy-group")
        command.add_argument("--route-release-sha")
        command.add_argument("--allow-stale-rules", action="store_true")
        command.add_argument("--no-prompt", action="store_true", help="自动化模式，缺必需输入则停止，不读取终端")
    status = sub.add_parser("status", help="只读查看安装进度，不展示凭证")
    status.add_argument("--root", default=core.DEFAULT_ROOT)
    status.add_argument("--state-dir", help="客户端可指定其安装状态目录")
    for command in sub.choices.values():
        if command is not status:
            command.add_argument("--startup-updates", choices=("auto", "off"), default="auto",
                                 help="实际启动在后台检查上游更新，复用最近检查结果；off 跳过本次后台检查，状态查询不联网")
    return p


def main(argv=None, *, startup=False):
    from integrations import cc_gateway
    from provisioning import claude_setup, pre_use_cleanup, channels
    args = parser().parse_args(argv)
    os.umask(0o077)
    journal = None
    try:
        if startup:
            from provisioning import startup_updates
            startup_updates.prepare_entry(args)
        if args.role == "audit":
            from provisioning import audit_cli
            return audit_cli.run(args, sys.modules[__name__])
        if args.role == "desk":
            from provisioning import desk_cli
            return desk_cli.run(args, sys.modules[__name__])
        if args.role == "operations":
            from provisioning import operations_cli
            return operations_cli.run(args, sys.modules[__name__])
        if args.role == "desk-acceptance":
            from provisioning import desk_acceptance_cli
            return desk_acceptance_cli.run(args, sys.modules[__name__])
        if args.role == "compatibility":
            from provisioning import compatibility_cli
            return compatibility_cli.run(args, sys.modules[__name__])
        if args.role == "production-acceptance":
            from provisioning import production_acceptance
            return production_acceptance.run(args, sys.modules[__name__])
        if args.role in {"offsite", "migration", "migration-cutover", "message-server-config"}:
            from provisioning import continuity_cli
            return continuity_cli.run(args, sys.modules[__name__])
        if args.role in {"workspace", "workspace-host"}:
            from provisioning import remote_workspace, user_dependencies
            if args.role == "workspace-host" and args.action == "prepare":
                remote_workspace._normal_user(host=True)
                for dependency in ("tmux", "gpg"):
                    user_dependencies.ensure_tool(dependency, no_prompt=args.no_prompt)
            return remote_workspace.run(args, sys.modules[__name__])
        if args.role == "project-recovery":
            from provisioning import project_recovery, user_dependencies
            if args.action != "list":
                user_dependencies.ensure_tool("gpg", no_prompt=args.no_prompt)
            return project_recovery.run(args, sys.modules[__name__])
        if args.role == "acceptance":
            from provisioning import acceptance, user_dependencies
            if args.action == "drill":
                user_dependencies.ensure_tool("gpg", no_prompt=args.no_prompt)
            return acceptance.run(args, sys.modules[__name__])
        if args.role == "channels":
            return channels.run(args, sys.modules[__name__])
        if args.role == "cleanup":
            return pre_use_cleanup.run(args, sys.modules[__name__])
        if args.role == "status":
            folder = path(args.state_dir or str(core.Gateway(args.root).root) + ".installer")
            value = json_object(read_private(folder / "installer.json"))
            print(json.dumps({key: value.get(key) for key in ("role", "identity", "status", "current_stage", "stages", "summary", "error_type")},
                             ensure_ascii=False, indent=2))
            return 0
        if args.role in {"personal", "native-client", "client", "local-server"}:
            action = getattr(args, "action", "install")
            if action in {"install", "start", "login", "use", "choose-project"}:
                pre_use_cleanup.ensure_before_use(args, sys.modules[__name__])
        if args.role == "personal":
            from provisioning import personal_client
            return personal_client.run(args, sys.modules[__name__])
        if args.role == "server":
            if platform.system() != "Linux" or os.geteuid() != 0:
                raise SetupError("服务端需在 Linux 使用 sudo/root 运行；客户端使用普通用户。")
            g = core.Gateway(args.root)
            state = path(str(g.root) + ".installer")
            with lock(state):
                if (state / "installer.json").exists():
                    journal = Journal(state, "server", str(g.root))
                    validate_plan(journal.plan)
                    check_repeated_arguments(journal.plan, args)
                    if args.skip_network:
                        journal.plan["network"] = False
                        journal.save()
                    print("检测到已有安装记录；将核验现有状态并继续，不重置用户或限额。")
                else:
                    journal = Journal(state, "server", str(g.root), initial_plan(args, g))
                plan = journal.plan
                print(f"部署：{plan['root']}；入口：{plan['domain'] or 'SSH 私有入口'}；用户：{plan['user']}")
                print(f"默认限额：{plan['daily_tokens']} tokens/日，{plan['monthly_cost']} USD/月估计费用，"
                      f"并发 {plan['max_concurrency']}，平均 {plan['rpm']} 请求/分钟。")
                if plan["cloudflare"] == "api":
                    print("将为本部署创建专属 Cloudflare Tunnel 和 DNS；Token 需要 Tunnel Edit、DNS Edit、Zone Read。")
                if plan["user_kind"] == "new":
                    print("将录入该用户获授权的 Anthropic API 账户；此流程不会代办订阅网页登录。")
                private = collect_credentials(plan, args, g, state)
                journal.data["toolkit_directory"] = journal.stage("保存可维护的完整安装程序", lambda: persist_source("server"))
                journal.save()
                result = apply_server(g, journal, private, allow_stale_rules=args.allow_stale_rules)
                result = finalize_console(journal, result)
                result = finalize_updates(journal, args, result)
        elif args.role == "local-server":
            from provisioning import local_gateway
            return local_gateway.run(args, sys.modules[__name__])
        elif args.role == "client":
            if platform.system() not in {"Linux", "Darwin"} or os.geteuid() == 0:
                raise SetupError("Red Magic 独立工作台需在受支持的 Linux/macOS 上由普通用户运行，请勿 sudo。")
            connection = load_connection(args)
            connection["model"] = choose_model(connection, no_prompt=args.no_prompt)
            state = path(args.state_dir or Path.home() / ".config/claude-gateway-installer" / connection["name"])
            with lock(state):
                plan = client_plan(args, connection, state)
                journal = Journal(state, "client", connection["name"], plan)
                if args.skip_network:
                    journal.plan["network"] = False
                    journal.save()
                if args.privacy is not None:
                    journal.plan["privacy"] = args.privacy
                    journal.save()
                plan = journal.plan
                print(f"工作台用户：{plan['user']}；模型：{plan['model']}；profile：{plan['config']}")
                show_privacy(plan.get("privacy"))
                if plan["new_profile"] and not journal.data.get("client_was_completed"):
                    print("将创建 Red Magic 独立 Ubuntu 工作台，使用工作台组件原生的环境安装流程。")
                    print("该新客机的开发引擎采用工作台默认免逐项确认权限；本机已有组织管理策略不由安装器改写。")
                account, proxy, vault = client_inputs(args, journal)
                journal.data["toolkit_directory"] = journal.stage("保存可维护的完整安装程序", lambda: persist_source("client"))
                journal.save()
                result = apply_client(journal, connection, account, proxy, vault, args)
                result = finalize_console(journal, result)
                result = finalize_updates(journal, args, result)
        else:
            if platform.system() not in {"Linux", "Darwin"} or os.geteuid() == 0:
                raise SetupError("Red Magic 本机客户端需在受支持的 Linux/macOS 上由普通用户运行，请勿 sudo。")
            connection = load_connection(args)
            connection["model"] = choose_model(connection, no_prompt=args.no_prompt)
            state = path(args.state_dir or Path.home() / ".config/claude-gateway-native-installer" / connection["name"])
            with lock(state):
                plan = native_plan(args, connection, state)
                journal = Journal(state, "native-client", connection["name"], plan)
                if args.skip_network:
                    journal.plan["network"] = False
                if args.privacy is not None:
                    journal.plan["privacy"] = args.privacy
                journal.save()
                print(f"本机用户：{plan['user']}；模型：{plan['model']}；本机接入状态：{plan['profile_state']}")
                print("Red Magic 将在当前操作系统和实际项目目录运行官方开发引擎；使用其正常权限流程。")
                show_privacy(journal.plan["privacy"])
                journal.data["toolkit_directory"] = journal.stage("保存可维护的完整安装程序", lambda: persist_source("client"))
                journal.save()
                result = apply_native_client(journal, connection, args)
                result = finalize_console(journal, result)
                result = finalize_updates(journal, args, result)
        if args.simple:
            show_simple_summary(args.role, result)
        else:
            print("\n安装与非推理检查已完成。")
            print(json.dumps(result, ensure_ascii=False, indent=2))
            print("未自动发起收费模型推理。请使用安装摘要中的 start_command 启动对应客户端。")
        return 0
    except ActionRequired as error:
        if isinstance(error, InputCancelled) and args.role in {"channels", "cleanup", "personal", "native-client", "client", "local-server", "workspace", "workspace-host", "project-recovery", "acceptance", "operations", "desk-acceptance"}:
            print("\n" + str(error))
            return 130
        print("\n尚未完成：" + str(error), file=sys.stderr)
        print("已保留进度；处理上述具体条件后，再次运行同一安装命令。", file=sys.stderr)
        if getattr(args, "simple", False):
            show_simple_failure(journal)
        return 10
    except (SetupError, core.DeployError, cloudflare.CloudflareError,
            upstream_account.AccountProvisionError, cage.CageError, cage_setup.CageSetupError,
            agent_route.AgentRouteError, configure_client.ClientError, cc_privacy.PrivacyError,
            cc_gateway.CCGatewayError, claude_setup.ClaudeSetupError) as error:
        print("\n安装停止：" + core.redact(str(error)), file=sys.stderr)
        print("已有数据和受控状态已保留；没有自动重建或删除远端资源。", file=sys.stderr)
        if getattr(args, "simple", False):
            show_simple_failure(journal)
        return 1
    except KeyboardInterrupt:
        print("\n安装已中断，进度保留；再次运行同一命令继续。", file=sys.stderr)
        if getattr(args, "simple", False):
            show_simple_failure(journal)
        return 130
    except Exception as error:
        print("\n安装停止：本地状态或受支持接口检查失败（" + type(error).__name__ + "）；未显示可能含凭证的底层输出。", file=sys.stderr)
        if getattr(args, "simple", False):
            show_simple_failure(journal)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(startup=True))
