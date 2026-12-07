"""Host-side wizard for a dedicated Cage guest hosting the Red Magic gateway.

The host owns a private installation journal. The ordinary developer profile is
never reused; all server services, upstream credentials and maintenance live in
the dedicated Linux guest. No existing gateway connection is needed to start.
"""
from __future__ import annotations

import copy
import hashlib
import json
import os
from pathlib import Path
import platform
import re
import secrets
import shlex
import sys

from clients import configure_client
from integrations import agent_route, cage
from provisioning import cage_setup, cage_gateway, cloudflare, setup_checks, setup_inputs, setup_wizard
from provisioning.common import (ActionRequired, InputCancelled, Journal, SetupError, json_object,
                                 lock, path, read_private, write_json, write_private)
import multiuser


DEFAULT_STATE = "~/.config/red-magic/local-gateway"
FIELDS = {"schema", "installation_id", "user", "domain", "cloudflare", "zone_id", "model",
          "daily_tokens", "monthly_cost", "max_concurrency", "rpm", "config", "new_profile",
          "vault_username", "requested_binary", "network", "proxy_group", "route_release_sha",
          "updates", "update_hour", "update_minute", "allow_stale_rules"}


def add_parser(sub):
    parser = sub.add_parser("local-server", help="在本机专用虚拟机创建并管理 Red Magic 网关，无需已有连接文件")
    parser.add_argument("--action", choices=("install", "status", "web"), default="install")
    parser.add_argument("--state-dir", help="本用户的本地虚拟机网关安装记录")
    parser.add_argument("--domain", help="交给 Cloudflare 管理的 API 子域名")
    parser.add_argument("--cloudflare", choices=("api", "token"))
    parser.add_argument("--zone-id")
    parser.add_argument("--cloudflare-api-token-file", type=Path)
    parser.add_argument("--tunnel-token-file", type=Path)
    parser.add_argument("--anthropic-api-key-file", type=Path)
    parser.add_argument("--user")
    parser.add_argument("--daily-tokens", type=int)
    parser.add_argument("--monthly-cost")
    parser.add_argument("--max-concurrency", type=int)
    parser.add_argument("--rpm", type=int)
    parser.add_argument("--model")
    parser.add_argument("--cage-bin")
    parser.add_argument("--cage-password-file", type=Path)
    parser.add_argument("--proxy-file", type=Path)
    parser.add_argument("--node-name")
    parser.add_argument("--resume-workspace", action="store_true", help="明确恢复本安装原有的已停止工作台或已暂停网络")
    parser.add_argument("--wait-seconds", type=int, default=1800)
    parser.add_argument("--open-browser", action="store_true", help="web 操作中，验证本机访问后打开浏览器")
    return parser


def validate_plan(plan, state):
    if not isinstance(plan, dict) or set(plan) != FIELDS or type(plan.get("schema")) is not int or plan["schema"] != 1:
        raise SetupError("本地虚拟机网关安装记录格式无效。")
    identity = plan["installation_id"]
    if not isinstance(identity, str) or not re.fullmatch(r"[a-f0-9]{32}", identity):
        raise SetupError("本地网关安装身份无效。")
    if plan["config"] != str(state / "cage/config.json") or plan["new_profile"] is not True:
        raise SetupError("本地网关只能使用此安装专用的虚拟机 profile。")
    if path(plan["config"]) != state / "cage/config.json":
        raise SetupError("专用虚拟机路径不规范，未接管。")
    if plan["vault_username"] != "rm_" + identity[:24]:
        raise SetupError("本地虚拟机身份与安装记录不一致。")
    multiuser.name_ok(plan["user"])
    if cloudflare.normalize_hostname(plan["domain"]) != plan["domain"]:
        raise SetupError("本地网关域名无效。")
    if not isinstance(plan["cloudflare"], str) or plan["cloudflare"] not in {"api", "token"}:
        raise SetupError("Cloudflare 接入方式无效。")
    if plan["zone_id"] is not None and (not isinstance(plan["zone_id"], str) or not re.fullmatch(r"[a-f0-9]{32}", plan["zone_id"])):
        raise SetupError("Zone ID 应为 32 位十六进制。")
    if plan["model"] is not None:
        configure_client.validate_model(plan["model"])
    for field, low, high in (("daily_tokens", 1, 10**12), ("max_concurrency", 1, 100), ("rpm", 1, 60000)):
        if type(plan[field]) is not int or not low <= plan[field] <= high:
            raise SetupError("用户限额参数超出支持范围。")
    if multiuser.cost_value(plan["monthly_cost"]) != plan["monthly_cost"]:
        raise SetupError("月度费用限额格式无效。")
    if type(plan["network"]) is not bool or type(plan["allow_stale_rules"]) is not bool:
        raise SetupError("规则准备开关格式无效。")
    agent_route._proxy_group(plan["proxy_group"])
    if plan["route_release_sha"] is not None and (not isinstance(plan["route_release_sha"], str)
            or not re.fullmatch(r"[a-f0-9]{40}", plan["route_release_sha"])):
        raise SetupError("规则提交必须是完整 40 位 SHA。")
    if plan["requested_binary"] is not None and (not isinstance(plan["requested_binary"], str)
            or not Path(plan["requested_binary"]).is_absolute()):
        raise SetupError("虚拟机组件路径必须是绝对路径。")
    if not isinstance(plan["updates"], str) or plan["updates"] not in {"auto", "check", "off"}:
        raise SetupError("更新策略无效。")
    for field, high in (("update_hour", 23), ("update_minute", 59)):
        if type(plan[field]) is not int or not 0 <= plan[field] <= high:
            raise SetupError("更新计划时间无效。")
    return plan


def make_plan(args, state, installer):
    saved = read_private(state / "installer.json", missing=True)
    if saved is not None:
        value = json_object(saved)
        if value.get("role") != "local-server" or value.get("identity") != str(state):
            raise SetupError("此目录不属于本地虚拟机网关安装，未接管。")
        plan = validate_plan(value.get("plan"), state)
        fields = ("user", "domain", "cloudflare", "zone_id", "model", "daily_tokens", "monthly_cost",
                  "max_concurrency", "rpm", "proxy_group", "route_release_sha", "updates", "update_hour", "update_minute")
        for field in fields:
            supplied = getattr(args, field, None)
            if supplied is not None and field == "domain":
                supplied = cloudflare.normalize_hostname(supplied)
            if supplied is not None and field == "monthly_cost":
                supplied = multiuser.cost_value(supplied)
            if supplied is not None and str(supplied) != str(plan[field]):
                raise SetupError("输入与原本地网关计划不同。请继续同一任务；已运行的用户、域名和维护策略请在管理界面修改。")
        if args.skip_network and plan["network"]:
            raise SetupError("原安装记录包含规则准备；续跑不静默更换计划。")
        if args.allow_stale_rules and not plan["allow_stale_rules"]:
            raise SetupError("原安装未选择允许旧规则；续跑不改变已保存的规则策略。")
        if args.cage_bin and str(cage._binary(cage._absolute(args.cage_bin, explicit=True))) != plan["requested_binary"]:
            raise SetupError("虚拟机组件路径与原安装记录不一致。")
        return plan
    profile = state / "cage/config.json"
    if profile.parent.exists() and any(profile.parent.iterdir()):
        raise SetupError("专用虚拟机目录已有内容，但缺少安装记录；请先恢复原记录，未创建另一套环境。")
    identity = secrets.token_hex(16)
    plan = {"schema": 1, "installation_id": identity,
            "user": args.user or installer.ask("首个用户名称", "alice", no_prompt=args.no_prompt),
            "domain": cloudflare.normalize_hostname(args.domain or installer.ask("API 子域名，例如 api.example.com", no_prompt=args.no_prompt)),
            "cloudflare": args.cloudflare or ("token" if args.tunnel_token_file else "api"),
            "zone_id": args.zone_id, "model": args.model,
            "daily_tokens": args.daily_tokens if args.daily_tokens is not None else 200000,
            "monthly_cost": multiuser.cost_value(args.monthly_cost if args.monthly_cost is not None else "20.00"),
            "max_concurrency": args.max_concurrency if args.max_concurrency is not None else 2,
            "rpm": args.rpm if args.rpm is not None else 30,
            "config": str(profile), "new_profile": True, "vault_username": "rm_" + identity[:24],
            "requested_binary": str(cage._binary(cage._absolute(args.cage_bin, explicit=True))) if args.cage_bin else None,
            "network": not args.skip_network, "proxy_group": args.proxy_group or "PROXY",
            "allow_stale_rules": args.allow_stale_rules,
            "route_release_sha": args.route_release_sha, "updates": args.updates or "auto",
            "update_hour": args.update_hour if args.update_hour is not None else 3,
            "update_minute": args.update_minute if args.update_minute is not None else 30}
    return validate_plan(plan, state)


def server_arguments(plan, args):
    values = ["--tunnel-protocol", "http2", "--local-port", "18443"]
    for field in ("domain", "user", "cloudflare", "daily_tokens", "monthly_cost", "max_concurrency",
                  "rpm", "updates", "update_hour", "update_minute", "proxy_group", "zone_id", "model", "route_release_sha"):
        if plan[field] is not None:
            values.extend(["--" + field.replace("_", "-"), str(plan[field])])
    if not plan["network"]:
        values.append("--skip-network")
    if plan["allow_stale_rules"]:
        values.append("--allow-stale-rules")
    return values


def credentials(args, plan, installer, *, only_supplied=False):
    result = {}
    try:
        if not only_supplied or args.anthropic_api_key_file:
            upstream = installer.credential(args.anthropic_api_key_file, "该用户获授权的 Anthropic Console API Key", no_prompt=args.no_prompt)
            if not re.fullmatch(r"sk-ant-api[A-Za-z0-9_-]{20,230}", upstream):
                raise SetupError("网关部署需要获授权的 Anthropic Console API Key；此入口不使用订阅 OAuth Token。")
            result["anthropic_api"] = upstream
        if plan["cloudflare"] == "api":
            if not only_supplied or args.cloudflare_api_token_file:
                result["cloudflare_api"] = installer.credential(args.cloudflare_api_token_file, "Cloudflare API Token", no_prompt=args.no_prompt)
        elif not only_supplied or args.tunnel_token_file:
            result["tunnel_token"] = installer.credential(args.tunnel_token_file, "现有 Cloudflare Tunnel Token", no_prompt=args.no_prompt)
    except BaseException:
        result.clear()
        raise
    return result


def binding_for(journal):
    binary = journal.data.get("cage_binary")
    if not isinstance(binary, str) or not Path(binary).is_absolute():
        raise ActionRequired("工作台组件尚未完成安装；请先继续本地网关安装。")
    return {"config": journal.plan["config"], "cage_bin": str(cage._binary(Path(binary))),
            "binding_id": journal.plan["installation_id"]}


def export_connection(document, journal):
    if (not isinstance(document, dict) or set(document) != {"schema", "kind", "name", "url", "model", "key"}
            or type(document.get("schema")) is not int or document["schema"] != 1
            or document["kind"] != "claude-gateway-connection"
            or document["name"] != journal.plan["user"]
            or document["url"] != "https://" + journal.plan["domain"]):
        raise SetupError("客机返回的连接文件与本次网关身份不一致。")
    configure_client.validate_key(document["key"])
    configure_client.validate_model(document["model"])
    target = journal.directory / "clients" / (journal.plan["user"] + ".connection.json")
    write_json(target, document)
    return str(target)


def install_entry(journal, toolkit):
    target = journal.directory / "Red-Magic-Local.command"
    raw = ("#!/usr/bin/env bash\n# Red Magic local gateway entry\nset -euo pipefail\numask 077\n"
           "unset BASH_ENV ENV CDPATH\nexec " + shlex.quote(sys.executable) + " -E -s "
           + shlex.quote(str(Path(toolkit) / "oneclick.py")) + " local-server --simple --state-dir "
           + shlex.quote(str(journal.directory)) + ' "$@"\n').encode()
    previous = read_private(target, missing=True, maximum=16384)
    if (previous is not None and previous != raw
            and hashlib.sha256(previous).hexdigest() != journal.data.get("entry_sha256")):
        raise SetupError("本地网关管理入口已被修改，未覆盖。")
    write_private(target, raw)
    target.chmod(0o700)
    journal.data["entry_sha256"] = hashlib.sha256(raw).hexdigest()
    journal.save()
    return str(target)


def show_summary(result):
    print("\nRed Magic 本地虚拟机网关：安装与接入检查完成。")
    print("网关地址：" + result["endpoint"])
    print("首个用户：" + result["user"] + "；模型：" + result["model"])
    print("私有连接文件：" + result["connection_file"])
    command = "bash " + shlex.quote(result["management_entry"])
    print("查看状态：" + command + " --action status")
    print("浏览器管理：" + command + " --action web --open-browser")
    print("将连接文件在 Red Magic 本机开发环境或其他用户设备上导入，即可继续配置。")
    print("请保持这台电脑、专用虚拟机和工作台安全后台运行；休眠或暂停工作台网络会影响访问。")
    print("没有自动运行收费模型请求；网关检查不等于已完成模型生成测试。")


def _beginner(args):
    return not args.no_prompt and sys.stdin.isatty()


def _pause_setup():
    raise InputCancelled("已保留本次安装的配置和进度。重新运行同一安装命令即可继续。")


def _choice(installer, prompt, default):
    try:
        value = installer.ask(prompt, default, no_prompt=False)
    except (EOFError, KeyboardInterrupt):
        _pause_setup()
    value = str(value).strip().lower()
    if value in {"0", "q", "quit", "exit", "退出"}:
        _pause_setup()
    return value


def _replace_proxy(args, journal, installer):
    """Replace only the explicitly selected node input, never the VM identity."""
    updated = copy.copy(args)
    directory = (journal.directory / "setup/secrets"
                 if read_private(journal.directory / "setup/draft.json", missing=True) is not None
                 else journal.directory / "secrets")
    pending = directory / ".import-proxy-nodes.yaml"
    try:
        if read_private(pending, missing=True, maximum=8 * 1024 * 1024) is not None:
            pending.unlink()
        selected = setup_inputs.collect_proxy(pending,
            ask=lambda prompt, default=None, **_: installer.ask(prompt, default, no_prompt=False))
        raw = read_private(selected, maximum=8 * 1024 * 1024)
        target = directory / "proxy-nodes.yaml"
        write_private(target, raw)
        updated.proxy_file = target
    except (EOFError, KeyboardInterrupt):
        _pause_setup()
    finally:
        if path(pending).exists():
            read_private(pending, maximum=8 * 1024 * 1024)
            pending.unlink()
    updated.node_name = None
    journal.data.pop("selected_node_id", None)
    journal.data["proxy_revision"] = secrets.token_hex(8)
    journal.data["proxy_change_pending"] = True
    journal.save()
    return updated


def _prepare_workspace(args, journal, application, installer):
    """Keep first-use network corrections in the same installation task."""
    while True:
        try:
            account, proxy, _vault = installer.client_inputs(args, journal)
            journal.stage("Cage 工作台准备与出口检查", lambda: installer.prepare_client_profile(
                journal, application, account, proxy, args))
            if journal.data.get("proxy_change_pending") is True:
                journal.data["proxy_change_pending"] = False
                journal.save()
            return args
        except InputCancelled:
            raise
        except SetupError as error:
            if not _beginner(args):
                raise
            print("工作台尚未准备好：" + installer._simple_text(str(error)))
            while True:
                print("1. 处理上面提示后重试；2. 重新导入代理节点配置；0. 保存并退出")
                choice = _choice(installer, "选择", "1")
                if choice == "1":
                    break
                if choice == "2":
                    args = _replace_proxy(args, journal, installer)
                    break
                print("请输入 1、2 或 0。")


def _repair_step(report):
    failed = [item for item in report["checks"] if item["status"] != "passed"]
    if not failed:
        raise SetupError("配置检查没有提供可处理的失败项目。")
    check = failed[0]
    if check["field"] == "domain" and check["code"] in {
            "permission_denied", "authentication_rejected", "api_rejected"}:
        return 2
    return {"domain": 1, "cloudflare": 2, "anthropic": 3}[check["field"]]


def _resume_credentials(args, journal, installer):
    """Offer credential repair while preserving an existing guest job's plan."""
    print("原网关任务需要处理配置后继续；域名和接入方式沿用原安装计划。")
    while True:
        print("1. 继续原安装；2. 更换 Cloudflare 凭据；3. 更换 Anthropic API Key；0. 保存并退出")
        choice = _choice(installer, "选择", "1")
        if choice == "1":
            return args
        if choice in {"2", "3"}:
            args = setup_wizard.repair_credentials(args, journal.directory, installer, step=int(choice))
            print("凭据已更新，将在继续原任务时检查实际结果。")
        else:
            print("请输入 1、2、3 或 0。")


def _check_first_inputs(args, journal, binding, application, installer, private):
    """Read-only provider checks before the first guest job or DNS mutation.

    Only a freshly queried absent task permits domain/mode changes. Existing
    prepared/running/failed tasks keep their immutable deployment arguments.
    """
    while True:
        request = {"domain": journal.plan["domain"], "cloudflare": journal.plan["cloudflare"],
                   "zone_id": journal.plan["zone_id"], **private}
        try:
            report = setup_checks.check_credentials(binding, request)
        finally:
            request.clear()
        journal.data["setup_validation"] = report
        journal.save()
        print("\nRed Magic · 四项配置检查结果")
        for item in report["checks"]:
            print("  " + setup_checks.describe_check(item))
        if report["status"] == "ready":
            print("这些检查未验证账户余额或真实模型生成，也不证明 Cloudflare 写权限。")
            print("接下来创建网关，并检查实际 Tunnel、DNS 和 HTTPS 接入。")
            return args
        while True:
            print("1. 重填出错项；2. 使用原配置重试；3. 重选代理配置；0. 保存并退出")
            choice = _choice(installer, "选择", "2" if report["status"] == "retryable" else "1")
            if choice in {"1", "2", "3"}:
                break
            print("请输入 1、2、3 或 0。")
        current = cage_gateway.status(binding, journal.plan["installation_id"])
        if current.get("status") != "absent":
            raise ActionRequired("虚拟机中已出现原安装任务，请重新运行安装器核对进度；本次没有修改部署计划。")
        if choice == "1":
            args = setup_wizard.repair(args, journal.directory, installer,
                                      step=_repair_step(report), allow_existing_empty=True)
            # User interaction can take time: prove absence again before the
            # only permitted change to the unsubmitted deployment plan.
            current = cage_gateway.status(binding, journal.plan["installation_id"])
            if current.get("status") != "absent":
                raise ActionRequired("原安装任务的状态已变化，未修改部署计划。重新运行同一命令核对进度。")
            plan = dict(journal.plan)
            for field in ("domain", "cloudflare"):
                supplied = getattr(args, field, None)
                if supplied is not None:
                    plan[field] = supplied
            validate_plan(plan, journal.directory)
            journal.data["plan"] = plan
            journal.save()
            private.clear()
            replacement = credentials(args, plan, installer)
            try:
                private.update(replacement)
            finally:
                replacement.clear()
        elif choice == "3":
            args = _replace_proxy(args, journal, installer)
            args = _prepare_workspace(args, journal, application, installer)


def run(args, installer):
    if platform.system() not in {"Linux", "Darwin"} or os.geteuid() == 0:
        raise SetupError("本地虚拟机网关由 Linux/macOS 普通用户运行，请去掉 sudo。")
    cage_setup.platform_key()
    if type(args.wait_seconds) is not int or not 0 <= args.wait_seconds <= 86400:
        raise SetupError("等待时长需为 0–86400 秒。")
    if args.open_browser and args.action != "web":
        raise SetupError("--open-browser 请与 --action web 一起使用。")
    state = path(args.state_dir or DEFAULT_STATE)
    if args.action in {"status", "web"}:
        raw = read_private(state / "installer.json", missing=True)
        if raw is None:
            raise ActionRequired("还没有本地虚拟机网关安装记录；先运行 --local-server。")
        saved = json_object(raw)
        plan = validate_plan(saved.get("plan"), state)
        journal = Journal(state, "local-server", str(state), plan)
        binding = binding_for(journal)
        current = cage_gateway.status(binding, plan["installation_id"])
        if args.action == "web":
            if current["status"] != "complete":
                raise ActionRequired("虚拟机内的网关安装尚未完成，请先继续安装。")
            from provisioning import cage_gateway_web
            return cage_gateway_web.run(binding, plan["installation_id"], open_browser=args.open_browser)
        print("Red Magic 本地虚拟机网关状态（当前检查）")
        print(json.dumps(current, ensure_ascii=False, indent=2))
        if current["status"] == "complete":
            checked = cage_gateway.check(binding, plan["installation_id"])
            print(json.dumps(checked, ensure_ascii=False, indent=2))
            return 0
        print("安装尚未完成；重新运行原安装命令会查询或继续同一任务。")
        return 10
    with lock(state):
        beginner = _beginner(args)
        saved_raw = read_private(state / "installer.json", missing=True)
        if saved_raw is None:
            if beginner:
                args = setup_wizard.prepare(args, state, installer)
                if not args.user:
                    args.user = "alice"
        else:
            # Validate the authoritative plan before using draft credentials.
            # A cancelled edit may leave a different mode in a saved draft.
            saved_plan = make_plan(args, state, installer)
            args = copy.copy(args)
            args.cloudflare = saved_plan["cloudflare"]
            saved_state = json_object(saved_raw)
            if (saved_state.get("client_was_completed") is not True
                    or saved_state.get("proxy_change_pending") is True) and not args.proxy_file:
                args = setup_wizard.restore(args, state, fields={"proxy_file"})
                if not args.proxy_file and saved_state.get("proxy_change_pending") is True:
                    # Older installations store their explicit replacement at
                    # the existing private input path instead of a new draft.
                    args.proxy_file = state / "secrets/proxy-nodes.yaml"
        plan = make_plan(args, state, installer)
        journal = Journal(state, "local-server", str(state), plan)
        print("将在本机专用虚拟机内部署 Red Magic 多人网关。")
        print("入口：https://" + plan["domain"] + "；首个用户：" + plan["user"])
        print("此虚拟机保存网关管理员凭据，请把日常项目放在另一个开发环境中。")
        print("无需已有连接文件；安装完成并验证后将自动导出。")
        # A newer host wizard must not replace the immutable source identity
        # of an existing guest job. Preserve the previous host release before
        # writing the new maintenance entry, including journals from 4.6.0.
        if "deployment_toolkit_directory" not in journal.data and journal.data.get("toolkit_directory"):
            journal.data["deployment_toolkit_directory"] = journal.data["toolkit_directory"]
            journal.save()
        toolkit = journal.stage("保存可维护的完整安装程序", lambda: installer.persist_source("client"))
        journal.data["toolkit_directory"] = toolkit
        journal.save()
        entry = install_entry(journal, toolkit)
        application = journal.stage("Cage 官方应用与能力检查", lambda: installer.require_cage_result(
            cage_setup.ensure_application(state / "application", binary=plan["requested_binary"],
                                          install_missing=True, progress=installer._show_progress), "application_ready"))
        journal.data["cage_binary"] = application["binary"]
        journal.save()
        args = _prepare_workspace(args, journal, application, installer)
        journal.data["client_was_completed"] = True
        journal.save()
        binding = binding_for(journal)
        journal.stage("虚拟机内网关部署条件检查", lambda: cage_gateway.preflight(binding))
        current = cage_gateway.status(binding, plan["installation_id"])
        arguments = server_arguments(plan, args)
        if current["status"] != "absent" and (current.get("installation_id") != plan["installation_id"]
                or current.get("server_args") != cage_gateway._arguments(arguments)):
            raise SetupError("虚拟机内的网关任务与本机安装计划不一致，未重启或接管。")
        if current["status"] == "absent":
            journal.data["deployment_toolkit_directory"] = toolkit
            journal.save()
        deployment_toolkit = journal.data.get("deployment_toolkit_directory")
        if not isinstance(deployment_toolkit, str) or not Path(deployment_toolkit).is_absolute():
            raise ActionRequired("缺少原客机任务的程序位置；请恢复原安装记录与对应程序，未替换客机源码。")
        deployment_source = path(deployment_toolkit)
        if beginner and current["status"] in {"failed", "action_required"}:
            args = _resume_credentials(args, journal, installer)
        if current["status"] in {"absent", "prepared", "failed", "action_required"} and current.get("credentials_ready") is not True:
            fields = {"anthropic_api_key_file", "cloudflare_api_token_file"
                      if plan["cloudflare"] == "api" else "tunnel_token_file"}
            args = setup_wizard.restore(args, state, fields=fields)
        private = (credentials(args, plan, installer, only_supplied=current.get("credentials_ready") is True)
                   if current["status"] in {"absent", "prepared", "failed", "action_required"} else {})
        try:
            if beginner and current["status"] == "absent":
                args = journal.stage("四项配置授权预检", lambda: _check_first_inputs(
                    args, journal, binding, application, installer, private))
                plan = journal.plan
                arguments = server_arguments(plan, args)
                if cage_gateway.status(binding, plan["installation_id"])["status"] != "absent":
                    raise ActionRequired("原任务状态已变化，请重新运行同一安装命令确认；没有启动另一份安装。")
            journal.stage("虚拟机内网关安装", lambda: cage_gateway.deploy(binding,
                source=deployment_source, installation_id=plan["installation_id"], server_args=arguments,
                credentials=private, wait_seconds=args.wait_seconds, progress=installer._show_progress))
        finally:
            private.clear()
        journal.stage("虚拟机内网关实时检查", lambda: cage_gateway.check(binding, plan["installation_id"]))
        def read_and_export():
            document = cage_gateway.read_connection(binding, plan["installation_id"])
            # Validate identity before making an authenticated request from host.
            return document, export_connection(document, journal)
        connection, exported = journal.stage("导出并核验私有连接文件", read_and_export)
        try:
            model = journal.stage("本机到域名的实际接入检查", lambda: installer.choose_model(connection, no_prompt=True))
        except BaseException:
            journal.data["connection_exported_pending_host_check"] = exported
            journal.save()
            raise
        result = {"hosting": "local_cage_guest", "user": plan["user"], "endpoint": connection["url"], "model": model,
                  "connection_file": exported, "management_entry": entry, "cage_config": plan["config"],
                  "guest_gateway_root": cage_gateway.GATEWAY_ROOT, "tunnel_protocol": "http2", "local_port": 18443,
                  "inference_tested": False, "toolkit_directory": toolkit,
                  "deployment_toolkit_directory": str(deployment_source),
                  "updates_location": "dedicated_guest", "cage_runtime_updates": "manual"}
        connection.clear()
        journal.data.pop("connection_exported_pending_host_check", None)
        journal.complete(result)
        show_summary(result)
        return 0
