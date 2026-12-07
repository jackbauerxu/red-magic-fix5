"""Optional per-customer managed desktop/workspace entry for Red Magic."""
from __future__ import annotations

import os
import hmac
import json
from pathlib import Path
import platform
import shlex
import sys
import tempfile

from provisioning.common import ActionRequired, SetupError, json_object, path, private_dir, read_private, write_private
from provisioning import managed_operations


DEFAULT_STATE = "~/.config/red-magic/managed-desk"


def add_parser(sub):
    parser = sub.add_parser("desk", help="可选：固定客户的受管桌面工作区，先记录再执行")
    parser.add_argument("--action", choices=("use", "prepare", "build", "start", "refresh", "status", "manage", "isolation-check", "sandbox-configure", "sandbox-status", "sandbox-probe", "sandbox-resource-plan", "sandbox-vm-configure", "sandbox-vm-status", "sandbox-vm-probe", "interface-upgrade", "upgrade-status", "doctor", "upgrade-history", "upgrade-archive", "history-backup", "history-preview", "history-restore", "outbox-status", "outbox-backup", "outbox-preview", "outbox-restore", "outbox-verify", "transcript-status") + managed_operations.ACTIONS, default="use")
    parser.add_argument("--state-dir", default=DEFAULT_STATE)
    parser.add_argument("--connection", help="管理员给这个独立环境的 .ingest.json 私有文件")
    parser.add_argument("--api-key-file", help="当前客户获授权的 API Key 私有文件；省略时隐藏输入")
    parser.add_argument("--source-archive", help="可选的已下载固定提交源码；仍核对内置 SHA256")
    parser.add_argument("--resource-policy-file", help="sandbox-configure 使用的私有资源限额 JSON 文件")
    parser.add_argument("--vm-policy-file", help="sandbox-vm-configure 使用的私有 MicroVM 工件及资源策略 JSON 文件")
    parser.add_argument("--port", type=int, help="本机工作区端口，首次默认 17877")
    parser.add_argument("--public-origin", help="可选：此客户工作区已配置的 HTTPS 域名")
    parser.add_argument("--claude-path", help="已有官方开发引擎的绝对路径；省略使用服务端组件默认值")
    parser.add_argument("--offline", action="store_true", help="doctor 仅检查本地文件和状态，不发起网络探测")
    parser.add_argument("--json", dest="json_output", action="store_true", help="doctor、升级历史列表、outbox-status 或 transcript-status 输出结构化结果")
    parser.add_argument("--transaction", help="明确选择需要归档的旧源码升级记录编号")
    parser.add_argument("--confirm", action="store_true", help="明确确认所选升级记录归档、会话历史恢复或回执只读恢复")
    parser.add_argument("--backup-file", help="会话历史／回执备份输出文件，或预览、恢复、复核的原加密备份")
    parser.add_argument("--passphrase-file", help="当前用户持有的 0600 备份口令文件，不在参数中填写口令")
    parser.add_argument("--no-prompt", action="store_true")
    return parser


def _file(value):
    if not isinstance(value, str) or not value.strip():
        raise SetupError("请选择管理员提供的私有连接文件。")
    value = value.strip()
    if value.startswith(("'", '"')):
        try:
            parts = shlex.split(value)
        except ValueError:
            raise SetupError("文件路径引号不完整。") from None
        if len(parts) != 1:
            raise SetupError("一次只选择一个文件。")
        value = parts[0]
    return path(value)


def run(args, installer):
    from integrations import cc_desk
    from provisioning import desk_maintenance_ui
    desk_maintenance_ui.validate_options(args)
    if getattr(args, "resource_policy_file", None) is not None and args.action != "sandbox-configure":
        raise SetupError("资源限额文件仅用于 sandbox-configure。")
    if getattr(args, "vm_policy_file", None) is not None and args.action != "sandbox-vm-configure":
        raise SetupError("MicroVM 策略文件仅用于 sandbox-vm-configure。")
    if platform.system() not in {"Linux", "Darwin"}:
        raise ActionRequired("受管桌面服务需要 Linux 或 macOS 普通用户环境。")
    if args.action == "isolation-check":
        from provisioning import desk_isolation
        result = desk_isolation.check_instance(path(args.state_dir) / "instance")
        print(json.dumps(result, ensure_ascii=False, indent=2))
        print("此检查核对系统用户与客户的固定绑定；它不会创建虚拟机、容器或强制代码沙箱。")
        if result.get("status") != "bound":
            raise ActionRequired("客户隔离绑定尚未通过；请按检查结果处理，已保留原配置。")
        return 0
    if os.geteuid() == 0:
        raise ActionRequired("请用该客户专属的普通系统用户运行桌面环境，不要以 root 运行代码任务。")
    state = path(args.state_dir)
    instance = state / "instance"
    if args.action in {"sandbox-configure", "sandbox-status", "sandbox-probe", "sandbox-resource-plan", "sandbox-vm-configure", "sandbox-vm-status", "sandbox-vm-probe"}:
        if any(getattr(args, name, None) not in {None, False} for name in
               ("connection", "api_key_file", "source_archive", "port", "public_origin", "claude_path", "offline", "transaction", "confirm", "backup_file", "passphrase_file")):
            raise SetupError("执行隔离操作只使用原安装，不接受配置或恢复参数。")
        from provisioning import tenant_boundary, tenant_vm
        callback = {"sandbox-configure": tenant_boundary.configure, "sandbox-status": tenant_boundary.status,
                    "sandbox-probe": tenant_boundary.probe, "sandbox-resource-plan": tenant_boundary.resource_requirements,
                    "sandbox-vm-status": tenant_boundary.vm_target_status,
                    "sandbox-vm-configure": tenant_vm.configure, "sandbox-vm-probe": tenant_vm.probe}[args.action]
        options = {}
        if args.action == "sandbox-configure" and getattr(args, "resource_policy_file", None) is not None:
            options["resources"] = json_object(read_private(_file(args.resource_policy_file), maximum=16 * 1024))
        if args.action == "sandbox-vm-configure":
            options["config"] = json_object(read_private(_file(getattr(args, "vm_policy_file", None)), maximum=16 * 1024))
        result = callback(instance, **options)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        if args.action in {"sandbox-configure", "sandbox-probe", "sandbox-vm-configure", "sandbox-vm-probe"} and result.get("status") not in {"ready", "configured", "passed"}:
            raise ActionRequired("执行隔离尚未在当前机器核验通过，严格模式不会回退到宿主执行。")
        return 0
    if args.action == "manage":
        return managed_operations.menu(args, installer, "desk")
    if args.action in desk_maintenance_ui.ACTIONS:
        return desk_maintenance_ui.run(args, installer)
    if args.action in {"interface-upgrade", "upgrade-status"}:
        if any(getattr(args, key, None) is not None for key in ("connection", "api_key_file", "port", "public_origin", "claude_path")):
            raise SetupError("界面升级沿用现有客户和凭据；请勿同时提供开户、端口或凭据修改参数。")
        if args.action == "upgrade-status" and args.source_archive is not None:
            raise SetupError("查看升级状态不使用源码归档；需要应用时请选择 interface-upgrade。")
        from provisioning import desk_source_upgrade
        result = (desk_source_upgrade.check(state) if args.action == "upgrade-status" else
                  desk_source_upgrade.upgrade(state, source_archive=_file(args.source_archive) if args.source_archive else None,
                                              no_prompt=args.no_prompt))
        print(json.dumps(result, ensure_ascii=False, indent=2))
        if args.action == "interface-upgrade":
            if result.get("status") == "rolled_back":
                raise ActionRequired("候选界面未完成切换，已恢复原源码；请检查升级记录后再处理。")
            if result.get("status") not in {"upgraded", "already_current", "recovered"}:
                raise ActionRequired("工作区界面升级尚未确认完成，已保留记录供核查。")
            print("界面升级检查已完成；客户凭据、项目和历史继续保留，没有自动启动或重发任务。")
            print("确认后用 service-install 重新登记并启动服务，再打开工作区页面。")
        return 0
    if args.action in {"use", "build", "start", "service-install"}:
        if args.action in {"use", "start", "service-install"}:
            from provisioning import managed_runtime_updates
            managed_runtime_updates.before_start(state, "desk", startup_mode=getattr(args, "startup_updates", "auto"))
        from provisioning import runtime_repair
        runtime_repair.assert_start_allowed(state, "desk")
        from provisioning import desk_source_upgrade
        desk_source_upgrade.assert_start_allowed(state)
        from provisioning import desk_engine_upgrade
        desk_engine_upgrade.assert_start_allowed(state)
    if args.public_origin:
        from provisioning.audit_cli import normalize_origin
        args.public_origin = normalize_origin(args.public_origin)
    if args.action in managed_operations.READ_OR_CONTROL:
        if any(getattr(args, key, None) is not None for key in ("connection", "api_key_file", "port", "public_origin", "claude_path", "source_archive")):
            if not (instance / "instance.json").exists():
                raise ActionRequired("工作区尚未准备；管理操作不能代替首次配置。")
            _check_existing_arguments(instance, args)
        return managed_operations.execute(args.action, state, installer, "desk", **(
            {"no_prompt": args.no_prompt} if args.action in managed_operations.RUNTIME_ACTIONS else {}))
    if args.action == "status":
        from provisioning import managed_services, managed_maintenance
        result = cc_desk.status(instance) if (instance / "instance.json").exists() else {"product": "Red Magic", "status": "not_prepared"}
        result["background_service"] = managed_services.status(state, "desk")
        result["repository_checks"] = managed_maintenance.status(state, "desk")
        from provisioning import desk_isolation
        result["customer_account_binding"] = desk_isolation.check_instance(instance)
        from provisioning import desk_source_upgrade
        result["interface_upgrade"] = desk_source_upgrade.check(state)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return 0
    if args.action == "refresh":
        connection = _file(args.connection or installer.ask("拖入更新后的 .ingest.json 文件", no_prompt=args.no_prompt))
        result = cc_desk.refresh_credentials(instance, connection_file=connection,
            api_key_file=_file(args.api_key_file) if args.api_key_file else None)
        print("运行环境凭据已更新；请重新启动此工作区服务。")
        return 0
    if (instance / "instance.json").exists():
        _check_existing_arguments(instance, args)
    if args.action in {"use", "prepare"}:
        if not (instance / "instance.json").exists():
            connection = _file(args.connection or installer.ask("拖入该客户运行环境的 .ingest.json 文件", no_prompt=args.no_prompt))
            from provisioning import desk_isolation
            incoming = cc_desk._connection(json_object(read_private(connection)))
            desk_isolation.assert_available(incoming["customer_id"], audit_url=incoming["audit_url"])
            print("此环境只能服务一个客户。客户需先在记录中心确认同意；原始终端与订阅登录通道在此模式关闭。")
            print("将使用该客户获授权的 API 计费凭据，不使用个人订阅登录池。")
            state = private_dir(state)
            from provisioning import claude_setup
            if args.claude_path is None:
                from provisioning import user_dependencies
                user_dependencies.ensure_tool("gpg", no_prompt=args.no_prompt)
            engine = claude_setup.ensure_application(state / "claude-engine", binary=args.claude_path,
                install_missing=True, version="2.1.321", progress=installer._show_progress)
            if engine.get("status") != "application_ready":
                raise ActionRequired("官方开发引擎尚未准备完成，请检查网络或 GnuPG 后重试。")
            # Hidden input is held only in memory and an owner-only temporary
            # file; the adapter creates its persistent private credential copy.
            secret = installer.credential(args.api_key_file, "该客户获授权的 Anthropic API Key", no_prompt=args.no_prompt)
            with tempfile.TemporaryDirectory(prefix=".desk-input-", dir=state) as folder:
                temporary = Path(folder) / "api.key"
                write_private(temporary, secret + "\n")
                result = cc_desk.prepare(instance, connection_file=connection, api_key_file=temporary,
                    source_archive=path(args.source_archive) if args.source_archive else None,
                    port=args.port if args.port is not None else 17877,
                    claude_path=engine["binary"], public_url=args.public_origin)
            print("受管桌面源码、固定客户和私有配置已准备好。")
            print("客户桌面连接文件：" + result["client_file"])
        if args.action == "prepare":
            _launcher(state, installer)
            return 0
    if not (instance / "instance.json").exists():
        raise ActionRequired("请先准备该客户的受管工作区；没有自动创建空运行环境。")
    if args.action == "service-install" and not cc_desk.status(instance).get("build_complete"):
        raise ActionRequired("请先完成工作区构建，再启用后台服务。可重新运行默认使用入口继续。")
    from provisioning import desk_runtime
    runtime = desk_runtime.ensure_runtime(state / "runtime", installation_dir=state)
    if args.action in {"use", "build"}:
        existing = cc_desk.status(instance)
        result = existing if existing.get("build_complete") else cc_desk.build(instance, node=runtime["node"], npm=runtime["npm"], installation_dir=state)
        print("Red Magic 受管桌面界面已构建。")
        print("工作区地址：" + result["workspace_url"])
        print("客户桌面连接文件：" + result["client_file"])
        _launcher(state, installer)
        if args.action == "build":
            return 0
    if args.action in {"use", "service-install"}:
        return managed_operations.execute("service-install", state, installer, "desk")
    if args.action == "start":
        print("启动 Red Magic 受管桌面服务；保持终端运行，按 Ctrl+C 停止。")
        return cc_desk.start(instance, node=runtime["node"], installation_dir=state)
    return 0


def _check_existing_arguments(instance, args):
    from integrations import cc_desk
    _, record = cc_desk._read(instance)
    if args.connection:
        incoming = cc_desk._connection(json_object(read_private(_file(args.connection))))
        current = cc_desk._connection(json_object(read_private(instance / "secrets/audit.json")))
        if incoming["customer_id"] != current["customer_id"] or incoming["binding_id"] != current["binding_id"]:
            raise SetupError("这处工作区已绑定其他客户或环境，未启动。请为新客户使用独立系统用户及新的 --state-dir。")
        if incoming != current:
            raise ActionRequired("运行环境凭据或记录地址已变化，请先使用 --action refresh 明确更新，再启动。")
    if args.api_key_file:
        supplied = read_private(_file(args.api_key_file), maximum=16384).strip()
        saved = read_private(instance / "secrets/anthropic.key", maximum=16384).strip()
        if not hmac.compare_digest(supplied, saved):
            raise ActionRequired("上游 API 凭据已变化，请先使用 --action refresh 明确更新，未启动旧凭据。")
    if ((args.port is not None and args.port != record["port"])
            or (args.public_origin is not None and args.public_origin != "https://" + record["public_host"])
            or (args.claude_path is not None and str(_file(args.claude_path)) != record["claude_path"])):
        raise SetupError("工作区启动参数与原配置不同，未自动忽略或覆盖；请核对原目录和配置。")
    if args.source_archive:
        cc_desk._archive(path(args.source_archive))


def _launcher(state, installer):
    toolkit = installer.persist_source("client")
    target = path(state) / "Red-Magic-Desk.command"
    command = [sys.executable, "-E", "-s", str(Path(toolkit) / "oneclick.py"),
               "desk", "--action", "use", "--state-dir", str(state)]
    write_private(target, "#!/bin/sh\n# Red Magic managed workspace\nset -eu\numask 077\nexec " + shlex.join(command) + "\n")
    target.chmod(0o700)
    print("以后直接启动：" + str(target))

