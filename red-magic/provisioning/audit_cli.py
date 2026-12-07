"""Beginner entry for the optional, consent-based message audit service."""
from __future__ import annotations

import json
import getpass
import os
from pathlib import Path
import platform
import re
import shlex
import subprocess
import sys
import uuid
import warnings

from provisioning.common import ActionRequired, SetupError, json_object, lock, path, private_dir, read_private, write_json, write_private
from provisioning import audit_runtime
from provisioning import managed_operations


DEFAULT_STATE = "~/.config/red-magic/message-audit"
CUSTOMER_RE = re.compile(r"[a-z][a-z0-9_-]{0,31}\Z")
FORMAT = "red-magic-audit-installation-v1"


def add_parser(sub):
    parser = sub.add_parser("audit", help="可选：客户消息记录、明确同意与异常告警中心")
    parser.add_argument("--action", default="menu", choices=("menu", "setup", "add-customer", "rotate", "revoke", "enable", "status", "serve", "purge", "recover", "backup", "restore", "manage", "notifications", "notification-configure", "notification-disable", "notification-status", "semantic-review", "semantic-review-configure", "semantic-review-disable", "semantic-review-status") + managed_operations.ACTIONS)
    parser.add_argument("--state-dir", default=DEFAULT_STATE)
    parser.add_argument("--customer", help="客户标识，例如 alice")
    parser.add_argument("--display-name", help="客户显示名称")
    parser.add_argument("--binding-id", help="固定独立运行环境标识；省略时自动生成")
    parser.add_argument("--public-origin", help="可选：已配置 TLS 反向代理的 HTTPS 域名；不自动配置域名")
    parser.add_argument("--port", type=int, help="本机监听端口，默认 17645")
    parser.add_argument("--retention-days", type=int, default=14)
    parser.add_argument("--rpm", type=int, default=30)
    parser.add_argument("--max-concurrency", type=int, default=2)
    parser.add_argument("--backup-file", help="加密备份文件路径；创建时可省略，恢复时必填")
    parser.add_argument("--restore-dir", help="恢复到新的空目录，不覆盖旧安装")
    parser.add_argument("--passphrase-file", help="当前用户拥有的 0600 备份口令文件，不在参数中填写口令")
    parser.add_argument("--notification-file", help="可选 HTTPS 或 Telegram 异常通知配置的私有 JSON 文件；不在参数中填写密钥或 Bot Token")
    parser.add_argument("--review-file", help="可选语义检查服务配置的私有 JSON 文件；审查 API Key 不放命令行参数")
    parser.add_argument("--no-prompt", action="store_true")
    return parser


def normalize_origin(value):
    if value in (None, ""):
        return None
    from provisioning.audit_service import normalize_public_origin
    return normalize_public_origin(value)


def _config(state):
    value = json_object(read_private(state / "installation.json"))
    if (value.get("schema") != 1 or value.get("kind") != FORMAT
            or value.get("state_dir") != str(state)
            or type(value.get("port")) is not int or not 1024 <= value["port"] <= 65535
            or normalize_origin(value.get("public_origin")) != value.get("public_origin")):
        raise SetupError("消息记录中心安装记录不正确，未自动接管。")
    return value


def _origin(config):
    return config.get("public_origin") or "http://127.0.0.1:" + str(config["port"])


def _admin(store, state):
    saved = json_object(read_private(state / "admin.connection.json"))
    if saved.get("kind") != "red-magic-audit-admin" or not isinstance(saved.get("token"), str):
        raise SetupError("记录中心管理员连接文件不完整。")
    return store.authenticate(saved["token"], roles={"admin"})


def _write_export(state, config, customer_id, credentials):
    folder = private_dir(private_dir(state / "customers") / customer_id)
    customer = {"schema": 1, "kind": "red-magic-audit-customer", "customer_id": customer_id,
                "portal_url": _origin(config), "customer_token": credentials["customer_token"]}
    service = {"schema": 1, "kind": "red-magic-audit-ingest", "customer_id": customer_id,
               "binding_id": credentials["binding_id"], "audit_url": _origin(config),
               "ingest_token": credentials["ingest_token"]}
    # Retain an owner-only recovery receipt until both distinct exports exist.
    # Never print credentials or include them in diagnostics/package files.
    write_json(folder / "pending-export.json", {"customer": customer, "service": service})
    write_json(folder / (customer_id + ".customer.json"), customer)
    write_json(folder / (customer_id + ".ingest.json"), service)
    (folder / "pending-export.json").unlink()
    return {"customer_file": str(folder / (customer_id + ".customer.json")),
            "ingest_file": str(folder / (customer_id + ".ingest.json")),
            "binding_id": credentials["binding_id"]}


def _resume_exports(state):
    folder = state / "customers"
    if not folder.exists():
        return
    for customer in folder.iterdir():
        if not CUSTOMER_RE.fullmatch(customer.name):
            continue
        pending = read_private(customer / "pending-export.json", missing=True)
        if pending is None:
            continue
        value = json_object(pending)
        if set(value) != {"customer", "service"}:
            raise SetupError("客户连接导出记录不完整。")
        write_json(customer / (customer.name + ".customer.json"), value["customer"])
        write_json(customer / (customer.name + ".ingest.json"), value["service"])
        (customer / "pending-export.json").unlink()


def setup(args, installer, *, _cutover_operation=None):
    from provisioning import migration_cutover
    state = private_dir(args.state_dir)
    with lock(state / "setup-lock"), migration_cutover.setup_guard(state, _cutover_operation):
        existing = read_private(state / "installation.json", missing=True)
        if existing:
            config = _config(state)
            if config["status"] == "restored_stopped":
                if args.port is not None:
                    if not 1024 <= args.port <= 65535:
                        raise SetupError("记录中心端口应在 1024–65535。")
                    config["port"] = args.port
                if args.public_origin is not None:
                    config["public_origin"] = normalize_origin(args.public_origin)
            elif ((args.port is not None and args.port != config["port"])
                    or (args.public_origin is not None and normalize_origin(args.public_origin) != config["public_origin"])):
                raise SetupError("入口与原安装记录不同；未自动更换已发给客户的地址。")
        else:
            port = args.port if args.port is not None else 17645
            if not 1024 <= port <= 65535:
                raise SetupError("记录中心端口应在 1024–65535。")
            config = {"schema": 1, "kind": FORMAT, "state_dir": str(state), "port": port,
                      "public_origin": normalize_origin(args.public_origin), "status": "preparing"}
        toolkit = installer.persist_source("client")
        config["toolkit_directory"] = toolkit
        write_json(state / "installation.json", config)
        from provisioning.message_audit import AuditStore
        with AuditStore(state / "data", create=True) as store:
            admin = state / "admin.connection.json"
            if read_private(admin, missing=True) is None:
                token = store.create_admin_token()
                write_json(admin, {"schema": 1, "kind": "red-magic-audit-admin", "portal_url": _origin(config), "token": token})
            _admin(store, state)
            document = json_object(read_private(admin))
            if document.get("portal_url") != _origin(config):
                document["portal_url"] = _origin(config)
                write_json(admin, document)
            store.purge_expired()
        _resume_exports(state)
        config["status"] = "prepared"
        write_json(state / "installation.json", config)
        executable = state / "Red-Magic-Audit.command"
        command = [str(state / "runtime/venv/bin/python"), "-E", "-s", str(Path(toolkit) / "oneclick.py"),
                   "audit", "--state-dir", str(state), "--action",
                   "service-install" if platform.system() in {"Linux", "Darwin"} else "serve"]
        write_private(executable, "#!/bin/sh\n# Red Magic message audit center\nset -eu\numask 077\nexec " + shlex.join(command) + "\n")
        executable.chmod(0o700)
    print("Red Magic 消息记录中心已准备好。")
    print("管理员连接文件：" + str(state / "admin.connection.json"))
    print("启动入口：" + str(executable))
    print("下一步：新增客户，分别发放客户登录文件和对应运行环境的接入文件。")
    print("客户需本人登录并明确同意；未同意时，已接入的桌面环境不会送出模型消息。")
    return 0


def _reexecute(args, state):
    binary = audit_runtime.runtime_python(state)
    if binary is None:
        if args.action not in {"setup", "restore"}:
            if (state / "installation.json").exists():
                raise ActionRequired("原安装仍在，但加密运行环境未就绪。请先 runtime-check；需要修复时停止服务，再选 runtime-repair。原记录保留。")
            raise ActionRequired("请先选择“准备消息记录中心”；这一步不会改变个人开发入口。")
        binary = audit_runtime.ensure_runtime(state, no_prompt=args.no_prompt)
    command = [str(binary), "-E", "-s", str(Path(__file__).resolve().parents[1] / "oneclick.py"),
               "audit", "--action", args.action, "--state-dir", str(state), "--startup-updates", "off"]
    # The outer executable entry already handled startup synchronization. This
    # is a supervised subprocess, so its parent's background refresh continues
    # while serve runs. Re-entry must neither duplicate it nor undo explicit off.
    for key in ("customer", "display_name", "binding_id", "public_origin", "port", "retention_days", "rpm", "max_concurrency", "backup_file", "restore_dir", "passphrase_file", "notification_file", "review_file"):
        value = getattr(args, key, None)
        if value is not None:
            command += ["--" + key.replace("_", "-"), str(value)]
    if args.no_prompt:
        command.append("--no-prompt")
    # Provider keys and audit tokens are read from their private files, not
    # propagated in arguments or emitted on stdout.
    return subprocess.run(command, check=False).returncode


def _passphrase(args, *, confirm=False):
    if args.passphrase_file:
        value = read_private(args.passphrase_file, maximum=8192).decode("utf-8").rstrip("\r\n")
    else:
        if args.no_prompt or not sys.stdin.isatty():
            raise ActionRequired("请在交互终端隐藏输入备份口令，或提供 --passphrase-file 私有文件。")
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            try:
                value = getpass.getpass("备份口令（至少 16 字符，隐藏输入）：")
                if confirm and getpass.getpass("再输入一次备份口令：") != value:
                    raise SetupError("两次备份口令不一致，未创建备份。")
            except (EOFError, getpass.GetPassWarning):
                raise ActionRequired("无法安全读取备份口令，没有降级为明文输入。") from None
    if not 16 <= len(value) <= 1024 or any(ch in value for ch in "\r\n\x00"):
        raise SetupError("备份口令应为 16–1024 字符且不含换行。")
    return value


def menu(args, installer):
    from easy import choose
    if args.no_prompt or not sys.stdin.isatty():
        raise ActionRequired("请在终端打开消息记录菜单；自动化可明确使用 --action setup/status/serve。")
    while True:
        selected = choose("Red Magic · 客户消息记录与告警（可选）", [
            ("1", "准备消息记录中心"), ("2", "新增客户并生成连接文件"),
            ("3", "启动记录中心（系统后台运行）"), ("4", "查看状态"),
            ("5", "轮换客户凭据"), ("6", "撤销客户接入"),
            ("7", "清理到期记录"), ("8", "核查中断后的执行占用"),
            ("9", "创建消息记录加密备份"), ("r", "恢复到新目录"),
            ("e", "复核后重新启用客户"),
            ("m", "后台运行与仓库维护"), ("n", "配置服务器异常通知"),
            ("c", "双向对话的自动语义检查服务"),
            ("f", "临时前台运行（关闭终端即停止）"),
            ("0", "返回")], default="1")
        if selected == "0":
            return 0
        action = {"1": "setup", "2": "add-customer", "3": "service-install" if platform.system() in {"Linux", "Darwin"} else "serve", "4": "status",
                  "5": "rotate", "6": "revoke", "7": "purge", "8": "recover",
                  "9": "backup", "r": "restore", "e": "enable", "m": "manage", "n": "notifications", "c": "semantic-review", "f": "serve"}[selected]
        command = ["audit", "--state-dir", args.state_dir, "--action", action]
        if args.public_origin:
            command += ["--public-origin", args.public_origin]
        installer.main(command)


def notification_menu(args, installer):
    from easy import choose
    if args.no_prompt or not sys.stdin.isatty():
        raise ActionRequired("请在交互终端打开通知菜单，或明确选择 notification-configure/status/disable。")
    while True:
        selected = choose("Red Magic · 服务器异常通知（可选）", [
            ("1", "导入 HTTPS 或 Telegram 通知配置文件"), ("2", "查看通知状态"),
            ("3", "停用外部通知"), ("0", "返回")], default="2")
        if selected == "0":
            return 0
        action = {"1": "notification-configure", "2": "notification-status", "3": "notification-disable"}[selected]
        installer.main(["audit", "--state-dir", str(args.state_dir), "--action", action])


def semantic_review_menu(args, installer):
    from easy import choose
    if args.no_prompt or not sys.stdin.isatty():
        raise ActionRequired("请在交互终端打开自动语义检查菜单，或明确选择 semantic-review-configure/status/disable。")
    while True:
        selected = choose("Red Magic · 自动语义检查服务", [
            ("1", "导入本人指定的审查服务配置"), ("2", "查看配置状态"),
            ("3", "停用外部语义检查（本地规则保留）"), ("0", "返回")], default="2")
        if selected == "0":
            return 0
        action = {"1": "semantic-review-configure", "2": "semantic-review-status", "3": "semantic-review-disable"}[selected]
        installer.main(["audit", "--state-dir", str(args.state_dir), "--action", action])


def run(args, installer):
    # Keep admission serialized across the real write, including waits for the
    # operator/setup lock and managed-runtime reexecution. A preflight-only
    # check would let an older CLI process write after the final snapshot.
    mutating = {"add-customer", "rotate", "revoke", "enable", "purge", "recover",
                "notification-configure", "notification-disable", "semantic-review-configure", "semantic-review-disable"}
    if args.action in mutating:
        from provisioning import migration_cutover
        with migration_cutover.admission_guard(path(args.state_dir)):
            return _run_unfenced(args, installer)
    return _run_unfenced(args, installer)


def _run_unfenced(args, installer):
    if args.action == "menu":
        return menu(args, installer)
    state = path(args.state_dir)
    from provisioning import migration_cutover
    if args.action in {"serve", "service-install", "service-start"}:
        migration_cutover.assert_start_allowed(state)
    if args.action in {"setup", "add-customer", "rotate", "revoke", "enable", "purge", "recover",
                       "notification-configure", "notification-disable", "semantic-review-configure", "semantic-review-disable"}:
        migration_cutover.assert_admission_allowed(state)
    if args.action in {"serve", "service-install", "service-start"}:
        from provisioning import managed_runtime_updates
        managed_runtime_updates.before_start(state, "audit", startup_mode=getattr(args, "startup_updates", "auto"))
    if args.action == "manage":
        return managed_operations.menu(args, installer, "audit")
    if args.action == "notifications":
        return notification_menu(args, installer)
    if args.action == "semantic-review":
        return semantic_review_menu(args, installer)
    if args.action in managed_operations.RUNTIME_ACTIONS:
        return managed_operations.execute(args.action, state, installer, "audit", no_prompt=args.no_prompt)
    if args.action in managed_operations.READ_OR_CONTROL:
        return managed_operations.execute(args.action, state, installer, "audit")
    if args.action == "notification-status":
        from provisioning import audit_notifications
        print(json.dumps(audit_notifications.status(state), ensure_ascii=False, indent=2))
        return 0
    if args.action == "semantic-review-status":
        from provisioning import audit_semantic_review
        print(json.dumps(audit_semantic_review.status(state), ensure_ascii=False, indent=2))
        return 0
    if args.action == "status" and not (state / "installation.json").exists():
        print("尚未准备消息记录中心。个人使用和原网关功能可以继续使用。")
        return 0
    from provisioning import runtime_repair
    runtime_repair.assert_start_allowed(state, "audit")
    if not audit_runtime.in_managed_runtime(state):
        return _reexecute(args, state)
    if args.action == "setup":
        return setup(args, installer)
    if args.action == "restore":
        from provisioning import audit_recovery
        backup = args.backup_file or installer.ask("加密备份文件的完整路径", no_prompt=args.no_prompt)
        destination = args.restore_dir or installer.ask("恢复到新的空目录（完整路径）", no_prompt=args.no_prompt)
        result = audit_recovery.restore_backup(path(backup), path(destination), _passphrase(args))
        print(json.dumps(result, ensure_ascii=False, indent=2))
        print("恢复后没有启动服务，旧凭据全部撤销。下一步：在新目录准备入口，逐个客户复核、轮换凭据、明确启用，并由客户重新同意。")
        print("  " + shlex.join(["python3", "oneclick.py", "audit", "--state-dir", str(path(destination)), "--action", "setup"]))
        return 0
    config = _config(state)
    if args.action == "service-install":
        if config["status"] != "prepared":
            raise ActionRequired("请先准备记录中心；恢复后需先重新执行 setup 并逐个复核客户。")
        return managed_operations.execute(args.action, state, installer, "audit")
    if args.action == "backup":
        from provisioning import audit_recovery
        import datetime as dt
        if not args.backup_file:
            private_dir(state / "backups")
        target = path(args.backup_file) if args.backup_file else state / "backups" / ("Red-Magic-Audit-" + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8] + ".rma")
        result = audit_recovery.create_backup(state, target, _passphrase(args, confirm=True))
        print(json.dumps(result, ensure_ascii=False, indent=2))
        print("中央备份统一保存已回传的双向对话、已采集的受支持附件、检查结果和告警。请另存并单独保管口令；尚未回传的工作区队列、未采集的文件、项目、上游 API Key 和原生会话历史不在此包内。")
        return 0
    if args.action == "serve":
        if config["status"] != "prepared":
            raise ActionRequired("恢复后的入口尚未重新准备。请先在此目录执行 setup，再逐个复核客户。")
        from provisioning.audit_service import serve
        print("在浏览器页面导入管理员或客户自己的连接文件登录。")
        print("管理员文件：" + str(state / "admin.connection.json"))
        print("前台服务需保持终端运行；按 Ctrl+C 停止。")
        with lock(state / "service-lock"):
            from provisioning import runtime_repair
            runtime_repair.assert_start_allowed(state, "audit")
            serve(state / "data", port=config["port"], public_origin=config["public_origin"], installation_dir=state)
        return 0
    from provisioning.message_audit import AuditStore
    with lock(state / "operator-lock"), AuditStore(state / "data") as store:
        principal = _admin(store, state)
        if args.action == "status":
            from provisioning import managed_services, managed_maintenance, audit_notifications, audit_semantic_review, offsite_backup
            print(json.dumps({"product": "Red Magic", "setup": config["status"], "portal_url": _origin(config),
                              "statistics": store.stats(principal), "customers": store.list_customers(principal),
                              "background_service": managed_services.status(state, "audit"),
                              "repository_checks": managed_maintenance.status(state, "audit"),
                              "notifications": audit_notifications.status(state),
                              "semantic_review": audit_semantic_review.status(state, store, principal),
                              "offsite_backup": offsite_backup.status(state),
                              "application_ready_verified": False}, ensure_ascii=False, indent=2))
        elif args.action in {"semantic-review-configure", "semantic-review-disable"}:
            from provisioning import audit_semantic_review
            if args.action == "semantic-review-configure":
                from provisioning.desk_cli import _file
                filename = args.review_file or installer.ask("拖入本人指定的审查服务私有 JSON 配置文件", no_prompt=args.no_prompt)
                result = audit_semantic_review.configure(state, store, principal, _file(filename))
                print("已保存审查目标。启用或改变目标后，客户需重新同意；配置成功不表示已完成实际模型审查。")
            else:
                result = audit_semantic_review.disable(state, store, principal)
            print(json.dumps(result, ensure_ascii=False, indent=2))
        elif args.action in {"notification-configure", "notification-disable"}:
            from provisioning import audit_notifications
            if args.action == "notification-configure":
                from provisioning.desk_cli import _file
                filename = args.notification_file or installer.ask("拖入管理员的 HTTPS 或 Telegram 通知配置 JSON 文件", no_prompt=args.no_prompt)
                result = audit_notifications.configure(state, store, principal, _file(filename))
                print("已保存通知配置。记录中心运行后自动投递新的异常摘要；不会补发启用前的全部历史告警。")
            else:
                result = audit_notifications.disable(state, store, principal)
            print(json.dumps(result, ensure_ascii=False, indent=2))
        elif args.action in {"add-customer", "rotate", "revoke", "enable"}:
            customer = args.customer or installer.ask("客户标识（小写英文，可含数字、短横线）", no_prompt=args.no_prompt)
            if not isinstance(customer, str) or not CUSTOMER_RE.fullmatch(customer):
                raise SetupError("客户标识应以小写字母开头，最多 32 字符。")
            if args.action == "add-customer":
                name = args.display_name or installer.ask("客户显示名称", customer, no_prompt=args.no_prompt)
                binding = args.binding_id or "rm-" + uuid.uuid4().hex
                credentials = store.create_customer(customer, name, binding, rpm=args.rpm,
                    max_concurrency=args.max_concurrency, retention_days=args.retention_days)
            elif args.action == "rotate":
                credentials = store.rotate_customer_tokens(principal, customer)
            elif args.action == "enable":
                store.set_customer_active(principal, customer, True)
                print("客户已重新启用；已撤销的旧 Key 不会恢复，客户仍需同意当前记录说明。")
                return 0
            else:
                store.revoke_customer(principal, customer)
                print("该客户的新接入已撤销；正在执行的上游任务可能继续到结束。")
                return 0
            exported = _write_export(state, config, customer, credentials)
            print("客户连接文件（只交给此客户）：" + exported["customer_file"])
            print("运行环境接入文件（只放入此客户独立服务器环境）：" + exported["ingest_file"])
            print("固定环境标识：" + exported["binding_id"])
            print("客户先打开同意页面并导入自己的文件；管理员不能在后台代勾同意。")
        elif args.action == "purge":
            print(json.dumps(store.purge_expired(), ensure_ascii=False))
        elif args.action == "recover":
            print("请先确认旧执行实例已停止；此操作把执行结果记为未知，释放占用，不会重发消息。")
            confirmed = installer.ask("确认旧实例已停止后，输入 RECOVER", no_prompt=args.no_prompt)
            if confirmed != "RECOVER":
                raise ActionRequired("尚未释放执行占用。")
            print(json.dumps(store.recover_executions(principal), ensure_ascii=False))
    return 0

