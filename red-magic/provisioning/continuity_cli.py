"""Noninteractive entries shared by the GUI for migration and offsite backup."""
from __future__ import annotations

import json
import os
from pathlib import Path
import platform
import subprocess
import sys

from provisioning.common import ActionRequired, SetupError, json_object, path, read_private


def add_parsers(sub):
    offsite = sub.add_parser("offsite", help="中央完整对话的自动加密异地备份")
    offsite.add_argument("--action", choices=("configure", "status", "run", "disable", "remote-verify", "remote-download", "remote-restore"), default="status")
    offsite.add_argument("--state-dir", default="~/.config/red-magic/message-audit")
    offsite.add_argument("--config-file", help="私有目标配置文件；凭据和备份口令不放命令行参数")
    offsite.add_argument("--job-id", help="已上传或归档的固定备份作业编号")
    offsite.add_argument("--backup-file", help="下载密文的新文件绝对路径")
    offsite.add_argument("--restore-dir", help="恢复远端快照的新目录绝对路径")
    offsite.add_argument("--confirm", action="store_true")
    offsite.add_argument("--no-prompt", action="store_true")
    migration = sub.add_parser("migration", help="跨机器的中央记录、项目和受控历史加密迁移")
    migration.add_argument("--action", choices=("export", "preview", "restore"), default="preview")
    migration.add_argument("--state-dir", help="明确选择的中央记录目录；预览和恢复不读取该目录")
    migration.add_argument("--desk-state-dir", help="明确选择的已停止工作区，可选")
    migration.add_argument("--projects-file", help='私有JSON项目清单：{"projects":[{"name":"项目名","path":"绝对路径"}]}')
    migration.add_argument("--backup-file", required=True)
    migration.add_argument("--restore-dir")
    migration.add_argument("--passphrase-file", required=True)
    migration.add_argument("--purpose", choices=("migration", "backup"), default="migration")
    migration.add_argument("--confirm", action="store_true")
    migration.add_argument("--no-prompt", action="store_true")
    cutover = sub.add_parser("migration-cutover", help="管理员：记录中心固定目标迁移及可恢复入口切换")
    cutover.add_argument("--action", choices=("configure", "preview", "apply", "status", "resume", "rollback", "target-prepare", "target-status", "target-rpc"), default="status")
    cutover.add_argument("--state-dir", required=True)
    cutover.add_argument("--config-file")
    cutover.add_argument("--operation-id")
    cutover.add_argument("--expected-preview")
    cutover.add_argument("--confirm", action="store_true")
    cutover.add_argument("--no-prompt", action="store_true")
    server = sub.add_parser("message-server-config", help="导出消息记录服务器部署配置模板")
    server.add_argument("--action", choices=("export",), default="export")
    server.add_argument("--state-dir", help="管理台所选中央目录，仅用于限定向导范围")
    server.add_argument("--output-dir", required=True)
    server.add_argument("--public-origin", required=True)
    server.add_argument("--service-user", default="redmagic")
    server.add_argument("--no-prompt", action="store_true")


def _secret(filename):
    raw = read_private(path(filename), maximum=4096)
    try:
        value = raw.decode("utf-8").rstrip("\r\n")
    except UnicodeError:
        raise SetupError("备份口令文件必须是有效 UTF-8。") from None
    if not 16 <= len(value) <= 1024 or any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise SetupError("备份口令必须是16–1024个可见字符。")
    return value


def _reexecute_crypto(args):
    """Use the same pinned, account-owned crypto tools as history recovery."""
    from provisioning import audit_runtime
    from provisioning.desk_maintenance_ui import _crypto_state
    tool_state = _crypto_state()
    if audit_runtime.in_managed_runtime(tool_state):
        return None
    binary = audit_runtime.ensure_runtime(tool_state, no_prompt=args.no_prompt)
    command = [str(binary), "-E", "-s", str(Path(__file__).resolve().parents[1] / "oneclick.py"),
               args.role, "--action", args.action]
    fields = ("state_dir", "config_file", "operation_id", "expected_preview") if args.role == "migration-cutover" else ("state_dir", "config_file", "job_id", "backup_file", "restore_dir") if args.role == "offsite" else (
        "state_dir", "desk_state_dir", "projects_file", "backup_file", "restore_dir", "passphrase_file", "purpose")
    for key in fields:
        value = getattr(args, key, None)
        if value is not None:
            command += ["--" + key.replace("_", "-"), str(value)]
    if getattr(args, "confirm", False):
        command.append("--confirm")
    if args.no_prompt:
        command.append("--no-prompt")
    try:
        return subprocess.run(command, env=audit_runtime._environment(), check=False).returncode
    except OSError:
        raise ActionRequired("无法启动已核验的独立加密环境；没有创建或恢复备份。") from None


def run(args, installer):
    if platform.system() not in {"Linux", "Darwin"} or os.geteuid() == 0:
        raise ActionRequired("迁移和备份请使用持有原安装的 Linux 或 macOS 普通系统用户。")
    if (args.role == "migration" or args.role == "offsite" and args.action in {"run", "remote-verify", "remote-download", "remote-restore"}
            or args.role == "migration-cutover" and args.action in {"preview", "apply", "resume", "rollback", "target-prepare", "target-rpc"}):
        code = _reexecute_crypto(args)
        if code is not None:
            return code
    if args.role == "migration-cutover":
        from provisioning import migration_cutover
        action, state = args.action, path(args.state_dir)
        config_file = getattr(args, "config_file", None)
        operation_id = getattr(args, "operation_id", None)
        expected_preview = getattr(args, "expected_preview", None)
        confirm = getattr(args, "confirm", False)
        if (config_file is not None and action not in {"configure", "target-prepare"}
                or operation_id is not None and action not in {"status", "resume", "rollback"}
                or expected_preview is not None and action != "apply"
                or confirm and action not in {"apply", "rollback"}):
            raise SetupError("迁移切换参数不属于所选固定操作。")
        if action in {"configure", "target-prepare"}:
            if not config_file:
                raise SetupError("请明确选择管理员私有迁移登记配置文件。")
            value = (migration_cutover.configure(state, path(config_file)) if action == "configure"
                     else migration_cutover.prepare_target(state, path(config_file), installer))
        elif action == "preview":
            value = migration_cutover.preview(state)
        elif action == "apply":
            value = migration_cutover.apply(state, confirm=confirm, expected_preview=expected_preview)
        elif action == "status":
            value = migration_cutover.status(state, operation_id)
        elif action in {"resume", "rollback"}:
            if not operation_id:
                raise SetupError("续查和回退必须指定原迁移操作编号。")
            value = (migration_cutover.resume(state, operation_id) if action == "resume"
                     else migration_cutover.rollback(state, operation_id, confirm=confirm))
        elif action == "target-status":
            value = migration_cutover.target_status(state)
        else:
            value = migration_cutover.target_rpc(state, sys.stdin.buffer)
        print(json.dumps(value, ensure_ascii=False, indent=2))
        return 0 if value.get("status") not in {"pending", "needs_attention", "target_environment_required"} else 10
    if args.role == "offsite":
        from provisioning import offsite_backup
        state = path(args.state_dir)
        recovery_actions = {"remote-verify", "remote-download", "remote-restore"}
        recovery_values = {key: getattr(args, key, None) for key in ("job_id", "backup_file", "restore_dir")}
        confirmed = getattr(args, "confirm", False)
        if args.action in recovery_actions:
            if args.config_file is not None or not recovery_values["job_id"]:
                raise SetupError("远端恢复需要已有备份作业编号，不接受新的目标配置。")
            if args.action == "remote-verify":
                if recovery_values["backup_file"] or recovery_values["restore_dir"] or confirmed:
                    raise SetupError("远端核验只接受备份作业编号。")
            elif args.action == "remote-download":
                if not recovery_values["backup_file"] or recovery_values["restore_dir"] or confirmed:
                    raise SetupError("下载需要新的密文文件路径，不接受恢复目录。")
            elif not recovery_values["restore_dir"] or recovery_values["backup_file"] or confirmed is not True:
                raise ActionRequired("远端恢复需要新的目录，并明确确认恢复所选备份。")
            value = offsite_backup.recover_remote(state, recovery_values["job_id"],
                output_file=recovery_values["backup_file"], restore_dir=recovery_values["restore_dir"])
            print(json.dumps(value, ensure_ascii=False, indent=2))
            return 0
        if any(recovery_values.values()) or confirmed:
            raise SetupError("当前异地备份操作不接受恢复参数。")
        if args.action == "configure":
            if not args.config_file:
                raise SetupError("配置异地备份需要 --config-file 私有文件。")
            value = offsite_backup.configure(state, path(args.config_file))
        else:
            if args.config_file is not None:
                raise SetupError("只有 configure 接受目标配置文件。")
            if args.action == "status":
                value = offsite_backup.status(state)
            elif args.action == "disable":
                value = offsite_backup.disable(state)
            else:
                value = offsite_backup.run_due(state, force=True)
        print(json.dumps(value, ensure_ascii=False, indent=2))
        if args.action == "run" and value.get("status") not in {"completed", "succeeded", "uploaded", "verified"}:
            raise ActionRequired("本次异地备份尚未确认完成，请按原作业记录处理；没有自动创建另一份重试任务。")
        return 0
    if args.role == "message-server-config":
        from provisioning import server_configuration
        value = server_configuration.export(path(args.output_dir), args.public_origin, service_user=args.service_user)
        print(json.dumps(value, ensure_ascii=False, indent=2))
        return 0
    if args.role != "migration":
        raise SetupError("迁移入口不正确。")
    from provisioning import migration_bundle
    password = _secret(args.passphrase_file)
    backup = path(args.backup_file)
    if args.action == "export":
        if args.restore_dir is not None or args.confirm:
            raise SetupError("导出不接受恢复目录或恢复确认。")
        projects = []
        if args.projects_file is not None:
            projects = json_object(read_private(path(args.projects_file), maximum=32768))
            if not isinstance(projects, dict) or set(projects) != {"projects"} or not isinstance(projects["projects"], list):
                raise SetupError("项目清单需要 {projects: [{name, path}]} 格式。")
            projects = projects["projects"]
        value = migration_bundle.create_bundle(backup, password,
            audit_state_dir=path(args.state_dir) if args.state_dir else None,
            desk_state_dir=path(args.desk_state_dir) if args.desk_state_dir else None,
            projects=projects, purpose=args.purpose)
    elif args.action == "preview":
        if args.restore_dir is not None or args.confirm or args.desk_state_dir is not None or args.projects_file is not None:
            raise SetupError("预览只接受原备份和私有口令文件。")
        value = migration_bundle.inspect_bundle(backup, password)
    else:
        if not args.restore_dir or args.confirm is not True:
            raise ActionRequired("请核对备份后，明确选择新的恢复目录并使用 --confirm。")
        if args.desk_state_dir is not None or args.projects_file is not None:
            raise SetupError("恢复不能重新选择源工作区或项目。")
        preview = migration_bundle.inspect_bundle(backup, password)
        expected = {key: preview["archive"][key] for key in ("size", "sha256")}
        value = migration_bundle.restore_bundle(backup, path(args.restore_dir), password, expected_archive=expected)
    print(json.dumps(value, ensure_ascii=False, indent=2))
    return 0
