"""Small, explicit maintenance entry points for a managed Red Magic workspace.

Diagnosis and upgrade-history listing remain read-only. Encrypted history is a
separate, inert archive; no action here starts a service or replays a request.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shlex
import subprocess
import sys
import uuid

from provisioning.common import ActionRequired, SetupError, path, private_dir


HISTORY_CRYPTO_ACTIONS = frozenset({"history-backup", "history-preview", "history-restore"})
OUTBOX_CRYPTO_ACTIONS = frozenset({"outbox-backup", "outbox-preview", "outbox-restore", "outbox-verify"})
CRYPTO_ACTIONS = HISTORY_CRYPTO_ACTIONS | OUTBOX_CRYPTO_ACTIONS
ACTIONS = frozenset({"doctor", "upgrade-history", "upgrade-archive", "outbox-status", "transcript-status"}) | CRYPTO_ACTIONS
_OPTIONS = {
    "offline": {"doctor", "transcript-status"},
    "json_output": {"doctor", "upgrade-history", "outbox-status", "transcript-status"},
    "transaction": {"upgrade-archive"},
    "confirm": {"upgrade-archive", "history-restore", "outbox-restore"},
    "backup_file": CRYPTO_ACTIONS,
    "passphrase_file": CRYPTO_ACTIONS,
}
_NEXT_COMMANDS = {"prepared": "use", "build": "build", "source": "upgrade-status",
                  "runtime": "runtime-check", "isolation": "isolation-check",
                  "system_service": "service-status", "local_auth": "health", "transcript_delivery": "transcript-status"}


def validate_options(args):
    for name, actions in _OPTIONS.items():
        value = getattr(args, name, None)
        if value is not None and value is not False and args.action not in actions:
            flag = "json" if name == "json_output" else name.replace("_", "-")
            raise SetupError("--" + flag + " 不适用于当前操作，请明确选择对应的检查或备份维护入口。")
    if args.action in ACTIONS and any(getattr(args, name, None) is not None for name in
            ("connection", "api_key_file", "source_archive", "port", "public_origin", "claude_path")):
        raise SetupError("检查与备份维护沿用原工作区，不能同时修改客户、凭据、端口、引擎或源码。")


def _visible(value, maximum=300):
    from easy import visible
    return visible(value, maximum=maximum)


def _interactive(args):
    return not getattr(args, "no_prompt", False) and sys.stdin.isatty()


def _confirm(args, message):
    if getattr(args, "confirm", False):
        return True
    if not _interactive(args):
        raise ActionRequired("已显示操作范围。自动化执行需明确提供 --confirm；本次没有写入。")
    from easy import choose
    return choose(message, [("1", "确认继续"), ("0", "取消并保留原状")], default="0") == "1"


def _doctor(args, state):
    from provisioning import desk_doctor
    result = desk_doctor.check(state, offline=getattr(args, "offline", False))
    if getattr(args, "json_output", False):
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        names = {"ready": "本次运行条件检查通过", "attention": "有待处理或尚未检查的项目",
                 "blocked": "有阻止使用的问题", "not_prepared": "工作区尚未准备"}
        labels = {"pass": "通过", "warning": "待处理", "blocked": "需处理", "not_checked": "未检查"}
        print("\nRed Magic · 一键检查：" + names.get(result.get("status"), "检查结果需核对"))
        commands = []
        for item in result.get("checks", []):
            print("[" + labels.get(item.get("status"), "待核对") + "] " + _visible(item.get("message")))
            if item.get("next_action"):
                print("  下一步：" + _visible(item["next_action"]))
            action = _NEXT_COMMANDS.get(item.get("id"))
            if item.get("status") != "pass" and action and action not in commands:
                commands.append(action)
        if commands:
            print("\n可用入口（请按上述问题选择，不会自动执行）：")
            entry = Path(__file__).resolve().parents[1] / "oneclick.py"
            for action in commands[:3]:
                print("  " + _visible(shlex.join([sys.executable, "-E", "-s", str(entry), "desk",
                    "--state-dir", str(state), "--action", action]), maximum=2000))
        print("本次未调用模型；已配置的反向代理结果见对应检查，真实任务、其他网络访问、断线重连和文件恢复仍需单独验收。")
    return 0 if result.get("status") == "ready" else 10


def _history_row(row):
    phases = {"complete": "已完成", "failed": "已失败并终结", "rolled_back": "已回退", "needs_review": "需核对"}
    label = _visible(row.get("transaction_id")) + " · " + phases.get(row.get("phase"), _visible(row.get("phase")))
    if row.get("from_version") is not None:
        label += " · " + _visible(row["from_version"]) + " → " + _visible(row.get("to_version"))
    if row.get("latest"):
        label += " · 最新记录，保留"
    elif row.get("can_archive"):
        label += " · 可归档"
    elif row.get("location") == "archived":
        label += " · 已归档"
    return label


def _show_history(result):
    print("\nRed Magic · 工作区升级记录")
    caps = result.get("capacities", {})
    print(f"当前记录：{result.get('active_count', 0)}/{caps.get('active', 8)}；"
          f"保留档案：{result.get('archived_count', 0)}/{caps.get('archived', 128)}；"
          f"可用升级记录位：{result.get('available_active_slots', 0)}")
    if result.get("status") == "not_prepared":
        print("尚无可展示的升级记录。")
    for location, title in (("active", "当前记录"), ("archived", "保留档案")):
        if result.get(location):
            print(title + "：")
            for row in result[location]:
                print("  " + _history_row(row))
    print("归档保留原内容，释放升级记录位；不会释放磁盘空间，不会删除数据。")


def _upgrade_history(args, state):
    from provisioning import desk_upgrade_history
    result = desk_upgrade_history.snapshot(state)
    if getattr(args, "json_output", False):
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        _show_history(result)
    return 10 if result.get("status") == "recovery_required" else 0


def _upgrade_archive(args, state):
    from provisioning import desk_upgrade_history
    transaction = getattr(args, "transaction", None)
    if transaction is None:
        result = desk_upgrade_history.snapshot(state)
        _show_history(result)
        if not _interactive(args):
            raise ActionRequired("请用 --transaction 明确指定一条旧升级记录；不会自动选择或批量归档。")
        rows = [row for row in result.get("active", []) if row.get("can_archive")]
        if not rows:
            raise ActionRequired("当前没有可归档的旧升级记录；最新、未完成或无法核验的记录保留。")
        from easy import choose
        choice = choose("选择要归档的一条旧记录", [(str(i + 1), _history_row(row)) for i, row in enumerate(rows)] +
                        [("0", "取消")], default="0")
        if choice == "0":
            print("已取消；升级记录保持原状。")
            return 0
        transaction = rows[int(choice) - 1]["transaction_id"]
    preview = desk_upgrade_history.preview(state, transaction)
    print("\n所选升级记录：" + _history_row(preview))
    print("将核对已有档案。" if preview.get("location") == "archived" else "将整条旧记录移入保留档案，最新记录继续保留。")
    print("此操作不会删除文件或释放磁盘空间，不会修改客户项目与凭据。")
    if not _confirm(args, "确认归档这条升级记录？"):
        print("已取消；升级记录保持原状。")
        return 0
    result = desk_upgrade_history.archive(state, preview, confirmed=True)
    if result.get("status") not in {"archived", "already_archived"}:
        raise ActionRequired("归档结果尚未确认，请保留记录并核对同一编号，勿重复选择其他记录。")
    print("已归档，原文件继续保留。" if result["status"] == "archived" else "该记录已归档，本次核对通过，没有再次移动。")
    print("记录编号：" + _visible(result.get("transaction_id")))
    print("保留位置：" + _visible(result.get("archive_path"), maximum=2000))
    print("磁盘释放：0 字节。")
    return 0


def _crypto_state():
    # Use the registered OS home, not an arbitrary HOME/XDG override. This
    # runtime is independent of both the desk Node runtime and the audit hub.
    import pwd
    home = pwd.getpwuid(os.geteuid()).pw_dir
    return path(Path(home) / ".config/red-magic/history-tools")


def _reexecute_history(args, state):
    from provisioning import audit_runtime
    tool_state = _crypto_state()
    try:
        if audit_runtime.in_managed_runtime(tool_state):
            return None
        binary = audit_runtime.ensure_runtime(tool_state, no_prompt=args.no_prompt)
    except SetupError:
        raise ActionRequired("备份的独立加密运行环境尚未通过核验。请检查 Python venv、固定依赖下载和私有目录权限；保留已有运行目录，勿删除工作区数据。") from None
    command = [str(binary), "-E", "-s", str(Path(__file__).resolve().parents[1] / "oneclick.py"),
               "desk", "--action", args.action, "--state-dir", str(state)]
    for key in ("backup_file", "passphrase_file"):
        value = getattr(args, key, None)
        if value is not None:
            command += ["--" + key.replace("_", "-"), str(value)]
    if getattr(args, "confirm", False):
        command.append("--confirm")
    if args.no_prompt:
        command.append("--no-prompt")
    # Secrets are read in the child through hidden input or owner-only files.
    # Never put password text or provider environment variables in the command.
    try:
        return subprocess.run(command, env=audit_runtime._environment(), check=False).returncode
    except OSError:
        raise ActionRequired("无法启动已核验的备份加密运行环境；没有创建备份或恢复。") from None


def _backup_path(args, installer):
    from provisioning.desk_cli import _file
    value = getattr(args, "backup_file", None)
    if value is None:
        label = "待回传结果" if args.action.startswith("outbox-") else "会话历史"
        value = installer.ask("拖入 Red Magic " + label + "备份文件", no_prompt=args.no_prompt)
    return _file(value)


def _show_backup(result):
    print("\nRed Magic · 会话历史备份预览")
    print("客户：" + _visible(result.get("customer_id")) + "；原环境：" + _visible(result.get("binding_id")))
    counts = result.get("counts", {})
    print(f"会话 {counts.get('sessions', 0)}；消息事件 {counts.get('events', 0)}；"
          f"用量记录 {counts.get('usage', 0)}；原生历史文件 {counts.get('native_files', 0)}")
    print("备份文件 SHA256：" + _visible(result.get("archive", {}).get("sha256")))
    print("范围：独立的只读历史档案；不含项目代码、登录凭据、SSH 密钥或可继续执行的任务。")
    print("对话中曾粘贴的敏感文本可能仍在历史中，请妥善保管备份与口令。")


def _history_crypto(args, state, installer):
    from provisioning import desk_recovery
    if args.action in {"history-backup", "history-restore"}:
        # Reject a running, foreign or unprepared instance before dependencies,
        # passphrase entry or output directories. The core repeats under locks.
        desk_recovery.preflight(state)
    if args.action in {"history-preview", "history-restore"} and getattr(args, "backup_file", None) is None and not _interactive(args):
        raise ActionRequired("请用 --backup-file 明确选择会话历史备份文件。")
    if not _interactive(args) and not getattr(args, "passphrase_file", None):
        raise ActionRequired("自动化历史备份或恢复需要 --passphrase-file 私有文件；不能把口令写进命令参数。")
    if args.action == "history-restore" and not _interactive(args) and not getattr(args, "confirm", False):
        raise ActionRequired("恢复前请先 history-preview 核对，再显式提供 --confirm；本次没有下载依赖或写入。")
    delegated = _reexecute_history(args, state)
    if delegated is not None:
        return delegated
    from provisioning.audit_cli import _passphrase
    try:
        secret = _passphrase(args, confirm=args.action == "history-backup")
    except UnicodeError:
        raise SetupError("备份口令文件必须是有效 UTF-8 文本。") from None
    try:
        if args.action == "history-backup":
            if getattr(args, "backup_file", None) is not None:
                target = _backup_path(args, installer)
            else:
                target = private_dir(state / "history-backups") / ("Red-Magic-Desk-History-" + uuid.uuid4().hex + ".rmh")
            result = desk_recovery.create_backup(state, target, secret)
            _show_backup(result)
            print("加密备份已创建并复核：" + _visible(result["backup_file"], maximum=2000))
            return 0
        backup = _backup_path(args, installer)
        preview = desk_recovery.inspect_backup(backup, secret)
        _show_backup(preview)
        if args.action == "history-preview":
            return 0
        print("目标：此客户工作区内新的只读档案目录。现有会话、凭据和项目继续保留。")
        if not _confirm(args, "确认恢复这份只读历史？"):
            print("已取消；未恢复历史。")
            return 0
        result = desk_recovery.restore_backup(state, backup, secret, expected_archive=preview["archive"])
        if result.get("status") != "restored_read_only":
            raise ActionRequired("恢复结果尚未确认，请保留备份与现场，未自动重试。")
        print("只读历史已恢复。请在本机浏览器打开：" + _visible(result["index_file"], maximum=2000))
        print("此档案不会联网，不会续跑或重放旧任务；没有自动启动工作区。")
        return 0
    finally:
        secret = None


def _outbox_status(args, state):
    from provisioning import desk_outbox
    result = desk_outbox.status(state)
    if getattr(args, "json_output", False):
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        labels = {"clear": "本次快照没有待回传结果", "pending": "存在待回传结果",
                  "attention": "回执或身份核验未通过", "changing": "队列正在变化，请重新检查"}
        print("\nRed Magic · 待回传结果：" + labels[result["status"]])
        counts = result["counts"]
        print(f"有效回执 {result['valid_pending']}：完成 {counts['completed']}，失败 {counts['failed']}，未知 {counts['unknown']}。")
        print(f"无效条目 {result['invalid_entries']}；非预期条目 {result['unexpected_entries']}。")
        if result.get("oldest_age_seconds") is not None:
            print("最早有效回执距今：" + str(result["oldest_age_seconds"]) + " 秒（按本地修改时间）。")
        if result.get("reason"):
            print(desk_outbox.MESSAGES.get(result["reason"], desk_outbox.MESSAGES["invalid_state"]))
        print("此检查不联网；空队列不证明中央会话完整。正常服务会重试结果回执，不会重放提示词或模型任务。")
    return 0 if result["status"] == "clear" else 10


def _transcript_status(args, state):
    from integrations import cc_desk
    result = cc_desk.transcript_status(state / "instance")
    if getattr(args, "json_output", False):
        print(json.dumps(result, ensure_ascii=False, indent=2))
    else:
        labels = {"clear": "本机待传队列为空", "pending": "仍有内容等待中央确认",
                  "changing": "运行中队列正在变化，请稍后再查", "attention": "队列或运行条件需要处理"}
        print("\nRed Magic · 完整对话回传：" + labels.get(result.get("status"), "状态未核验"))
        for key, label in (("pending", "待确认片段"), ("open_runs", "尚未闭合运行"), ("incomplete_runs", "已知不完整运行")):
            value = result.get(key)
            print(label + "：" + (str(value) if type(value) is int else "未核验"))
        if result.get("reason") or result.get("error"):
            print("核查原因：" + _visible(result.get("reason") or result.get("error")))
        print("本次仅核对本机加密队列；不联网、不输出正文、不创建或轮换密钥。中央接收与完整性请在记录中心核对。")
        print("有待传内容时保留原工作区和原密钥，恢复连接后由工作区补传；不会重放模型任务。")
    return 0 if result.get("status") == "clear" and not result.get("open_runs") and not result.get("incomplete_runs") else 10


def _show_outbox_backup(result):
    print("\nRed Magic · 待回传结果备份")
    print("客户：" + _visible(result.get("customer_id")) + "；原环境：" + _visible(result.get("binding_id")))
    counts = result.get("counts", {})
    print(f"回执 {result.get('receipt_count', 0)}：完成 {counts.get('completed', 0)}，"
          f"失败 {counts.get('failed', 0)}，未知 {counts.get('unknown', 0)}。")
    print("加密备份 SHA256：" + _visible(result.get("archive", {}).get("sha256")))
    print("范围：事件编号、结果状态及本地核验元数据；不含对话正文、模型输出或登录凭据。")
    print("这些回执尚待与中央记录核对；此文件不是完整会话备份，也不是中央送达证明。")


def _outbox_crypto(args, state, installer):
    from provisioning import desk_outbox
    backup_target = (_backup_path(args, installer) if args.action == "outbox-backup"
                     and getattr(args, "backup_file", None) is not None else None)
    if args.action in {"outbox-backup", "outbox-restore"}:
        desk_outbox.preflight(state, require_receipts=args.action == "outbox-backup",
                              **({"output_file": backup_target} if backup_target is not None else {}))
    elif args.action == "outbox-verify":
        desk_outbox.preflight(state, require_stopped=False)
    if args.action != "outbox-backup" and getattr(args, "backup_file", None) is None and not _interactive(args):
        raise ActionRequired("请用 --backup-file 明确选择原加密回执备份。")
    if not _interactive(args) and not getattr(args, "passphrase_file", None):
        raise ActionRequired("自动化回执备份、恢复或复核需要 --passphrase-file 私有文件；不能把口令写进命令参数。")
    if args.action == "outbox-restore" and not _interactive(args) and not getattr(args, "confirm", False):
        raise ActionRequired("请先 outbox-preview 核对，再显式提供 --confirm；本次没有下载依赖或写入。")
    delegated = _reexecute_history(args, state)
    if delegated is not None:
        return delegated
    from provisioning.audit_cli import _passphrase
    try:
        secret = _passphrase(args, confirm=args.action == "outbox-backup")
    except UnicodeError:
        raise SetupError("备份口令文件必须是有效 UTF-8 文本。") from None
    try:
        if args.action == "outbox-backup":
            target = (backup_target if backup_target is not None else
                      private_dir(state / "outbox-backups") / ("Red-Magic-Result-Receipts-" + uuid.uuid4().hex + ".rmo"))
            result = desk_outbox.create_backup(state, target, secret)
            _show_outbox_backup(result)
            print("已加密并重新认证：" + _visible(result["backup_file"], maximum=2000))
            print("原待回传队列仍保留；备份后需继续运行时，请通过原服务管理入口启动。")
            return 0
        backup = _backup_path(args, installer)
        if args.action == "outbox-verify":
            result = desk_outbox.verify_restore(state, backup, secret)
            _show_outbox_backup(result)
            print("恢复档案与重新认证的原加密备份逐文件一致：" + _visible(result["archive_dir"], maximum=2000))
            print("本次仅复核，没有向中央补发结果，没有恢复执行权限。")
            return 0
        preview = desk_outbox.inspect_backup(backup, secret)
        _show_outbox_backup(preview)
        if args.action == "outbox-preview":
            return 0
        print("目标：同一客户、记录中心与原环境的独立复核目录；不写入运行队列。")
        if not _confirm(args, "确认恢复为独立的结果复核档案？"):
            print("已取消；未恢复回执。")
            return 0
        result = desk_outbox.restore_backup(state, backup, secret, expected_archive=preview["archive"])
        if result.get("status") != "restored_inert":
            raise ActionRequired("回执恢复结果尚未确认，请保留原件与现场，未自动重试。")
        print("已恢复并核对原加密备份：" + _visible(result["archive_dir"], maximum=2000))
        print("请由授权管理员按 event_id 核对中央状态；勿把 JSONL 拷回 outbox，勿重发原提示词。")
        print("再次独立复核：选择 outbox-verify，并提供同一 --backup-file 与私有 --passphrase-file。")
        return 0
    finally:
        secret = None


def run(args, installer):
    validate_options(args)
    state = path(args.state_dir)
    if args.action == "doctor":
        return _doctor(args, state)
    if args.action == "upgrade-history":
        return _upgrade_history(args, state)
    if args.action == "upgrade-archive":
        return _upgrade_archive(args, state)
    if args.action == "outbox-status":
        return _outbox_status(args, state)
    if args.action == "transcript-status":
        return _transcript_status(args, state)
    if args.action in OUTBOX_CRYPTO_ACTIONS:
        return _outbox_crypto(args, state, installer)
    if args.action in HISTORY_CRYPTO_ACTIONS:
        return _history_crypto(args, state, installer)
    raise SetupError("请选择明确的工作区历史维护操作。")


def menu(args, installer):
    if not _interactive(args):
        raise ActionRequired("请在交互终端打开会话历史菜单，或明确选择 history-backup / history-preview / history-restore。")
    from easy import choose
    actions = {"1": "history-backup", "2": "history-preview", "3": "history-restore",
               "4": "upgrade-history", "5": "upgrade-archive", "7": "transcript-status"}
    while True:
        selected = choose("Red Magic · 记录备份与维护", [
            ("1", "加密备份会话历史（需先停止工作区）"), ("2", "预览已有历史备份"),
            ("3", "恢复为只读历史档案（需先停止工作区）"),
            ("4", "查看升级记录"), ("5", "选择一条旧升级记录归档"),
            ("6", "待回传结果：检查、加密备份与独立复核"),
            ("7", "完整对话待回传状态（只读，不联网）"), ("0", "返回")], default="0")
        if selected == "0":
            return 0
        if selected == "6":
            outbox_menu(args, installer)
            continue
        installer.main(["desk", "--state-dir", str(args.state_dir), "--action", actions[selected]])


def outbox_menu(args, installer):
    from easy import choose
    actions = {"1": "outbox-status", "2": "outbox-backup", "3": "outbox-preview",
               "4": "outbox-restore", "5": "outbox-verify"}
    while True:
        selected = choose("Red Magic · 待回传结果回执", [
            ("1", "只读检查回执队列（不联网）"), ("2", "加密备份有效回执（需先停止工作区）"),
            ("3", "认证并预览已有加密备份"), ("4", "恢复为独立复核档案（需先停止工作区）"),
            ("5", "用原加密备份复核恢复档案"), ("0", "返回")], default="1")
        if selected == "0":
            return 0
        installer.main(["desk", "--state-dir", str(args.state_dir), "--action", actions[selected]])
