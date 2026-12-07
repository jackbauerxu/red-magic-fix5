"""Guided, explicit five-step acceptance for one managed desk and project."""
from __future__ import annotations

import json
import os
import platform
import sys

from provisioning.common import ActionRequired, SetupError, path


ACTIONS = ("menu", "begin", "status", "record-task", "record-reconnect", "drill", "prepare-reboot", "record-reboot")
ATTESTED_ACTIONS = frozenset({"record-task", "record-reconnect", "record-reboot"})
LABELS = {"installation": "工作区运行条件", "model_task": "本人完成的实际任务",
          "reconnection": "断线后回到同一工作区", "file_recovery": "项目文件加密恢复",
          "reboot": "实际重启后的服务观察"}


def add_parser(sub):
    from provisioning.desk_cli import DEFAULT_STATE
    parser = sub.add_parser("desk-acceptance", help="受管工作区：实际任务、重连、项目恢复和重启五步验收")
    parser.add_argument("--action", choices=ACTIONS, default="menu")
    parser.add_argument("--desk-state-dir", default=DEFAULT_STATE, help="原受管工作区状态目录")
    parser.add_argument("--state-dir", help="独立验收记录目录；默认原工作区 acceptance 子目录")
    parser.add_argument("--project", help="begin 绑定实际项目目录，不在其他步骤重新选项目")
    parser.add_argument("--recovery-state-dir", help="drill 使用的项目恢复记录目录")
    parser.add_argument("--passphrase-file", help="drill 使用的 0600 私有口令文件；不得把口令写进命令参数")
    parser.add_argument("--confirm", action="store_true", help="本人明确确认已真实完成当前任务、重连或重启测试")
    parser.add_argument("--json", dest="json_output", action="store_true", help="status 输出结构化历史记录")
    parser.add_argument("--no-prompt", action="store_true")
    return parser


def _validate(args):
    allowed = {"project": {"begin"}, "passphrase_file": {"drill"}, "recovery_state_dir": {"drill"},
               "confirm": ATTESTED_ACTIONS, "json_output": {"status"}}
    for name, actions in allowed.items():
        value = getattr(args, name, None)
        if value is not None and value is not False and args.action not in actions:
            raise SetupError("当前验收步骤不接受 --" + ("json" if name == "json_output" else name.replace("_", "-")) + "，没有忽略或执行该参数。")


def _show(value):
    from easy import visible
    result = value.get("result", "pending")
    print("\nRed Magic · 受管工作区五步验收")
    if result == "not_started":
        print("还没有本轮验收记录；先选择开始，绑定实际工作区和项目。")
        return
    print("记录编号：" + visible(value.get("acceptance_id")))
    states = {"not_run": "尚未完成", "passed": "已记录通过", "failed": "检查未通过"}
    evidence = {"automated": "程序实际检查", "user_attested": "本人确认并附带检查", "not_run": "无完成证据"}
    for name in LABELS:
        item = value.get("steps", {}).get(name, {})
        print(f"{LABELS[name]}：{states.get(item.get('status'), '需核对')} · {evidence.get(item.get('evidence_type'), '需核对')}")
    print("结果：" + ("本轮五步记录完整" if result == "user_acceptance_recorded" else "仍有待完成项目"))
    print("实际任务、重连和重启包含本人声明；此记录不等于独立证明模型供应商、公网或生产验收。")


def _confirm(args):
    if args.confirm:
        return True
    if args.no_prompt or not sys.stdin.isatty():
        raise ActionRequired("请先真实执行这一步，再用 --confirm 提交本人声明；不会把未做的动作记为通过。")
    from easy import choose
    messages = {
        "record-task": "你是否已让这个工作区的真实 Claude 会话完成本轮任务，而不是自己手写标记文件？",
        "record-reconnect": "你是否已实际断开并重新连接，确认回到原工作区、原项目且可继续操作？",
        "record-reboot": "你是否已实际重启目标机器，并确认重启后没有手动启动此服务？",
    }
    return choose(messages[args.action], [("1", "我已实际完成，记录本人声明"), ("0", "尚未完成，返回")], default="0") == "1"


def _menu(args, installer, desk, state):
    if args.no_prompt or not sys.stdin.isatty():
        raise ActionRequired("请在终端打开受管验收菜单，或明确选择 --action begin/status 等步骤。")
    from easy import choose
    actions = {"1": "begin", "2": "record-task", "3": "record-reconnect", "4": "drill",
               "5": "prepare-reboot", "6": "record-reboot", "7": "status"}
    while True:
        selected = choose("Red Magic · 在真实机器完成受管工作区验收", [
            ("1", "开始：绑定项目并检查工作区"), ("2", "记录本人完成的实际任务"),
            ("3", "记录实际断线重连"), ("4", "实际验证项目文件恢复（需停机）"),
            ("5", "保存重启前检查点"), ("6", "记录实际重启后的检查"),
            ("7", "查看结果和待办"), ("0", "返回")], default="7")
        if selected == "0":
            return 0
        installer.main(["desk-acceptance", "--desk-state-dir", str(desk), "--state-dir", str(state),
                        "--action", actions[selected]])


def run(args, installer):
    _validate(args)
    if platform.system() not in {"Linux", "Darwin"} or os.geteuid() == 0:
        raise ActionRequired("受管工作区验收请在实际运行项目的 Linux 或 macOS 机器上，使用该客户专属普通用户操作。")
    desk = path(args.desk_state_dir)
    state = path(args.state_dir) if args.state_dir else desk / "acceptance"
    if args.action == "menu":
        return _menu(args, installer, desk, state)
    from provisioning import desk_acceptance
    if args.action == "status":
        value = desk_acceptance.status(desk, state)
        if args.json_output:
            print(json.dumps(value, ensure_ascii=False, indent=2))
        else:
            _show(value)
        return 0
    if args.action == "begin":
        from provisioning.desk_cli import _file
        project = _file(args.project or installer.ask("实际受管工作区中的项目目录", no_prompt=args.no_prompt))
        value = desk_acceptance.begin(desk, project, state)
        _show(value)
        if value.get("steps", {}).get("installation", {}).get("status") != "passed":
            raise ActionRequired("工作区运行条件尚未通过。本轮记录已保留；先完成一键检查提示的处理，再重新开始此轮验收。")
        challenge = value["challenge"]
        print("\n请把下面任务交给刚才选定工作区中的真实 Claude 会话：")
        print("在当前项目根目录创建 " + challenge["filename"] + "，文件中只写一行：" + challenge["nonce"])
        print("随后完成一个实际开发小任务，再回到本菜单记录。程序没有替你发送模型请求。")
        return 0
    if args.action in ATTESTED_ACTIONS:
        # Validate the bound scope before asking for an operator attestation.
        desk_acceptance.preflight(desk, state)
        if not _confirm(args):
            print("已返回；没有记录通过。")
            return 0
        operation = {"record-task": desk_acceptance.record_task, "record-reconnect": desk_acceptance.record_reconnect,
                     "record-reboot": desk_acceptance.record_reboot}[args.action]
        value = operation(desk, state, confirmed=True)
    elif args.action == "drill":
        desk_acceptance.preflight(desk, state, require_stopped=True)
        if not args.passphrase_file and (args.no_prompt or not sys.stdin.isatty()):
            raise ActionRequired("项目恢复演练需要隐藏口令输入，或提供 --passphrase-file 私有文件；未安装依赖或创建备份。")
        from provisioning import project_recovery, user_dependencies
        user_dependencies.ensure_tool("gpg", no_prompt=args.no_prompt)
        password = project_recovery.ask_password(args, confirm=True)
        try:
            recovery = path(args.recovery_state_dir) if args.recovery_state_dir else state.with_name(state.name + "-project-recovery")
            value = desk_acceptance.recovery_drill(desk, state, recovery, password)
        finally:
            password = None
        print("已实际执行项目文件加密备份与新目录恢复；原项目保留。")
    else:
        value = desk_acceptance.prepare_reboot(desk, state)
        print("已保存重启前检查点。请在目标机器的正常管理流程中安排实际重启，然后回来记录重启检查。")
        print("程序没有执行重启；共享云电脑还需考虑同一机器上其他正在运行的工作。")
    _show(value)
    return 0
