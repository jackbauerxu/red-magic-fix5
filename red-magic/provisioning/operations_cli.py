"""Explicit local selections for the Red Magic operations browser center."""
from __future__ import annotations

import hashlib
import json
import os
import platform
import stat
import sys

from provisioning.common import ActionRequired, SetupError, json_object, path, read_private, write_json


DEFAULT_STATE = "~/.config/red-magic/operations"
FIELDS = ("desk_state", "audit_state", "personal_acceptance_state", "desk_acceptance_state")


def add_parser(sub):
    parser = sub.add_parser("operations", help="本机浏览器：查看状态、确认日常维护和查看验收待办")
    parser.add_argument("--action", choices=("serve", "status", "configure"), default="serve")
    parser.add_argument("--state-dir", default=DEFAULT_STATE, help="本入口保存所选目录的位置")
    parser.add_argument("--desk-state-dir", help="明确选择受管工作区的原状态目录")
    parser.add_argument("--audit-state-dir", help="明确选择记录中心的原状态目录")
    parser.add_argument("--acceptance-state-dir", help="明确选择个人四步验收的记录目录")
    parser.add_argument("--desk-acceptance-state-dir", help="受管五步验收目录；选择工作区后默认其 acceptance 子目录")
    parser.add_argument("--port", type=int, default=17647, help="只监听 127.0.0.1 的本机端口")
    parser.add_argument("--open-browser", action="store_true", help="明确打开当前机器的本地浏览器")
    parser.add_argument("--no-prompt", action="store_true")
    return parser


def _targets(value):
    if not isinstance(value, dict) or set(value) - set(FIELDS):
        raise SetupError("运行中心的目录选择格式不正确。")
    result = {}
    for name, selected in value.items():
        if not isinstance(selected, str) or not selected.strip() or len(selected) > 4096 or any(not ch.isprintable() for ch in selected):
            raise SetupError("运行中心需要有效的明确目录，不接受空路径或控制字符。")
        result[name] = str(path(selected))
    if "desk_acceptance_state" in result and "desk_state" not in result:
        raise SetupError("受管验收需要同时选择其原工作区目录。")
    if "desk_state" in result and "desk_acceptance_state" not in result:
        result["desk_acceptance_state"] = str(path(result["desk_state"]) / "acceptance")
    return result


def _saved(state):
    raw = read_private(state / "selection.json", missing=True, maximum=32768)
    if raw is None:
        return None
    value = json_object(raw)
    if (set(value) != {"schema", "product", "kind", "targets"} or type(value["schema"]) is not int
            or value["schema"] != 1 or value["product"] != "Red Magic" or value["kind"] != "operations-selection"):
        raise SetupError("运行中心保存的目录选择无法核验；没有扫描或接管其他安装。")
    return _targets(value["targets"])


def _provided(args):
    mapping = {"desk_state": "desk_state_dir", "audit_state": "audit_state_dir",
               "personal_acceptance_state": "acceptance_state_dir", "desk_acceptance_state": "desk_acceptance_state_dir"}
    return _targets({name: getattr(args, argument) for name, argument in mapping.items()
                     if getattr(args, argument, None) is not None})


def _selection_guard(state, selected):
    """Bind the chosen scope to this page without granting a new file choice.

    A later configure/serve can atomically replace the saved selection. An old
    page keeps its read-only view, but must not retain authority to mutate that
    earlier selection. This callback is evaluated by the hub before writes.
    """
    expected = {"schema": 1, "product": "Red Magic", "kind": "operations-selection", "targets": dict(selected)}

    def stamp():
        folder = path(state)
        directory = folder.lstat()
        if (not stat.S_ISDIR(directory.st_mode) or directory.st_uid != os.geteuid()
                or directory.st_mode & 0o077):
            raise SetupError("运行中心的目录选择归属无法核验。")
        target = folder / "selection.json"
        before = target.lstat()
        raw = read_private(target, maximum=32768)
        after, current_directory = target.lstat(), folder.lstat()
        fields = ("st_dev", "st_ino", "st_size", "st_mtime_ns", "st_ctime_ns")
        if (any(getattr(before, name) != getattr(after, name) for name in fields)
                or (directory.st_dev, directory.st_ino) != (current_directory.st_dev, current_directory.st_ino)
                or json_object(raw) != expected):
            raise SetupError("运行中心的目录选择在核验时发生变化。")
        return (directory.st_dev, directory.st_ino, before.st_dev, before.st_ino, hashlib.sha256(raw).hexdigest())

    def invalid():
        return ActionRequired("运行中心的目录选择已变化或无法核验；请关闭此页面，再从原入口重新打开。")

    try:
        original = stamp()
    except (SetupError, OSError, ValueError, TypeError):
        raise invalid() from None

    def check():
        try:
            if stamp() != original:
                raise invalid()
        except (SetupError, OSError, ValueError, TypeError):
            raise invalid() from None

    return check


def _select(args, installer):
    if args.no_prompt or not sys.stdin.isatty():
        raise ActionRequired("请先在交互终端选择要查看的工作区，或明确提供 --desk-state-dir / --audit-state-dir / --acceptance-state-dir。")
    from easy import choose
    choice = choose("Red Magic · 选择运行与验收中心的范围", [
        ("1", "一个受管工作区及其验收记录"), ("2", "一个消息记录中心"),
        ("3", "个人项目的四步验收记录"), ("4", "受管工作区和记录中心"), ("0", "取消")], default="1")
    if choice == "0":
        return None
    selected = {}
    if choice in {"1", "4"}:
        from provisioning.desk_cli import DEFAULT_STATE as desk_default, _file
        selected["desk_state"] = str(_file(installer.ask("原受管工作区状态目录", default=desk_default, no_prompt=False)))
    if choice in {"2", "4"}:
        from provisioning.desk_cli import _file
        from provisioning.audit_cli import DEFAULT_STATE as audit_default
        selected["audit_state"] = str(_file(installer.ask("原消息记录中心状态目录", default=audit_default, no_prompt=False)))
    if choice == "3":
        from provisioning.desk_cli import _file
        from provisioning.acceptance import DEFAULT_STATE as acceptance_default
        selected["personal_acceptance_state"] = str(_file(installer.ask("个人项目验收目录", default=acceptance_default, no_prompt=False)))
    return _targets(selected)


def run(args, installer):
    if platform.system() not in {"Linux", "Darwin"} or os.geteuid() == 0:
        raise ActionRequired("运行与验收中心请在 Linux 或 macOS 中使用本人普通系统用户打开。")
    if type(args.port) is not int or not 1024 <= args.port <= 65535:
        raise SetupError("本机管理端口需为 1024–65535 的整数。")
    if args.open_browser and args.action != "serve":
        raise SetupError("只有 serve 打开浏览器；状态查询和保存选择不会启动页面。")
    state = path(args.state_dir)
    selected = _provided(args)
    if not selected:
        selected = None if args.action == "configure" else _saved(state)
    if selected is None:
        if args.action == "status":
            print(json.dumps({"product": "Red Magic", "status": "not_configured", "targets": [],
                              "configuration_modified": False}, ensure_ascii=False, indent=2))
            return 0
        if args.action == "serve":
            from provisioning.desk_cli import DEFAULT_STATE as desk_default
            from provisioning.audit_cli import DEFAULT_STATE as audit_default
            selected = _targets({"desk_state": desk_default, "audit_state": audit_default})
        else:
            selected = _select(args, installer)
        if selected is None:
            print("已取消；没有保存新的目录选择。")
            return 0
    from provisioning import operations_hub
    # No operation discovers arbitrary installations or creates their folders.
    if args.action == "status":
        print(json.dumps(operations_hub.snapshot(**selected), ensure_ascii=False, indent=2))
        return 0
    if not selected:
        raise ActionRequired("请至少明确选择一个本人的安装或验收目录。")
    write_json(state / "selection.json", {"schema": 1, "product": "Red Magic",
                                         "kind": "operations-selection", "targets": selected})
    if args.action == "configure":
        print("已记住所选目录。再次打开运行与验收中心即可查看；没有创建工作区或启动模型。")
        return 0
    # A scheduler must point to a durable verified release, never the .run
    # extraction directory. Resolve only inside an explicitly confirmed write.
    def save_selection(values):
        clean = _targets(values)
        write_json(state / "selection.json", {"schema": 1, "product": "Red Magic",
                                             "kind": "operations-selection", "targets": clean})
        return _selection_guard(state, clean)
    return operations_hub.run(**selected, port=args.port, open_browser=args.open_browser,
                              toolkit_resolver=lambda: installer.persist_source("client"),
                              selection_guard=_selection_guard(state, selected), selection_writer=save_selection,
                              workflow_state=state / "workflows")
