#!/usr/bin/env python3
"""Chinese local console for the existing installer and maintenance adapters.

No public web listener, shell command interpolation, automatic model requests,
or credential-bearing diagnostics are introduced by the simple interface.
"""
from __future__ import annotations

import argparse
import datetime as dt
import os
from pathlib import Path
import platform
import re
import secrets
import shlex
import stat
import subprocess
import sys

import oneclick
import updates
from provisioning.common import ActionRequired, Journal, SetupError, lock, path, read_private, write_json
from provisioning import easy_state


VERSION = "4.26.4"
SOURCE = Path(__file__).resolve().parent
ROLE_NAMES = {"server": "Red Magic 多人网关", "native-client": "Red Magic 本机网关接入", "client": "Red Magic 独立工作台网关接入"}
COMPONENT_NAMES = {"sources": "Red Magic 组件源码", "magpie": "Red Magic 网关组件源码", "claude_cage": "Red Magic 工作台组件源码",
    "agent_route": "Red Magic 路由组件源码", "cc_gateway": "Red Magic 本机接入组件源码", "claude_cleanup": "Red Magic 清理技能源码", "claude_channels": "Red Magic 消息通道源码", "gateway_images": "Red Magic 网关运行组件",
    "images": "Red Magic 网关运行组件", "native_claude": "Red Magic 本机开发环境", "cage_application": "Red Magic 独立工作台",
    "agent_route_data": "Red Magic 独立规则包", "toolkit_release": "Red Magic 签名发布"}
STATUS_NAMES = {"updated": "已更新", "unchanged": "没有新版本", "cached": "已缓存", "synced": "源码已同步",
    "checked": "版本检查完成", "observed": "版本检查完成", "completed": "本次操作结束", "configured": "已登记配置",
    "ready": "检查通过", "enabled": "已启用", "disabled": "已暂停", "not_installed": "尚未设置",
    "not_configured": "尚未设置", "not_synced": "尚未同步", "available": "有新版本，尚未应用",
    "deferred": "暂缓，当前版本保留", "busy": "任务忙碌，稍后再试", "partial": "部分步骤未完成",
    "failed": "未完成", "error": "检查未通过", "action_required": "需要处理下面的提示",
    "rolled_back": "更新失败，已执行恢复", "rollback_failed": "恢复未完成，需要检查",
    "running": "正在执行或上次任务中断，请核对", "disabled_by_policy": "按设置跳过",
    "external_managed": "由原安装方式维护", "manual_runtime_upgrade": "应用或工作台需单独升级",
    "needs_manual_upgrade": "应用或工作台需单独升级", "unchecked": "尚未检查"}
REASONS = {
    "insufficient_disk": "可用磁盘空间不足。先整理不再需要的文件，再运行更新；程序保留旧版本。",
    "disk_space_unknown": "暂时无法确认磁盘余量。先检查磁盘或 Docker 是否正常，再重试。",
    "active_connections": "有人正在使用网关，待任务结束后再更新。",
    "active_connections_unknown": "暂时无法确认是否有人正在使用，已延后维护。",
    "failed_cli_version_held": "这个版本曾更新失败，已保留当前版本；后续新版本仍会检查。",
    "profile_changed_retry_next_run": "更新期间用户配置发生变化。已保留新配置，下次重新检查。",
    "profile_disabled_during_update": "此接入已经停用，后台更新没有重新启用它。",
    "route_publication_stale": "规则发布已经过期，等待有效的新发布后再试。",
    "existing_user_cli_not_owned": "当前开发引擎由你原来的安装方式管理，请沿用原安装方式更新。",
    "interrupted_update_needs_recovery": "上次更新中断。选择“立即更新”，程序会先核对恢复状态。",
    "cage_workbench_restart_requires_supported_update_flow": "Red Magic 独立工作台及虚拟机请使用工作台原生支持的升级流程。",
    "application_and_vm_upgrade_requires_platform_workflow": "Red Magic 独立工作台及虚拟机请使用工作台原生支持的升级流程。",
    "scheduler_program_unavailable": "这台机器缺少受支持的系统调度程序。可先手动更新，再请系统管理员配置调度环境。",
    "macos_gui_session_unavailable": "请在 Mac 桌面登录实际使用者，并在其终端重新打开菜单；不要通过 sudo 或纯 SSH 注册用户任务。",
    "systemd_user_manager_unavailable": "当前用户的系统任务管理器不可用。请在该用户正常登录会话中重试；无用户管理器的服务器可暂用手动更新。",
    "systemd_system_manager_unavailable": "服务器的 systemd 管理器不可用。请在实际支持 systemd 的主机上运行，或先使用手动更新。",
    "update_policy_changed": "执行期间维护策略发生变化，工具包更新已延后；请查看当前设置。",
    "other_components_not_ready": "其他组件仍有未完成步骤，本轮只检查工具包版本，待处理后再应用。",
    "rollout_deferred": "本安装还没进入发布者开放的批次，后续定期任务会继续核对。",
    "release_blocked": "这个工具包工件曾更新失败或被回退，保持暂停，等待新的合格发布。",
    "signature_invalid": "发布签名不符合固定发布者，请核对发布源和公钥指纹，保留当前程序。",
}


def visible(value, maximum=300):
    """Do not let local names or remote labels inject terminal controls."""
    text = str(value) if value is not None else "—"
    return "".join(c for c in text if c.isprintable() and c not in "\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069")[:maximum]


def choose(title, options, *, default=None):
    print("\n" + title)
    for key, label in options:
        print(f"  {key}. {label}")
    allowed = {str(key) for key, _ in options}
    while True:
        try:
            value = input("输入序号" + (f"，直接回车选 {default}" if default is not None else "") + "：").strip()
        except EOFError:
            return "0"
        if not value and default is not None:
            value = str(default)
        if value.lower() in {"q", "quit", "exit"}:
            return "0"
        if value in allowed:
            return value
        print("这个序号不在菜单里，请重新选择；输入 0 可返回。")


def _file_path(value):
    if not value or any(not c.isprintable() for c in value):
        raise SetupError("文件路径无效，请重新拖入文件。")
    # Accept a terminal-dragged shell-quoted filename; never evaluate it.
    direct = Path(value).expanduser()
    if direct.exists():
        return path(direct)
    try:
        pieces = shlex.split(value)
    except ValueError:
        raise SetupError("文件路径的引号不完整，请重新拖入。") from None
    if len(pieces) != 1:
        raise SetupError("每次只选择一个文件。")
    return path(Path(pieces[0]).expanduser())


def protect_input_file(value, *, maximum=32768):
    """Tighten an explicitly imported, owned regular file before reading it.

    Typical downloaded connection files are 0644. Close those permissions on
    the same open inode rather than weakening the installer's private reader.
    """
    item = _file_path(value)
    before = item.lstat()
    if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
            or before.st_nlink != 1 or before.st_size > maximum):
        raise SetupError("请选择属于当前用户的普通文件；文件类型、大小或归属不符合要求。")
    fd = os.open(item, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        after = os.fstat(fd)
        if (not stat.S_ISREG(after.st_mode) or after.st_uid != os.geteuid() or after.st_nlink != 1
                or (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino)
                or after.st_size > maximum):
            raise SetupError("文件在读取期间发生变化，请重新选择。")
        os.fchmod(fd, 0o600)
    finally:
        os.close(fd)
    read_private(item, maximum=maximum)
    return item


def connection_arguments(role):
    selected = choose("如何接入？", [("1", "导入管理员发来的连接文件（推荐）"),
        ("2", "手动填写地址和 Key"), ("0", "返回")], default="1")
    if selected == "0":
        return None
    if selected == "2":
        return []
    print("连接文件通常以 .connection.json 结尾。可以拖入终端；其中的 Key 不会显示。")
    print("导入时会把你所选文件的权限收紧为仅本人可读写。")
    while True:
        try:
            raw = input("连接文件（输入 0 返回）：").strip()
        except EOFError:
            return None
        if raw == "0":
            return None
        try:
            filename = protect_input_file(raw)
            args = oneclick.parser().parse_args([role, "--connection", str(filename)])
            oneclick.load_connection(args)
            return ["--connection", str(filename)]
        except (OSError, SetupError, ValueError, oneclick.configure_client.ClientError, oneclick.cage.CageError):
            print("这个文件暂时无法导入。请检查是否是管理员发来的完整连接文件、属于当前用户，并重新选择。")


def local_gateway_install():
    print("\nRed Magic 将在本机独立虚拟机中部署网关；已有同一任务时继续原安装。")
    print("准备好：代理节点、获授权的 Anthropic API Key、API 子域名和 Cloudflare Token。")
    print("首次安装无需先准备网关连接文件；向导会在网关部署完成后生成。")
    return oneclick.main(["local-server", "--simple"])


def personal_install():
    """The everyday entry has no intermediate maintenance menu."""
    return oneclick.main(["personal", "--simple", "--action", "use"])


def personal_settings():
    from provisioning import personal_client
    record = personal_client.read_installation()
    if record is None:
        print("个人入口尚未准备。返回首页选择“在这台电脑使用”，会自动引导安装与本人登录。")
    elif record.get("last_project"):
        print("上次项目：" + visible(record["last_project"]))
    selected = choose("Red Magic · 设置、备份与验收", [
        ("1", "选择另一个本机项目"), ("2", "只准备或更新个人入口"),
        ("3", "检查本人登录状态"), ("4", "重新登录自己的账户"),
        ("5", "使用前清理（macOS）"), ("6", "手机消息接入（可选）"),
        ("7", "项目备份与恢复"), ("8", "首次使用验收"),
        ("9", "运行与验收中心（浏览器）"), ("0", "返回")], default="0")
    if selected == "0":
        return 0
    if selected == "5":
        return oneclick.main(["cleanup", "--simple"])
    if selected == "6":
        return oneclick.main(["channels", "--simple"])
    if selected == "7":
        return project_recovery_menu()
    if selected == "8":
        return acceptance_menu()
    if selected == "9":
        return oneclick.main(["operations", "--open-browser"])
    action = {"1": "choose-project", "2": "install", "3": "status", "4": "login"}[selected]
    return oneclick.main(["personal", "--simple", "--action", action])


def project_recovery_menu():
    selected = choose("项目备份与恢复", [
        ("1", "创建项目加密备份"), ("2", "恢复到新的文件夹"),
        ("3", "运行文件恢复演练"), ("4", "查看项目备份"), ("0", "返回")], default="1")
    if selected == "0":
        return 0
    action = {"1": "backup", "2": "restore", "3": "drill", "4": "list"}[selected]
    return oneclick.main(["project-recovery", "--simple", "--action", action])


def acceptance_menu():
    selected = choose("首次使用验收", [
        ("1", "开始单人验收"), ("2", "记录本人完成的实际任务"),
        ("3", "记录断线后的重新连接"), ("4", "验证文件恢复"),
        ("5", "查看验收结果和待办"), ("0", "返回")], default="1")
    if selected == "0":
        return 0
    action = {"1": "begin", "2": "record-task", "3": "record-reconnect", "4": "drill", "5": "status"}[selected]
    command = ["acceptance", "--simple", "--action", action]
    if action == "record-reconnect":
        kind = choose("这次实际重新打开的是？", [
            ("1", "本机个人项目"), ("2", "SSH 远程工作区的原活动会话"), ("0", "返回")], default="1")
        if kind == "0":
            return 0
        command.extend(["--reconnect-kind", "ssh-tmux" if kind == "2" else "personal-reopen"])
    return oneclick.main(command)


def administrator_menu(*, has_installations=False):
    options = [("1", "创建多人 API 网关")]
    options.extend([("4", "客户消息记录与告警中心"), ("5", "接入受管桌面工作区")])
    if has_installations:
        options.append(("2", "管理已有网关及接入"))
    if platform.system() == "Linux":
        options.append(("3", "在这台开发机准备个人远程工作区"))
    else:
        print("个人远程工作区请在自己的 Linux VPS 或虚拟机内准备；这台电脑从首页第 2 项连接。")
    options.append(("0", "返回"))
    selected = choose("管理员功能（仅在需要时使用）", options,
                      default="2" if has_installations else "0")
    if selected == "0":
        return 0
    if selected == "2":
        return "manage"
    if selected == "4":
        return oneclick.main(["audit"])
    if selected == "5":
        return oneclick.main(["desk"])
    if selected == "3":
        print("请在你拥有的 VPS 或虚拟机内，以日常开发用户运行；项目与任务将在这台机器保存和执行。")
        return oneclick.main(["workspace-host", "--simple", "--action", "prepare"])
    return administrator_install()


def gateway_client_install():
    selected = choose("怎样接入已有网关？", [
        ("1", "直接在这台电脑使用（推荐）"),
        ("2", "在独立虚拟机工作台使用"), ("0", "返回")], default="1")
    if selected == "0":
        return 0
    role = "native-client" if selected == "1" else "client"
    connection = connection_arguments(role)
    if connection is None:
        return 0
    return oneclick.main([role, "--simple", *connection])


def administrator_install():
    selected = choose("在哪里创建网关？", [
        ("1", "这台电脑的独立虚拟机（自动创建）"),
        ("2", "已有 Linux 服务器"), ("0", "返回")], default="1")
    if selected == "1":
        return local_gateway_install()
    if selected == "2":
        print("登录你管理的 Linux 服务器，把安装包放到服务器后运行：")
        print("  sudo bash ./Red-Magic-Setup.run --server --simple")
        print("服务端向导会询问域名、Cloudflare 凭证及获授权的上游 API Key。")
    return 0


def install_new(*, has_installations=False):
    if os.geteuid() == 0:
        options = [("1", "管理员创建网关服务器")]
        options.append(("a", "客户消息记录与告警中心"))
        if has_installations:
            options.append(("m", "管理已有网关"))
        options.append(("0", "退出"))
        selected = choose("Red Magic · 管理员入口", options, default="m" if has_installations else "1")
        if selected == "0":
            return None
        if selected == "m":
            return "manage"
        if selected == "a":
            return oneclick.main(["audit"])
        print("\n准备好：API 子域名、Cloudflare API Token、获授权的 Anthropic API Key。")
        print("地址和密钥由向导询问，其余使用推荐设置；密钥输入时不会显示。")
        return oneclick.main(["server", "--simple"])
    options = [
        ("1", "在这台电脑使用（推荐）"),
        ("2", "打开我的远程工作区"),
        ("3", "导入团队连接文件"),
        ("w", "运行与验收中心（浏览器）"),
        ("a", "管理员功能（可选）"),
        ("s", "设置、备份与验收")]
    options.append(("0", "退出"))
    selected = choose("你要怎样使用 Red Magic？", options, default="1")
    if selected == "0":
        return None
    if selected == "a":
        return administrator_menu(has_installations=has_installations)
    if selected == "s":
        return personal_settings()
    if selected == "w":
        return oneclick.main(["operations", "--open-browser"])
    if selected == "1":
        return personal_install()
    if selected == "2":
        return oneclick.main(["workspace", "--simple"])
    return gateway_client_install()


def _status_name(value):
    return STATUS_NAMES.get(value, "需要查看详情")


def show_summary(record):
    result = easy_state.summary(record)
    print(f"\n当前安装：{ROLE_NAMES[record['role']]} · {visible(record['name'])}")
    print("上次安装：" + visible(result.get("installation_label", result.get("installation_status"))))
    if result.get("current_stage"):
        print("所在步骤：" + visible(result["current_stage"]))
    guidance = result.get("installation_guidance")
    if isinstance(guidance, dict):
        print(visible(guidance.get("message")))
        print("下一步：" + visible(guidance.get("next_step")))
    if record.get("runtime_prepared") and record["status"] != "complete":
        print("运行环境已准备，维护任务待处理；可以检查连接。")
    print("当前连接：尚未检查，选择“检查是否能用”获取本次结果。")
    info = result.get("updates", {})
    mode = {"auto": "自动更新", "check": "只检查版本", "off": "已暂停"}.get(info.get("mode"), "尚未设置")
    if info.get("mode") in {"auto", "check"}:
        mode += " · 任务已启用" if info.get("scheduler_active") is True else " · 任务尚未确认启用"
    print("定期维护：" + mode)
    if type(info.get("hour")) is int and type(info.get("minute")) is int:
        print(f"维护时间：本机 {info['hour']:02d}:{info['minute']:02d} 起，按调度规则错峰")
    if info.get("last_status"):
        print("最近更新：" + _status_name(info["last_status"]))
    return result


def show_details(record):
    result = show_summary(record)
    plan = record["plan"]
    current = result.get("current_config")
    if current and current.get("status") == "configured":
        print("当前本机配置（已读取，尚未联网鉴权）：")
        for title, key in (("入口地址", "endpoint"), ("模型", "model"), ("隐私模式", "privacy")):
            if current.get(key) is not None:
                print("  " + title + "：" + visible(current[key]))
    elif current:
        print("当前本机配置：" + visible(current.get("message", "尚未核验")))
        if current.get("next_step"):
            print("下一步：" + visible(current["next_step"]))
    print(visible(result.get("plan_label", "安装计划（历史记录，不代表当前配置）")))
    for title, value in (("安装时入口", plan.get("url") or plan.get("domain")),
                          ("安装时模型", plan.get("model")), ("安装记录", record["state_dir"]),
                          ("管理程序", record.get("toolkit_directory"))):
        if value:
            print(title + "：" + visible(value))
    info = result.get("updates", {})
    if info.get("message"):
        print("维护提示：" + visible(info["message"]))
    if info.get("schedule_reason") in REASONS:
        print("下一步：" + REASONS[info["schedule_reason"]])
    for component in info.get("components", []):
        print("  " + COMPONENT_NAMES.get(component.get("component"), "维护步骤") + "：" + _status_name(component.get("status")))
        if component.get("reason") in REASONS:
            print("    " + REASONS[component["reason"]])
    print("这里显示的安装记录不代替一次实时连接检查。")


def show_check(record):
    print("\n正在执行当前环境支持的连接或工作台检查，不会发送模型推理请求……", flush=True)
    result = easy_state.check_connection(record)
    print(visible(result.get("message", _status_name(result.get("status")))))
    if result.get("checked_at"):
        print("检查时间：" + visible(result["checked_at"]))
    for title, key in (("本次核验入口", "endpoint"), ("本次核验模型", "model"), ("当前隐私模式", "privacy")):
        if result.get(key) is not None:
            print(title + "：" + visible(result[key]))
    if result.get("next_step"):
        print("下一步：" + visible(result["next_step"]))
    if result.get("scope") == "workbench":
        print("本次确认工作台配置状态；网关模型调用仍需在实际客户端核验。")
    return result


def _policy_matches(record, policy):
    if any(policy.get(key) != record[key] for key in ("role", "identity", "target")):
        raise ActionRequired("更新任务属于另一安装或用户，已停止操作。请返回并选择正确的安装，保留原配置。")
    return policy


def _ensure_policy(record):
    directory = path(record["updates_state_dir"])
    if (directory / "policy.json").exists():
        _policy_matches(record, updates.load_policy(directory))
        return
    if record["status"] != "complete":
        raise ActionRequired("请先选择“继续上次安装”，完成必要步骤后再设置更新。")
    print("此安装尚未设置定期维护。本次先建立手动维护入口；可在“自动更新设置”中开启定时任务。")
    result = updates.initialize_from_installer(directory, record["state_dir"], mode="off")
    if result.get("status") != "disabled":
        raise ActionRequired("维护入口还需处理，请查看安装信息中的调度状态。")


def show_update_report(report):
    print("\n更新结果：" + _status_name(report.get("status")))
    for component in report.get("components", []):
        print("  " + COMPONENT_NAMES.get(component.get("component"), "维护步骤") + "：" + _status_name(component.get("status")))
        reason = component.get("reason")
        if reason in REASONS:
            print("    " + REASONS[reason])
        elif reason and isinstance(reason, str) and re.fullmatch(r"[a-z0-9_]{1,120}", reason):
            print("    诊断编号：" + reason)
        for source in component.get("results", []):
            print("    " + COMPONENT_NAMES.get(source.get("component"), "源码仓库") + "：" + _status_name(source.get("status")))
    print("源码同步、运行组件升级和独立规则导出分别计入上述结果。")


def update_now(record, *, check_only=False):
    _ensure_policy(record)
    if not check_only and record["role"] == "server":
        choice = choose("网关更新可能短暂重启服务。现在执行？", [
            ("1", "现在更新"), ("2", "本次只检查版本"), ("0", "返回")], default="2")
        if choice == "0":
            return None
        check_only = choice == "2"
    print("\n正在" + ("检查版本" if check_only else "更新；下载及校验可能需要几分钟") + "……", flush=True)
    report = updates.run_updates(record["updates_state_dir"], action="check" if check_only else "apply")
    show_update_report(report)
    return report


def _ask_time(hour, minute):
    while True:
        try:
            value = input(f"每天几点维护？本机时间 HH:MM [{hour:02d}:{minute:02d}]：").strip()
        except EOFError:
            return None
        if value in {"0", "q"}:
            return None
        if not value:
            return hour, minute
        if re.fullmatch(r"[0-9]{1,2}:[0-9]{2}", value):
            h, m = map(int, value.split(":"))
            if 0 <= h < 24 and 0 <= m < 60:
                return h, m
        print("请输入 00:00 至 23:59，例如 03:30；输入 0 返回。")


def update_settings(record):
    choice = choose("自动更新设置", [("1", "自动同步并更新（推荐）"),
        ("2", "只检查新版本"), ("3", "暂停定期任务"), ("0", "返回")], default="1")
    if choice == "0":
        return None
    mode = {"1": "auto", "2": "check", "3": "off"}[choice]
    directory = path(record["updates_state_dir"])
    exists = (directory / "policy.json").exists()
    previous = _policy_matches(record, updates.load_policy(directory)) if exists else {"hour": 3, "minute": 30}
    when = (previous["hour"], previous["minute"])
    if mode != "off":
        zone = dt.datetime.now().astimezone().tzname() or "本机时区"
        print("按这台机器的时区执行：" + visible(zone) + "。")
        when = _ask_time(*when)
        if when is None:
            return None
    if exists:
        result = updates.reconfigure(directory, mode=mode, hour=when[0], minute=when[1])
    else:
        if record["status"] != "complete":
            raise ActionRequired("请先继续并完成安装，然后设置定期任务。")
        result = updates.initialize_from_installer(directory, record["state_dir"], mode=mode, hour=when[0], minute=when[1])
    if result.get("status") == "enabled":
        print("已保存并确认任务启用：" + ("自动更新" if mode == "auto" else "只检查新版本") + f"，本机 {when[0]:02d}:{when[1]:02d} 起。")
    elif result.get("status") == "disabled":
        print("定期任务已暂停；仍可选择“立即更新”。")
    else:
        print("设置已经保存，但系统任务尚未确认启用或停用。请查看安装信息；不要把这条提示当作成功。")
        reason = result.get("schedule", {}).get("reason")
        if reason in REASONS:
            print("下一步：" + REASONS[reason])
    return result


def _resume_arguments(record):
    role, plan = record["role"], record["plan"]
    args = [role, "--simple"]
    if role == "server":
        return [*args, "--root", plan["root"]]
    args.extend(["--state-dir", record["state_dir"], "--user", plan["user"],
                 "--url", plan["url"], "--model", plan["model"]])
    keys = {"native-client": (("profile_state", "--profile-state-dir"), ("bin_dir", "--bin-dir")),
            "client": (("config", "--cage-config"), ("binding_state", "--binding-state-dir"))}
    for key, flag in keys[role]:
        if plan.get(key):
            args.extend([flag, plan[key]])
    return args


def continue_installation(record):
    record = easy_state.read_installation(record["state_dir"])
    if record["status"] == "complete":
        print("已有安装记录已完成。要核验当前可用性，选择“检查是否能用”。")
        return 0
    if record.get("runtime_prepared"):
        return finish_maintenance(record)
    args = _resume_arguments(record)
    print("将按原安装计划继续；需要的密钥仍通过隐藏输入提供。")
    return oneclick.main(args)


def finish_maintenance(record):
    """Finish the failed scheduler stage without reinstalling any profile.

    In particular, do not cache a Key for a long-running resume and then write
    it back over a user's concurrent rotation. This path never writes a Key.
    """
    with lock(record["state_dir"]):
        current = easy_state.read_installation(record["state_dir"])
        if (not current.get("runtime_prepared") or current["status"] == "complete"
                or any(current[key] != record[key] for key in ("role", "identity", "target"))):
            raise ActionRequired("安装状态已经改变，请返回后重新选择该安装。")
        directory = path(current["updates_state_dir"])
        if (directory / "policy.json").exists():
            _policy_matches(current, updates.load_policy(directory))
        checked = easy_state.check_connection(current)
        required = "configured" if current["role"] == "client" else "ready"
        if checked.get("status") != required:
            print(visible(checked.get("message", "当前接入尚未通过检查。")))
            if checked.get("next_step"):
                print("下一步：" + visible(checked["next_step"]))
            raise ActionRequired("请先处理当前接入问题，再继续完成维护任务登记。")
        journal = Journal(current["state_dir"], current["role"], current["identity"])
        toolkit = oneclick.persist_source("server" if current["role"] == "server" else "client")
        journal.data["toolkit_directory"] = toolkit
        result = dict(journal.data["summary"])
        result["toolkit_directory"] = toolkit
        result = oneclick.finalize_console(journal, result)
        args = oneclick.parser().parse_args([current["role"], "--simple"])
        result = oneclick.finalize_updates(journal, args, result, state_dir=directory)
        oneclick.show_simple_summary(current["role"], result)
        return 0


def export_diagnostics(record):
    """Export only the state adapter's explicitly public snapshot, never logs."""
    result = easy_state.summary(record)
    report = {"format": "claude-gateway-safe-diagnostics-v1", "kit_version": VERSION,
              "created_at": dt.datetime.now(dt.timezone.utc).isoformat(),
              "installation": result, "inference_tested": False,
              "raw_logs_included": False, "credentials_included": False}
    target = path(record["state_dir"]) / "diagnostics" / ("check-" + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S") + "-" + secrets.token_hex(3) + ".json")
    write_json(target, report)
    print("诊断文件已生成，权限为仅本人可读写：")
    print("  " + visible(target, 1000))
    print("包含安装和更新状态，不含 Key、原始日志或提示词；文件没有自动发送给任何人。")
    return target


def user_limits(record):
    from provisioning import easy_admin, easy_add_user, easy_admin_ui
    try:
        return easy_admin_ui.run(record, choose=choose, visible=visible)
    except (easy_admin.EasyAdminError, easy_add_user.EasyAddUserError) as error:
        # These facades expose only their fixed public guidance; an unknown
        # backend exception still follows the generic outer console boundary.
        raise ActionRequired(str(error)) from None


def start_native(record):
    if not record.get("runtime_prepared", record["status"] == "complete"):
        raise ActionRequired("请先继续完成安装，再启动 Red Magic。")
    print("选择要开发的项目文件夹，可以直接拖入目录。开始实际任务后，按上游账户正常计量。")
    while True:
        try:
            value = input("项目文件夹 [" + visible(Path.cwd(), 1000) + "]，输入 0 返回：").strip()
        except EOFError:
            return 0
        if value == "0":
            return 0
        try:
            project = _file_path(value) if value else path(Path.cwd())
            if not project.is_dir():
                raise SetupError("项目位置不是目录。")
            break
        except (OSError, SetupError):
            print("没有找到可用的项目目录，请重新选择。")
    from provisioning import pre_use_cleanup
    pre_use_cleanup.ensure_before_use(argparse.Namespace(pre_use_cleanup="auto", no_prompt=False), oneclick)
    result = subprocess.run([sys.executable, "-E", "-s", str(SOURCE / "integrations/cc_gateway.py"),
        "--state-dir", record["target"]["profile_state"], "run", record["name"]], cwd=project, check=False)
    if result.returncode:
        print("Red Magic 已退出，退出码：" + str(result.returncode) + "。可用“检查是否能用”核验接入。")
    return result.returncode


def maintenance(record):
    from provisioning import operator_ui
    while True:
        record = easy_state.read_installation(record["state_dir"])
        show_summary(record)
        options = [("1", "检查是否能用"), ("2", "立即更新"), ("3", "自动更新设置"),
            ("4", "继续上次未完成的安装"), ("5", "查看安装信息"), ("6", "导出诊断文件")]
        if record["role"] == "native-client":
            options.append(("7", "启动 Red Magic"))
        elif record["role"] == "server":
            options.append(("7", "管理用户、额度和连接文件"))
            options.extend([("b", "打开浏览器管理界面"), ("r", "完整备份与恢复向导")])
        if os.geteuid() != 0:
            options.append(("l", "在本机虚拟机部署网关（新建或继续）"))
            options.append(("c", "使用前清理（macOS）"))
        options.append(("t", "工具包签名发布与分批更新"))
        options.extend([("8", "只检查新版本"), ("9", "返回安装选择"), ("0", "退出")])
        selected = choose("选择操作", options)
        if selected in {"0", "9"}:
            return selected
        try:
            if selected == "1": show_check(record)
            elif selected == "2": update_now(record)
            elif selected == "3": update_settings(record)
            elif selected == "4": continue_installation(record)
            elif selected == "5": show_details(record)
            elif selected == "6": export_diagnostics(record)
            elif selected == "7" and record["role"] == "native-client": start_native(record)
            elif selected == "7": user_limits(record)
            elif selected == "8": update_now(record, check_only=True)
            elif selected == "b" and record["role"] == "server": operator_ui.browser(record)
            elif selected == "r" and record["role"] == "server": operator_ui.backup_menu(record, choose=choose, visible=visible)
            elif selected == "l" and os.geteuid() != 0: local_gateway_install()
            elif selected == "c" and os.geteuid() != 0: oneclick.main(["cleanup", "--simple"])
            elif selected == "t":
                if operator_ui.release_menu(record, choose=choose, visible=visible) == "restart":
                    print("程序已切换，请重新运行 red-magic 打开当前版本。")
                    return "0"
        except ActionRequired as error:
            print("\n下一步：" + visible(error))
        except Exception as error:
            print("\n这次操作未完成。请先查看安装信息或导出诊断，不要删除原安装目录。")
            reason = getattr(error, "reason", None)
            if reason in REASONS:
                print(REASONS[reason])
            else:
                print("诊断类型：" + visible(type(error).__name__))


def prepare_menu_entry(record):
    """Give an older completed installation the new persistent console too.

    Opening the new installer need not replay account or runtime setup just
    to obtain cgk. No deployment, profile, credentials or schedule is changed.
    """
    from provisioning import easy_entry
    toolkit = record.get("toolkit_directory")
    try:
        toolkit = oneclick.persist_source("server" if record["role"] == "server" else "client")
        result = easy_entry.ensure_shortcut(toolkit, role=record["role"])
    except Exception:
        result = {"status": "action_required"}
    command = oneclick._console_command({"console": result}, role=record["role"],
        state_dir=record["state_dir"], toolkit_directory=toolkit)
    if command:
        if result.get("status") != "ready":
            print("快捷入口尚未建立，可使用已核验的完整程序路径。")
        print("下次打开此安装的管理菜单：" + command)
    else:
        print("快捷入口暂时无法建立；当前菜单仍可使用，原安装保留。")
    return result


def parser():
    p = argparse.ArgumentParser(description="Red Magic 4.26.4 中文操作台；默认打开数字菜单")
    p.add_argument("--version", action="version", version=VERSION)
    p.add_argument("--state-dir", type=Path, help="自定义过路径时指定一键安装记录目录")
    p.add_argument("--port", type=int, default=17644, help="浏览器后台的本机端口，默认 17644")
    p.add_argument("--open-browser", action="store_true", help="web 模式中打开这台机器的本地浏览器")
    p.add_argument("--startup-updates", choices=("auto", "off"), default="auto",
                   help="启动默认在后台检查上游更新，复用最近检查结果；off 跳过本次后台检查")
    p.add_argument("command", choices=("menu", "status", "web", "backup", "releases"), default="menu", nargs="?",
                   help="menu 中文菜单；status 只读状态；web 浏览器后台；backup 完整备份；releases 签名更新")
    return p


def main(argv=None, *, startup=False):
    args = parser().parse_args(argv)
    os.umask(0o077)
    if args.command != "status" and not sys.stdin.isatty():
        print("简单菜单需要交互终端。请在终端运行 red-magic；自动化仍使用明确的安装或 updates 命令。", file=sys.stderr)
        return 2
    if not 1024 <= args.port <= 65535:
        print("浏览器端口需为 1024–65535 的整数。", file=sys.stderr)
        return 2
    if platform.system() not in {"Linux", "Darwin"} or platform.system() == "Darwin" and os.geteuid() == 0:
        print("简单模式支持 Linux 和 macOS；Mac 请用实际使用者运行，不要 sudo。", file=sys.stderr)
        return 2
    try:
        print("Red Magic 4.26.4 · 中文简单模式")
        if startup:
            from provisioning import startup_updates
            startup_updates.prepare_entry(args)
        while True:
            found = easy_state.discover(explicit=args.state_dir)
            records = found["installations"]
            for issue in found.get("issues", [])[:6]:
                print("一处安装记录暂时无法读取，请核对归属和权限：" + visible(issue.get("path")))
            if args.command == "status":
                personal_record = None
                if not args.state_dir and os.geteuid() != 0:
                    from provisioning import personal_client
                    personal_record = personal_client.read_installation()
                    if personal_record is not None:
                        print("个人使用：" + ("上次安装已完成" if personal_record.get("status") == "complete" else "有待继续的安装"))
                        print("这是安装记录；当前登录状态可在个人菜单里检查。")
                for record in records:
                    show_details(record)
                if not records and personal_record is None:
                    print("没有找到当前用户可管理的一键安装记录。自定义路径可用 --state-dir 指定。")
                return 1 if found.get("issues") else 0
            if args.state_dir and not records:
                print("指定的安装记录不可用。没有创建或接管该目录。")
                return 1
            if args.command != "menu" and not records:
                print("这个管理入口需要已有安装。请先运行默认安装菜单，完成后再打开。")
                return 1
            if args.command == "menu" and not args.state_dir:
                action = install_new(has_installations=bool(records))
                if action is None:
                    return 0
                if action != "manage":
                    continue
            if len(records) == 1:
                selected = "1"
            elif records:
                options = [(str(i), ROLE_NAMES[r["role"]] + " · " + visible(r["name"])) for i, r in enumerate(records, 1)]
                options.append(("0", "返回" if args.command == "menu" and not args.state_dir else "退出"))
                selected = choose("选择要管理的安装", options)
            else:
                selected = "n"
            if selected == "0":
                if args.command == "menu" and not args.state_dir:
                    continue
                return 0
            if selected == "n":
                if install_new() is None:
                    return 0
                continue
            current = records[int(selected) - 1]
            prepare_menu_entry(current)
            if startup and args.startup_updates == "auto" and args.command in {"menu", "web"}:
                from provisioning import startup_updates
                startup_updates.refresh_selected_installation(current)
            if args.command != "menu":
                from provisioning import operator_ui
                if args.command == "web":
                    operator_ui.browser(current, port=args.port, open_browser=args.open_browser)
                elif args.command == "backup":
                    operator_ui.backup_menu(current, choose=choose, visible=visible)
                else:
                    operator_ui.release_menu(current, choose=choose, visible=visible)
                return 0
            outcome = maintenance(current)
            if outcome == "0":
                return 0
            if args.state_dir:
                args.state_dir = None
    except KeyboardInterrupt:
        print("\n操作已中断。下次打开相同入口，可以查看记录并继续。", file=sys.stderr)
        return 130
    except SetupError as error:
        print("下一步：" + visible(error, 1000), file=sys.stderr)
        return 1
    except Exception as error:
        print("操作台暂时无法继续，请检查安装记录和文件权限。诊断类型：" + visible(type(error).__name__), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main(startup=True))
