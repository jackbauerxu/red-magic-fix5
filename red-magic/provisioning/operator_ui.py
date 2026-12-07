"""Terminal entry points for the browser, full recovery and signed releases."""
from __future__ import annotations

import getpass
import os
from pathlib import Path
import stat
import sys
import warnings

from provisioning.common import ActionRequired, SetupError, path


def _input(label, *, empty=""):
    try:
        value = input(label + "（输入 q 返回）：").strip()
    except EOFError:
        return None
    return None if value.lower() in {"q", "quit", "exit"} else value or empty


def _password(*, confirm=False):
    if not sys.stdin.isatty():
        raise ActionRequired("备份恢复向导需要在交互终端隐藏输入密码。")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            first = getpass.getpass("备份密码（至少 16 字符，隐藏输入；q 返回）：")
            if first.lower() in {"q", "quit", "exit"}:
                return None
            if not 16 <= len(first) <= 1024 or any(c in first for c in "\r\n\x00"):
                raise ActionRequired("密码长度需为 16–1024 字符，且不能包含换行。")
            if confirm and first != getpass.getpass("再次输入备份密码："):
                raise ActionRequired("两次密码不一致，尚未创建备份。")
            return first
        except (EOFError, getpass.GetPassWarning):
            raise ActionRequired("无法安全隐藏输入密码，请在正常交互终端重试。") from None


def _show(value, visible, prefix=""):
    if isinstance(value, dict):
        for key, item in value.items():
            if key in {"signature", "digest", "snapshot", "ticket"}:
                continue
            if isinstance(item, (dict, list)):
                print(prefix + visible(key) + "：")
                _show(item, visible, prefix + "  ")
            else:
                label = "是" if item is True else "否" if item is False else "—" if item is None else item
                print(prefix + visible(key) + "：" + visible(label, 1000))
    elif isinstance(value, list):
        for item in value:
            _show(item, visible, prefix)
    else:
        print(prefix + visible(value, 1000))


def _confirm(choose, title):
    return choose(title, [("1", "确认执行"), ("0", "返回，保持原状")], default="0") == "1"


def _backup_choice(record, choose, visible):
    from provisioning import recovery
    rows = recovery.list_backups(record)
    if not rows:
        print("没有已登记的加密备份。可以先创建，或导入从这台服务器取得的完整备份。")
        return None
    selected = choose("选择备份", [(str(i), visible(row["created_at"]) + " · " + visible(row["filename"]))
                                   for i, row in enumerate(rows, 1)] + [("0", "返回")])
    return None if selected == "0" else rows[int(selected) - 1]


def _private_large_input(value):
    """Protect an explicitly selected large backup without reading it into RAM."""
    import easy
    item = easy._file_path(value)
    before = item.lstat()
    if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid() or before.st_nlink != 1
            or not 1 <= before.st_size <= 64 * 1024**3):
        raise ActionRequired("请选择当前用户持有的完整普通备份文件；链接或异常大小不能导入。")
    fd = os.open(item, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        after = os.fstat(fd)
        if (not stat.S_ISREG(after.st_mode) or after.st_uid != os.geteuid() or after.st_nlink != 1
                or (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino)
                or not 1 <= after.st_size <= 64 * 1024**3):
            raise ActionRequired("文件在导入前发生变化，请重新选择。")
        os.fchmod(fd, 0o600)
    finally:
        os.close(fd)
    return item


def browser(record, *, port=17644, open_browser=False):
    from provisioning import web_admin, web_extensions
    if record.get("role") != "server":
        raise ActionRequired("浏览器管理界面在多人网关服务器上运行，请选择对应服务端安装。")
    return web_admin.run(record, port=port, open_browser=open_browser,
                         extensions=web_extensions.extensions(record))


def backup_menu(record, *, choose, visible):
    from provisioning import recovery, web_extensions
    if record.get("role") != "server":
        raise ActionRequired("完整备份向导用于 Red Magic Linux 服务端；客户端和独立工作台虚拟机需要各自备份。")
    while True:
        try:
            state = recovery.status(record)
            print("\n备份与恢复：" + visible(state.get("message", state["status"])))
            if state.get("next_step"):
                print("下一步：" + visible(state["next_step"], 1000))
            selected = choose("选择操作", [("1", "创建完整加密备份"), ("2", "预览并恢复已有备份"),
                ("3", "导入原服务器的备份文件"), ("4", "查看备份文件位置"),
                ("5", "核对旧 Key 后启动验收"), ("6", "处理上次恢复中断"),
                ("7", "仅启动管理服务进行复核"), ("0", "返回")])
            if selected == "0":
                return 0
            if selected == "1":
                preview = web_extensions._create_preview(record, {}, {})
                _show(preview["summary"], visible)
                if not _confirm(choose, "确认开始备份并短暂暂停网关？"):
                    continue
                password = _password(confirm=True)
                if password is None:
                    continue
                try:
                    result = recovery.create_backup(record, password)
                finally:
                    password = None
                print("加密备份已创建：" + visible(recovery.get_backup_file(record, result["backup_id"]), 1000))
                print("请把文件复制到另一台机器，并把密码另行保存。")
            elif selected == "2":
                selected_backup = _backup_choice(record, choose, visible)
                if selected_backup is None:
                    continue
                password = _password()
                if password is None:
                    continue
                try:
                    ticket = recovery.preview_restore(record, selected_backup["backup_id"], password)
                    _show(ticket["summary"], visible)
                    if _confirm(choose, "确认把凭证、额度及账本恢复到该备份，并保持服务停止？"):
                        _show(recovery.apply_restore(record, ticket, password), visible)
                finally:
                    password = None
            elif selected == "3":
                value = _input("备份文件完整路径（可以拖入）")
                if value is not None:
                    result = recovery.import_backup(record, _private_large_input(value))
                    _show(result, visible)
                    print("文件已登记；恢复前仍需解密、校验内容并确认覆盖范围。")
            elif selected == "4":
                chosen = _backup_choice(record, choose, visible)
                if chosen:
                    print(visible(recovery.get_backup_file(record, chosen["backup_id"]), 1000))
            elif selected in {"5", "6", "7"}:
                preview_fn, apply_fn = {
                    "5": (web_extensions._activation_preview, web_extensions._activation_apply),
                    "6": (web_extensions._resume_preview, web_extensions._resume_apply),
                    "7": (web_extensions._review_preview, web_extensions._review_apply),
                }[selected]
                preview = preview_fn(record, {}, {})
                _show(preview["summary"], visible)
                if _confirm(choose, "确认执行上面这项恢复操作？"):
                    _show(apply_fn(record, preview["ticket"], {}), visible)
        except SetupError as error:
            print("下一步：" + visible(error, 1000))


def _release_file(label, maximum):
    import easy
    value = _input(label + "（可拖入文件）")
    return None if value is None else easy.protect_input_file(value, maximum=maximum)


def _configure_release(record, choose, visible):
    from provisioning import toolkit_release
    public_key = _release_file("发布者公钥 .asc 路径", 128 * 1024)
    if public_key is None:
        return
    fingerprint = _input("从发布者独立核对的完整指纹")
    if fingerprint is None:
        return
    url = _input("HTTPS 发布清单地址，直接回车仅使用本机签名包")
    if url is None:
        return
    selected = choose("工具包更新方式", [("1", "只检查版本（推荐首次使用）"),
        ("2", "自动应用已进入本机批次的合格版本"), ("3", "暂停工具包更新"), ("0", "返回")], default="1")
    if selected == "0":
        return
    mode = {"1": "check", "2": "auto", "3": "off"}[selected]
    print("固定发布者指纹：" + visible(fingerprint))
    print("发布源：" + visible(url or "仅本机签名包", 1000))
    print("策略：" + {"check": "只检查", "auto": "自动应用合格批次", "off": "暂停"}[mode])
    if not _confirm(choose, "确认信任这个发布者并保存设置？"):
        return
    _show(toolkit_release.configure(record, public_key_path=public_key,
        expected_fingerprint=fingerprint.replace(" ", "").upper(), manifest_url=url or None, mode=mode), visible)


def _apply_checked(record, result, choose, visible):
    from provisioning import toolkit_release
    print(visible(result.get("message", result.get("status")), 1000))
    for field, label in (("version", "候选版本"), ("rollout_percent", "已开放比例"), ("cohort", "本机批次")):
        if field in result:
            print(label + "：" + visible(result[field]))
    if result.get("status") != "available" or not result.get("check_id"):
        return None
    if _confirm(choose, "确认切换管理程序，保留用户和运行数据？"):
        outcome = toolkit_release.apply(record, result["check_id"])
        _show(outcome, visible)
        return "restart" if outcome.get("restart_required") else None
    return None


def _adopt_maintenance(record, choose, visible):
    import updates
    from provisioning import easy_state
    current = easy_state._fresh(record)
    if current.get("status") != "complete":
        raise ActionRequired("请先完成安装，再让定期任务使用本版程序。")
    print("将把已有安装的维护任务登记到当前工具包 " + updates.VERSION + "。")
    print("原模式、维护时间及网络规则设置保留；不会重新开户或修改用户 Key。")
    if not _confirm(choose, "确认让定期任务使用本版程序？"):
        return
    result = updates.initialize_from_installer(current["updates_state_dir"], current["state_dir"],
        expected_installation={key: current[key] for key in ("role", "identity", "target")})
    _show(result, visible)
    if result.get("status") == "enabled":
        print("本版维护程序已登记，并确认系统计划任务启用。")
    elif result.get("status") == "disabled":
        print("本版维护程序已登记，原暂停状态保留。")
    else:
        print("登记记录已保存，但计划任务尚未确认可用，请检查安装状态。")


def release_menu(record, *, choose, visible):
    from provisioning import toolkit_release, web_extensions
    while True:
        try:
            print("\n工具包自身的签名发布与分批更新")
            _show(web_extensions._release_status(record), visible)
            selected = choose("选择操作", [("1", "设置可信发布者与更新策略"),
                ("2", "检查在线发布，核对后更新"), ("3", "检查本机签名发布包，核对后更新"),
                ("4", "回退管理程序或恢复中断"), ("5", "让定期任务使用本版程序（旧版升级）"), ("0", "返回")])
            if selected == "0":
                return 0
            if selected == "1":
                _configure_release(record, choose, visible)
            elif selected == "5":
                _adopt_maintenance(record, choose, visible)
            elif selected in {"2", "3"}:
                paths = {}
                if selected == "3":
                    for field, label, maximum in (("manifest_path", "发布清单 JSON", 32768),
                        ("signature_path", "清单签名 .asc", 128 * 1024),
                        ("archive_path", "工具包源码归档 .tar.gz", 16 * 1024**2)):
                        value = _release_file(label, maximum)
                        if value is None:
                            break
                        paths[field] = value
                    if len(paths) != 3:
                        continue
                if _apply_checked(record, toolkit_release.check(record, **paths), choose, visible) == "restart":
                    return "restart"
            else:
                preview = web_extensions._rollback_preview(record, {}, {})
                _show(preview["summary"], visible)
                if _confirm(choose, "确认恢复上一版程序入口，保持用户和运行数据？"):
                    outcome = toolkit_release.rollback(record, preview["ticket"])
                    _show(outcome, visible)
                    if outcome.get("restart_required"):
                        return "restart"
        except SetupError as error:
            print("下一步：" + visible(error, 1000))
