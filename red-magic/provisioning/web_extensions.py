"""Reviewed browser forms for recovery and pinned toolkit releases.

HTTP supplies opaque IDs and field values, never file paths or function names.
Only these code-defined operations are registered with the local web console.
"""
from __future__ import annotations

from pathlib import Path
import re
import tempfile

from provisioning.common import ActionRequired, SetupError, write_private


PASSWORD = {"name": "passphrase", "label": "备份密码（至少 16 字符）", "type": "password", "required": True}
BACKUP_PAGE_SIZE = 100


def _password(values):
    value = values.get("passphrase") if isinstance(values, dict) else None
    if not isinstance(value, str) or not 16 <= len(value) <= 1024 or any(c in value for c in "\r\n\x00"):
        raise ActionRequired("请输入至少 16 字符且不含换行的备份密码。")
    return value


def _backup_status(record):
    from provisioning import recovery
    state = recovery.status(record)
    rows = recovery.list_backups(record)
    visible = rows[:BACKUP_PAGE_SIZE]
    return {"状态": state.get("message", state["status"]), "下一步": state.get("next_step"),
            "备份范围": "同一服务器的网关运行数据和受控安装记录；不包含客户端或 Red Magic 独立工作台虚拟机。",
            "已有备份数": len(rows), "恢复后自动更新": "恢复后保持暂停，验收后再启用。",
            "列表范围": "显示最近 " + str(len(visible)) + " 份，共 " + str(len(rows)) + " 份。",
            "较早备份": ("恢复时可填写已登记备份的完整文件名；从 Red Magic 菜单打开完整备份与恢复向导，选择 4 查看所有备份名称和位置，较早文件可用 SFTP 取回。"
                         if len(rows) > BACKUP_PAGE_SIZE else "所有已登记备份均已显示。"),
            "downloads": [{"id": row["backup_id"], "label": "下载 " + row["filename"]} for row in visible],
            "备份列表": [{"文件": row["filename"], "时间": row["created_at"], "字节数": row["bytes"]} for row in visible]}


def _backup_choices(record):
    from provisioning import recovery
    rows = recovery.list_backups(record)
    fields = [{"name": "backup_id", "label": "选择已登记的加密备份", "type": "select", "required": True,
               "options": [{"value": row["backup_id"], "label": row["created_at"] + " · " + row["filename"]}
                           for row in rows[:BACKUP_PAGE_SIZE]]}]
    if len(rows) > BACKUP_PAGE_SIZE:
        fields.append({"name": "backup_filename", "label": "较早备份的完整文件名（可留空；填写时以此项为准）",
                       "type": "text", "required": False})
    return fields


def _create_preview(record, values, secrets):
    from provisioning import recovery
    return {"summary": {"操作": "创建加密完整备份", "范围与检查": recovery.prepare_backup(record),
                        "影响": "为了取得一致快照，运行中的网关会短暂停止。备份完成后恢复原服务状态。",
                        "保存": "下载加密文件另存一份，密码另行保管。"}, "ticket": {"kind": "create-backup"}}


def _create_apply(record, ticket, secrets):
    from provisioning import recovery
    if ticket != {"kind": "create-backup"}:
        raise ActionRequired("备份确认已失效，请重新预览。")
    password = _password(secrets)
    if password != secrets.get("passphrase_confirm"):
        raise ActionRequired("两次备份密码不一致，尚未创建备份。请重新输入。")
    result = recovery.create_backup(record, password)
    return {key: result[key] for key in ("status", "backup_id", "filename", "bytes", "created_at", "message", "inference_tested") if key in result}


def _restore_preview(record, values, secrets):
    from provisioning import recovery
    backup_id = values.get("backup_id")
    filename = values.get("backup_filename", "")
    if filename:
        if not isinstance(filename, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,200}", filename):
            raise ActionRequired("请输入已登记备份的完整文件名，不要填写目录或其他路径。")
        matches = [row for row in recovery.list_backups(record) if row["filename"] == filename]
        if len(matches) != 1:
            raise ActionRequired("没有唯一匹配的已登记备份，请核对完整文件名后重试。")
        backup_id = matches[0]["backup_id"]
    ticket = recovery.preview_restore(record, backup_id, _password(secrets))
    return {"summary": ticket["summary"], "ticket": ticket}


def _restore_apply(record, ticket, secrets):
    from provisioning import recovery
    return recovery.apply_restore(record, ticket, _password(secrets))


def _activation_preview(record, values, secrets):
    from provisioning import recovery
    state = recovery.status(record)
    if state["status"] not in {"restored_stopped", "rolled_back_stopped", "activation_failed", "review_ready"} or not state.get("transaction_id"):
        raise ActionRequired("当前没有等待启动验收的恢复事务，请先查看恢复状态。")
    return {"summary": {"操作": "启动恢复后的网关并验收", "事务": state["transaction_id"],
                        "凭证影响": "备份中的旧 Key、权限和额度可能重新有效。请先核对用户列表；需要停用或换 Key 时，先选择仅启动管理服务进行复核。",
                        "验收": "核验本地权限和入口鉴权后再开放公网连接器；不会调用模型推理。"},
            "ticket": {"transaction_id": state["transaction_id"]}}


def _review_preview(record, values, secrets):
    from provisioning import recovery
    state = recovery.status(record)
    if state["status"] not in {"restored_stopped", "rolled_back_stopped", "activation_failed", "review_failed", "review_ready"} or not state.get("transaction_id"):
        raise ActionRequired("当前没有等待复核的恢复事务，请先查看最新恢复状态。")
    return {"summary": {"操作": "仅启动管理服务进行复核", "事务": state["transaction_id"],
                        "开放范围": "仅启动 Red Magic 网关管理服务；网关入口和公网连接器保持停止。先核验受控配置和实际端口、网络。",
                        "下一步": "完成后返回用户页面，核对或停用用户、调整额度、轮换网关 Key。确认无误后再单独启动入口验收。",
                        "自动更新": "维持暂停。"}, "ticket": {"transaction_id": state["transaction_id"]}}


def _review_apply(record, ticket, secrets):
    from provisioning import recovery
    return recovery.prepare_review(record, expected_transaction_id=ticket["transaction_id"])


def _activation_apply(record, ticket, secrets):
    from provisioning import recovery
    return recovery.activate_restored(record, acknowledge_old_credentials=True,
                                      expected_transaction_id=ticket["transaction_id"])


def _resume_preview(record, values, secrets):
    from provisioning import recovery
    state = recovery.status(record)
    if state["status"] not in {"interrupted", "rollback_failed"} or not state.get("transaction_id"):
        raise ActionRequired("当前没有需要处理的中断恢复，请查看最新状态。")
    return {"summary": {"操作": "处理未完成的恢复", "事务": state["transaction_id"],
                        "方式": "数据替换阶段中断时保守回退到恢复前检查点；复核或启动验收阶段中断时关闭服务并保留已经完成的用户、Key 和账本修正。自动更新保持暂停。"},
            "ticket": {"transaction_id": state["transaction_id"]}}


def _resume_apply(record, ticket, secrets):
    from provisioning import recovery
    return recovery.resume(record, expected_transaction_id=ticket["transaction_id"])


def _release_status(record):
    from provisioning import toolkit_release
    result = toolkit_release.status(record)
    return {"状态": result.get("message", result.get("status")), "已配置发布者": result.get("configured", False),
            "当前版本": result.get("current_version"), "发布源": result.get("source"),
            "固定指纹": result.get("fingerprint"), "更新策略": result.get("mode"),
            "本机批次": result.get("cohort"), "可以回退": result.get("rollback_available", False),
            "定期任务程序版本": result.get("scheduler_version"),
            "定期任务登记": result.get("scheduler_message"),
            "说明": "分批比例由发布者签名指定；自动更新还需总维护和工具包策略同时允许。"}


def _configuration(values):
    if not isinstance(values, dict) or set(values) != {"public_key", "fingerprint", "manifest_url", "mode"}:
        raise ActionRequired("发布者配置字段不完整，请重新填写。")
    key = values["public_key"]
    fingerprint = values["fingerprint"].replace(" ", "").upper() if isinstance(values["fingerprint"], str) else ""
    url = values["manifest_url"]
    mode = values["mode"]
    if (not isinstance(key, str) or len(key) > 128 * 1024 or not key.lstrip().startswith("-----BEGIN PGP PUBLIC KEY BLOCK-----")
            or "PRIVATE KEY" in key or not re.fullmatch(r"(?:[A-F0-9]{40}|[A-F0-9]{64})", fingerprint)
            or not isinstance(url, str) or len(url) > 2048 or mode not in {"auto", "check", "off"}):
        raise ActionRequired("请提供公开发布密钥、完整指纹、有效更新地址和策略；私钥不要粘贴到这里。")
    if url and (not url.startswith("https://") or any(ord(c) < 33 for c in url)):
        raise ActionRequired("在线发布清单必须使用 HTTPS 地址；留空表示仅使用本机签名包。")
    return {"public_key": key, "fingerprint": fingerprint, "manifest_url": url, "mode": mode}


def _configure_preview(record, values, secrets):
    from provisioning import toolkit_release
    value = _configuration(values)
    previous = toolkit_release.status(record)
    return {"summary": {"操作": "固定发布者并设置工具包更新", "当前指纹": previous.get("fingerprint"),
                        "新指纹": value["fingerprint"], "清单地址": value["manifest_url"] or "仅本机签名包",
                        "策略": {"auto": "自动应用已进入批次的合格版本", "check": "只检查，不自动切换", "off": "暂停"}[value["mode"]],
                        "信任": "请从你确认的发布者独立取得并核对指纹；验签通过不替代对发布者的信任。"},
            "ticket": value}


def _configure_apply(record, ticket, secrets):
    from provisioning import toolkit_release
    value = _configuration(ticket)
    with tempfile.TemporaryDirectory(prefix="cgk-public-key-") as directory:
        key_file = Path(directory) / "publisher.asc"
        write_private(key_file, value["public_key"].encode("utf-8"))
        return toolkit_release.configure(record, public_key_path=key_file,
            expected_fingerprint=value["fingerprint"], manifest_url=value["manifest_url"] or None,
            mode=value["mode"])


def _update_preview(record, values, secrets):
    from provisioning import toolkit_release
    result = toolkit_release.check(record)
    if result.get("status") != "available" or not result.get("check_id"):
        raise ActionRequired(result.get("message", "当前没有符合签名和分批规则的可应用版本。"))
    return {"summary": {"操作": "应用已验证的工具包版本", "版本": result.get("version"),
                        "已开放比例": result.get("rollout_percent"), "本机批次": result.get("cohort"),
                        "说明": "切换管理程序与维护入口，保留用户和运行数据；完成后重新打开管理界面。"},
            "ticket": {"check_id": result["check_id"]}}


def _update_apply(record, ticket, secrets):
    from provisioning import toolkit_release
    return toolkit_release.apply(record, ticket["check_id"])


def _rollback_preview(record, values, secrets):
    from provisioning import toolkit_release
    ticket = toolkit_release.preview_rollback(record)
    return {"summary": {"操作": "回退管理程序", "当前版本": ticket.get("current_version"),
                        "目标程序": ticket.get("previous_toolkit"),
                        "说明": "恢复上一次的程序入口；不恢复旧用户 Key、额度或业务数据。完成后重新打开界面。"},
            "ticket": ticket}


def _rollback_apply(record, ticket, secrets):
    from provisioning import toolkit_release
    return toolkit_release.rollback(record, ticket)


def extensions(record):
    """Build the static operation registry; it contains no user-supplied code."""
    from provisioning import recovery, toolkit_release
    result = {"release": {"title": "工具包签名更新", "safe_errors": (SetupError,), "status": _release_status,
        "actions": {
            "configure": {"label": "设置可信发布者", "fields": [
                {"name": "public_key", "label": "发布者公钥（PUBLIC KEY BLOCK）", "type": "textarea", "required": True},
                {"name": "fingerprint", "label": "从发布者独立核对的完整指纹", "type": "text", "required": True},
                {"name": "manifest_url", "label": "HTTPS 发布清单地址（可留空）", "type": "text", "default": ""},
                {"name": "mode", "label": "工具包更新方式", "type": "select", "default": "check", "required": True,
                 "options": [{"value": "check", "label": "仅检查（推荐首次使用）"}, {"value": "auto", "label": "自动应用合格批次"}, {"value": "off", "label": "暂停"}]}],
                "preview": _configure_preview, "apply": _configure_apply},
            "update": {"label": "检查并更新工具包", "fields": [], "preview": _update_preview, "apply": _update_apply},
            "rollback": {"label": "回退管理程序", "fields": [], "preview": _rollback_preview, "apply": _rollback_apply}}}}
    if record.get("role") == "server":
        result["backup"] = {"title": "备份与恢复", "safe_errors": (SetupError,), "status": _backup_status,
            "download": recovery.get_backup_file, "actions": {
                "create": {"label": "创建完整加密备份", "fields": [], "secret_fields": [PASSWORD,
                           {"name": "passphrase_confirm", "label": "再次输入备份密码", "type": "password", "required": True}],
                           "preview": _create_preview, "apply": _create_apply},
                "restore": {"label": "预览并恢复备份", "fields": _backup_choices,
                            "preview_secret_fields": [PASSWORD], "secret_fields": [PASSWORD],
                            "preview": _restore_preview, "apply": _restore_apply},
                "review": {"label": "仅启动管理服务进行复核", "fields": [],
                           "preview": _review_preview, "apply": _review_apply},
                "activate": {"label": "核对旧 Key 后启动验收", "fields": [],
                             "preview": _activation_preview, "apply": _activation_apply},
                "resume": {"label": "处理恢复中断", "fields": [], "preview": _resume_preview, "apply": _resume_apply}}}
    return result
