"""Typed local GUI workflows, with durable identities and no command input.

Only explicit preview/apply writes journal state. Passwords and uploaded
connection documents stay in memory until apply and are passed through private
temporary files, never command arguments, history or browser result output.
Interrupted jobs are observed as unknown; they are never automatically replayed.
"""
from __future__ import annotations

from dataclasses import dataclass
import contextlib
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import selectors
import signal
import stat
import subprocess
import sys
import tempfile
import time
import uuid

from provisioning.common import SetupError, json_object, path, private_dir, read_private, write_json


FORMAT = "red-magic-gui-workflows-v1"
MAX_OPERATIONS = 10000
MAX_OUTPUT = 1024 * 1024
MAX_PUBLIC = 48 * 1024
TIMEOUT = 1800
TTL = 600
UUID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}\Z")
HEX = re.compile(r"[a-f0-9]{64}\Z")
MESSAGES = {
    "invalid_request": "操作或输入字段不符合此向导的格式。",
    "target_required": "请先在管理台选择这个工作区、记录中心或验收目录。",
    "target_changed": "所选目录或安装记录已变化，请刷新并重新预览。",
    "expired": "本次预览已过期，请重新核对后提交。",
    "busy": "已有管理操作正在进行，请查询原操作编号。",
    "history_full": "操作编号已达保留上限；未删除旧编号或重复执行。",
    "conflict": "这个编号已经受理，不能用于另一项操作。",
    "state_invalid": "管理记录或所选文件的归属、权限、格式无法核验。",
    "not_found": "没有找到这项管理操作。",
    "failed": "操作未完成，请查看对应模块状态和目标运行条件。",
    "action_required": "还需要处理目标机器的运行条件；已保留实际操作记录。",
    "unknown": "原操作已中断，最终结果未知；请先核对现场，不会自动重做。",
    "timeout": "操作超过执行时限，已终止本次进程组；请核对可能已完成的部分。",
    "output_limit": "操作输出超过保护上限，已停止；原始输出没有写入管理记录。",
    "toolkit_required": "当前入口没有可验证的持久程序，无法执行此向导。",
}


class WorkflowError(SetupError):
    def __init__(self, reason):
        self.reason = reason if reason in MESSAGES else "failed"
        super().__init__(MESSAGES[self.reason])


def field(name, label, kind="text", *, required=True, flag=None, default=None, choices=None):
    value = {"name": name, "label": label, "type": kind, "required": required}
    if flag is not None:
        value["flag"] = flag
    if default is not None:
        value["default"] = default
    if choices is not None:
        value["choices"] = list(choices)
    return value


PASSPHRASE = field("passphrase", "备份口令（至少16字符）", "password", flag="--passphrase-file")
BACKUP_INPUT = field("backup_file", "服务器上的加密备份文件绝对路径", "existing_file", flag="--backup-file")
BACKUP_OUTPUT = field("backup_file", "新备份文件绝对路径", "new_file", flag="--backup-file")
PROJECT = field("project", "服务器上的实际项目目录", "existing_directory", flag="--project")
PUBLIC_ORIGIN = field("public_origin", "已配置的 HTTPS 公开入口（可选）", "https_origin", required=False, flag="--public-origin")
CATALOG = {}


def _add(identifier, label, category, target, command, action, fields=(), *, extra=(), readonly=False, impact=None):
    CATALOG[identifier] = {"id": identifier, "label": label, "category": category, "target": target,
        "command": command, "action": action, "fields": list(fields), "extra": list(extra), "readonly": readonly,
        "impact": impact or ("读取所选安装的状态，不提交模型任务。" if readonly else "只作用于所选安装；操作受理后保留固定编号，断线不自动重做。")}


_add("audit-setup", "准备消息记录服务器", "安装", "audit", "audit", "setup", (
    field("port", "本机监听端口", "port", flag="--port", default=17645), PUBLIC_ORIGIN),
    impact="在已选择的目录准备记录中心和私有管理员身份；不配置公网、不启动模型。")
_add("desk-prepare", "安装受管工作区", "安装", "desk", "desk", "prepare", (
    field("connection", "选择此客户的 .ingest.json", "private_json", flag="--connection"),
    field("api_key", "此客户获授权的 API Key", "api_key", flag="--api-key-file"),
    field("port", "本机工作区端口", "port", flag="--port", default=17877), PUBLIC_ORIGIN,
    field("source_archive", "固定源码归档路径（可选）", "existing_file", required=False, flag="--source-archive")),
    impact="下载并核验固定依赖，准备一个固定客户的工作区；接入凭据只写入该实例的私有配置。")
_add("desk-build", "构建已准备的工作区", "安装", "desk", "desk", "build",
     impact="对固定且核验过的工作区源码执行构建；不提交客户模型任务。")
for role in ("audit", "desk"):
    _add(role + "-service-install", "登记并启动" + ("记录中心" if role == "audit" else "工作区") + "后台", "安装", role, role, "service-install")
    for action, label, readonly in (("status", "安装状态", True), ("runtime-check", "检查固定运行环境", True),
                                   ("runtime-repair", "修复固定运行环境", False), ("health", "检查实际连接", True)):
        _add(role + "-" + action, ("记录中心 · " if role == "audit" else "工作区 · ") + label,
             "升级与维护", role, role, action, readonly=readonly)
_add("desk-interface-upgrade", "升级工作区界面", "升级与维护", "desk", "desk", "interface-upgrade", (
    field("source_archive", "固定源码归档路径（可选）", "existing_file", required=False, flag="--source-archive"),),
    impact="要求原服务已经停止；先构建并核验候选，保留旧源码和升级事务，不自动重放任务。")
_add("desk-upgrade-status", "查看界面升级状态", "升级与维护", "desk", "desk", "upgrade-status", readonly=True)
_add("desk-upgrade-history", "查看全部升级记录", "历史与备份", "desk", "desk", "upgrade-history", extra=("--json",), readonly=True)
_add("desk-upgrade-archive", "归档指定旧升级记录", "历史与备份", "desk", "desk", "upgrade-archive", (
    field("transaction", "已核对的事务编号", "transaction", flag="--transaction"),), extra=("--confirm",))
for prefix, label in (("history", "会话历史"), ("outbox", "执行结果回执")):
    _add("desk-" + prefix + "-backup", "加密备份" + label, "历史与备份", "desk", "desk", prefix + "-backup", (BACKUP_OUTPUT, PASSPHRASE))
    _add("desk-" + prefix + "-preview", "预览" + label + "备份", "历史与备份", "desk", "desk", prefix + "-preview", (BACKUP_INPUT, PASSPHRASE), readonly=True)
    _add("desk-" + prefix + "-restore", "恢复" + label, "历史与备份", "desk", "desk", prefix + "-restore", (BACKUP_INPUT, PASSPHRASE), extra=("--confirm",))
_add("desk-transcript-status", "检查完整对话待回传状态", "历史与备份", "desk", "desk", "transcript-status", extra=("--json",), readonly=True)
_add("desk-outbox-status", "检查执行回执待回传状态", "历史与备份", "desk", "desk", "outbox-status", extra=("--json",), readonly=True)
_add("audit-backup", "创建中央对话统一备份", "历史与备份", "audit", "audit", "backup", (BACKUP_OUTPUT, PASSPHRASE))
_add("audit-restore", "恢复中央备份到新目录", "历史与备份", "audit", "audit", "restore", (
    BACKUP_INPUT, field("restore_dir", "新的恢复目录绝对路径", "new_directory", flag="--restore-dir"), PASSPHRASE),
    impact="恢复到新的私有目录，撤销旧客户凭据并关闭外部检查；不会覆盖原安装或自动启动服务。")
_add("audit-review-configure", "配置自动语义检查服务", "检查与备份设置", "audit", "audit", "semantic-review-configure", (
    field("review_config", "语义检查服务配置 JSON", "private_json", flag="--review-file"),),
    impact="保存明确选择的检查服务；客户需同意更新的接收范围，配置操作本身不发送对话。")
_add("audit-review-status", "查看语义检查配置状态", "检查与备份设置", "audit", "audit", "semantic-review-status", readonly=True)
_add("audit-review-disable", "关闭外部语义检查", "检查与备份设置", "audit", "audit", "semantic-review-disable")
for action, label in (("begin", "开始本轮验收"), ("record-task", "记录本人完成的真实任务"),
                      ("record-reconnect", "记录实际断线重连"), ("drill", "执行项目恢复演练"),
                      ("prepare-reboot", "保存重启前检查点"), ("record-reboot", "核验实际重启"), ("status", "查看验收结果")):
    fields = (PROJECT,) if action == "begin" else ((PASSPHRASE,) if action == "drill" else ())
    extra = ("--confirm",) if action in {"record-task", "record-reconnect", "record-reboot"} else (("--json",) if action == "status" else ())
    _add("desk-acceptance-" + action, "受管 · " + label, "实际验收", "desk_acceptance", "desk-acceptance", action, fields,
         extra=extra, readonly=action == "status", impact=("只在你已实际完成此步骤后记录本人声明；同时核对当前环境证据，不将人工声明当作独立生产证明。" if "--confirm" in extra else None))
for action, label in (("begin", "开始本轮验收"), ("record-task", "记录真实任务"),
                      ("record-reconnect", "记录断线重连"), ("drill", "执行项目恢复演练"), ("status", "查看验收结果")):
    fields = (PROJECT,) if action == "begin" else ((PASSPHRASE,) if action == "drill" else ())
    extra = ("--attest-task",) if action == "record-task" else (("--attest-reconnect",) if action == "record-reconnect" else ())
    _add("personal-acceptance-" + action, "个人 · " + label, "实际验收", "personal_acceptance", "acceptance", action,
         fields, extra=extra, readonly=action == "status")
for action, label in (("configure", "配置自动异地备份"), ("status", "查看异地备份状态"),
                      ("run", "立即执行一次异地备份"), ("disable", "停用自动异地备份")):
    fields = (field("offsite_config", "明确目标与加密设置 JSON", "private_json", flag="--config-file"),) if action == "configure" else ()
    _add("offsite-" + action, label, "迁移与异地备份", "audit", "offsite", action, fields, readonly=action == "status")
_add("migration-export", "导出跨机器迁移包", "迁移与异地备份", "audit", "migration", "export", (
    BACKUP_OUTPUT, PASSPHRASE,
    field("desk_state_dir", "一并迁移的已停止工作区目录（可选）", "existing_directory", required=False, flag="--desk-state-dir"),
    field("projects", "项目清单 JSON（可选）", "private_json", required=False, flag="--projects-file")),
    impact="要求源记录中心已停止；打包已收到的完整对话、明确选择的项目及受控历史，排除程序、服务和上游凭据。")
for action, label in (("remote-verify", "从远端下载并完整核验备份"), ("remote-download", "下载指定异地密文备份"), ("remote-restore", "从异地备份恢复到新目录")):
    fields = (field("job_id", "已上传或归档的备份作业编号", flag="--job-id"),)
    if action == "remote-download":
        fields += (BACKUP_OUTPUT,)
    elif action == "remote-restore":
        fields += (field("restore_dir", "新的恢复目录绝对路径", "new_directory", flag="--restore-dir"),)
    _add("offsite-" + action, label, "迁移与异地备份", "audit", "offsite", action, fields,
         extra=("--confirm",) if action == "remote-restore" else (),
         impact="读取所选作业原 S3 目标，完整下载并核对密文摘要和认证。恢复只写入新目录，不启用旧凭据或重放任务。")
_add("migration-preview", "核验跨机器迁移包", "迁移与异地备份", "audit", "migration", "preview", (BACKUP_INPUT, PASSPHRASE), readonly=True)
_add("migration-restore", "恢复迁移包到新目录", "迁移与异地备份", "audit", "migration", "restore", (
    BACKUP_INPUT, PASSPHRASE, field("restore_dir", "新的恢复目录绝对路径", "new_directory", flag="--restore-dir")), extra=("--confirm",),
    impact="验证归档后恢复到新目录。旧客户令牌停用，外部检查与异地计划不自动恢复；切换后仍须明确停用原机。")
_add("migration-cutover-configure", "配置记录中心迁移切换", "迁移与异地备份", "audit", "migration-cutover", "configure", (
    field("cutover_config", "固定目标、SSH 身份及入口配置 JSON", "private_json", flag="--config-file"),),
    impact="绑定明确选择的目标端点和 Caddy 入口；配置本身不停止服务。此流程迁移记录中心，客户须重新登记凭据。")
_add("migration-cutover-preview", "核对迁移切换条件", "迁移与异地备份", "audit", "migration-cutover", "preview", readonly=True,
    impact="只读取源服务、待排空消息和已绑定入口；保留实际缺少的目标条件，不停止服务。")
_add("migration-cutover-apply", "执行记录中心迁移切换", "迁移与异地备份", "audit", "migration-cutover", "apply", extra=("--confirm",),
    impact="核对当前预览后停收新任务，排空对话，停止源服务并恢复目标；验证成功后切换已绑定入口。旧凭据撤销，运行中的客户工作区不随包迁移。")
_add("migration-cutover-status", "查询当前或指定迁移切换", "迁移与异地备份", "audit", "migration-cutover", "status", (
    field("operation_id", "原切换编号（留空查询当前）", "cutover_id", required=False, flag="--operation-id"),), readonly=True,
    impact="即使提交时断线，也先查当前已持久保存的原操作编号；不自动建立新迁移。")
for cutover_action, cutover_label in (("resume", "继续原迁移切换"), ("rollback", "回退未提交的迁移切换")):
    _add("migration-cutover-" + cutover_action, cutover_label, "迁移与异地备份", "audit", "migration-cutover", cutover_action, (
        field("operation_id", "原切换编号", "cutover_id", flag="--operation-id"),),
        extra=("--confirm",) if cutover_action == "rollback" else (),
        impact="只处理原操作；结果不明先查远端原编号。入口提交后的目标可能已有新数据，禁止直接重启旧源。")
for target_action, target_label in (("target-prepare", "准备新机迁移接收端点"), ("target-status", "查看新机接收端点")):
    _add("migration-cutover-" + target_action, target_label, "迁移与异地备份", "audit", "migration-cutover", target_action,
         (field("target_config", "固定来源及新机接收配置 JSON", "private_json", flag="--config-file"),) if target_action == "target-prepare" else (),
         readonly=target_action == "target-status",
         impact="在目标机器选择专用私有端点目录；登记固定来源和新恢复目录，不接管已有记录中心或启用旧客户凭据。")
_add("message-server-config", "导出消息服务器配置包", "安装", "audit", "message-server-config", "export", (
    field("output_dir", "新的配置导出目录", "new_directory", flag="--output-dir"),
    field("public_origin", "消息服务器 HTTPS 域名", "https_origin", flag="--public-origin"),
    field("service_user", "目标服务器普通服务用户", flag="--service-user", default="redmagic")),
    impact="导出服务器规格、HTTPS 代理和异地备份模板；不购买服务器、不安装或启动目标服务。")
for action, label in (("sandbox-configure", "配置执行隔离"), ("sandbox-status", "查看执行隔离状态"),
                      ("sandbox-probe", "探测实际隔离条件")):
    _add("desk-" + action, label, "租户隔离", "desk", "desk", action, readonly=action != "sandbox-configure",
         impact="核验 Linux namespace 执行边界；条件不足时阻断严格执行。共享内核与宿主资源配额仍须目标环境验收。")
_add("desk-sandbox-resources", "登记租户硬资源配额", "租户隔离", "desk", "desk", "sandbox-configure", (
    field("resource_policy", "专属 cgroup 与执行卷配置 JSON", "private_json", flag="--resource-policy-file"),),
    impact="绑定管理员已准备的专属 cgroup v2 和定长执行卷；CPU、内存、进程数及磁盘硬限制不满足时阻断执行。")
_add("desk-sandbox-resource-plan", "查看租户资源准备要求", "租户隔离", "desk", "desk", "sandbox-resource-plan", readonly=True,
     impact="只读取所选租户身份和固定卷目录要求，不创建挂载、不修改宿主资源设置。")
_add("desk-sandbox-vm-status", "检查独立 VM 目标", "租户隔离", "desk", "desk", "sandbox-vm-status", readonly=True,
     impact="只读取已绑定的 VM 策略、KVM 与固定工件条件；未运行自检或真实执行时保留待验收。")
_add("desk-sandbox-vm-configure", "登记独立 VM 执行策略", "租户隔离", "desk", "desk", "sandbox-vm-configure", (
    field("vm_policy_file", "固定 VM 工件和专属资源策略 JSON", "private_json", flag="--vm-policy-file"),),
    impact="把所选客户绑定到明确准备的固定虚拟机工件、数据盘与资源限制；缺少条件时阻断，不自动回到宿主执行。")
_add("desk-sandbox-vm-probe", "运行独立 VM 固定自检", "租户隔离", "desk", "desk", "sandbox-vm-probe",
     impact="按已登记策略启动隔离客机并运行固定自检，核对桥接与清理；不提交客户任务。缺少 KVM、可信镜像或配额时保留待验收。")
for role, prefix in (("audit", "记录中心"), ("desk", "工作区")):
    _add(role + "-mac-release-prepare", prefix + " · 准备 Mac 生产签名副本", "实际验收", role,
         "production-acceptance", "mac-release-prepare", (
             field("release_config", "Mac 发布配置 JSON（使用已有钥匙串身份）", "private_json", flag="--release-config-file"),),
         extra=("--scope", role), impact="核对已有 Developer ID 身份，复制本机已构建应用到新目录；不更改原应用。")
    for release_action, release_label in (("status", "查看 Mac 发布进度"), ("sign", "签署 Mac 应用"),
                                          ("submit", "提交 Apple 公证"), ("query", "查询原 Apple 公证"),
                                          ("staple", "装订并验收 Mac 发布包")):
        release_fields = (field("release_operation_dir", "已有 Mac 发布操作目录", "existing_directory", flag="--release-operation-dir"),)
        if release_action == "query":
            release_fields += (field("submission_id", "原 Apple 提交编号（丢失回执时提供）", required=False, flag="--submission-id"),)
        _add(role + "-mac-release-" + release_action, prefix + " · " + release_label, "实际验收", role,
             "production-acceptance", "mac-release-" + release_action, release_fields, extra=("--scope", role),
             readonly=release_action == "status", impact=(
                 "将固定已签名应用上传 Apple 公证服务，身份来自本机钥匙串；提交结果不明时只查询原编号。" if release_action == "submit" else
                 "核对固定应用与原发布记录；签名、公证、装订和 Gatekeeper 必须分别成功，缺少条件时保留待验收。"))
    _add(role + "-verify-release", prefix + " · 核验指定发布包签名", "实际验收", role,
         "production-acceptance", "verify-release", (
             field("manifest", "服务器上的发布清单文件", "existing_file", flag="--manifest"),
             field("signature", "服务器上的分离签名文件", "existing_file", flag="--signature"),
             field("archive", "服务器上的发布源码归档", "existing_file", flag="--archive"),
             field("public_key", "独立取得的发布者公钥文件", "existing_file", flag="--public-key"),
             field("fingerprint", "独立取得的完整发布者指纹", flag="--fingerprint")), extra=("--scope", role), readonly=True,
         impact="按明确提供的公钥与指纹核验清单、签名及源码归档；不使用私钥，不执行包内代码，不代替生产身份核实。")
    for action, label in (("status", "兼容记录"), ("check", "检查本地候选"), ("validate", "验证固定候选"), ("run", "同步并尝试受控升级")):
        _add(role + "-compatibility-" + action, prefix + " · " + label, "上游兼容", role, "compatibility", action,
             extra=("--scope", role), readonly=action == "status",
             impact="固定候选版本并核验适配契约。未知破坏性版本保持待适配；隔离运行未通过时不自动切换。")
    _add(role + "-runtime-configure", prefix + " · 设置启动运行升级", "上游兼容", role, "compatibility", "runtime-configure", (
         field("mode", "升级策略：auto 自动、check 只检查、off 停用", "choice", flag="--mode", default="auto", choices=("auto", "check", "off")),),
         extra=("--scope", role), impact="设置所选安装的运行升级策略；auto 在安全启动阶段应用已验证适配器，保留原版本和恢复记录。")
    _add(role + "-runtime-status", prefix + " · 查看运行升级记录", "上游兼容", role, "compatibility", "runtime-status",
         extra=("--scope", role), readonly=True)
    for history_action, history_label in (("history", "查看运行升级历史"),
                                          ("archive-preview", "核对旧运行升级归档"),
                                          ("archive", "归档旧运行升级"),
                                          ("archive-status", "核查原运行归档结果")):
        history_fields = () if history_action == "history" else (
            field("transaction", "原运行升级事务编号", "transaction", flag="--transaction"),)
        _add(role + "-runtime-" + history_action, prefix + " · " + history_label, "历史与备份", role,
             "compatibility", "runtime-" + history_action, history_fields,
             extra=("--scope", role, "--confirm") if history_action == "archive" else ("--scope", role),
             readonly=history_action != "archive",
             impact="完整保留旧事务文件，只归档已结束且非最新的记录。执行前再次核对预览；断线后按原事务编号查询，不重复移动。")
    _add(role + "-transport-configure", prefix + " · 配置公共源码下载通道", "上游兼容", role, "compatibility", "transport-configure", (
         field("transport", "无凭据的 HTTP CONNECT 通道 JSON", "private_json", flag="--transport-file"),),
         extra=("--scope", role), impact="只用于固定 GitHub 公共源码下载，保留 HTTPS 与摘要核验；不更改客户模型或代理配置。")
    for transport_action, transport_label in (("transport-direct", "恢复公共源码直连"), ("transport-status", "查看公共源码下载通道状态")):
        _add(role + "-" + transport_action, prefix + " · " + transport_label, "上游兼容", role, "compatibility", transport_action,
             extra=("--scope", role), readonly=transport_action == "transport-status",
             impact="只影响所选公共仓库缓存的下载通道，不读取或显示通道凭据。")
    for action, label in (("inspect", "检查真实生产条件"), ("mac-inspect", "检查 Mac 托管后台"), ("mac-lifecycle", "验收 Mac 后台生命周期")):
        _add(role + "-production-" + action, prefix + " · " + label, "实际验收", role, "production-acceptance", action,
             extra=("--scope", role), readonly=action != "mac-lifecycle",
             impact=("在实际 Mac 上启动、停止并恢复所选后台的原状态；已配置的后台工作器可能运行。" if action == "mac-lifecycle" else
                     "读取原安装并检查真实本机与已配置公开入口。缺少目标环境、生产签名或外部服务证据时保持待验收。"))


def _canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def _directory(value, *, missing=False):
    result = path(value)
    try:
        info = result.lstat()
    except FileNotFoundError:
        if missing:
            return None
        raise WorkflowError("state_invalid") from None
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise WorkflowError("state_invalid")
    return result


def _anchor(value):
    value = path(value)
    if value == Path("/") or value == Path.home():
        raise WorkflowError("state_invalid")
    result = {"path": str(value), "existing": value.exists()}
    if value.exists():
        info = _directory(value).lstat()
        result["directory"] = [info.st_dev, info.st_ino]
        for relative in ("installation.json", "instance/instance.json", "acceptance.json"):
            file = value / relative
            raw = read_private(file, missing=True, maximum=2 * 1024 * 1024)
            if raw is not None:
                result[relative] = hashlib.sha256(raw).hexdigest()
    else:
        parent = value.parent
        while not parent.exists():
            parent = parent.parent
        info = parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o022:
            raise WorkflowError("state_invalid")
        result["parent"] = [str(parent), info.st_dev, info.st_ino]
    return hashlib.sha256(_canonical(result)).hexdigest()


def _values(spec, values):
    if not isinstance(values, dict) or set(values) - {item["name"] for item in spec["fields"]}:
        raise WorkflowError("invalid_request")
    result = {}
    for item in spec["fields"]:
        name, kind = item["name"], item["type"]
        value = values.get(name, item.get("default"))
        if value is None or value == "":
            if item["required"]:
                raise WorkflowError("invalid_request")
            continue
        if kind == "port":
            if type(value) is not int or not 1024 <= value <= 65535:
                raise WorkflowError("invalid_request")
        elif not isinstance(value, str) or "\x00" in value or len(value) > (32768 if kind == "private_json" else 4096):
            raise WorkflowError("invalid_request")
        elif kind in {"password", "api_key"}:
            minimum = 16 if kind == "password" else 8
            if not minimum <= len(value) <= 1024 or any(ord(c) < 32 or ord(c) == 127 for c in value):
                raise WorkflowError("invalid_request")
        elif kind == "private_json":
            if not isinstance(json_object(value.encode("utf-8")), dict):
                raise WorkflowError("invalid_request")
        elif kind == "https_origin":
            from provisioning.audit_cli import normalize_origin
            value = normalize_origin(value)
        elif kind == "transaction":
            if not re.fullmatch(r"[a-f0-9]{32}", value):
                raise WorkflowError("invalid_request")
        elif kind == "cutover_id":
            if not re.fullmatch(r"cutover-[a-f0-9]{32}", value):
                raise WorkflowError("invalid_request")
        elif kind in {"existing_file", "new_file", "existing_directory", "new_directory"}:
            if not value.startswith("/") or any(not c.isprintable() for c in value):
                raise WorkflowError("invalid_request")
            selected = path(value)
            if selected in {Path("/"), Path.home()}:
                raise WorkflowError("state_invalid")
            if kind.startswith("new_"):
                if selected.exists():
                    raise WorkflowError("target_changed")
                parent = selected.parent
                if not parent.is_dir() or parent.stat().st_uid != os.geteuid() or parent.stat().st_mode & 0o022:
                    raise WorkflowError("state_invalid")
            elif kind == "existing_directory":
                if not selected.is_dir() or selected.stat().st_uid != os.geteuid():
                    raise WorkflowError("state_invalid")
            else:
                info = selected.lstat()
                if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1:
                    raise WorkflowError("state_invalid")
            value = str(selected)
        elif kind == "choice" and value not in item.get("choices", []):
            raise WorkflowError("invalid_request")
        result[name] = value
    return result


@dataclass(frozen=True)
class Preview:
    identifier: str
    target: str
    values: dict
    binding: str
    created: float
    nonce: str
    summary: dict
    state_binding: str | None = None


def _native_preview(spec, target, values):
    """Read native evidence without issuing mutation tickets or modifying state."""
    if spec["command"] == "compatibility" and spec["action"] == "runtime-archive":
        from provisioning import runtime_upgrade_history
        try:
            observed = runtime_upgrade_history.inspect_preview(target, spec["target"], values["transaction"])
        except (SetupError, OSError, ValueError):
            raise WorkflowError("state_invalid") from None
        digest = observed.get("preview_digest")
        if not isinstance(digest, str) or not HEX.fullmatch(digest):
            raise WorkflowError("state_invalid")
        public = {key: observed[key] for key in ("transaction_id", "role", "phase", "location", "retained_bytes", "retained_file_count", "effect", "latest_kept")
                  if key in observed}
        return digest, public
    if spec["command"] == "migration-cutover" and spec["action"] == "apply":
        from provisioning import migration_cutover
        try:
            observed = migration_cutover.preview(target)
        except (SetupError, OSError, ValueError):
            raise WorkflowError("state_invalid") from None
        digest = observed.get("preview_id")
        if not isinstance(digest, str) or not HEX.fullmatch(digest):
            raise WorkflowError("state_invalid")
        public = {key: observed[key] for key in ("status", "scope", "source_service_verified", "source_public_identity_verified",
                  "drain", "customers_require_reregistration", "live_desk_migrated", "mutation_performed") if key in observed}
        return digest, public
    return None, None


def _check_native_preview(preview, spec, target):
    digest, _ = _native_preview(spec, target, preview.values)
    if digest != preview.state_binding:
        raise WorkflowError("target_changed")


def _sanitize_result(value, *, depth=0):
    if depth > 9:
        return "[省略深层详情]"
    if isinstance(value, dict):
        denied = ("password", "passphrase", "secret", "token", "credential", "api_key", "authorization", "cookie", "private_key", "payload_json", "message_text", "text_content", "ticket")
        return {str(k): _sanitize_result(v, depth=depth + 1) for k, v in value.items()
                if isinstance(k, str) and not any(word in k.lower() for word in denied)}
    if isinstance(value, list):
        return [_sanitize_result(item, depth=depth + 1) for item in value[:100]]
    if isinstance(value, str):
        return "".join(c for c in value if c.isprintable() and not 0x202A <= ord(c) <= 0x202E)[:2000]
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return None


def _safe_details(raw, secrets_to_hide):
    try:
        text = raw.decode("utf-8")
        decoder = json.JSONDecoder()
        start = text.find("{")
        if start < 0:
            return None
        value, _ = decoder.raw_decode(text[start:])
        # A successful migration legitimately repeats selected project names
        # and paths. Remove those private fields, not the entire verification
        # receipt. Redact before display truncation so long secrets cannot
        # become a visible, unmatched prefix.
        hidden = tuple(secret for secret in secrets_to_hide if isinstance(secret, str) and secret)
        def redact(item):
            if isinstance(item, str):
                return None if any(secret in item for secret in hidden) else item
            if isinstance(item, dict):
                return {key: redact(child) for key, child in item.items()
                        if not any(secret in key for secret in hidden)}
            if isinstance(item, list):
                return [redact(child) for child in item]
            return item
        value = _sanitize_result(redact(value))
        encoded = _canonical(value)
        def contains_secret(item):
            if isinstance(item, str):
                return any(secret and secret in item for secret in secrets_to_hide)
            if isinstance(item, dict):
                return any(contains_secret(key) or contains_secret(child) for key, child in item.items())
            if isinstance(item, list):
                return any(contains_secret(child) for child in item)
            return False
        if len(encoded) > MAX_PUBLIC or contains_secret(value):
            return None
        return value
    except (ValueError, UnicodeError, TypeError, OverflowError):
        return None


def _hidden_values(value, kind):
    values = [value]
    if kind == "private_json":
        def collect(item):
            if isinstance(item, str):
                values.append(item)
            elif isinstance(item, dict):
                for child in item.values():
                    collect(child)
            elif isinstance(item, list):
                for child in item:
                    collect(child)
        collect(json_object(value.encode("utf-8")))
    return values


def _run(command, *, environment, stop=None):
    """Bounded real child process, no shell, no stdin, no raw output on disk."""
    process = subprocess.Popen(command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                               env=environment, start_new_session=True, close_fds=True)
    selector = selectors.DefaultSelector()
    total, output, reason = 0, bytearray(), None
    deadline = time.monotonic() + TIMEOUT
    try:
        for stream in (process.stdout, process.stderr):
            os.set_blocking(stream.fileno(), False)
            selector.register(stream, selectors.EVENT_READ)
        while selector.get_map():
            if time.monotonic() >= deadline or stop is not None and stop.is_set():
                reason = "timeout"
                break
            for key, _ in selector.select(0.2):
                chunk = os.read(key.fileobj.fileno(), 65536)
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                total += len(chunk)
                if total > MAX_OUTPUT:
                    reason = "output_limit"
                    break
                if key.fileobj is process.stdout:
                    output.extend(chunk)
            if reason:
                break
        if reason:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGTERM)
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                with contextlib.suppress(ProcessLookupError):
                    os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=5)
        return {"returncode": process.returncode, "stdout": bytes(output), "output_bytes": total, "reason": reason}
    finally:
        if process.poll() is None:
            with contextlib.suppress(ProcessLookupError):
                os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=5)
        selector.close()
        process.stdout.close()
        process.stderr.close()


class Controller:
    def __init__(self, selected, journal_dir, *, clock=time.monotonic, executor=None):
        self.selected = {key: path(value) if value is not None else None for key, value in selected.items()}
        self.journal = path(journal_dir)
        self.clock = clock
        self.executor = executor or _run

    def catalog(self):
        return {"schema": 1, "kind": FORMAT, "workflows": [
            {**{key: value for key, value in item.items() if key not in {"command", "action", "extra", "fields"}},
             "fields": [{key: value for key, value in field.items() if key != "flag"} for field in item["fields"]]}
            for item in CATALOG.values() if self.selected.get(item["target"]) is not None],
            "target_directories": {key: str(value) for key, value in self.selected.items() if value is not None},
            "configuration_modified": False}

    def preview(self, identifier, values):
        if identifier not in CATALOG:
            raise WorkflowError("invalid_request")
        spec = CATALOG[identifier]
        target = self.selected.get(spec["target"])
        if target is None:
            raise WorkflowError("target_required")
        clean = _values(spec, values)
        binding = _anchor(target)
        state_binding, native_evidence = _native_preview(spec, target, clean)
        inputs = []
        for item in spec["fields"]:
            if item["name"] in clean:
                value = clean[item["name"]]
                inputs.append({"label": item["label"], "value": "已提供，执行后清除临时副本" if item["type"] in {"password", "api_key", "private_json"} else value})
        summary = {"workflow": identifier, "label": spec["label"], "target": spec["target"], "directory": str(target),
                   "impact": spec["impact"], "readonly": spec["readonly"], "inputs": inputs,
                   "model_task_submitted_by_gui": False,
                   "configured_background_workers_may_run": spec["action"] in {"service-install", "mac-lifecycle"},
                   "requires_confirmation": True}
        if native_evidence is not None:
            summary["native_evidence"] = native_evidence
        return Preview(identifier, spec["target"], clean, binding, self.clock(), uuid.uuid4().hex, summary, state_binding)

    def _read(self, identifier):
        if not isinstance(identifier, str) or not UUID.fullmatch(identifier):
            raise WorkflowError("invalid_request")
        raw = read_private(self.journal / (identifier + ".json"), missing=True, maximum=128 * 1024)
        if raw is None:
            raise WorkflowError("not_found")
        row = json_object(raw)
        if (row.get("kind") != FORMAT or row.get("operation_id") != identifier or row.get("workflow") not in CATALOG
                or row.get("state") not in {"running", "succeeded", "failed", "partial", "unknown"}
                or not isinstance(row.get("preview_digest"), str) or not HEX.fullmatch(row["preview_digest"])):
            raise WorkflowError("state_invalid")
        return row

    def _busy(self):
        try:
            fd = os.open(self.journal / ".lock", os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        except FileNotFoundError:
            return False
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or info.st_nlink != 1:
                raise WorkflowError("state_invalid")
            try:
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                return False
            except BlockingIOError:
                return True
        finally:
            os.close(fd)

    def lookup(self, identifier):
        _directory(self.journal)
        row = dict(self._read(identifier))
        if row["state"] == "running" and not self._busy():
            row.update(state="unknown", reason="unknown", message=MESSAGES["unknown"])
        row.pop("preview_digest", None)
        return row

    def history(self):
        if _directory(self.journal, missing=True) is None:
            return {"operations": [], "configuration_modified": False}
        names = [item.name[:-5] for item in self.journal.iterdir() if item.name.endswith(".json")]
        if len(names) > MAX_OPERATIONS:
            raise WorkflowError("state_invalid")
        rows = [self.lookup(name) for name in names]
        rows.sort(key=lambda row: (row["created_at"], row["operation_id"]), reverse=True)
        return {"operations": rows[:64], "total": len(rows), "configuration_modified": False}

    def _execute(self, preview, toolkit, *, guard, stop=None):
        spec = CATALOG[preview.identifier]
        target = self.selected[preview.target]
        toolkit = path(toolkit)
        from oneclick import source_manifest
        source_manifest(toolkit)
        command = [sys.executable, "-E", "-s", str(toolkit / "oneclick.py"), spec["command"],
                   "--state-dir", str(target), "--action", spec["action"], "--no-prompt", *spec["extra"]]
        if spec["target"] == "desk_acceptance":
            command += ["--desk-state-dir", str(self.selected["desk"])]
        if preview.state_binding is not None:
            if not isinstance(preview.state_binding, str) or not HEX.fullmatch(preview.state_binding):
                raise WorkflowError("state_invalid")
            command += ["--expected-preview", preview.state_binding]
        environment = {key: os.environ[key] for key in ("PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "TMPDIR", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS", "DISPLAY", "XDG_DATA_HOME", "XDG_CONFIG_HOME") if key in os.environ}
        environment["PYTHONUNBUFFERED"] = "1"
        hidden = []
        with tempfile.TemporaryDirectory(prefix=".workflow-input-", dir=self.journal) as directory:
            Path(directory).chmod(0o700)
            for item in spec["fields"]:
                name = item["name"]
                if name not in preview.values:
                    continue
                value = preview.values[name]
                if item["type"] in {"password", "api_key", "private_json"}:
                    hidden.extend(_hidden_values(value, item["type"]))
                    filename = Path(directory) / name
                    with filename.open("xb") as handle:
                        handle.write(value.encode("utf-8"))
                    filename.chmod(0o600)
                    value = str(filename)
                command.extend((item["flag"], str(value)))
            guard()
            if _anchor(target) != preview.binding:
                raise WorkflowError("target_changed")
            _check_native_preview(preview, spec, target)
            observed = self.executor(command, environment=environment, stop=stop)
            code = observed["returncode"]
            reason = observed.get("reason") or (None if code == 0 else "action_required" if code == 10 else "failed")
            return {"state": "succeeded" if code == 0 and reason is None else "partial" if code == 10 and reason == "action_required" else "failed",
                    "exit_code": code, "reason": reason,
                    "message": "该操作已完成，请查看返回的实际范围和结果。" if reason is None else MESSAGES[reason],
                    "details": _safe_details(observed.get("stdout", b""), hidden),
                    "raw_output_saved": False, "automatic_replay": False}

    def apply(self, preview, operation_id, *, toolkit_resolver, guard, stop=None):
        if not isinstance(preview, Preview) or preview.identifier not in CATALOG or not callable(guard):
            raise WorkflowError("invalid_request")
        if not isinstance(operation_id, str) or not UUID.fullmatch(operation_id):
            raise WorkflowError("invalid_request")
        if not 0 <= self.clock() - preview.created <= TTL:
            raise WorkflowError("expired")
        if not callable(toolkit_resolver):
            raise WorkflowError("toolkit_required")
        guard()
        target = self.selected[preview.target]
        if _anchor(target) != preview.binding or _values(CATALOG[preview.identifier], preview.values) != preview.values:
            raise WorkflowError("target_changed")
        folder = private_dir(self.journal)
        fd = os.open(folder / ".lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
        try:
            info = os.fstat(fd)
            if not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077 or info.st_nlink != 1:
                raise WorkflowError("state_invalid")
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise WorkflowError("busy") from None
            digest = hashlib.sha256(preview.nonce.encode("ascii")).hexdigest()
            file = folder / (operation_id + ".json")
            if file.exists():
                existing = self._read(operation_id)
                if existing["preview_digest"] != digest:
                    raise WorkflowError("conflict")
                result = dict(existing)
                result.pop("preview_digest", None)
                if result["state"] == "running":
                    result.update(state="unknown", reason="unknown", message=MESSAGES["unknown"])
                return result
            if sum(item.name.endswith(".json") for item in folder.iterdir()) >= MAX_OPERATIONS:
                raise WorkflowError("history_full")
            guard()
            toolkit = toolkit_resolver()
            if _anchor(target) != preview.binding:
                raise WorkflowError("target_changed")
            _check_native_preview(preview, CATALOG[preview.identifier], target)
            row = {"schema": 1, "kind": FORMAT, "operation_id": operation_id, "workflow": preview.identifier,
                   "target": preview.target, "label": CATALOG[preview.identifier]["label"],
                   "state": "running", "created_at": int(time.time()), "preview_digest": digest,
                   "automatic_replay": False}
            write_json(file, row)
            try:
                result = self._execute(preview, toolkit, guard=guard, stop=stop)
            except Exception as error:
                reason = error.reason if isinstance(error, WorkflowError) else "failed"
                result = {"state": "failed", "reason": reason, "message": MESSAGES[reason], "automatic_replay": False}
            row.update(result, completed_at=int(time.time()))
            write_json(file, row)
            result = dict(row)
            result.pop("preview_digest", None)
            return result
        finally:
            os.close(fd)
