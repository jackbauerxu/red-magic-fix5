"""Export reviewable message-server templates; never install or contact a host."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
from urllib.parse import urlsplit

from provisioning import audit_recovery, migration_bundle
from provisioning.common import SetupError, path, write_private


KIND = "red-magic-message-server-plan-v1"
SOURCES = [
    "https://documentation.ubuntu.com/release-notes/24.04/",
    "https://nginx.org/en/docs/http/ngx_http_proxy_module.html",
    "https://nginx.org/en/docs/http/ngx_http_core_module.html#client_max_body_size",
    "https://www.sqlite.org/backup.html",
    "https://docs.aws.amazon.com/AmazonS3/latest/API/API_PutObject.html",
    "https://docs.aws.amazon.com/AmazonS3/latest/API/API_HeadObject.html",
    "https://docs.aws.amazon.com/AmazonS3/latest/userguide/object-lock-configure.html",
]


def _origin(value):
    if (not isinstance(value, str) or not value.isascii() or len(value) > 1024
            or any(ord(char) < 33 or ord(char) > 126 for char in value)):
        raise SetupError("请输入完整的 HTTPS 记录中心域名，不要附加路径、参数或凭据。")
    try:
        parsed = urlsplit(value)
        host = parsed.hostname
        if (parsed.scheme != "https" or not host or parsed.username or parsed.password
                or parsed.port not in (None, 443) or parsed.path not in {"", "/"} or parsed.query or parsed.fragment
                or len(host) > 253 or host != host.lower()
                or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", item) for item in host.split("."))):
            raise ValueError()
        return "https://" + host, host
    except (ValueError, TypeError):
        raise SetupError("记录中心模板仅接受 HTTPS 标准 443 端口及明确域名。") from None


def capacity_plan(*, customers=20, turns_per_customer_per_day=20, visible_kib_per_turn=16,
                  retention_days=14, overhead_factor=4):
    """Planning arithmetic, explicitly not a measured capacity guarantee."""
    values = (customers, turns_per_customer_per_day, visible_kib_per_turn, retention_days, overhead_factor)
    if (any(type(value) is not int or value < 1 for value in values) or customers > 100000
            or turns_per_customer_per_day > 100000 or visible_kib_per_turn > 8192
            or retention_days > 365 or overhead_factor > 20):
        raise SetupError("容量规划参数超出可计算范围。")
    per_day = customers * turns_per_customer_per_day * visible_kib_per_turn * 1024
    estimate = per_day * retention_days * overhead_factor
    return {"schema": 1, "planning_only": True, "load_tested": False, "customers": customers,
            "turns_per_customer_per_day": turns_per_customer_per_day, "visible_kib_per_turn": visible_kib_per_turn,
            "retention_days": retention_days, "overhead_factor": overhead_factor,
            "estimated_visible_bytes_per_day": per_day, "estimated_ledger_bytes": estimate,
            "ledger_protection_limit_bytes": audit_recovery.MAX_DATABASE,
            "exceeds_current_database_limit": estimate > audit_recovery.MAX_DATABASE,
            "exceeds_70_percent_planning_threshold": estimate > audit_recovery.MAX_DATABASE * 7 // 10,
            "attachments_and_event_overhead_require_measurement": True}


def _nginx(host):
    # The upload envelope is a .rma of at most 522 MiB plus an 8192-byte
    # metadata prefix and four-byte length. The application enforces exact
    # lengths, session identity, Origin and CSRF before accepting it.
    return f"""# Red Magic central message server. Review certificate paths before installing.
# Put this file in an nginx http {{}} include directory, then run nginx -t.
server {{
    listen 80;
    server_name {host};
    access_log off;
    if ($host != "{host}") {{ return 444; }}
    return 308 https://{host}$request_uri;
}}

server {{
    listen 443 ssl;
    server_name {host};
    if ($host != "{host}") {{ return 444; }}
    ssl_certificate /etc/letsencrypt/live/{host}/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/{host}/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;
    server_tokens off;
    access_log off;
    error_log /var/log/nginx/red-magic-audit-error.log warn;
    client_max_body_size 1m;
    client_body_timeout 15s;
    add_header Strict-Transport-Security "max-age=31536000" always;

    location = /api/backups/import {{
        client_max_body_size 523m;
        proxy_request_buffering off;
        proxy_buffering off;
        proxy_max_temp_file_size 0;
        proxy_connect_timeout 10s;
        proxy_send_timeout 900s;
        proxy_read_timeout 900s;
        proxy_http_version 1.1;
        proxy_set_header Host "{host}";
        proxy_set_header Connection "";
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-Host "";
        proxy_set_header Forwarded "";
        proxy_next_upstream off;
        proxy_pass http://127.0.0.1:17645;
    }}

    location / {{
        proxy_request_buffering off;
        proxy_buffering off;
        proxy_max_temp_file_size 0;
        proxy_connect_timeout 10s;
        proxy_send_timeout 60s;
        proxy_read_timeout 300s;
        proxy_http_version 1.1;
        proxy_set_header Host "{host}";
        proxy_set_header Connection "";
        proxy_set_header X-Forwarded-Proto https;
        proxy_set_header X-Forwarded-Host "";
        proxy_set_header Forwarded "";
        proxy_next_upstream off;
        proxy_pass http://127.0.0.1:17645;
    }}
}}
"""


def _prepare(user, origin):
    return f"""#!/bin/sh
# Review and run as the dedicated ordinary account after installing prerequisites.
# This file is generated only; exporting it does not execute these commands.
set -eu
umask 077
if [ "$(id -u)" -eq 0 ] || [ "$(id -un)" != "{user}" ]; then
    echo "Run as the dedicated ordinary user {user}." >&2
    exit 10
fi
server_state="/home/{user}/.config/red-magic/message-audit"
server_installer="/home/{user}/Red-Magic-Setup.run"
if [ ! -f "$server_installer" ]; then
    echo "Place the verified Red-Magic-Setup.run at $server_installer first." >&2
    exit 10
fi
bash "$server_installer" --audit --action setup --state-dir "$server_state" --port 17645 --public-origin '{origin}' --no-prompt
bash "$server_installer" --audit --action service-install --state-dir "$server_state" --no-prompt
bash "$server_installer" --audit --action health --state-dir "$server_state" --no-prompt
"""


def _readme(origin, user):
    return f"""# Red Magic 消息回传与备份服务器配置

目标入口：**{origin}**。本目录是供审核、填写和安装的模板，导出不会创建服务器、改 DNS、申请证书、安装系统包或启动服务。

## 服务器起步配置

建议使用一台独立 Ubuntu 24.04 LTS 主机，4 vCPU、8 GiB 内存、100 GB SSD。记录中心、规则检查与调用外部检查 API 不要求 GPU。这是规划起点，未做并发容量或吞吐压测；自行运行大型本地模型须另算算力。

使用独立普通系统用户 `{user}`，状态目录 `/home/{user}/.config/red-magic/message-audit`。不要与可执行客户代码的系统账号混用。后端固定监听 `127.0.0.1:17645`，公网只开放 HTTPS 443；80 用于 HTTPS 跳转及你选择的证书签发流程。SSH 22 仅向自己的管理地址开放。备份出站需要明确 S3 目标的 HTTPS 443。

## 准备顺序

1. 在自己的服务器创建该普通账号，安装系统提供的 Python 3、venv、GnuPG、Nginx 和证书工具，确认系统时间正确。
2. 把已核对摘要的 `Red-Magic-Setup.run` 放到 `/home/{user}/Red-Magic-Setup.run`，由该账号持有。不要从本模板推断安装包已获生产签名。
3. 把域名指向此服务器，准备与域名一致的有效 TLS 证书；Nginx 模板的证书路径只是常见布局，需与实际证书一致。
4. 审核 `prepare-server.sh` 后以 `{user}` 运行。它调用现有 setup、service-install、health；缺少管理器或应用连接失败会退出，不把写文件当成启动成功。用户级 systemd 的无人登录开机恢复需要管理员另行配置并真实重启验收。
5. 管理员审核 `nginx-red-magic-audit.conf`，放入 Nginx 的 http include 目录，先执行 `nginx -t`，通过后才按自己的变更流程加载。模板未执行这一步。
6. 打开 {origin}，用服务器私有 `admin.connection.json` 登录。添加客户后分别交付该客户的 `.customer.json` 与受管工作区所需 `.ingest.json`。它们用途不同，管理员文件仅自己保管。
7. 客户确认记录政策后，在受管工作区提交一条明确的测试消息，并在“双向会话与自动检查”核对完整输入、AI 回复、工具内容和最终完整性。当前模板没有替你调用模型。

## 自动异地备份

编辑 `offsite-backup.example.json`：填写真实 S3 endpoint、region、bucket、prefix、Access Key、Secret Key 和独立备份口令，再明确设置 `enabled: true`。示例占位值会被程序拒绝。文件保留 `0600`，通过管理员 GUI 或对应配置文件入口导入，不把密钥或口令放进 URL/命令参数。

默认每 86400 秒制作一次中央一致快照，保留最近 7 份已上传核验的本地密文。记录中心后台运行时由 OffsiteWorker 调度；关闭中心则不会继续调度，重新启动会按持久任务和到期时间恢复。失败按退避重试相同密文，绝不重放客户任务。不能把 `enabled` 视为远端已收到备份，必须看每项作业的 `uploaded` 和 checksum 验证结果。

S3 对象键采用指定 prefix 加密文 SHA-256，使用 SigV4、`If-None-Match: *` 和上传 SHA-256。服务器确认摘要，或完整 GET 回读摘要一致后才标记成功。没有任何远端删除功能。`s3-minimum-policy.json` 只示范指定前缀的 PutObject/GetObject；请把桶名与前缀改成自己的值。启用 Bucket Versioning 和 Object Lock 是存储端的独立决定，需要在实际账户核验，模板不会代开或假定存在。

备份口令与 S3 凭据放在中心私有目录，但不进入备份包。把恢复口令另外妥善保管；只有密文而丢失口令无法恢复。目标使用本机数字回环 HTTP 时仅表示本机测试/存储，不能算已完成异地容灾。

## 当前容量与保存范围

中央 SQLite 主库保护上限是 **512 MiB**，可见条目总上限 **500,000**，单运行上限 **100,000**；旧事件账本也有独立上限。100 GB SSD 不会解除这些程序保护。达到限制会明确阻止继续接收或执行，不能把此配置宣传为不限量服务。

粗略估算：每日客户数 × 每人每日轮次 × 每轮可见正文 KiB × 1024 × 保留天数 × 实测存储系数。示例系数 4 仅为规划参数，碎片、索引、工具输出、附件和密文开销必须用真实业务测量。`server-plan.json` 的例子与上限对比可以复算。

默认中央保留 14 天，可按政策设置 1–365 天；清理保留期与远端备份保管期分别管理。自动备份本地缓存保护为 4 GiB，最多登记 512 项作业；到上限保留待传副本并阻断新作业，需要管理员先核验和整理。

`.rma` 是中央备份；`.rmm` 是本版统一迁移/异地备份包，包含中央 .rma 及明确选择的项目/只读历史。尚未送到中央的工作区待传消息不在中央快照中。选择工作区历史迁移时，必须先停机并核验待回传队列为空。迁移包最大 2 GiB、最多 4 个受控项目，每项目沿用 256 MiB 上限；附件每消息 1 个、96 KiB。

## 恢复和切换

从 S3 取得所需 `.rmm`，复制到目标服务器的私有目录并设置 `0600`。先预览、核对摘要和范围，再恢复到一个全新的私有目录。中央数据库恢复会核验对话和检查结果，撤销副本里的旧凭据、停用客户、清除旧同意，关闭语义外发并生成新管理员连接文件。项目是核验后的文件副本；旧会话历史是只读档案，不能自动续跑模型或工具。

源机仍需按切换计划停止并核验，程序没有远程撤销源机凭据的能力。目标通过新的地址、TLS、客户重新授权/同意、真实任务和完整回传验收后再切换入口。异地备份配置及口令不随包恢复，需要重新明确配置。至少保留一份源数据或已核验独立副本，直到恢复演练和切换完成。

## 入口限制

Nginx 模板普通请求上限 1 MiB；仅现有 `/api/backups/import` 的 `.rma` 上传放宽至 523 MiB，应用仍按 522 MiB 密文和最多 8196 字节前缀精确校验。模板不重写 Origin、不替客户补授权、不允许代理自动重试 POST；管理动作继续由应用验证身份、Origin 与 CSRF。运行与验收 GUI 的本机端口 17647 应通过本人 SSH 转发使用，不在本模板公开。

## 资料

""" + "\n".join("- " + url for url in SOURCES) + "\n"


def export(output_dir, public_origin, service_user="redmagic"):
    """Create a new directory of templates and hashes, with zero side effects outside it."""
    origin, host = _origin(public_origin)
    if (not isinstance(service_user, str) or service_user == "root"
            or not re.fullmatch(r"[a-z_][a-z0-9_-]{0,30}", service_user)):
        raise SetupError("服务账号应为明确的普通 Linux 用户名。")
    destination = path(output_dir)
    parent = migration_bundle._directory(destination.parent, private=False)
    if destination.exists():
        raise SetupError("配置导出目录已存在，未覆盖。")
    sample = {"schema": 1, "kind": "red-magic-offsite-backup-config", "provider": "s3",
              "endpoint": "https://s3.ap-southeast-1.amazonaws.com", "region": "ap-southeast-1",
              "bucket": "replace-with-your-backup-bucket", "prefix": "red-magic/messages",
              "access_key_id": "REPLACE_WITH_ACCESS_KEY_ID", "secret_access_key": "REPLACE_WITH_SECRET_ACCESS_KEY",
              "backup_passphrase": "REPLACE_WITH_A_LONG_UNIQUE_BACKUP_PASSPHRASE",
              "interval_seconds": 86400, "retain_local": 7, "enabled": False,
              "sources": {"projects": [], "desk_state_dir": None}}
    iam = {"Version": "2012-10-17", "Statement": [{"Sid": "RedMagicEncryptedBackupPrefix", "Effect": "Allow",
           "Action": ["s3:PutObject", "s3:GetObject"], "Resource": "arn:aws:s3:::replace-with-your-backup-bucket/red-magic/messages/*"}]}
    plan = {"schema": 1, "kind": KIND, "public_origin": origin, "service_user": service_user,
            "state_dir": f"/home/{service_user}/.config/red-magic/message-audit", "local_bind": "127.0.0.1:17645",
            "suggested_host": {"os": "Ubuntu 24.04 LTS", "vcpu": 4, "memory_gib": 8, "ssd_gb": 100, "gpu_required_for_api_review": False},
            "capacity": capacity_plan(), "limits": {"ledger_bytes": audit_recovery.MAX_DATABASE,
                "transcript_entries": 500000, "entries_per_run": 100000, "attachment_bytes": 98304,
                "migration_bundle_bytes": migration_bundle.MAX_TOTAL, "offsite_local_cache_bytes": 4 * 1024**3},
            "credentials_included": False, "server_deployed": False, "dns_changed": False,
            "service_started": False, "production_acceptance_passed": False, "sources": SOURCES}
    encode = lambda value: json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True) + "\n"
    documents = {"README.md": _readme(origin, service_user), "prepare-server.sh": _prepare(service_user, origin),
                 "nginx-red-magic-audit.conf": _nginx(host), "offsite-backup.example.json": encode(sample),
                 "s3-minimum-policy.json": encode(iam), "server-plan.json": encode(plan)}
    stage = Path(tempfile.mkdtemp(prefix=".red-magic-server-config-", dir=parent))
    published = False
    try:
        manifest = []
        for name, text in documents.items():
            write_private(stage / name, text)
            # Generated commands remain non-executable until the user chooses
            # to run them explicitly with a shell after reviewing the template.
            raw = text.encode("utf-8")
            manifest.append({"path": name, "bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest()})
        write_private(stage / "SHA256SUMS", "".join(row["sha256"] + "  " + row["path"] + "\n" for row in sorted(manifest, key=lambda x: x["path"])))
        audit_recovery._sync_directories(stage)
        published = True
        migration_bundle._publish(stage, destination)
        stage = None
        return {"schema": 1, "kind": KIND, "status": "exported", "directory": str(destination),
                "public_origin": origin, "files": manifest, "server_deployed": False, "service_started": False,
                "network_contacted": False, "credentials_included": False}
    except Exception:
        if published and destination.exists():
            raise SetupError("配置目录可能已发布，但最终持久化未确认；请先核对目标目录，未自动覆盖。") from None
        raise
    finally:
        if stage is not None:
            shutil.rmtree(stage)
