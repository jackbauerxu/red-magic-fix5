"""Encrypted, same-installation recovery of gateway data and installer records.

Archives are inert data. Restore never executes archived programs, changes a
Cloudflare resource, or publishes a historical user policy automatically. A
separate activation step verifies the restored policy and local authentication
before bringing connectors back. Transaction checkpoints live outside both
restored roots; interrupted writes are rolled back while the service stays down.
"""
from __future__ import annotations

import contextlib
import datetime as dt
import functools
import gzip
import hashlib
import hmac
import io
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import shutil
import stat
import tarfile
import tempfile
import time

import gateway as core
import multiuser
import updates
from provisioning import easy_state, update_runtime
from provisioning.common import SetupError, json_object, lock, path, private_dir, read_private, write_json, write_private


FORMAT = "claude-gateway-complete-backup-v1"
OWNER_FORMAT = "claude-gateway-recovery-owner-v1"
GATEWAY_NAMES = frozenset({"config.json", "images.lock.json", "state", "secrets", "devices", "users"})
MAX_BYTES = 20 * 1024**3
MAX_FILE = 8 * 1024**3 - 1
MAX_FILES = 100000
MAX_MANIFEST = 32 * 1024**2
MAX_ENCRYPTED = MAX_BYTES + 64 * 1024**2
DISK_RESERVE = 256 * 1024**2
MAX_BACKUPS = 1000
ID = re.compile(r"b-[0-9]{8}T[0-9]{6}Z-[a-f0-9]{12}\Z")
TXID = re.compile(r"r-[a-f0-9]{24}\Z")
_RESTING_PHASES = {"restored_stopped", "review_ready", "review_failed", "activated", "activation_failed", "rolled_back_stopped"}
_REVIEWABLE_PHASES = {"restored_stopped", "review_ready", "review_failed", "activation_failed", "rolled_back_stopped"}
_KEY = secrets.token_bytes(32)
EXCLUDED = ["网关 backups/checkpoints、生成配置与程序源码", "运行锁、临时目录和 socket（发现链接会中止）",
            "安装目录内已识别的下载包、源码归档及脚本缓存", "操作系统服务定义、工具包程序、Cloudflare 远端资源和客户端/VM"]
EXCLUDED.append("签名更新信任锚、最高已见版本和灰度登记保留当前值，不随业务备份回退")
_MESSAGES = {
    "server_required": "完整备份恢复向导目前用于已准备的 Linux 严格多用户服务端。",
    "installation_changed": "安装身份、目录或入口已变化；请重新选择原安装。",
    "restart_required": "工具包已切换，请重启管理界面后再修改。",
    "operation_busy": "其他安装或维护操作正在执行，或私有状态不能锁定；请稍后重试。",
    "external_update_state": "更新记录位于安装目录之外，本向导无法完整覆盖；请先单独保护该目录并使用明确的迁移流程。",
    "unfinished_updates": "镜像更新有未完成事务；请先通过更新恢复流程处理，再创建可恢复的完整备份。",
    "state_not_private": "备份或恢复目录的权限、所有者或文件类型无法核验；未覆盖原数据。",
    "state_invalid": "恢复记录不完整或无法核验；请保留现场，不要删除检查点。",
    "busy": "另一个安装、更新或管理任务正在运行，请稍后重试。",
    "active_connections": "网关仍有正在处理的连接，请待任务结束后再备份或恢复。",
    "activity_unknown": "当前连接数无法确认，未开始停机维护；请先检查服务状态。",
    "passphrase_invalid": "加密口令需为 16–1024 个字符，不能含换行或空字符。",
    "gpg_unavailable": "没有找到可用的 GnuPG；请安装 gnupg 后重试。",
    "crypt_failed": "备份加密或解密未通过；请核对口令、文件完整性和磁盘空间。",
    "decrypt_output_limit": "备份声明的解密大小超过本次安全输出预算，临时内容已清理；请核对备份大小并释放磁盘空间后重试。",
    "disk_space_unknown": "无法确认恢复目录的可用磁盘空间，未继续写入；请检查磁盘和目录访问后重试。",
    "insufficient_disk": "可用磁盘空间不足，未开始维护；请先保留旧备份并释放足够空间。",
    "inventory_unsupported": "数据含无法安全备份的链接、特殊文件、程序文件或超限内容，请先核对原目录。",
    "backup_not_found": "没有找到属于这个安装的已登记备份，请重新选择。",
    "backup_changed": "备份文件与登记摘要不一致，或读取期间发生变化；未恢复。",
    "backup_registration_uncertain": "备份登记的最终保存状态尚未确认，未继续删除该路径的文件；请查看已登记备份并核验文件完整性，保留原备份后再处理。",
    "backup_capacity_reached": "已达到 1000 份备份的登记上限，未新增备份。请先保存并核对旧备份的异机副本，再由管理员停止备份操作，将选定密文与同名 .json 登记文件成对迁出 backups 目录；保留恢复事务和检查点。",
    "archive_invalid": "备份内容、路径、大小或校验值不符合完整备份格式；未恢复。",
    "wrong_target": "此备份不属于当前同路径安装身份，不能直接覆盖；跨机器迁移需专门核验。",
    "confirmation_invalid": "恢复确认内容已失效或改变，请重新预览后确认。",
    "confirmation_expired": "恢复预览已过期，请重新核验备份并确认。",
    "current_changed": "预览后当前用户、凭证、额度或安装配置已改变，请重新查看差异后确认。",
    "restore_interrupted": "上次恢复尚未完成，请先处理未完成恢复；服务应保持停止。",
    "restore_failed": "恢复未完成，已保留恢复前检查点；请处理未完成恢复并核验状态。",
    "rollback_failed": "无法安全回退部分状态；已尝试关闭入口，请核验服务并保留备份和检查点。",
    "activation_required": "数据已恢复但服务保持停止；请确认旧 Key、额度和账本影响后启动验收。",
    "review_required": "请先完成数据恢复，再仅启动管理服务进行复核。",
    "review_failed": "管理复核环境未通过隔离或健康检查，已尝试关闭所有服务；请检查运行环境后重试。",
    "acknowledgement_required": "请先确认已经核对恢复旧凭证、用户状态、额度和账本的影响。",
    "activation_failed": "恢复数据的启动验收未通过，已尝试关闭入口；请检查恢复后的用户授权和服务状态。",
    "operation_failed": "本次操作未完成，请查看恢复状态并保留现有文件。",
}


class RecoveryError(SetupError):
    def __init__(self, reason):
        self.reason = reason if reason in _MESSAGES else "operation_failed"
        super().__init__(_MESSAGES[self.reason])


class _Discard:
    def write(self, text): return len(text)
    def flush(self): pass


def _safe(reason="operation_failed"):
    def decorate(function):
        @functools.wraps(function)
        def call(*args, **kwargs):
            with contextlib.redirect_stdout(_Discard()), contextlib.redirect_stderr(_Discard()):
                try:
                    return function(*args, **kwargs)
                except RecoveryError:
                    raise
                except easy_state.EasyStateError as error:
                    raise RecoveryError(error.reason if error.reason in {"restart_required", "operation_busy"} else reason) from None
                except Exception:
                    raise RecoveryError(reason) from None
        return call
    return decorate


def _canonical(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def _digest(value): return hashlib.sha256(_canonical(value)).hexdigest()


def _now(): return dt.datetime.now(dt.timezone.utc).isoformat()


def _timestamp(value):
    try:
        if not isinstance(value, str) or len(value) > 40 or dt.datetime.fromisoformat(value).tzinfo is None:
            raise ValueError()
    except (ValueError, TypeError):
        raise RecoveryError("state_invalid") from None
    return value


def _password(value):
    if not isinstance(value, str) or not 16 <= len(value) <= 1024 or any(c in value for c in "\n\r\0"):
        raise RecoveryError("passphrase_invalid")
    return value


def _context(record):
    try:
        current = easy_state._fresh(record)
        if current["role"] != "server" or not current.get("runtime_prepared"):
            raise RecoveryError("server_required")
        root, installer = path(current["identity"]), path(current["state_dir"])
        easy_state._directory(root)
        if installer != Path(str(root) + ".installer"):
            raise RecoveryError("installation_changed")
        if path(current["updates_state_dir"]) != installer / "updates":
            raise RecoveryError("external_update_state")
        g = core.Gateway(root)
        g.require_initialized()
        if not multiuser.enabled(root):
            raise RecoveryError("server_required")
        c = g.c
        if c["mode"] != current["plan"]["mode"] or c["domain"] != current["plan"]["domain"]:
            raise RecoveryError("installation_changed")
        journal = json_object(read_private(installer / "installer.json"))
        instance = journal["plan"].get("installation_id")
        if not isinstance(instance, str) or not re.fullmatch(r"[a-f0-9]{32}", instance):
            raise RecoveryError("installation_changed")
        binding = {"gateway_root": str(root), "installer_dir": str(installer), "installation_id": instance,
                   "mode": c["mode"], "domain": c["domain"]}
        original = g.compose
        def quiet(*args, **kwargs):
            kwargs["capture"] = True
            return original(*args, **kwargs)
        g.compose = quiet
        return current, g, binding
    except RecoveryError:
        raise
    except easy_state.EasyStateError as error:
        raise RecoveryError(error.reason if error.reason in {"restart_required", "operation_busy"} else "installation_changed") from None
    except Exception:
        raise RecoveryError("installation_changed") from None


def _repository(binding, *, create=False):
    root = path(binding["gateway_root"] + ".recovery")
    expected = {"schema": 1, "format": OWNER_FORMAT, "binding": binding}
    if not root.exists():
        if not create: return None
        private_dir(root)
    else:
        easy_state._directory(root)
    raw = read_private(root / "owner.json", missing=True)
    if raw is None:
        if not create or any(root.iterdir()): raise RecoveryError("state_not_private")
        write_json(root / "owner.json", expected)
    elif json_object(raw) != expected:
        raise RecoveryError("wrong_target")
    return root


def _emergency_context(record):
    """Resolve only an already-owned transaction when gateway files are mid-swap."""
    try:
        easy_state._require_role("server")
        if (not isinstance(record, dict) or record.get("role") != "server"
                or record.get("target") != {"gateway_root": record.get("identity")}):
            raise ValueError()
        root = path(record["identity"])
        installer = path(record["state_dir"])
        if installer != Path(str(root) + ".installer"): raise ValueError()
        easy_state._directory(root)
        easy_state._directory(installer)
        if read_private(root / ".gateway-kit").decode() != multiuser.MULTI_MARKER: raise ValueError()
        repo = path(str(root) + ".recovery")
        easy_state._directory(repo)
        owner = json_object(read_private(repo / "owner.json"))
        if (owner.get("schema") != 1 or owner.get("format") != OWNER_FORMAT
                or not isinstance(owner.get("binding"), dict)):
            raise ValueError()
        binding = owner["binding"]
        if binding["gateway_root"] != str(root) or binding["installer_dir"] != str(installer): raise ValueError()
        journal = json_object(read_private(installer / "installer.json"))
        if ("_expected_toolkit_directory" in record
                and journal.get("toolkit_directory") != record["_expected_toolkit_directory"]):
            raise RecoveryError("restart_required")
        if (journal.get("role") != "server" or journal.get("identity") != str(root)
                or not isinstance(binding.get("installation_id"), str)
                or not re.fullmatch(r"[a-f0-9]{32}", binding["installation_id"])
                or journal.get("plan", {}).get("installation_id") != binding["installation_id"]
                or journal.get("plan", {}).get("root") != str(root)
                or journal.get("plan", {}).get("mode") != binding["mode"]
                or journal.get("plan", {}).get("domain") != binding["domain"]):
            raise ValueError()
        summary = journal.get("summary", {})
        if (not isinstance(summary, dict) or not isinstance(summary.get("updates", {}), dict)
                or summary.get("updates", {}).get("state_dir", str(installer / "updates")) != str(installer / "updates")):
            raise ValueError()
        tx = _transaction(repo)
        if tx is None or tx["phase"] not in {"quiescing", "applying", "review_preparing", "activating", "rolling_back", "rollback_failed"}:
            raise ValueError()
        current = {**record, "updates_state_dir": str(installer / "updates")}
        g = core.Gateway(root)
        original = g.compose
        def quiet(*args, **kwargs):
            kwargs["capture"] = True
            return original(*args, **kwargs)
        g.compose = quiet
        return current, g, binding, repo
    except RecoveryError:
        raise
    except Exception:
        raise RecoveryError("state_invalid") from None


@contextlib.contextmanager
def _recovery_locked(record):
    try:
        current, g, binding = _context(record)
        repo = _repository(binding)
        if repo is None: raise RecoveryError("state_invalid")
    except RecoveryError as error:
        if error.reason in {"restart_required", "operation_busy"}: raise
        current, g, binding, repo = _emergency_context(record)
    try:
        with lock(current["state_dir"]), lock(current["updates_state_dir"]), g.lock(), lock(repo):
            try: _, _, checked = _context(record)
            except RecoveryError as error:
                if error.reason in {"restart_required", "operation_busy"}: raise
                _, _, checked, _ = _emergency_context(record)
            if checked != binding: raise RecoveryError("installation_changed")
            yield current, g, binding, repo
    except RecoveryError: raise
    except SetupError: raise RecoveryError("busy") from None


@contextlib.contextmanager
def _locked(record):
    current, g, binding = _context(record)
    try:
        with lock(current["state_dir"]), lock(current["updates_state_dir"]), g.lock():
            fresh, _, checked = _context(record)
            if checked != binding: raise RecoveryError("installation_changed")
            repo = _repository(binding, create=True)
            with lock(repo):
                yield fresh, g, binding, repo
    except RecoveryError:
        raise
    except SetupError:
        raise RecoveryError("busy") from None


def _excluded(relative):
    p = PurePosixPath(relative)
    if (p.parts[:2] == ("installer", "toolkit-updates")
            or p.as_posix() == "installer/updates/toolkit-registration.json"):
        return True
    if any(part in {".", "..", "backups", "checkpoints", "__pycache__", "gateway-stage"}
           or part.startswith((".setup-", ".tmp-", "backup-", "restore-", "gpg-"))
           or part.endswith((".lock", ".sock")) for part in p.parts):
        return True
    if p.parts[0] == "installer" and str(p).endswith((".tar", ".tar.gz", ".zip", ".gpg", ".run", ".deb", ".pkg", ".whl", ".exe", ".bin", ".py", ".sh", ".command", ".ps1")):
        return True
    return False


def _safe_name(name):
    if (not isinstance(name, str) or len(name) > 4096 or "\\" in name
            or any(ord(c) < 32 or ord(c) == 127 for c in name)):
        raise RecoveryError("archive_invalid")
    parts = PurePosixPath(name).parts
    if (not parts or parts[0] not in {"gateway", "installer"} or PurePosixPath(name).is_absolute()
            or any(x in {".", "..", ""} for x in name.split("/")) or _excluded(name)
            or parts[0] == "gateway" and len(parts) > 1 and parts[1] not in GATEWAY_NAMES):
        raise RecoveryError("archive_invalid")
    return name


def _hash_file(filename, *, private=False, maximum=MAX_FILE):
    filename = path(filename)
    before = filename.lstat()
    if (not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > maximum
            or private and (before.st_uid != os.geteuid() or before.st_mode & 0o077)):
        raise RecoveryError("state_not_private")
    fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    value = hashlib.sha256()
    with os.fdopen(fd, "rb") as stream:
        first = os.fstat(stream.fileno())
        if (first.st_ino, first.st_dev, first.st_size) != (before.st_ino, before.st_dev, before.st_size):
            raise RecoveryError("backup_changed")
        read = 0
        while chunk := stream.read(1024**2):
            read += len(chunk)
            if read > maximum: raise RecoveryError("inventory_unsupported")
            value.update(chunk)
        after = os.fstat(stream.fileno())
        if (first.st_size, first.st_mtime_ns, first.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise RecoveryError("backup_changed")
    return {"type": "file", "size": read, "sha256": value.hexdigest()}


def _inventory(roots):
    entries, total = [], 0
    for prefix, base in roots.items():
        base = path(base)
        if not base.is_dir(): raise RecoveryError("inventory_unsupported")
        pending = [(base, prefix)]
        while pending:
            filename, relative = pending.pop()
            if _excluded(relative): continue
            _safe_name(relative)
            info = filename.lstat()
            if stat.S_ISSOCK(info.st_mode) and relative.startswith("gateway/state/"):
                continue
            if stat.S_ISDIR(info.st_mode):
                if prefix == "installer" and (info.st_uid != os.geteuid() or info.st_mode & 0o077):
                    raise RecoveryError("state_not_private")
                entries.append({"path": relative, "type": "dir", "size": 0, "sha256": None})
                for child in sorted(filename.iterdir(), reverse=True):
                    if relative == "gateway" and child.name not in GATEWAY_NAMES: continue
                    pending.append((child, relative + "/" + child.name))
            elif stat.S_ISREG(info.st_mode):
                if prefix == "installer" and info.st_mode & 0o111:
                    raise RecoveryError("inventory_unsupported")
                item = _hash_file(filename, private=prefix == "installer")
                total += item["size"]
                entries.append({"path": relative, **item})
            else:
                raise RecoveryError("inventory_unsupported")
            if len(entries) > MAX_FILES or total > MAX_BYTES:
                raise RecoveryError("inventory_unsupported")
    return sorted(entries, key=lambda e: e["path"])


def _size(entries): return sum(entry["size"] for entry in entries)


def _disk_budget(directory):
    """Bound this operation's writes while reserving room for the live service.

    This is a point-in-time budget, not a reservation against other processes
    writing to the same filesystem. Extraction performs its own later check.
    """
    try:
        free = shutil.disk_usage(directory).free
        if type(free) is not int or free < 0: raise ValueError()
    except (OSError, ValueError, TypeError, AttributeError):
        raise RecoveryError("disk_space_unknown") from None
    if free < DISK_RESERVE:
        raise RecoveryError("insufficient_disk")
    return free - DISK_RESERVE


def _free(repo, required):
    if _disk_budget(repo) < required:
        raise RecoveryError("insufficient_disk")


def _sync_dirs(directories):
    for directory in sorted(set(directories), key=lambda p: len(p.parts), reverse=True):
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try: os.fsync(fd)
        finally: os.close(fd)


def _durable_replace(source, destination):
    os.replace(source, destination)
    # Checkpoint parents may have been created just before this rename. Flush
    # their ancestors as well, before the next irreversible namespace change.
    _sync_dirs([*source.parents, *destination.parents])


def _user_changes(current_root, old_root):
    now = {u["name"]: u for u in multiuser.load_users(current_root)}
    old = {u["name"]: u for u in multiuser.load_users(old_root)}
    result = []
    for name in sorted(now.keys() | old.keys()):
        before, after = now.get(name), old.get(name)
        result.append({"name": name, "current_status": before["status"] if before else "absent",
                       "backup_status": after["status"] if after else "absent",
                       "key_changed": bool(before and after and before["token"] != after["token"]),
                       "identity_changed": bool(before and after and before["key_id"] != after["key_id"]),
                       "account_changed": bool(before and after and before["resolved_account"] != after["resolved_account"]),
                       "limits_changed": bool(before and after and any(before[k] != after[k] for k in ("daily_tokens", "monthly_cost", "max_concurrency", "rpm")))})
    return result


def _user_counts(changes):
    result = {}
    for label, field in (("current", "current_status"), ("backup", "backup_status")):
        counts = {state: sum(row[field] == state for row in changes)
                  for state in ("active", "disabled", "pending", "revoked")}
        result[label] = {"total": sum(counts.values()), **counts}
    return result


def _control(current, g):
    files = {"installer": json_object(read_private(Path(current["state_dir"]) / "installer.json"))}
    policy = read_private(Path(current["updates_state_dir"]) / "policy.json", missing=True)
    files["update_policy"] = json_object(policy) if policy else None
    return _digest({"config": g.c, "users": multiuser.load_users(g.root), "records": files})


def _idle(repo):
    value = _transaction(repo)
    if value and value["phase"] not in _RESTING_PHASES:
        raise RecoveryError("restore_interrupted")


def _pause_updates(current):
    directory = Path(current["updates_state_dir"])
    if not (directory / "policy.json").exists(): return
    value = updates.load_policy(directory)
    if any(value[k] != current[k] for k in ("role", "identity", "target")):
        raise RecoveryError("installation_changed")
    value["mode"], value["updated_utc"] = "off", _now()
    write_json(directory / "policy.json", value)


def _settled_images(installer, reason="unfinished_updates"):
    raw = read_private(Path(installer) / "updates/runtime/images/transaction.json", missing=True)
    if raw is not None and json_object(raw).get("phase") not in {"complete", "rolled_back"}:
        raise RecoveryError(reason)


def _connections(g, running):
    if "edge" not in running: return
    try:
        active = update_runtime._edge_connections(g)
    except Exception:
        raise RecoveryError("activity_unknown") from None
    if active: raise RecoveryError("active_connections")


def _stop(g):
    g.compose("stop", "--timeout", "60", timeout=180)
    if any(state not in {"created", "exited"} for state in multiuser.container_states(g).values()):
        raise RecoveryError("restore_failed")


def _close(g):
    # This must still work between two config-file renames after a crash.
    try:
        g.compose("stop", "--timeout", "30", check=False, timeout=120)
        return all(state in {"created", "exited"} for state in multiuser.container_states(g).values())
    except Exception: return False


def _review_services(g, expected):
    states = multiuser.container_states(g)
    if (set(states) - set(core.service_set(g.c))
            or any(state != "running" if name in expected else state not in {"created", "exited"}
                   for name, state in states.items())
            or set(expected) - set(states)):
        raise RecoveryError("review_failed")


def _review_topology(g):
    """Accept only the current strict-mode generated topology, never an overlay."""
    if g.c["mode"] not in {"tunnel", "private"} or not multiuser.enabled(g.root):
        raise RecoveryError("review_failed")
    locks = json_object(read_private(g.root / "images.lock.json"))
    expected = core.make_compose(g.root, g.c, locks)
    actual = json_object(read_private(g.root / "compose.json"))
    if actual != expected:
        raise RecoveryError("review_failed")
    # A host-network container ignores port bindings. Comparison above excludes
    # network_mode, external networks, overrides and unexpected service hooks.
    magpie = actual["services"]["magpie"]
    if (magpie["ports"] != [f"127.0.0.1:{g.c['admin_port']}:3430"]
            or magpie["networks"] != ["backend"]):
        raise RecoveryError("review_failed")
    result = core.run(["docker", "version", "--format", "{{.Server.Version}}"], timeout=30)
    version = result.stdout.decode("utf-8", "strict").strip()
    if (result.returncode != 0 or len(version) > 128
            or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.]+)?", version)
            or int(version.split(".")[0]) < 28):
        raise RecoveryError("review_failed")


def _inspect(kind, identity):
    result = core.run(["docker", "inspect", "--type", kind, "--format", "{{json .}}", identity], timeout=30)
    if result.returncode != 0 or not isinstance(result.stdout, bytes) or len(result.stdout) > 2 * 1024**2:
        raise RecoveryError("review_failed")
    return json_object(result.stdout)


def _review_container(g, *, running):
    """Read actual Docker bindings before starting and again after health checks."""
    result = g.compose("ps", "--all", "--quiet", "magpie", timeout=30)
    identifier = result.stdout.decode("ascii", "strict").strip()
    if result.returncode != 0 or not re.fullmatch(r"[a-f0-9]{64}", identifier):
        raise RecoveryError("review_failed")
    value = _inspect("container", identifier)
    host, settings = value["HostConfig"], value["NetworkSettings"]
    project = core.project_name(g.root)
    network_name = project + "_backend"
    expected_ports = {"3430/tcp": [{"HostIp": "127.0.0.1", "HostPort": str(g.c["admin_port"])}]}
    labels = value["Config"]["Labels"]
    if (value.get("Id") != identifier or value["State"].get("Running") is not running
            or labels.get("com.docker.compose.project") != project
            or labels.get("com.docker.compose.service") != "magpie"
            or host.get("NetworkMode") != network_name
            or host.get("Privileged") is not False or host.get("PublishAllPorts") is not False
            or host.get("PortBindings") != expected_ports
            or set(settings.get("Networks", {})) != {network_name}):
        raise RecoveryError("review_failed")
    if running:
        bound = {key: ports for key, ports in settings["Ports"].items() if ports}
        if bound != expected_ports or value["State"].get("Health", {}).get("Status") != "healthy":
            raise RecoveryError("review_failed")
    network = _inspect("network", network_name)
    network_labels = network.get("Labels", {})
    options = network.get("Options")
    if options is None: options = {}
    members = network.get("Containers")
    if members is None: members = {}
    safe_options = {"com.docker.network.bridge.gateway_mode_ipv4": {"nat"},
                    "com.docker.network.bridge.gateway_mode_ipv6": {"nat"},
                    "com.docker.network.bridge.host_binding_ipv4": {"127.0.0.1"},
                    "com.docker.network.bridge.enable_ip_masquerade": {"true"},
                    "com.docker.network.bridge.enable_icc": {"true", "false"}}
    if (network.get("Name") != network_name or network.get("Driver") != "bridge"
            or network.get("Scope") != "local" or network.get("EnableIPv6") is not False
            or not isinstance(network.get("Id"), str) or not re.fullmatch(r"[a-f0-9]{64}", network["Id"])
            or network_labels.get("com.docker.compose.project") != project
            or network_labels.get("com.docker.compose.network") != "backend"
            or not isinstance(options, dict)
            or any(key not in safe_options or val not in safe_options[key] for key, val in options.items())
            or not isinstance(members, dict) or set(members) - {identifier}):
        raise RecoveryError("review_failed")
    if running and settings["Networks"][network_name].get("NetworkID") != network.get("Id"):
        raise RecoveryError("review_failed")


def _declared_output_exceeds(status, maximum):
    """Read only GPG's machine status; never classify localized stderr text."""
    if not isinstance(status, bytes): return False
    binary = False
    for line in status.splitlines():
        if line.startswith(b"[GNUPG:] PLAINTEXT "):
            binary = line.startswith(b"[GNUPG:] PLAINTEXT 62 ")
        elif binary:
            size = re.fullmatch(rb"\[GNUPG:\] PLAINTEXT_LENGTH ([0-9]{1,20})", line)
            if size and int(size[1]) > maximum: return True
    return False


def _crypt(g, source, destination, password, *, decrypt=False):
    """Same AES256/GPG mechanism as core, bounded before plaintext is written."""
    executable = shutil.which("gpg")
    if not executable: raise RecoveryError("gpg_unavailable")
    maximum = min(MAX_ENCRYPTED, _disk_budget(destination.parent)) if decrypt else MAX_ENCRYPTED
    # GPG interprets zero as unlimited. Do not start a subprocess at that bound.
    if maximum <= 0: raise RecoveryError("insufficient_disk")
    try:
        with tempfile.TemporaryDirectory(prefix="gpg-", dir=destination.parent) as home:
            args = [executable, "--no-options", "--homedir", home, "--batch", "--yes", "--no-tty",
                    "--no-symkey-cache", "--pinentry-mode", "loopback", "--passphrase-fd", "0",
                    "--output", str(destination)]
            args += (["--status-fd", "2", "--max-output", str(maximum), "--decrypt", str(source)] if decrypt else
                     ["--symmetric", "--cipher-algo", "AES256", "--s2k-mode", "3", "--s2k-count", "65011712", str(source)])
            try:
                result = core.run(args, data=(password + "\n").encode(), capture=True, timeout=900, check=False)
                if result.returncode:
                    if decrypt and _declared_output_exceeds(result.stderr, maximum):
                        raise RecoveryError("decrypt_output_limit")
                    raise RecoveryError("crypt_failed")
                destination.chmod(0o600)
                if destination.stat().st_size > maximum:
                    raise RecoveryError("decrypt_output_limit" if decrypt else "crypt_failed")
            finally:
                tool = shutil.which("gpgconf")
                if tool: core.run([tool, "--homedir", home, "--kill", "all"], check=False, capture=True)
    except RecoveryError:
        destination.unlink(missing_ok=True)
        raise
    except Exception:
        destination.unlink(missing_ok=True)
        raise RecoveryError("crypt_failed") from None
    except BaseException:
        destination.unlink(missing_ok=True)
        raise


def _make_archive(filename, roots, binding):
    entries = _inventory(roots)
    manifest = {"schema": 1, "format": FORMAT, "binding": binding, "created_at": _now(),
                "entries": entries, "excluded": EXCLUDED}
    raw = _canonical(manifest)
    if len(raw) > MAX_MANIFEST: raise RecoveryError("inventory_unsupported")
    with tarfile.open(filename, "w:gz", format=tarfile.USTAR_FORMAT) as archive:
        meta = tarfile.TarInfo("manifest.json")
        meta.size, meta.mode = len(raw), 0o600
        archive.addfile(meta, io.BytesIO(raw))
        for entry in entries:
            item = tarfile.TarInfo(entry["path"])
            item.mode = 0o700 if entry["type"] == "dir" else 0o600
            if entry["type"] == "dir":
                item.type = tarfile.DIRTYPE
                archive.addfile(item)
                continue
            item.size = entry["size"]
            prefix, *parts = PurePosixPath(entry["path"]).parts
            source = roots[prefix].joinpath(*parts)
            fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
            with os.fdopen(fd, "rb") as stream:
                archive.addfile(item, stream)
            if _hash_file(source, private=prefix == "installer") != {k: entry[k] for k in ("type", "size", "sha256")}:
                raise RecoveryError("backup_changed")
    filename.chmod(0o600)
    return manifest


def _read_exact(stream, count):
    output = bytearray()
    while len(output) < count:
        value = stream.read(min(1024**2, count - len(output)))
        if not value: raise RecoveryError("archive_invalid")
        output.extend(value)
    return bytes(output)


def _header(stream):
    raw = _read_exact(stream, 512)
    if raw == b"\0" * 512:
        if _read_exact(stream, 512) != b"\0" * 512: raise RecoveryError("archive_invalid")
        padding = 0
        while extra := stream.read(10240):
            padding += len(extra)
            if any(extra) or padding > 10240: raise RecoveryError("archive_invalid")
        return None
    member = tarfile.TarInfo.frombuf(raw, "utf-8", "strict")
    # Reject extensions before their body can request an unbounded allocation.
    if member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE, tarfile.DIRTYPE):
        raise RecoveryError("archive_invalid")
    if member.size < 0 or member.size > MAX_FILE: raise RecoveryError("archive_invalid")
    return member


def _unpack(filename, target, binding):
    try:
        with gzip.open(filename, "rb") as stream:
            first = _header(stream)
            if first is None or first.name != "manifest.json" or not first.isfile() or not 0 < first.size <= MAX_MANIFEST:
                raise RecoveryError("archive_invalid")
            manifest = json_object(_read_exact(stream, first.size))
            _read_exact(stream, (-first.size) % 512)
            if (set(manifest) != {"schema", "format", "binding", "created_at", "entries", "excluded"}
                    or type(manifest["schema"]) is not int or manifest["schema"] != 1 or manifest["format"] != FORMAT):
                raise RecoveryError("archive_invalid")
            if manifest["binding"] != binding: raise RecoveryError("wrong_target")
            _timestamp(manifest["created_at"])
            entries = manifest["entries"]
            if not isinstance(entries, list) or len(entries) > MAX_FILES: raise RecoveryError("archive_invalid")
            expected, total = {}, 0
            for entry in entries:
                if (not isinstance(entry, dict) or set(entry) != {"path", "type", "size", "sha256"}
                        or entry["type"] not in {"file", "dir"} or type(entry["size"]) is not int
                        or not 0 <= entry["size"] <= MAX_FILE):
                    raise RecoveryError("archive_invalid")
                name = _safe_name(entry["path"])
                if name in expected: raise RecoveryError("archive_invalid")
                if (entry["type"] == "dir" and (entry["size"] != 0 or entry["sha256"] is not None)
                        or entry["type"] == "file" and not re.fullmatch(r"[a-f0-9]{64}", str(entry["sha256"]))):
                    raise RecoveryError("archive_invalid")
                total += entry["size"]
                if total > MAX_BYTES: raise RecoveryError("archive_invalid")
                expected[name] = entry
            _free(target, total)
            seen = set()
            while (member := _header(stream)) is not None:
                name = _safe_name(member.name)
                entry = expected.get(name)
                if (entry is None or name in seen or member.islnk() or member.issym()
                        or not (member.isfile() or member.isdir()) or member.size != entry["size"]
                        or member.isdir() != (entry["type"] == "dir")):
                    raise RecoveryError("archive_invalid")
                if any(parent.as_posix() in expected and expected[parent.as_posix()]["type"] == "file"
                       for parent in PurePosixPath(name).parents):
                    raise RecoveryError("archive_invalid")
                dest = target / name
                dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                if member.isdir(): dest.mkdir(mode=0o700, exist_ok=True)
                else:
                    with open(dest, "xb") as out:
                        remaining = member.size
                        while remaining:
                            chunk = _read_exact(stream, min(1024**2, remaining))
                            out.write(chunk)
                            remaining -= len(chunk)
                        out.flush()
                        os.fsync(out.fileno())
                    dest.chmod(0o600)
                    if _hash_file(dest)["sha256"] != entry["sha256"]: raise RecoveryError("archive_invalid")
                _read_exact(stream, (-member.size) % 512)
                seen.add(name)
            if seen != set(expected): raise RecoveryError("archive_invalid")
        _sync_dirs([Path(base) for base, _, _ in os.walk(target)])
        _validate_stage(target, binding)
        return manifest
    except RecoveryError: raise
    except Exception: raise RecoveryError("archive_invalid") from None


def _validate_stage(stage, binding):
    g, inst = stage / "gateway", stage / "installer"
    for name in ("state/magpie", "secrets", "users", "devices"):
        if not (g / name).is_dir(): raise RecoveryError("archive_invalid")
    c = core.validate_config(json_object(read_private(g / "config.json")))
    core.validate_locks(c, json_object(read_private(g / "images.lock.json")))
    if c["mode"] != binding["mode"] or c["domain"] != binding["domain"]: raise RecoveryError("wrong_target")
    read_private(g / "secrets/magpie_web_key")
    if c["mode"] == "tunnel": read_private(g / "secrets/cloudflare_token")
    if not multiuser.enabled(g): raise RecoveryError("archive_invalid")
    multiuser.verify_published_users(g)
    value = json_object(read_private(inst / "installer.json"))
    if (value.get("schema") != 1 or value.get("role") != "server" or value.get("identity") != binding["gateway_root"]
            or not isinstance(value.get("plan"), dict) or value["plan"].get("root") != binding["gateway_root"]
            or value["plan"].get("installation_id") != binding["installation_id"]
            or value["plan"].get("mode") != binding["mode"] or value["plan"].get("domain") != binding["domain"]):
        raise RecoveryError("wrong_target")
    easy_state._plan("server", value["plan"])
    if value.get("status") not in easy_state.INSTALL_STATES or not isinstance(value.get("stages"), dict):
        raise RecoveryError("archive_invalid")
    summary = value.get("summary", {})
    if not isinstance(summary, dict): raise RecoveryError("archive_invalid")
    update = summary.get("updates", {})
    if not isinstance(update, dict) or update.get("state_dir", binding["installer_dir"] + "/updates") != binding["installer_dir"] + "/updates":
        raise RecoveryError("wrong_target")
    _settled_images(inst, "archive_invalid")


def _backup_record(repo, backup_id):
    if not isinstance(backup_id, str) or not ID.fullmatch(backup_id): raise RecoveryError("backup_not_found")
    value = json_object(read_private(repo / "backups" / (backup_id + ".json")))
    if (set(value) != {"backup_id", "filename", "created_at", "bytes", "sha256", "kind", "status"}
            or value["backup_id"] != backup_id or value["filename"] != backup_id + ".tar.gz.gpg"
            or value["kind"] != "full_server" or value["status"] != "available"
            or not re.fullmatch(r"[a-f0-9]{64}", str(value["sha256"]))
            or type(value["bytes"]) is not int or not 0 < value["bytes"] <= MAX_ENCRYPTED):
        raise RecoveryError("backup_changed")
    _timestamp(value["created_at"])
    return value


def _backup_file(repo, backup_id):
    value = _backup_record(repo, backup_id)
    filename = repo / "backups" / value["filename"]
    actual = _hash_file(filename, private=True, maximum=MAX_ENCRYPTED)
    if actual["size"] != value["bytes"] or actual["sha256"] != value["sha256"]:
        raise RecoveryError("backup_changed")
    return filename, value


def _backup_capacity(repo):
    """Refuse new writes before a bounded index becomes unreadable."""
    if repo is None: return
    directory = path(repo / "backups")
    if not directory.exists(): return
    easy_state._directory(directory)
    for count, _ in enumerate(directory.glob("b-*.json"), 1):
        if count >= MAX_BACKUPS:
            raise RecoveryError("backup_capacity_reached")


def _register(repo, filename, backup_id, created_at):
    # Both callers hold the recovery repository lock for copy/encrypt/register.
    # Recheck here as well, before committing the index entry.
    _backup_capacity(repo)
    if (repo / "backups" / (backup_id + ".json")).exists(): raise RecoveryError("backup_changed")
    info = _hash_file(filename, private=True, maximum=MAX_ENCRYPTED)
    fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)
    value = {"backup_id": backup_id, "filename": filename.name, "created_at": created_at,
             "bytes": info["size"], "sha256": info["sha256"], "kind": "full_server", "status": "available"}
    write_json(repo / "backups" / (backup_id + ".json"), value)
    return value


def _output_identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def _discard_unregistered_backup(repo, filename, backup_id, identity):
    """Clean only this write's file while the caller holds the repository lock.

    Atomic metadata replacement may already have committed before its fsync
    fails. An existing or unreadable index is therefore a reason to keep the
    ciphertext, even when its contents are not the record we intended to write.
    Never remove an observed replacement of the output or claim it as ours.
    """
    try:
        index = repo / "backups" / (backup_id + ".json")
        try:
            index.lstat()
        except FileNotFoundError:
            pass
        else:
            return False
        try:
            info = filename.lstat()
        except FileNotFoundError:
            return True
        if (identity is None or _output_identity(info) != identity
                or not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1 or info.st_mode & 0o077):
            return False
        filename.unlink()
        _sync_dirs([filename.parent])
        return True
    except (OSError, SetupError):
        return False


def _new_id(): return "b-" + dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(6)


@_safe()
def prepare_backup(record):
    current, g, binding = _context(record)
    repo = _repository(binding)
    if repo: _idle(repo)
    _backup_capacity(repo)
    _settled_images(current["state_dir"])
    entries = _inventory({"gateway": g.root, "installer": Path(current["state_dir"])})
    return {"status": "ready", "kind": "full_server", "files": sum(e["type"] == "file" for e in entries),
            "estimated_bytes": _size(entries), "included": ["网关账户、Key、权限、额度及用量", "安装收据、用户任务、连接文件和更新记录"],
            "excluded": list(EXCLUDED), "service_pause_required": True, "inference_tested": False}


@_safe()
def create_backup(record, passphrase):
    password = _password(passphrase)
    with _locked(record) as (current, g, binding, repo):
        _idle(repo)
        _backup_capacity(repo)
        _settled_images(current["state_dir"])
        roots = {"gateway": g.root, "installer": Path(current["state_dir"])}
        _free(repo, 2 * _size(_inventory(roots)))
        running = g.running_services()
        _connections(g, running)
        backup_id = _new_id()
        output = private_dir(repo / "backups") / (backup_id + ".tar.gz.gpg")
        if output.exists() or (output.parent / (backup_id + ".json")).exists():
            raise RecoveryError("backup_changed")
        with tempfile.TemporaryDirectory(prefix="backup-", dir=repo) as temp:
            plain = Path(temp) / "snapshot.tar.gz"
            try:
                _stop(g)
                manifest = _make_archive(plain, roots, binding)
            finally:
                if running: g.compose("start", *running, timeout=180)
            identity = None
            try:
                _crypt(g, plain, output, password)
                identity = _output_identity(output.lstat())
                result = _register(repo, output, backup_id, manifest["created_at"])
            except BaseException as error:
                removed = _discard_unregistered_backup(repo, output, backup_id, identity)
                if not removed and isinstance(error, Exception):
                    raise RecoveryError("backup_registration_uncertain") from None
                raise
        return {**result, "status": "complete", "inference_tested": False}


@_safe("backup_not_found")
def list_backups(record):
    _, _, binding = _context(record)
    repo = _repository(binding)
    if not repo or not (repo / "backups").exists(): return []
    files = []
    for file in (repo / "backups").glob("b-*.json"):
        files.append(file)
        if len(files) > MAX_BACKUPS: raise RecoveryError("backup_capacity_reached")
    return [_backup_record(repo, file.stem) for file in sorted(files, reverse=True)]


@_safe("backup_not_found")
def get_backup_file(record, backup_id):
    _, _, binding = _context(record)
    repo = _repository(binding)
    if not repo: raise RecoveryError("backup_not_found")
    return _backup_file(repo, backup_id)[0]


@_safe()
def import_backup(record, filename):
    """Terminal-only local import; encrypted content is validated at preview."""
    with _locked(record) as (_, _, _, repo):
        _idle(repo)
        _backup_capacity(repo)
        filename = path(filename)
        expected = _hash_file(filename, private=True, maximum=MAX_ENCRYPTED)
        _free(repo, expected["size"])
        backup_id = _new_id()
        target = private_dir(repo / "backups") / (backup_id + ".tar.gz.gpg")
        if target.exists() or (target.parent / (backup_id + ".json")).exists():
            raise RecoveryError("backup_changed")
        fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        created, identity = False, None
        try:
            with os.fdopen(fd, "rb") as src, open(target, "xb") as dst:
                created = True
                try:
                    os.fchmod(dst.fileno(), 0o600)
                    info = os.fstat(src.fileno())
                    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid() or info.st_nlink != 1
                            or info.st_mode & 0o077 or info.st_size != expected["size"]):
                        raise RecoveryError("backup_changed")
                    copied = 0
                    while chunk := src.read(min(1024**2, expected["size"] - copied + 1)):
                        copied += len(chunk)
                        if copied > expected["size"]: raise RecoveryError("backup_changed")
                        dst.write(chunk)
                finally:
                    try:
                        dst.flush()
                    finally:
                        identity = _output_identity(os.fstat(dst.fileno()))
            if _hash_file(target, private=True, maximum=MAX_ENCRYPTED) != expected:
                raise RecoveryError("backup_changed")
            return _register(repo, target, backup_id, _now())
        except BaseException as error:
            if created and not _discard_unregistered_backup(repo, target, backup_id, identity):
                if isinstance(error, Exception):
                    raise RecoveryError("backup_registration_uncertain") from None
            raise


def _ticket(value):
    if not isinstance(value, dict): raise RecoveryError("confirmation_invalid")
    value = json.loads(_canonical(value))
    signature = value.pop("signature", None)
    if not isinstance(signature, str) or not hmac.compare_digest(signature, hmac.new(_KEY, _canonical(value), hashlib.sha256).hexdigest()):
        raise RecoveryError("confirmation_invalid")
    if value.get("expires_at", 0) <= time.time() or value.get("created_at", 0) > time.time():
        raise RecoveryError("confirmation_expired")
    value["signature"] = signature
    return value


@_safe()
def preview_restore(record, backup_id, passphrase):
    password = _password(passphrase)
    with _locked(record) as (current, g, binding, repo):
        _idle(repo)
        source, info = _backup_file(repo, backup_id)
        with tempfile.TemporaryDirectory(prefix="restore-", dir=repo) as tmp:
            plain, stage = Path(tmp) / "snapshot.tar.gz", private_dir(Path(tmp) / "unpacked")
            _crypt(g, source, plain, password, decrypt=True)
            manifest = _unpack(plain, stage, binding)
            changes = _user_changes(g.root, stage / "gateway")
            now = int(time.time())
            result = {"schema": 1, "kind": "complete-restore-preview", "backup_id": backup_id,
                      "binding": binding, "backup_sha256": info["sha256"], "manifest_sha256": _digest(manifest),
                      "current_state": _control(current, g), "created_at": now, "expires_at": now + 600,
                      "backup_created_at": manifest["created_at"], "files": sum(e["type"] == "file" for e in manifest["entries"]),
                      "bytes": _size(manifest["entries"]), "user_changes": changes, "user_counts": _user_counts(changes),
                      "warning": "凭证、用户状态、额度和用量账本会恢复到备份时刻。恢复后入口保持停止，更新暂停；需要另行确认启动验收。",
                      "excluded": list(EXCLUDED), "inference_tested": False}
            result["summary"] = {key: result[key] for key in ("backup_id", "backup_created_at", "files", "bytes", "user_changes", "user_counts", "warning", "excluded", "inference_tested")}
            result["signature"] = hmac.new(_KEY, _canonical(result), hashlib.sha256).hexdigest()
            return result


def _transaction(repo):
    raw = read_private(repo / "current.json", missing=True)
    if raw is None: return None
    value = json_object(raw)
    if (set(value) != {"transaction_id"} or not isinstance(value["transaction_id"], str)
            or not TXID.fullmatch(value["transaction_id"])):
        raise RecoveryError("state_invalid")
    result = json_object(read_private(repo / "transactions" / value["transaction_id"] / "transaction.json", maximum=MAX_MANIFEST))
    if (result.get("transaction_id") != value["transaction_id"] or result.get("schema") != 1
            or result.get("phase") not in _RESTING_PHASES | {"quiescing", "applying", "review_preparing", "activating", "rolling_back", "rollback_failed"}
            or not isinstance(result.get("items"), list) or len(result["items"]) > MAX_FILES
            or result.get("binding") != json_object(read_private(repo / "owner.json"))["binding"]):
        raise RecoveryError("state_invalid")
    for item in result["items"]:
        if set(item) != {"path", "old", "new", "move"}: raise RecoveryError("state_invalid")
        _safe_name(item["path"])
    return result


def _save_transaction(repo, value):
    if len(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True).encode()) + 1 > 8 * 1024**2:
        raise RecoveryError("inventory_unsupported")
    write_json(repo / "transactions" / value["transaction_id"] / "transaction.json", value)


def _descriptor(filename):
    filename = path(filename)
    if not filename.exists(): return None
    if filename.is_dir():
        values = []
        for base, dirs, files in os.walk(filename, followlinks=False):
            for name in dirs:
                p = Path(base) / name
                if p.is_symlink(): raise RecoveryError("inventory_unsupported")
                values.append({"path": p.relative_to(filename).as_posix(), "type": "dir"})
            for name in files:
                p = Path(base) / name
                values.append({"path": p.relative_to(filename).as_posix(), **_hash_file(p)})
            if len(values) > MAX_FILES: raise RecoveryError("inventory_unsupported")
        return {"type": "dir", "sha256": _digest(sorted(values, key=lambda v: v["path"]))}
    return _hash_file(filename)


def _live(binding, relative):
    prefix, *parts = PurePosixPath(_safe_name(relative)).parts
    if not parts: raise RecoveryError("state_invalid")
    return Path(binding["gateway_root"] if prefix == "gateway" else binding["installer_dir"]).joinpath(*parts)


def _preserve_program_locations(current, stage):
    original = json_object(read_private(Path(current["state_dir"]) / "installer.json"))
    filename = stage / "installer/installer.json"
    restored = json_object(read_private(filename))
    if "toolkit_directory" in original: restored["toolkit_directory"] = original["toolkit_directory"]
    else: restored.pop("toolkit_directory", None)
    if isinstance(restored.get("summary"), dict):
        restored["summary"].pop("console", None)
        if "toolkit_directory" in original: restored["summary"]["toolkit_directory"] = original["toolkit_directory"]
        else: restored["summary"].pop("toolkit_directory", None)
    write_json(filename, restored)
    policy = stage / "installer/updates/policy.json"
    if policy.exists():
        value = updates._validate(json_object(read_private(policy)))
        if any(value[k] != current[k] for k in ("role", "identity", "target")):
            raise RecoveryError("wrong_target")
        active = read_private(Path(current["updates_state_dir"]) / "policy.json", missing=True)
        if active:
            active_policy = updates._validate(json_object(active))
            for key in ("toolkit_directory", "kit_version"): value[key] = active_policy[key]
        elif "toolkit_directory" in original:
            value["toolkit_directory"], value["kit_version"] = original["toolkit_directory"], updates.VERSION
        else: raise RecoveryError("state_invalid")
        value["mode"], value["updated_utc"] = "off", _now()
        write_json(policy, value)


def _restore_items(binding, incoming):
    items = []
    for name in sorted(GATEWAY_NAMES):
        live, new = Path(binding["gateway_root"]) / name, incoming / "gateway" / name
        items.append({"path": "gateway/" + name, "old": _descriptor(live), "new": _descriptor(new), "move": live.is_dir() or new.is_dir()})
    old_entries = _inventory({"installer": Path(binding["installer_dir"])})
    new_entries = _inventory({"installer": incoming / "installer"})
    files = {e["path"] for e in old_entries + new_entries if e["type"] == "file"}
    for relative in sorted(files, key=lambda s: (s.endswith("/installer.json"), s)):
        live, new = _live(binding, relative), incoming / relative
        items.append({"path": relative, "old": _descriptor(live), "new": _descriptor(new), "move": False})
    return items


def _apply_item(transaction_dir, binding, item):
    live = _live(binding, item["path"])
    old, incoming = transaction_dir / "old" / item["path"], transaction_dir / "incoming" / item["path"]
    if _descriptor(live) != item["old"] or _descriptor(incoming) != item["new"]:
        raise RecoveryError("current_changed")
    if item["old"] is not None:
        old.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        if item["move"]: _durable_replace(live, old)
        else:
            with open(live, "rb") as src, open(old, "xb") as dst:
                shutil.copyfileobj(src, dst, 1024**2)
                dst.flush()
                os.fsync(dst.fileno())
            old.chmod(0o600)
            if _descriptor(old) != item["old"]: raise RecoveryError("backup_changed")
            _sync_dirs(list(old.parents))
    if item["new"] is not None:
        live.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        _durable_replace(incoming, live)
    elif live.exists():
        live.unlink()
        _sync_dirs(list(live.parents))


def _rollback(repo, tx, g):
    tx["phase"] = "rolling_back"
    _save_transaction(repo, tx)
    folder = repo / "transactions" / tx["transaction_id"]
    try:
        if not _close(g): raise RecoveryError("rollback_failed")
        tx["ingress_closed"] = True
        for item in reversed(tx["items"]):
            live, old = _live(tx["binding"], item["path"]), folder / "old" / item["path"]
            actual, saved = _descriptor(live), _descriptor(old)
            if saved is not None:
                if saved != item["old"] or actual not in (None, item["old"], item["new"]):
                    raise RecoveryError("rollback_failed")
                if live.exists():
                    rejected = folder / "rejected" / item["path"]
                    rejected.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    if rejected.exists(): raise RecoveryError("rollback_failed")
                    _durable_replace(live, rejected)
                live.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                _durable_replace(old, live)
            elif item["old"] is None:
                if actual is not None:
                    if actual != item["new"]: raise RecoveryError("rollback_failed")
                    rejected = folder / "rejected" / item["path"]
                    rejected.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    if rejected.exists(): raise RecoveryError("rollback_failed")
                    _durable_replace(live, rejected)
            elif actual != item["old"]:
                raise RecoveryError("rollback_failed")
        g.repair_permissions()
        g.render()
        tx["phase"] = "rolled_back_stopped"
        _save_transaction(repo, tx)
    except BaseException:
        tx["phase"] = "rollback_failed"
        _save_transaction(repo, tx)
        tx["ingress_closed"] = _close(g)
        _save_transaction(repo, tx)
        raise RecoveryError("rollback_failed") from None


@_safe()
def apply_restore(record, ticket, passphrase):
    ticket, password = _ticket(ticket), _password(passphrase)
    with _locked(record) as (current, g, binding, repo):
        _idle(repo)
        if ticket["binding"] != binding: raise RecoveryError("wrong_target")
        if ticket["current_state"] != _control(current, g): raise RecoveryError("current_changed")
        source, info = _backup_file(repo, ticket["backup_id"])
        if info["sha256"] != ticket["backup_sha256"]: raise RecoveryError("backup_changed")
        _free(repo, ticket["bytes"] + _size(_inventory({"gateway": g.root, "installer": Path(current["state_dir"])})))
        running = g.running_services()
        _connections(g, running)
        txid = "r-" + secrets.token_hex(12)
        folder = path(private_dir(repo / "transactions") / txid)
        folder.mkdir(mode=0o700)
        incoming = private_dir(folder / "incoming")
        plain = folder / "snapshot.tar.gz"
        try:
            try:
                _crypt(g, source, plain, password, decrypt=True)
                manifest = _unpack(plain, incoming, binding)
                if _digest(manifest) != ticket["manifest_sha256"]: raise RecoveryError("backup_changed")
            finally:
                plain.unlink(missing_ok=True)
            _preserve_program_locations(current, incoming)
        except BaseException:
            shutil.rmtree(folder)
            raise
        tx = {"schema": 1, "transaction_id": txid, "binding": binding, "backup_id": ticket["backup_id"],
              "phase": "quiescing", "created_at": _now(), "items": [], "old_running": running,
              "restored_control": None}
        _save_transaction(repo, tx)
        write_json(repo / "current.json", {"transaction_id": txid})
        try:
            _pause_updates(current)
            _stop(g)
            tx["ingress_closed"] = True
            tx["items"] = _restore_items(binding, incoming)
            tx["phase"] = "applying"
            _save_transaction(repo, tx)
            for item in tx["items"]: _apply_item(folder, binding, item)
            g.repair_permissions()
            g.render()
            fresh = easy_state.read_installation(binding["installer_dir"])
            _pause_updates(fresh)
            multiuser.verify_published_users(g.root)
            tx["restored_control"] = _control(fresh, g)
            tx["phase"] = "restored_stopped"
            _save_transaction(repo, tx)
        except BaseException:
            try: _rollback(repo, tx, g)
            except RecoveryError: raise
            raise RecoveryError("restore_failed") from None
        return _status_value(tx)


def _status_value(tx):
    if tx is None:
        return {"status": "idle", "message": "没有未完成的恢复任务。", "next_step": "可创建备份或选择已登记备份预览恢复。", "inference_tested": False}
    phase = tx["phase"]
    mapped = phase if phase in _RESTING_PHASES | {"rollback_failed"} else "interrupted"
    messages = {
        "restored_stopped": ("网关和安装记录已恢复；恢复结束时服务已停止，更新已暂停。", "先选择仅启动管理服务进行复核，核对用户并停用或轮换旧 Key，再确认开放入口。"),
        "review_ready": ("最近一次复核准备完成；当时仅 Red Magic 网关管理服务运行，模型入口和连接器均保持停止。", "在用户管理中核对用户、停用旧身份或轮换 Key，确认额度和账本影响后再启动并验收。"),
        "review_failed": (_MESSAGES["review_failed"], "核对关闭结果与 Docker 的回环端口和受控网络后，重试仅启动管理服务进行复核。"),
        "activated": ("最近一次恢复启动验收已通过当时的策略和连接检查。", "请另行查看当前服务状态；定期更新需单独重新设置。"),
        "activation_failed": (_MESSAGES["activation_failed"], "修复恢复后的状态后，重新选择启动验收。"),
        "rolled_back_stopped": ("已回退到恢复前的检查点；回退结束时服务已停止。", "核对原数据后按服务启动流程验收，或重新预览备份恢复。"),
        "rollback_failed": (_MESSAGES["rollback_failed"], "保留现场和检查点，先人工核对，不要重建账户。"),
        "interrupted": (_MESSAGES["restore_interrupted"], "选择处理未完成恢复，将尝试回到恢复前检查点并保持停止。"),
    }
    message, step = messages[mapped]
    if phase in {"review_preparing", "activating"}:
        step = "选择处理未完成恢复：关闭服务并保留当前用户修正与账本，然后重新准备复核或启动验收。"
    return {"status": mapped, "transaction_id": tx["transaction_id"], "backup_id": tx["backup_id"],
            "message": message, "next_step": step, "ingress_closed": tx.get("ingress_closed"),
            "inference_tested": False}


@_safe()
def status(record):
    try:
        _, _, binding = _context(record)
        repo = _repository(binding)
    except RecoveryError as error:
        if error.reason in {"restart_required", "operation_busy"}: raise
        _, _, _, repo = _emergency_context(record)
    return _status_value(_transaction(repo) if repo else None)


@_safe()
def resume(record, *, expected_transaction_id=None):
    with _recovery_locked(record) as (current, g, _, repo):
        tx = _transaction(repo)
        if tx is None or tx["transaction_id"] != expected_transaction_id:
            raise RecoveryError("current_changed")
        if tx["phase"] in _RESTING_PHASES:
            return _status_value(tx)
        _pause_updates(current)
        if not _close(g):
            raise RecoveryError("restore_interrupted")
        if tx["phase"] in {"review_preparing", "activating"}:
            # No file swap is underway. Rolling back the restore here would
            # undo Keys revoked/rotated during review and rewind the ledger.
            tx["phase"] = "review_failed" if tx["phase"] == "review_preparing" else "activation_failed"
            tx["ingress_closed"] = True
            _save_transaction(repo, tx)
            return _status_value(tx)
        _rollback(repo, tx, g)
        return _status_value(tx)


@_safe("review_failed")
def prepare_review(record, *, expected_transaction_id=None):
    """Start only the verified local management service; never publish ingress."""
    with _locked(record) as (current, g, _, repo):
        tx = _transaction(repo)
        if tx is None or tx["transaction_id"] != expected_transaction_id:
            raise RecoveryError("current_changed")
        if tx["phase"] not in _REVIEWABLE_PHASES:
            raise RecoveryError("review_required")
        _pause_updates(current)
        tx["phase"] = "review_preparing"
        _save_transaction(repo, tx)
        try:
            if not _close(g): raise RecoveryError("review_failed")
            tx["ingress_closed"] = True
            _save_transaction(repo, tx)
            g.repair_permissions()
            g.render()
            _review_topology(g)
            # Create, but do not start, so a reused/routed Docker network or a
            # different actual port binding is rejected before any listener.
            g.compose("up", "--no-start", "--no-deps", "--force-recreate", "magpie", timeout=180)
            _review_services(g, [])
            _review_container(g, running=False)
            g.compose("up", "-d", "--no-deps", "--no-recreate", "--wait", "--wait-timeout", "90", "magpie", timeout=180)
            _review_container(g, running=True)
            _review_services(g, ["magpie"])
            tx["phase"], tx["ingress_closed"] = "review_ready", True
            _save_transaction(repo, tx)
        except BaseException:
            tx["ingress_closed"] = _close(g)
            tx["phase"] = "review_failed"
            _save_transaction(repo, tx)
            raise RecoveryError("review_failed") from None
        return _status_value(tx)


@_safe()
def activate_restored(record, *, acknowledge_old_credentials=False, expected_transaction_id=None):
    if acknowledge_old_credentials is not True: raise RecoveryError("acknowledgement_required")
    with _locked(record) as (current, g, _, repo):
        tx = _transaction(repo)
        if tx is None or tx["transaction_id"] != expected_transaction_id:
            raise RecoveryError("current_changed")
        if tx["phase"] not in {"restored_stopped", "review_ready", "activation_failed", "rolled_back_stopped"}:
            raise RecoveryError("activation_required")
        # Explicit corrections after restore (revoking an obsolete identity,
        # rotating a Key) are accepted, but are validated before publication.
        _pause_updates(current)
        tx["phase"] = "activating"
        _save_transaction(repo, tx)
        try:
            # A changed service state cannot leave an old public allowlist
            # serving while the restored/corrected policy is being validated.
            if not _close(g): raise RecoveryError("activation_failed")
            g.repair_permissions()
            policy = update_runtime._policy_fingerprint(g)
            g.render()
            update_runtime._start_candidate(g, policy)
            update_runtime._publish_connectors(g)
            if g.c["mode"] == "tunnel":
                url = core.public_url(g.c)
                core.security_probe(url)
                for user in multiuser.load_users(g.root):
                    if user["status"] != "active": continue
                    code, raw, _ = core.http_request(url + "/v1/models", token=user["token"], timeout=10)
                    data = json_object(raw).get("data") if code == 200 else None
                    if not isinstance(data, list) or not data: raise RecoveryError("activation_failed")
            tx["phase"], tx["ingress_closed"] = "activated", False
            _save_transaction(repo, tx)
        except BaseException:
            tx["ingress_closed"] = _close(g)
            tx["phase"] = "activation_failed"
            _save_transaction(repo, tx)
            raise RecoveryError("activation_failed") from None
        return _status_value(tx)
