"""Read-only managed-workspace diagnostics, never a model acceptance test.

Only local state/service probes and the saved audit/workspace origins are inspected.
Online checks authenticate with the workspace/ingest credentials, never with
an upstream API key. Offline mode disables all network probes. No configuration,
task, receipt, consent, runtime, service, or source is created/changed here.

Each network probe has a separate monotonic deadline. Filesystem and service
manager inspection have their existing bounds, not a hard overall wall-clock
deadline. DNS is bounded by one daemon resolver per process; a stuck resolver
does not accumulate threads across repeated checks. TLS verifies the original
host, uses a pinned resolution for that connection, and never honors proxies,
redirects, SSLKEYLOGFILE, or an option to disable certificate verification.
"""
from __future__ import annotations

import hmac
import ipaddress
import math
import os
import queue
import re
import secrets
import socket
import ssl
import stat
import threading
import time
import urllib.parse

from integrations import cc_desk
from provisioning import desk_isolation, desk_source_upgrade, managed_readiness, managed_services, runtime_repair
from provisioning.common import SetupError, json_object, path, read_private


MAX_BODY = 16 * 1024
_DNS_GATE = threading.Lock()
_NETWORK_MESSAGES = {
    "ready": "记录中心已接受此环境的采集身份，客户同意有效，当前有接收和执行余量。",
    "consent_required": "客户尚未同意当前版本的消息记录说明。",
    "concurrency_limited": "此客户当前的任务并发已满。",
    "rate_limited": "此客户当前的接收或执行频率额度已满。",
    "storage_capacity": "记录中心可鉴权，但当前记录容量不足。",
    "credential_rejected": "记录中心拒绝此采集凭据，客户可能被停用或凭据已撤销。",
    "health_protocol_unavailable": "记录中心尚未提供本版采集健康接口。",
    "identity_mismatch": "记录中心回传的客户、环境或检查随机码不匹配。",
    "response_invalid": "记录中心响应不符合可核验的健康协议。",
    "response_too_large": "记录中心响应超过诊断大小上限。",
    "connection_failed": "无法连接已配置的记录中心。",
    "check_timed_out": "记录中心诊断超时，未提交或重发任务。",
    "tls_failed": "记录中心的 HTTPS 证书或 TLS 连接未通过核验。",
    "redirect_refused": "记录中心返回了跳转，诊断没有跟随跳转或转交凭据。",
    "dns_busy": "另一次记录中心域名解析尚未结束，请稍后再检查。",
    "service_unavailable": "记录中心暂时无法提供健康状态。",
    "configuration_invalid": "工作区的私有记录连接文件不完整或绑定不一致。",
    "configuration_changed": "私有记录连接文件在检查期间改变，请重新检查。",
}
_NETWORK_ACTIONS = {
    "ready": None,
    "consent_required": "由客户本人打开记录中心，阅读并确认当前消息记录说明后再检查。",
    "concurrency_limited": "等待当前任务结束；若有结果不明的任务，先核对原任务，勿直接重发。",
    "rate_limited": "稍后再次检查；确需调整限额时由管理员在记录中心修改。",
    "storage_capacity": "由管理员查看记录中心容量和保留期，并先备份再按现有流程处理。",
    "credential_rejected": "由管理员核对该客户是否启用，并重新导出此固定环境的服务端接入文件。",
    "health_protocol_unavailable": "更新并重新启动记录中心后再次检查。",
    "identity_mismatch": "核对原工作区与记录中心的固定客户和环境，重新导入正确接入文件。",
    "tls_failed": "核对记录中心域名、证书和系统时间后再次检查。",
    "redirect_refused": "将接入文件配置为最终的记录中心 HTTPS 地址，再重新导入。",
    "configuration_invalid": "通过工作区凭据更新入口重新导入管理员提供的服务端接入文件。",
    "configuration_changed": "等待凭据更新结束后再次检查。",
}


class DoctorError(SetupError):
    def __init__(self, reason):
        self.reason = reason if reason in _NETWORK_MESSAGES else "response_invalid"
        super().__init__(_NETWORK_MESSAGES[self.reason])


def _remaining(deadline):
    value = deadline - time.monotonic()
    if value <= 0:
        raise DoctorError("check_timed_out")
    return value


def _directory(value):
    folder = path(value)
    info = folder.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise SetupError("诊断需要现有私有安装目录。")
    return folder


def _saved_connection(instance, record):
    _directory(instance / "secrets")
    raw = read_private(instance / "secrets/audit.json", maximum=MAX_BODY)
    value = json_object(raw)
    origin = value.get("audit_url")
    if (not isinstance(origin, str) or len(origin) > 2048
            or any(ord(char) < 33 or ord(char) > 126 for char in origin) or "\\" in origin):
        raise DoctorError("configuration_invalid")
    value = cc_desk._connection(value)
    if (not re.fullmatch(r"rm_ingest_[A-Za-z0-9_-]{43}", value["ingest_token"])
            or any(value[key] != record.get(key) for key in ("customer_id", "binding_id"))):
        raise DoctorError("configuration_invalid")
    parsed = urllib.parse.urlsplit(value["audit_url"])
    host = parsed.hostname
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        if (len(host) > 253 or not all(re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?", label)
                                       for label in host.split("."))):
            raise DoctorError("configuration_invalid") from None
    else:
        if address.is_unspecified or address.is_multicast or "%" in host:
            raise DoctorError("configuration_invalid")
    return value, raw


def _resolve(host, port, deadline):
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        address = None
    if address is not None:
        return (socket.AF_INET6, (str(address), port, 0, 0)) if address.version == 6 else (socket.AF_INET, (str(address), port))
    if not _DNS_GATE.acquire(blocking=False):
        raise DoctorError("dns_busy")
    result = queue.Queue(maxsize=1)

    def resolve():
        try:
            result.put(socket.getaddrinfo(host, port, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP))
        except Exception:
            result.put(None)
        finally:
            _DNS_GATE.release()

    try:
        threading.Thread(target=resolve, daemon=True, name="red-magic-doctor-dns").start()
    except Exception:
        _DNS_GATE.release()
        raise DoctorError("connection_failed") from None
    try:
        answers = result.get(timeout=_remaining(deadline))
    except queue.Empty:
        raise DoctorError("check_timed_out") from None
    _remaining(deadline)
    if not isinstance(answers, list) or not 1 <= len(answers) <= 64:
        raise DoctorError("connection_failed")
    choices = []
    for family, kind, protocol, _, sockaddr in answers:
        if (family not in {socket.AF_INET, socket.AF_INET6} or kind != socket.SOCK_STREAM
                or protocol != socket.IPPROTO_TCP or not isinstance(sockaddr, tuple)
                or len(sockaddr) != (4 if family == socket.AF_INET6 else 2) or sockaddr[1] != port
                or family == socket.AF_INET6 and sockaddr[2:] != (0, 0)):
            raise DoctorError("connection_failed")
        address = ipaddress.ip_address(sockaddr[0])
        if address.is_unspecified or address.is_multicast or (family == socket.AF_INET) != (address.version == 4):
            raise DoctorError("connection_failed")
        choices.append((family, sockaddr))
    # Resolve once and connect once. No hidden retries or alternate origin.
    return choices[0]


class _AuditConnection(managed_readiness._Connection):
    """Reuse the existing strict, bounded HTTP parser on a pinned connection."""
    def __init__(self, origin, deadline):
        parsed = urllib.parse.urlsplit(origin)
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        family, address = _resolve(parsed.hostname, port, deadline)
        self.deadline = deadline
        self.buffer = bytearray()
        self.socket = socket.socket(family, socket.SOCK_STREAM)
        try:
            self.socket.settimeout(_remaining(deadline))
            self.socket.connect(address)
            if parsed.scheme == "https":
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                context.load_default_certs(ssl.Purpose.SERVER_AUTH)
                context.check_hostname = True
                context.verify_mode = ssl.CERT_REQUIRED
                context.minimum_version = ssl.TLSVersion.TLSv1_2
                context.set_alpn_protocols(["http/1.1"])
                self.socket.settimeout(_remaining(deadline))
                self.socket = context.wrap_socket(self.socket, server_hostname=parsed.hostname)
        except BaseException:
            self.socket.close()
            raise


def _validate_health(value, connection, nonce):
    if (set(value) != {"ok", "result"} or value["ok"] is not True or not isinstance(value["result"], dict)):
        raise DoctorError("response_invalid")
    health = value["result"]
    if any(not isinstance(health.get(key), str) or not hmac.compare_digest(health[key], expected)
           for key, expected in (("nonce", nonce), ("customer_id", connection["customer_id"]),
                                 ("binding_id", connection["binding_id"]))):
        raise DoctorError("identity_mismatch")
    if (type(health.get("schema")) is not int or health["schema"] != 1
            or health.get("service") != "red-magic-audit-ingest" or health.get("scope") != "ingest_permission_snapshot"
            or any(health.get(key) is not True for key in ("ingest_authenticated", "customer_active", "storage_readable"))
            or any(health.get(key) is not False for key in ("admission_reserved", "message_recorded", "model_called"))
            or any(type(health.get(key)) is not bool for key in ("consented", "recording_available", "ingest_rate_available"))
            or not isinstance(health.get("policy_version"), str)
            or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}\.[0-9]{1,8}", health["policy_version"])):
        raise DoctorError("response_invalid")
    for name, low, high in (("max_concurrency", 1, 100), ("rpm", 1, 60000),
                            ("active_tasks", 0, 100000), ("recent_starts", 0, 100000),
                            ("available_slots", 0, 100), ("available_requests", 0, 60000)):
        if type(health.get(name)) is not int or not low <= health[name] <= high:
            raise DoctorError("response_invalid")
    if (health["available_slots"] != max(0, health["max_concurrency"] - health["active_tasks"])
            or health["available_requests"] != max(0, health["rpm"] - health["recent_starts"])):
        raise DoctorError("response_invalid")
    status = ("consent_required" if not health["consented"] else
              "storage_capacity" if not health["recording_available"] else
              "rate_limited" if not health["available_requests"] or not health["ingest_rate_available"] else
              "concurrency_limited" if not health["available_slots"] else "ready")
    if health.get("status") != status:
        raise DoctorError("response_invalid")
    return {key: health[key] for key in ("customer_id", "binding_id", "consented", "policy_version",
            "max_concurrency", "active_tasks", "available_slots", "rpm", "recent_starts",
            "available_requests", "recording_available", "ingest_rate_available")} | {"reason": status}


def _audit_probe(config, *, timeout):
    started = time.monotonic()
    connection = None
    result = {"verified": False, "reason": "response_invalid"}
    try:
        deadline = started + timeout
        nonce = secrets.token_hex(16)
        origin = urllib.parse.urlsplit(config["audit_url"])
        connection = _AuditConnection(config["audit_url"], deadline)
        connection.send(("GET /v1/ingest/health HTTP/1.1\r\nHost: " + origin.netloc +
                         "\r\nAuthorization: Bearer " + config["ingest_token"] +
                         "\r\nX-Red-Magic-Probe: " + nonce +
                         "\r\nAccept: application/json\r\nConnection: close\r\n\r\n").encode("ascii"))
        code, headers = connection.headers()
        if 300 <= code <= 399:
            raise DoctorError("redirect_refused")
        if code in {401, 403}:
            raise DoctorError("credential_rejected")
        if code == 404:
            raise DoctorError("health_protocol_unavailable")
        if code != 200:
            raise DoctorError("service_unavailable")
        if ("transfer-encoding" in headers or "content-encoding" in headers
                or headers.get("content-type", "").lower().replace(" ", "") not in
                {"application/json", "application/json;charset=utf-8"}
                or not re.fullmatch(r"0|[1-9][0-9]{0,8}", headers.get("content-length", ""))):
            raise DoctorError("response_invalid")
        length = int(headers["content-length"])
        if not 1 <= length <= MAX_BODY:
            raise DoctorError("response_too_large")
        health = _validate_health(json_object(connection.receive(length)), config, nonce)
        _remaining(deadline)
        result.update(health, verified=True)
    except DoctorError as exc:
        result["reason"] = exc.reason
    except managed_readiness.ReadinessError as exc:
        result["reason"] = exc.reason if exc.reason in _NETWORK_MESSAGES else "response_invalid"
    except (TimeoutError, socket.timeout):
        result["reason"] = "check_timed_out"
    except ssl.SSLError:
        result["reason"] = "tls_failed"
    except OSError:
        result["reason"] = "connection_failed"
    except (SetupError, ValueError, UnicodeError, TypeError, KeyError, OverflowError):
        result["reason"] = "response_invalid"
    finally:
        if connection is not None:
            connection.close()
    result["elapsed_seconds"] = round(time.monotonic() - started, 3)
    return result


def _item(name, status, message, action=None, **details):
    return {"id": name, "status": status, "message": message, "next_action": action, "details": details}


def _call(operation):
    try:
        value = operation()
        return value if isinstance(value, dict) else {"status": "state_invalid"}
    except Exception:
        # External service/runtime error text may contain arguments or paths.
        # Results expose only this module's fixed diagnostics and safe fields.
        return {"status": "state_invalid"}


def _finish(result, started):
    states = {item["status"] for item in result["checks"]}
    if result["status"] != "not_prepared":
        result["status"] = "blocked" if "blocked" in states else "attention" if states & {"warning", "not_checked"} else "ready"
    result["next_actions"] = list(dict.fromkeys(item["next_action"] for item in result["checks"] if item["next_action"]))
    result["elapsed_seconds"] = round(time.monotonic() - started, 3)
    return result


def check(state_dir, *, offline=False, timeout=5):
    """Summarize current managed desk operation; never persist an acceptance."""
    if type(offline) is not bool or type(timeout) not in {int, float} or not math.isfinite(timeout) or not 0.1 <= timeout <= 15:
        raise SetupError("诊断需要布尔离线选项及 0.1–15 秒的单项网络超时。")
    started = time.monotonic()
    result = {"schema": 1, "product": "Red Magic", "role": "desk", "checked_at": time.time(),
              "status": "attention", "scope": "managed_workspace_operational_snapshot", "offline": offline,
              "checks": [], "local_application_ready": None, "audit_ingress_ready": None,
              "model_called": False, "provider_verified": False, "public_workspace_verified": False,
              "production_acceptance": False, "configuration_modified": False, "customer_messages_created": False,
              "admission_reserved": False, "persistent_check_record_written": False,
              "message": "本次仅检查运行条件及已配置入口；真实模型任务、从其他网络访问、断线恢复和文件恢复仍需单独验收。"}
    checks = result["checks"]
    try:
        state = path(state_dir)
        if not state.exists() or not (state / "instance/instance.json").exists():
            result["status"] = "not_prepared"
            checks.append(_item("prepared", "blocked", "此安装目录还没有准备好的受管工作区。", "先运行工作区准备向导，再执行诊断。", reason="not_prepared"))
            return _finish(result, started)
        _directory(state)
        instance = _directory(state / "instance")
        record = json_object(read_private(instance / "instance.json", maximum=2 * 1024 * 1024))
        if (type(record.get("schema")) is not int or record["schema"] != 1 or record.get("format") != cc_desk.FORMAT
                or record.get("commit") != cc_desk.COMMIT or type(record.get("build_complete")) is not bool
                or any(not isinstance(record.get(key), str) or not cc_desk.NAME.fullmatch(record[key])
                       for key in ("customer_id", "binding_id"))):
            raise SetupError("安装记录不完整。")
    except (SetupError, OSError, ValueError, TypeError, KeyError):
        checks.append(_item("prepared", "blocked", "安装记录或目录权限无法核验，未发起凭据网络检查。", "保留当前安装目录，由管理员核对原安装记录和私有文件权限。", reason="state_invalid"))
        return _finish(result, started)
    checks.append(_item("prepared", "pass", "已找到此客户与环境的受管工作区记录。", customer_id=record["customer_id"], binding_id=record["binding_id"]))
    built = record["build_complete"]
    checks.append(_item("build", "pass" if built else "blocked", "工作区已记录构建完成。" if built else "工作区尚未完成构建。",
                        None if built else "继续工作区准备向导，完成构建后再次诊断。", build_complete=built))

    source = _call(lambda: desk_source_upgrade.check(state))
    source_status = source.get("status")
    source_ok = (source_status in {"current", "upgrade_available"} and source.get("source_verified") is True
                 and source.get("recovery_required") is not True)
    checks.append(_item("source", "pass" if source_status == "current" and source_ok else "warning" if source_ok else "blocked",
                        "受管源码校验通过。" if source_status == "current" and source_ok else "源码完整，但有本工具包对应的适配更新待应用。" if source_ok else "受管源码校验或未完成更新状态需要处理。",
                        None if source_status == "current" and source_ok else "停止工作区后运行源码升级入口，再重新启动并诊断。" if source_ok else "先查看源码升级状态，按现有恢复流程完成或回退未完成的升级。",
                        source_verified=source_ok, recovery_required=source.get("recovery_required") is True))

    runtime = _call(lambda: runtime_repair.check(state, "desk"))
    runtime_ok = runtime.get("runtime_ready") is True and runtime.get("status") in {"ready", "external_runtime"}
    restart = runtime.get("service_restart_required") is True
    checks.append(_item("runtime", "pass" if runtime_ok and not restart else "warning" if runtime_ok else "blocked",
                        "工作区运行时已通过现有检查。" if runtime_ok and not restart else "运行时已准备，但工作区仍需重新启动。" if runtime_ok else "运行时不可用，或上次修复尚未完成。",
                        None if runtime_ok and not restart else "重新启动工作区后再次诊断。" if runtime_ok else "停止工作区，运行运行时修复入口后再次诊断。",
                        runtime_ready=runtime_ok, managed=runtime.get("managed") is True, recovery_required=runtime.get("recovery_required") is True))

    isolation = _call(lambda: desk_isolation.check_instance(instance))
    isolated = isolation.get("status") == "bound"
    checks.append(_item("isolation", "pass" if isolated else "blocked", "当前系统用户已固定登记给此客户与记录中心；此登记不代表系统沙箱。" if isolated else "当前系统用户与客户的固定绑定未通过核验。",
                        None if isolated else "由管理员核对专属系统用户及原绑定记录；不同客户应使用不同系统用户。",
                        binding_verified=isolated, policy_guard_only=True, os_sandbox_verified=False))

    try:
        disk = os.statvfs(state)
        free = disk.f_bavail * disk.f_frsize
        read_only = bool(disk.f_flag & getattr(os, "ST_RDONLY", 1))
        inode_low = disk.f_files > 0 and disk.f_favail < 128
        level = "blocked" if read_only or free < 64 * 1024 * 1024 else "warning" if free < 512 * 1024 * 1024 or inode_low else "pass"
        checks.append(_item("disk", level, "安装盘剩余容量充足。" if level == "pass" else "安装盘为只读或剩余容量偏低。",
                            None if level == "pass" else "先备份并释放安装盘空间；只读挂载需由管理员恢复正常挂载。",
                            free_bytes=free, read_only_mount=read_only, write_access_verified=False))
    except (SetupError, OSError, ValueError):
        checks.append(_item("disk", "warning", "无法读取安装盘剩余容量。", "由管理员检查安装目录所在文件系统的状态。"))
    from provisioning import desk_outbox
    queue = _call(lambda: desk_outbox.status(state))
    queue_status = queue.get("status")
    complete = queue.get("queue_snapshot_complete") is True
    pending = queue.get("valid_pending", 0)
    level = ("pass" if queue_status == "clear" and complete else
             "warning" if queue_status in {"pending", "changing"} else "blocked")
    message = ("已核验本机回执队列为空；这不证明中央已拥有完整会话记录。" if level == "pass" else
               "仍有结构与身份核验通过的执行结果回执等待回传。" if queue_status == "pending" else
               "回执队列在检查中变化，请重新检查；没有按空队列报告。" if queue_status == "changing" else
               "结果回执的结构、身份、权限或目录条目无法安全核验。")
    checks.append(_item("pending_receipts", level, message, None if level == "pass" else
                        "保留原回执并运行 outbox-status；核对记录中心与原任务结果，需要时先备份，勿重发模型任务。",
                        pending_count=pending, valid_pending=pending, queue_snapshot_complete=complete,
                        invalid_entries=queue.get("invalid_entries", 0), unexpected_entries=queue.get("unexpected_entries", 0),
                        oldest_age_seconds=queue.get("oldest_age_seconds"), reason=queue.get("reason"),
                        receipt_metadata_read=True, customer_messages_read=False,
                        central_delivery_verified=False, requests_replayed=False))

    transcript = (_call(lambda: cc_desk.transcript_status(instance))
                  if source_ok and runtime_ok and isolated else {"status": "not_checked", "reason": "prerequisite_failed"})
    transcript_state = transcript.get("status")
    snapshot_complete = transcript.get("queue_snapshot_complete") is True
    has_unclosed = bool(transcript.get("open_runs") or transcript.get("incomplete_runs"))
    level = ("pass" if transcript_state == "clear" and snapshot_complete and not has_unclosed else
             "warning" if transcript_state in {"clear", "pending", "changing"} else
             "not_checked" if transcript_state == "not_checked" else "blocked")
    checks.append(_item("transcript_delivery", level,
        "完整对话加密待传队列为空且未见本机未闭合记录；中央接收仍需独立核对。" if level == "pass" else
        "完整对话仍有待确认片段、未闭合记录或检查中的变化。" if level == "warning" else
        "源码、运行时或客户绑定尚未通过，未读取完整对话队列。" if level == "not_checked" else
        "完整对话队列、密钥或只读检查未通过，未当作空队列。",
        None if level == "pass" else "运行 transcript-status 核对原工作区加密队列，保留原密钥并在中央查看接收状态。",
        pending=transcript.get("pending"), open_runs=transcript.get("open_runs"),
        incomplete_runs=transcript.get("incomplete_runs"), queue_snapshot_complete=snapshot_complete,
        reason=transcript.get("reason") or transcript.get("error"), plaintext_exported=False,
        central_delivery_verified=False, network_probed=False, requests_replayed=False))

    service = _call(lambda: managed_services.status(state, "desk"))
    running = service.get("status") == "running" and service.get("active") is True and service.get("runtime_verified") is True
    checks.append(_item("system_service", "pass" if running else "warning", "系统服务管理器确认工作区后台正在运行。" if running else "尚未确认工作区系统后台正在运行；仍可检查前台启动的应用。",
                        None if running else "查看工作区后台状态；需要常驻时通过后台安装或启动入口操作。",
                        active=service.get("active") is True, enabled=service.get("enabled") is True,
                        runtime_verified=service.get("runtime_verified") is True))

    config = None
    try:
        config, config_raw = _saved_connection(instance, record)
    except (SetupError, OSError, ValueError, TypeError, KeyError, UnicodeError):
        pass
    safe_to_probe = source_ok and isolated and config is not None
    if offline or not safe_to_probe or not built or not runtime_ok:
        checks.append(_item("local_auth", "not_checked", "已启用离线诊断，本机认证探测已跳过。" if offline else "准备、源码、运行时或绑定条件未通过，已跳过本机认证探测。",
                            "关闭离线选项后再次诊断。" if offline else "先处理准备、源码、运行时和绑定项目，再执行诊断。", reason="offline" if offline else "prerequisite_failed"))
    else:
        health = _call(lambda: managed_readiness.check(state, "desk", timeout=timeout))
        ready = health.get("status") == "ready" and health.get("application_ready_verified") is True
        result["local_application_ready"] = ready
        checks.append(_item("local_auth", "pass" if ready else "blocked", "本机工作区已通过凭据认证和控制协议检查。" if ready else "本机工作区认证或控制协议未通过。",
                            None if ready else "查看工作区启动状态和健康检查结果，再核对原安装目录与工作区连接文件。",
                            authenticated=health.get("authenticated") is True, protocol_verified=health.get("protocol_verified") is True,
                            reason=health.get("reason") if health.get("reason") in managed_readiness._MESSAGES else "response_invalid"))
    if config is None:
        checks.append(_item("audit_ingress", "blocked", _NETWORK_MESSAGES["configuration_invalid"], _NETWORK_ACTIONS["configuration_invalid"], reason="configuration_invalid"))
    elif offline or not safe_to_probe:
        checks.append(_item("audit_ingress", "not_checked", "已启用离线诊断，记录中心网络检查已跳过。" if offline else "源码或固定绑定未通过，未向记录中心发送采集凭据。",
                            "关闭离线选项后再次诊断。" if offline else "先处理源码和绑定项目，再执行诊断。", reason="offline" if offline else "prerequisite_failed"))
    else:
        health = _audit_probe(config, timeout=timeout)
        try:
            if not hmac.compare_digest(read_private(instance / "secrets/audit.json", maximum=MAX_BODY), config_raw):
                raise DoctorError("configuration_changed")
        except (SetupError, OSError):
            health = {"verified": False, "reason": "configuration_changed"}
        reason = health["reason"]
        result["audit_ingress_ready"] = health["verified"] and reason == "ready"
        details = {key: value for key, value in health.items() if key not in {"verified", "reason"}}
        checks.append(_item("audit_ingress", "pass" if result["audit_ingress_ready"] else "blocked", _NETWORK_MESSAGES[reason],
                            _NETWORK_ACTIONS.get(reason, "核对已配置记录中心的网络、服务状态和版本后再次诊断。"),
                            verified=health["verified"], reason=reason, **details))
    from provisioning import managed_proxy
    public_allowed = safe_to_probe and built and runtime_ok and result["local_application_ready"] is True
    public = managed_proxy.check(state, "desk", offline=offline or not public_allowed, timeout=timeout)
    if not offline and not public_allowed and public.get("configured"):
        reason = "local_not_ready" if safe_to_probe and built and runtime_ok else "prerequisite_failed"
        public.update(status="not_checked", reason=reason, message=managed_proxy.MESSAGES[reason])
    result["public_proxy"] = public
    result["public_workspace_verified"] = public.get("public_proxy_verified") is True
    public_status = public.get("status")
    level = "pass" if public_status in {"ready", "not_configured"} else "not_checked" if public_status == "not_checked" else "blocked"
    checks.append(_item("public_proxy", level, public["message"], None if level == "pass" else
                        "核对 public_proxy 的原因、公开域名、TLS、Host 与 Origin 转发和 WebSocket Upgrade 后再次检查。",
                        reason=public["reason"], verified=result["public_workspace_verified"],
                        tls_verified=public.get("tls_verified") is True, http_verified=public.get("http_verified") is True,
                        websocket_verified=public.get("websocket_verified") is True))
    return _finish(result, started)
