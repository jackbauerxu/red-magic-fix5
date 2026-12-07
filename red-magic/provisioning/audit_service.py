"""Red Magic's optional, loopback-only message audit HTTP boundary.

An explicitly configured HTTPS reverse proxy can expose one public origin.
Forwarded identity, address and scheme headers are never authorization inputs.
The service does not run models: managed adapters must record, acquire an
execution receipt, run the operation, and report its outcome separately.
"""
from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field
import contextlib
import hashlib
import hmac
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import re
import secrets
import signal
import stat
import threading
import time
from urllib.parse import parse_qs, urlsplit

from provisioning import audit_ui
from provisioning.common import SetupError, json_object, path


DEFAULT_PORT = 17645
BODY_LIMIT = 1024 * 1024
BACKUP_UPLOAD_CONTENT_TYPE = "application/vnd.red-magic.backup-upload-v1"
BACKUP_UPLOAD_HEADER_LIMIT = 8192
BACKUP_UPLOAD_CHUNK = 64 * 1024
BACKUP_UPLOAD_IDLE = 15
BACKUP_UPLOAD_TOTAL = 15 * 60
SESSION_IDLE = 1800
SESSION_TTL = 28800
MAX_SESSIONS = 256
MAX_CONNECTIONS = 48
COOKIE = "red_magic_audit"
CSRF_HEADER = "X-Red-Magic-CSRF"
ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}\Z")
UUID4_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}\Z")
ERROR_MESSAGES = {
    "invalid_request": "输入格式不正确，请检查后重试。",
    "fenced": "记录中心正在迁移，暂不接受新工作；已有回传和结束仍可排空。",
    "start_fenced": "此记录中心已由迁移事务停用，请由管理员核对原操作。",
    "not_authenticated": "请先使用自己的连接文件或访问凭据登录。",
    "forbidden": "当前身份不能执行此操作，或请求来源不正确。",
    "origin_invalid": "请从启动界面显示的地址重新打开页面。",
    "login_limited": "登录尝试过于频繁，请稍后重试。",
    "session_expired": "登录已过期，请重新登录。",
    "not_found": "记录或页面不存在。",
    "body_too_large": "请求超过支持的大小，本次未受理；请核对原消息和回传队列。",
    "audit_unavailable": "消息记录暂时不可用，尚未确认发送。请核验原消息状态，不要重复提交。",
    "consent_required": "请先由客户本人阅读并同意当前消息记录说明。",
    "consent_outdated": "消息记录说明已更新，请由客户本人重新确认。",
    "policy_changed": "消息记录说明已更新，请刷新后重新确认。",
    "binding_mismatch": "当前请求与固定授权环境不匹配，已拒绝。",
    "event_conflict": "此消息编号已用于其他内容，未重复发送。",
    "execution_already_started": "此消息已开始处理，请核验原执行状态。",
    "concurrency_exceeded": "当前同时处理的请求已到上限，请等待。",
    "rate_limit_exceeded": "请求过于频繁，请稍后再试。",
    "customer_inactive": "当前客户已停用，请联系管理员。",
    "unauthorized": "凭据无效、已停用或已撤销，请联系管理员。",
    "event_already_started": "这条消息已经开始处理或结果尚待核验，未自动再次执行。",
    "event_state_conflict": "执行状态不允许此操作，请核验原消息。",
    "rate_limited": "客户的每分钟请求限额已达到，请稍后重试。",
    "concurrency_limited": "客户当前同时处理的任务已达到上限，请等待。",
    "content_integrity_failed": "消息完整性检查失败，没有返回不可信内容。",
    "transcript_conflict": "双向记录编号或顺序与已保存内容冲突，未覆盖原记录。请核对原回传队列。",
    "transcript_integrity_failed": "双向记录完整性检查失败，没有返回不可信正文。",
    "transcript_protocol_required": "此入口需要当前双向记录协议，请更新受管客户端并重新核对记录说明。",
    "transcript_capacity": "本批双向记录超过支持上限，未受理超限内容；请保留原回传队列并核对分片大小、数量与存储容量。",
    "review_policy_conflict": "自动检查策略已被其他管理员修改，请重新读取当前策略后再提交。",
    "content_policy_blocked": "当前自动检查策略阻止了这条新输入，尚未开始执行。请核对规则与内容。",
    "content_blocked": "当前内容规则已阻止这条新输入执行；输入记录已加密保存，请核查命中规则。",
    "capture_required": "此入口尚未提供当前完整可见对话采集协议，请更新受管适配器并核对客户当前同意状态。",
    "review_policy_changed": "检查配置、客户授权或对话版本已经变化，旧检查结果未被采用，请重新核对当前状态。",
    "review_unavailable": "语义检查配置入口暂不可用，请核查受管安装状态；没有提交新的外部检查。",
    "configuration_invalid": "检查目标配置无效或与记录中心策略不一致，请核对地址、模型与凭据。",
    "transcript_gap": "双向片段顺序尚不连续，未确认回传；请保留原队列并核对缺段。",
    "transcript_closed": "这条可见事件链已结束或已到期，未追加到已封闭的记录。",
    "transcript_binding": "双向记录与已授权输入或真实运行不匹配，未受理。",
    "health_identity_unavailable": "此进程未登记可核验的安装身份，请通过当前安装入口重新启动。",
    "operations_unavailable": "浏览器维护暂时不可用；原消息记录功能仍保持原有权限限制。请检查安装状态。",
    "operation_conflict": "这个操作编号已用于其他操作，请先核对原任务。",
    "operation_busy": "已有维护任务正在处理，请先等待或查询原任务。",
    "operation_not_found": "未找到这个维护编号，请核对近期任务，不要自动重复提交。",
    "backup_portal_unavailable": "浏览器备份恢复入口暂不可用，请核查原安装状态；没有执行恢复。",
    "backup_download_invalid": "备份文件暂时不能安全下载，请刷新备份列表并核对原文件。",
    "invalid_passphrase": "备份口令应为 16–1024 个字符，不能含换行或空字符。",
    "decryption_failed": "备份口令不正确或文件已损坏，未完成恢复验证。",
    "insufficient_space": "可用空间不足，请保留原备份并先释放目标磁盘空间。",
    "space_unavailable": "暂时无法核验可用磁盘空间，请检查原任务和目标磁盘。",
    "backup_capacity": "活动备份已达到目录或登记上限 32 份；请先核查并归档已有备份，单纯移动文件不会释放登记容量。",
    "archive_capacity": "归档备份已达到目录或登记上限 128 份；请先核查已另存的副本，再明确确认删除不再保留的归档。",
    "restore_capacity": "恢复副本数量达到目录或登记上限，本版不自动清理或重建记录；请保留副本和登记记录，联系维护者处理。",
    "backup_not_found": "未找到已登记的备份，请刷新列表并核对原备份。",
    "backup_unavailable": "备份文件暂不可用或完整性未获确认，请核查原文件。",
    "backup_state_conflict": "备份实际文件与登记状态不一致，请先刷新并核查，不要重复修改。",
    "backup_archive_required": "请先归档这份备份并另存可用副本，再明确确认删除。",
    "output_exists": "目标文件已存在，请核查原操作回执和实际文件，未覆盖已有备份。",
    "backup_upload_too_large": "上传内容超过支持的备份大小，未受理新的导入。",
    "backup_upload_incomplete": "上传内容未完整收到，请保留原文件并查询原操作编号。",
    "backup_upload_timeout": "上传等待超时，请保留原文件并查询原操作编号，不要自动重新提交。",
    "import_incomplete": "备份上传未完整收到，请核查原操作回执并保留原文件。",
    "import_timeout": "备份上传等待超时，请核查原操作回执，不要自动重新提交。",
    "import_too_large": "导入文件超过支持的大小，未确认完成导入。",
    "preview_required": "请先预览并核验所选备份，再明确确认恢复。",
    "preview_expired": "恢复预览已过期或不属于当前登录，请重新预览。",
    "backup_failed": "备份或恢复没有完成，请核查原任务；未自动重复执行。",
    "invalid_archive": "备份文件完整性或清单校验未通过，请核对文件和口令。",
    "operation_history_expired": "原操作已受理过，但详细记录已移出近期列表；没有重新执行。",
    "operation_capacity": "已达到操作编号保留上限，未执行新操作或删除防重放记录。",
    "installation_changed": "安装程序已变化，请通过新版安装入口重新准备并启动记录中心。",
    "coordinator_closed": "此管理入口已停止，请重新打开记录中心并查询原操作。",
    "state_invalid": "管理记录或安装归属未获确认，请保留原文件并核查。",
    "operation_interrupted": "原操作曾中断，结果待核查；没有自动重新执行。",
    "operation_result_unknown": "原操作结果尚未核验，请查询已有回执并核查实际文件。",
    "worker_unavailable": "后台任务尚未启动，请核查原操作编号后处理。",
    "persistence_unavailable": "操作回执暂时无法保存，请保留编号核查结果，避免重复执行。",
}


class AuditHTTPError(SetupError):
    def __init__(self, reason, status=400):
        self.reason = reason
        self.status = status
        super().__init__(ERROR_MESSAGES.get(reason, "操作未完成，请核对当前状态。"))


class BackupUploadStream:
    """One framed body, bounded reads and no ownership of the HTTP socket.

    read1 performs at most one buffered/raw read. A peer sending a trickle of
    bytes therefore cannot hide inside BufferedReader.read(n) past the total
    deadline. Reaching the declared end never reads a following HTTP request.
    """

    def __init__(self, source, connection, size, *, idle=BACKUP_UPLOAD_IDLE,
                 total=BACKUP_UPLOAD_TOTAL, clock=time.monotonic):
        self.source = source
        self.connection = connection
        self.remaining = size
        self.idle = idle
        self.clock = clock
        self.deadline = clock() + total

    def read(self, count=-1):
        if type(count) is not int or count < -1:
            raise AuditHTTPError("invalid_request")
        if count == 0 or self.remaining == 0:
            return b""
        wait = self.deadline - self.clock()
        if wait <= 0:
            raise AuditHTTPError("backup_upload_timeout", 408)
        maximum = min(self.remaining, BACKUP_UPLOAD_CHUNK,
                      count if count >= 0 else BACKUP_UPLOAD_CHUNK)
        try:
            self.connection.settimeout(min(self.idle, wait))
            data = self.source.read1(maximum)
        except TimeoutError:
            raise AuditHTTPError("backup_upload_timeout", 408) from None
        except OSError:
            raise AuditHTTPError("backup_upload_incomplete") from None
        if self.clock() >= self.deadline:
            raise AuditHTTPError("backup_upload_timeout", 408)
        if not data or len(data) > maximum:
            raise AuditHTTPError("backup_upload_incomplete")
        self.remaining -= len(data)
        return data

    def read_exact(self, count):
        # Used only for the small, bounded framing prefix; ciphertext remains
        # streamed directly to the single import worker.
        if type(count) is not int or not 0 <= count <= BACKUP_UPLOAD_HEADER_LIMIT:
            raise AuditHTTPError("invalid_request")
        chunks = bytearray()
        while len(chunks) < count:
            chunk = self.read(count - len(chunks))
            if not chunk:
                raise AuditHTTPError("backup_upload_incomplete")
            chunks.extend(chunk)
        return bytes(chunks)


@dataclass
class Session:
    token: str = field(repr=False)
    csrf: str = field(repr=False)
    origin: str
    created_at: float
    touched_at: float


def normalize_public_origin(value):
    if value is None:
        return None
    if not isinstance(value, str) or len(value) > 300 or any(ord(c) <= 32 for c in value):
        raise AuditHTTPError("origin_invalid")
    try:
        parsed = urlsplit(value)
        port = parsed.port
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
                or parsed.query or parsed.fragment or parsed.path not in {"", "/"}
                or port not in {None, 443} or parsed.hostname.endswith(".")
                or not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", parsed.hostname)
                or parsed.hostname in {"localhost", "127.0.0.1"} or "." not in parsed.hostname
                or any(not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                       for label in parsed.hostname.split("."))
                or all(label.isdecimal() for label in parsed.hostname.split("."))):
            raise ValueError()
    except ValueError:
        raise AuditHTTPError("origin_invalid") from None
    # Use one canonical Host, not a wide wildcard or arbitrary forwarded host.
    return "https://" + parsed.hostname


def _safe_principal(principal):
    return {key: principal.get(key) for key in ("role", "customer_id", "binding_id")}


class AuditHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    # POSIX TIME_WAIT reuse permits prompt restart after completed HTTP traffic;
    # an active listener on this exact loopback address must remain exclusive.
    allow_reuse_address = os.name == "posix"
    allow_reuse_port = False
    request_queue_size = MAX_CONNECTIONS

    def __init__(self, store, *, host="127.0.0.1", port=DEFAULT_PORT, public_origin=None, owns_store=False, installation_dir=None):
        if host != "127.0.0.1" or type(port) is not int or not 0 <= port <= 65535:
            raise AuditHTTPError("origin_invalid")
        self.public_origin = normalize_public_origin(public_origin)
        self.store = store
        from provisioning import migration_cutover
        self.cutover_capability = migration_cutover.process_capability()
        self.owns_store = owns_store
        self.installation_dir = path(installation_dir) if installation_dir is not None else None
        if self.installation_dir is not None and store.directory != self.installation_dir / "data":
            raise AuditHTTPError("health_identity_unavailable", 503)
        self.sessions = {}
        self.session_lock = threading.RLock()
        self.login_attempts = deque()
        self.connections = threading.BoundedSemaphore(MAX_CONNECTIONS)
        self.closed = False
        self.maintenance_stop = threading.Event()
        self.maintenance_thread = None
        self.retention = {"retention_ok": None, "last_attempt_at": None, "last_success_at": None}
        self.notifications = None
        self.notification_error = None
        self.semantic_review = None
        self.semantic_review_error = None
        self.offsite_backup = None
        self.offsite_error = None
        self.operations = None
        self.operation_error = None
        self.backup_portal = None
        self.backup_error = None
        # Testable receive deadlines; do not relax the ordinary JSON limit.
        self.backup_upload_idle = BACKUP_UPLOAD_IDLE
        self.backup_upload_total = BACKUP_UPLOAD_TOTAL
        self.backup_upload_clock = time.monotonic
        super().__init__((host, port), AuditHandler)
        self.origin = "http://127.0.0.1:" + str(self.server_address[1])
        self.host_origins = {urlsplit(self.origin).netloc: self.origin}
        if self.public_origin:
            self.host_origins[urlsplit(self.public_origin).netloc] = self.public_origin

    def process_request(self, request, client_address):
        if not self.connections.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self.connections.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self.connections.release()

    def handle_error(self, request, client_address):
        # Do not print a traceback containing client bodies or authentication.
        pass

    def start_maintenance(self):
        if self.maintenance_thread is not None:
            return
        self.check_retention(raise_errors=True)

        def run():
            while not self.maintenance_stop.wait(60):
                self.check_retention()
                self.expire_sessions()

        self.maintenance_thread = threading.Thread(target=run, name="red-magic-audit-retention", daemon=True)
        self.maintenance_thread.start()

    def check_retention(self, *, raise_errors=False):
        attempted = time.time()
        try:
            self.store.purge_expired()
        except Exception:
            self.retention = {**self.retention, "retention_ok": False, "last_attempt_at": attempted}
            if raise_errors:
                raise
            return False
        self.retention = {"retention_ok": True, "last_attempt_at": attempted, "last_success_at": time.time()}
        return True

    def start_notifications(self, installation_dir):
        if self.notifications is not None:
            return
        try:
            from provisioning.audit_notifications import NotificationWorker
            self.notifications = NotificationWorker(installation_dir, self.store)
            self.notifications.start()
        except Exception:
            # Optional notification failures must not terminate the audit
            # boundary or reveal URLs/credentials in HTTP errors or logs.
            self.notification_error = "notification_worker_unavailable"

    def notification_status(self):
        if self.notification_error:
            return {"status": "unavailable", "enabled": None, "reason": self.notification_error}
        if self.notifications is None:
            return {"status": "disabled", "enabled": False, "running": False}
        try:
            return self.notifications.status()
        except Exception:
            return {"status": "unavailable", "enabled": None, "reason": "notification_status_unavailable"}

    def start_semantic_review(self):
        if self.semantic_review is not None or self.installation_dir is None:
            return
        try:
            from provisioning.audit_semantic_review import ReviewWorker
            self.semantic_review = ReviewWorker(self.installation_dir, self.store)
            self.semantic_review.start()
        except Exception:
            self.semantic_review_error = "review_worker_unavailable"

    def start_offsite_backup(self):
        if self.offsite_backup is not None or self.installation_dir is None:
            return
        try:
            from provisioning.offsite_backup import OffsiteWorker
            self.offsite_backup = OffsiteWorker(self.installation_dir)
            self.offsite_backup.start()
        except Exception:
            self.offsite_error = "offsite_worker_unavailable"

    def offsite_status(self, principal):
        if principal.get("role") != "admin":
            raise AuditHTTPError("forbidden", 403)
        if self.installation_dir is None:
            return {"configured": False, "enabled": False, "running": False}
        try:
            from provisioning import offsite_backup
            result = offsite_backup.status(self.installation_dir)
            result["worker"] = self.offsite_backup.status() if self.offsite_backup is not None else {"running": False}
            if self.offsite_error:
                result["worker_error"] = self.offsite_error
            return result
        except Exception:
            return {"configured": None, "enabled": None, "status": "unavailable", "running": False}

    def semantic_review_status(self, principal):
        if principal.get("role") != "admin":
            raise AuditHTTPError("forbidden", 403)
        if self.installation_dir is None:
            return {"configured": False, "enabled": False, "status": "installation_unregistered",
                    "configuration_available": False, "network_probed": False, "running": False}
        try:
            from provisioning import audit_semantic_review
            result = audit_semantic_review.status(self.installation_dir, self.store, principal)
        except Exception:
            return {"configured": None, "enabled": None, "status": "unavailable",
                    "configuration_valid": False, "configuration_available": False,
                    "network_probed": False, "running": False}
        result["configuration_available"] = True
        result["running"] = False
        if self.semantic_review is not None:
            try:
                worker = self.semantic_review.status()
                # Configuration validity comes from the authenticated read,
                # not the worker's older cached configuration snapshot.
                result.update({key: worker[key] for key in ("running", "last_result") if key in worker})
            except Exception:
                self.semantic_review_error = "review_status_unavailable"
        if self.semantic_review_error:
            result.update({"worker_error": self.semantic_review_error, "running": False})
        return result

    def semantic_review_module(self, principal):
        if principal.get("role") != "admin":
            raise AuditHTTPError("forbidden", 403)
        if self.installation_dir is None:
            raise AuditHTTPError("review_unavailable", 503)
        from provisioning import audit_semantic_review
        return audit_semantic_review

    def start_operations(self):
        if self.operations is not None or self.installation_dir is None:
            return
        try:
            from provisioning.audit_operations import Coordinator
            self.operations = Coordinator(self.installation_dir, self.store)
        except Exception:
            self.operation_error = "operations_unavailable"

    def operation_coordinator(self, principal):
        # HTTP sessions are reauthenticated above; enforce this boundary again
        # before exposing whether an optional maintenance process is available.
        if principal.get("role") != "admin":
            raise AuditHTTPError("forbidden", 403)
        if self.operations is None or self.operation_error:
            raise AuditHTTPError("operations_unavailable", 503)
        return self.operations

    def start_backup_portal(self):
        if self.backup_portal is not None or self.installation_dir is None:
            return
        try:
            from provisioning.audit_backup_portal import Coordinator
            self.backup_portal = Coordinator(self.installation_dir, self.store)
        except Exception:
            # Optional recovery controls never weaken or terminate message
            # recording if their private registry cannot be initialized.
            self.backup_error = "backup_portal_unavailable"

    def backup_coordinator(self, principal):
        if principal.get("role") != "admin":
            raise AuditHTTPError("forbidden", 403)
        if self.backup_portal is None or self.backup_error:
            raise AuditHTTPError("backup_portal_unavailable", 503)
        return self.backup_portal

    def expire_sessions(self):
        now = time.monotonic()
        with self.session_lock:
            for key, session in list(self.sessions.items()):
                if now - session.created_at >= SESSION_TTL or now - session.touched_at >= SESSION_IDLE:
                    self.sessions.pop(key, None)

    def login(self, token, origin):
        now = time.monotonic()
        with self.session_lock:
            while self.login_attempts and self.login_attempts[0] <= now - 60:
                self.login_attempts.popleft()
            if len(self.login_attempts) >= 30:
                raise AuditHTTPError("login_limited", 429)
            self.login_attempts.append(now)
        principal = self.store.authenticate(token, roles=("customer", "admin"))
        self.expire_sessions()
        key = secrets.token_urlsafe(32)
        session = Session(token, secrets.token_urlsafe(32), origin, now, now)
        with self.session_lock:
            if len(self.sessions) >= MAX_SESSIONS:
                raise AuditHTTPError("login_limited", 429)
            self.sessions[key] = session
        return key, session, principal

    def server_close(self):
        if self.closed:
            return
        self.closed = True
        if self.offsite_backup is not None:
            try:
                result = self.offsite_backup.close()
                if not result.get("stopped"):
                    self.offsite_error = "offsite_worker_shutdown_pending"
            except Exception:
                self.offsite_error = "offsite_worker_shutdown_failed"
        if self.backup_portal is not None:
            try:
                self.backup_portal.close()
            except Exception:
                self.backup_error = "backup_portal_unavailable"
        if self.operations is not None:
            try:
                self.operations.close()
            except Exception:
                self.operation_error = "operations_unavailable"
        if self.notifications is not None:
            try:
                self.notifications.close()
            except Exception:
                self.notification_error = "notification_worker_shutdown_failed"
        if self.semantic_review is not None:
            try:
                self.semantic_review.close()
            except Exception:
                self.semantic_review_error = "review_worker_shutdown_failed"
        self.maintenance_stop.set()
        if self.maintenance_thread:
            self.maintenance_thread.join(timeout=2)
        super().server_close()
        with self.session_lock:
            self.sessions.clear()
        if self.owns_store:
            self.store.close()


class AuditHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "RedMagic"
    sys_version = ""

    def setup(self):
        self._response_started = False
        super().setup()
        self.connection.settimeout(15)

    def log_message(self, format, *args):
        pass

    def version_string(self):
        return "RedMagic"

    def send_error(self, code, message=None, explain=None):
        self._json(code, {"ok": False, "error": {"code": "invalid_request", "message": ERROR_MESSAGES["invalid_request"]}})

    def _reply(self, status, body, content_type="application/json; charset=utf-8", *, headers=None):
        self.close_connection = True
        if self._response_started:
            return
        self._response_started = True
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Pragma", "no-cache")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status, value, *, headers=None):
        self._reply(status, json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode(), headers=headers)

    def _success(self, result, *, status=200, headers=None):
        self._json(status, {"ok": True, "result": result}, headers=headers)

    def _fail(self, error):
        if self._response_started:
            # A partial encrypted download must remain visibly truncated.
            # Never append a JSON error or a second response to binary bytes.
            self.close_connection = True
            return
        status = getattr(error, "status", 503)
        if status not in {400, 401, 403, 404, 405, 408, 409, 410, 413, 428, 429, 503}:
            status = 503
        reason = getattr(error, "reason", "audit_unavailable")
        if not isinstance(reason, str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,79}", reason):
            reason = "audit_unavailable"
        self._json(status, {"ok": False, "error": {"code": reason,
            "message": ERROR_MESSAGES.get(reason, "操作未完成，请核对当前状态；未自动重复发送。")}},
            headers={"Retry-After": "5"} if status in {429, 503} else None)

    @staticmethod
    def _backup_id(value):
        if not isinstance(value, str) or not UUID4_RE.fullmatch(value):
            raise AuditHTTPError("invalid_request")
        return value

    @staticmethod
    def _backup_session(key):
        return hashlib.sha256(key.encode("ascii")).hexdigest()

    @staticmethod
    def _backup_passphrase(secret):
        if not isinstance(secret, str) or not 16 <= len(secret) <= 1024 or any(c in secret for c in "\r\n\0"):
            raise AuditHTTPError("invalid_passphrase")
        try:
            secret.encode("utf-8")
        except UnicodeError:
            raise AuditHTTPError("invalid_passphrase") from None

    def _backup_body(self):
        value = self._body({"action", "request_id", "parameters", "passphrase"})
        try:
            self._backup_id(value["request_id"])
            action, parameters = value["action"], value["parameters"]
            managed = {"archive", "unarchive", "delete", "reconcile"}
            if (not isinstance(action, str) or action not in {"create", "preview", "restore", *managed}
                    or not isinstance(parameters, dict)):
                raise AuditHTTPError("invalid_request")
            expected = ({"backup_id", "sha256", "confirmed"} if action in managed else
                        {"create": set(), "preview": {"backup_id"}, "restore": {"preview_id", "confirmed"}}[action])
            if set(parameters) != expected:
                raise AuditHTTPError("invalid_request")
            if action in managed:
                self._backup_id(parameters["backup_id"])
                if (not isinstance(parameters["sha256"], str)
                        or not re.fullmatch(r"[a-f0-9]{64}", parameters["sha256"])
                        or parameters["confirmed"] is not True or value["passphrase"] is not None):
                    raise AuditHTTPError("invalid_request")
            elif action == "preview":
                self._backup_id(parameters["backup_id"])
            elif action == "restore":
                self._backup_id(parameters["preview_id"])
                if parameters["confirmed"] is not True:
                    raise AuditHTTPError("invalid_request")
            if action not in managed:
                self._backup_passphrase(value["passphrase"])
            return value
        except BaseException:
            value.clear()
            raise

    def _backup_import_body(self):
        """Read only the authenticated, fixed-size JSON prefix, never a path."""
        from provisioning.audit_recovery import MAX_ENCRYPTED
        self.close_connection = True
        length = self._header("Content-Length", required=True)
        if not re.fullmatch(r"[1-9][0-9]{0,9}", length):
            raise AuditHTTPError("invalid_request")
        count = int(length)
        if count > MAX_ENCRYPTED + BACKUP_UPLOAD_HEADER_LIMIT + 4:
            raise AuditHTTPError("backup_upload_too_large", 413)
        if count < 6 or self._header("Content-Type", required=True).lower() != BACKUP_UPLOAD_CONTENT_TYPE:
            raise AuditHTTPError("invalid_request")
        stream = BackupUploadStream(self.rfile, self.connection, count,
            idle=self.server.backup_upload_idle, total=self.server.backup_upload_total,
            clock=self.server.backup_upload_clock)
        raw, value = b"", None
        try:
            header_size = int.from_bytes(stream.read_exact(4), "big")
            if not 1 <= header_size <= BACKUP_UPLOAD_HEADER_LIMIT or header_size + 4 >= count:
                raise AuditHTTPError("invalid_request")
            raw = stream.read_exact(header_size)
            try:
                value = json_object(raw.decode("utf-8"))
            except (SetupError, UnicodeError):
                raise AuditHTTPError("invalid_request") from None
            if set(value) != {"request_id", "size", "passphrase"}:
                raise AuditHTTPError("invalid_request")
            self._backup_id(value["request_id"])
            if type(value["size"]) is not int or value["size"] < 1:
                raise AuditHTTPError("invalid_request")
            if value["size"] > MAX_ENCRYPTED:
                raise AuditHTTPError("backup_upload_too_large", 413)
            if count != 4 + header_size + value["size"]:
                raise AuditHTTPError("invalid_request")
            self._backup_passphrase(value["passphrase"])
            return value, stream
        except BaseException:
            if value is not None:
                value.clear()
            raise
        finally:
            raw = b""

    def _send_backup(self, download):
        from provisioning.audit_recovery import MAX_ENCRYPTED
        stream = download.get("stream") if isinstance(download, dict) else None
        if stream is None:
            raise AuditHTTPError("backup_download_invalid", 503)
        with contextlib.closing(stream):
            try:
                filename, size, expected = download["filename"], download["size"], download["sha256"]
                if (not isinstance(filename, str) or not filename.startswith("Red-Magic-Audit-")
                        or not filename.endswith(".rma") or not UUID4_RE.fullmatch(filename[16:-4])
                        or type(size) is not int or not 0 < size <= MAX_ENCRYPTED
                        or not isinstance(expected, str) or not re.fullmatch(r"[a-f0-9]{64}", expected)):
                    raise ValueError()
                info = os.fstat(stream.fileno())
                signature = (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_nlink,
                             info.st_size, info.st_mtime_ns, info.st_ctime_ns)
                if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                        or info.st_mode & 0o077 or info.st_nlink != 1 or info.st_size != size):
                    raise ValueError()
                stream.seek(0)
            except (KeyError, AttributeError, OSError, TypeError, ValueError):
                raise AuditHTTPError("backup_download_invalid", 503) from None
            self.close_connection = True
            self._response_started = True
            self.send_response(200)
            self.send_header("Content-Type", "application/octet-stream")
            self.send_header("Content-Length", str(size))
            self.send_header("Content-Disposition", 'attachment; filename="' + filename + '"')
            self.send_header("X-Red-Magic-SHA256", expected)
            self.send_header("Cache-Control", "no-store")
            self.send_header("Pragma", "no-cache")
            self.send_header("Connection", "close")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'")
            self.end_headers()
            digest, remaining = hashlib.sha256(), size
            while remaining:
                data = stream.read(min(65536, remaining))
                if not data or len(data) > remaining:
                    raise AuditHTTPError("backup_download_invalid", 503)
                digest.update(data)
                remaining -= len(data)
                if remaining == 0:
                    now = os.fstat(stream.fileno())
                    current = (now.st_dev, now.st_ino, now.st_mode, now.st_uid, now.st_nlink,
                               now.st_size, now.st_mtime_ns, now.st_ctime_ns)
                    if current != signature or not hmac.compare_digest(digest.hexdigest(), expected):
                        raise AuditHTTPError("backup_download_invalid", 503)
                self.wfile.write(data)

    def _header(self, name, *, required=False):
        values = self.headers.get_all(name, [])
        if len(values) > 1 or required and len(values) != 1:
            raise AuditHTTPError("invalid_request")
        return values[0] if values else None

    def _preflight(self):
        host = self._header("Host", required=True)
        if host not in self.server.host_origins:
            raise AuditHTTPError("origin_invalid", 403)
        self.origin = self.server.host_origins[host]
        if self._header("Transfer-Encoding") is not None:
            raise AuditHTTPError("invalid_request")
        for name in ("Authorization", "Cookie", "Origin", CSRF_HEADER, "Content-Length", "Content-Type", "X-Red-Magic-Probe"):
            self._header(name)
        if len(self.path) > 2048 or not self.path.startswith("/") or self.path.startswith("//"):
            raise AuditHTTPError("invalid_request")
        parsed = urlsplit(self.path)
        if parsed.scheme or parsed.netloc or parsed.fragment or "%" in parsed.path or "\\" in parsed.path:
            raise AuditHTTPError("invalid_request")
        self.route = parsed.path
        if self.route.startswith("/v1/") and parsed.query:
            raise AuditHTTPError("invalid_request")
        try:
            self.query = parse_qs(parsed.query, strict_parsing=True, max_num_fields=5, keep_blank_values=True)
        except ValueError:
            raise AuditHTTPError("invalid_request") from None
        if any(len(v) != 1 for v in self.query.values()):
            raise AuditHTTPError("invalid_request")
        if self.command != "POST" and self._header("Content-Length") not in {None, "0"}:
            raise AuditHTTPError("invalid_request")

    def _body(self, allowed=None):
        length = self._header("Content-Length", required=True)
        if not re.fullmatch(r"0|[1-9][0-9]{0,9}", length):
            raise AuditHTTPError("invalid_request")
        count = int(length)
        if count > BODY_LIMIT:
            raise AuditHTTPError("body_too_large", 413)
        if self._header("Content-Type", required=True).lower().replace(" ", "") not in {
                "application/json", "application/json;charset=utf-8"}:
            raise AuditHTTPError("invalid_request")
        raw = self.rfile.read(count)
        if len(raw) != count:
            raise AuditHTTPError("invalid_request")
        try:
            value = json_object(raw)
        except SetupError:
            raise AuditHTTPError("invalid_request") from None
        if allowed is not None and set(value) != set(allowed):
            raise AuditHTTPError("invalid_request")
        return value

    def _origin_check(self):
        if self._header("Origin", required=True) != self.origin:
            raise AuditHTTPError("origin_invalid", 403)
        if self._header("Sec-Fetch-Site") not in {None, "same-origin", "none"}:
            raise AuditHTTPError("origin_invalid", 403)

    def _bearer(self, roles):
        if self._header("Cookie") is not None:
            raise AuditHTTPError("forbidden", 403)
        auth = self._header("Authorization", required=True)
        match = re.fullmatch(r"Bearer ([A-Za-z0-9_.-]{20,512})", auth)
        if match is None:
            raise AuditHTTPError("not_authenticated", 401)
        return self.server.store.authenticate(match.group(1), roles=roles)

    def _session(self, *, mutation=False):
        if self._header("Authorization") is not None:
            raise AuditHTTPError("forbidden", 403)
        raw = self._header("Cookie")
        if not raw or len(raw) > 2048 or raw.count(COOKIE + "=") != 1:
            raise AuditHTTPError("not_authenticated", 401)
        jar = cookies.SimpleCookie()
        try:
            jar.load(raw)
            key = jar[COOKIE].value
        except (cookies.CookieError, KeyError):
            raise AuditHTTPError("not_authenticated", 401) from None
        if not re.fullmatch(r"[A-Za-z0-9_-]{43}", key):
            raise AuditHTTPError("not_authenticated", 401)
        now = time.monotonic()
        with self.server.session_lock:
            session = self.server.sessions.get(key)
            if session is None or now - session.created_at >= SESSION_TTL or now - session.touched_at >= SESSION_IDLE:
                self.server.sessions.pop(key, None)
                raise AuditHTTPError("session_expired", 401)
            if session.origin != self.origin:
                raise AuditHTTPError("origin_invalid", 403)
            if mutation:
                self._origin_check()
                supplied = self._header(CSRF_HEADER, required=True)
                if not hmac.compare_digest(supplied, session.csrf):
                    raise AuditHTTPError("forbidden", 403)
            session.touched_at = now
        # Authenticate on every request, including GET, so revocations take
        # effect without waiting for a cookie's expiration.
        principal = self.server.store.authenticate(session.token, roles=("customer", "admin"))
        return key, session, principal

    def _cookie(self, key, *, clear=False):
        return (COOKIE + "=" + key + "; Path=/; HttpOnly; SameSite=Strict" +
                ("; Secure" if self.origin.startswith("https://") else "") +
                ("; Max-Age=0" if clear else "; Max-Age=" + str(SESSION_TTL)))

    def _pagination(self, allowed=()):
        if set(self.query) - {"limit", "before", *allowed}:
            raise AuditHTTPError("invalid_request")
        result = {"limit": 50}
        for name in ("limit", "before"):
            if name in self.query:
                value = self.query[name][0]
                if not re.fullmatch(r"[1-9][0-9]{0,15}", value):
                    raise AuditHTTPError("invalid_request")
                result[name] = int(value)
        if not 1 <= result["limit"] <= 100:
            raise AuditHTTPError("invalid_request")
        return result

    def _transcript_parameters(self, *, pagination=False, content=False):
        """Only fixed tenant identifiers and bounded opaque integer cursors.

        Authorization is also rechecked by the store, so a caller cannot select
        another tenant by adding customer_id. The cursor is a stored row id,
        never the run-local sequence number, which restarts for every run.
        """
        allowed = {"customer_id", "limit", "cursor"} if pagination else {"customer_id"}
        if content:
            allowed.add("include_content")
        if set(self.query) - allowed:
            raise AuditHTTPError("invalid_request")
        result = {}
        customer = self.query.get("customer_id", [None])[0]
        if customer is not None:
            if not ID_RE.fullmatch(customer):
                raise AuditHTTPError("invalid_request")
            result["customer_id"] = customer
        if content:
            selected = self.query.get("include_content", ["0"])[0]
            if selected not in {"0", "1"}:
                raise AuditHTTPError("invalid_request")
            result["include_content"] = selected == "1"
        if pagination:
            result["limit"] = 50
            for name in ("limit", "cursor"):
                value = self.query.get(name, [None])[0]
                if value is None:
                    continue
                if not re.fullmatch(r"[1-9][0-9]{0,18}", value) or int(value) > 2**63 - 1:
                    raise AuditHTTPError("invalid_request")
                result[name] = int(value)
            if not 1 <= result["limit"] <= 100:
                raise AuditHTTPError("invalid_request")
        return result

    def _transcript_status(self, principal):
        result = self.server.store.transcript_status(principal, **self._transcript_parameters())
        # The URL is configuration owned by this process. Forwarded headers and
        # arbitrary request hosts must never invent a central server address.
        return {**result, "central": {
            "service_status": "running",
            "configured_origin": self.server.public_origin or self.server.origin,
            "serving_origin": self.origin,
            "public_origin": self.server.public_origin,
            "public_origin_configured": self.server.public_origin is not None,
            "deployment_status": "public_origin_configured" if self.server.public_origin else "local_only",
            "external_connectivity_verified": False,
            "installation_registered": self.server.installation_dir is not None,
        }}

    def do_GET(self):
        try:
            self._preflight()
            self._get()
        except Exception as error:
            self._fail(error)

    def do_POST(self):
        try:
            self._preflight()
            self._post()
        except Exception as error:
            self._fail(error)

    def do_HEAD(self):
        self.do_GET()

    def _get(self):
        if self.route == "/" and not self.query:
            nonce = secrets.token_urlsafe(24)
            body = audit_ui.render(nonce).encode()
            # A dedicated header is used here to avoid a second CSP policy
            # unintentionally blocking the nonce-authorized local UI.
            self.close_connection = True
            self._response_started = True
            self.send_response(200)
            for key, value in {
                "Content-Type": "text/html; charset=utf-8", "Content-Length": str(len(body)),
                "Cache-Control": "no-store", "Pragma": "no-cache", "Connection": "close",
                "Referrer-Policy": "no-referrer", "X-Content-Type-Options": "nosniff",
                "X-Frame-Options": "DENY", "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
                "Content-Security-Policy": "default-src 'none'; script-src 'nonce-" + nonce +
                    "'; style-src 'nonce-" + nonce + "'; connect-src 'self'; img-src 'self'; "
                    "frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
            }.items():
                self.send_header(key, value)
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
            return
        if self.route == "/healthz" and not self.query:
            self._success({"service": "red-magic-audit", "status": "listening", "scope": "managed-adapters-only"})
            return
        if self.route == "/v1/health":
            principal = self._bearer(("admin",))
            nonce = self._header("X-Red-Magic-Probe", required=True)
            if not isinstance(nonce, str) or not re.fullmatch(r"[a-f0-9]{32}", nonce):
                raise AuditHTTPError("invalid_request")
            root = self.server.installation_dir
            if root is None:
                raise AuditHTTPError("health_identity_unavailable", 503)
            self.server.store.stats(principal)
            retained = self.server.retention.get("retention_ok") is True
            self._success({"schema": 1, "service": "red-magic-audit", "status": "ready" if retained else "degraded",
                           "nonce": nonce, "admin_authenticated": True, "storage_readable": True,
                           "retention_ok": retained, "installation_id": hashlib.sha256(str(root).encode()).hexdigest(),
                           "cutover_capability": self.server.cutover_capability})
            return
        if self.route == "/v1/ingest/health":
            # The nonce is a header, not a query parameter: all /v1/ routes
            # already reject queries. Neither the URL nor request body can
            # choose another customer or workspace binding.
            nonce = self._header("X-Red-Magic-Probe", required=True)
            if self.command != "GET" or not isinstance(nonce, str) or not re.fullmatch(r"[a-f0-9]{32}", nonce):
                raise AuditHTTPError("invalid_request")
            principal = self._bearer(("ingest",))
            self._success({**self.server.store.ingest_health(principal), "nonce": nonce})
            return
        if self.route == "/v1/policy":
            principal = self._bearer(("customer",))
            self._success(self.server.store.policy(principal))
            return
        key, session, principal = self._session()
        if self.route == "/api/session" and not self.query:
            self._success({**_safe_principal(principal), "csrf": session.csrf})
        elif self.route == "/api/policy" and not self.query:
            self._success(self.server.store.policy(principal))
        elif self.route == "/api/stats" and not self.query:
            result = {**self.server.store.stats(principal), "maintenance": dict(self.server.retention)}
            if principal["role"] == "admin":
                result["notifications"] = self.server.notification_status()
                result["semantic_review"] = self.server.semantic_review_status(principal)
                result["offsite_backup"] = self.server.offsite_status(principal)
                result["operations_available"] = self.server.operations is not None and self.server.operation_error is None
                result["backup_portal_available"] = self.server.backup_portal is not None and self.server.backup_error is None
            self._success(result)
        elif self.route == "/api/transcripts/status":
            self._success(self._transcript_status(principal))
        elif self.route == "/api/transcripts/sessions":
            self._success(self.server.store.list_transcript_sessions(
                principal, **self._transcript_parameters(pagination=True)))
        elif self.route.startswith("/api/transcripts/sessions/"):
            session_id = self.route.removeprefix("/api/transcripts/sessions/")
            if not ID_RE.fullmatch(session_id):
                raise AuditHTTPError("invalid_request")
            self._success(self.server.store.list_transcript_entries(
                principal, session_id, **self._transcript_parameters(pagination=True)))
        elif self.route == "/api/transcripts/review-policy" and not self.query:
            self._success(self.server.store.review_policy(principal))
        elif self.route == "/api/transcripts/semantic-review" and not self.query:
            self._success(self.server.semantic_review_status(principal))
        elif self.route.startswith("/api/transcripts/entries/"):
            entry_id = self.route.removeprefix("/api/transcripts/entries/")
            if not re.fullmatch(r"[0-9a-f]{64}", entry_id):
                raise AuditHTTPError("invalid_request")
            self._success(self.server.store.get_transcript_entry(
                principal, entry_id, **self._transcript_parameters(content=True)))
        elif self.route == "/api/customers" and not self.query:
            self._success(self.server.store.list_customers(principal))
        elif self.route == "/api/operations" and not self.query:
            self._success(self.server.operation_coordinator(principal).snapshot(principal))
        elif self.route.startswith("/api/operations/") and not self.query:
            request_id = self.route.removeprefix("/api/operations/")
            self._success(self.server.operation_coordinator(principal).get(principal, request_id))
        elif self.route == "/api/backups" and not self.query:
            coordinator = self.server.backup_coordinator(principal)
            self._success(coordinator.snapshot(principal, session_id=self._backup_session(key)))
        elif self.route.startswith("/api/backups/jobs/") and not self.query:
            coordinator = self.server.backup_coordinator(principal)
            request_id = self._backup_id(self.route.removeprefix("/api/backups/jobs/"))
            self._success(coordinator.get(principal, request_id, session_id=self._backup_session(key)))
        elif self.route == "/api/events":
            self._success(self.server.store.list_events(principal, **self._pagination(), include_text=False))
        elif self.route == "/api/alerts":
            self._success(self.server.store.list_alerts(principal, **self._pagination()))
        elif self.route.startswith("/api/events/"):
            event_id = self.route.removeprefix("/api/events/")
            if not ID_RE.fullmatch(event_id) or set(self.query) - {"customer_id"}:
                raise AuditHTTPError("invalid_request")
            customer = self.query.get("customer_id", [None])[0]
            self._success(self.server.store.get_event(principal, event_id, customer_id=customer, include_text=True))
        else:
            raise AuditHTTPError("not_found", 404)

    def _post(self):
        from provisioning import migration_cutover
        drain = self.route in {"/v1/transcripts", "/v1/transcripts/capabilities"} or bool(
            re.fullmatch(r"/v1/events/[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}/finish", self.route))
        state = self.server.installation_dir or self.server.store.directory.parent
        with migration_cutover.admission_guard(state, drain=drain):
            return self._post_unfenced()

    def _post_unfenced(self):
        if self.query:
            raise AuditHTTPError("invalid_request")
        if self.route == "/api/login":
            self._origin_check()
            if self._header("Authorization") is not None or self._header(CSRF_HEADER) is not None:
                raise AuditHTTPError("forbidden", 403)
            body = self._body({"token"})
            token = body["token"]
            if not isinstance(token, str) or not 20 <= len(token) <= 512 or any(ord(c) <= 32 or ord(c) >= 127 for c in token):
                raise AuditHTTPError("not_authenticated", 401)
            key, session, principal = self.server.login(token, self.origin)
            self._success({**_safe_principal(principal), "csrf": session.csrf}, headers={"Set-Cookie": self._cookie(key)})
            return
        if self.route.startswith("/v1/"):
            principal = self._bearer(("ingest",))
            if self.route == "/v1/events":
                result = self.server.store.ingest(principal, self._body())
            elif self.route == "/v1/transcripts":
                result = self.server.store.ingest_transcripts(
                    principal, self._body({"schema", "binding_id", "records"}))
            elif self.route == "/v1/transcripts/capabilities":
                result = self.server.store.transcript_capabilities(
                    principal, self._body({"schema", "binding_id", "protocol"}))
            else:
                match = re.fullmatch(r"/v1/events/([A-Za-z0-9][A-Za-z0-9_.:-]{0,127})/(begin|finish)", self.route)
                if not match:
                    raise AuditHTTPError("not_found", 404)
                if match.group(2) == "begin":
                    body = self._body()
                    if body == {}:
                        result = self.server.store.begin_execution(principal, match.group(1))
                    elif set(body) == {"capture_protocol"}:
                        result = self.server.store.begin_execution(
                            principal, match.group(1), capture_protocol=body["capture_protocol"])
                    else:
                        raise AuditHTTPError("invalid_request")
                else:
                    body = self._body({"status"})
                    result = self.server.store.finish_execution(principal, match.group(1), body["status"])
            self._success(result)
            return
        key, _, principal = self._session(mutation=True)
        if self.route == "/api/transcripts/review-policy":
            if principal.get("role") != "admin":
                raise AuditHTTPError("forbidden", 403)
            self._success(self.server.store.configure_review_policy(principal, self._body()))
        elif self.route == "/api/transcripts/semantic-review/configure":
            module = self.server.semantic_review_module(principal)
            body = self._body()
            try:
                result = module.configure_value(self.server.installation_dir, self.server.store, principal, body)
            finally:
                # Do not retain the input in response/error objects or logs.
                # This is reference cleanup, not a secure-memory-erase claim.
                body.pop("api_key", None)
            self._success(result)
        elif self.route == "/api/transcripts/semantic-review/disable":
            module = self.server.semantic_review_module(principal)
            self._body(set())
            self._success(module.disable(self.server.installation_dir, self.server.store, principal))
        elif self.route == "/api/logout":
            self._body(set())
            with self.server.session_lock:
                self.server.sessions.pop(key, None)
            self._success({"logged_out": True}, headers={"Set-Cookie": self._cookie("", clear=True)})
        elif self.route == "/api/consent":
            body = self._body({"policy_hash", "accepted"})
            if type(body["accepted"]) is not bool or not isinstance(body["policy_hash"], str):
                raise AuditHTTPError("invalid_request")
            self._success(self.server.store.consent(principal, body["policy_hash"], accepted=body["accepted"]))
        elif self.route == "/api/operations":
            coordinator = self.server.operation_coordinator(principal)
            body = self._body({"action", "request_id"})
            self._success(coordinator.submit(principal, body["action"], body["request_id"]), status=202)
        elif self.route == "/api/backups/import":
            # Session, Origin, CSRF and admin checks precede even the framing
            # prefix. The portal may return an existing receipt without
            # consuming ciphertext; close rather than parse the unread body.
            self.close_connection = True
            coordinator = self.server.backup_coordinator(principal)
            body, stream = self._backup_import_body()
            secret = body.pop("passphrase")
            try:
                result = coordinator.submit_import(principal, body["request_id"], stream,
                    size=body["size"], passphrase=secret, session_id=self._backup_session(key))
                self._success(result, status=202)
            finally:
                secret = None
                body.clear()
                stream = None
                self.close_connection = True
        elif self.route == "/api/backups/jobs":
            coordinator = self.server.backup_coordinator(principal)
            body = self._backup_body()
            secret = body.pop("passphrase")
            try:
                result = coordinator.submit(principal, body["action"], body["request_id"],
                    parameters=body["parameters"], passphrase=secret, session_id=self._backup_session(key))
                self._success(result, status=202)
            finally:
                # Drop references promptly; Python does not guarantee secure
                # zeroization of immutable strings. Secrets are never logged.
                secret = None
                body.clear()
        elif self.route.startswith("/api/backups/") and self.route.endswith("/download"):
            coordinator = self.server.backup_coordinator(principal)
            backup_id = self._backup_id(self.route[len("/api/backups/"):-len("/download")])
            self._body(set())
            self._send_backup(coordinator.open_download(principal, backup_id))
        elif self.route.startswith("/api/alerts/") and self.route.endswith("/ack"):
            alert_id = self.route[len("/api/alerts/"):-len("/ack")]
            if not re.fullmatch(r"[1-9][0-9]{0,18}", alert_id):
                raise AuditHTTPError("invalid_request")
            self._body(set())
            self._success(self.server.store.acknowledge_alert(principal, int(alert_id)))
        else:
            raise AuditHTTPError("not_found", 404)


def create_server(state_dir_or_store, *, host="127.0.0.1", port=DEFAULT_PORT, public_origin=None, installation_dir=None):
    """Construct a server for foreground use or controlled integration tests."""
    from provisioning.message_audit import AuditStore
    owns_store = not isinstance(state_dir_or_store, AuditStore)
    from provisioning import migration_cutover
    selected_state = path(installation_dir) if installation_dir is not None else (
        path(state_dir_or_store).parent if owns_store else state_dir_or_store.directory.parent)
    migration_cutover.assert_start_allowed(selected_state)
    store = AuditStore(state_dir_or_store) if owns_store else state_dir_or_store
    server = None
    try:
        server = AuditHTTPServer(store, host=host, port=port, public_origin=public_origin, owns_store=owns_store,
                                 installation_dir=installation_dir)
        server.start_maintenance()
        if installation_dir is not None:
            server.start_notifications(installation_dir)
            server.start_semantic_review()
            server.start_offsite_backup()
            server.start_operations()
            server.start_backup_portal()
        return server
    except BaseException:
        if server is not None:
            server.server_close()
        elif owns_store:
            store.close()
        raise


def serve(state_dir, *, host="127.0.0.1", port=DEFAULT_PORT, public_origin=None, installation_dir=None):
    """Run in the foreground; credentials are never printed by this function."""
    server = create_server(state_dir, host=host, port=port, public_origin=public_origin, installation_dir=installation_dir)
    print("Red Magic 消息记录服务：" + (server.public_origin or server.origin), flush=True)
    print("在页面导入自己的连接文件。客户须本人确认记录说明；服务不会自动发送模型请求。", flush=True)
    previous_sigterm = None
    def stop(signum, frame):
        raise KeyboardInterrupt
    if threading.current_thread() is threading.main_thread():
        previous_sigterm = signal.signal(signal.SIGTERM, stop)
    try:
        server.serve_forever(poll_interval=.25)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        if previous_sigterm is not None:
            signal.signal(signal.SIGTERM, previous_sigterm)
    return 0
