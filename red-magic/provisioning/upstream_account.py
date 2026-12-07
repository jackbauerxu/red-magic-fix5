"""Create one owned Anthropic API provider through Magpie's local admin API.

Contract reviewed at yetone/magpie a8fa771a63d1b337d52c5376544c4ea11236da76:
internal/gui/{web,providers}.go and internal/provider/{provider,keys,presets}.go.
No CLI arguments contain credentials, and providers.json is read, never edited.
"""
from __future__ import annotations

import contextlib
import fcntl
import hashlib
import hmac
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
import urllib.error
import urllib.request


SOURCE_COMMIT = "a8fa771a63d1b337d52c5376544c4ea11236da76"
ANTHROPIC_URL = "https://api.anthropic.com"
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,47}\Z")
PROVIDER_RE = re.compile(r"kit-anthropic-[a-f0-9]{24}\Z")
MODEL_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@+\-]{0,255}\Z")
MAX_BYTES = 16 * 1024 * 1024


class AccountProvisionError(Exception):
    """Only predetermined, user-safe text belongs in this exception."""


class MissingCredential(AccountProvisionError):
    """A fresh or prepared record requires an API credential from the operator."""


def _json(raw):
    def unique(pairs):
        out = {}
        for key, value in pairs:
            if key in out:
                raise ValueError("duplicate")
            out[key] = value
        return out
    try:
        return json.loads(raw, object_pairs_hook=unique,
                          parse_constant=lambda _v: (_ for _ in ()).throw(ValueError("constant")))
    except (ValueError, TypeError, UnicodeError):
        raise AccountProvisionError("Magpie 配置或接口返回不是受支持的 JSON。") from None


def _path(path):
    p = Path(path).absolute()
    if ".." in p.parts:
        raise AccountProvisionError("账户状态路径不能包含 ..。")
    for item in (p, *p.parents):
        try:
            info = item.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & 0x400:
            raise AccountProvisionError("账户状态路径不能经过链接。")
    return p


def _read(path, *, missing=False, allow_group_read=False):
    p = _path(path)
    try:
        info = p.lstat()
    except FileNotFoundError:
        if missing:
            return None
        raise AccountProvisionError("必需的私有账户状态文件缺失。") from None
    # Gateway.put_secret deliberately uses 0440 root:65532 for the Magpie
    # container's group. Only that caller opts in; receipts/native files do not.
    forbidden = 0o037 if allow_group_read else 0o077
    if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES or info.st_mode & forbidden:
        raise AccountProvisionError("账户状态文件必须是权限 0600 的普通文件。")
    try:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
        with os.fdopen(fd, "rb") as stream:
            opened = os.fstat(stream.fileno())
            if (not stat.S_ISREG(opened.st_mode) or opened.st_mode & forbidden
                    or (opened.st_dev, opened.st_ino) != (info.st_dev, info.st_ino)):
                raise AccountProvisionError("账户状态文件在读取期间改变。")
            raw = stream.read(MAX_BYTES + 1)
    except OSError:
        raise AccountProvisionError("无法读取私有账户状态文件。") from None
    if len(raw) > MAX_BYTES:
        raise AccountProvisionError("账户状态文件过大。")
    return raw


def _private(path):
    p = _path(path)
    p.mkdir(parents=True, mode=0o700, exist_ok=True)
    info = p.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise AccountProvisionError("账户安装状态目录必须由当前用户持有，且权限为 0700。")
    return p


def _save(path, value):
    path = _path(path)
    if path.exists():
        _read(path)
    raw = (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n").encode()
    fd, name = tempfile.mkstemp(prefix=".account-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, path)
        dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        if os.path.exists(name):
            os.unlink(name)


@contextlib.contextmanager
def _lock(directory):
    root = _private(directory)
    path = _path(root / ".lock")
    if path.exists():
        info = path.stat()
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077:
            raise AccountProvisionError("账户安装锁文件类型或权限不正确。")
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise AccountProvisionError("账户安装锁文件不是普通文件。")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise AccountProvisionError("另一个账户录入任务正在执行。") from None
        yield root
    finally:
        os.close(fd)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class LocalAdmin:
    """Fixed loopback origin and fixed path allowlist; no proxy or redirects."""
    def __init__(self, gateway):
        port = gateway.c["admin_port"]
        if type(port) is not int or not 1 <= port <= 65535:
            raise AccountProvisionError("Magpie 管理端口无效。")
        self.origin = "http://127.0.0.1:" + str(port)
        raw = _read(gateway.root / "secrets" / "magpie_web_key", allow_group_read=True)
        try:
            key = raw.decode("ascii").strip()
        except UnicodeError:
            raise AccountProvisionError("Magpie 管理密钥无效。") from None
        if not re.fullmatch(r"[A-Za-z0-9._~\-]{16,256}", key):
            raise AccountProvisionError("Magpie 管理密钥无效。")
        # This kit always binds Magpie internally at :3430, even when the host
        # mapping uses another port. Magpie derives its cookie from that port.
        self.cookie = "magpie_web_3430=" + key
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())

    def request(self, method, path, body=None):
        if (method, path) not in {("GET", "/api/providers"), ("POST", "/api/provider/save")}:
            raise AccountProvisionError("不支持此管理 API 操作。")
        data = None if body is None else json.dumps(body, ensure_ascii=True).encode()
        headers = {"Accept": "application/json", "Accept-Encoding": "identity",
                   "Cookie": self.cookie, "Origin": self.origin,
                   "User-Agent": "claude-gateway-provisioner/1"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(self.origin + path, data=data, headers=headers, method=method)
        try:
            with self.opener.open(req, timeout=30) as response:
                if response.status != 200 or response.geturl() != self.origin + path:
                    raise AccountProvisionError("Magpie 管理 API 返回了非预期响应。")
                content_type = response.headers.get("Content-Type", "").split(";", 1)[0].strip()
                if content_type != "application/json":
                    raise AccountProvisionError("当前 Magpie 构建没有返回预期管理 API JSON。")
                raw = response.read(MAX_BYTES + 1)
        except urllib.error.HTTPError as error:
            error.close()
            raise AccountProvisionError("Magpie 本机管理 API 请求失败；没有重发写入或显示响应正文。") from None
        except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException):
            raise AccountProvisionError("Magpie 本机管理 API 请求失败；没有重发写入或显示响应正文。") from None
        if len(raw) > MAX_BYTES:
            raise AccountProvisionError("Magpie 管理 API 响应过大。")
        return _json(raw)


def _native(gateway):
    raw = _read(gateway.root / "state" / "magpie" / "magpie" / "providers.json", missing=True)
    if raw is None:
        return []
    doc = _json(raw)
    if not isinstance(doc, dict) or not isinstance(doc.get("providers"), list):
        raise AccountProvisionError("Magpie 原生 providers.json 形状不受支持；未写入配置。")
    seen = set()
    for item in doc["providers"]:
        if (not isinstance(item, dict) or not isinstance(item.get("id"), str) or item["id"] in seen
                or item.get("keys") is not None and not isinstance(item["keys"], list)):
            raise AccountProvisionError("Magpie 原生 provider 标识缺失或重复。")
        seen.add(item["id"])
    return doc["providers"]


def _public(response):
    if (not isinstance(response, dict) or response.get("fileError")
            or not isinstance(response.get("providers"), list)
            or not isinstance(response.get("presets"), list)):
        raise AccountProvisionError("当前 Magpie 管理接口不兼容或原生配置损坏。")
    if not any(isinstance(p, dict) and p.get("id") == "anthropic" for p in response["presets"]):
        raise AccountProvisionError("当前 Magpie 构建没有可核验的 Anthropic API preset。")
    seen = set()
    for p in response["providers"]:
        if not isinstance(p, dict) or not isinstance(p.get("id"), str) or p["id"] in seen:
            raise AccountProvisionError("Magpie 管理接口中的 provider 标识无效。")
        seen.add(p["id"])
    return response["providers"]


def _receipt(raw, username, key_digest=None):
    r = _json(raw)
    fields = {"schema", "username", "provider_id", "provider_name", "key_sha256", "status", "source_commit"}
    if (not isinstance(r, dict) or set(r) != fields or type(r.get("schema")) is not int or r["schema"] != 1
            or r.get("username") != username or not isinstance(r.get("provider_id"), str)
            or not PROVIDER_RE.fullmatch(r["provider_id"])
            or r.get("provider_name") != "GatewayKit " + username + " " + r["provider_id"][-8:]
            or r.get("status") not in {"prepared", "submitted", "complete"}
            or not isinstance(r.get("source_commit"), str) or not re.fullmatch(r"[a-f0-9]{40}", r["source_commit"])
            or not isinstance(r.get("key_sha256"), str) or not re.fullmatch(r"[a-f0-9]{64}", r["key_sha256"])):
        raise AccountProvisionError("账户安装记录无效；不自动重建或改绑。")
    if key_digest is not None and not hmac.compare_digest(r["key_sha256"], key_digest):
        raise AccountProvisionError("该用户已登记其他 API Key；本安装器不自动轮换或改绑上游。")
    return r


def _find(native, record):
    target = [p for p in native if p["id"] == record["provider_id"]]
    return target[0] if target else None


def _same_key(value, expected):
    try:
        return isinstance(value, str) and hmac.compare_digest(value.encode("utf-8"), expected.encode("utf-8"))
    except UnicodeError:
        return False


def _verify_native(provider, record, api_key):
    if (provider.get("id") != record["provider_id"] or provider.get("name") != record["provider_name"]
            or provider.get("preset") != "anthropic" or provider.get("anthropic") != ANTHROPIC_URL
            or not _same_key(provider.get("key"), api_key)):
        raise AccountProvisionError("原生上游与安装记录不一致；拒绝重绑或覆盖。")
    if (any(provider.get(field) for field in ("chat", "responses", "gemini", "decide", "keys", "fallback", "headers", "off", "account"))
            or provider.get("insecureTLS") or provider.get("passErrors") is not True):
        raise AccountProvisionError("专属上游出现额外账户、回退、停用或不兼容配置；拒绝继续发布用户。")


def _result(public, record, key_digest, status):
    found = [p for p in public if p["id"] == record["provider_id"]]
    if len(found) != 1:
        raise AccountProvisionError("Magpie 管理接口未读回预期的专属 provider。")
    p = found[0]
    key_id = key_digest[:10]  # provider.KeyID: first five SHA-256 bytes.
    keys = p.get("keyList")
    if (p.get("account") is not None or p.get("preset") != "anthropic"
            or p.get("anthropic") != ANTHROPIC_URL or not isinstance(keys, list) or len(keys) != 1
            or not isinstance(keys[0], dict) or keys[0].get("id") != key_id
            or keys[0].get("on") is not True or keys[0].get("active") is not True):
        raise AccountProvisionError("Magpie 未读回唯一、启用的 API Key 账户；拒绝发布用户。")
    models = p.get("models", [])
    if not isinstance(models, list):
        raise AccountProvisionError("Magpie 模型列表形状不受支持。")
    model_ids = []
    for item in models:
        if (isinstance(item, dict) and item.get("on") is True and isinstance(item.get("id"), str)
                and MODEL_RE.fullmatch(item["id"])):
            model_ids.append(record["provider_id"] + "/" + item["id"])
    return {"status": status, "provider_id": record["provider_id"],
            "account": record["provider_id"] + "/" + key_id,
            "models": record["provider_id"] + "/*", "model_ids": sorted(set(model_ids)),
            "source_commit": record["source_commit"]}


def ensure_anthropic(gateway, username, api_key=None, *, client=None):
    """Create once, or verify the exact previously recorded provider.

    The caller holds the normal gateway controller lock and must enable strict
    multiuser mode before publishing any users. No model inference is requested.
    A submitted request without provable readback is never automatically resent.
    """
    if not isinstance(username, str) or not NAME_RE.fullmatch(username):
        raise AccountProvisionError("用户名称格式无效。")
    if api_key is not None and (not isinstance(api_key, str) or not re.fullmatch(r"sk-ant-api[A-Za-z0-9_\-]{20,230}", api_key)):
        raise AccountProvisionError("需要 Anthropic Console 的 API Key；不接受订阅 OAuth Token。")
    gateway.require_initialized()
    digest = hashlib.sha256(api_key.encode()).hexdigest() if api_key is not None else None
    directory = gateway.root / "secrets" / "upstream-provisioning"
    with _lock(directory) as root:
        path = root / (username + ".json")
        raw = _read(path, missing=True)
        record = _receipt(raw, username, digest) if raw is not None else None
        native = _native(gateway)
        if api_key is None:
            if record is None:
                raise MissingCredential("新上游需要输入 Anthropic Console API Key。")
            existing = _find(native, record)
            if existing is None:
                if record["status"] == "prepared":
                    raise MissingCredential("尚未提交的上游需要输入原 Anthropic API Key。")
                raise AccountProvisionError("此前上游写入结果不明或上游已被删除；请核验原记录，安装器不会自动重发或重新绑定。")
            saved_key = existing.get("key")
            if not isinstance(saved_key, str) or not re.fullmatch(r"sk-ant-api[A-Za-z0-9_\-]{20,230}", saved_key):
                raise AccountProvisionError("原生上游的 API Key 形状不正确；不自动修改。")
            digest = hashlib.sha256(saved_key.encode()).hexdigest()
            if not hmac.compare_digest(record["key_sha256"], digest):
                raise AccountProvisionError("原生上游的 Key 与安装记录不一致；不自动重绑。")
            api_key = saved_key
        client = LocalAdmin(gateway) if client is None else client
        public = _public(client.request("GET", "/api/providers"))
        if record is None:
            for item in native:
                values = [item.get("key")] + [k.get("key") for k in (item.get("keys") or []) if isinstance(k, dict)]
                if any(_same_key(v, api_key) for v in values):
                    raise AccountProvisionError("该 API Key 已存在于其他上游；不自动接管已有账户。")
            provider_id = "kit-anthropic-" + secrets.token_hex(12)
            if any(p["id"] == provider_id for p in [*native, *public]):
                raise AccountProvisionError("生成的上游标识已存在；未执行写入。")
            record = {"schema": 1, "username": username, "provider_id": provider_id,
                      "provider_name": "GatewayKit " + username + " " + provider_id[-8:],
                      "key_sha256": digest, "status": "prepared", "source_commit": SOURCE_COMMIT}
            _save(path, record)
        target = _find(native, record)
        if target is not None:
            # Only an attempted write may own an existing provider. A prepared
            # receipt alone must not absorb a concurrent administrator's entry.
            if record["status"] == "prepared":
                raise AccountProvisionError("尚未提交的专属上游标识已被占用；未接管已有配置。")
            _verify_native(target, record, api_key)
            result = _result(public, record, digest, "verified")
            record["status"] = "complete"
            _save(path, record)
            return result
        if record["status"] != "prepared":
            raise AccountProvisionError("此前上游写入结果不明或上游已被删除；请核验原记录，安装器不会自动重发或重新绑定。")
        if any(p["id"] == record["provider_id"] for p in public):
            raise AccountProvisionError("管理 API 与原生 provider 状态不一致；未写入。")
        body = {"new": True, "preset": "anthropic", "id": record["provider_id"],
                "name": record["provider_name"], "key": api_key, "passErrors": True,
                "billing": "payg", "insecureTLS": False}
        record["status"] = "submitted"
        _save(path, record)
        failed = False
        try:
            public = _public(client.request("POST", "/api/provider/save", body))
        except (AccountProvisionError, OSError, ValueError):
            failed = True
        # Readback even when the HTTP result is ambiguous. A saved provider can
        # have committed before a later model-list fetch or the transport failed.
        target = _find(_native(gateway), record)
        if target is None:
            raise AccountProvisionError("上游未完成可核验的录入；保留提交记录，未自动重发或发布用户。")
        _verify_native(target, record, api_key)
        if failed:
            public = _public(client.request("GET", "/api/providers"))
        result = _result(public, record, digest, "created")
        record["status"] = "complete"
        _save(path, record)
        return result
