"""Create-only Cloudflare Tunnel provisioning for the one-click installer.

Only the new deployment's randomly named tunnel and comment-marked DNS record
are managed. API tokens are never persisted. Callers own the returned connector
token and must pass it through a private file/stdin, never a command argument.
"""
from __future__ import annotations

import contextlib
from dataclasses import dataclass, field
import datetime as dt
import fcntl
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import stat
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid

API_ORIGIN = "https://api.cloudflare.com/client/v4"
MAX_RESPONSE = 2 * 1024 * 1024
HEX_ID = re.compile(r"[a-f0-9]{32}\Z")
DOMAIN = re.compile(r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}\Z")
STAGES = {"new", "pending", "created"}


class CloudflareError(Exception):
    """A credential-free operational error."""


class CloudflareAPIError(CloudflareError):
    def __init__(self, status=None, codes=(), *, uncertain=False):
        self.status = status
        self.codes = tuple(code for code in codes if type(code) is int and 0 <= code <= 10_000_000)
        self.uncertain = uncertain
        details = f"HTTP {status}" if type(status) is int else "网络或响应格式异常"
        if self.codes:
            details += "，错误码 " + ",".join(str(code) for code in self.codes[:8])
        super().__init__(f"Cloudflare API 请求失败（{details}）；未显示响应正文或凭证。")


@dataclass(frozen=True)
class Provisioned:
    hostname: str
    account_id: str
    zone_id: str
    tunnel_id: str
    dns_record_id: str
    receipt_path: str
    token: str = field(repr=False)

    def public(self):
        return {"hostname": self.hostname, "account_id": self.account_id,
                "zone_id": self.zone_id, "tunnel_id": self.tunnel_id,
                "dns_record_id": self.dns_record_id, "receipt_path": self.receipt_path,
                "origin": "http://edge:8080", "configured": True}


def _unique(pairs):
    out = {}
    for key, value in pairs:
        if key in out:
            raise ValueError("duplicate JSON key")
        out[key] = value
    return out


def _json(raw):
    def reject(_):
        raise ValueError("non-finite JSON")
    return json.loads(raw, object_pairs_hook=_unique, parse_constant=reject)


def _secret(value):
    if (not isinstance(value, str) or not 8 <= len(value) <= 16384
            or any(ord(c) <= 32 or ord(c) >= 127 for c in value)):
        raise CloudflareError("Cloudflare 凭证格式无效；需要不含空白的私有 Token。")
    return value


def _id(value):
    if not isinstance(value, str) or not HEX_ID.fullmatch(value):
        raise CloudflareError("Cloudflare 账户、Zone 或 DNS ID 格式无效。")
    return value


def _tunnel_id(value):
    try:
        if not isinstance(value, str) or str(uuid.UUID(value)) != value:
            raise ValueError()
    except (ValueError, TypeError, AttributeError):
        raise CloudflareError("Cloudflare Tunnel ID 格式无效。") from None
    return value


def normalize_hostname(value):
    if not isinstance(value, str) or value != value.strip() or value.endswith("."):
        raise CloudflareError("请填写不含协议、路径或空格的子域名。")
    try:
        name = value.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise CloudflareError("子域名格式无效。") from None
    if not DOMAIN.fullmatch(name) or len(name.split(".")) > 10:
        raise CloudflareError("需要有效的公开子域名，最多 10 层标签。")
    return name


def _path(value):
    path = Path(value).expanduser()
    if not path.is_absolute() or ".." in path.parts:
        raise CloudflareError("Cloudflare 收据与部署目录必须使用不含 .. 的绝对路径。")
    for item in (path, *path.parents):
        try:
            info = item.lstat()
        except FileNotFoundError:
            continue
        if stat.S_ISLNK(info.st_mode):
            raise CloudflareError("拒绝通过符号链接访问 Cloudflare 安装状态。")
    return path


def _private_directory(path):
    path = _path(path)
    path.mkdir(parents=True, mode=0o700, exist_ok=True)
    info = path.stat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
            or stat.S_IMODE(info.st_mode) & 0o077):
        raise CloudflareError("Cloudflare 收据目录必须属于当前用户并为 0700。")


def _read(path):
    path = _path(path)
    try:
        before = path.lstat()
    except FileNotFoundError:
        return None
    if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
            or stat.S_IMODE(before.st_mode) & 0o077 or before.st_nlink != 1):
        raise CloudflareError("Cloudflare 收据必须为当前用户的 0600 普通文件。")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        after = os.fstat(handle.fileno())
        if (not stat.S_ISREG(after.st_mode) or after.st_uid != os.geteuid()
                or after.st_nlink != 1 or stat.S_IMODE(after.st_mode) & 0o077
                or (after.st_dev, after.st_ino) != (before.st_dev, before.st_ino)):
            raise CloudflareError("Cloudflare 收据读取期间发生变化。")
        raw = handle.read(65537)
    if len(raw) > 65536:
        raise CloudflareError("Cloudflare 安装收据过大。")
    return raw


def _atomic(path, raw, expected):
    if _read(path) != expected:
        raise CloudflareError("Cloudflare 收据被其他操作更改，已停止。")
    fd, name = tempfile.mkstemp(prefix=".cloudflare-write-", dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        if _read(path) != expected:
            raise CloudflareError("Cloudflare 收据被其他操作更改，已停止。")
        os.replace(name, path)
        fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    finally:
        if os.path.exists(name):
            os.unlink(name)


@contextlib.contextmanager
def _lock(path):
    _private_directory(path.parent)
    lock = _path(path.with_name(path.name + ".lock"))
    if lock.exists():
        _read(lock)
    fd = os.open(lock, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) & 0o077):
            raise CloudflareError("Cloudflare 锁文件权限无效。")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise CloudflareError("另一个 Cloudflare 安装操作正在进行。") from None
        yield
    finally:
        os.close(fd)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class CloudflareClient:
    """Fixed-origin HTTPS API client. Only GET requests may retry."""
    def __init__(self, api_token, *, opener=None, sleeper=time.sleep):
        self._token = _secret(api_token)
        self._opener = opener or urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
        self._sleep = sleeper

    def __repr__(self):
        return "<CloudflareClient credentials=private>"

    def call(self, method, path, *, query=None, body=None):
        if method not in {"GET", "POST", "PUT"} or not re.fullmatch(r"/[a-zA-Z0-9_/-]+", path):
            raise CloudflareError("不允许的 Cloudflare API 操作。")
        url = API_ORIGIN + path
        if query:
            url += "?" + urllib.parse.urlencode(query)
        data = None if body is None else json.dumps(body, separators=(",", ":"), allow_nan=False).encode()
        request = urllib.request.Request(url, data=data, method=method, headers={
            "Authorization": "Bearer " + self._token, "Accept": "application/json",
            "Content-Type": "application/json", "User-Agent": "claude-gateway-kit-oneclick/1"})
        attempts = 3 if method == "GET" else 1
        for attempt in range(attempts):
            status = None
            raw = b""
            try:
                with self._opener.open(request, timeout=30) as response:
                    status = response.status
                    raw = response.read(MAX_RESPONSE + 1)
                if len(raw) > MAX_RESPONSE or not 200 <= status < 300:
                    raise CloudflareAPIError(status, uncertain=method != "GET")
                envelope = _json(raw)
                if not isinstance(envelope, dict) or envelope.get("success") is not True or "result" not in envelope:
                    codes = [e.get("code") for e in envelope.get("errors", []) if isinstance(e, dict)] if isinstance(envelope, dict) else []
                    raise CloudflareAPIError(status, codes, uncertain=method != "GET")
                return envelope
            except urllib.error.HTTPError as exc:
                status = exc.code
                try:
                    raw = exc.read(MAX_RESPONSE + 1)
                except (OSError, http.client.HTTPException):
                    raw = b""
                finally:
                    exc.close()
                try:
                    obj = _json(raw) if len(raw) <= MAX_RESPONSE else {}
                    codes = [e.get("code") for e in obj.get("errors", []) if isinstance(e, dict)] if isinstance(obj, dict) else []
                except (ValueError, UnicodeError, TypeError):
                    codes = []
                error = CloudflareAPIError(status, codes, uncertain=method != "GET" and status not in {400, 401, 403, 404, 422})
            except (OSError, urllib.error.URLError, http.client.HTTPException, ValueError, UnicodeError, TypeError):
                error = CloudflareAPIError(status, uncertain=method != "GET")
            except CloudflareAPIError as exc:
                error = exc
            retryable = error.status is None or error.status == 429 or (type(error.status) is int and 500 <= error.status < 600)
            if method != "GET" or not retryable or attempt == attempts - 1:
                raise error from None
            self._sleep(attempt + 1)
        raise AssertionError("unreachable")


def _result(client, method, path, *, query=None, body=None):
    envelope = client.call(method, path, query=query, body=body)
    if not isinstance(envelope, dict) or envelope.get("success") is not True or "result" not in envelope:
        raise CloudflareError("Cloudflare 返回了不完整的 API 结果。")
    return envelope["result"]


def _pages(client, path, query=None):
    rows, seen = [], set()
    for page in range(1, 21):
        params = {**(query or {}), "page": page, "per_page": 50}
        env = client.call("GET", path, query=params)
        result = env.get("result") if isinstance(env, dict) and env.get("success") is True else None
        if not isinstance(result, list):
            raise CloudflareError("Cloudflare 分页结果格式无效。")
        info = env.get("result_info", {})
        if not isinstance(info, dict) or ("page" in info and (type(info["page"]) is not int or info["page"] != page)):
            raise CloudflareError("Cloudflare 分页状态无效。")
        for item in result:
            if not isinstance(item, dict) or not isinstance(item.get("id"), str) or item["id"] in seen:
                raise CloudflareError("Cloudflare 分页包含无效或重复资源。")
            seen.add(item["id"])
            rows.append(item)
        if len(result) < 50:
            return rows
    raise CloudflareError("Cloudflare 资源列表超过本安装器限制；请缩小 Token 范围或明确 Zone ID。")


def _zone(client, hostname, zone_id=None, account_id=None):
    if account_id is not None:
        _id(account_id)
    if zone_id is not None:
        zone = _result(client, "GET", "/zones/" + _id(zone_id))
    else:
        labels = hostname.split(".")
        zone = None
        for i in range(len(labels) - 1):
            candidate = ".".join(labels[i:])
            query = {"name": candidate}
            if account_id:
                query["account.id"] = account_id
            rows = _pages(client, "/zones", query)
            rows = [row for row in rows if str(row.get("name", "")).lower() == candidate]
            if len(rows) > 1:
                raise CloudflareError("同名 Zone 不唯一；请明确账户与 Zone ID。")
            if rows:
                zone = rows[0]
                break
        if zone is None:
            raise CloudflareError("Token 范围内未找到此子域名的 Cloudflare Zone；请检查 Zone Read 权限。")
    if not isinstance(zone, dict) or not isinstance(zone.get("account"), dict):
        raise CloudflareError("Cloudflare Zone 响应无效。")
    zid, aid = _id(zone.get("id")), _id(zone["account"].get("id"))
    name = normalize_hostname(zone.get("name"))
    if (zone.get("status") != "active" or zone.get("type", "full") != "full"
            or hostname == name or not hostname.endswith("." + name)):
        raise CloudflareError("需要 active 的完整 Cloudflare Zone 下尚未使用的子域名，不使用 Zone 根域名。")
    if zone_id is not None and zid != zone_id or account_id is not None and aid != account_id:
        raise CloudflareError("Cloudflare Zone 与指定账户不一致。")
    return {"zone_id": zid, "account_id": aid, "zone_name": name}


def _records(client, zone_id, name):
    return [row for row in _pages(client, "/zones/" + zone_id + "/dns_records", {"name.exact": name})
            if str(row.get("name", "")).lower().rstrip(".") == name]


def _delegation(client, record):
    name = record["hostname"].split(".", 1)[1]
    while name != record["zone_name"]:
        if any(row.get("type") == "NS" for row in _records(client, record["zone_id"], name)):
            raise CloudflareError("目标子域名位于独立 NS 委派下；请使用实际权威 Zone。")
        if "." not in name:
            raise CloudflareError("Zone 后缀不一致。")
        name = name.split(".", 1)[1]


def _receipt(raw, root, hostname):
    try:
        obj = _json(raw)
        expected = {"schema", "deployment_root", "hostname", "zone_id", "account_id", "zone_name",
                    "deployment_id", "tunnel_name", "tunnel_id", "dns_record_id", "created_utc",
                    "tunnel_stage", "config_stage", "dns_stage"}
        if (not isinstance(obj, dict) or set(obj) != expected or type(obj["schema"]) is not int
                or obj["schema"] != 1 or obj["deployment_root"] != str(root) or obj["hostname"] != hostname
                or not HEX_ID.fullmatch(obj["deployment_id"])
                or obj["tunnel_name"] != "cgk-" + obj["deployment_id"]
                or obj["tunnel_stage"] not in STAGES or obj["dns_stage"] not in STAGES
                or obj["config_stage"] not in {"new", "pending", "applied"}):
            raise ValueError()
        _id(obj["account_id"]); _id(obj["zone_id"])
        if normalize_hostname(obj["zone_name"]) != obj["zone_name"] or not hostname.endswith("." + obj["zone_name"]):
            raise ValueError()
        stamp = dt.datetime.fromisoformat(obj["created_utc"])
        if stamp.tzinfo is None:
            raise ValueError()
        if (obj["tunnel_id"] is None) != (obj["tunnel_stage"] != "created"):
            raise ValueError()
        if obj["tunnel_id"] is not None:
            _tunnel_id(obj["tunnel_id"])
        if (obj["dns_record_id"] is None) != (obj["dns_stage"] != "created"):
            raise ValueError()
        if obj["dns_record_id"] is not None:
            _id(obj["dns_record_id"])
        if obj["config_stage"] != "new" and obj["tunnel_stage"] != "created":
            raise ValueError()
        if obj["dns_stage"] != "new" and obj["config_stage"] != "applied":
            raise ValueError()
        return obj
    except (ValueError, TypeError, KeyError, CloudflareError):
        raise CloudflareError("Cloudflare 收据损坏，或不属于当前域名／部署目录；未接管已有云资源。") from None


class _Receipt:
    def __init__(self, path, data, raw):
        self.path, self.data, self.raw = path, data, raw

    def save(self, **changes):
        updated = {**self.data, **changes}
        raw = (json.dumps(updated, ensure_ascii=False, indent=2, allow_nan=False) + "\n").encode()
        _atomic(self.path, raw, self.raw)
        self.data, self.raw = updated, raw


def _tunnel_matches(tunnel, data, *, recover=False):
    if (not isinstance(tunnel, dict) or tunnel.get("name") != data["tunnel_name"]
            or tunnel.get("config_src") != "cloudflare" or tunnel.get("deleted_at")
            or tunnel.get("account_tag", data["account_id"]) != data["account_id"]
            or tunnel.get("tun_type", "cfd_tunnel") != "cfd_tunnel"):
        raise CloudflareError("Tunnel 身份或管理方式不符合本安装收据。")
    tid = _tunnel_id(tunnel.get("id"))
    if data["tunnel_id"] is not None and tid != data["tunnel_id"]:
        raise CloudflareError("Tunnel ID 与本安装收据不一致。")
    if recover:
        try:
            created = dt.datetime.fromisoformat(tunnel["created_at"].replace("Z", "+00:00"))
            intent = dt.datetime.fromisoformat(data["created_utc"])
            if created.tzinfo is None or created < intent - dt.timedelta(minutes=5):
                raise ValueError()
        except (ValueError, TypeError, KeyError):
            raise CloudflareError("待恢复 Tunnel 的创建时间无法确认；未接管该资源。") from None
    return tid


def _tunnel_path(data):
    return "/accounts/" + data["account_id"] + "/cfd_tunnel"


def _ensure_tunnel(client, receipt):
    data = receipt.data
    path = _tunnel_path(data)
    if data["tunnel_stage"] == "created":
        _tunnel_matches(_result(client, "GET", path + "/" + data["tunnel_id"]), data)
        return
    matches = [row for row in _pages(client, path, {"name": data["tunnel_name"], "is_deleted": "false"})
               if row.get("name") == data["tunnel_name"]]
    if data["tunnel_stage"] == "pending":
        if len(matches) != 1:
            raise CloudflareError("上次 Tunnel 创建结果不明且尚未查回唯一资源；保留收据，请核对 Cloudflare 后重试，程序不会盲目重复创建。")
        tid = _tunnel_matches(matches[0], data, recover=True)
        receipt.save(tunnel_stage="created", tunnel_id=tid)
        return
    if matches:
        raise CloudflareError("预定 Tunnel 名称已存在；未接管已有 Tunnel。")
    if _records(client, data["zone_id"], data["hostname"]):
        raise CloudflareError("目标域名已有 DNS 记录；未替换或删除。")
    receipt.save(tunnel_stage="pending")
    try:
        tunnel = _result(client, "POST", path, body={"name": data["tunnel_name"], "config_src": "cloudflare"})
    except CloudflareAPIError as exc:
        if not exc.uncertain:
            receipt.save(tunnel_stage="new")
        raise
    tid = _tunnel_matches(tunnel, receipt.data)
    receipt.save(tunnel_stage="created", tunnel_id=tid)


def _desired(hostname):
    return {"ingress": [{"hostname": hostname, "service": "http://edge:8080"}, {"service": "http_status:404"}]}


def _canonical_config(result, data):
    if result is None:
        return {"ingress": []}
    if not isinstance(result, dict):
        raise CloudflareError("Tunnel 配置响应无效。")
    for field, expected in (("account_id", data["account_id"]), ("tunnel_id", data["tunnel_id"]), ("source", "cloudflare")):
        if result.get(field, expected) != expected:
            raise CloudflareError("Tunnel 配置身份不一致。")
    cfg = result.get("config") or {}
    if (not isinstance(cfg, dict) or set(cfg) - {"ingress", "originRequest", "warp-routing"}
            or cfg.get("originRequest") not in (None, {})
            or cfg.get("warp-routing") not in (None, {}, {"enabled": False})):
        raise CloudflareError("Tunnel 已有额外业务或网络配置；未覆盖。")
    ingress = cfg.get("ingress") or []
    if not isinstance(ingress, list):
        raise CloudflareError("Tunnel ingress 格式无效。")
    out = []
    for rule in ingress:
        if (not isinstance(rule, dict) or set(rule) - {"hostname", "service", "path", "originRequest"}
                or rule.get("originRequest") not in (None, {}) or rule.get("path") not in (None, "")):
            raise CloudflareError("Tunnel 已有额外 ingress 行为；未覆盖。")
        item = {"service": rule.get("service")}
        if rule.get("hostname") not in (None, ""):
            item["hostname"] = rule["hostname"]
        out.append(item)
    return {"ingress": out}


def _get_config(client, data):
    path = _tunnel_path(data) + "/" + data["tunnel_id"] + "/configurations"
    try:
        raw = _result(client, "GET", path)
    except CloudflareAPIError as exc:
        if exc.status != 404 or data["config_stage"] == "applied":
            raise
        raw = None
    return _canonical_config(raw, data)


def _ensure_config(client, receipt):
    data = receipt.data
    current, desired = _get_config(client, data), _desired(data["hostname"])
    if current == desired:
        if data["config_stage"] != "applied":
            receipt.save(config_stage="applied")
        return
    empty = current in ({"ingress": []}, {"ingress": [{"service": "http_status:404"}]})
    if data["config_stage"] == "applied" or not empty:
        raise CloudflareError("Tunnel ingress 已被其他操作更改；未覆盖已有路由。")
    receipt.save(config_stage="pending")
    path = _tunnel_path(data) + "/" + data["tunnel_id"] + "/configurations"
    _result(client, "PUT", path, body={"config": desired})
    if _get_config(client, receipt.data) != desired:
        raise CloudflareError("Tunnel ingress 读回不一致；保留待恢复状态。")
    receipt.save(config_stage="applied")


def _dns_matches(record, data):
    if (not isinstance(record, dict) or record.get("type") != "CNAME"
            or str(record.get("name", "")).lower().rstrip(".") != data["hostname"]
            or str(record.get("content", "")).lower().rstrip(".") != data["tunnel_id"] + ".cfargotunnel.com"
            or record.get("proxied") is not True
            or record.get("comment") != "claude-gateway-kit:" + data["deployment_id"]):
        raise CloudflareError("域名已被其他 DNS 记录占用或本安装记录被更改；未替换或删除。")
    rid = _id(record.get("id"))
    if data["dns_record_id"] is not None and rid != data["dns_record_id"]:
        raise CloudflareError("DNS 记录 ID 与收据不一致。")
    return rid


def _ensure_dns(client, receipt):
    data = receipt.data
    records = _records(client, data["zone_id"], data["hostname"])
    if data["dns_stage"] in {"pending", "created"}:
        if len(records) != 1:
            raise CloudflareError("既有或待恢复 DNS 记录无法唯一确认；保留收据，未重复创建。")
        rid = _dns_matches(records[0], data)
        if data["dns_stage"] == "pending":
            receipt.save(dns_stage="created", dns_record_id=rid)
        return
    if records:
        raise CloudflareError("目标域名已有 DNS 记录；未替换或删除。")
    receipt.save(dns_stage="pending")
    try:
        record = _result(client, "POST", "/zones/" + data["zone_id"] + "/dns_records", body={
            "type": "CNAME", "name": data["hostname"],
            "content": data["tunnel_id"] + ".cfargotunnel.com", "ttl": 1,
            "proxied": True, "comment": "claude-gateway-kit:" + data["deployment_id"]})
    except CloudflareAPIError as exc:
        if not exc.uncertain:
            receipt.save(dns_stage="new")
        raise
    rid = _dns_matches(record, receipt.data)
    receipt.save(dns_stage="created", dns_record_id=rid)


def provision(receipt_path, deployment_root, hostname, api_token, *, zone_id=None,
              account_id=None, client=None):
    """Provision/reconcile this deployment and return a private connector token.

    receipt_path MUST be outside deployment_root, because gateway.initialize
    requires an empty deployment root. It must survive an interrupted run.
    No resource is ever deleted. Unknown pre-existing resources are not adopted.
    """
    root, path = _path(deployment_root), _path(receipt_path)
    hostname = normalize_hostname(hostname)
    if path == root or root in path.parents:
        raise CloudflareError("Cloudflare 收据请放在部署目录之外，以便安全执行首次 init。")
    client = CloudflareClient(api_token) if client is None else client
    _secret(api_token)
    with _lock(path):
        raw = _read(path)
        data = _receipt(raw, root, hostname) if raw is not None else None
        if data:
            if (zone_id is not None and zone_id != data["zone_id"]
                    or account_id is not None and account_id != data["account_id"]):
                raise CloudflareError("本安装已固定账户和 Zone，不自动重新绑定。")
            zone_id, account_id = data["zone_id"], data["account_id"]
        zone = _zone(client, hostname, zone_id, account_id)
        if data is None:
            deployment_id = secrets.token_hex(16)
            data = {"schema": 1, "deployment_root": str(root), "hostname": hostname, **zone,
                    "deployment_id": deployment_id, "tunnel_name": "cgk-" + deployment_id,
                    "tunnel_id": None, "dns_record_id": None, "tunnel_stage": "new",
                    "config_stage": "new", "dns_stage": "new",
                    "created_utc": dt.datetime.now(dt.timezone.utc).isoformat()}
            _delegation(client, data)
            if _records(client, zone["zone_id"], hostname):
                raise CloudflareError("目标域名已有 DNS 记录；未创建 Tunnel，也未替换或删除记录。")
            receipt = _Receipt(path, data, None)
            receipt.save()
        else:
            if any(data[k] != zone[k] for k in zone):
                raise CloudflareError("收据中的 Cloudflare Zone 身份已改变。")
            receipt = _Receipt(path, data, raw)
            _delegation(client, data)
        _ensure_tunnel(client, receipt)
        _ensure_config(client, receipt)
        _ensure_dns(client, receipt)
        # Repeat readback before returning a connector token. This is API config
        # verification, not proof that DNS/TLS or the local origin is healthy.
        data = receipt.data
        _tunnel_matches(_result(client, "GET", _tunnel_path(data) + "/" + data["tunnel_id"]), data)
        if _get_config(client, data) != _desired(hostname):
            raise CloudflareError("Tunnel 配置最终读回失败。")
        records = _records(client, data["zone_id"], hostname)
        if len(records) != 1:
            raise CloudflareError("DNS 配置最终读回失败。")
        _dns_matches(records[0], data)
        token = _secret(_result(client, "GET", _tunnel_path(data) + "/" + data["tunnel_id"] + "/token"))
        return Provisioned(hostname, data["account_id"], data["zone_id"],
                           data["tunnel_id"], data["dns_record_id"], str(path), token)


def read_status(receipt_path, deployment_root, hostname):
    """Read the private receipt without networking or revealing credentials."""
    path, root = _path(receipt_path), _path(deployment_root)
    raw = _read(path)
    if raw is None:
        return {"status": "not_started"}
    record = _receipt(raw, root, normalize_hostname(hostname))
    return {key: record[key] for key in ("hostname", "zone_id", "account_id", "tunnel_name",
            "tunnel_id", "dns_record_id", "tunnel_stage", "config_stage", "dns_stage")}
