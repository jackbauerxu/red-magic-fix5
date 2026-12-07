"""Read-only beginner setup checks, executed only inside a ready Cage guest.

Call this before the *first* deployment. Do not use the DNS-availability check
to resume an installation which may already own its DNS record. Credentials
travel through stdin, never argv, environment, files, or returned diagnostics.
The fixed guest program does not install code or change cloud resources.

Official contracts used by this read-only checker:
https://developers.cloudflare.com/api/resources/user/subresources/tokens/methods/verify/
https://developers.cloudflare.com/api/resources/accounts/subresources/tokens/methods/verify/
https://developers.cloudflare.com/api/resources/zones/methods/list/
https://developers.cloudflare.com/api/resources/dns/subresources/records/methods/list/
https://platform.claude.com/docs/en/api/models/list
https://platform.claude.com/docs/en/manage-claude/authentication
Tunnel token parsing follows the a/s/t/e structure in Cloudflare's own
cloudflared/connection/connection.go; parsing cannot authenticate a token.
"""
from __future__ import annotations

import json
import re
import subprocess

from integrations import cage
from provisioning.cloudflare import CloudflareError, normalize_hostname
from provisioning.common import ActionRequired, SetupError


MARKER = "RED_MAGIC_SETUP_CHECKS_V1 "
MAX_REQUEST = 40 * 1024
MAX_REPLY = 64 * 1024
CHECKS = (("cloudflare", "token"), ("domain", "zone"), ("domain", "dns"),
          ("anthropic", "models"))
PROOF_FLAGS = ("write_permissions_verified", "inference_verified", "billing_verified")


class SetupCheckError(SetupError):
    """A safe local validation or protocol error; never includes raw output."""


# Only this bundled, fixed program is executed in the guest. API responses are
# parsed as data, and no downloaded Python or shell source is executed.
GUEST_SOURCE = r'''
import base64, binascii, http.client, json, re, signal, socket, ssl, sys
import urllib.error, urllib.parse, urllib.request, uuid

MARKER = "RED_MAGIC_SETUP_CHECKS_V1 "
MAX_REQUEST = 40 * 1024
MAX_RESPONSE = 1024 * 1024
CF = "https://api.cloudflare.com/client/v4"
ANTHROPIC = "https://api.anthropic.com"
CA_FILE = "/etc/ssl/certs/ca-certificates.crt"
HEX = re.compile(r"[a-f0-9]{32}\Z")
DOMAIN = re.compile(r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}\Z")
MODEL = re.compile(r"claude-[A-Za-z0-9][A-Za-z0-9._-]{0,119}\Z")
PROOF_FLAGS = ("write_permissions_verified", "inference_verified", "billing_verified")

class Failure(Exception):
    def __init__(self, code, status="error"):
        self.code, self.status = code, status

def parse(raw):
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError()
            result[key] = value
        return result
    try:
        value = json.loads(raw, object_pairs_hook=unique,
                           parse_constant=lambda _: (_ for _ in ()).throw(ValueError()))
    except (ValueError, TypeError, UnicodeError, RecursionError):
        raise Failure("invalid_response") from None
    if not isinstance(value, dict):
        raise Failure("invalid_response")
    return value

def secret(value):
    return (isinstance(value, str) and 8 <= len(value) <= 16384
            and all(32 < ord(c) < 127 for c in value))

def valid_request(value):
    if not isinstance(value, dict) or type(value.get("schema")) is not int or value["schema"] != 1:
        raise Failure("check_failed")
    mode = value.get("cloudflare")
    if not isinstance(mode, str):
        raise Failure("check_failed")
    credential = {"api": "cloudflare_api", "token": "tunnel_token"}.get(mode)
    required = {"schema", "domain", "cloudflare", "anthropic_api", credential}
    if credential is None or not required <= set(value) or set(value) - required - {"zone_id"}:
        raise Failure("check_failed")
    domain = value.get("domain")
    if not isinstance(domain, str) or not DOMAIN.fullmatch(domain) or len(domain.split(".")) > 10:
        raise Failure("check_failed")
    zone_id = value.get("zone_id")
    if zone_id is not None and (not isinstance(zone_id, str) or not HEX.fullmatch(zone_id)):
        raise Failure("check_failed")
    if not all(isinstance(value.get(k), str) and len(value[k]) <= 16384
               for k in (credential, "anthropic_api")):
        raise Failure("check_failed")
    return value

def step(field, check, code, status="passed", **metadata):
    return {"field": field, "check": check, "status": status, "code": code,
            "verification": "read_only" if status == "passed" else "incomplete", **metadata}

def failed(field, check, error):
    return step(field, check, error.code, error.status)

def skipped(field, check, code):
    return step(field, check, code, verification="incomplete")

def overall(checks):
    for status in ("error", "needs_input", "retryable"):
        if any(item["status"] == status for item in checks):
            return status
    return "ready"

def report(checks):
    return {"schema": 1, "status": overall(checks), "checks": checks,
            **{name: False for name in PROOF_FLAGS}}

def status_failure(status):
    if status == 401:
        return Failure("authentication_rejected", "needs_input")
    if status == 402:
        return Failure("billing_rejected", "needs_input")
    if status == 403:
        return Failure("permission_denied", "needs_input")
    if status == 429:
        return Failure("rate_limited", "retryable")
    if status in (408, 504):
        return Failure("network_timeout", "retryable")
    if 500 <= status <= 599:
        return Failure("service_unavailable", "retryable")
    if 300 <= status <= 399:
        return Failure("redirect_blocked")
    if status == 404:
        return Failure("endpoint_unavailable", "needs_input")
    return Failure("request_rejected", "needs_input")

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None

class Client:
    def __init__(self, request, opener=None):
        self._request = request
        if opener is None:
            try:
                context = ssl.create_default_context(cafile=CA_FILE)
                context.minimum_version = ssl.TLSVersion.TLSv1_2
            except (OSError, ssl.SSLError):
                raise Failure("tls_unavailable") from None
            opener = urllib.request.build_opener(
                urllib.request.ProxyHandler({}), NoRedirect(),
                urllib.request.HTTPSHandler(context=context))
        self._opener = opener

    def __repr__(self):
        return "<RedMagicReadOnlyChecks credentials=private>"

    def get(self, provider, path, query=None):
        if provider == "cloudflare":
            allowed = (path in ("/user/tokens/verify", "/zones")
                       or re.fullmatch(r"/accounts/[a-f0-9]{32}/tokens/verify", path)
                       or re.fullmatch(r"/zones/[a-f0-9]{32}(?:/dns_records)?", path))
            if not allowed:
                raise Failure("check_failed")
            url, credential = CF + path, self._request["cloudflare_api"]
            auth = {"Authorization": "Bearer " + credential}
        elif provider == "anthropic" and path == "/v1/models":
            url, credential = ANTHROPIC + path, self._request["anthropic_api"]
            auth = {"x-api-key": credential, "anthropic-version": "2023-06-01"}
        else:
            raise Failure("check_failed")
        if query:
            url += "?" + urllib.parse.urlencode(query)
        headers = {"Accept": "application/json", "Accept-Encoding": "identity",
                   "Content-Type": "application/json", "User-Agent": "Red-Magic-Setup/1", **auth}
        request = urllib.request.Request(url, method="GET", headers=headers)
        try:
            with self._opener.open(request, timeout=8) as response:
                if response.status != 200:
                    raise status_failure(response.status)
                if response.geturl() != url:
                    raise Failure("redirect_blocked")
                if (response.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
                        != "application/json"):
                    raise Failure("invalid_response")
                if response.headers.get("Content-Encoding", "identity").lower() != "identity":
                    raise Failure("invalid_response")
                raw = response.read(MAX_RESPONSE + 1)
            if len(raw) > MAX_RESPONSE:
                raise Failure("invalid_response")
            return parse(raw)
        except urllib.error.HTTPError as error:
            status = error.code
            error.close()  # Do not read or expose server error bodies.
            raise status_failure(status) from None
        except (ssl.SSLError, ssl.CertificateError):
            raise Failure("tls_error") from None
        except (TimeoutError, socket.timeout):
            raise Failure("network_timeout", "retryable") from None
        except urllib.error.URLError as error:
            if isinstance(error.reason, (ssl.SSLError, ssl.CertificateError)):
                raise Failure("tls_error") from None
            if isinstance(error.reason, (TimeoutError, socket.timeout)):
                raise Failure("network_timeout", "retryable") from None
            raise Failure("network_error", "retryable") from None
        except (OSError, http.client.HTTPException):
            raise Failure("network_error", "retryable") from None

def cf(client, path, query=None):
    envelope = client.get("cloudflare", path, query)
    if envelope.get("success") is not True or "result" not in envelope:
        raise Failure("api_rejected", "needs_input")
    return envelope

def verify(client, account_id=None):
    path = ("/accounts/" + account_id + "/tokens/verify") if account_id else "/user/tokens/verify"
    result = cf(client, path)["result"]
    if not isinstance(result, dict) or result.get("status") not in ("active", "disabled", "expired"):
        raise Failure("invalid_response")
    if result["status"] != "active":
        raise Failure("token_inactive", "needs_input")
    return step("cloudflare", "token", "token_active")

def pagination(info, count):
    if not isinstance(info, dict):
        raise Failure("invalid_response")
    for field in ("count", "page", "total_pages"):
        if field in info and (type(info[field]) is not int or info[field] < 0):
            raise Failure("invalid_response")
    if (info.get("count", count) != count or info.get("page", 1) != 1
            or count and info.get("total_pages", 1) == 0):
        raise Failure("invalid_response")
    return info.get("total_pages", 1) > 1

def zone(client, request):
    hostname, zid = request["domain"], request.get("zone_id")
    value = None
    if zid:
        value = cf(client, "/zones/" + zid)["result"]
    else:
        labels = hostname.split(".")
        for offset in range(len(labels) - 1):
            candidate = ".".join(labels[offset:])
            envelope = cf(client, "/zones", {"name": candidate, "per_page": 5, "page": 1})
            rows, info = envelope["result"], envelope.get("result_info", {})
            if (not isinstance(rows, list)
                    or any(not isinstance(row, dict) or not isinstance(row.get("name"), str)
                           or row["name"].lower() != candidate for row in rows)):
                raise Failure("invalid_response")
            more = pagination(info, len(rows))
            if len(rows) > 1 or more:
                raise Failure("zone_ambiguous", "needs_input")
            if rows:
                value = rows[0]
                break
        if value is None:
            raise Failure("zone_not_found", "needs_input")
    if (not isinstance(value, dict) or not isinstance(value.get("account"), dict)
            or not isinstance(value.get("id"), str) or not HEX.fullmatch(value["id"])
            or not isinstance(value["account"].get("id"), str) or not HEX.fullmatch(value["account"]["id"])
            or not isinstance(value.get("name"), str) or not DOMAIN.fullmatch(value["name"].lower())):
        raise Failure("invalid_response")
    name = value["name"].lower()
    if zid and value["id"] != zid or hostname == name or not hostname.endswith("." + name):
        raise Failure("zone_domain_mismatch", "needs_input")
    if value.get("status") != "active":
        raise Failure("zone_inactive", "needs_input")
    if value.get("type", "full") != "full":
        raise Failure("zone_unsupported", "needs_input")
    return {"zone_id": value["id"], "account_id": value["account"]["id"], "name": name}

def records(client, zid, hostname):
    envelope = cf(client, "/zones/" + zid + "/dns_records",
                  {"name.exact": hostname, "per_page": 100, "page": 1})
    rows, info = envelope["result"], envelope.get("result_info", {})
    if (not isinstance(rows, list)
            or any(not isinstance(row, dict) or not isinstance(row.get("name"), str)
                   or row["name"].lower().rstrip(".") != hostname
                   or not isinstance(row.get("type"), str)
                   or not re.fullmatch(r"[A-Z0-9]{1,16}", row["type"]) for row in rows)):
        raise Failure("invalid_response")
    more = pagination(info, len(rows))
    if not rows and more:
        raise Failure("invalid_response")
    return rows, more

def dns(client, hostname, found):
    rows, more = records(client, found["zone_id"], hostname)
    if rows or more:
        raise Failure("dns_occupied", "needs_input")
    ancestor = hostname.split(".", 1)[1]
    while ancestor != found["name"]:
        rows, more = records(client, found["zone_id"], ancestor)
        if more:
            raise Failure("invalid_response")
        if any(row["type"] == "NS" for row in rows):
            raise Failure("dns_delegated", "needs_input")
        ancestor = ancestor.split(".", 1)[1]
    return step("domain", "dns", "dns_available")

def tunnel_structure(token):
    if not secret(token):
        raise Failure("tunnel_token_format", "needs_input")
    try:
        value = parse(base64.b64decode(token, validate=True))
        if not {"a", "s", "t"} <= set(value) or set(value) - {"a", "s", "t", "e"}:
            raise ValueError()
        if not isinstance(value["a"], str) or not HEX.fullmatch(value["a"]):
            raise ValueError()
        if not isinstance(value["t"], str) or str(uuid.UUID(value["t"])) != value["t"]:
            raise ValueError()
        if not isinstance(value["s"], str) or not 16 <= len(base64.b64decode(value["s"], validate=True)) <= 1024:
            raise ValueError()
    except (ValueError, TypeError, binascii.Error, Failure):
        raise Failure("tunnel_token_format", "needs_input") from None
    if value.get("e", "") != "":
        raise Failure("tunnel_endpoint_unsupported", "needs_input")
    return skipped("cloudflare", "token", "structure_only")

def cloudflare_checks(client, request):
    if request["cloudflare"] == "token":
        try:
            token = tunnel_structure(request["tunnel_token"])
        except Failure as error:
            token = failed("cloudflare", "token", error)
        return [token, skipped("domain", "zone", "not_checked_token_mode"),
                skipped("domain", "dns", "not_checked_token_mode")]
    if not secret(request["cloudflare_api"]):
        return [step("cloudflare", "token", "token_format", "needs_input"),
                skipped("domain", "zone", "blocked_by_token"), skipped("domain", "dns", "blocked_by_token")]
    token = None
    verify_error = None
    try:
        token = verify(client)
    except Failure as error:
        verify_error = error
        if error.code not in {"authentication_rejected", "permission_denied", "endpoint_unavailable", "request_rejected", "api_rejected"}:
            return [failed("cloudflare", "token", error), skipped("domain", "zone", "blocked_by_token"),
                    skipped("domain", "dns", "blocked_by_token")]
    try:
        found = zone(client, request)
    except Failure as error:
        token = token or failed("cloudflare", "token", verify_error)
        return [token, failed("domain", "zone", error), skipped("domain", "dns", "blocked_by_zone")]
    if token is None:
        try:
            token = verify(client, found["account_id"])
        except Failure as error:
            if error.code in {"authentication_rejected", "permission_denied", "endpoint_unavailable", "request_rejected", "api_rejected"}:
                # Zone access authenticated, but token introspection is not available.
                token = skipped("cloudflare", "token", "api_access_verified")
            else:
                token = failed("cloudflare", "token", error)
    zone_step = step("domain", "zone", "zone_active", zone_id=found["zone_id"], account_id=found["account_id"])
    try:
        dns_step = dns(client, request["domain"], found)
    except Failure as error:
        dns_step = failed("domain", "dns", error)
    return [token, zone_step, dns_step]

def anthropic_check(client, request):
    key = request["anthropic_api"]
    if not re.fullmatch(r"sk-ant-api[A-Za-z0-9_-]{20,230}", key):
        return step("anthropic", "models", "key_format", "needs_input")
    try:
        result = client.get("anthropic", "/v1/models", {"limit": 100})
        rows = result.get("data")
        if not isinstance(rows, list) or len(rows) > 100 or type(result.get("has_more")) is not bool:
            raise Failure("invalid_response")
        ids = []
        for row in rows:
            if (not isinstance(row, dict) or row.get("type") != "model"
                    or not isinstance(row.get("id"), str) or not MODEL.fullmatch(row["id"])
                    or row["id"] in ids):
                raise Failure("invalid_response")
            ids.append(row["id"])
        if not ids:
            raise Failure("no_models", "needs_input")
        return step("anthropic", "models", "models_listed", model_ids=ids,
                    models_complete=not result["has_more"])
    except Failure as error:
        return failed("anthropic", "models", error)

def run_checks(request, client=None):
    request = valid_request(request)
    client = client or Client(request)
    checks = cloudflare_checks(client, request) + [anthropic_check(client, request)]
    result = report(checks)
    serialized = json.dumps(result, ensure_ascii=True, allow_nan=False)
    secrets = [request[k] for k in ("cloudflare_api", "tunnel_token", "anthropic_api") if request.get(k)]
    if any(value in serialized for value in secrets):
        raise Failure("invalid_response")
    return result

def main():
    try:
        raw = sys.stdin.buffer.read(MAX_REQUEST + 1)
        if len(raw) > MAX_REQUEST:
            raise Failure("check_failed")
        def timed_out(*_):
            raise Failure("network_timeout", "retryable")
        signal.signal(signal.SIGALRM, timed_out)
        signal.alarm(50)
        result = run_checks(parse(raw))
    except Failure as error:
        result = {"schema": 1, "status": "transport_error", "code": error.code}
    except Exception:
        result = {"schema": 1, "status": "transport_error", "code": "check_failed"}
    finally:
        signal.alarm(0)
    print(MARKER + json.dumps(result, ensure_ascii=True, separators=(",", ":"), allow_nan=False))

if __name__ == "__main__":
    main()
'''


MESSAGES = {
    "token_active": "Cloudflare Token 状态有效；本次只核查读取能力，写权限仍由部署步骤核验。",
    "api_access_verified": "Cloudflare 域名读取已获授权；无法独立查询 Token 状态，写权限尚未核验。",
    "structure_only": "Tunnel Token 结构正确；还未证明它有效，也未证明它已绑定这个域名。",
    "not_checked_token_mode": "现成 Tunnel Token 方式无法读取域名配置；请在 Cloudflare 核对域名与 Tunnel 绑定。",
    "blocked_by_token": "先修正 Cloudflare 凭据，再检查域名。",
    "blocked_by_zone": "先完成域名归属检查，再检查同名 DNS。",
    "zone_active": "域名属于此 Token 可读取的已启用 Cloudflare 域名区域。",
    "dns_available": "未发现同名 DNS 或上级独立委派，可以尝试创建；最终部署仍会再次检查。",
    "models_listed": "API Key 已通过模型目录读取认证；未发送推理请求，未验证余额或实际推理能力。",
    "token_format": "Cloudflare API Token 格式不正确；请只粘贴 Token 本身。",
    "tunnel_token_format": "Tunnel Token 结构不正确；请复制安装命令中的 Token 本身，不要复制整条命令。",
    "tunnel_endpoint_unsupported": "此 Tunnel Token 带有自定义连接端点；小白模式需要标准 Cloudflare Tunnel Token。",
    "key_format": "需要 Anthropic Console 生成的 sk-ant-api 开头 API Key。",
    "token_inactive": "Cloudflare Token 已停用或过期；请在官方控制台更换。",
    "authentication_rejected": "凭据认证被拒绝（401）；请核对是否复制完整、过期或已撤销。",
    "permission_denied": "当前凭据没有读取此资源的权限（403）；请核对账户、工作区和资源范围。",
    "billing_rejected": "服务返回付款配置错误（402）；请在官方控制台核对，安装器未读取或推断余额。",
    "rate_limited": "服务暂时拒绝更多请求（429）；请核对官方控制台限额，稍后手动重试。",
    "request_rejected": "服务未接受检查请求；请核对凭据及资源设置。Anthropic Key 请限定到具体工作区。",
    "api_rejected": "Cloudflare 未接受读取请求；请核对 Token、权限及其资源范围。",
    "zone_not_found": "Token 范围内找不到这个域名；请先接入 Cloudflare，并授权读取目标域名区域。",
    "zone_ambiguous": "同名域名区域不唯一；请在高级设置中指定正确的 Zone ID。",
    "zone_inactive": "域名尚未在 Cloudflare 启用；请完成名称服务器配置后重试。",
    "zone_unsupported": "当前安装需要完整托管在 Cloudflare 的域名区域。",
    "zone_domain_mismatch": "请使用所选域名区域下面的 API 子域名，例如 api.example.com，不能填写根域名。",
    "dns_occupied": "这个子域名已有 DNS 记录；请换一个未使用的子域名。安装器不会覆盖现有记录。",
    "dns_delegated": "上级子域名已独立委派；请使用实际负责它的 Cloudflare 域名区域或换一个子域名。",
    "no_models": "认证请求已收到模型目录，但没有列出模型；请检查官方控制台的账户与工作区设置。",
    "network_error": "客机无法连接官方检查接口；请检查 Cage 网络和所选代理节点后重试。",
    "network_timeout": "客机连接官方检查接口超时；请检查网络后重试。",
    "service_unavailable": "官方接口暂时不可用；请稍后重试。",
    "redirect_blocked": "官方接口返回重定向，已停止传递凭据；请检查网络环境。",
    "invalid_response": "官方接口或客机返回了无法验证的结果；原始内容未显示，请稍后重试。",
    "tls_error": "客机未能验证官方 HTTPS 证书；请检查客机时间、证书和网络环境。",
    "tls_unavailable": "客机缺少可信 HTTPS 证书环境；请修复 Cage 客机后继续。",
    "endpoint_unavailable": "官方检查端点或目标资源暂不可用（404）；请核对资源范围或稍后重试。",
    "check_failed": "配置检查未完成；原始输出已隐藏，请检查 Cage 客机状态后重试。",
}
PASSED_CODES = {"token_active", "api_access_verified", "structure_only", "not_checked_token_mode",
                "blocked_by_token", "blocked_by_zone", "zone_active", "dns_available", "models_listed"}
RETRYABLE_CODES = {"network_error", "network_timeout", "service_unavailable", "rate_limited"}
ERROR_CODES = {"redirect_blocked", "invalid_response", "tls_error", "tls_unavailable", "check_failed"}


def describe_check(check):
    """Render a local, fixed explanation, never a provider-supplied message."""
    code = check.get("code") if isinstance(check, dict) else None
    if not isinstance(code, str):
        return MESSAGES["check_failed"]
    return MESSAGES.get(code, MESSAGES["check_failed"])


def _request(request):
    if not isinstance(request, dict):
        raise SetupCheckError("配置检查需要完整的四步配置。")
    mode = request.get("cloudflare")
    if not isinstance(mode, str):
        raise SetupCheckError("请选择自动配置或现成 Tunnel Token 接入方式。")
    credential = {"api": "cloudflare_api", "token": "tunnel_token"}.get(mode)
    required = {"domain", "cloudflare", "anthropic_api", credential}
    if credential is None or not required <= set(request) or set(request) - required - {"zone_id"}:
        raise SetupCheckError("配置检查包含缺少、重复方式或不支持的字段。")
    try:
        domain = normalize_hostname(request["domain"])
    except CloudflareError:
        raise SetupCheckError("请填写有效的 API 子域名，例如 api.example.com，不要包含协议或路径。") from None
    zid = request.get("zone_id")
    if zid is not None and (not isinstance(zid, str) or not re.fullmatch(r"[a-f0-9]{32}", zid)):
        raise SetupCheckError("Zone ID 应是官方控制台给出的 32 位小写十六进制编号。")
    if any(not isinstance(request.get(k), str) or len(request[k]) > 16384
           for k in (credential, "anthropic_api")):
        raise SetupCheckError("凭据字段格式或长度不正确。")
    value = {"schema": 1, **request, "domain": domain}
    raw = json.dumps(value, ensure_ascii=True, separators=(",", ":"), allow_nan=False).encode()
    if len(raw) > MAX_REQUEST:
        raise SetupCheckError("配置检查输入超过长度限制。")
    return value, raw


def _reply(value, request):
    fields = {"schema", "status", "checks", *PROOF_FLAGS}
    if (not isinstance(value, dict) or set(value) != fields or type(value.get("schema")) is not int
            or value["schema"] != 1 or any(value.get(k) is not False for k in PROOF_FLAGS)
            or not isinstance(value.get("checks"), list) or len(value["checks"]) != 4):
        raise SetupCheckError(MESSAGES["invalid_response"])
    cleaned = []
    for item, expected in zip(value["checks"], CHECKS):
        if (not isinstance(item, dict) or (item.get("field"), item.get("check")) != expected
                or set(item) - {"field", "check", "status", "code", "verification", "zone_id", "account_id", "model_ids", "models_complete"}
                or not isinstance(item.get("verification"), str)
                or item["verification"] not in {"read_only", "incomplete"}
                or not isinstance(item.get("code"), str) or item["code"] not in MESSAGES):
            raise SetupCheckError(MESSAGES["invalid_response"])
        code = item["code"]
        expected_status = ("passed" if code in PASSED_CODES else "retryable" if code in RETRYABLE_CODES
                           else "error" if code in ERROR_CODES else "needs_input")
        if item.get("status") != expected_status:
            raise SetupCheckError(MESSAGES["invalid_response"])
        incomplete = {"api_access_verified", "structure_only", "not_checked_token_mode", "blocked_by_token", "blocked_by_zone"}
        expected_verification = "incomplete" if expected_status != "passed" or code in incomplete else "read_only"
        if item["verification"] != expected_verification:
            raise SetupCheckError(MESSAGES["invalid_response"])
        if code == "zone_active":
            if expected != ("domain", "zone") or any(not isinstance(item.get(k), str)
                    or not re.fullmatch(r"[a-f0-9]{32}", item[k]) for k in ("zone_id", "account_id")):
                raise SetupCheckError(MESSAGES["invalid_response"])
        elif {"zone_id", "account_id"} & set(item):
            raise SetupCheckError(MESSAGES["invalid_response"])
        if code == "models_listed":
            models = item.get("model_ids")
            if (expected != ("anthropic", "models") or not isinstance(models, list) or not 1 <= len(models) <= 100
                    or any(not isinstance(m, str) or not re.fullmatch(r"claude-[A-Za-z0-9][A-Za-z0-9._-]{0,119}", m) for m in models)
                    or len(set(models)) != len(models) or type(item.get("models_complete")) is not bool):
                raise SetupCheckError(MESSAGES["invalid_response"])
        elif {"model_ids", "models_complete"} & set(item):
            raise SetupCheckError(MESSAGES["invalid_response"])
        cleaned.append(dict(item))
    status = next((s for s in ("error", "needs_input", "retryable")
                   if any(c["status"] == s for c in cleaned)), "ready")
    if value["status"] != status:
        raise SetupCheckError(MESSAGES["invalid_response"])
    if status == "ready":
        codes = [item["code"] for item in cleaned]
        permitted = ({"token_active", "api_access_verified"}, {"zone_active"}, {"dns_available"}, {"models_listed"})
        if request["cloudflare"] == "token":
            permitted = ({"structure_only"}, {"not_checked_token_mode"}, {"not_checked_token_mode"}, {"models_listed"})
        if any(code not in allowed for code, allowed in zip(codes, permitted)):
            raise SetupCheckError(MESSAGES["invalid_response"])
    serialized = json.dumps(value, ensure_ascii=True, allow_nan=False)
    if any(request[k] and request[k] in serialized for k in ("cloudflare_api", "tunnel_token", "anthropic_api") if k in request):
        raise SetupCheckError(MESSAGES["invalid_response"])
    return {"schema": 1, "status": status, "checks": cleaned, **{k: False for k in PROOF_FLAGS}}


def check_credentials(binding, request):
    """Validate inputs over Cage's gated guest channel; never contact the host network.

    ``ready`` allows deployment to continue, but does not certify write
    permissions, billing or inference. In existing-Tunnel mode it only verifies
    that the token can be parsed, not that the tunnel or DNS is configured.
    """
    value, raw = _request(request)
    cage.probe(binding, ready=True)
    try:
        result = subprocess.run([binding["cage_bin"], "run", "python3", "-I", "-c", GUEST_SOURCE],
                                input=raw, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                env=cage._env(binding), timeout=60, check=False)
    except subprocess.TimeoutExpired:
        raise ActionRequired(MESSAGES["network_timeout"]) from None
    except (OSError, subprocess.SubprocessError):
        raise ActionRequired(MESSAGES["check_failed"]) from None
    if result.returncode:
        raise ActionRequired(MESSAGES["check_failed"])
    if not isinstance(result.stdout, bytes) or len(result.stdout) > MAX_REPLY:
        raise SetupCheckError(MESSAGES["invalid_response"])
    lines = [line[len(MARKER):] for line in result.stdout.splitlines() if line.startswith(MARKER.encode())]
    if len(lines) != 1:
        raise SetupCheckError(MESSAGES["invalid_response"])
    try:
        reply = cage._json(lines[0])
    except cage.CageError:
        raise SetupCheckError(MESSAGES["invalid_response"]) from None
    if reply.get("status") == "transport_error":
        raise ActionRequired(describe_check(reply))
    return _reply(reply, value)
