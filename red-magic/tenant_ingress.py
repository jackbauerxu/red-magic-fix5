"""Generate the authenticated, per-user Nginx ingress for Gateway Kit.

This module does not own account routing or token/cost accounting. Magpie's
native gateway-key account/model scopes enforce those policies. It owns the
earlier admission boundary: an exact credential allowlist, concurrent HTTP
requests (including an entire SSE response), and a leaky-bucket request rate.

The returned configuration contains credentials. Store it with restricted
permissions; never print it, put it in logs, or publish it as an example.
Only the Python standard library is needed.
"""
from __future__ import annotations

import hashlib
import math
import re
import subprocess
import sys


USER_RE = re.compile(r"[a-z][a-z0-9_-]{0,31}\Z")
TOKEN_RE = re.compile(r"cg_[A-Za-z0-9_-]{32,192}\Z")
STATUSES = frozenset({"active", "disabled", "pending", "revoked"})
MAX_USERS = 100

# Nginx releases before 1.23.0 expose only the FIRST of several identical
# request-header lines in $http_<name>; 1.23.0 started joining them with ", ".
# The exact-credential map below detects a duplicated x-api-key only because the
# joined value no longer matches. On an older Nginx (Debian 12 ships 1.22.1) a
# valid first key followed by any second x-api-key line would silently be
# accepted, so such an Nginx must never receive this configuration.
MIN_NGINX_VERSION = (1, 23, 0)
_NGINX_BANNER_RE = re.compile(r"(?:nginx version: )?nginx/(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})(?: \([^\r\n()]{1,80}\))?")
_NGINX_BARE_RE = re.compile(r"(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})")


class NginxVersionError(ValueError):
    """The Nginx version is unknown, unparseable or older than MIN_NGINX_VERSION."""


def _minimum_text():
    return ".".join(str(part) for part in MIN_NGINX_VERSION)


def parse_nginx_version(text) -> tuple:
    """Parse ``nginx -v`` output (or ``nginx/X.Y.Z`` / ``X.Y.Z``); fail closed.

    Anything else, including empty, multi-line, non-text or ambiguous input,
    raises NginxVersionError. An unknown version is never treated as supported.
    """
    if isinstance(text, bytes):
        try:
            text = text.decode("ascii")
        except UnicodeDecodeError:
            raise NginxVersionError("无法识别 Nginx 版本（输出含非 ASCII 内容）；拒绝生成配置。 Cannot parse the nginx version; refusing.") from None
    if not isinstance(text, str):
        raise NginxVersionError("Nginx 版本未知；拒绝生成配置。 The nginx version is unknown; refusing.")
    value = text.strip()
    match = _NGINX_BANNER_RE.fullmatch(value) or _NGINX_BARE_RE.fullmatch(value)
    if not match:
        raise NginxVersionError("无法识别 Nginx 版本；拒绝生成配置。 Cannot parse the nginx version; refusing.")
    return tuple(int(part) for part in match.groups())


def require_supported_nginx(text) -> tuple:
    """Return the parsed version or raise NginxVersionError when it is below 1.23.0."""
    version = parse_nginx_version(text)
    if version < MIN_NGINX_VERSION:
        found = ".".join(str(part) for part in version)
        raise NginxVersionError(
            f"Nginx {found} 低于 {_minimum_text()}：它只把重复的 x-api-key 请求头中的第一条交给配置，"
            "重复头无法被拒绝。拒绝生成或使用该入口配置；请改用 Nginx "
            f"{_minimum_text()} 或更高版本。 nginx {found} is older than {_minimum_text()} and cannot detect a "
            "duplicated x-api-key header; refusing to generate or use this ingress configuration.")
    return version


def detect_nginx_version(binary, *, timeout=10, runner=subprocess.run) -> tuple:
    """Run ``<binary> -v`` (read-only) and return its supported version; fail closed."""
    try:
        done = runner([str(binary), "-v"], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                      stderr=subprocess.STDOUT, timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        raise NginxVersionError("无法运行 nginx -v；Nginx 版本未知，拒绝。 Cannot run nginx -v; version unknown, refusing.") from None
    if done.returncode != 0:
        raise NginxVersionError("nginx -v 返回失败；Nginx 版本未知，拒绝。 nginx -v failed; version unknown, refusing.")
    return require_supported_nginx(done.stdout)


def _checked(users):
    if not isinstance(users, (list, tuple)) or len(users) > MAX_USERS:
        raise ValueError("Ingress requires a list of at most 100 user records.")
    checked, names, tokens = [], set(), set()
    for user in users:
        if not isinstance(user, dict):
            raise ValueError("Each ingress user must be an object.")
        name, token = user.get("name"), user.get("token")
        if not isinstance(name, str) or not USER_RE.fullmatch(name):
            raise ValueError("Invalid ingress user name.")
        if name in names:
            raise ValueError("Duplicate ingress user name.")
        names.add(name)
        status = user.get("status", "active")
        if not isinstance(status, str) or status not in STATUSES:
            raise ValueError("Invalid ingress user status.")
        # Disabled/pending/revoked users keep their stable zone declarations.
        # Their stored credential may have been erased by a revocation.
        if token is not None and token != "":
            if not isinstance(token, str) or not TOKEN_RE.fullmatch(token):
                raise ValueError("Invalid ingress credential format.")
            if token in tokens:
                raise ValueError("A credential cannot belong to two users.")
            tokens.add(token)
        elif status == "active":
            raise ValueError("An active ingress user requires a credential.")
        concurrency, rpm = user.get("max_concurrency"), user.get("rpm")
        if type(concurrency) is not int or not 1 <= concurrency <= 100:
            raise ValueError("max_concurrency must be an integer from 1 to 100.")
        if type(rpm) is not int or not 1 <= rpm <= 60_000:
            raise ValueError("rpm must be an integer from 1 to 60000.")
        checked.append({"name": name, "token": token, "status": status,
                        "max_concurrency": concurrency, "rpm": rpm})
    return sorted(checked, key=lambda user: user["name"])


def _zone_suffix(name):
    # Do not merely replace '-' with '_': those are different valid usernames.
    # The identity, and hence its shared-memory counters, survive key rotation,
    # changes to a concurrency cap, and disabling/re-enabling the same user.
    return hashlib.sha256(name.encode("ascii")).hexdigest()


def rate_burst(rpm):
    """At most this many excess requests may start without a delay.

    Nginx's rate is a leaky bucket, not a count in a rolling 60-second window.
    The initial request and this burst can be admitted immediately, subject to
    the independent concurrency cap. At 60 rpm the burst is one request.
    """
    if type(rpm) is not int or not 1 <= rpm <= 60_000:
        raise ValueError("rpm must be an integer from 1 to 60000.")
    return max(1, min(10, math.ceil(rpm / 60)))


def render(users: list[dict], *, nginx_version=None) -> str:
    """Return a complete Nginx configuration; accepts all retained users.

    Each record supplies name, token, status, max_concurrency, and rpm.
    Only status=active credentials can pass authentication. Other statuses
    retain their concurrency zones, so old in-flight requests remain counted
    over graceful reloads. Never delete or reuse an existing user's name.

    Clients supply either Authorization: Bearer KEY or x-api-key: KEY, not
    both. Duplicate/comma-joined headers and non-exact credentials fail closed.
    Credential matching is case sensitive, unlike ordinary Nginx map strings.
    ``nginx_version`` (``nginx -v`` text or ``X.Y.Z``) is mandatory and must be
    at least 1.23.0: older releases cannot see a duplicated x-api-key header,
    so an unknown, unparseable or older version raises NginxVersionError and no
    configuration is emitted. The emitted text does not depend on the version.
    Queries must be empty or exactly beta=true / beta=false. Never forward
    arbitrary query arguments: Magpie can authenticate an additional ?key=.

    Each user has a stable concurrency zone. Rate zones are grouped by rpm;
    changing rpm deliberately starts the new rate bucket. Every zone is 1 MiB
    to accommodate Linux hosts with different memory page sizes.
    """
    require_supported_nginx(nginx_version)
    users = _checked(users)
    active = [user for user in users if user["status"] == "active"]
    lines = [
        "# Generated by Claude Gateway Kit. Contains secrets; do not publish.",
        "worker_processes auto;",
        "worker_shutdown_timeout 15m;",
        "pid /tmp/nginx.pid;",
        "error_log /dev/stderr warn;",
        "events { worker_connections 1024; }",
        "http {",
        "    access_log off;",
        "    server_tokens off;",
        # Stable SHA-256 zone variable names exceed the default 64-byte bucket.
        "    variables_hash_bucket_size 128;",
        "    variables_hash_max_size 2048;",
        "    client_body_temp_path /tmp/client_temp;",
        "    proxy_temp_path /tmp/proxy_temp;",
        "    fastcgi_temp_path /tmp/fastcgi_temp;",
        "    uwsgi_temp_path /tmp/uwsgi_temp;",
        "    scgi_temp_path /tmp/scgi_temp;",
        "    resolver 127.0.0.11 valid=10s ipv6=off;",
        "    map $args $cg_safe_query {",
        '        default "__invalid_query__";',
        '        "" "";',
        '        "~^beta=true$" "?beta=true";',
        '        "~^beta=false$" "?beta=false";',
        "    }",
        '    map "$http_authorization:$http_x_api_key" $cg_user {',
        '        default "";',
    ]
    for user in active:
        # The regular-expression marker is inside the quoted config token.
        # Only the authentication scheme is case insensitive, never the key.
        lines.extend([
            f'        "~^(?i:Bearer)[ ]+{user["token"]}:$" "{user["name"]}";',
            f'        "~^:{user["token"]}$" "{user["name"]}";',
        ])
    lines.extend([
        "    }",
        "    map $cg_user $cg_authorization {",
        '        default "";',
    ])
    for user in active:
        lines.append(f'        "{user["name"]}" "Bearer {user["token"]}";')
    lines.extend([
        "    }",
        "    map $cg_user $cg_retry_after {",
        "        default 1;",
    ])
    for user in active:
        lines.append(f'        "{user["name"]}" {max(1, math.ceil(60 / user["rpm"]))};')
    lines.append("    }")

    # One zone per stable identity: changing a user's concurrency limit must
    # not move the user into an empty group and disregard existing SSE calls.
    for user in users:
        suffix = _zone_suffix(user["name"])
        lines.extend([
            f"    map $cg_user $cg_conn_{suffix} {{",
            '        default "";',
            f'        "{user["name"]}" $cg_user;',
            "    }",
            f"    limit_conn_zone $cg_conn_{suffix} zone=cg_c_{suffix}:1m;",
        ])

    rate_groups = {}
    for user in users:
        rate_groups.setdefault(user["rpm"], []).append(user["name"])
    for rpm, names in sorted(rate_groups.items()):
        lines.extend([
            f"    map $cg_user $cg_rate_{rpm} {{",
            '        default "";',
        ])
        lines.extend(f'        "{name}" $cg_user;' for name in names)
        lines.extend([
            "    }",
            f"    limit_req_zone $cg_rate_{rpm} zone=cg_r_{rpm}:1m rate={rpm}r/m;",
        ])

    lines.extend([
        "    server {",
        "        listen 8080;",
        "        client_max_body_size 32m;",
        "        client_body_timeout 60s;",
        "        keepalive_timeout 65s;",
        "        set $magpie_upstream http://magpie:3425;",
        '        add_header Cache-Control "no-store" always;',
        '        add_header X-Content-Type-Options "nosniff" always;',
        "        limit_conn_status 429;",
        "        limit_conn_log_level warn;",
        "        limit_req_status 429;",
        "        limit_req_log_level warn;",
        "        error_page 401 = @cg_unauthorized;",
        "        error_page 429 = @cg_throttled;",
    ])
    for user in users:
        lines.append(f'        limit_conn cg_c_{_zone_suffix(user["name"])} {user["max_concurrency"]};')
    for rpm in sorted(rate_groups):
        lines.append(f"        limit_req zone=cg_r_{rpm} burst={rate_burst(rpm)} nodelay;")

    lines.extend([
        "        proxy_http_version 1.1;",
        # An allowlist avoids accidental forwarding of current or future
        # Magpie account/routing/administration override headers.
        "        proxy_pass_request_headers off;",
        "        proxy_set_header Authorization $cg_authorization;",
        "        proxy_set_header anthropic-version $http_anthropic_version;",
        "        proxy_set_header anthropic-beta $http_anthropic_beta;",
        "        proxy_set_header Content-Type $http_content_type;",
        "        proxy_set_header Accept $http_accept;",
        "        proxy_set_header User-Agent $http_user_agent;",
        "        proxy_set_header x-client-request-id $http_x_client_request_id;",
        "        proxy_set_header x-stainless-lang $http_x_stainless_lang;",
        "        proxy_set_header x-stainless-os $http_x_stainless_os;",
        "        proxy_set_header x-stainless-arch $http_x_stainless_arch;",
        "        proxy_set_header x-stainless-package-version $http_x_stainless_package_version;",
        "        proxy_set_header x-stainless-runtime $http_x_stainless_runtime;",
        "        proxy_set_header x-stainless-runtime-version $http_x_stainless_runtime_version;",
        "        proxy_set_header x-stainless-retry-count $http_x_stainless_retry_count;",
        "        proxy_set_header x-stainless-timeout $http_x_stainless_timeout;",
        '        proxy_set_header Connection "";',
        '        proxy_set_header Host "magpie";',
        "        proxy_set_header X-Forwarded-For $remote_addr;",
        "        proxy_set_header X-Forwarded-Proto $scheme;",
        "        proxy_hide_header Set-Cookie;",
        "        proxy_hide_header Cache-Control;",
        "        proxy_buffering off;",
        "        proxy_request_buffering off;",
        "        proxy_cache off;",
        "        proxy_read_timeout 600s;",
        "        proxy_send_timeout 600s;",
        "        proxy_connect_timeout 10s;",
        "        proxy_next_upstream off;",
        "        proxy_ignore_client_abort off;",
        # Do not replace the upstream's real provider-specific 401/429 errors
        # with an ingress error; error_page handles only this Nginx's rejection.
        "        proxy_intercept_errors off;",
        '        location = /healthz { default_type text/plain; return 200 "edge-ready\\n"; }',
    ])
    for path, method in (("/v1/models", "GET"), ("/v1/messages", "POST"),
                         ("/v1/messages/count_tokens", "POST")):
        lines.extend([
            f"        location = {path} {{",
            f"            if ($request_method != {method}) {{ return 405; }}",
            '            if ($cg_user = "") { return 401; }',
            '            if ($cg_safe_query = "__invalid_query__") { return 400; }',
            f"            proxy_pass $magpie_upstream{path}$cg_safe_query;",
            "        }",
        ])
    for location, code, kind, message in (
        ("cg_unauthorized", 401, "authentication_error", "Supply one valid user gateway key."),
        ("cg_throttled", 429, "rate_limit_error", "User concurrency or request rate exceeded."),
    ):
        lines.extend([
            f"        location @{location} {{",
            "            internal;",
            "            default_type application/json;",
            '            add_header Cache-Control "no-store" always;',
            '            add_header X-Content-Type-Options "nosniff" always;',
        ])
        if code == 429:
            lines.append("            add_header Retry-After $cg_retry_after always;")
        lines.extend([
            f'            return {code} \'{{"type":"error","error":{{"type":"{kind}","message":"{message}"}}}}\';',
            "        }",
        ])
    lines.extend(["        location / { return 404; }", "    }", "}", ""])
    return "\n".join(lines)


def main(argv=None) -> int:
    """``python3 tenant_ingress.py check-nginx [BINARY]``: read-only version gate (exit 3 = refused)."""
    args = list(sys.argv[1:] if argv is None else argv)
    if not args or args[0] != "check-nginx" or len(args) > 2:
        print("usage: tenant_ingress.py check-nginx [nginx-binary]", file=sys.stderr)
        return 2
    try:
        version = detect_nginx_version(args[1] if len(args) == 2 else "nginx")
    except NginxVersionError as error:
        print(f"REFUSED: {error}", file=sys.stderr)
        return 3
    print("OK: nginx " + ".".join(str(part) for part in version) + f" >= {_minimum_text()}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
