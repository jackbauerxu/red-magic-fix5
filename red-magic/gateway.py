#!/usr/bin/env python3
"""Personal Claude Code gateway deployment controller, Python 3.10+ stdlib only.

This program manages ONLY its own Compose project. It never changes SSH,
firewalls, unrelated containers, DNS, or an existing Docker installation.
Official Claude authentication is intentionally interactive.
"""
from __future__ import annotations

import argparse
import contextlib
import datetime as dt
import fcntl
import getpass
import hashlib
import io
import ipaddress
import json
import os
from pathlib import Path, PurePosixPath
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import multiuser

VERSION = "4.26.4"
MARKER = "claude-gateway-kit-v1\n"
DEFAULT_ROOT = "/opt/claude-gateway"
DEFAULT_IMAGES = {
    "magpie": "ghcr.io/yetone/magpie:stable",
    "edge": "nginx:stable-alpine",
    "cloudflared": "cloudflare/cloudflared:latest",
    "caddy": "caddy:2-alpine",
}
SNAPSHOT_MEMBERS = {"config.json", "images.lock.json", "state", "secrets", "devices", "users", "manifest.json"}
DEVICE_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,47}\Z")
DOMAIN_RE = re.compile(r"(?=.{1,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}\Z")
DIGEST_RE = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_./:-]*@sha256:[a-f0-9]{64}\Z")


class DeployError(Exception):
    pass


def info(message):
    print(message, flush=True)


def redact(value):
    value = re.sub(r"(?i)([?&]k=)[^\s\"'&]+", r"\1[REDACTED]", str(value))
    value = re.sub(r"\bsk-[A-Za-z0-9_.~-]+", "[REDACTED_KEY]", value)
    value = re.sub(r"\bcg_[A-Za-z0-9_-]{16,}", "[REDACTED_KEY]", value)
    value = re.sub(r"(?i)(bearer\s+)[^\s\"']+", r"\1[REDACTED]", value)
    value = re.sub(r'''(?i)((?:token|api[_-]?key|secret)["']?\s*[=:]\s*["']?)[^\s,"';}]+''', r"\1[REDACTED]", value)
    return value


def run(argv, *, data=None, capture=True, timeout=240, check=True):
    """Never use a shell; errors don't repeat argv, which might contain credentials."""
    try:
        p = subprocess.run([str(x) for x in argv], input=data,
                           stdout=subprocess.PIPE if capture else None,
                           stderr=subprocess.PIPE if capture else None,
                           timeout=timeout, check=False)
    except FileNotFoundError:
        raise DeployError(f"缺少程序：{argv[0]}") from None
    except subprocess.TimeoutExpired:
        raise DeployError(f"{Path(str(argv[0])).name} 执行超时；请检查服务状态后重试。") from None
    if check and p.returncode:
        detail = redact((p.stderr or b"").decode("utf-8", "replace"))[-1800:]
        raise DeployError(f"{Path(str(argv[0])).name} 执行失败，退出码 {p.returncode}。\n{detail}")
    return p


def no_symlink(path):
    path = Path(path).absolute()
    for current in [path, *path.parents]:
        if current.is_symlink():
            raise DeployError(f"拒绝通过符号链接读写：{current}")
    return path


def private_dir(path, mode=0o700):
    path = no_symlink(path)
    path.mkdir(parents=True, exist_ok=True, mode=mode)
    if not path.is_dir():
        raise DeployError(f"不是目录：{path}")
    path.chmod(mode)
    return path


def atomic_write(path, payload, mode=0o600):
    path = no_symlink(path)
    if not path.parent.is_dir():
        private_dir(path.parent)
    raw = payload.encode("utf-8") if isinstance(payload, str) else payload
    fd, temp = tempfile.mkstemp(prefix=".write-", dir=path.parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temp, path)
        dir_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        if os.path.exists(temp):
            os.unlink(temp)


def write_json(path, obj, mode=0o600):
    atomic_write(path, json.dumps(obj, indent=2, ensure_ascii=False) + "\n", mode)


def read_json(path):
    path = no_symlink(path)
    try:
        return json.loads(path.read_text("utf-8"))
    except (OSError, ValueError) as e:
        raise DeployError(f"无法读取合法 JSON：{path.name} ({type(e).__name__})") from None


def read_secret(path):
    path = no_symlink(path)
    st = path.stat()
    if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o007:
        raise DeployError("密钥文件必须是普通文件，且不允许其他用户读取。建议 chmod 600。")
    if st.st_size > 65536:
        raise DeployError("密钥文件过大。")
    return validate_secret(path.read_text("utf-8").strip())


def validate_secret(value):
    if not isinstance(value, str) or len(value) < 8 or len(value) > 16384:
        raise DeployError("密钥长度无效。")
    if any(ord(c) <= 32 or ord(c) >= 127 for c in value):
        raise DeployError("密钥中不能包含空格、换行或非 ASCII 字符。")
    return value


def validate_config(c):
    expected = {"schema", "mode", "domain", "email", "admin_port", "local_port", "metrics_port", "images"}
    if (not isinstance(c, dict) or not expected.issubset(c)
            or set(c) - expected - {"tunnel_protocol"} or c["schema"] != 1):
        raise DeployError("配置字段或 schema 不受支持。请使用 init 生成配置。")
    if c["mode"] not in {"tunnel", "direct", "private"}:
        raise DeployError("mode 必须为 tunnel、direct 或 private。")
    if not isinstance(c.get("tunnel_protocol", "auto"), str) or c.get("tunnel_protocol", "auto") not in {"auto", "http2", "quic"}:
        raise DeployError("Tunnel 传输协议必须为 auto、http2 或 quic。")
    if c["mode"] != "tunnel" and c.get("tunnel_protocol", "auto") != "auto":
        raise DeployError("仅 tunnel 模式支持指定 Tunnel 传输协议。")
    if not isinstance(c["domain"], str) or (c["mode"] != "private" and not DOMAIN_RE.fullmatch(c["domain"])):
        raise DeployError("公网模式需要纯域名，例如 api.example.com，不带 https:// 或路径。")
    if c["mode"] == "private" and c["domain"]:
        raise DeployError("private 模式不要填写域名。")
    email = c["email"]
    if not isinstance(email, str) or (email and not re.fullmatch(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}", email)):
        raise DeployError("email 格式无效。")
    ports = [c[k] for k in ("admin_port", "local_port", "metrics_port")]
    if any(type(p) is not int or not 1024 <= p <= 65535 for p in ports) or len(set(ports)) != 3:
        raise DeployError("三个本机端口必须不同，范围为 1024–65535。")
    if not isinstance(c["images"], dict) or set(c["images"]) != set(DEFAULT_IMAGES):
        raise DeployError("images 字段不完整。")
    for service, reference in c["images"].items():
        # Keep the trusted publisher fixed. Allow a release tag or immutable digest.
        repo = DEFAULT_IMAGES[service].rsplit(":", 1)[0]
        if not isinstance(reference, str) or not (re.fullmatch(re.escape(repo) + r":[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", reference) or
                                               re.fullmatch(re.escape(repo) + r"@sha256:[a-f0-9]{64}", reference)):
            raise DeployError(f"{service} 镜像必须使用已知官方仓库的 tag 或 digest。")
    return c


def public_url(c):
    return f"http://127.0.0.1:{c['local_port']}" if c["mode"] == "private" else f"https://{c['domain']}"


def project_name(root):
    return "cg-" + hashlib.sha256(str(root).encode()).hexdigest()[:12]


def nginx_config():
    # Exact URI matches preserve query strings, including ?beta=true.
    # No shared authorization credential, management routes, or response caching.
    return """worker_processes auto;
pid /tmp/nginx.pid;
error_log /dev/stderr warn;
events { worker_connections 1024; }
http {
    access_log off;
    server_tokens off;
    client_body_temp_path /tmp/client_temp;
    proxy_temp_path /tmp/proxy_temp;
    fastcgi_temp_path /tmp/fastcgi_temp;
    uwsgi_temp_path /tmp/uwsgi_temp;
    scgi_temp_path /tmp/scgi_temp;
    resolver 127.0.0.11 valid=10s ipv6=off;
    server {
        listen 8080;
        client_max_body_size 32m;
        client_body_timeout 60s;
        keepalive_timeout 65s;
        set $magpie_upstream http://magpie:3425;
        add_header Cache-Control "no-store" always;
        add_header X-Content-Type-Options "nosniff" always;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header Cookie "";
        proxy_hide_header Set-Cookie;
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_cache off;
        proxy_read_timeout 600s;
        proxy_send_timeout 600s;
        proxy_connect_timeout 10s;
        proxy_next_upstream off;
        proxy_ignore_client_abort off;
        location = /healthz { default_type text/plain; return 200 "edge-ready\\n"; }
        location = /v1/models {
            if ($request_method != GET) { return 405; }
            proxy_pass $magpie_upstream/v1/models$is_args$args;
        }
        location = /v1/messages {
            if ($request_method != POST) { return 405; }
            proxy_pass $magpie_upstream/v1/messages$is_args$args;
        }
        location = /v1/messages/count_tokens {
            if ($request_method != POST) { return 405; }
            proxy_pass $magpie_upstream/v1/messages/count_tokens$is_args$args;
        }
        location / { return 404; }
    }
}
"""


def caddy_config(c):
    email_line = f"    email {c['email']}\n" if c["email"] else ""
    return "{\n    admin off\n" + email_line + "}\n" + c["domain"] + " {\n    reverse_proxy edge:8080\n}\n"


def service_set(c):
    return ["magpie", "edge"] + (["cloudflared"] if c["mode"] == "tunnel" else ["caddy"] if c["mode"] == "direct" else [])


def allowed_repositories(name):
    repo = DEFAULT_IMAGES[name].rsplit(":", 1)[0]
    if "." in repo.split("/", 1)[0]:
        return {repo}
    if "/" in repo:
        return {repo, "docker.io/" + repo}
    return {repo, "docker.io/library/" + repo, "library/" + repo}


def validate_locks(c, images):
    if not isinstance(images, dict) or set(images) != set(service_set(c)):
        raise DeployError("镜像锁中的服务列表与部署模式不一致。")
    for name, digest in images.items():
        if (not isinstance(digest, str) or not DIGEST_RE.fullmatch(digest)
                or digest.split("@", 1)[0] not in allowed_repositories(name)):
            raise DeployError(f"镜像 {name} 必须锁定到指定发布者仓库的 digest。")
    return images


def make_compose(root, c, images):
    root = Path(root)
    validate_config(c)
    validate_locks(c, images)
    common = {"restart": "unless-stopped", "security_opt": ["no-new-privileges:true"],
              "logging": {"driver": "json-file", "options": {"max-size": "10m", "max-file": "3"}}}
    def base(name):
        return {**common, "image": images[name]}
    magpie = {**base("magpie"), "user": "65532:65532", "init": True,
        "entrypoint": ["/bin/sh", "-c", 'export MAGPIE_WEB_KEY="$$(cat /run/secrets/magpie_web_key)"; exec /magpie "$$@"', "magpie"],
        "command": ["web", "--addr", "0.0.0.0:3430", "--no-open"],
        "environment": {"MAGPIE_ADDR": "0.0.0.0:3425", "MAGPIE_PUBLIC_URL": public_url(c), "DISABLE_AUTOUPDATER": "1", "TZ": "UTC"},
        "ports": [f"127.0.0.1:{c['admin_port']}:3430"],
        "volumes": [f"{root}/state/magpie:/config", f"{root}/secrets/magpie_web_key:/run/secrets/magpie_web_key:ro"],
        "networks": ["backend"], "cap_drop": ["ALL"], "pids_limit": 512,
        "read_only": True, "tmpfs": ["/tmp:rw,nosuid,nodev,size=512m,mode=1777"],
        "stop_grace_period": "60s",
        "healthcheck": {"test": ["CMD", "/magpie", "healthcheck"], "interval": "15s", "timeout": "5s", "start_period": "30s", "retries": 8}}
    edge = {**base("edge"), "user": "101:101", "entrypoint": ["nginx"],
        "command": ["-c", "/etc/gateway/nginx.conf", "-g", "daemon off;"], "ports": [f"127.0.0.1:{c['local_port']}:8080"],
        "volumes": [f"{root}/generated:/etc/gateway:ro"],
        "networks": ["frontend", "backend"], "cap_drop": ["ALL"], "read_only": True,
        "tmpfs": ["/tmp:rw,nosuid,nodev,size=64m,mode=1777"],
        "depends_on": {"magpie": {"condition": "service_healthy"}},
        "healthcheck": {"test": ["CMD", "wget", "-q", "-O", "-", "http://127.0.0.1:8080/healthz"], "interval": "15s", "timeout": "5s", "retries": 5}}
    services = {"magpie": magpie, "edge": edge}
    if c["mode"] == "tunnel":
        transport = (["--protocol", c["tunnel_protocol"]]
                     if c.get("tunnel_protocol", "auto") != "auto" else [])
        services["cloudflared"] = {**base("cloudflared"), "user": "65532:65532", "cap_drop": ["ALL"], "read_only": True,
            "command": ["tunnel", "--no-autoupdate", "--metrics", "0.0.0.0:2000", *transport, "run", "--token-file", "/run/secrets/cloudflare_token"],
            "volumes": [f"{root}/secrets/cloudflare_token:/run/secrets/cloudflare_token:ro"],
            "ports": [f"127.0.0.1:{c['metrics_port']}:2000"], "networks": ["frontend"],
            "depends_on": {"edge": {"condition": "service_healthy"}}}
    if c["mode"] == "direct":
        services["caddy"] = {**base("caddy"), "ports": ["80:80", "443:443"],
            "volumes": [f"{root}/generated/Caddyfile:/etc/caddy/Caddyfile:ro", f"{root}/state/caddy-data:/data", f"{root}/state/caddy-config:/config"],
            "cap_drop": ["ALL"], "cap_add": ["NET_BIND_SERVICE"], "read_only": True,
            "tmpfs": ["/tmp:rw,nosuid,nodev,size=64m,mode=1777"], "networks": ["frontend"],
            "depends_on": {"edge": {"condition": "service_healthy"}}}
    return {"name": project_name(root), "services": services,
            "networks": {"frontend": {"driver": "bridge"}, "backend": {"driver": "bridge"}}}


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def http_request(url, *, token=None, method="GET", body=None, timeout=30, limit=2_000_000):
    headers = {"User-Agent": f"claude-gateway-kit/{VERSION}", "Accept": "application/json"}
    if token:
        headers["Authorization"] = "Bearer " + validate_secret(token)
    data = None
    if body is not None:
        data = json.dumps(body).encode()
        headers["Content-Type"] = "application/json"
        headers["anthropic-version"] = "2023-06-01"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    # Do not send credentials to a redirect target or an implicit shell proxy.
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    try:
        with opener.open(request, timeout=timeout) as response:
            return response.status, response.read(limit + 1), dict(response.headers)
    except urllib.error.HTTPError as e:
        return e.code, e.read(limit + 1), dict(e.headers)
    except (urllib.error.URLError, TimeoutError, OSError):
        raise DeployError("HTTP 连接失败：检查域名、证书、Tunnel 路由及服务器连通性。") from None


def security_probe(base):
    outcomes = []
    for path, method, token, body, expected in [
        ("/v1/models", "GET", None, None, 401),
        ("/v1/models", "GET", "invalid-probe-key-00000000", None, 401),
        ("/v1/messages?beta=true", "POST", "invalid-probe-key-00000000", {"model": "__auth_probe__", "max_tokens": 1, "messages": [{"role": "user", "content": "probe"}]}, 401),
        ("/", "GET", None, None, 404),
        ("/v1/magpie/keys", "GET", None, None, 404),
        ("/v1/magpie/admin/providers", "GET", None, None, 404),
        ("/v1/%6dagpie/keys", "GET", None, None, 404),
        ("/api/hello", "HEAD", None, None, 404),
        ("/v1/messages", "GET", None, None, 405),
    ]:
        code, _, _ = http_request(base + path, method=method, token=token, body=body)
        outcomes.append({"method": method, "path": path, "status": code, "expected": expected})
    failures = [x for x in outcomes if x["status"] != x["expected"]]
    if failures:
        raise DeployError("访问边界自检失败；公网应拒绝匿名/无效密钥及管理路径：\n" + json.dumps(failures, ensure_ascii=False))
    return outcomes


class SnapshotTarFile(tarfile.TarFile):
    def gettarinfo(self, name=None, arcname=None, fileobj=None):
        # Expand normal filesystem hard links to ordinary archived files. Restore
        # deliberately rejects archive hard links, so our own archives must not
        # use inode deduplication. Do not dereference symbolic links.
        self.inodes.clear()
        return super().gettarinfo(name=name, arcname=arcname, fileobj=fileobj)


def create_tar(destination, root):
    """Archive only our managed content; skip volatile sockets but retain safe symlinks."""
    def keep(info):
        if info.isdev() or info.isfifo():
            return None
        if info.issym():
            parts = PurePosixPath(info.name).parts
            if len(parts) < 3 or parts[0] != "state" or parts[1] not in {"magpie", "caddy-data", "caddy-config"}:
                raise DeployError("备份中的核心目录或凭证不能是符号链接。")
            path = root / info.name
            try:
                resolved = path.resolve()
            except RuntimeError:
                raise DeployError("备份数据含循环符号链接。") from None
            boundary = root / "state" / parts[1]
            if not resolved.is_relative_to(boundary.absolute()):
                raise DeployError("备份数据含指向持久数据目录外的符号链接；请先处理该链接。")
            if PurePosixPath(info.linkname).is_absolute():
                info.linkname = os.path.relpath(resolved, path.parent)
        return info
    with SnapshotTarFile.open(destination, "w:gz", dereference=False) as archive:
        for name in sorted(SNAPSHOT_MEMBERS - {"manifest.json"}):
            path = root / name
            if path.exists():
                archive.add(path, arcname=name, recursive=True, filter=keep)
        manifest = json.dumps({"format": 1, "kit": VERSION, "created_utc": dt.datetime.now(dt.timezone.utc).isoformat()}).encode()
        member = tarfile.TarInfo("manifest.json")
        member.size, member.mode = len(manifest), 0o600
        archive.addfile(member, io.BytesIO(manifest))
    destination.chmod(0o600)


def safe_extract(source, target, max_bytes=50 * 1024**3):
    """Do not trust a restore archive, even if it was encrypted."""
    with tarfile.open(source, "r:gz") as archive:
        members = archive.getmembers()
        if len(members) > 500_000 or sum(m.size for m in members) > max_bytes:
            raise DeployError("备份超过允许的文件数或解压大小。")
        seen, symlinks = set(), set()
        for m in members:
            p = PurePosixPath(m.name)
            if not p.parts or p.is_absolute() or ".." in p.parts or p.parts[0] not in SNAPSHOT_MEMBERS or "\\" in m.name:
                raise DeployError("备份包含不安全路径。")
            if m.name in seen or m.islnk() or not (m.isdir() or m.isfile() or m.issym()):
                raise DeployError("备份包含重复路径、硬链接或特殊文件。")
            seen.add(m.name)
            if m.issym():
                link = PurePosixPath(m.linkname)
                if link.is_absolute() or "\\" in m.linkname:
                    raise DeployError("备份包含指向外部的符号链接。")
                resolved = (target / m.name).parent.joinpath(m.linkname).resolve()
                if not resolved.is_relative_to(target.resolve()):
                    raise DeployError("备份中的符号链接越界。")
                symlinks.add(p)
        for m in members:
            if any(parent in symlinks for parent in PurePosixPath(m.name).parents):
                raise DeployError("备份不能向符号链接下写入文件。")
        # No extractall: explicitly disallow inherited ownership and setuid bits.
        for m in sorted(members, key=lambda item: (item.issym(), len(PurePosixPath(item.name).parts))):
            dest = target / m.name
            dest.parent.mkdir(parents=True, exist_ok=True)
            if m.isdir():
                dest.mkdir(exist_ok=True)
                dest.chmod(m.mode & 0o777)
            elif m.isfile():
                with archive.extractfile(m) as src, open(dest, "xb") as out:
                    shutil.copyfileobj(src, out)
                dest.chmod(m.mode & 0o777)
            else:
                os.symlink(m.linkname, dest)
        # Resolve the finished graph, not just individual links before extraction:
        # a later link could otherwise turn an earlier in-tree link into an escape.
        for link_path in symlinks:
            parts = link_path.parts
            if len(parts) < 3 or parts[0] != "state" or parts[1] not in {"magpie", "caddy-data", "caddy-config"}:
                raise DeployError("仅允许持久数据子目录内部的符号链接。")
            try:
                resolved = (target / str(link_path)).resolve()
            except RuntimeError:
                raise DeployError("备份包含循环符号链接。") from None
            boundary = target / "state" / parts[1]
            if not resolved.is_relative_to(boundary.absolute()):
                raise DeployError("备份中的链接链越出其持久数据目录。")
    for name in ("state", "state/magpie", "secrets", "devices"):
        path = target / name
        if path.is_symlink() or not path.is_dir():
            raise DeployError("备份中的必要目录不能缺失或为符号链接。")
    for name in ("manifest.json", "config.json", "images.lock.json", "secrets/magpie_web_key"):
        path = target / name
        if path.is_symlink() or not path.is_file():
            raise DeployError("备份中的核心配置必须为真实普通文件。")
    if not (target / "manifest.json").is_file() or read_json(target / "manifest.json").get("format") != 1:
        raise DeployError("备份格式不受支持。")
    c = validate_config(read_json(target / "config.json"))
    validate_locks(c, read_json(target / "images.lock.json"))
    if c["mode"] == "tunnel":
        token_path = target / "secrets/cloudflare_token"
        if token_path.is_symlink() or not token_path.is_file():
            raise DeployError("Tunnel 备份缺少真实 token 文件。")
    if not (target / "state/magpie").is_dir() or not (target / "secrets/magpie_web_key").is_file():
        raise DeployError("备份缺少必要数据。")
    # Legacy v1 archives have no users directory. A present but broken v2 policy
    # must fail validation instead of falling back to the legacy ingress.
    multiuser.verify_published_users(target)


class Gateway:
    def __init__(self, root=DEFAULT_ROOT):
        p = Path(root).absolute()
        if not re.fullmatch(r"/[A-Za-z0-9_./-]+", str(p)) or ".." in p.parts or len(p.parts) < 3:
            raise DeployError("部署目录必须是绝对路径且不含空格或 ..，例如 /opt/claude-gateway。")
        self.root = no_symlink(p)

    @property
    def c(self):
        self.require_initialized()
        return validate_config(read_json(self.root / "config.json"))

    def require_initialized(self):
        marker = no_symlink(self.root / ".gateway-kit")
        if not marker.is_file() or marker.read_text() not in {MARKER, multiuser.MULTI_MARKER}:
            raise DeployError("该目录不是本程序初始化的部署目录；请先运行 init 或 wizard。")

    @contextlib.contextmanager
    def lock(self):
        private_dir(self.root)
        path = no_symlink(self.root / ".controller.lock")
        fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
        try:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except BlockingIOError:
                raise DeployError("另一个部署、备份或恢复命令正在运行。") from None
            yield
        finally:
            os.close(fd)

    def compose(self, *args, **kwargs):
        return run(["docker", "compose", "--project-name", project_name(self.root),
                    "--project-directory", str(self.root), "-f", str(self.root / "compose.json"), *args], **kwargs)

    def magpie(self, *args, interactive=False, data=None):
        if interactive:
            if not sys.stdin.isatty():
                raise DeployError("该操作需要交互终端；SSH 登录后直接运行，不要通过管道执行。")
            return self.compose("exec", "magpie", "/magpie", *args, capture=False, timeout=None)
        p = self.compose("exec", "-T", "magpie", "/magpie", *args, data=data, timeout=180)
        return p.stdout.decode("utf-8", "replace")

    def initialize(self, mode, domain="", email="", token_file=None, admin_port=3430, local_port=18080, metrics_port=12000,
                   tunnel_protocol="auto"):
        if self.root.exists() and any(x.name != ".controller.lock" for x in self.root.iterdir()):
            raise DeployError("部署目录非空；init 不会覆盖已有配置。已有安装请使用 up。")
        c = {"schema": 1, "mode": mode, "domain": domain.lower().strip(), "email": email,
            "admin_port": admin_port, "local_port": local_port, "metrics_port": metrics_port, "images": DEFAULT_IMAGES.copy()}
        if tunnel_protocol != "auto":
            c["tunnel_protocol"] = tunnel_protocol
        validate_config(c)
        token = None
        if mode == "tunnel":
            if token_file:
                token = read_secret(token_file)
            else:
                if not sys.stdin.isatty():
                    raise DeployError("Tunnel 模式需 --token-file，或在交互终端输入 Tunnel Token。")
                token = validate_secret(getpass.getpass("Cloudflare Tunnel Token（隐藏输入）：").strip())
        for name in ("state/magpie", "state/caddy-data", "state/caddy-config", "secrets", "devices", "backups", "checkpoints", "generated"):
            private_dir(self.root / name)
        os.chown(self.root / "state/magpie", 65532, 65532)
        self.put_secret("magpie_web_key", secrets.token_hex(32))
        if token:
            self.put_secret("cloudflare_token", token)
        write_json(self.root / "config.json", c)
        atomic_write(self.root / ".gateway-kit", MARKER)
        info(f"已初始化 {self.root}，入口模式：{mode}。")

    def put_secret(self, name, value):
        path = self.root / "secrets" / name
        atomic_write(path, validate_secret(value) + "\n", 0o440)
        os.chown(path, 0, 65532)

    def ensure_engine(self):
        if not shutil.which("docker"):
            release = {}
            for line in Path("/etc/os-release").read_text().splitlines():
                if "=" in line:
                    key, value = line.split("=", 1)
                    release[key] = value.strip('"\'')
            distro, version = release.get("ID"), release.get("VERSION_ID")
            supported = {"ubuntu": {"22.04", "24.04", "26.04"}, "debian": {"12", "13"}}
            codename = release.get("UBUNTU_CODENAME") or release.get("VERSION_CODENAME")
            if version not in supported.get(distro, set()) or not re.fullmatch(r"[a-z]+", codename or ""):
                raise DeployError("自动安装 Docker 支持 Ubuntu 22.04/24.04/26.04、Debian 12/13。其他系统请先自行安装 Docker 28+ 与 Compose v2。")
            arch = run(["dpkg", "--print-architecture"]).stdout.decode().strip()
            if arch not in {"amd64", "arm64"}:
                raise DeployError("此安装包支持 amd64 和 arm64。")
            conflicts = []
            for package in ("docker.io", "docker-compose", "docker-compose-v2", "podman-docker", "containerd", "runc"):
                status = run(["dpkg-query", "-W", "-f", "${db:Status-Abbrev}", package], check=False)
                if status.returncode == 0 and status.stdout.decode().startswith("ii"):
                    conflicts.append(package)
            if conflicts:
                raise DeployError("检测到现有容器运行时软件包，程序不会自动移除：" + ", ".join(conflicts) + "。请先按 Docker 官方文档处理。")
            info("正在通过 Docker 官方 APT 仓库安装 Engine 与 Compose。")
            run(["apt-get", "update"], capture=False, timeout=600)
            run(["apt-get", "install", "-y", "ca-certificates", "curl", "gnupg"], capture=False, timeout=600)
            Path("/etc/apt/keyrings").mkdir(mode=0o755, exist_ok=True)
            key = Path("/etc/apt/keyrings/claude-gateway-docker.asc")
            run(["curl", "--proto", "=https", "--tlsv1.2", "--fail", "--silent", "--show-error", "--max-time", "60",
                 f"https://download.docker.com/linux/{distro}/gpg", "-o", str(key)])
            key.chmod(0o644)
            content = f"Types: deb\nURIs: https://download.docker.com/linux/{distro}\nSuites: {codename}\nComponents: stable\nArchitectures: {arch}\nSigned-By: {key}\n"
            repo = Path("/etc/apt/sources.list.d/claude-gateway-docker.sources")
            if repo.exists() and repo.read_text() != content:
                raise DeployError("同名 APT 配置已有不同内容；拒绝覆盖。")
            atomic_write(repo, content, 0o644)
            run(["apt-get", "update"], capture=False, timeout=600)
            run(["apt-get", "install", "-y", "docker-ce", "docker-ce-cli", "containerd.io", "docker-buildx-plugin", "docker-compose-plugin"], capture=False, timeout=900)
            run(["systemctl", "enable", "--now", "docker"], capture=False)
        result = run(["docker", "version", "--format", "{{.Server.Version}}"])
        match = re.match(r"(\d+)\.", result.stdout.decode().strip())
        if not match or int(match.group(1)) < 28:
            raise DeployError("需要 Docker Engine 28+。请先升级现有 Docker；本程序不会自动升级已有容器平台。")
        run(["docker", "compose", "version"])
        if not shutil.which("gpg"):
            raise DeployError("缺少 gpg，备份需要它。Ubuntu/Debian 请执行 sudo apt-get install -y gnupg 后重试。")

    def resolve_images(self):
        locks = {}
        for name in service_set(self.c):
            reference = self.c["images"][name]
            info(f"拉取并锁定镜像：{name}")
            run(["docker", "pull", reference], capture=False, timeout=900)
            p = run(["docker", "image", "inspect", "--format", "{{json .RepoDigests}}", reference])
            try:
                digests = json.loads(p.stdout)
            except ValueError:
                raise DeployError("Docker 返回了不可解析的镜像摘要。") from None
            candidates = [d for d in (digests or []) if isinstance(d, str) and DIGEST_RE.fullmatch(d) and d.split("@", 1)[0] in allowed_repositories(name)]
            if not candidates:
                raise DeployError(f"没有找到 {name} 对应的仓库 digest，拒绝使用移动标签启动。")
            locks[name] = candidates[0]
        return validate_locks(self.c, locks)

    def edge_nginx_version(self, locks=None):
        """Version of the Nginx that will load the multiuser ingress; unknown means refuse.

        Reads ``nginx -v`` from the digest-locked edge image in a throwaway,
        network-less, read-only container. No service is started or changed.
        """
        from tenant_ingress import NginxVersionError, require_supported_nginx
        locks = locks or read_json(self.root / "images.lock.json")
        image = locks.get("edge") if isinstance(locks, dict) else None
        if not isinstance(image, str) or not DIGEST_RE.fullmatch(image):
            raise DeployError("无法确定入口 Nginx 镜像；拒绝生成多用户入口配置。")
        p = run(["docker", "run", "--rm", "--pull", "never", "--network", "none", "--read-only",
                 "--cap-drop", "ALL", "--security-opt", "no-new-privileges", "--entrypoint", "nginx",
                 image, "-v"], check=False, timeout=60)
        if p.returncode:
            raise DeployError("无法读取入口 Nginx 版本；拒绝生成多用户入口配置。")
        try:
            return require_supported_nginx((p.stdout or b"") + (p.stderr or b""))
        except NginxVersionError as error:
            raise DeployError(str(error)) from None

    def write_ingress(self, locks=None):
        directory = private_dir(self.root / "generated", 0o750)
        os.chown(directory, 0, 101)
        if multiuser.enabled(self.root):
            from tenant_ingress import render
            # v1 controllers reject this marker instead of accidentally
            # regenerating their permissive ingress over a multiuser install.
            atomic_write(self.root / ".gateway-kit", multiuser.MULTI_MARKER)
            published = multiuser.verify_published_users(self.root)
            # Refuse, before any config is emitted, an edge Nginx that cannot see
            # duplicated x-api-key headers (< 1.23) or whose version is unknown.
            nginx_version = ".".join(str(part) for part in self.edge_nginx_version(locks))
            content = render(published, nginx_version=nginx_version)
        else:
            content = nginx_config()
        path = directory / "nginx.conf"
        # Multiuser config contains client credentials. Neither the Compose
        # manifest nor world-readable generated files may expose them.
        atomic_write(path, content, 0o440)
        os.chown(path, 0, 101)

    def render(self, locks=None):
        c = self.c
        locks = locks or read_json(self.root / "images.lock.json")
        self.write_ingress(locks)
        if c["mode"] == "direct":
            atomic_write(self.root / "generated/Caddyfile", caddy_config(c), 0o644)
        write_json(self.root / "compose.json", make_compose(self.root, c, locks))
        self.compose("config", "--quiet")

    def up(self):
        self.ensure_engine()
        if not (self.root / "images.lock.json").exists():
            write_json(self.root / "images.lock.json", self.resolve_images())
        try:
            self.render()
            self.compose("up", "-d", "--wait", "--wait-timeout", "180", capture=False, timeout=300)
            if multiuser.enabled(self.root):
                # Compose doesn't recreate an existing container merely because
                # a bind-mounted config changed. Apply policy explicitly.
                multiuser.Manager(self, sys.modules[__name__]).refresh_ingress()
            security_probe(f"http://127.0.0.1:{self.c['local_port']}")
        except Exception:
            # Close ingress if the authentication boundary doesn't behave as documented.
            self.compose("stop", *[s for s in service_set(self.c) if s != "magpie"], check=False)
            raise
        info("本机网关及访问边界通过检查。尚未据此认定 Claude 登录或公网域名正常。")

    def instructions(self, show_key=False):
        c = self.c
        info(f"模型入口：{public_url(c)}")
        info(f"在自己电脑建立 SSH 管理隧道：ssh -L {c['admin_port']}:127.0.0.1:{c['admin_port']} YOUR_USER@YOUR_SERVER")
        if show_key:
            key = read_secret(self.root / "secrets/magpie_web_key")
            info(f"管理地址（敏感，仅自己打开）：http://127.0.0.1:{c['admin_port']}/?k={key}")
        else:
            info("运行 admin 命令可查看管理地址；不要把管理地址或日志公开。")
        if c["mode"] == "tunnel":
            info(f"Cloudflare Tunnel 的 Public Hostname 设置为 {c['domain']}，Service 类型 HTTP，URL 填 edge:8080。")
            info("该模式不需要开放 VPS 的 80/443。不要把 Tunnel 指向 Magpie 管理端口。")
        elif c["mode"] == "direct":
            info(f"将 {c['domain']} 的 A/AAAA 指向 VPS；Cloudflare DNS 设为 DNS only；允许入站 TCP 80/443。Caddy 自动申请及续期证书。")
        else:
            info(f"设备调用需 SSH 转发：ssh -L {c['local_port']}:127.0.0.1:{c['local_port']} YOUR_USER@YOUR_SERVER")

    def login(self):
        info("即将下载并校验官方 Claude Code；按提示确认，然后在自己的浏览器完成 Anthropic 官方授权。")
        self.magpie("claude-code", "install", interactive=True)
        self.magpie("accounts", "add", "claude", interactive=True)
        info("已完成登录命令。可运行 models 查看目录，再用 smoke --live 做真实调用验证。")

    def find_key_id(self, name):
        text = re.sub(r"\x1b\[[0-9;]*m", "", self.magpie("gateway-key", "list"))
        matches = [line.split()[0] for line in text.splitlines() if len(line.split()) >= 2 and line.split()[1] == name]
        if len(matches) != 1:
            raise DeployError("无法唯一识别密钥 ID；上游 CLI 格式可能变化，请通过管理页面核对。")
        return matches[0]

    def add_device(self, name, models="claude/*"):
        if multiuser.enabled(self.root):
            raise DeployError("多用户模式使用 add-user 固定绑定账户；不再创建不带用户约束的设备 Key。")
        if not DEVICE_RE.fullmatch(name):
            raise DeployError("设备名使用 1–48 位字母、数字、下划线或短横线。")
        path = self.root / "devices" / f"{name}.json"
        if path.exists():
            raise DeployError("该设备已存在；需要更换密钥请使用 rotate-device。")
        if not re.fullmatch(r"[A-Za-z0-9_./*,:\[\]-]{1,256}", models):
            raise DeployError("模型范围格式无效。")
        # Generate a known secret through the documented stdin option. It is
        # persisted before the upstream mutation, making interrupted recovery possible.
        token = "cg_" + secrets.token_urlsafe(36)
        record = {"name": name, "key_id": None, "token": token, "base_url": public_url(self.c), "models": models, "status": "pending"}
        write_json(path, record)
        try:
            self.magpie("gateway-key", "add", name, "--key", "-", data=(token + "\n").encode())
            key_id = self.find_key_id(name)
            record["key_id"] = key_id
            write_json(path, record)
            self.magpie("gateway-key", "admin", key_id, "off")
            self.magpie("gateway-key", "mcp", key_id, "none")
            self.magpie("gateway-key", "models", key_id, models)
            record["status"] = "active"
            write_json(path, record)
        except Exception:
            if record["key_id"]:
                try:
                    self.magpie("gateway-key", "remove", record["key_id"])
                    record["status"] = "revoked_after_error"
                    write_json(path, record)
                except Exception:
                    pass
            raise
        atomic_write(self.root / "devices" / f"{name}.key", token + "\n")
        info(f"已为 {name} 创建独立密钥。密钥文件：{self.root}/devices/{name}.key（0600）")
        info("通过你控制的 SSH/SFTP 安全取回 .key 文件，或执行 show-device 在本机终端查看。")

    def device(self, name):
        if not DEVICE_RE.fullmatch(name):
            raise DeployError("设备名无效。")
        record = read_json(self.root / "devices" / f"{name}.json")
        if record.get("status") != "active" or not record.get("key_id"):
            raise DeployError("该设备不是 active 状态。请先在管理页面核对或重新创建。")
        validate_secret(record["token"])
        return record

    def rotate_device(self, name):
        record = self.device(name)
        replacement = "cg_" + secrets.token_urlsafe(36)
        recovery = self.root / "devices" / f"{name}.rotation-pending.json"
        write_json(recovery, {**record, "token": replacement})
        self.magpie("gateway-key", "rotate", record["key_id"], "--key", "-", data=(replacement + "\n").encode())
        record["token"] = replacement
        write_json(self.root / "devices" / f"{name}.json", record)
        atomic_write(self.root / "devices" / f"{name}.key", replacement + "\n")
        recovery.unlink()
        info("密钥已轮换，旧密钥失效；请在对应设备重新运行客户端配置工具。")

    def remove_device(self, name):
        record = self.device(name)
        self.magpie("gateway-key", "remove", record["key_id"])
        record["status"], record["token"] = "revoked", ""
        write_json(self.root / "devices" / f"{name}.json", record)
        (self.root / "devices" / f"{name}.key").unlink(missing_ok=True)
        info(f"已撤销 {name}。")

    def user_token(self, name):
        record = multiuser.Manager(self, sys.modules[__name__]).record(name)
        if record["status"] != "active":
            raise DeployError("该用户不是 active 状态。")
        return record["token"]

    def doctor(self, external=False, device=None, user=None):
        self.compose("ps", capture=False)
        base = public_url(self.c) if external else f"http://127.0.0.1:{self.c['local_port']}"
        security_probe(base)
        info("PASS：匿名及无效密钥被拒绝，管理及未知路径不可访问。")
        if device or user:
            token = self.user_token(user) if user else self.device(device)["token"]
            code, body, _ = http_request(base + "/v1/models", token=token)
            try:
                items = json.loads(body).get("data", []) if code == 200 else []
            except (ValueError, AttributeError):
                items = []
            if not items:
                raise DeployError(f"合法设备未拿到非空模型列表（HTTP {code}）。检查上游登录和模型范围。")
            info(f"PASS：合法设备可读取 {len(items)} 个模型。未执行收费模型调用。")
        if self.c["mode"] == "tunnel" and not external:
            code, _, _ = http_request(f"http://127.0.0.1:{self.c['metrics_port']}/ready")
            if code != 200:
                raise DeployError("Cloudflare Tunnel 未就绪；检查 token、出站连接及服务器时间。")
            info("PASS：Cloudflare Tunnel 已连接。公网 hostname 还需 doctor --external 核验。")

    def models(self, device=None, user=None):
        if not device and not user:
            info(redact(self.magpie("models")))
            return
        token = self.user_token(user) if user else self.device(device)["token"]
        code, body, _ = http_request(public_url(self.c) + "/v1/models", token=token)
        if code != 200:
            raise DeployError(f"模型列表请求失败：HTTP {code}。")
        try:
            ids = [x["id"] for x in json.loads(body)["data"] if isinstance(x, dict) and isinstance(x.get("id"), str)]
        except (KeyError, ValueError, TypeError):
            raise DeployError("模型列表响应格式异常。") from None
        info("\n".join(ids) if ids else "模型列表为空；请先登录或检查设备模型范围。")

    def smoke(self, device, model, live=False, user=None):
        if not live:
            raise DeployError("真实模型测试会消耗订阅/API额度。需要显式添加 --live。")
        if not model or any(ord(c) < 32 for c in model) or len(model) > 256:
            raise DeployError("模型 ID 无效，请从 models 返回值中复制。")
        base = public_url(self.c)
        token = self.user_token(user) if user else self.device(device)["token"]
        code, body, _ = http_request(base + "/v1/messages", token=token, method="POST", timeout=180,
            body={"model": model, "max_tokens": 32, "stream": False, "messages": [{"role": "user", "content": "Reply with exactly OK."}]})
        if code != 200:
            raise DeployError(f"真实模型调用失败：HTTP {code}。没有自动重试。请查看脱敏日志。")
        try:
            result = json.loads(body)
            texts = [x.get("text", "") for x in result.get("content", []) if x.get("type") == "text"]
        except (ValueError, TypeError, AttributeError):
            raise DeployError("模型返回了无法识别的响应。") from None
        if not texts or not result.get("stop_reason"):
            raise DeployError("HTTP 成功但没有完整模型回复；不计为通过。")
        info("PASS：真实模型调用完成，回复：" + redact(" ".join(texts))[:200])

    def running_services(self):
        p = self.compose("ps", "--services", "--status", "running")
        return [line.strip() for line in p.stdout.decode().splitlines() if line.strip() in service_set(self.c)]

    @contextlib.contextmanager
    def quiesced(self):
        was_running = self.running_services()
        try:
            if was_running:
                self.compose("stop", "--timeout", "60", *was_running, capture=False)
            yield
        finally:
            if was_running:
                self.compose("start", *was_running, capture=False)

    def snapshot(self, destination):
        with self.quiesced():
            create_tar(destination, self.root)

    def passphrase(self, path=None):
        if path:
            value = read_secret(path)
        else:
            if not sys.stdin.isatty():
                raise DeployError("非交互备份需要 --passphrase-file，文件权限 0600。")
            value = getpass.getpass("备份加密口令（至少 16 字符，请另行保存）：")
            if value != getpass.getpass("再次输入："):
                raise DeployError("两次口令不一致。")
        if len(value) < 16 or "\n" in value or "\r" in value:
            raise DeployError("备份口令至少 16 字符且不能包含换行。")
        return value

    def crypt(self, source, destination, passphrase, decrypt=False):
        if not shutil.which("gpg"):
            raise DeployError("缺少 gpg，请安装 gnupg。")
        with tempfile.TemporaryDirectory(prefix="gpg-", dir=self.root) as gnupg:
            args = ["gpg", "--homedir", gnupg, "--batch", "--yes", "--no-tty", "--no-symkey-cache", "--pinentry-mode", "loopback", "--passphrase-fd", "0", "--output", str(destination)]
            args += ["--decrypt", str(source)] if decrypt else ["--symmetric", "--cipher-algo", "AES256", "--s2k-mode", "3", "--s2k-count", "65011712", str(source)]
            try:
                run(args, data=(passphrase + "\n").encode(), timeout=900)
                destination.chmod(0o600)
            except Exception:
                destination.unlink(missing_ok=True)
                raise
            finally:
                if shutil.which("gpgconf"):
                    run(["gpgconf", "--homedir", gnupg, "--kill", "all"], check=False)

    def backup(self, passphrase_file=None):
        password = self.passphrase(passphrase_file)
        stamp = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(3)
        out = self.root / "backups" / f"claude-gateway-{stamp}.tar.gz.gpg"
        with tempfile.TemporaryDirectory(prefix="backup-", dir=self.root) as staging:
            plain = Path(staging) / "snapshot.tar.gz"
            self.snapshot(plain)
            self.crypt(plain, out, password)
        info(f"加密备份已生成：{out}")
        info("请把备份复制到另一台机器；口令与备份分开保存。")

    def restore(self, source, passphrase_file=None, yes=False):
        if not yes:
            raise DeployError("恢复会替换当前网关状态；先核对备份，再加 --yes。现状会保存在本机恢复检查点。")
        source = no_symlink(source)
        if not source.is_file():
            raise DeployError("备份文件不存在。")
        password = self.passphrase(passphrase_file)
        with tempfile.TemporaryDirectory(prefix="restore-", dir=self.root) as tmp:
            plain, stage = Path(tmp) / "snapshot.tar.gz", Path(tmp) / "unpacked"
            stage.mkdir(mode=0o700)
            self.crypt(source, plain, password, decrypt=True)
            safe_extract(plain, stage)
            self.ensure_engine()
            self.replace_state(stage, reason="restore")

    def checkpoint(self, keep_stopped=False):
        name = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(3)
        target = self.root / "checkpoints" / f"{name}.tar.gz"
        if keep_stopped:
            running = self.running_services()
            try:
                if running:
                    self.compose("stop", "--timeout", "60", *running, capture=False)
                create_tar(target, self.root)
                atomic_write(self.root / "checkpoints/LATEST", target.name + "\n")
            except BaseException:
                if running:
                    self.compose("start", *running, capture=False)
                raise
        else:
            self.snapshot(target)
            atomic_write(self.root / "checkpoints/LATEST", target.name + "\n")
        return target

    def repair_permissions(self):
        for name in ("secrets", "devices"):
            private_dir(self.root / name)
        for path in (self.root / "secrets").iterdir():
            if path.is_file() and not path.is_symlink():
                os.chown(path, 0, 65532)
                path.chmod(0o440)
        data = self.root / "state/magpie"
        for directory, dirs, files in os.walk(data, followlinks=False):
            for path in [Path(directory), *(Path(directory) / n for n in dirs + files)]:
                os.chown(path, 65532, 65532, follow_symlinks=False)
        data.chmod(0o700)
        if (self.root / "users").exists():
            private_dir(self.root / "users")
            for path in (self.root / "users").iterdir():
                if path.is_file() and not path.is_symlink():
                    path.chmod(0o600)
                    os.chown(path, 0, 0)
        if multiuser.enabled(self.root):
            atomic_write(self.root / ".gateway-kit", multiuser.MULTI_MARKER)

    def replace_state(self, staged, reason):
        # The old tree is moved, not deleted; failed restore swaps it back.
        if multiuser.enabled(self.root) and not multiuser.enabled(staged):
            raise DeployError("当前已启用多用户授权，拒绝把无用户策略的旧版备份恢复到此入口。请在独立的新目录/私有实例检查旧备份，避免重新放行旧设备 Key。")
        original_marker = no_symlink(self.root / ".gateway-kit").read_bytes()
        saved = private_dir(self.root / "checkpoints" / (reason + "-" + secrets.token_hex(6)))
        had_compose = (self.root / "compose.json").is_file()
        old_running = self.running_services() if had_compose else []
        if had_compose:
            self.compose("down", "--timeout", "60", capture=False)
        moved_old, moved_new = [], []
        names = ["config.json", "images.lock.json", "state", "secrets", "devices", "users"]
        try:
            for name in names:
                if (self.root / name).exists():
                    os.replace(self.root / name, saved / name)
                    moved_old.append(name)
                if (staged / name).exists():
                    os.replace(staged / name, self.root / name)
                    moved_new.append(name)
            self.repair_permissions()
            self.render()
            if old_running:
                self.compose("up", "-d", "--wait", "--wait-timeout", "180", capture=False, timeout=300)
                security_probe(f"http://127.0.0.1:{self.c['local_port']}")
        except BaseException:
            if (self.root / "compose.json").is_file():
                self.compose("down", "--timeout", "30", check=False)
            failed = private_dir(saved / "failed-state")
            for name in reversed(moved_new):
                if (self.root / name).exists():
                    os.replace(self.root / name, failed / name)
            for name in moved_old:
                if (saved / name).exists():
                    os.replace(saved / name, self.root / name)
            atomic_write(self.root / ".gateway-kit", original_marker)
            if had_compose:
                self.render()
                if old_running:
                    self.compose("up", "-d", "--wait", "--wait-timeout", "180", capture=False, timeout=300)
            else:
                (self.root / "compose.json").unlink(missing_ok=True)
            raise
        info(f"状态恢复成功；被替换的原状态保留在 {saved}（含凭证，请保密）。")
        info("恢复会恢复备份当时的密钥状态；请重新撤销在备份之后泄露或废弃的设备密钥。")
        if not old_running:
            info("恢复前服务未运行；请运行 up 启动恢复后的网关。")

    def upgrade(self):
        # Resolve first; a registry outage should not stop the running deployment.
        new_images = self.resolve_images()
        old_images = read_json(self.root / "images.lock.json")
        if old_images == new_images:
            info("镜像摘要未改变；当前版本已是所选渠道版本。")
            return
        checkpoint = self.checkpoint(keep_stopped=True)
        try:
            self.compose("down", "--timeout", "60", capture=False)
            write_json(self.root / "images.lock.json", new_images)
            self.render()
            self.compose("up", "-d", "--wait", "--wait-timeout", "180", capture=False, timeout=300)
            security_probe(f"http://127.0.0.1:{self.c['local_port']}")
        except BaseException as original:
            info("升级检查失败，正在恢复旧镜像与完整数据检查点。")
            self.restore_checkpoint(checkpoint, force_start=True)
            if isinstance(original, KeyboardInterrupt):
                raise
            raise DeployError("升级失败，已尝试恢复升级前状态。" + str(original)) from None
        info(f"升级完成。完整回滚检查点：{checkpoint}")
        info("桥接 Claude Code 的自动更新已关闭；需要更新时另运行 upgrade-cli。")

    def restore_checkpoint(self, checkpoint, force_start=False):
        with tempfile.TemporaryDirectory(prefix="rollback-", dir=self.root) as directory:
            stage = Path(directory)
            safe_extract(checkpoint, stage)
            self.replace_state(stage, "rollback")
            if force_start:
                self.compose("up", "-d", "--wait", "--wait-timeout", "180", capture=False, timeout=300)
                security_probe(f"http://127.0.0.1:{self.c['local_port']}")

    def rollback(self, yes=False):
        if not yes:
            raise DeployError("回滚会恢复检查点时的登录、密钥及使用记录；确认后添加 --yes。")
        latest = no_symlink(self.root / "checkpoints/LATEST").read_text().strip()
        if not re.fullmatch(r"[0-9TZ-]+[a-f0-9]*\.tar\.gz", latest):
            raise DeployError("检查点名称无效。")
        self.restore_checkpoint(no_symlink(self.root / "checkpoints" / latest), force_start=True)

    def upgrade_cli(self):
        checkpoint = self.checkpoint(keep_stopped=True)
        try:
            self.compose("start", "magpie", capture=False)
            self.magpie("claude-code", "install", interactive=True)
            self.compose("restart", "magpie", capture=False)
            self.compose("up", "-d", "--wait", "--wait-timeout", "180", capture=False, timeout=300)
            security_probe(f"http://127.0.0.1:{self.c['local_port']}")
        except BaseException:
            self.restore_checkpoint(checkpoint, force_start=True)
            raise
        info("Claude Code 安装/更新命令完成；请用 smoke --live 核验订阅调用。")


def parser():
    p = argparse.ArgumentParser(description="Red Magic 多设备 / 固定账户多用户网关部署工具")
    p.add_argument("--root", default=DEFAULT_ROOT, help="独立部署目录（默认 /opt/claude-gateway）；放在子命令前")
    p.add_argument("--version", action="version", version=VERSION)
    sub = p.add_subparsers(dest="command", required=True)
    sub.add_parser("wizard", help="交互式完成初始化、启动、官方登录及首台设备密钥")
    q = sub.add_parser("init", help="只初始化配置，不启动服务")
    q.add_argument("--mode", choices=["tunnel", "direct", "private"], default="tunnel")
    q.add_argument("--domain", default="")
    q.add_argument("--email", default="")
    q.add_argument("--token-file", type=Path)
    q.add_argument("--admin-port", type=int, default=3430)
    q.add_argument("--local-port", type=int, default=18080)
    q.add_argument("--metrics-port", type=int, default=12000)
    for name, helptext in {"up": "安装所需运行时并启动，锁定镜像", "down": "停止本项目，不删除数据", "status": "服务状态", "admin": "显示仅经SSH访问的管理链接（敏感）", "login": "官方Claude Code安装及订阅登录", "upgrade": "备份并升级镜像，失败自动回滚", "upgrade-cli": "备份并更新桥接Claude Code", "instructions": "显示域名与SSH访问说明"}.items():
        sub.add_parser(name, help=helptext)
    q = sub.add_parser("logs", help="最近200行脱敏日志，不输出原始日志")
    q.add_argument("--service", choices=list(DEFAULT_IMAGES), default="magpie")
    q = sub.add_parser("add-device", help="创建独立设备密钥")
    q.add_argument("name")
    q.add_argument("--models", default="claude/*", help="默认只允许Claude订阅provider；API供应商请用实际provider/model范围")
    for name in ("rotate-device", "remove-device", "show-device"):
        q = sub.add_parser(name)
        q.add_argument("name")
    q = sub.add_parser("doctor", help="不消耗模型额度的边界及连通性检查")
    q.add_argument("--external", action="store_true")
    identity = q.add_mutually_exclusive_group()
    identity.add_argument("--device")
    identity.add_argument("--user")
    q = sub.add_parser("models", help="查询实际模型ID，不硬编码模型名称")
    identity = q.add_mutually_exclusive_group()
    identity.add_argument("--device")
    identity.add_argument("--user")
    q = sub.add_parser("smoke", help="显式执行一次小型真实模型请求")
    identity = q.add_mutually_exclusive_group(required=True)
    identity.add_argument("--device")
    identity.add_argument("--user")
    q.add_argument("--model", required=True)
    q.add_argument("--live", action="store_true")
    q = sub.add_parser("backup", help="短暂停机生成一致的AES256/GPG加密备份")
    q.add_argument("--passphrase-file", type=Path)
    q = sub.add_parser("restore", help="先解密和验证，再替换状态")
    q.add_argument("file", type=Path)
    q.add_argument("--passphrase-file", type=Path)
    q.add_argument("--yes", action="store_true")
    q = sub.add_parser("rollback", help="恢复最近一次升级前的完整检查点")
    q.add_argument("--yes", action="store_true")
    multiuser.add_subcommands(sub)
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    if os.geteuid() != 0:
        raise DeployError("服务器管理命令需要 sudo/root；客户端配置工具无需 sudo。")
    os.umask(0o077)
    gateway = Gateway(args.root)
    # Refuse foreign nonempty directories before creating the operation lock.
    if args.command in {"init", "wizard"} and gateway.root.exists() and any(x.name != ".controller.lock" for x in gateway.root.iterdir()):
        if args.command == "init" or not (gateway.root / ".gateway-kit").exists():
            raise DeployError("目录非空，拒绝自动覆盖；为新部署选择空目录。")
    if args.command not in {"init", "wizard"} or (args.command == "wizard" and (gateway.root / ".gateway-kit").exists()):
        gateway.require_initialized()
    with gateway.lock():
        cmd = args.command
        if cmd == "wizard":
            if not sys.stdin.isatty():
                raise DeployError("安装向导需要交互终端。自动化使用 init/up 等子命令。")
            if not (gateway.root / ".gateway-kit").exists():
                mode = input("入口模式 tunnel/direct/private [tunnel]：").strip() or "tunnel"
                domain = input("域名（例如 api.example.com）：").strip() if mode != "private" else ""
                email = input("证书通知邮箱（可空）：").strip() if mode == "direct" else ""
                gateway.initialize(mode, domain, email)
            gateway.up()
            gateway.instructions()
            if multiuser.enabled(gateway.root):
                info("此部署已启用多用户入口；使用 add-user 创建绑定账户的用户。")
                return
            if (input("现在登录自己的 Claude 订阅？[Y/n]：").strip().lower() or "y") == "y":
                gateway.login()
            name = input("首台设备名称 [laptop]；留空使用默认：").strip() or "laptop"
            if not (gateway.root / "devices" / f"{name}.json").exists():
                gateway.add_device(name)
            info("服务端流程已完成。接下来配置 Cloudflare hostname、运行 doctor --external，并在设备执行客户端配置工具。")
        elif cmd == "init":
            gateway.initialize(args.mode, args.domain, args.email, args.token_file, args.admin_port, args.local_port, args.metrics_port)
        else:
            gateway.require_initialized()
            if cmd in multiuser.COMMANDS: multiuser.dispatch(gateway, sys.modules[__name__], args)
            elif cmd == "up": gateway.up()
            elif cmd == "down": gateway.compose("down", "--timeout", "60", capture=False)
            elif cmd == "status": gateway.compose("ps", capture=False)
            elif cmd in {"admin", "instructions"}: gateway.instructions(show_key=cmd == "admin")
            elif cmd == "login": gateway.login()
            elif cmd == "add-device": gateway.add_device(args.name, args.models)
            elif cmd == "rotate-device": gateway.rotate_device(args.name)
            elif cmd == "remove-device": gateway.remove_device(args.name)
            elif cmd == "show-device":
                item = gateway.device(args.name)
                info(f"Endpoint: {item['base_url']}\nGateway Key（敏感）: {item['token']}\nModels: {item['models']}")
            elif cmd == "doctor": gateway.doctor(args.external, args.device, args.user)
            elif cmd == "models": gateway.models(args.device, args.user)
            elif cmd == "smoke": gateway.smoke(args.device, args.model, args.live, args.user)
            elif cmd == "backup": gateway.backup(args.passphrase_file)
            elif cmd == "restore": gateway.restore(args.file, args.passphrase_file, args.yes)
            elif cmd == "upgrade": gateway.upgrade()
            elif cmd == "upgrade-cli": gateway.upgrade_cli()
            elif cmd == "rollback": gateway.rollback(args.yes)
            elif cmd == "logs":
                output = gateway.compose("logs", "--no-color", "--tail", "200", args.service)
                text = output.stdout.decode("utf-8", "replace")
                # Match known secrets as well as token-like patterns.
                for file in (gateway.root / "secrets").glob("*"):
                    if file.is_file() and not file.is_symlink():
                        text = text.replace(read_secret(file), "[REDACTED]")
                for file in (gateway.root / "devices").glob("*.key"):
                    text = text.replace(read_secret(file), "[REDACTED]")
                if multiuser.enabled(gateway.root):
                    for user in multiuser.load_users(gateway.root):
                        if user["token"]:
                            text = text.replace(user["token"], "[REDACTED]")
                info(redact(text))


if __name__ == "__main__":
    try:
        main()
    except (DeployError, OSError, ValueError, tarfile.TarError) as e:
        print("错误：" + redact(str(e)), file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n已中断；已有配置保留。用 status 检查，再按需继续。", file=sys.stderr)
        sys.exit(130)
