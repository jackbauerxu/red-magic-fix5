"""Scheduled, bounded snapshots of allowlisted public upstream repositories.

Only source archives and metadata are updated here. Archives are never extracted
or executed and never replace the kit adapters or a running upstream service.
TLS and fixed commit IDs establish the transport/source; stored SHA256 values
detect later corruption and are not publisher signatures.
"""
from __future__ import annotations

import datetime as dt
from contextlib import contextmanager
from contextvars import ContextVar
import gzip
import hashlib
import http.client
import json
import os
from pathlib import Path, PurePosixPath
import posixpath
import re
import shutil
import ssl
import stat
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

from provisioning.common import SetupError, json_object, lock, path, private_dir, read_private, write_json


FORMAT = "claude-gateway-source-cache-v1"
API_VERSION = "2026-03-10"
SHA = re.compile(r"[a-f0-9]{40}\Z")
DIGEST = re.compile(r"[a-f0-9]{64}\Z")
MAX_METADATA = 2 * 1024 * 1024
MAX_NODE_RELEASES = 4096
NODE_INDEX = "https://nodejs.org/dist/index.json"
NODE_RELEASE = re.compile(r"v(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})"
                          r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?\Z")
LEGACY_ARCHIVE = "github-api-v1"
CANONICAL_ARCHIVE = "codeload-canonical-v1"
MAX_ARCHIVE = 256 * 1024 * 1024
MAX_EXPANDED = 1024 * 1024 * 1024
MAX_MEMBERS = 100000
MAX_MEMBER = 256 * 1024 * 1024
DOWNLOAD_SECONDS = 600
CATALOG = {
    "magpie": {"repository": "yetone/magpie", "channel": "branch:main"},
    "claude_cage": {"repository": "Lee-xeo/Claude-Cage", "channel": "branch:main"},
    "agent_route": {"repository": "ryuu-restart/agent-route", "channel": "branch:master"},
    "cc_gateway": {"repository": "motiful/cc-gateway", "channel": "branch:main"},
    "claude_cleanup": {"repository": "suyuan2022/suyuan-skill", "channel": "branch:main"},
    "claude_channels": {"repository": "anthropics/claude-plugins-official", "channel": "branch:main"},
    "cc_desk": {"repository": "sun168567/cc-desk-tunnel", "channel": "branch:main"},
    "nginx": {"repository": "nginx/nginx", "channel": "default"},
    "cloudflared": {"repository": "cloudflare/cloudflared", "channel": "latest-release"},
    "caddy": {"repository": "caddyserver/caddy", "channel": "latest-release"},
    "docker_engine": {"repository": "moby/moby", "channel": "latest-release"},
    "docker_compose": {"repository": "docker/compose", "channel": "latest-release"},
    "claude_code": {"repository": "anthropics/claude-code", "channel": "latest-release"},
    "python": {"repository": "python/cpython", "channel": "default"},
    "node": {"repository": "nodejs/node", "channel": "latest-release"},
    "bun": {"repository": "oven-sh/bun", "channel": "latest-release"},
    "electron": {"repository": "electron/electron", "channel": "latest-release"},
}
LEGACY_COMPONENTS = ("magpie", "claude_cage", "agent_route", "cc_gateway")
PRE_CHANNEL_COMPONENTS = (*LEGACY_COMPONENTS, "claude_cleanup")
PRE_DESK_COMPONENTS = (*PRE_CHANNEL_COMPONENTS, "claude_channels")
DEFAULT_COMPONENTS = (*PRE_DESK_COMPONENTS, "cc_desk")
ALL_COMPONENTS = tuple(CATALOG)
COMPONENT_GENERATIONS = (LEGACY_COMPONENTS, PRE_CHANNEL_COMPONENTS, PRE_DESK_COMPONENTS, DEFAULT_COMPONENTS, ALL_COMPONENTS)
_CONFIGURED_PROXY = ContextVar("red_magic_public_source_proxy", default=None)


class SourceUpdateError(SetupError):
    def __init__(self, reason, *, retry_after=None):
        if not isinstance(reason, str) or not re.fullmatch(r"[a-z0-9_]{1,100}", reason):
            reason = "source_update_failed"
        self.reason = reason
        self.retry_after = retry_after
        super().__init__(reason)


def _component(value):
    if not isinstance(value, str) or value not in CATALOG:
        raise SourceUpdateError("source_component_not_allowlisted")
    return value


def _selection(components):
    if components is not None and not isinstance(components, (list, tuple)):
        raise SourceUpdateError("source_component_selection_invalid")
    values = list(DEFAULT_COMPONENTS if components is None else components)
    if (not values or any(not isinstance(value, str) for value in values)
            or len(values) > len(CATALOG) or len(set(values)) != len(values)):
        raise SourceUpdateError("source_component_selection_invalid")
    return [_component(value) for value in values]


def _utc(epoch=None):
    return dt.datetime.fromtimestamp(time.time() if epoch is None else epoch, dt.timezone.utc).isoformat()


def _initialize(directory):
    directory = private_dir(directory)
    marker = directory / "owner.json"
    raw = read_private(marker, missing=True)
    expected = {"schema": 1, "format": FORMAT}
    if raw is None:
        if any(item.name != ".installer.lock" for item in directory.iterdir()):
            raise SourceUpdateError("source_state_not_owned")
        write_json(marker, expected)
    elif json_object(raw) != expected:
        raise SourceUpdateError("source_state_not_owned")
    return directory


def _check_owner(directory):
    directory = path(directory)
    if json_object(read_private(directory / "owner.json")) != {"schema": 1, "format": FORMAT}:
        raise SourceUpdateError("source_state_not_owned")
    return directory


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _proxy_url(value):
    """Explicit HTTP CONNECT relay only; upstream HTTPS still owns TLS."""
    if not isinstance(value, str) or not 1 <= len(value) <= 2048 or any(ord(c) < 33 or ord(c) > 126 for c in value):
        raise SourceUpdateError("source_proxy_invalid")
    try:
        parsed = urllib.parse.urlsplit(value)
        port = parsed.port
    except ValueError:
        raise SourceUpdateError("source_proxy_invalid") from None
    if (parsed.scheme != "http" or not parsed.hostname or parsed.username is not None or parsed.password is not None
            or parsed.path not in {"", "/"} or parsed.query or parsed.fragment or port is None or not 1 <= port <= 65535
            or not re.fullmatch(r"[A-Za-z0-9.:[\]_-]+", parsed.netloc)):
        raise SourceUpdateError("source_proxy_invalid")
    return "http://" + parsed.netloc


def configure_transport(state_dir, *, proxy_url=None):
    """Bind a credential-free relay to this one owned public source cache.

    No environment proxy is adopted automatically. This setting never affects
    model providers, S3, customer conversations or arbitrary URLs. Returned
    diagnostics omit the relay's internal host/port.
    """
    proxy = None if proxy_url is None else _proxy_url(proxy_url)
    with lock(state_dir):
        directory = _initialize(state_dir)
        write_json(directory / "transport.json", {"schema": 1, "kind": "red-magic-public-source-transport-v1",
            "state_dir": str(directory), "uid": os.geteuid(), "http_connect_proxy": proxy})
    return {"status": "configured", "mode": "http_connect_proxy" if proxy else "direct",
            "environment_proxy_used": False, "tls_verification_required": True,
            "target_hosts": ["api.github.com", "codeload.github.com", "nodejs.org"],
            "node_index_only": True, "network_contacted": False}


def _transport_configuration(state_dir):
    directory = path(state_dir)
    if not directory.exists():
        return None
    _check_owner(directory)
    raw = read_private(directory / "transport.json", missing=True, maximum=8192)
    if raw is None:
        return None
    value = json_object(raw)
    if (set(value) != {"schema", "kind", "state_dir", "uid", "http_connect_proxy"}
            or type(value.get("schema")) is not int or value["schema"] != 1
            or value.get("kind") != "red-magic-public-source-transport-v1" or value.get("state_dir") != str(directory)
            or type(value.get("uid")) is not int or value["uid"] != os.geteuid()):
        raise SourceUpdateError("source_proxy_policy_invalid")
    proxy = value["http_connect_proxy"]
    if proxy is not None:
        _proxy_url(proxy)
    return value


def transport_status(state_dir):
    value = _transport_configuration(state_dir)
    if value is None:
        return {"status": "not_configured", "mode": "direct", "environment_proxy_used": False}
    proxy = value["http_connect_proxy"]
    return {"status": "configured", "mode": "http_connect_proxy" if proxy else "direct",
            "environment_proxy_used": False, "tls_verification_required": True}


@contextmanager
def _transport(directory):
    value = _transport_configuration(directory)
    proxy = value["http_connect_proxy"] if value is not None else None
    token = _CONFIGURED_PROXY.set(proxy)
    try:
        yield
    finally:
        _CONFIGURED_PROXY.reset(token)


class _ConfiguredProxy(urllib.request.ProxyHandler):
    def proxy_open(self, request, proxy, type):
        # Unlike an ambient ProxyHandler, an explicit per-cache route must not
        # be silently overridden by another process's NO_PROXY environment.
        chosen = urllib.parse.urlsplit(_proxy_url(proxy))
        if (request.type != "https" or request.host not in {"api.github.com", "codeload.github.com", "nodejs.org"}
                or request.host == "nodejs.org" and request.full_url != NODE_INDEX):
            raise SourceUpdateError("source_proxy_target_invalid")
        request.set_proxy(chosen.netloc, chosen.scheme)
        return None


def _open(url, headers):
    parsed = urllib.parse.urlsplit(url)
    if (parsed.scheme != "https" or parsed.hostname not in {"api.github.com", "codeload.github.com", "nodejs.org"}
            or parsed.username or parsed.password or parsed.port not in (None, 443) or parsed.fragment
            or parsed.query or any(ord(ch) < 33 for ch in url)
            or parsed.hostname == "nodejs.org" and url != NODE_INDEX):
        raise SourceUpdateError("source_download_url_invalid")
    request = urllib.request.Request(url, headers={"User-Agent": "claude-gateway-kit/4.2.0",
        "Accept-Encoding": "identity", "X-GitHub-Api-Version": API_VERSION, **headers})
    proxy = _CONFIGURED_PROXY.get()
    transport = _ConfiguredProxy({"https": proxy}) if proxy is not None else urllib.request.ProxyHandler({})
    opener = urllib.request.build_opener(transport,
        urllib.request.HTTPSHandler(context=ssl.create_default_context()), _NoRedirect())
    try:
        return opener.open(request, timeout=30)
    except urllib.error.HTTPError:
        raise
    except (OSError, ValueError, urllib.error.URLError):
        raise SourceUpdateError("source_network_unavailable") from None


def _http_error(error):
    code = error.code
    retry = error.headers.get("Retry-After")
    remaining = error.headers.get("X-RateLimit-Remaining")
    reset = error.headers.get("X-RateLimit-Reset")
    error.close()
    if code == 429 or code == 403 and (remaining == "0" or retry is not None):
        now = int(time.time())
        after = now + 60
        if isinstance(retry, str) and retry.isdecimal():
            after = now + max(60, int(retry))
        if remaining == "0" and isinstance(reset, str) and reset.isdecimal():
            after = max(after, int(reset))
        raise SourceUpdateError("github_rate_limited", retry_after=min(after, now + 86400))
    if code == 404:
        raise SourceUpdateError("github_resource_not_found")
    if code in (301, 302, 303, 307, 308):
        raise SourceUpdateError("source_unexpected_redirect")
    if code in (401, 403):
        raise SourceUpdateError("github_public_access_rejected")
    raise SourceUpdateError("github_http_error")


def _metadata(directory, url, *, plain_sha=False, json_array=False):
    """Use an ETag only with the exact request and a verified local body."""
    if json_array and (plain_sha or url != NODE_INDEX):
        raise SourceUpdateError("source_metadata_format_invalid")
    accept = "application/json" if json_array else "application/vnd.github.sha" if plain_sha else "application/vnd.github+json"
    cache = private_dir(directory / "api-cache") / (hashlib.sha256((url + "\n" + accept).encode()).hexdigest() + ".json")
    previous = None
    raw = read_private(cache, missing=True, maximum=MAX_METADATA * 2)
    if raw is not None:
        previous = json_object(raw)
        if (set(previous) != {"schema", "url", "accept", "etag", "body", "sha256"}
                or type(previous["schema"]) is not int or previous["schema"] != 1 or previous["url"] != url or previous["accept"] != accept
                or not isinstance(previous["body"], str)
                or hashlib.sha256(previous["body"].encode()).hexdigest() != previous["sha256"]):
            raise SourceUpdateError("source_metadata_cache_corrupt")
        if previous["etag"] is not None and (not isinstance(previous["etag"], str)
                or len(previous["etag"]) > 256 or any(ord(ch) < 32 for ch in previous["etag"])):
            raise SourceUpdateError("source_metadata_cache_corrupt")
    headers = {"Accept": accept}
    if previous and previous["etag"]:
        headers["If-None-Match"] = previous["etag"]
    try:
        with _open(url, headers) as response:
            if response.status != 200 or response.geturl() != url:
                raise SourceUpdateError("source_unexpected_response")
            if json_array and any(response.headers.get(name) is not None for name in ("Link", "Content-Range")):
                # This official catalog is a single complete document. If its
                # transport contract becomes paginated/ranged, require an
                # adapter instead of promoting a valid JSON prefix to latest.
                raise SourceUpdateError("source_node_index_incomplete")
            raw = response.read(MAX_METADATA + 1)
            if len(raw) > MAX_METADATA:
                raise SourceUpdateError("source_metadata_too_large")
            declared = response.headers.get("Content-Length")
            if declared is not None and (not declared.isascii() or not declared.isdecimal()
                                         or int(declared) != len(raw)):
                raise SourceUpdateError("source_metadata_size_mismatch")
            try:
                text = raw.decode("utf-8")
            except UnicodeError:
                raise SourceUpdateError("source_metadata_invalid") from None
            etag = response.headers.get("ETag")
            if etag is not None and (len(etag) > 256 or any(ord(ch) < 32 for ch in etag)):
                raise SourceUpdateError("source_etag_invalid")
    except http.client.IncompleteRead:
        raise SourceUpdateError("source_metadata_size_mismatch") from None
    except urllib.error.HTTPError as error:
        if error.code == 304:
            error.close()
            if previous is None or not previous["etag"]:
                raise SourceUpdateError("source_unexpected_not_modified") from None
            text, etag = previous["body"], previous["etag"]
        else:
            _http_error(error)
    if plain_sha:
        value = text.strip()
        if not SHA.fullmatch(value):
            raise SourceUpdateError("source_commit_invalid")
    else:
        try:
            if json_array:
                wrapped = json_object('{"items":' + text + '}')
                if set(wrapped) != {"items"} or not isinstance(wrapped["items"], list):
                    raise SetupError("unsupported array")
                value = wrapped["items"]
            else:
                value = json_object(text)
        except SetupError:
            raise SourceUpdateError("source_metadata_invalid") from None
    write_json(cache, {"schema": 1, "url": url, "accept": accept, "etag": etag,
                       "body": text, "sha256": hashlib.sha256(text.encode()).hexdigest()})
    return value


def _ref(value):
    if (not isinstance(value, str) or not 1 <= len(value) <= 200
            or not re.fullmatch(r"[A-Za-z0-9._/+\-]+", value)
            or ".." in value or value.startswith(("/", "-")) or value.endswith("/")):
        raise SourceUpdateError("source_ref_invalid")
    return value


def _node_stable_release(directory):
    """Select from the complete official, non-paginated distribution catalog.

    No response prefix or bounded GitHub release page is called globally latest.
    Any body/entry bound, malformed entry or absent source distribution blocks
    selection. This is source discovery, not permission to replace Desk's Node.
    """
    releases = _metadata(directory, NODE_INDEX, json_array=True)
    if not isinstance(releases, list) or not 1 <= len(releases) <= MAX_NODE_RELEASES:
        raise SourceUpdateError("source_node_index_incomplete")
    seen, stable = set(), []
    for release in releases:
        if not isinstance(release, dict):
            raise SourceUpdateError("source_node_index_invalid")
        tag = _ref(release.get("version"))
        version = NODE_RELEASE.fullmatch(tag)
        date, files = release.get("date"), release.get("files")
        if (version is None or tag in seen or not isinstance(date, str)
                or not re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", date)
                or not isinstance(files, list) or not 1 <= len(files) <= 64
                or any(not isinstance(name, str) or not re.fullmatch(r"[a-z0-9_-]{1,64}", name) for name in files)
                or len(set(files)) != len(files)):
            raise SourceUpdateError("source_node_index_invalid")
        try:
            dt.date.fromisoformat(date)
        except ValueError:
            raise SourceUpdateError("source_node_index_invalid") from None
        seen.add(tag)
        if version.group(4) is None:
            stable.append((tuple(int(part) for part in version.group(1, 2, 3)), tag, files))
    if not stable:
        raise SourceUpdateError("source_node_stable_release_unavailable")
    _, tag, files = max(stable, key=lambda row: row[0])
    if "src" not in files:
        raise SourceUpdateError("source_node_latest_source_unavailable")
    return tag, {"release_selection": "highest_stable_semver_from_complete_node_index",
                 "release_catalog": NODE_INDEX, "release_catalog_entries": len(releases),
                 "release_catalog_complete": True}


def _discover(component, directory, channel=None):
    component = _component(component)
    record = CATALOG[component]
    repository = record["repository"]
    channel = record["channel"] if channel is None else channel
    base = "https://api.github.com/repos/" + repository
    tag = None
    selection = {}
    if component == "node" and channel == "latest-release":
        ref, selection = _node_stable_release(directory)
        tag = ref
    elif channel == "latest-release":
        document = _metadata(directory, base + "/releases/latest")
        if document.get("draft") is not False or document.get("prerelease") is not False:
            raise SourceUpdateError("source_release_not_stable")
        ref = tag = _ref(document.get("tag_name"))
        # Some upstreams expose alpha/nightly tags through releases/latest
        # while GitHub's prerelease flag is false. A release endpoint is not a
        # stable-runtime contract; reject an explicitly unstable tag as well.
        if re.search(r"(?:^|[._-])(?:alpha|beta|rc|pre|preview|nightly|canary|dev)(?:[._-]|[0-9]|$)", tag, re.IGNORECASE):
            raise SourceUpdateError("source_release_not_stable")
    elif channel == "default":
        document = _metadata(directory, base)
        if (not isinstance(document.get("full_name"), str)
                or document["full_name"].lower() != repository.lower() or document.get("private") is not False):
            raise SourceUpdateError("source_repository_identity_changed")
        ref = _ref(document.get("default_branch"))
    elif isinstance(channel, str) and channel.startswith("branch:"):
        ref = _ref(channel.removeprefix("branch:"))
    else:
        raise SourceUpdateError("source_channel_invalid")
    commit = _metadata(directory, base + "/commits/" + urllib.parse.quote(ref, safe=""), plain_sha=True)
    return {"component": component, "repository": repository, "channel": channel,
            "ref": ref, "tag": tag, "commit": commit, "checked_at": _utc(),
            "runtime_applied": False, "publisher_signature_verified": False, **selection}


def _backoff(directory):
    raw = read_private(directory / "backoff.json", missing=True)
    if raw is None:
        return None
    value = json_object(raw)
    after = value.get("retry_after")
    if (set(value) != {"schema", "retry_after"} or type(value["schema"]) is not int or value["schema"] != 1
            or type(after) is not int or after < 0):
        raise SourceUpdateError("source_backoff_state_corrupt")
    return after if after > time.time() else None


def discover(component, state_dir, *, channel=None):
    """Resolve one public repository ref; this does not download or deploy it."""
    with lock(state_dir):
        directory = _initialize(state_dir)
        after = _backoff(directory)
        if after:
            raise SourceUpdateError("github_rate_limited", retry_after=after)
        try:
            with _transport(directory):
                return _discover(component, directory, channel)
        except SourceUpdateError as error:
            if error.retry_after:
                write_json(directory / "backoff.json", {"schema": 1, "retry_after": error.retry_after})
            raise


def _archive_location(repository, commit, location):
    if not isinstance(location, str):
        raise SourceUpdateError("source_archive_redirect_invalid")
    allowed = {"https://codeload.github.com/" + repository + "/legacy.tar.gz/" + commit,
               "https://codeload.github.com/" + repository + "/tar.gz/" + commit}
    if location not in allowed:
        raise SourceUpdateError("source_archive_redirect_invalid")
    return location


def _download_archive(target, repository, commit):
    canonical = repository == CATALOG["cc_desk"]["repository"]
    url = ("https://codeload.github.com/" + repository + "/tar.gz/" + commit if canonical
           else "https://api.github.com/repos/" + repository + "/tarball/" + commit)
    response = None
    try:
        try:
            response = _open(url, {"Accept": "application/octet-stream" if canonical else "application/vnd.github+json"})
        except urllib.error.HTTPError as error:
            if not canonical and error.code in (302, 307):
                location = error.headers.get("Location")
                error.close()
                url = _archive_location(repository, commit, location)
                response = _open(url, {"Accept": "application/octet-stream"})
            else:
                _http_error(error)
        with response:
            if response.status != 200 or response.geturl() != url:
                raise SourceUpdateError("source_archive_response_invalid")
            declared = response.headers.get("Content-Length")
            if declared is not None and (not declared.isdecimal() or int(declared) > MAX_ARCHIVE):
                raise SourceUpdateError("source_archive_too_large")
            started = time.monotonic()
            total, checksum = 0, hashlib.sha256()
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as stream:
                while True:
                    if time.monotonic() - started > DOWNLOAD_SECONDS:
                        raise SourceUpdateError("source_archive_download_timeout")
                    chunk = response.read(128 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_ARCHIVE:
                        raise SourceUpdateError("source_archive_too_large")
                    stream.write(chunk)
                    checksum.update(chunk)
                stream.flush()
                os.fsync(stream.fileno())
            if total == 0 or declared is not None and total != int(declared):
                raise SourceUpdateError("source_archive_size_mismatch")
            return total, checksum.hexdigest()
    except urllib.error.HTTPError as error:
        _http_error(error)
    except http.client.IncompleteRead:
        raise SourceUpdateError("source_archive_size_mismatch") from None
    except (OSError, ValueError, urllib.error.URLError):
        raise SourceUpdateError("source_archive_download_failed") from None


class _LimitedReader:
    def __init__(self, stream):
        self.stream = stream
        self.total = 0

    def read(self, size=-1):
        amount = 128 * 1024 if size < 0 else min(size, 128 * 1024)
        value = self.stream.read(amount)
        self.total += len(value)
        if self.total > MAX_EXPANDED + MAX_MEMBERS * 2048:
            raise SourceUpdateError("source_archive_expansion_limit")
        return value


def _validate_archive(archive, repository, commit):
    prefixes = (repository.replace("/", "-") + "-", repository.split("/")[1] + "-")
    seen, ancestors, links, root, count, total = {}, set(), {}, None, 0, 0
    digest = hashlib.sha256()
    try:
        with gzip.open(archive, "rb") as compressed:
            limited = _LimitedReader(compressed)
            with tarfile.open(fileobj=limited, mode="r|") as tar:
                for entry in tar:
                    count += 1
                    name = entry.name.rstrip("/")
                    member = PurePosixPath(name)
                    if (count > MAX_MEMBERS or len(name.encode("utf-8")) > 1024 or not name
                            or member.is_absolute() or name.startswith("/") or "\\" in name
                            or any(ord(ch) < 32 or ord(ch) == 127 for ch in name)
                            or any(part in ("", ".", "..") for part in name.split("/"))
                            or name in seen or not (entry.isdir() or entry.isfile() or entry.issym())
                            or entry.islnk() or entry.sparse is not None):
                        raise SourceUpdateError("source_archive_member_rejected")
                    if root is None:
                        root = member.parts[0]
                        prefix = next((prefix for prefix in prefixes if root.startswith(prefix)), "")
                        suffix = root[len(prefix):] if prefix else ""
                        if not re.fullmatch(r"[a-f0-9]{7,40}", suffix) or not commit.startswith(suffix):
                            raise SourceUpdateError("source_archive_identity_invalid")
                    if member.parts[0] != root:
                        raise SourceUpdateError("source_archive_multiple_roots")
                    kind = "file" if entry.isfile() else "symlink" if entry.issym() else "directory"
                    if any(seen.get(parent.as_posix()) not in (None, "directory") for parent in member.parents):
                        raise SourceUpdateError("source_archive_prefix_conflict")
                    if kind != "directory" and name in ancestors:
                        raise SourceUpdateError("source_archive_prefix_conflict")
                    seen[name] = kind
                    ancestors.update(parent.as_posix() for parent in member.parents if parent != PurePosixPath("."))
                    link_target = None
                    if entry.issym():
                        link = entry.linkname
                        if (not isinstance(link, str) or not link or len(link.encode("utf-8")) > 1024
                                or link.startswith("/") or "\\" in link
                                or any(ord(ch) < 32 or ord(ch) == 127 for ch in link)):
                            raise SourceUpdateError("source_archive_symlink_rejected")
                        resolved = posixpath.normpath(posixpath.join(member.parent.as_posix(), link))
                        if resolved != root and not resolved.startswith(root + "/"):
                            raise SourceUpdateError("source_archive_symlink_rejected")
                        # Retain original link bytes only inside the inert
                        # archive; no symlink is created on the local disk.
                        link_target = link
                        links[name] = link
                    if entry.size < 0 or entry.size > MAX_MEMBER:
                        raise SourceUpdateError("source_archive_member_too_large")
                    if not entry.isfile() and entry.size != 0:
                        raise SourceUpdateError("source_archive_member_rejected")
                    total += entry.size
                    if total > MAX_EXPANDED:
                        raise SourceUpdateError("source_archive_expansion_limit")
                    content = hashlib.sha256()
                    if entry.isfile():
                        with tar.extractfile(entry) as stream:
                            consumed = 0
                            while True:
                                chunk = stream.read(128 * 1024)
                                if not chunk:
                                    break
                                consumed += len(chunk)
                                content.update(chunk)
                        if consumed != entry.size:
                            raise SourceUpdateError("source_archive_member_truncated")
                    normalized = {"name": name, "type": kind, "link_target": link_target,
                                  "size": entry.size, "sha256": content.hexdigest()}
                    digest.update((json.dumps(normalized, sort_keys=True, separators=(",", ":")) + "\n").encode())
            # Verify the gzip trailer/CRC and bound any post-tar padding. No
            # archive data is extracted, including confined symlink entries.
            while True:
                padding = limited.read(128 * 1024)
                if not padding:
                    break
                if padding.strip(b"\0"):
                    raise SourceUpdateError("source_archive_trailing_data")
    except SourceUpdateError:
        raise
    except (OSError, EOFError, ValueError, tarfile.TarError, UnicodeError):
        raise SourceUpdateError("source_archive_invalid") from None
    if count < 2 or total == 0:
        raise SourceUpdateError("source_archive_empty")
    # A lexically confined target could still escape through another symlink
    # followed by '..'. Resolve archive-known link chains without touching the
    # host filesystem; reject loops and excessive indirection as well.
    for name, target in links.items():
        stack = list(PurePosixPath(name).parent.parts)
        pending = target.split("/")
        steps = 0
        while pending:
            steps += 1
            if steps > 1024:
                raise SourceUpdateError("source_archive_symlink_rejected")
            part = pending.pop(0)
            if part in ("", "."):
                continue
            if part == "..":
                if len(stack) <= 1:
                    raise SourceUpdateError("source_archive_symlink_rejected")
                stack.pop()
                continue
            candidate = "/".join([*stack, part])
            if candidate in links:
                pending = links[candidate].split("/") + pending
            else:
                stack.append(part)
    return {"member_count": count, "expanded_bytes": total, "retained_links": len(links),
            "content_tree_sha256": digest.hexdigest()}


def _pointer(directory, component):
    target = directory / "repositories" / component / "current.json"
    raw = read_private(target, missing=True)
    if raw is None:
        return {"schema": 1, "component": component, "repository": CATALOG[component]["repository"],
                "current": None, "previous": None}
    value = json_object(raw)
    fields = {"schema", "component", "repository", "current", "previous"}
    schema = value.get("schema")
    if schema == 2:
        fields.add("archive_representations")
    if (set(value) != fields
            or type(schema) is not int or schema not in (1, 2) or value["component"] != component
            or value["repository"] != CATALOG[component]["repository"]
            or any(item is not None and (not isinstance(item, str) or not SHA.fullmatch(item))
                   for item in (value["current"], value["previous"]))
            or value["current"] is not None and value["current"] == value["previous"]):
        raise SourceUpdateError("source_pointer_corrupt")
    if schema == 2:
        representations = value["archive_representations"]
        retained = {value["current"], value["previous"]} - {None}
        if (component != "cc_desk" or not isinstance(representations, dict) or set(representations) != retained
                or any(kind not in (LEGACY_ARCHIVE, CANONICAL_ARCHIVE) for kind in representations.values())):
            raise SourceUpdateError("source_pointer_corrupt")
    return value


def _representation(pointer, commit):
    return pointer.get("archive_representations", {}).get(commit, LEGACY_ARCHIVE)


def _generation_root(directory, component, representation):
    if (representation not in (LEGACY_ARCHIVE, CANONICAL_ARCHIVE)
            or representation == CANONICAL_ARCHIVE and component != "cc_desk"):
        raise SourceUpdateError("source_archive_representation_invalid")
    return path(directory / "repositories" / component /
                ("canonical-generations" if representation == CANONICAL_ARCHIVE else "generations"))


def _generation(directory, component, commit, *, representation=None):
    if representation is None:
        representation = _representation(_pointer(directory, component), commit)
    folder = path(_generation_root(directory, component, representation) / commit)
    info = folder.stat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise SourceUpdateError("source_generation_properties_changed")
    receipt = json_object(read_private(folder / "receipt.json"))
    expected_fields = {"schema", "component", "repository", "commit", "archive_bytes", "archive_sha256",
                       "created_at", "publisher_signature_verified", "runtime_applied", "member_count",
                       "expanded_bytes", "content_tree_sha256", "retained_links"}
    if (set(receipt) != expected_fields or type(receipt.get("schema")) is not int
            or receipt.get("schema") != 1 or receipt.get("component") != component
            or receipt.get("repository") != CATALOG[component]["repository"] or receipt.get("commit") != commit
            or not isinstance(receipt.get("archive_sha256"), str) or not DIGEST.fullmatch(receipt["archive_sha256"])
            or not isinstance(receipt.get("content_tree_sha256"), str) or not DIGEST.fullmatch(receipt["content_tree_sha256"])
            or type(receipt.get("archive_bytes")) is not int or not 1 <= receipt["archive_bytes"] <= MAX_ARCHIVE
            or type(receipt.get("member_count")) is not int or not 2 <= receipt["member_count"] <= MAX_MEMBERS
            or type(receipt.get("retained_links")) is not int or not 0 <= receipt["retained_links"] <= receipt["member_count"]
            or type(receipt.get("expanded_bytes")) is not int or not 1 <= receipt["expanded_bytes"] <= MAX_EXPANDED
            or not isinstance(receipt.get("created_at"), str) or len(receipt["created_at"]) > 64
            or receipt.get("publisher_signature_verified") is not False or receipt.get("runtime_applied") is not False
            or {item.name for item in folder.iterdir()} != {"receipt.json", "source.tar.gz"}):
        raise SourceUpdateError("source_generation_corrupt")
    target = path(folder / "source.tar.gz")
    before = target.lstat()
    if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.geteuid()
            or before.st_mode & 0o077 or before.st_nlink != 1 or before.st_size != receipt["archive_bytes"]):
        raise SourceUpdateError("source_archive_properties_changed")
    fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    checksum = hashlib.sha256()
    with os.fdopen(fd, "rb") as stream:
        after = os.fstat(stream.fileno())
        if (before.st_ino, before.st_dev) != (after.st_ino, after.st_dev):
            raise SourceUpdateError("source_archive_changed_during_read")
        for chunk in iter(lambda: stream.read(128 * 1024), b""):
            checksum.update(chunk)
    if checksum.hexdigest() != receipt["archive_sha256"]:
        raise SourceUpdateError("source_archive_checksum_mismatch")
    return {**receipt, "source_archive": str(target), "archive_representation": representation}


def _sync_directory(directory):
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _prune(directory, component, pointer):
    """Remove only complete, validated, unreferenced cache generations."""
    retained = {pointer["current"], pointer["previous"]}
    failed = False
    representations = (LEGACY_ARCHIVE, CANONICAL_ARCHIVE) if component == "cc_desk" else (LEGACY_ARCHIVE,)
    for representation in representations:
        generations = _generation_root(directory, component, representation)
        if not generations.exists():
            continue
        for item in generations.iterdir():
            # Retain old and canonical bytes for the current/previous commits.
            # A format migration never overwrites the previous representation.
            if item.name in retained:
                continue
            if not SHA.fullmatch(item.name):
                failed = True
                continue
            try:
                _generation(directory, component, item.name, representation=representation)
                shutil.rmtree(item)
            except (SetupError, OSError):
                failed = True
    return "unrecognized_cache_preserved" if failed else None


def _sync_one(directory, component, progress):
    pointer = _pointer(directory, component)
    if pointer["current"]:
        _generation(directory, component, pointer["current"])
    if pointer["previous"]:
        _generation(directory, component, pointer["previous"])
    discovered = _discover(component, directory)
    commit = discovered["commit"]
    repositories = private_dir(directory / "repositories")
    component_dir = private_dir(repositories / component)
    representation = CANONICAL_ARCHIVE if component == "cc_desk" else LEGACY_ARCHIVE
    generations = private_dir(_generation_root(directory, component, representation))
    target = generations / commit
    if target.exists():
        receipt = _generation(directory, component, commit, representation=representation)
    else:
        if shutil.disk_usage(generations).free < MAX_ARCHIVE + 16 * 1024 * 1024:
            raise SourceUpdateError("source_cache_disk_space_insufficient")
        if progress:
            progress("同步上游源码：" + component + " @ " + commit[:12])
        staging = Path(tempfile.mkdtemp(prefix=".source-stage-", dir=generations))
        try:
            size, digest = _download_archive(staging / "source.tar.gz", discovered["repository"], commit)
            checked = _validate_archive(staging / "source.tar.gz", discovered["repository"], commit)
            receipt = {"schema": 1, "component": component, "repository": discovered["repository"],
                       "commit": commit, "archive_bytes": size, "archive_sha256": digest,
                       "created_at": _utc(), "publisher_signature_verified": False,
                       "runtime_applied": False, **checked}
            write_json(staging / "receipt.json", receipt)
            _sync_directory(staging)
            if target.exists():
                raise SourceUpdateError("source_generation_appeared_during_publish")
            os.rename(staging, target)
            _sync_directory(generations)
        finally:
            if staging.exists():
                shutil.rmtree(staging)
        receipt = _generation(directory, component, commit, representation=representation)
    changed_commit = pointer["current"] != commit
    changed_representation = (component == "cc_desk" and
                              _representation(pointer, commit) != representation)
    if changed_commit or changed_representation:
        before = pointer
        pointer = dict(pointer)
        if changed_commit:
            pointer["previous"], pointer["current"] = pointer["current"], commit
        if component == "cc_desk":
            pointer["schema"] = 2
            pointer["archive_representations"] = {
                retained: representation if retained == commit else _representation(before, retained)
                for retained in (pointer["current"], pointer["previous"]) if retained is not None}
        write_json(directory / "repositories" / component / "current.json", pointer)
    cleanup = _prune(directory, component, pointer)
    return {**discovered, "status": "updated" if changed_commit or changed_representation else "unchanged",
            "source_archive": receipt["source_archive"], "archive_sha256": receipt["archive_sha256"],
            "archive_bytes": receipt["archive_bytes"], "previous_commit": pointer["previous"],
            "archive_representation": representation,
            "archive_representation_migrated": bool(changed_representation and not changed_commit),
            "retained_links": receipt["retained_links"],
            "retention_limit": 2, "retained_generations": len({pointer["current"], pointer["previous"]} - {None}),
            "retained_archive_limit": 4 if component == "cc_desk" else 2,
            "cleanup_warning": cleanup, "archive_extracted": False}


def sync_sources(state_dir, components=None, *, progress=None):
    """Fetch new fixed-commit archives, preserving the active cache on failure.

    The result may be partial. An error never means up-to-date, and source
    activation never means a running service or local kit has been upgraded.
    """
    selected = _selection(components)
    with lock(state_dir):
        directory = _initialize(state_dir)
        results = []
        for component in selected:
            try:
                after = _backoff(directory)
                if after:
                    raise SourceUpdateError("github_rate_limited", retry_after=after)
                with _transport(directory):
                    item = _sync_one(directory, component, progress)
            except (SetupError, OSError, ValueError) as error:
                reason = error.reason if isinstance(error, SourceUpdateError) else "source_local_state_invalid"
                retry_after = error.retry_after if isinstance(error, SourceUpdateError) else None
                if retry_after:
                    write_json(directory / "backoff.json", {"schema": 1, "retry_after": retry_after})
                item = {"component": component, "repository": CATALOG[component]["repository"],
                        "status": "error", "reason": reason, "retry_after": retry_after,
                        "runtime_applied": False, "previous_cache_preserved": True}
            results.append(item)
        errors = sum(item["status"] == "error" for item in results)
        report = {"schema": 1, "status": "failed" if errors == len(results) else "partial" if errors else "synced",
                  "checked_at": _utc(), "results": results, "runtime_applied": False}
        write_json(directory / "last-run.json", report)
        return report


def status(state_dir):
    """Read and validate cached snapshots without a network request."""
    if not path(state_dir).exists():
        return {"schema": 1, "status": "not_configured", "results": [], "last_run": None,
                "remote_checked": False, "runtime_applied": False}
    directory = _check_owner(state_dir)
    result = []
    repositories = directory / "repositories"
    for component in CATALOG:
        if not (repositories / component / "current.json").exists():
            continue
        try:
            pointer = _pointer(directory, component)
            current = _generation(directory, component, pointer["current"]) if pointer["current"] else None
            if pointer["previous"]:
                _generation(directory, component, pointer["previous"])
            result.append({"component": component, "repository": CATALOG[component]["repository"],
                           "status": "cached" if current else "not_cached", "current_commit": pointer["current"],
                           "previous_commit": pointer["previous"],
                           "source_archive": current["source_archive"] if current else None,
                           "runtime_applied": False})
        except (SetupError, OSError, ValueError):
            result.append({"component": component, "repository": CATALOG[component]["repository"],
                           "status": "error", "reason": "source_local_state_invalid", "runtime_applied": False})
    raw = read_private(directory / "last-run.json", missing=True)
    return {"schema": 1, "status": "error" if any(item["status"] == "error" for item in result) else "cached", "results": result,
            "last_run": json_object(raw) if raw is not None else None, "remote_checked": False,
            "runtime_applied": False}


def snapshot(state_dir, component, *, commit=None, require_current=True):
    """Return a revalidated immutable candidate, never an executable checkout.

    Compatibility consumers bind both the commit and archive digest. A cache
    rotation or eviction cannot silently substitute another candidate between
    discovery and validation. This read-only operation does not create a lock
    file or contact an upstream; writers publish complete generations first.
    """
    component = _component(component)
    directory = _check_owner(state_dir)
    before = _pointer(directory, component)
    chosen = before["current"] if commit is None else commit
    if not isinstance(chosen, str) or not SHA.fullmatch(chosen):
        raise SourceUpdateError("source_candidate_not_cached")
    if require_current and chosen != before["current"]:
        raise SourceUpdateError("source_candidate_no_longer_current")
    result = _generation(directory, component, chosen)
    if _pointer(directory, component) != before:
        raise SourceUpdateError("source_pointer_changed_during_snapshot")
    return {**result, "current_commit": before["current"], "archive_extracted": False}


def rollback(state_dir, component):
    """Restore the previous source cache; installed programs are unaffected."""
    component = _component(component)
    with lock(state_dir):
        directory = _check_owner(state_dir)
        pointer = _pointer(directory, component)
        if not pointer["current"] or not pointer["previous"]:
            raise SourceUpdateError("source_previous_generation_unavailable")
        _generation(directory, component, pointer["current"])
        previous = _generation(directory, component, pointer["previous"])
        pointer["current"], pointer["previous"] = pointer["previous"], pointer["current"]
        write_json(directory / "repositories" / component / "current.json", pointer)
        return {"component": component, "repository": CATALOG[component]["repository"],
                "status": "rolled_back", "current_commit": pointer["current"],
                "previous_commit": pointer["previous"], "source_archive": previous["source_archive"],
                "runtime_applied": False}
