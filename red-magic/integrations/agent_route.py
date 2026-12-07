#!/usr/bin/env python3
"""Independent AgentRoute data adapter; it never changes a running proxy.

This implementation uses the published JSON/data contracts. It does not embed
AgentRoute program code. Downloaded datasets keep their upstream licences.
"""

from contextlib import contextmanager
from datetime import datetime, timezone
import argparse
import hashlib
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import shutil
import stat
import sys
import tempfile
import unicodedata
import urllib.error
import urllib.parse
import urllib.request

try:
    from integrations import claude_routing
except ModuleNotFoundError as exc:
    # Keep the historical direct-script entry working outside the source root.
    if exc.name != "integrations":
        raise
    import claude_routing


REPOSITORY = "ryuu-restart/agent-route"
DEFAULT_RELEASE_SHA = "8f42b5cf023c51bb04f62cea505bfb6eea9a49e1"
AUDITED_MANIFEST_SHA256 = "b6d78b79aa554f7b6ceabf08491d1267c67fdee480b9563f34e10bc417ec02de"
RAW_BASE = "https://raw.githubusercontent.com/" + REPOSITORY + "/"
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_TOTAL_BYTES = 64 * 1024 * 1024
MAX_MANIFEST_FILES = 256
TIMEOUT_SECONDS = 30
FRESHNESS_SECONDS = 48 * 60 * 60
FUTURE_TOLERANCE_SECONDS = 300
SHA_PATTERN = re.compile(r"[a-f0-9]{40}\Z")
DIGEST_PATTERN = re.compile(r"[a-f0-9]{64}\Z")
PATH_SEGMENT = re.compile(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*\Z")
DOMAIN_PATTERN = re.compile(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*\Z")
DATASETS = {
    "private": ("DIRECT", "domain"),
    "reject": ("REJECT", "domain"),
    "proxy": ("PROXY", "domain"),
    "direct": ("DIRECT", "domain"),
    "cn-ip": ("DIRECT", "ipcidr"),
}
ROOT_NOTICES = ("LICENSE", "NOTICE.md", "sources.json")
CLAUDE_RENDERER_VERSION = 1
WINDOWS_RESERVED_NAMES = {"CON", "PRN", "AUX", "NUL", *(
    prefix + str(number) for prefix in ("COM", "LPT") for number in range(1, 10)
)}


class AgentRouteError(Exception):
    """A rejected input, download, or local cache operation."""


def _digest(data):
    return hashlib.sha256(data).hexdigest()


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise AgentRouteError("duplicate_json_key")
        result[key] = value
    return result


def _reject_constant(value):
    raise AgentRouteError("non_finite_json_number")


def _json(data):
    try:
        return json.loads(data, object_pairs_hook=_unique_object,
                          parse_constant=_reject_constant)
    except (ValueError, UnicodeError, RecursionError) as exc:
        raise AgentRouteError("invalid_json") from exc


def _json_bytes(value):
    return (json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2,
                       allow_nan=False) + "\n").encode("utf-8")


def _release_sha(value):
    if not isinstance(value, str) or not SHA_PATTERN.fullmatch(value):
        raise AgentRouteError("invalid_release_sha")
    return value


def _relative_path(value):
    if (not isinstance(value, str) or len(value) > 240
            or not value or any(not PATH_SEGMENT.fullmatch(part)
                               for part in value.split("/"))):
        raise AgentRouteError("unsafe_manifest_path")
    if any(part.endswith(".") or part.split(".")[0].upper() in WINDOWS_RESERVED_NAMES
           for part in value.split("/")):
        raise AgentRouteError("unsafe_manifest_path")
    return value


def _no_symlinks(path):
    path = Path(path).absolute()
    current = Path(path.anchor)
    for part in path.parts[1:]:
        current /= part
        try:
            info = current.lstat()
            mode = info.st_mode
        except FileNotFoundError:
            continue
        if (stat.S_ISLNK(mode) or getattr(info, "st_file_attributes", 0)
                & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)):
            raise AgentRouteError("symlink_path_rejected")
        if current != path and not stat.S_ISDIR(mode):
            raise AgentRouteError("non_directory_parent")
    return path


def _read_file(path):
    path = _no_symlinks(path)
    if not stat.S_ISREG(path.lstat().st_mode):
        raise AgentRouteError("invalid_cached_file")
    flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
             | getattr(os, "O_NONBLOCK", 0))
    descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "rb") as handle:
        info = os.fstat(handle.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_FILE_BYTES:
            raise AgentRouteError("invalid_cached_file")
        content = handle.read(MAX_FILE_BYTES + 1)
    if not content or len(content) > MAX_FILE_BYTES:
        raise AgentRouteError("invalid_cached_file")
    return content


def _write_file(path, content):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with path.open("xb") as handle:
        if os.name == "posix":
            os.fchmod(handle.fileno(), 0o600)
        handle.write(content)
        handle.flush()
        os.fsync(handle.fileno())


def _sync_directory(path):
    if os.name != "posix":
        return
    try:
        descriptor = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)
    except OSError:
        # Some filesystems do not provide directory fsync; rename is still atomic.
        pass


@contextmanager
def _locked(state_dir):
    root = _no_symlinks(state_dir)
    root.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not root.is_dir():
        raise AgentRouteError("state_directory_required")
    if os.name == "posix" and root.stat().st_mode & 0o022:
        raise AgentRouteError("state_directory_must_not_be_group_or_world_writable")
    lock_path = _no_symlinks(root / ".lock")
    if lock_path.exists() and not stat.S_ISREG(lock_path.lstat().st_mode):
        raise AgentRouteError("invalid_lock_file")
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    descriptor = os.open(lock_path, flags, 0o600)
    with os.fdopen(descriptor, "r+b") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise AgentRouteError("invalid_lock_file")
        if os.fstat(handle.fileno()).st_size == 0:
            handle.write(b"0")
            handle.flush()
        handle.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError as exc:
            raise AgentRouteError("state_busy") from exc
        try:
            yield root
        finally:
            if os.name == "nt":
                import msvcrt
                handle.seek(0)
                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)


def _state(root):
    pointer = _no_symlinks(root / "current.json")
    if not pointer.exists():
        return {"schema_version": 1, "current": None, "previous": None, "held": None}
    state = _json(_read_file(pointer))
    if (not isinstance(state, dict) or type(state.get("schema_version")) is not int
            or state["schema_version"] != 1
            or any(key not in state for key in ("current", "previous", "held"))):
        raise AgentRouteError("invalid_state_pointer")
    for name in ("current", "previous", "held"):
        if state[name] is not None:
            _release_sha(state[name])
    if state["current"] is None and (state["previous"] or state["held"]):
        raise AgentRouteError("invalid_state_pointer")
    if state["current"] and state["current"] == state["previous"]:
        raise AgentRouteError("invalid_state_pointer")
    if state["held"] is not None and state["held"] != state["previous"]:
        raise AgentRouteError("invalid_state_pointer")
    return state


def _commit_pointer(root, state):
    _no_symlinks(root / "current.json")
    descriptor, name = tempfile.mkstemp(prefix=".pointer-", dir=root)
    temporary = Path(name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(_json_bytes(state))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, root / "current.json")
        _sync_directory(root)
    finally:
        temporary.unlink(missing_ok=True)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, request, fp, code, message, headers, new_url):
        return None


def download(url):
    """Fetch a fixed-SHA raw URL, never a URL chosen by downloaded metadata."""
    prefix = urllib.parse.urlsplit(RAW_BASE)
    parsed = urllib.parse.urlsplit(url)
    if (parsed.scheme != "https" or parsed.netloc != prefix.netloc
            or parsed.query or parsed.fragment or not parsed.path.startswith(prefix.path)):
        raise AgentRouteError("download_origin_rejected")
    relative = parsed.path[len(prefix.path):]
    pieces = relative.split("/", 1)
    if len(pieces) != 2:
        raise AgentRouteError("invalid_download_path")
    _release_sha(pieces[0])
    _relative_path(pieces[1])
    opener = urllib.request.build_opener(_NoRedirect())
    request = urllib.request.Request(url, headers={
        "User-Agent": "claude-gateway-kit-agentroute/1",
        "Accept-Encoding": "identity",
    })
    try:
        with opener.open(request, timeout=TIMEOUT_SECONDS) as response:
            if response.getcode() != 200 or response.geturl() != url:
                raise AgentRouteError("download_status_or_redirect_rejected")
            if response.headers.get("Content-Encoding", "identity").lower() != "identity":
                raise AgentRouteError("encoded_download_rejected")
            declared = response.headers.get("Content-Length")
            if declared is not None:
                if not declared.isdecimal() or not 0 < int(declared) <= MAX_FILE_BYTES:
                    raise AgentRouteError("download_size_invalid")
            content = response.read(MAX_FILE_BYTES + 1)
            if not content or len(content) > MAX_FILE_BYTES:
                raise AgentRouteError("download_size_invalid")
            if declared is not None and len(content) != int(declared):
                raise AgentRouteError("download_truncated")
            return content
    except urllib.error.HTTPError as exc:
        exc.close()
        raise AgentRouteError("download_http_" + str(exc.code)) from exc
    except (urllib.error.URLError, http.client.HTTPException, TimeoutError) as exc:
        raise AgentRouteError("download_failed") from exc


def _clock(now=None):
    value = now if now is not None else datetime.now(timezone.utc)
    if not isinstance(value, datetime) or value.tzinfo is None:
        raise AgentRouteError("timezone_aware_clock_required")
    return value


def _manifest(raw, release_sha, now):
    if release_sha == DEFAULT_RELEASE_SHA and _digest(raw) != AUDITED_MANIFEST_SHA256:
        raise AgentRouteError("audited_manifest_hash_mismatch")
    manifest = _json(raw)
    if (not isinstance(manifest, dict)
            or type(manifest.get("schema_version")) is not int
            or manifest["schema_version"] != 1
            or manifest.get("scope") != "domestic_direct_and_adblock"):
        raise AgentRouteError("unsupported_manifest")
    files = manifest.get("files")
    if not isinstance(files, dict) or not 1 <= len(files) <= MAX_MANIFEST_FILES:
        raise AgentRouteError("invalid_manifest_inventory")
    portable_paths = set()
    for name, digest in files.items():
        _relative_path(name)
        if name.casefold() in portable_paths:
            raise AgentRouteError("aliased_manifest_paths")
        portable_paths.add(name.casefold())
        if not isinstance(digest, str) or not DIGEST_PATTERN.fullmatch(digest):
            raise AgentRouteError("invalid_manifest_digest")
    timestamp = manifest.get("generated_at_utc")
    try:
        if not isinstance(timestamp, str):
            raise ValueError("timestamp")
        generated = datetime.fromisoformat(timestamp.replace("Z", "+00:00"))
        if generated.tzinfo is None:
            raise ValueError("timezone")
    except (ValueError, OverflowError) as exc:
        raise AgentRouteError("invalid_generation_timestamp") from exc
    age = (now - generated).total_seconds()
    if age < -FUTURE_TOLERANCE_SECONDS:
        raise AgentRouteError("publication_in_future")
    return manifest, age


def _resource(entry, name, action, behavior, files):
    if (not isinstance(entry, dict) or entry.get("action") != action
            or entry.get("mihomo_behavior") != behavior):
        raise AgentRouteError("unexpected_dataset_semantics")
    resources = entry.get("resources")
    resource = resources.get("mihomo") if isinstance(resources, dict) else None
    path = "mihomo/" + name + ".yaml"
    if (not isinstance(resource, dict) or resource.get("path") != path
            or resource.get("sha256") != files.get(path)
            or path not in files
            or type(resource.get("entries")) is not int
            or not 1 <= resource["entries"] <= 1_000_000):
        raise AgentRouteError("invalid_index_resource")
    return {"path": path, "sha256": files[path], "entries": resource["entries"],
            "behavior": behavior, "action": action}


def _inventory(manifest, raw_index):
    files = manifest["files"]
    if _digest(raw_index) != files.get("index.json"):
        raise AgentRouteError("index_hash_mismatch")
    index = _json(raw_index)
    if (not isinstance(index, dict) or type(index.get("schema_version")) is not int
            or index["schema_version"] != 1
            or index.get("scope") != "public_routing_data_only"
            or index.get("generated_at_utc") != manifest["generated_at_utc"]):
        raise AgentRouteError("index_generation_mismatch")
    if index.get("credentials_required") is not False or index.get("contains_nodes") is not False:
        raise AgentRouteError("unexpected_private_resource_contract")
    entries = index.get("datasets")
    if not isinstance(entries, list) or len(entries) != len(DATASETS):
        raise AgentRouteError("invalid_dataset_inventory")
    resources = {}
    for entry in entries:
        name = entry.get("id") if isinstance(entry, dict) else None
        if not isinstance(name, str) or name not in DATASETS or name in resources:
            raise AgentRouteError("invalid_dataset_inventory")
        resources[name] = _resource(entry, name, *DATASETS[name], files)
    protections = index.get("protections")
    if not isinstance(protections, list):
        raise AgentRouteError("missing_webrtc_guard")
    guards = [item for item in protections if isinstance(item, dict)
              and item.get("id") == "webrtc-guard"]
    if len(guards) != 1:
        raise AgentRouteError("missing_or_duplicate_webrtc_guard")
    guard = guards[0]
    resources["webrtc-guard"] = _resource(guard, "webrtc-guard", "REJECT", "classical", files)
    ports, keywords = guard.get("ports"), guard.get("domain_keywords")
    if (not isinstance(ports, list) or not ports or len(ports) > 1000
            or any(type(port) is not int or not 1 <= port <= 65535 for port in ports)
            or len(set(ports)) != len(ports)
            or not isinstance(keywords, list) or not keywords or len(keywords) > 100
            or any(not isinstance(word, str) or not DOMAIN_PATTERN.fullmatch(word)
                   for word in keywords) or len(set(keywords)) != len(keywords)):
        raise AgentRouteError("invalid_webrtc_conditions")
    resources["webrtc-guard"]["conditions"] = {
        *("DST-PORT," + str(port) for port in ports),
        *("DOMAIN-KEYWORD," + word for word in keywords),
    }
    notices = sorted(name for name in files if name.startswith("licenses/"))
    if not notices or any(name not in files for name in ROOT_NOTICES):
        raise AgentRouteError("missing_licence_materials")
    selected = sorted({"index.json", *ROOT_NOTICES, *notices,
                       *(value["path"] for value in resources.values())})
    return index, resources, selected


def _rule_payload(raw, resource):
    """Accept the upstream data-only YAML subset, never general YAML tags."""
    try:
        lines = raw.decode("utf-8").splitlines()
    except UnicodeError as exc:
        raise AgentRouteError("invalid_rule_encoding") from exc
    if not lines or lines[0] != "payload:" or len(lines) - 1 != resource["entries"]:
        raise AgentRouteError("invalid_rule_payload_count")
    conditions = set()
    for line in lines[1:]:
        if not line.startswith('  - "'):
            raise AgentRouteError("unsupported_rule_payload")
        value = _json(line[4:])
        if not isinstance(value, str):
            raise AgentRouteError("invalid_rule_value")
        behavior = resource["behavior"]
        if behavior == "domain":
            domain = value[2:] if value.startswith("+.") else value
            if not DOMAIN_PATTERN.fullmatch(domain):
                raise AgentRouteError("invalid_domain_rule")
        elif behavior == "ipcidr":
            try:
                ipaddress.ip_network(value, strict=True)
            except ValueError as exc:
                raise AgentRouteError("invalid_ip_rule") from exc
        else:
            if value not in resource["conditions"] or value in conditions:
                raise AgentRouteError("unexpected_webrtc_rule")
            conditions.add(value)
    if resource["behavior"] == "classical" and conditions != resource["conditions"]:
        raise AgentRouteError("missing_webrtc_rule")


def _generation(root, sha):
    return _no_symlinks(root / "generations" / _release_sha(sha))


def _verify_generation(directory, sha, now):
    directory = _no_symlinks(directory)
    metadata = _json(_read_file(directory / "cache.json"))
    if (not isinstance(metadata, dict) or type(metadata.get("schema_version")) is not int
            or metadata["schema_version"] != 1
            or metadata.get("repository") != REPOSITORY
            or metadata.get("release_sha") != sha):
        raise AgentRouteError("invalid_cache_metadata")
    raw_manifest = _read_file(directory / "manifest.json")
    if metadata.get("manifest_sha256") != _digest(raw_manifest):
        raise AgentRouteError("cached_manifest_corrupt")
    manifest, age = _manifest(raw_manifest, sha, now)
    raw_index = _read_file(directory / "index.json")
    index, resources, expected = _inventory(manifest, raw_index)
    if metadata.get("files") != expected:
        raise AgentRouteError("cache_inventory_mismatch")
    total = len(raw_manifest)
    resource_paths = {value["path"]: value for value in resources.values()}
    for name in expected:
        content = _read_file(directory / name)
        total += len(content)
        if total > MAX_TOTAL_BYTES:
            raise AgentRouteError("generation_size_limit")
        if _digest(content) != manifest["files"][name]:
            raise AgentRouteError("cached_file_corrupt:" + name)
        if name in resource_paths:
            _rule_payload(content, resource_paths[name])
    return {
        "release_sha": sha,
        "audited_release": sha == DEFAULT_RELEASE_SHA,
        "manifest_sha256": _digest(raw_manifest),
        "generated_at_utc": manifest["generated_at_utc"],
        "age_seconds": round(age),
        "stale": age > FRESHNESS_SECONDS,
        "directory": str(directory),
        "files": expected,
        "total_bytes": total,
    }


def sync(state_dir, release_sha=DEFAULT_RELEASE_SHA, allow_stale=False, *, fetch=None, now=None):
    sha = _release_sha(release_sha)
    now = _clock(now)
    fetch = download if fetch is None else fetch
    with _locked(state_dir) as root:
        state = _state(root)
        current = (_verify_generation(_generation(root, state["current"]), state["current"], now)
                   if state["current"] else None)
        if state["held"] == sha:
            return {"status": "held", **current, "held_release_sha": sha,
                    "previous": state["previous"], "client_applied": False}

        consumed = 0

        def retrieve(name):
            nonlocal consumed
            _relative_path(name)
            content = fetch(RAW_BASE + sha + "/" + name)
            if not isinstance(content, bytes) or not 0 < len(content) <= MAX_FILE_BYTES:
                raise AgentRouteError("download_size_invalid")
            consumed += len(content)
            if consumed > MAX_TOTAL_BYTES:
                raise AgentRouteError("generation_size_limit")
            return content

        raw_manifest = retrieve("manifest.json")
        manifest, age = _manifest(raw_manifest, sha, now)
        if age > FRESHNESS_SECONDS and not allow_stale:
            raise AgentRouteError("publication_stale: use --allow-stale for an intentional historical release")
        if current and state["current"] == sha:
            if current["manifest_sha256"] != _digest(raw_manifest):
                raise AgentRouteError("immutable_release_changed")
            return {"status": "unchanged", **current, "previous": state["previous"],
                    "client_applied": False}
        raw_index = retrieve("index.json")
        _, resources, selected = _inventory(manifest, raw_index)
        destination = _generation(root, sha)
        destination.parent.mkdir(mode=0o700, exist_ok=True)
        if destination.exists():
            result = _verify_generation(destination, sha, now)
            if result["manifest_sha256"] != _digest(raw_manifest):
                raise AgentRouteError("immutable_release_changed")
        else:
            stage = Path(tempfile.mkdtemp(prefix=".stage-", dir=destination.parent))
            try:
                _write_file(stage / "manifest.json", raw_manifest)
                resource_paths = {value["path"]: value for value in resources.values()}
                for name in selected:
                    content = raw_index if name == "index.json" else retrieve(name)
                    if _digest(content) != manifest["files"][name]:
                        raise AgentRouteError("resource_hash_mismatch:" + name)
                    if name in resource_paths:
                        _rule_payload(content, resource_paths[name])
                    _write_file(stage / name, content)
                _write_file(stage / "cache.json", _json_bytes({
                    "schema_version": 1, "repository": REPOSITORY, "release_sha": sha,
                    "manifest_sha256": _digest(raw_manifest), "files": selected,
                }))
                _verify_generation(stage, sha, now)
                os.rename(stage, destination)
                _sync_directory(destination.parent)
            finally:
                if stage.exists():
                    shutil.rmtree(stage)
            result = _verify_generation(destination, sha, now)
        _commit_pointer(root, {"schema_version": 1, "current": sha,
                               "previous": state["current"], "held": None})
        old = state["previous"]
        if old and old not in (sha, state["current"]):
            # Only prune the former pointer target, never unrelated directories.
            try:
                shutil.rmtree(_generation(root, old))
            except (OSError, AgentRouteError):
                pass
        return {"status": "updated", **result, "previous": state["current"],
                "client_applied": False}


def status(state_dir, *, now=None):
    now = _clock(now)
    with _locked(state_dir) as root:
        state = _state(root)
        if not state["current"]:
            return {"status": "empty", "state_dir": str(root), "client_applied": False}
        result = _verify_generation(_generation(root, state["current"]), state["current"], now)
        return {"status": "verified", **result, "previous": state["previous"],
                "held_release_sha": state["held"], "client_applied": False}


def verify(state_dir, *, now=None):
    result = status(state_dir, now=now)
    if result["status"] == "empty":
        raise AgentRouteError("cache_empty")
    return result


def rollback(state_dir, *, now=None):
    now = _clock(now)
    with _locked(state_dir) as root:
        state = _state(root)
        if not state["previous"]:
            raise AgentRouteError("previous_generation_unavailable")
        result = _verify_generation(_generation(root, state["previous"]), state["previous"], now)
        _commit_pointer(root, {"schema_version": 1, "current": state["previous"],
                               "previous": state["current"], "held": state["current"]})
        return {"status": "rolled_back", **result, "previous": state["current"],
                "held_release_sha": state["current"], "client_applied": False}


def _proxy_group(name):
    if (not isinstance(name, str) or not name or len(name) > 128 or name != name.strip()
            or "," in name or any(unicodedata.category(char).startswith("C")
                                  or char in "\u2028\u2029" for char in name)
            or name.upper() in {"DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"}):
        raise AgentRouteError("invalid_proxy_group")
    return name


def export_profile(include_shared=True, *, snapshot=None):
    """Identity of the local overlay, separate from the verified upstream data."""
    if type(include_shared) is not bool:
        raise AgentRouteError("invalid_shared_rules_option")
    try:
        preset = claude_routing.preset_metadata(snapshot=snapshot)
    except ValueError as exc:
        raise AgentRouteError("invalid_claude_routing_preset") from exc
    return {"schema": 1, "renderer_version": CLAUDE_RENDERER_VERSION,
            "preset_id": preset["id"], "preset_revision": preset["revision"],
            "preset_sha256": preset["sha256"], "include_shared": include_shared,
            "rule_count": preset["main_count"] + (preset["shared_count"] if include_shared else 0)}


def export_profile_digest(include_shared=True):
    return _digest(_json_bytes(export_profile(include_shared)))


def _claude_rules(group, include_shared, *, snapshot=None):
    try:
        return claude_routing.rules_for(group, include_shared=include_shared, snapshot=snapshot)
    except ValueError as exc:
        raise AgentRouteError("invalid_claude_routing_policy") from exc


def _fragment(names, resources, group, mode, claude_rules=None):
    lines = ["# AgentRoute data fragment for an independently managed Mihomo client.",
             "# It is not a complete proxy config and is not applied inside Claude-Cage.",
             "rule-providers:"]
    for name in names:
        resource = resources[name]
        lines.extend([
            "  " + json.dumps("agentroute-" + name) + ":",
            "    type: file",
            "    behavior: " + resource["behavior"],
            "    format: yaml",
            "    path: " + json.dumps("./" + resource["path"]),
        ])
    lines.append("rules:")
    for name in names:
        action = resources[name]["action"]
        rule = "RULE-SET,agentroute-" + name + "," + (group if action == "PROXY" else action)
        if mode == "standard" and name == "cn-ip":
            rule += ",no-resolve"
        lines.append("  - " + json.dumps(rule, ensure_ascii=False))
        if name == "webrtc-guard" and claude_rules:
            # Preserve the technical guard, then put this explicit user policy
            # before every general reject/direct/proxy rule and the final MATCH.
            lines.append("  # Red Magic Claude policy: one selected egress, before general rules.")
            lines.extend("  - " + json.dumps(item, ensure_ascii=False) for item in claude_rules)
    lines.append("  - " + json.dumps("MATCH," + group, ensure_ascii=False))
    return ("\n".join(lines) + "\n").encode("utf-8")


def export(state_dir, output, proxy_group, mode="strict", *, now=None,
           include_claude=True, include_shared=True, expected_profile=None):
    group = _proxy_group(proxy_group)
    if mode not in ("strict", "standard"):
        raise AgentRouteError("unsupported_export_mode")
    if type(include_claude) is not bool or type(include_shared) is not bool:
        raise AgentRouteError("invalid_claude_rules_option")
    snapshot = claude_routing.preset_snapshot() if include_claude else None
    profile = export_profile(include_shared, snapshot=snapshot) if include_claude else None
    if expected_profile is not None and _json_bytes(expected_profile) != _json_bytes(profile):
        raise AgentRouteError("claude_routing_preset_changed")
    local_rules = _claude_rules(group, include_shared, snapshot=snapshot) if include_claude else None
    now = _clock(now)
    output = _no_symlinks(output)
    if output.exists():
        raise AgentRouteError("export_directory_must_be_new")
    with _locked(state_dir) as root:
        state = _state(root)
        if not state["current"]:
            raise AgentRouteError("cache_empty")
        generation = _generation(root, state["current"])
        result = _verify_generation(generation, state["current"], now)
        manifest = _json(_read_file(generation / "manifest.json"))
        _, resources, _ = _inventory(manifest, _read_file(generation / "index.json"))
        names = (["webrtc-guard", "reject"] if mode == "strict" else
                 ["webrtc-guard", "private", "reject", "proxy", "direct", "cn-ip"])
        notices = [name for name in result["files"]
                   if name in ROOT_NOTICES or name.startswith("licenses/")]
        copied = sorted({"manifest.json", "index.json", *notices,
                         *(resources[name]["path"] for name in names)})
        _no_symlinks(output.parent)
        output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        stage = Path(tempfile.mkdtemp(prefix=".agentroute-export-", dir=output.parent))
        try:
            hashes = {}
            for name in copied:
                content = _read_file(generation / name)
                _write_file(stage / name, content)
                hashes[name] = _digest(content)
            fragment = _fragment(names, resources, group, mode, local_rules)
            _write_file(stage / "mihomo.fragment.yaml", fragment)
            hashes["mihomo.fragment.yaml"] = _digest(fragment)
            instructions = (
                "AgentRoute export / 独立 Mihomo 配置片段\n\n"
                "This export has NOT changed any client, browser, server, or Claude-Cage instance.\n"
                "No proxy nodes, subscriptions, credentials, DNS, TUN, or browser settings are included.\n"
                "Merge rule-providers and rules into a NEW candidate of your actual client config.\n"
                "Preserve your proxies, proxy-providers, proxy-groups and required technical rules.\n"
                "Relative provider paths resolve from the Mihomo working/configuration directory;\n"
                "copy the mihomo directory there or adjust paths in the candidate explicitly.\n"
                "Validate the real proxy group and its entire chain: strict mode requires no DIRECT\n"
                "fallback. Existing earlier rules and subscription overrides can defeat these rules.\n"
                "Use the installed core's native config check, then verify actual IPv4/IPv6/UDP,\n"
                "DNS, TUN capture, node-subscription persistence, and browser behavior as applicable.\n"
                "webrtc-guard blocks common STUN conditions only; it may affect calls and P2P.\n"
                "It is not a complete WebRTC blocker or an account-risk guarantee.\n"
                "Standard mode intentionally contains DIRECT routes. Strict mode contains only\n"
                "guard/reject rules and a proxy fallback; this alone cannot prove device isolation.\n"
                "Claude-Cage imports nodes and generates its own rules; it does not apply this fragment.\n"
                "Files are private by default; ensure the intended client user can read approved copies.\n"
                "Keep LICENSE, NOTICE.md, sources.json and every licences file with redistributed data.\n"
                "The supplied manifest/index remain original and also list files not in this export.\n"
                "export.json records exactly the files copied here. The data is read, never executed.\n"
            ).encode("utf-8")
            if include_claude:
                instructions = instructions.replace(
                    b"Standard mode intentionally contains DIRECT routes. Strict mode contains only\n"
                    b"guard/reject rules and a proxy fallback; this alone cannot prove device isolation.\n",
                    b"Standard mode intentionally contains DIRECT routes. Strict mode includes the technical\n"
                    b"guard, explicit Claude proxy rules, rejection rules, and the proxy fallback.\n"
                    b"Neither mode alone proves device isolation or actual exit routing.\n")
                preset_content = snapshot["raw"]
                if _digest(preset_content) != profile["preset_sha256"]:
                    raise AgentRouteError("claude_routing_preset_changed")
                _write_file(stage / "claude-routing-preset.json", preset_content)
                hashes["claude-routing-preset.json"] = _digest(preset_content)
                instructions += (
                    "\nRed Magic Claude overlay / Claude 专用分流\n"
                    "The local overlay is separate from the upstream AgentRoute manifest and audit.\n"
                    "Transcribed from the user's corrected images for @qwerty__cs, 2026-11-22:\n"
                    "https://x.com/qwerty__cs/status/2124495008070091159\n"
                    "https://x.com/qwerty__cs/status/2124502685210804571\n"
                    "Order: existing WebRTC guard, Claude policy, general rules, original MATCH.\n"
                    "All overlay entries use the supplied policy name; its actual node chain is NOT validated.\n"
                    "The target policy must point to the intended fixed egress. No node is created or selected.\n"
                    "Shared verification/statistics domains may also be used by other sites; select them deliberately.\n"
                    "IP-CIDR rules retain no-resolve: they do not initiate DNS, but can match a known destination IP.\n"
                    "This export does not prove active routing, DNS/IPv6/UDP capture, or account safety.\n"
                    "Future X edits are not executable update feeds; local rules change with reviewed toolkit versions.\n"
                ).encode("utf-8")
            _write_file(stage / "README.agentroute.txt", instructions)
            hashes["README.agentroute.txt"] = _digest(instructions)
            exported = {
                "schema_version": 1, "status": "exported", "repository": REPOSITORY,
                "release_sha": state["current"], "audited_release": result["audited_release"],
                "generated_at_utc": result["generated_at_utc"], "stale": result["stale"],
                "mode": mode, "proxy_group": group, "output": str(output),
                "proxy_group_validated": False, "client_applied": False, "cage_applied": False,
                "requires_client_validation": True, "files": hashes,
            }
            if include_claude:
                exported["routing_profile"] = profile
                exported["routing_profile_digest"] = _digest(_json_bytes(profile))
                exported["claude_routing"] = {"included": True,
                    "sources": snapshot["metadata"]["sources"],
                    "shared_included": include_shared, "rule_count": len(local_rules),
                    "runtime_verified": False}
            _write_file(stage / "export.json", _json_bytes(exported))
            _no_symlinks(output)
            if output.exists():
                raise AgentRouteError("export_directory_must_be_new")
            os.rename(stage, output)
            _sync_directory(output.parent)
        finally:
            if stage.exists():
                shutil.rmtree(stage)
        return exported


def main(argv=None):
    forwarded = list(sys.argv[1:] if argv is None else argv)
    if forwarded and forwarded[0] == "claude":
        return claude_routing.main(forwarded[1:])
    parser = argparse.ArgumentParser(description="Red Magic 独立路由规则管理：校验、缓存与导出，不修改正在运行的代理。",
                                     epilog="内置 Claude 规则：python3 plugins.py network claude show；或 claude export --format mihomo --policy 策略名称。")
    parser.add_argument("--state-dir", type=Path,
                        default=Path.home() / ".config" / "claude-gateway-integrations" / "network")
    commands = parser.add_subparsers(dest="command", required=True)
    syncing = commands.add_parser("sync", help="Download and verify one fixed release")
    syncing.add_argument("--release-sha", default=DEFAULT_RELEASE_SHA)
    syncing.add_argument("--allow-stale", action="store_true",
                         help="Accept an intentionally historical release; future timestamps remain rejected")
    commands.add_parser("status", help="Check local cache, without network access")
    commands.add_parser("verify", help="Verify every cached rule and licence, without network access")
    commands.add_parser("rollback", help="Swap current/previous generations; stale is reported")
    exporting = commands.add_parser("export", help="Write a new independent Mihomo fragment directory")
    exporting.add_argument("--output", required=True, type=Path)
    exporting.add_argument("--proxy-group", required=True)
    exporting.add_argument("--mode", choices=("strict", "standard"), default="strict")
    exporting.add_argument("--without-claude", action="store_true",
                           help="仅导出历史 AgentRoute 规则，不加入内置 Claude 专用规则")
    exporting.add_argument("--exclude-shared", action="store_true",
                           help="Claude 规则不包含六个共享验证和统计域名")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return int(exc.code)
    try:
        if args.command == "sync":
            result = sync(args.state_dir, args.release_sha, args.allow_stale)
        elif args.command == "export":
            result = export(args.state_dir, args.output, args.proxy_group, args.mode,
                            include_claude=not args.without_claude, include_shared=not args.exclude_shared)
        else:
            result = {"status": status, "verify": verify, "rollback": rollback}[args.command](args.state_dir)
        print(json.dumps(result, ensure_ascii=False, sort_keys=True, allow_nan=False))
        return 0
    except (AgentRouteError, OSError, ValueError, http.client.HTTPException) as exc:
        print(json.dumps({"status": "failed", "error": str(exc), "client_applied": False},
                         ensure_ascii=False, sort_keys=True))
        return 1


if __name__ == "__main__":
    sys.exit(main())
