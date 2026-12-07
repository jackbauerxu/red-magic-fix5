"""Resolve one AgentRoute release, lock it, then export public rule data."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import shutil
import tempfile
import urllib.request
from integrations import agent_route
from provisioning.common import SetupError, json_object, path, private_dir, read_private, write_json


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def latest_release():
    url = "https://api.github.com/repos/ryuu-restart/agent-route/commits/release"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    request = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json",
                                                  "User-Agent": "claude-gateway-kit/4.0.0"})
    try:
        with opener.open(request, timeout=30) as response:
            if response.status != 200 or response.geturl() != url:
                raise ValueError()
            raw = response.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ValueError()
        sha = json_object(raw).get("sha")
        if not isinstance(sha, str) or not re.fullmatch(r"[a-f0-9]{40}", sha):
            raise ValueError()
        return sha
    except Exception:
        raise SetupError("无法从官方 GitHub API 取得规则发布提交；未使用其他下载源。") from None


def export_name(sha, group, profile_digest=None):
    if not isinstance(sha, str) or not re.fullmatch(r"[a-f0-9]{40}", sha):
        raise SetupError("规则提交必须是完整 40 位 SHA。")
    group = agent_route._proxy_group(group)
    suffix = hashlib.sha256(group.encode()).hexdigest()[:12]
    name = sha + "-" + suffix
    if profile_digest is not None:
        if not isinstance(profile_digest, str) or not re.fullmatch(r"[a-f0-9]{64}", profile_digest):
            raise SetupError("本地分流规则版本标识无效。")
        name += "-claude-" + profile_digest
    return name


def prepare(directory, group="PROXY", *, release_sha=None, allow_stale=False,
            include_claude=True, include_shared=True):
    group = agent_route._proxy_group(group)
    if type(include_claude) is not bool or type(include_shared) is not bool:
        raise SetupError("Claude 分流选项无效。")
    profile = agent_route.export_profile(include_shared) if include_claude else None
    profile_digest = agent_route._digest(agent_route._json_bytes(profile)) if include_claude else None
    if include_claude:
        agent_route._claude_rules(group, include_shared)
    directory = path(directory)
    pin_file = directory / "release-pin.json"
    raw = read_private(pin_file, missing=True)
    if raw:
        pin = json_object(raw)
        sha = pin.get("sha")
        if (type(pin.get("schema")) is not int or pin["schema"] != 1
                or not isinstance(sha, str) or not re.fullmatch(r"[a-f0-9]{40}", sha)):
            raise SetupError("已锁定的规则发布记录损坏。")
        if release_sha is not None and release_sha != sha:
            raise SetupError("安装已锁定另一代规则；升级规则请使用独立 network 命令。")
    else:
        sha = release_sha or latest_release()
        if not re.fullmatch(r"[a-f0-9]{40}", sha):
            raise SetupError("规则提交必须是完整 40 位 SHA。")
        write_json(pin_file, {"schema": 1, "sha": sha})
    result = agent_route.sync(directory / "cache", sha, allow_stale=allow_stale)
    target = path(directory / "exports" / export_name(sha, group, profile_digest))
    if target.exists():
        # Reconstruct the expected inventory from the separately verified cache.
        # Never accept a self-consistent but edited/empty export.json as proof.
        # No extra receipt write is needed, so a crash immediately after export
        # publication remains recoverable without adopting unverified files.
        temporary = Path(tempfile.mkdtemp(prefix=".verify-", dir=private_dir(target.parent)))
        try:
            expected = agent_route.export(directory / "cache", temporary / "expected", group, mode="strict",
                                          include_claude=include_claude, include_shared=include_shared,
                                          expected_profile=profile)
            meta = json_object(read_private(target / "export.json"))
            if (meta.get("release_sha") != sha or meta.get("proxy_group") != group
                    or meta.get("mode") != "strict" or meta.get("files") != expected["files"]
                    or meta.get("routing_profile") != profile
                    or meta.get("routing_profile_digest") != profile_digest
                    or meta.get("claude_routing") != expected.get("claude_routing")
                    or not expected["files"]):
                raise SetupError("已有网络导出与此安装计划或已校验数据不一致。")
            actual = set()
            for item in target.rglob("*"):
                item = path(item)
                if not item.is_dir():
                    actual.add(item.relative_to(target).as_posix())
            if actual != {*expected["files"], "export.json"}:
                raise SetupError("已有网络导出含缺失或意外文件；未覆盖原文件。")
            for relative, digest in expected["files"].items():
                if hashlib.sha256(read_private(target / relative, maximum=16*1024*1024)).hexdigest() != digest:
                    raise SetupError("已有网络规则导出损坏；未覆盖原文件。")
        finally:
            shutil.rmtree(temporary)
    else:
        generated = agent_route.export(directory / "cache", target, group, mode="strict",
                                       include_claude=include_claude, include_shared=include_shared,
                                       expected_profile=profile)
        if generated.get("routing_profile") != profile:
            raise SetupError("导出期间本地分流规则版本发生变化，未采用候选配置。")
    return {"release_sha": sha, "stale": result["stale"], "output": str(target),
            "client_applied": False, "cage_applied": False,
            "routing_profile": profile, "routing_profile_digest": profile_digest,
            "claude_routing": include_claude,
            "overlay_current": include_claude and include_shared}
