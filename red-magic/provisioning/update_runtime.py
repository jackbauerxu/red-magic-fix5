"""Apply verified updates to components owned by this installation.

Source snapshots are handled separately. This module never executes checkout
scripts, upgrades the OS/Docker installation, or takes over a Cage VM.
"""
from __future__ import annotations

from contextlib import contextmanager, redirect_stderr, redirect_stdout
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

import gateway as core
import multiuser
from integrations import agent_route, cc_gateway as ccg
from provisioning import claude_setup, route_prepare
from provisioning.common import SetupError, json_object, lock, path, private_dir, read_private, write_json


FORMAT = "claude-gateway-runtime-updates-v1"
SHA = re.compile(r"[a-f0-9]{40}\Z")
DIGEST = re.compile(r"sha256:[a-f0-9]{64}\Z")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+\Z")
MIB = 1024 ** 2
ROUTE_FREE_BYTES = 256 * MIB
NATIVE_FREE_BYTES = claude_setup.MAX_BINARY + 256 * MIB
IMAGE_FREE_BYTES = 2 * 1024 ** 3


class RuntimeUpdateError(SetupError):
    """Stable, credential-free failure reason."""

    def __init__(self, reason):
        self.reason = (reason if isinstance(reason, str) and re.fullmatch(r"[a-z][a-z0-9_]{0,119}", reason)
                       else "runtime_update_failed")
        super().__init__(self.reason)


def _digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":"),
                                     allow_nan=False).encode()).hexdigest()


def _owned(directory, component, identity, *, create=False):
    directory = path(directory)
    if not directory.exists() and not create:
        return None
    private_dir(directory)
    expected = {"format": FORMAT, "component": component, "identity": identity}
    raw = read_private(directory / "owner.json", missing=True)
    if raw is None:
        if not create or any(item.name != ".installer.lock" for item in directory.iterdir()):
            raise RuntimeUpdateError("runtime_update_directory_not_owned")
        write_json(directory / "owner.json", expected)
    elif json_object(raw) != expected:
        raise RuntimeUpdateError("runtime_update_directory_identity_changed")
    return directory


def _safe_summary(status, **fields):
    return {"status": status, "inference_tested": False, **fields}


def _space_guard(component, requirements):
    """Conservative preflight, aggregating allocations sharing a filesystem.

    This does not reserve blocks against unrelated concurrent writers. Retained
    generations/checkpoints are never deleted to make room for an update.
    """
    volumes = {}
    try:
        for directory, required in requirements:
            directory = path(directory)
            device = directory.stat().st_dev
            free = shutil.disk_usage(directory).free
            item = volumes.setdefault(device, {"required": 0, "free": free})
            item["required"] += required
            item["free"] = min(item["free"], free)
    except (OSError, SetupError):
        return _safe_summary("deferred", component=component, reason="disk_space_unknown")
    for item in volumes.values():
        if item["free"] < item["required"]:
            return _safe_summary("deferred", component=component, reason="insufficient_disk",
                                 required_bytes=item["required"], available_bytes=item["free"])
    return None


def _snapshot_bytes(root):
    """Estimate an uncompressed managed snapshot without following symlinks."""
    pending = [root / name for name in core.SNAPSHOT_MEMBERS if name != "manifest.json"]
    total, count = 10240, 0
    while pending:
        item = pending.pop()
        try:
            info = item.lstat()
        except FileNotFoundError:
            continue
        count += 1
        if count > 500_000:
            raise RuntimeUpdateError("checkpoint_inventory_too_large")
        # PAX headers and block padding, including each separately archived
        # hard link. Symlinks contribute metadata, never target contents.
        total += 2048
        if stat.S_ISREG(info.st_mode):
            total += ((info.st_size + 511) // 512) * 512
        elif stat.S_ISDIR(info.st_mode):
            with os.scandir(item) as entries:
                pending.extend(Path(entry.path) for entry in entries)
    return total


def _image_space_guard(gateway, changed_images, *, pulled=False):
    try:
        result = core.run(["docker", "info", "--format", "{{json .DockerRootDir}}"], timeout=30, capture=True)
        if not isinstance(result.stdout, bytes) or len(result.stdout) > 4096:
            raise ValueError()
        docker_root = json.loads(result.stdout)
        if not isinstance(docker_root, str) or not Path(docker_root).is_absolute():
            raise ValueError()
        size = _snapshot_bytes(gateway.root)
    except (OSError, ValueError, core.DeployError, RuntimeUpdateError):
        return _safe_summary("deferred", component="images", reason="disk_space_unknown")
    # Keep room for an uncompressed checkpoint and a complete staged restore.
    # Docker needs download + extraction headroom before pulling; afterwards
    # recheck the actual free space before stopping ingress.
    return _space_guard("images", [
        (gateway.root / "checkpoints", size + 256 * MIB),
        (gateway.root, size + 256 * MIB),
        (docker_root, 512 * MIB if pulled else IMAGE_FREE_BYTES * changed_images),
    ])


def _require_server_root():
    if os.geteuid() != 0:
        raise RuntimeUpdateError("server_image_update_requires_root")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _registry_request(url, *, token=None):
    """Read bounded public registry metadata; never forward auth to redirects."""
    parsed = urllib.parse.urlsplit(url)
    if (parsed.scheme != "https" or parsed.hostname not in {"ghcr.io", "registry-1.docker.io", "auth.docker.io"}
            or parsed.username or parsed.password or parsed.fragment or parsed.port not in (None, 443)):
        raise RuntimeUpdateError("image_registry_url_rejected")
    headers = {"User-Agent": "claude-gateway-kit-updater/4.2", "Accept":
        "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json, "
        "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json"}
    if token is not None:
        headers["Authorization"] = "Bearer " + token
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
    request = urllib.request.Request(url, headers=headers)
    try:
        with opener.open(request, timeout=30) as response:
            if response.status != 200 or response.geturl() != url:
                raise RuntimeUpdateError("image_registry_response_rejected")
            raw = response.read(2 * 1024 * 1024 + 1)
            if not raw or len(raw) > 2 * 1024 * 1024:
                raise RuntimeUpdateError("image_registry_response_size_invalid")
            return raw, dict(response.headers)
    except urllib.error.HTTPError as error:
        code = error.code
        error.close()
        raise RuntimeUpdateError("image_registry_http_" + str(code)) from None
    except (OSError, ValueError):
        raise RuntimeUpdateError("image_registry_unavailable") from None


def _image_candidate(service, reference):
    publisher = core.DEFAULT_IMAGES[service].rsplit(":", 1)[0]
    if reference.startswith(publisher + "@"):
        if not DIGEST.fullmatch(reference[len(publisher) + 1:]):
            raise RuntimeUpdateError("image_reference_invalid")
        return reference
    if not re.fullmatch(re.escape(publisher) + r":[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}", reference):
        raise RuntimeUpdateError("image_publisher_changed")
    tag = reference[len(publisher) + 1:]
    if publisher.startswith("ghcr.io/"):
        repository = publisher[len("ghcr.io/"):]
        registry = "https://ghcr.io"
        auth = "https://ghcr.io/token?" + urllib.parse.urlencode({
            "service": "ghcr.io", "scope": "repository:" + repository + ":pull"})
    else:
        repository = publisher if "/" in publisher else "library/" + publisher
        registry = "https://registry-1.docker.io"
        auth = "https://auth.docker.io/token?" + urllib.parse.urlencode({
            "service": "registry.docker.io", "scope": "repository:" + repository + ":pull"})
    metadata, _ = _registry_request(auth)
    value = json_object(metadata)
    token = value.get("token", value.get("access_token"))
    if not isinstance(token, str) or not 1 <= len(token) <= 65536 or any(ord(c) < 33 for c in token):
        raise RuntimeUpdateError("image_registry_token_invalid")
    raw, headers = _registry_request(registry + "/v2/" + repository + "/manifests/" + tag, token=token)
    value = json_object(raw)
    if value.get("schemaVersion") != 2:
        raise RuntimeUpdateError("image_manifest_schema_unsupported")
    digest = next((v for k, v in headers.items() if k.lower() == "docker-content-digest"), None)
    if not isinstance(digest, str) or not DIGEST.fullmatch(digest) or digest != "sha256:" + hashlib.sha256(raw).hexdigest():
        raise RuntimeUpdateError("image_manifest_digest_mismatch")
    return publisher + "@" + digest


def discover_images(gateway):
    config = gateway.c
    return core.validate_locks(config, {name: _image_candidate(name, config["images"][name])
                                       for name in core.service_set(config)})


def _changed_images(current, candidate):
    # validate_locks has already checked publisher identity. Docker may store
    # equivalent Docker Hub names with or without docker.io/library prefixes.
    return sum(current[name].rsplit("@", 1)[1] != value.rsplit("@", 1)[1]
               for name, value in candidate.items())


def _edge_connections(gateway):
    result = gateway.compose("exec", "-T", "edge", "cat", "/proc/net/tcp", "/proc/net/tcp6",
                             timeout=15, capture=True)
    raw = result.stdout
    if not isinstance(raw, bytes) or len(raw) > 2 * 1024 * 1024:
        raise RuntimeUpdateError("gateway_activity_unknown")
    rows = raw.decode("ascii").splitlines()
    headers = 0
    count = 0
    for row in rows:
        columns = row.split()
        if columns[:1] == ["sl"]:
            headers += 1
            continue
        if not columns:
            continue
        if len(columns) < 10 or not re.fullmatch(r"[0-9]+:", columns[0]) or ":" not in columns[1]:
            raise RuntimeUpdateError("gateway_activity_unknown")
        try:
            port = int(columns[1].rsplit(":", 1)[1], 16)
        except ValueError:
            raise RuntimeUpdateError("gateway_activity_unknown") from None
        if port == 8080 and columns[3] == "01":
            count += 1
    if headers != 2:
        raise RuntimeUpdateError("gateway_activity_unknown")
    return count


def _control_fingerprint(gateway):
    if not multiuser.enabled(gateway.root):
        raise RuntimeUpdateError("automatic_images_require_strict_multiuser")
    users = multiuser.load_users(gateway.root)
    return _digest({"config": gateway.c, "users": users})


def _policy_fingerprint(gateway):
    control = _control_fingerprint(gateway)
    users = multiuser.load_users(gateway.root)
    manager = multiuser.Manager(gateway, core)
    native_path = gateway.root / "state/magpie/magpie/caller-keys.json"
    native = multiuser._read(native_path, maximum=16 * 1024 * 1024)
    if not isinstance(native, list):
        raise RuntimeUpdateError("native_user_state_invalid")
    for record in users:
        if record["status"] == "revoked":
            if any(value.get("id") == record["key_id"] for value in native if isinstance(value, dict)):
                raise RuntimeUpdateError("revoked_user_native_identity_reappeared")
        elif record["status"] in {"active", "disabled"}:
            manager.verify_policy(record, full=record["status"] == "active")
            if record["status"] == "disabled" and manager.native_state(record).get("readOnly") is not True:
                raise RuntimeUpdateError("disabled_user_native_access_changed")
        else:
            raise RuntimeUpdateError("incomplete_user_blocks_automatic_upgrade")
    return control


@contextmanager
def _quiet_core(directory):
    """Legacy controller subprocesses sometimes inherit stdout; keep it private."""
    with tempfile.TemporaryFile(dir=directory) as raw:
        saved_out, saved_err = os.dup(1), os.dup(2)
        try:
            os.dup2(raw.fileno(), 1)
            os.dup2(raw.fileno(), 2)
            import io
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
                yield
        finally:
            os.dup2(saved_out, 1)
            os.dup2(saved_err, 2)
            os.close(saved_out)
            os.close(saved_err)


def _local_health(gateway):
    core.security_probe("http://127.0.0.1:" + str(gateway.c["local_port"]))
    _policy_fingerprint(gateway)
    active = [record for record in multiuser.load_users(gateway.root) if record["status"] == "active"]
    for record in active:
        code, raw, _ = core.http_request("http://127.0.0.1:" + str(gateway.c["local_port"]) + "/v1/models",
                                         token=record["token"], timeout=10)
        if code != 200:
            raise RuntimeUpdateError("candidate_user_authentication_failed")
        value = json_object(raw)
        if not isinstance(value.get("data"), list) or not value["data"]:
            raise RuntimeUpdateError("candidate_user_models_empty")


def _start_candidate(gateway, policy, before_edge=None):
    gateway.compose("up", "-d", "--no-deps", "--wait", "--wait-timeout", "180", "magpie", timeout=300)
    if _policy_fingerprint(gateway) != policy:
        raise RuntimeUpdateError("candidate_user_policy_changed")
    if before_edge is not None:
        before_edge()
    gateway.compose("up", "-d", "--no-deps", "--wait", "--wait-timeout", "90", "edge", timeout=180)
    _local_health(gateway)


def _publish_connectors(gateway):
    names = [name for name in core.service_set(gateway.c) if name not in {"edge", "magpie"}]
    if names:
        gateway.compose("up", "-d", "--no-deps", "--wait", "--wait-timeout", "90", *names, timeout=180)
    if gateway.c["mode"] == "tunnel":
        for attempt in range(6):
            code, _, _ = core.http_request("http://127.0.0.1:" + str(gateway.c["metrics_port"]) + "/ready", timeout=5)
            if code == 200:
                break
            if attempt < 5:
                time.sleep(2)
        else:
            raise RuntimeUpdateError("candidate_tunnel_not_ready")


def _recover_images(directory, gateway, transaction):
    """Once public traffic may have resumed, never restore an old usage ledger."""
    old = core.validate_locks(gateway.c, transaction["old_images"])
    if _control_fingerprint(gateway) != transaction["policy"]:
        raise RuntimeUpdateError("image_recovery_policy_changed_manual_required")
    services = core.service_set(gateway.c)
    gateway.compose("stop", "--timeout", "60", *services, timeout=180)
    if transaction["phase"] in {"checkpointed", "validated"}:
        checkpoint = path(transaction["checkpoint"])
        if checkpoint.parent != gateway.root / "checkpoints" or not checkpoint.is_file():
            raise RuntimeUpdateError("image_recovery_checkpoint_missing")
        with _quiet_core(directory):
            gateway.restore_checkpoint(checkpoint, force_start=True)
        _local_health(gateway)
    else:
        # Prepared: no candidate state was started. Publishing: new requests
        # may exist, so preserve the current data and restore only old images.
        core.write_json(gateway.root / "images.lock.json", old)
        gateway.render()
        _start_candidate(gateway, transaction["policy"])
        _publish_connectors(gateway)
    write_json(directory / "transaction.json", {**transaction, "phase": "rolled_back"})
    return _safe_summary("rolled_back", component="images", images=old,
                         data_restored=transaction["phase"] in {"checkpointed", "validated"},
                         reason="candidate_validation_failed", automatic_retry_held=True)


def update_images(state_dir, gateway_root, *, apply=True, expected_images=None, expected_current=None):
    """Metadata-only discovery, then a quiet, checkpointed maintenance update."""
    gateway = core.Gateway(gateway_root)
    directory = path(state_dir) / "images"
    with lock(directory), gateway.lock():
        _owned(directory, "images", str(gateway.root), create=True)
        gateway.require_initialized()
        previous = read_private(directory / "transaction.json", missing=True)
        transaction = json_object(previous) if previous else None
        if transaction and transaction.get("phase") not in {"complete", "rolled_back"}:
            if not apply:
                return _safe_summary("deferred", component="images", reason="interrupted_update_needs_recovery")
            return _recover_images(directory, gateway, transaction)
        old = core.validate_locks(gateway.c, core.read_json(gateway.root / "images.lock.json"))
        if expected_current is not None and old != core.validate_locks(gateway.c, expected_current):
            return _safe_summary("deferred", component="images", reason="image_target_changed_after_validation")
        candidate = (discover_images(gateway) if expected_images is None
                     else core.validate_locks(gateway.c, dict(expected_images)))
        changed = _changed_images(old, candidate)
        if not changed:
            return _safe_summary("unchanged", component="images", images=old)
        if transaction and transaction.get("phase") == "rolled_back" and transaction.get("new_images") == candidate:
            return _safe_summary("deferred", component="images", reason="failed_image_generation_held", images=candidate)
        if not apply:
            return _safe_summary("available", component="images", current=old, candidate=candidate)
        _require_server_root()
        services = core.service_set(gateway.c)
        if set(gateway.running_services()) != set(services):
            return _safe_summary("deferred", component="images", reason="services_stopped_or_unhealthy")
        policy = _policy_fingerprint(gateway)
        try:
            busy = _edge_connections(gateway)
        except (RuntimeUpdateError, core.DeployError, UnicodeError):
            return _safe_summary("deferred", component="images", reason="gateway_activity_unknown")
        if busy:
            return _safe_summary("deferred", component="images", reason="active_connections", connections=busy)
        capacity = _image_space_guard(gateway, changed)
        if capacity:
            return capacity
        # Pull immutable digests before closing any service. Metadata discovery
        # alone never downloads images, CLI binaries or source archives.
        for image in candidate.values():
            core.run(["docker", "pull", image], timeout=900, capture=True)
        # Image downloads can take minutes. Recheck immediately before the
        # maintenance transition; users may have connected in that interval.
        try:
            busy = _edge_connections(gateway)
        except (RuntimeUpdateError, core.DeployError, UnicodeError):
            return _safe_summary("deferred", component="images", reason="gateway_activity_unknown")
        if busy:
            return _safe_summary("deferred", component="images", reason="active_connections", connections=busy)
        capacity = _image_space_guard(gateway, changed, pulled=True)
        if capacity:
            return capacity
        if _policy_fingerprint(gateway) != policy:
            return _safe_summary("deferred", component="images", reason="user_policy_changed")
        transaction = {"schema": 1, "phase": "prepared", "root": str(gateway.root),
                       "old_images": old, "new_images": candidate, "policy": policy, "checkpoint": None}
        write_json(directory / "transaction.json", transaction)
        try:
            # Graceful stop has a bounded drain interval. There remains a small
            # race after the idle probe; this is a maintenance window, not HA.
            gateway.compose("stop", "--timeout", "60", *[s for s in services if s != "magpie"], timeout=180)
            with _quiet_core(directory):
                checkpoint = gateway.checkpoint(keep_stopped=True)
            transaction.update(phase="checkpointed", checkpoint=str(checkpoint))
            write_json(directory / "transaction.json", transaction)
            core.write_json(gateway.root / "images.lock.json", candidate)
            gateway.render()
            def before_edge():
                # Even a loopback API may have SSH users. Once *any* ingress is
                # reopened, rollback must preserve newly recorded usage.
                transaction["phase"] = "publishing"
                write_json(directory / "transaction.json", transaction)
            _start_candidate(gateway, policy, before_edge=before_edge)
            _publish_connectors(gateway)
            transaction["phase"] = "complete"
            write_json(directory / "transaction.json", transaction)
            return _safe_summary("updated", component="images", images=candidate, checkpoint=str(checkpoint),
                                 maintenance_restart=True)
        except Exception:
            try:
                # A policy mismatch can be caused by the candidate itself. Only
                # pre-publication recovery may restore the closed checkpoint.
                if transaction["phase"] in {"checkpointed", "validated"}:
                    with _quiet_core(directory):
                        gateway.restore_checkpoint(path(transaction["checkpoint"]), force_start=True)
                    if _policy_fingerprint(gateway) != policy:
                        raise RuntimeUpdateError("restored_policy_changed")
                    _local_health(gateway)
                    write_json(directory / "transaction.json", {**transaction, "phase": "rolled_back"})
                    return _safe_summary("rolled_back", component="images", images=old, data_restored=True,
                                         reason="candidate_validation_failed", automatic_retry_held=True)
                return _recover_images(directory, gateway, transaction)
            except Exception:
                gateway.compose("stop", "--timeout", "10", *[s for s in services if s != "magpie"],
                                timeout=60, check=False)
                raise RuntimeUpdateError("image_update_recovery_failed_ingress_closed") from None


def _route_directory(state_dir, *, create=False):
    return _owned(path(state_dir) / "routes", "routes", "ryuu-restart/agent-route", create=create)


def _route_receipt(raw):
    receipt = json_object(raw)
    legacy_keys = {"schema", "current", "previous", "proxy_group"}
    schema = receipt.get("schema")
    if (type(schema) is not int or schema not in (1, 2)
            or set(receipt) != (legacy_keys if schema == 1 else
                                legacy_keys | {"current_profile", "previous_profile"})
            or not isinstance(receipt["current"], str) or not SHA.fullmatch(receipt["current"])
            or (receipt["previous"] is not None and
                (not isinstance(receipt["previous"], str) or not SHA.fullmatch(receipt["previous"])))):
        raise RuntimeUpdateError("route_update_receipt_invalid")
    agent_route._proxy_group(receipt["proxy_group"])
    if schema == 2:
        snapshot = agent_route.claude_routing.preset_snapshot()
        known = tuple(agent_route._json_bytes(agent_route.export_profile(shared, snapshot=snapshot))
                      for shared in (True, False))
        for key in ("current_profile", "previous_profile"):
            value = receipt[key]
            if value is not None and (not isinstance(value, dict) or agent_route._json_bytes(value) not in known):
                raise RuntimeUpdateError("route_update_profile_unknown")
        if receipt["previous"] is None and receipt["previous_profile"] is not None:
            raise RuntimeUpdateError("route_update_receipt_invalid")
    return receipt


def current_routes(state_dir):
    directory = _route_directory(state_dir)
    if directory is None:
        return None
    raw = read_private(directory / "active.json", missing=True)
    if raw is None:
        return None
    receipt = _route_receipt(raw)
    group = agent_route._proxy_group(receipt["proxy_group"])
    profile = receipt.get("current_profile")
    include_claude = profile is not None
    include_shared = profile["include_shared"] if profile is not None else True
    profile_digest = agent_route._digest(agent_route._json_bytes(profile)) if include_claude else None
    target = directory / "releases" / receipt["current"]
    # prepare validates the export against separately verified data; no network
    # fetch is needed for a read-only current pointer inspection.
    cache = target / "cache"
    verified = agent_route.verify(cache)
    if verified["release_sha"] != receipt["current"]:
        raise RuntimeUpdateError("route_update_cache_pointer_changed")
    output = path(target / "exports" / route_prepare.export_name(receipt["current"], group, profile_digest))
    temporary = Path(tempfile.mkdtemp(prefix=".verify-export-", dir=directory))
    try:
        expected = agent_route.export(cache, temporary / "expected", group, mode="strict",
                                      include_claude=include_claude, include_shared=include_shared,
                                      expected_profile=profile)
        metadata = json_object(read_private(output / "export.json"))
        if (metadata.get("release_sha") != receipt["current"] or metadata.get("proxy_group") != group
                or metadata.get("mode") != "strict" or metadata.get("files") != expected["files"]
                or metadata.get("routing_profile") != profile
                or metadata.get("routing_profile_digest") != profile_digest
                or metadata.get("claude_routing") != expected.get("claude_routing")):
            raise RuntimeUpdateError("route_update_export_changed")
        actual = {path(p).relative_to(output).as_posix() for p in output.rglob("*") if not p.is_dir()}
        if actual != {*expected["files"], "export.json"}:
            raise RuntimeUpdateError("route_update_export_inventory_changed")
        for name, digest in expected["files"].items():
            if hashlib.sha256(read_private(output / name, maximum=16 * 1024 * 1024)).hexdigest() != digest:
                raise RuntimeUpdateError("route_update_export_digest_changed")
    finally:
        shutil.rmtree(temporary)
    desired_profile = agent_route.export_profile(True)
    return {"release_sha": receipt["current"], "stale": verified["stale"], "output": str(output),
            "client_applied": False, "cage_applied": False,
            "routing_profile": profile, "routing_profile_digest": profile_digest,
            "claude_routing": include_claude,
            "overlay_current": profile == desired_profile,
            "routing_update_available": profile != desired_profile}


def update_routes(state_dir, proxy_group="PROXY", *, release_sha=None, allow_stale=False, apply=True):
    group = agent_route._proxy_group(proxy_group)
    desired_profile = agent_route.export_profile(True)
    agent_route._claude_rules(group, True)
    sha = release_sha or route_prepare.latest_release()
    if not isinstance(sha, str) or not SHA.fullmatch(sha):
        raise RuntimeUpdateError("route_release_sha_invalid")
    directory = path(state_dir) / "routes"
    with lock(directory):
        _route_directory(state_dir, create=True)
        if apply:
            capacity = _space_guard("agent_route", [(directory, ROUTE_FREE_BYTES)])
            if capacity:
                return capacity
        previous = current_routes(state_dir)
        raw = read_private(directory / "active.json", missing=True)
        if raw and _route_receipt(raw)["proxy_group"] != group:
            raise RuntimeUpdateError("route_update_proxy_group_changed")
        if previous and previous["release_sha"] == sha:
            if previous["stale"] and not allow_stale:
                raise RuntimeUpdateError("route_publication_stale")
            if previous["routing_profile"] == desired_profile:
                return _safe_summary("unchanged", component="agent_route", **previous)
        if not apply:
            return _safe_summary("available", component="agent_route", candidate=sha,
                                 current=previous["release_sha"] if previous else None,
                                 candidate_profile=desired_profile,
                                 current_profile=previous["routing_profile"] if previous else None,
                                 client_applied=False, cage_applied=False)
        result = route_prepare.prepare(directory / "releases" / sha, group,
                                       release_sha=sha, allow_stale=allow_stale)
        if result["routing_profile"] != desired_profile:
            raise RuntimeUpdateError("route_update_profile_changed_during_prepare")
        write_json(directory / "active.json", {"schema": 2, "current": sha,
            "previous": previous["release_sha"] if previous else None, "proxy_group": group,
            "current_profile": desired_profile,
            "previous_profile": previous["routing_profile"] if previous else None})
        return _safe_summary("updated", component="agent_route", **result)


def _native_directory(state_dir, profile_state, name, *, create=False):
    name = ccg._name(name)
    identity = {"profile_state": str(path(profile_state)), "name": name}
    folder = name + "-" + _digest(identity)[:16]
    return _owned(path(state_dir) / "native" / folder, "native_claude", identity, create=create)


def _native_profile(profile_state, name):
    root = path(profile_state)
    registry = ccg._registry(root)
    ccg._check_wrapper(root, registry)
    profile, _, _ = ccg._generation(root, registry, name)
    return registry, profile


def _native_receipt(directory):
    raw = read_private(directory / "active.json", missing=True)
    if raw is None:
        return None
    value = json_object(raw)
    if (set(value) != {"schema", "version", "binary", "application_dir"} or value["schema"] != 1
            or not isinstance(value["version"], str) or not VERSION.fullmatch(value["version"])
            or value["application_dir"] != str(directory / "applications" / value["version"])
            or not isinstance(value["binary"], str) or not Path(value["binary"]).is_absolute()):
        raise RuntimeUpdateError("native_update_receipt_invalid")
    return value


def resolve_native_application(state_dir, profile_state, name):
    directory = _native_directory(state_dir, profile_state, name)
    if directory is None:
        return None
    pending = read_private(directory / "pending.json", missing=True)
    if pending and json_object(pending).get("phase") == "pending":
        raise RuntimeUpdateError("native_update_interrupted_run_updater_first")
    value = _native_receipt(directory)
    if value is None:
        return None
    _, profile = _native_profile(profile_state, name)
    if profile["managed_cli"] is not True or profile["binary"] != value["binary"]:
        raise RuntimeUpdateError("native_update_active_profile_changed")
    result = claude_setup.ensure_application(value["application_dir"], version=value["version"], install_missing=False)
    if (result.get("status") != "application_ready" or result.get("managed_installation") is not True
            or result.get("binary") != profile["binary"]):
        raise RuntimeUpdateError("native_update_application_not_verified")
    return result


def _restore_native(profile_state, name, original_generation, expected_generation):
    root = path(profile_state)
    with lock(root):
        registry = ccg._registry(root)
        entry = registry["profiles"].get(name)
        if not entry or entry["active"] != expected_generation or entry["previous"] != original_generation:
            raise RuntimeUpdateError("native_update_changed_during_rollback")
        old, _, config_dir = ccg._generation(root, registry, name, original_generation)
        ccg._binary(old["binary"])
        ccg._check_policy(config_dir, ccg._settings(old)["env"])
        entry["active"], entry["previous"] = original_generation, expected_generation
        write_json(root / ccg.REGISTRY, registry)


def _finish_native(directory, profile_state, name, pending):
    registry, profile = _native_profile(profile_state, name)
    if _digest(profile) != pending["desired_digest"]:
        raise RuntimeUpdateError("native_update_profile_changed_during_activation")
    generation = registry["profiles"][name]["active"]
    try:
        verified = ccg.status(profile_state, name, probe=True)
        if (verified.get("status") != "ready" or verified.get("gateway_authenticated") is not True
                or verified.get("model_available") is not True):
            raise RuntimeUpdateError("native_update_client_not_ready")
    except Exception:
        _restore_native(profile_state, name, pending["original_generation"], generation)
        write_json(directory / "pending.json", {**pending, "phase": "rolled_back"})
        return _safe_summary("rolled_back", component="native_claude", name=name,
                             reason="candidate_validation_failed", automatic_retry_held=True)
    value = {"schema": 1, "version": pending["version"], "binary": pending["binary"],
             "application_dir": pending["application_dir"]}
    with lock(path(profile_state)):
        current_registry, current_profile = _native_profile(profile_state, name)
        if (current_registry["profiles"][name]["active"] != generation
                or _digest(current_profile) != pending["desired_digest"]):
            raise RuntimeUpdateError("native_update_profile_changed_before_receipt")
        write_json(directory / "active.json", value)
        write_json(directory / "pending.json", {**pending, "phase": "complete"})
    return _safe_summary("updated", component="native_claude", name=name,
                         version=value["version"], binary=value["binary"], active_sessions_restarted=False,
                         **({key: pending[key] for key in ("artifact_sha256", "signature_method", "manifest_signature_verified")
                             if key in pending}))


def update_native(state_dir, profile_state, name, *, toolkit_directory=None, apply=True,
                  expected_version=None, isolated_probe=None):
    ccg._require_user()
    directory = path(state_dir) / "native" / (ccg._name(name) + "-" + _digest({
        "profile_state": str(path(profile_state)), "name": name})[:16])
    with lock(directory):
        _native_directory(state_dir, profile_state, name, create=True)
        registry, profile = _native_profile(profile_state, name)
        if not profile["managed_cli"]:
            return _safe_summary("external_managed", component="native_claude", name=name,
                                 reason="existing_user_cli_not_owned")
        raw_pending = read_private(directory / "pending.json", missing=True)
        pending = json_object(raw_pending) if raw_pending else None
        if pending and pending.get("phase") == "pending":
            if not apply:
                return _safe_summary("deferred", component="native_claude", reason="interrupted_update_needs_recovery")
            if _digest(profile) == pending.get("desired_digest"):
                if isolated_probe is not None:
                    verified_app = claude_setup.ensure_application(pending["application_dir"],
                        version=pending["version"], install_missing=False, isolated_probe=isolated_probe)
                    if (verified_app.get("status") != "application_ready"
                            or verified_app.get("binary") != profile["binary"]
                            or verified_app.get("managed_installation") is not True):
                        raise RuntimeUpdateError("native_update_recovery_application_invalid")
                return _finish_native(directory, profile_state, name, pending)
            if registry["profiles"][name]["active"] != pending.get("original_generation"):
                if profile["binary"] == pending.get("binary"):
                    # A user may rotate Key/model after activation but before
                    # the receipt commits. Validate their current generation;
                    # never restore an old Key to finish an update receipt.
                    verified_app = claude_setup.ensure_application(pending["application_dir"],
                        version=pending["version"], install_missing=False,
                        **({"isolated_probe": isolated_probe} if isolated_probe is not None else {}))
                    if (verified_app.get("status") != "application_ready"
                            or verified_app.get("binary") != profile["binary"]
                            or verified_app.get("managed_installation") is not True):
                        raise RuntimeUpdateError("native_update_recovery_application_invalid")
                    checked_profile = ccg.status(profile_state, name, probe=True)
                    if checked_profile.get("status") != "ready":
                        raise RuntimeUpdateError("native_update_recovery_client_not_ready")
                    with lock(path(profile_state)):
                        current_registry, current_profile = _native_profile(profile_state, name)
                        if _digest(current_profile) != _digest(profile):
                            raise RuntimeUpdateError("native_update_profile_changed_before_receipt")
                        write_json(directory / "active.json", {"schema": 1, "version": pending["version"],
                            "binary": pending["binary"], "application_dir": pending["application_dir"]})
                        write_json(directory / "pending.json", {**pending, "phase": "complete"})
                    return _safe_summary("updated", component="native_claude", name=name,
                        version=pending["version"], binary=pending["binary"], active_sessions_restarted=False,
                        intervening_profile_changes_preserved=True)
                write_json(directory / "pending.json", {**pending, "phase": "superseded"})
                return _safe_summary("deferred", component="native_claude", name=name,
                                     reason="profile_changed_retry_next_run")
            # A crash after recording the fixed candidate but before profile
            # CAS must resume that same candidate. Never replace it with a new
            # floating stable release during recovery.
            if expected_version is not None and expected_version != pending.get("version"):
                raise RuntimeUpdateError("native_pending_candidate_mismatch")
            expected_version = pending.get("version")
        if expected_version is None:
            try:
                version = claude_setup._small(claude_setup.RELEASE_ROOT + "/stable", maximum=256).decode("ascii").strip()
            except UnicodeError:
                raise RuntimeUpdateError("native_stable_response_invalid") from None
        else:
            version = expected_version
        if not isinstance(version, str) or not VERSION.fullmatch(version):
            raise RuntimeUpdateError("native_stable_version_invalid")
        checked = claude_setup._probe(profile["binary"], directory)
        current = checked["version"]
        if tuple(map(int, version.split("."))) <= tuple(map(int, current.split("."))):
            return _safe_summary("unchanged", component="native_claude", name=name, version=current,
                                 stable=version, downgrade_avoided=version != current)
        if pending and pending.get("phase") == "rolled_back" and pending.get("version") == version:
            return _safe_summary("deferred", component="native_claude", reason="failed_cli_version_held", version=version)
        if not apply:
            return _safe_summary("available", component="native_claude", name=name, current=current, candidate=version)
        capacity = _space_guard("native_claude", [(directory, NATIVE_FREE_BYTES)])
        if capacity:
            return {**capacity, "name": name}
        application = directory / "applications" / version
        result = claude_setup.ensure_application(application, version=version, install_missing=True,
            **({"isolated_probe": isolated_probe} if isolated_probe is not None else {}))
        if result.get("status") != "application_ready" or result.get("managed_installation") is not True:
            return _safe_summary("deferred", component="native_claude", name=name, reason="official_cli_not_ready")
        if isolated_probe is not None and (result.get("manifest_signature_verified") is not True
                or result.get("signature_method") != "gpg_manifest"
                or not isinstance(result.get("artifact_sha256"), str)
                or not re.fullmatch(r"[a-f0-9]{64}", result["artifact_sha256"])):
            raise RuntimeUpdateError("native_compatibility_artifact_attestation_missing")
        desired = {**profile, "binary": result["binary"]}
        pending = {"schema": 1, "phase": "pending", "original_generation": registry["profiles"][name]["active"],
                   "desired_digest": _digest(desired), "version": version, "binary": result["binary"],
                   "application_dir": str(application)}
        if isolated_probe is not None:
            pending.update({key: result[key] for key in ("artifact_sha256", "signature_method", "manifest_signature_verified")})
        write_json(directory / "pending.json", pending)
        try:
            ccg.install(profile_state, name, profile["url"], profile["key"], profile["model"], result["binary"],
                        bin_dir=Path(registry["launcher"]["path"]).parent, privacy=profile["privacy"],
                        toolkit_directory=toolkit_directory or Path(registry["launcher"]["source"]).parents[1],
                        managed_cli=True, replace_binary=True, make_default=False,
                        expected_generation=pending["original_generation"])
        except Exception:
            with lock(path(profile_state)):
                current_registry = ccg._registry(path(profile_state))
                current_entry = current_registry["profiles"].get(name)
                if not current_entry or current_entry["enabled"] is not True:
                    write_json(directory / "pending.json", {**pending, "phase": "superseded"})
                    return _safe_summary("deferred", component="native_claude", name=name,
                                         reason="profile_disabled_during_update")
                current_registry, current_profile = _native_profile(profile_state, name)
                if (current_registry["profiles"][name]["active"] != pending["original_generation"]
                        and _digest(current_profile) != pending["desired_digest"]):
                    # A failed CAS after a user action is not an invitation to
                    # retry stale credentials. Next run reads their fresh state.
                    write_json(directory / "pending.json", {**pending, "phase": "superseded"})
                    return _safe_summary("deferred", component="native_claude", name=name,
                                         reason="profile_changed_retry_next_run")
            raise
        return _finish_native(directory, profile_state, name, pending)


def cage_runtime_status():
    return _safe_summary("needs_manual_upgrade", component="claude_cage",
        reason="application_and_vm_upgrade_requires_platform_workflow", source_sync_supported=True)
