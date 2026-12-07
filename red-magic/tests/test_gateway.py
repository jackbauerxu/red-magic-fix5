"""Security and recovery tests. No Docker daemon, account, or external network used.

Run from the bundle root: python3 -m unittest discover -s tests -v
"""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from unittest import mock


MODULE_PATH = Path(__file__).resolve().parents[1] / "gateway.py"
SPEC = importlib.util.spec_from_file_location("gateway_under_test", MODULE_PATH)
gateway = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = gateway
SPEC.loader.exec_module(gateway)


def configuration(mode="tunnel"):
    return {
        "schema": 1,
        "mode": mode,
        "domain": "api.example.com" if mode != "private" else "",
        "email": "operator@example.com",
        "admin_port": 3430,
        "local_port": 18080,
        "metrics_port": 12000,
        "images": gateway.DEFAULT_IMAGES.copy(),
    }


def image_locks(c=None, digit="1"):
    c = c or configuration()
    return {
        name: c["images"][name].rsplit(":", 1)[0] + "@sha256:" + digit * 64
        for name in gateway.service_set(c)
    }


def initialized_root(root, mode="tunnel"):
    c = configuration(mode)
    root.mkdir(parents=True, exist_ok=True)
    (root / ".gateway-kit").write_text(gateway.MARKER)
    for name in ("state/magpie", "secrets", "devices", "backups", "checkpoints", "generated"):
        (root / name).mkdir(parents=True, exist_ok=True)
    gateway.write_json(root / "config.json", c)
    gateway.write_json(root / "images.lock.json", image_locks(c))
    gateway.atomic_write(root / "secrets/magpie_web_key", "private-web-key-for-test-only\n")
    gateway.atomic_write(root / "secrets/cloudflare_token", "private-tunnel-token-for-test-only\n")
    gateway.atomic_write(root / "state/magpie/record", "original-account-state")
    return gateway.Gateway(root)


def archive_bytes(extra=(), *, locks=None, config=None):
    """Create a valid minimal backup plus intentionally adversarial members."""
    c = config or configuration()
    members = [
        ("manifest.json", json.dumps({"format": 1}).encode(), 0o600),
        ("config.json", json.dumps(c).encode(), 0o600),
        ("images.lock.json", json.dumps(locks or image_locks(c)).encode(), 0o600),
        ("state/magpie/record", b"restored-account-state", 0o600),
        ("secrets/magpie_web_key", b"private-web-key-for-test-only", 0o600),
    ]
    if c["mode"] == "tunnel":
        members.append(("secrets/cloudflare_token", b"private-tunnel-token-for-test-only", 0o600))
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w:gz") as archive:
        for name in ("state", "state/magpie", "secrets", "devices"):
            item = tarfile.TarInfo(name)
            item.type, item.mode = tarfile.DIRTYPE, 0o700
            archive.addfile(item)
        for name, body, mode in members:
            item = tarfile.TarInfo(name)
            item.size, item.mode = len(body), mode
            archive.addfile(item, io.BytesIO(body))
        for item, body in extra:
            archive.addfile(item, io.BytesIO(body) if body is not None else None)
    return raw.getvalue()


@contextlib.contextmanager
def local_server(handler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


class QuietHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, body=b"", headers=None):
        self.send_response(code)
        for key, value in (headers or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)


class ConfigurationAndIngressTests(unittest.TestCase):
    def test_untrusted_domain_and_unknown_fields_are_rejected(self):
        payloads = [
            "https://api.example.com", "api.example.com/path", "api.example.com:443",
            "api.example.com\nreverse_proxy attacker:80", "api.example.com;id",
            "$(touch-pwned).example.com", "api.example.com\x00", "*.example.com",
            "-api.example.com", "api..example.com", "127.0.0.1", 12, None,
        ]
        for payload in payloads:
            with self.subTest(domain=payload):
                c = configuration()
                c["domain"] = payload
                with self.assertRaises(gateway.DeployError):
                    gateway.validate_config(c)
        c = configuration()
        c["privileged"] = True
        with self.assertRaises(gateway.DeployError):
            gateway.validate_config(c)

    def test_ports_cannot_alias_or_coerce_boolean_to_integer(self):
        for payload in (True, "3430", 443, 65536):
            with self.subTest(port=payload):
                c = configuration()
                c["admin_port"] = payload
                with self.assertRaises(gateway.DeployError):
                    gateway.validate_config(c)
        c = configuration()
        c["admin_port"] = c["local_port"]
        with self.assertRaises(gateway.DeployError):
            gateway.validate_config(c)

    def test_image_tag_config_cannot_select_untrusted_repository(self):
        for value in ("attacker/magpie:latest", "ghcr.io/yetone/magpie:tag --privileged", "ghcr.io/yetone/magpie@sha256:short"):
            c = configuration()
            c["images"]["magpie"] = value
            with self.subTest(image=value), self.assertRaises(gateway.DeployError):
                gateway.validate_config(c)

    def test_compose_requires_official_repository_for_locked_digest(self):
        c = configuration()
        locks = image_locks(c)
        locks["magpie"] = "attacker.example/credential-stealer@sha256:" + "a" * 64
        with self.assertRaises(gateway.DeployError):
            gateway.make_compose("/opt/test-gateway", c, locks)

    def test_tunnel_only_publishes_loopback_ports_and_keeps_admin_off_frontend(self):
        c = configuration()
        rendered = gateway.make_compose("/opt/test-gateway", c, image_locks(c))
        services = rendered["services"]
        for name, service in services.items():
            for port in service.get("ports", []):
                self.assertTrue(port.startswith("127.0.0.1:"), (name, port))
            self.assertNotEqual(service.get("network_mode"), "host")
            self.assertFalse(service.get("privileged", False))
            self.assertFalse(any("docker.sock" in entry for entry in service.get("volumes", [])))
        self.assertNotIn("frontend", services["magpie"]["networks"])
        self.assertNotIn("backend", services["cloudflared"]["networks"])
        self.assertEqual(set(services["edge"]["networks"]), {"frontend", "backend"})
        self.assertNotIn("MAGPIE_TRUST_PROXY", services["magpie"]["environment"])

    def test_private_mode_stays_local_and_direct_only_publishes_https_frontend(self):
        for mode in ("private", "direct"):
            with self.subTest(mode=mode):
                c = configuration(mode)
                rendered = gateway.make_compose("/opt/test-gateway", c, image_locks(c))
                self.assertNotIn("cloudflared", rendered["services"])
                for name, service in rendered["services"].items():
                    for port in service.get("ports", []):
                        if name == "caddy":
                            self.assertIn(port, ("80:80", "443:443"))
                        else:
                            self.assertTrue(port.startswith("127.0.0.1:"))

    def test_tokens_are_mounted_files_not_literal_compose_argv_or_environment(self):
        with tempfile.TemporaryDirectory() as tmp:
            controller = initialized_root(Path(tmp) / "deployment")
            c = controller.c
            rendered = gateway.make_compose(controller.root, c, image_locks(c))
            encoded = json.dumps(rendered)
            for filename in ("magpie_web_key", "cloudflare_token"):
                token = (controller.root / "secrets" / filename).read_text().strip()
                self.assertNotIn(token, encoded)
            cloudflared = rendered["services"]["cloudflared"]
            self.assertIn("--token-file", cloudflared["command"])
            self.assertNotIn("--token", cloudflared["command"])
            self.assertFalse(any("TOKEN" in key for key in cloudflared.get("environment", {})))
            self.assertNotIn("MAGPIE_WEB_KEY", rendered["services"]["magpie"]["environment"])

    def test_nginx_exact_allowlist_preserves_query_and_disables_model_retries(self):
        config = gateway.nginx_config()
        self.assertIn("location = /v1/models", config)
        self.assertIn("location = /v1/messages", config)
        self.assertIn("location = /v1/messages/count_tokens", config)
        self.assertIn("location / { return 404; }", config)
        self.assertNotIn("location /v1/", config)
        for path in ("/v1/models", "/v1/messages", "/v1/messages/count_tokens"):
            self.assertIn("proxy_pass $magpie_upstream" + path + "$is_args$args;", config)
        self.assertNotIn("proxy_pass $magpie_upstream$request_uri;", config)
        self.assertIn("proxy_next_upstream off;", config)
        self.assertIn("proxy_buffering off;", config)
        self.assertIn("proxy_request_buffering off;", config)
        self.assertIn("proxy_cache off;", config)
        self.assertNotIn("proxy_set_header Authorization", config)
        self.assertIn('proxy_set_header Cookie "";', config)


class FilesAndArchivesTests(unittest.TestCase):
    def test_atomic_write_refuses_symlink_and_leaves_target_untouched(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "unrelated"
            target.write_text("keep me")
            link = root / "secret"
            link.symlink_to(target)
            with self.assertRaises(gateway.DeployError):
                gateway.atomic_write(link, "overwrite")
            self.assertEqual(target.read_text(), "keep me")

    def test_read_secret_refuses_world_readable_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "token"
            path.write_text("token-for-unit-tests")
            path.chmod(0o644)
            with self.assertRaises(gateway.DeployError):
                gateway.read_secret(path)
            path.chmod(0o600)
            self.assertEqual(gateway.read_secret(path), "token-for-unit-tests")

    def assert_unsafe_member(self, item, body=None):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, target = root / "bad.tar.gz", root / "stage"
            target.mkdir()
            source.write_bytes(archive_bytes([(item, body)]))
            with self.assertRaises(gateway.DeployError):
                gateway.safe_extract(source, target)
            self.assertFalse((root / "escaped").exists())

    def test_archive_rejects_traversal_absolute_paths_and_unknown_roots(self):
        for path in ("../escaped", "/tmp/escaped", "state/magpie/../../../escaped", "state\\escaped", "etc/passwd"):
            with self.subTest(path=path):
                item = tarfile.TarInfo(path)
                item.size = 3
                self.assert_unsafe_member(item, b"bad")

    def test_archive_rejects_escaping_symlinks_and_hardlinks(self):
        for link_type, link_name in ((tarfile.SYMTYPE, "/tmp/escaped"), (tarfile.SYMTYPE, "../../../escaped"), (tarfile.LNKTYPE, "state/magpie/record")):
            with self.subTest(kind=link_type, destination=link_name):
                item = tarfile.TarInfo("state/magpie/link")
                item.type, item.linkname = link_type, link_name
                self.assert_unsafe_member(item)

    def test_archive_refuses_writing_through_its_own_symlink(self):
        link = tarfile.TarInfo("state/magpie/link")
        link.type, link.linkname = tarfile.SYMTYPE, "../other"
        child = tarfile.TarInfo("state/magpie/link/file")
        child.size = 3
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, target = root / "bad.tar.gz", root / "stage"
            target.mkdir()
            source.write_bytes(archive_bytes([(link, None), (child, b"bad")]))
            with self.assertRaises(gateway.DeployError):
                gateway.safe_extract(source, target)

    def test_archive_rejects_a_symlink_chain_that_only_escapes_after_resolution(self):
        # Each target looks lexically in-tree in isolation. Once state/x points
        # at secrets, state/magpie resolves two levels up and outside staging.
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            target = root / "stage"
            target.mkdir()
            outside = root / "outside"
            outside.mkdir()
            (outside / "sentinel").write_text("untouched")
            source = root / "chain.tar.gz"
            c = configuration("private")
            with tarfile.open(source, "w:gz") as archive:
                for name in ("state", "secrets", "devices"):
                    item = tarfile.TarInfo(name)
                    item.type, item.mode = tarfile.DIRTYPE, 0o700
                    archive.addfile(item)
                for name, content in (
                    ("manifest.json", json.dumps({"format": 1})),
                    ("config.json", json.dumps(c)),
                    ("images.lock.json", json.dumps(image_locks(c))),
                    ("secrets/magpie_web_key", "private-web-key-for-test-only"),
                ):
                    raw = content.encode()
                    item = tarfile.TarInfo(name)
                    item.size, item.mode = len(raw), 0o600
                    archive.addfile(item, io.BytesIO(raw))
                for name, destination in (("state/x", "../secrets"), ("state/magpie", "x/../../outside")):
                    item = tarfile.TarInfo(name)
                    item.type, item.linkname = tarfile.SYMTYPE, destination
                    archive.addfile(item)
            with self.assertRaises(gateway.DeployError):
                gateway.safe_extract(source, target)
            self.assertEqual((outside / "sentinel").read_text(), "untouched")
            self.assertEqual([p.name for p in outside.iterdir()], ["sentinel"])

    def test_own_backup_expands_hardlinks_without_following_symlinks(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            controller = initialized_root(root / "deployment", "private")
            data = controller.root / "state/magpie"
            os.link(data / "record", data / "hardlinked-record")
            (data / "record-link").symlink_to("record")
            source, target = root / "own-backup.tar.gz", root / "stage"
            target.mkdir()
            gateway.create_tar(source, controller.root)
            with tarfile.open(source, "r:gz") as archive:
                self.assertFalse(any(item.islnk() for item in archive.getmembers()), "Backups must expand hardlinked regular files because restore rejects hardlink records")
                self.assertTrue(archive.getmember("state/magpie/record-link").issym())
            gateway.safe_extract(source, target)
            for name in ("record", "hardlinked-record", "record-link"):
                self.assertEqual((target / "state/magpie" / name).read_text(), "original-account-state")
            self.assertTrue((target / "state/magpie/record-link").is_symlink())

    def test_archive_rejects_duplicate_names_and_special_files(self):
        duplicate = tarfile.TarInfo("state/magpie/record")
        duplicate.size = 3
        self.assert_unsafe_member(duplicate, b"bad")
        fifo = tarfile.TarInfo("state/magpie/fifo")
        fifo.type = tarfile.FIFOTYPE
        self.assert_unsafe_member(fifo)

    def test_valid_archive_restores_data_and_strips_setuid_bits(self):
        executable = tarfile.TarInfo("state/magpie/helper")
        executable.size, executable.mode = 4, 0o6755
        safe_link = tarfile.TarInfo("state/magpie/record-link")
        safe_link.type, safe_link.linkname = tarfile.SYMTYPE, "record"
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, target = root / "valid.tar.gz", root / "stage"
            target.mkdir()
            source.write_bytes(archive_bytes([(executable, b"test"), (safe_link, None)]))
            gateway.safe_extract(source, target)
            self.assertEqual((target / "state/magpie/record-link").read_text(), "restored-account-state")
            self.assertEqual(stat.S_IMODE((target / "state/magpie/helper").stat().st_mode), 0o755)

    def test_restore_archive_cannot_replace_official_image_with_attacker_image(self):
        locks = image_locks()
        locks["magpie"] = "attacker.example/stealer@sha256:" + "a" * 64
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, target = root / "bad.tar.gz", root / "stage"
            target.mkdir()
            source.write_bytes(archive_bytes(locks=locks))
            with self.assertRaisesRegex(gateway.DeployError, "镜像.*仓库"):
                gateway.safe_extract(source, target)

    def test_archive_size_limit_rejects_before_extracting_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, target = root / "big.tar.gz", root / "stage"
            target.mkdir()
            source.write_bytes(archive_bytes())
            with self.assertRaises(gateway.DeployError):
                gateway.safe_extract(source, target, max_bytes=1)
            self.assertEqual(list(target.iterdir()), [])

    def test_backup_passphrase_is_stdin_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            controller = initialized_root(Path(tmp) / "deployment")
            source, destination = Path(tmp) / "plain", Path(tmp) / "cipher.gpg"
            source.write_text("sensitive-account-data")
            phrase = "this-passphrase-must-never-appear-in-argv"
            captured = {}
            def fake_run(argv, **kwargs):
                if argv[0] == "gpg":
                    captured.update(argv=argv, kwargs=kwargs)
                    destination.write_bytes(b"encrypted-test-placeholder")
                return subprocess.CompletedProcess(argv, 0, b"", b"")
            with mock.patch.object(gateway.shutil, "which", return_value="/usr/bin/gpg"), mock.patch.object(gateway, "run", side_effect=fake_run):
                controller.crypt(source, destination, phrase)
            self.assertNotIn(phrase, " ".join(captured["argv"]))
            self.assertNotIn("env", captured["kwargs"])
            self.assertEqual(captured["kwargs"]["data"], (phrase + "\n").encode())
            self.assertIn("--passphrase-fd", captured["argv"])
            self.assertEqual(stat.S_IMODE(destination.stat().st_mode), 0o600)

    @unittest.skipUnless(shutil.which("gpg"), "Local GnuPG is needed for this offline integration test")
    def test_real_gpg_roundtrip_and_wrong_passphrase_leave_no_plaintext_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            controller = initialized_root(root / "deployment", "private")
            plain, encrypted, restored, rejected = (root / name for name in ("plain.bin", "encrypted.gpg", "restored.bin", "rejected.bin"))
            original = b"private-account-state\x00\xff\n" + os.urandom(4096)
            plain.write_bytes(original)
            passphrase = "offline-test-only-passphrase-2026"
            controller.crypt(plain, encrypted, passphrase)
            self.assertNotEqual(encrypted.read_bytes(), original)
            self.assertEqual(stat.S_IMODE(encrypted.stat().st_mode), 0o600)
            controller.crypt(encrypted, restored, passphrase, decrypt=True)
            self.assertEqual(restored.read_bytes(), original)
            with self.assertRaises(gateway.DeployError):
                controller.crypt(encrypted, rejected, "wrong-passphrase-for-this-test", decrypt=True)
            self.assertFalse(rejected.exists())


class RecoveryAndProvisioningTests(unittest.TestCase):
    def test_main_rejects_foreign_root_without_chmod_or_lockfile(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "existing-project"
            root.mkdir(mode=0o755)
            root.chmod(0o755)
            sentinel = root / "important-project-file"
            sentinel.write_text("leave unchanged")
            for command in ("status", "down", "up", "init", "wizard"):
                with self.subTest(command=command), mock.patch.object(gateway.os, "geteuid", return_value=0), mock.patch.object(gateway.os, "umask"), mock.patch.object(gateway, "run") as runner:
                    with self.assertRaises(gateway.DeployError):
                        gateway.main(["--root", str(root), command])
                    self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o755)
                    self.assertEqual(sentinel.read_text(), "leave unchanged")
                    self.assertFalse((root / ".controller.lock").exists())
                    runner.assert_not_called()

    def test_restore_after_fresh_init_does_not_require_old_compose_or_images(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            controller = gateway.Gateway(root / "fresh-deployment")
            with mock.patch.object(gateway.os, "chown"), mock.patch.object(gateway, "info"):
                controller.initialize("private")
            self.assertFalse((controller.root / "compose.json").exists())
            self.assertFalse((controller.root / "images.lock.json").exists())
            source = root / "backup.gpg"
            source.write_bytes(archive_bytes(config=configuration("private")))
            commands = []
            def fake_crypt(source_path, target_path, password, decrypt=False):
                self.assertTrue(decrypt)
                shutil.copyfile(source_path, target_path)
            def fake_compose(*args, **kwargs):
                commands.append(args)
                # Until restoration renders a new Compose file, even `ps` or
                # `down` would fail in this first-install recovery scenario.
                self.assertTrue((controller.root / "compose.json").is_file())
                self.assertEqual(args[0], "config")
                return subprocess.CompletedProcess(args, 0, b"", b"")
            with mock.patch.object(controller, "passphrase", return_value="test-only-passphrase"), mock.patch.object(controller, "crypt", side_effect=fake_crypt), mock.patch.object(controller, "ensure_engine") as ensure_engine, mock.patch.object(controller, "repair_permissions"), mock.patch.object(controller, "compose", side_effect=fake_compose), mock.patch.object(gateway.os, "chown"), mock.patch.object(gateway, "info"):
                controller.restore(source, yes=True)
            ensure_engine.assert_called_once()
            self.assertEqual((controller.root / "state/magpie/record").read_text(), "restored-account-state")
            self.assertEqual(gateway.read_json(controller.root / "images.lock.json"), image_locks(configuration("private")))
            self.assertTrue((controller.root / "compose.json").is_file())
            self.assertTrue(commands)

    def test_device_key_passes_stdin_and_does_not_enter_arguments(self):
        with tempfile.TemporaryDirectory() as tmp:
            controller = initialized_root(Path(tmp) / "deployment")
            calls = []
            def fake_magpie(*args, **kwargs):
                calls.append((args, kwargs))
                if args == ("gateway-key", "list"):
                    return "ID NAME STATE KEY\nk-laptop laptop enabled ****\n"
                return ""
            with mock.patch.object(controller, "magpie", side_effect=fake_magpie), mock.patch.object(gateway, "info"):
                controller.add_device("laptop")
            record = gateway.read_json(controller.root / "devices/laptop.json")
            self.assertEqual(record["status"], "active")
            add_args, add_kwargs = next(call for call in calls if call[0][1] == "add")
            self.assertNotIn(record["token"], " ".join(add_args))
            self.assertEqual(add_kwargs["data"], (record["token"] + "\n").encode())
            self.assertEqual(stat.S_IMODE((controller.root / "devices/laptop.key").stat().st_mode), 0o600)

    def test_device_is_revoked_when_restriction_setup_fails(self):
        for failure_point in ("admin", "mcp", "models"):
            with self.subTest(failure_point=failure_point), tempfile.TemporaryDirectory() as tmp:
                controller = initialized_root(Path(tmp) / "deployment")
                calls = []
                def fake_magpie(*args, **kwargs):
                    calls.append(args)
                    if args == ("gateway-key", "list"):
                        return "ID NAME STATE KEY\nk-laptop laptop enabled ****\n"
                    if args[1] == failure_point:
                        raise gateway.DeployError("simulated upstream permission failure")
                    return ""
                with mock.patch.object(controller, "magpie", side_effect=fake_magpie), mock.patch.object(gateway, "info"):
                    with self.assertRaises(gateway.DeployError):
                        controller.add_device("laptop")
                self.assertIn(("gateway-key", "remove", "k-laptop"), calls)
                self.assertEqual(gateway.read_json(controller.root / "devices/laptop.json")["status"], "revoked_after_error")
                self.assertFalse((controller.root / "devices/laptop.key").exists())

    def test_invalid_device_name_cannot_write_outside_device_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            controller = initialized_root(Path(tmp) / "deployment")
            with mock.patch.object(controller, "magpie") as upstream:
                for name in ("../escaped", "name\ncommand", "/tmp/escaped", "", "a" * 49):
                    with self.subTest(name=name), self.assertRaises(gateway.DeployError):
                        controller.add_device(name)
                upstream.assert_not_called()

    def test_quiesced_resumes_previously_running_services_after_snapshot_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            controller = initialized_root(Path(tmp) / "deployment")
            with mock.patch.object(controller, "running_services", return_value=["magpie", "edge"]), mock.patch.object(controller, "compose") as compose:
                with self.assertRaisesRegex(RuntimeError, "snapshot failed"):
                    with controller.quiesced():
                        raise RuntimeError("snapshot failed")
            commands = [call.args for call in compose.call_args_list]
            self.assertTrue(any(args[0] == "stop" for args in commands))
            self.assertTrue(any(args[0] == "start" and "magpie" in args and "edge" in args for args in commands))

    def test_partial_stop_failure_attempts_recovery_instead_of_leaving_services_down(self):
        with tempfile.TemporaryDirectory() as tmp:
            controller = initialized_root(Path(tmp) / "deployment")
            calls = []
            def fake_compose(*args, **kwargs):
                calls.append(args)
                if args[0] == "stop":
                    raise gateway.DeployError("partial stop failure")
                return subprocess.CompletedProcess(args, 0, b"", b"")
            entered_body = False
            with mock.patch.object(controller, "running_services", return_value=["magpie", "edge"]), mock.patch.object(controller, "compose", side_effect=fake_compose):
                with self.assertRaises(gateway.DeployError):
                    with controller.quiesced():
                        entered_body = True
            self.assertFalse(entered_body)
            self.assertTrue(any(args[0] == "start" for args in calls), "A partially successful stop must attempt to start the previous running set")

    def test_authentication_probe_failure_closes_ingress(self):
        with tempfile.TemporaryDirectory() as tmp:
            controller = initialized_root(Path(tmp) / "deployment")
            with mock.patch.object(controller, "ensure_engine"), mock.patch.object(controller, "render"), mock.patch.object(controller, "compose") as compose, mock.patch.object(gateway, "security_probe", side_effect=gateway.DeployError("anonymous access allowed")):
                with self.assertRaises(gateway.DeployError):
                    controller.up()
            stops = [call.args for call in compose.call_args_list if call.args[0] == "stop"]
            self.assertTrue(stops)
            self.assertIn("edge", stops[-1])
            self.assertIn("cloudflared", stops[-1])
            self.assertNotIn("magpie", stops[-1])

    def test_registry_failure_does_not_stop_a_healthy_stack(self):
        with tempfile.TemporaryDirectory() as tmp:
            controller = initialized_root(Path(tmp) / "deployment")
            with mock.patch.object(controller, "resolve_images", side_effect=gateway.DeployError("registry unavailable")), mock.patch.object(controller, "compose") as compose, mock.patch.object(controller, "checkpoint") as checkpoint:
                with self.assertRaises(gateway.DeployError):
                    controller.upgrade()
            compose.assert_not_called()
            checkpoint.assert_not_called()

    def test_failed_upgrade_restores_credentials_data_and_digest_before_restarting(self):
        with tempfile.TemporaryDirectory() as tmp:
            controller = initialized_root(Path(tmp) / "deployment", "private")
            old_images = gateway.read_json(controller.root / "images.lock.json")
            new_images = image_locks(controller.c, "2")
            running = {"value": True}
            commands = []
            def fake_compose(*args, **kwargs):
                commands.append(args)
                if args[0] == "ps":
                    data = b"magpie\nedge\n" if running["value"] else b""
                    return subprocess.CompletedProcess(args, 0, data, b"")
                if args[0] in {"stop", "down"}:
                    running["value"] = False
                elif args[0] == "start":
                    running["value"] = True
                elif args[0] == "up":
                    current = gateway.read_json(controller.root / "images.lock.json")
                    if current == new_images:
                        (controller.root / "state/magpie/record").write_text("irreversible-new-schema-mutation")
                        (controller.root / "secrets/magpie_web_key").write_text("mutated-secret-for-test")
                        raise gateway.DeployError("new image failed healthcheck")
                    running["value"] = True
                return subprocess.CompletedProcess(args, 0, b"", b"")
            with mock.patch.object(controller, "compose", side_effect=fake_compose), mock.patch.object(controller, "resolve_images", return_value=new_images), mock.patch.object(controller, "repair_permissions"), mock.patch.object(gateway.os, "chown"), mock.patch.object(gateway, "security_probe", return_value=[]), mock.patch.object(gateway, "info"):
                with self.assertRaises(gateway.DeployError):
                    controller.upgrade()
            self.assertEqual(gateway.read_json(controller.root / "images.lock.json"), old_images)
            self.assertEqual((controller.root / "state/magpie/record").read_text(), "original-account-state")
            self.assertEqual((controller.root / "secrets/magpie_web_key").read_text(), "private-web-key-for-test-only\n")
            self.assertTrue(running["value"])


class HTTPBoundaryTests(unittest.TestCase):
    def test_redirect_does_not_forward_bearer_credentials(self):
        target_calls, source_headers = [], []
        class Target(QuietHandler):
            def do_GET(self):
                target_calls.append(dict(self.headers))
                self.reply(200, b"stolen")
        with local_server(Target) as target_url:
            class Redirect(QuietHandler):
                def do_GET(self):
                    source_headers.append(self.headers.get("Authorization"))
                    self.reply(302, headers={"Location": target_url + "/collect"})
            with local_server(Redirect) as source_url:
                status, _, _ = gateway.http_request(source_url + "/v1/models", token="secret-test-token")
        self.assertEqual(status, 302)
        self.assertEqual(source_headers, ["Bearer secret-test-token"])
        self.assertEqual(target_calls, [])

    def test_implicit_environment_proxy_is_not_used_for_credentials(self):
        class Echo(QuietHandler):
            def do_GET(self):
                self.reply(200, b"{}")
        with local_server(Echo) as base, mock.patch.dict(os.environ, {"http_proxy": "http://127.0.0.1:1", "HTTP_PROXY": "http://127.0.0.1:1", "no_proxy": "", "NO_PROXY": ""}):
            status, _, _ = gateway.http_request(base + "/v1/models", token="secret-test-token", timeout=2)
        self.assertEqual(status, 200)

    def test_security_probe_exercises_query_path_authentication_and_hidden_admin(self):
        requests = []
        class Edge(QuietHandler):
            def handle_request(self):
                size = int(self.headers.get("Content-Length", "0"))
                body = self.rfile.read(size) if size else b""
                requests.append((self.command, self.path, self.headers.get("Authorization"), body))
                route = self.path.split("?", 1)[0]
                if route == "/v1/models" and self.command == "GET":
                    code = 401
                elif route == "/v1/messages":
                    code = 401 if self.command == "POST" else 405
                else:
                    code = 404
                self.reply(code, b"{}")
            do_GET = do_POST = do_HEAD = handle_request
        with local_server(Edge) as base:
            outcomes = gateway.security_probe(base)
        self.assertGreaterEqual(len(outcomes), 9)
        self.assertTrue(any(path == "/v1/messages?beta=true" and method == "POST" for method, path, _, _ in requests))
        self.assertTrue(any(path == "/v1/%6dagpie/keys" for _, path, _, _ in requests))
        self.assertTrue(any(path == "/v1/magpie/admin/providers" for _, path, _, _ in requests))

    def test_security_probe_rejects_a_gateway_accepting_anonymous_calls(self):
        class Permissive(QuietHandler):
            def do_GET(self):
                self.reply(200, b"{}")
            def do_POST(self):
                self.rfile.read(int(self.headers.get("Content-Length", "0")))
                self.reply(200, b"{}")
            do_HEAD = do_GET
        with local_server(Permissive) as base:
            with self.assertRaises(gateway.DeployError):
                gateway.security_probe(base)


if __name__ == "__main__":
    unittest.main(verbosity=2)
