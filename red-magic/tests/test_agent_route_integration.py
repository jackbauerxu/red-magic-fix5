"""Offline integration tests for the independent AgentRoute data adapter."""

from contextlib import redirect_stdout, redirect_stderr
from datetime import datetime, timedelta, timezone
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import types
import unittest
from unittest import mock


SCRIPT = Path(__file__).resolve().parents[1] / "integrations" / "agent_route.py"
SPEC = importlib.util.spec_from_file_location("gateway_agent_route", SCRIPT)
route = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(route)
NOW = datetime(2026, 11, 13, 12, tzinfo=timezone.utc)
FIRST_SHA = "a" * 40
SECOND_SHA = "b" * 40
THIRD_SHA = "c" * 40


def encoded(value):
    return (json.dumps(value, ensure_ascii=False, indent=2) + "\n").encode()


class Release:
    """Small data with the actual published manifest/index shapes and all licences."""

    def __init__(self, sha=FIRST_SHA, when=NOW):
        self.sha = sha
        self.requests = []
        self.files = {
            "LICENSE": b"Test GPL notice\n",
            "NOTICE.md": b"Test source attributions\n",
            "sources.json": encoded({"schema_version": 1, "projects": [], "inputs": {}}),
            "licenses/Loyalsoldier-surge-rules-LICENSE.txt": b"Surge GPL notice\n",
            "licenses/Loyalsoldier-v2ray-rules-dat-LICENSE.txt": b"Domain GPL notice\n",
            "licenses/Loyalsoldier-domain-list-custom-LICENSE.txt": b"Custom MIT notice\n",
            "licenses/Loyalsoldier-geoip-LICENSE.txt": b"GeoIP CC-BY-SA notice\n",
            "licenses/Loyalsoldier-geoip-LICENSE-GPL.txt": b"GeoIP GPL notice\n",
            "licenses/Niklaus88-Clash-Config-LICENSE.txt": b"WebRTC MIT notice\n",
        }
        values = {"private": ["+.test"], "reject": ["+.ads.example"],
                  "proxy": ["+.remote.example"], "direct": ["+.domestic.example"],
                  "cn-ip": ["1.0.1.0/24", "2400:3200::/32"],
                  "webrtc-guard": ["DST-PORT,3478", "DOMAIN-KEYWORD,stun"]}
        for name, payload in values.items():
            self.files["mihomo/" + name + ".yaml"] = (
                "payload:\n" + "".join("  - " + json.dumps(value) + "\n" for value in payload)
            ).encode()
        timestamp = when.isoformat()

        def resources(name):
            path = "mihomo/" + name + ".yaml"
            return {"mihomo": {"path": path,
                                "url": route.RAW_BASE + "release/" + path,
                                "sha256": route._digest(self.files[path]),
                                "entries": len(values[name])},
                    "surge": {"path": "surge/" + name + ".list", "entries": len(values[name])},
                    "sing-box": {"path": "sing-box/" + name + ".json", "entries": len(values[name])}}

        self.index = {
            "schema_version": 1, "scope": "public_routing_data_only", "generated_at_utc": timestamp,
            "base_url": route.RAW_BASE + "release/",
            "manifest_url": route.RAW_BASE + "release/manifest.json",
            "update_interval_seconds": 86400, "max_source_age_seconds": 172800,
            "order": ["user-and-node-exceptions", "lan", "webrtc-guard", "dns-server-paths",
                      "private", "reject", "proxy", "direct", "cn-ip", "final-proxy"],
            "datasets": [{"id": name, "action": action, "mihomo_behavior": behavior,
                          "resources": resources(name)} for name, (action, behavior) in route.DATASETS.items()],
            "protections": [{"id": "webrtc-guard", "action": "REJECT", "mihomo_behavior": "classical",
                             "scope": "common_stun_ports_and_domain_keywords", "ports": [3478],
                             "domain_keywords": ["stun"], "resources": resources("webrtc-guard")}],
            "helpers": [{"id": "non-cn-ip", "path": "sing-box/non-cn-ip.json"}],
            "credentials_required": False, "contains_nodes": False,
            "sync_tool": {"minimum_python": "3.11", "edits_client_configuration": False},
        }
        self.manifest = {
            "schema_version": 1, "scope": "domestic_direct_and_adblock", "generated_at_utc": timestamp,
            "sources": {"china_domains": "https://example.invalid/direct-list.txt"},
            "source_versions": {"china_domains": {"repository": "Loyalsoldier/v2ray-rules-dat",
                                                   "commit": "d" * 40, "path": "direct-list.txt"}},
            "freshness_scope": "this_publication_not_upstream_commit_age",
            "source_sha256": {}, "public_formats_version": 1,
        }
        self.rebuild()

    def rebuild(self):
        self.files["index.json"] = encoded(self.index)
        self.manifest["files"] = {name: route._digest(content) for name, content in self.files.items()
                                   if name != "manifest.json"}
        self.files["manifest.json"] = encoded(self.manifest)

    def manifest_only(self):
        self.files["manifest.json"] = encoded(self.manifest)

    def fetch(self, url):
        self.requests.append(url)
        prefix = route.RAW_BASE + self.sha + "/"
        if not url.startswith(prefix):
            raise AssertionError("Unexpected download origin or floating revision: " + url)
        return self.files[url[len(prefix):]]


class AgentRouteTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.state = self.root / "state"
        self.release = Release()

    def tearDown(self):
        self.temporary.cleanup()

    def sync(self, release=None, **kwargs):
        release = self.release if release is None else release
        return route.sync(self.state, release.sha, fetch=release.fetch, now=NOW, **kwargs)

    def cached(self, name, sha=FIRST_SHA):
        return self.state / "generations" / sha / name

    def test_complete_generation_and_offline_verification(self):
        result = self.sync()
        self.assertEqual(result["status"], "updated")
        self.assertFalse(result["audited_release"])
        self.assertFalse(result["client_applied"])
        self.assertEqual(set(result["files"]), set(self.release.files) - {"manifest.json"})
        with mock.patch.object(route, "download", side_effect=AssertionError("must stay offline")):
            self.assertEqual(route.status(self.state, now=NOW)["release_sha"], FIRST_SHA)
            self.assertEqual(route.verify(self.state, now=NOW)["status"], "verified")
        for name in route.ROOT_NOTICES:
            self.assertEqual(self.cached(name).read_bytes(), self.release.files[name])

    def test_metadata_urls_never_control_downloads(self):
        self.release.index["base_url"] = "http://127.0.0.1/"
        self.release.index["manifest_url"] = "file:///etc/passwd"
        for entry in self.release.index["datasets"]:
            entry["resources"]["mihomo"]["url"] = "http://127.0.0.1/secret"
        self.release.rebuild()
        self.sync()
        self.assertTrue(all(url.startswith(route.RAW_BASE + FIRST_SHA + "/")
                            for url in self.release.requests))

    def test_default_audited_pin_has_an_independent_manifest_digest(self):
        pinned = Release(route.DEFAULT_RELEASE_SHA)
        with self.assertRaisesRegex(route.AgentRouteError, "audited_manifest_hash"):
            self.sync(pinned)
        self.assertFalse((self.state / "current.json").exists())
        with mock.patch.object(route, "AUDITED_MANIFEST_SHA256", route._digest(pinned.files["manifest.json"])):
            self.assertTrue(self.sync(pinned)["audited_release"])

    def test_resource_checksum_failure_preserves_current_generation(self):
        self.sync()
        old_pointer = (self.state / "current.json").read_bytes()
        second = Release(SECOND_SHA)
        second.files["mihomo/reject.yaml"] += b"corrupted\n"
        with self.assertRaisesRegex(route.AgentRouteError, "resource_hash_mismatch"):
            self.sync(second)
        self.assertEqual((self.state / "current.json").read_bytes(), old_pointer)
        self.assertEqual(list((self.state / "generations").glob(".stage-*")), [])
        self.assertEqual(route.verify(self.state, now=NOW)["release_sha"], FIRST_SHA)

    def test_index_hash_and_generation_must_match_manifest(self):
        self.release.files["index.json"] += b" "
        with self.assertRaisesRegex(route.AgentRouteError, "index_hash_mismatch"):
            self.sync()
        self.release.index["generated_at_utc"] = (NOW - timedelta(hours=1)).isoformat()
        self.release.rebuild()
        with self.assertRaisesRegex(route.AgentRouteError, "index_generation_mismatch"):
            self.sync()

    def test_manifest_rejects_unsafe_and_platform_aliased_paths(self):
        paths = ["../outside", "/absolute", "licenses/../outside", "licenses//x",
                 "licenses\\x", "licenses/%2e%2e/x", "licenses/NUL.txt", "licenses/foo.",
                 "C:/data", "licenses/./x", "licenses/.hidden"]
        for path in paths:
            with self.subTest(path=path):
                release = Release()
                release.manifest["files"][path] = "0" * 64
                release.manifest_only()
                with self.assertRaisesRegex(route.AgentRouteError, "unsafe_manifest_path"):
                    self.sync(release)
                self.assertEqual(len(release.requests), 1)
        release = Release()
        release.manifest["files"]["license"] = "0" * 64
        release.manifest_only()
        with self.assertRaisesRegex(route.AgentRouteError, "aliased_manifest_paths"):
            self.sync(release)

    def test_missing_notice_or_licence_inventory_is_rejected(self):
        for omitted in ("NOTICE.md", "LICENSE", "sources.json", "licenses/"):
            with self.subTest(omitted=omitted):
                release = Release()
                for name in list(release.files):
                    if name == omitted or name.startswith(omitted) and omitted.endswith("/"):
                        del release.files[name]
                release.rebuild()
                with self.assertRaisesRegex(route.AgentRouteError, "missing_licence"):
                    self.sync(release)

    def test_json_duplicates_non_finite_and_bool_versions_are_rejected(self):
        for raw in (b'{"schema_version":1,"schema_version":1}', b'{"x":NaN}', b'{"x":Infinity}'):
            with self.subTest(raw=raw), self.assertRaises(route.AgentRouteError):
                route._json(raw)
        for document in ("manifest", "index"):
            release = Release()
            getattr(release, document)["schema_version"] = True
            release.rebuild()
            with self.subTest(document=document), self.assertRaises(route.AgentRouteError):
                self.sync(release)

    def test_index_cannot_change_actions_paths_or_boolean_entry_counts(self):
        cases = [("action", "DIRECT"), ("mihomo_behavior", "classical"),
                 ("path", "../../secret"), ("sha256", "0" * 64), ("entries", True)]
        for field, value in cases:
            release = Release()
            reject = release.index["datasets"][1]
            target = reject if field in {"action", "mihomo_behavior"} else reject["resources"]["mihomo"]
            target[field] = value
            release.rebuild()
            with self.subTest(field=field), self.assertRaises(route.AgentRouteError):
                self.sync(release)

    def test_rule_data_does_not_accept_yaml_tags_or_appended_policy_actions(self):
        for content in (b"payload:\n  - !!python/object:danger {}\n",
                        b'payload:\n  - "ads.example,DIRECT"\n'):
            release = Release()
            release.files["mihomo/reject.yaml"] = content
            release.index["datasets"][1]["resources"]["mihomo"]["sha256"] = route._digest(content)
            release.rebuild()
            with self.subTest(content=content), self.assertRaises(route.AgentRouteError):
                self.sync(release)
        release = Release()
        content = b'payload:\n  - "DST-PORT,3478,DIRECT"\n  - "DOMAIN-KEYWORD,stun"\n'
        release.files["mihomo/webrtc-guard.yaml"] = content
        release.index["protections"][0]["resources"]["mihomo"]["sha256"] = route._digest(content)
        release.rebuild()
        with self.assertRaisesRegex(route.AgentRouteError, "unexpected_webrtc_rule"):
            self.sync(release)

    def test_stale_requires_explicit_sync_override_but_status_is_local(self):
        old = Release(when=NOW - timedelta(days=3))
        with self.assertRaisesRegex(route.AgentRouteError, "publication_stale"):
            self.sync(old)
        self.assertTrue(self.sync(old, allow_stale=True)["stale"])
        with mock.patch.object(route, "download", side_effect=AssertionError("network")):
            self.assertTrue(route.status(self.state, now=NOW)["stale"])
            self.assertTrue(route.verify(self.state, now=NOW)["stale"])

    def test_future_and_naive_timestamps_stay_rejected_with_override(self):
        for timestamp in ((NOW + timedelta(minutes=6)).isoformat(), "2026-11-13T10:00:00"):
            release = Release()
            release.manifest["generated_at_utc"] = timestamp
            release.index["generated_at_utc"] = timestamp
            release.rebuild()
            with self.subTest(timestamp=timestamp), self.assertRaises(route.AgentRouteError):
                self.sync(release, allow_stale=True)

    def test_size_inventory_and_total_download_limits(self):
        with mock.patch.object(route, "MAX_FILE_BYTES", 10), self.assertRaisesRegex(route.AgentRouteError, "size"):
            self.sync()
        with mock.patch.object(route, "MAX_TOTAL_BYTES", len(self.release.files["manifest.json"]) + 1):
            with self.assertRaisesRegex(route.AgentRouteError, "generation_size_limit"):
                self.sync()
        with mock.patch.object(route, "MAX_MANIFEST_FILES", 2):
            with self.assertRaisesRegex(route.AgentRouteError, "manifest_inventory"):
                self.sync()
        self.assertFalse((self.state / "current.json").exists())

    def test_corrupt_current_never_gets_silently_replaced(self):
        self.sync()
        self.cached("LICENSE").write_bytes(b"changed")
        second = Release(SECOND_SHA)
        with self.assertRaisesRegex(route.AgentRouteError, "cached_file_corrupt"):
            self.sync(second)
        self.assertEqual(second.requests, [])
        with self.assertRaises(route.AgentRouteError):
            route.export(self.state, self.root / "export", "Proxy", now=NOW)

    def test_cache_cannot_omit_a_licence_or_change_manifest(self):
        self.sync()
        metadata_path = self.cached("cache.json")
        metadata = json.loads(metadata_path.read_bytes())
        metadata["files"].remove("NOTICE.md")
        metadata_path.write_bytes(encoded(metadata))
        with self.assertRaisesRegex(route.AgentRouteError, "cache_inventory_mismatch"):
            route.verify(self.state, now=NOW)
        metadata["files"].append("NOTICE.md")
        metadata["files"].sort()
        metadata_path.write_bytes(encoded(metadata))
        self.cached("manifest.json").write_bytes(self.cached("manifest.json").read_bytes() + b" ")
        with self.assertRaisesRegex(route.AgentRouteError, "cached_manifest_corrupt"):
            route.verify(self.state, now=NOW)

    def test_pointer_commit_failure_preserves_current_and_retry_uses_verified_generation(self):
        self.sync()
        pointer = (self.state / "current.json").read_bytes()
        second = Release(SECOND_SHA)
        with mock.patch.object(route, "_commit_pointer", side_effect=OSError("simulated disk failure")):
            with self.assertRaises(OSError):
                self.sync(second)
        self.assertEqual((self.state / "current.json").read_bytes(), pointer)
        self.assertEqual(route.verify(self.state, now=NOW)["release_sha"], FIRST_SHA)
        second.requests.clear()
        self.assertEqual(self.sync(second)["status"], "updated")
        self.assertEqual(len(second.requests), 2)
        self.assertEqual(list((self.state / "generations").glob(".stage-*")), [])

    def test_rollback_holds_rejected_release_and_can_be_undone(self):
        self.sync()
        second = Release(SECOND_SHA)
        self.sync(second)
        rolled = route.rollback(self.state, now=NOW + timedelta(days=3))
        self.assertTrue(rolled["stale"])
        self.assertEqual(rolled["release_sha"], FIRST_SHA)
        second.requests.clear()
        self.assertEqual(self.sync(second)["status"], "held")
        self.assertEqual(second.requests, [])
        self.assertEqual(route.rollback(self.state, now=NOW)["release_sha"], SECOND_SHA)

    def test_rollback_can_recover_corrupt_current_but_rejects_corrupt_target(self):
        self.sync()
        self.sync(Release(SECOND_SHA))
        self.cached("LICENSE", SECOND_SHA).write_bytes(b"damaged current")
        self.assertEqual(route.rollback(self.state, now=NOW)["release_sha"], FIRST_SHA)
        with self.assertRaisesRegex(route.AgentRouteError, "cached_file_corrupt"):
            route.rollback(self.state, now=NOW)
        self.assertEqual(route.verify(self.state, now=NOW)["release_sha"], FIRST_SHA)

    def test_successful_third_generation_keeps_only_current_and_previous(self):
        self.sync()
        self.sync(Release(SECOND_SHA))
        self.sync(Release(THIRD_SHA))
        self.assertFalse(self.cached("LICENSE", FIRST_SHA).exists())
        self.assertTrue(self.cached("LICENSE", SECOND_SHA).exists())
        self.assertEqual(route.status(self.state, now=NOW)["previous"], SECOND_SHA)

    def test_same_release_never_silently_replaces_changed_manifest(self):
        self.sync()
        self.release.manifest["new_metadata"] = "changed"
        self.release.manifest_only()
        with self.assertRaisesRegex(route.AgentRouteError, "immutable_release_changed"):
            self.sync()

    def test_lock_excludes_simultaneous_sync_verify_and_export(self):
        self.sync()
        with route._locked(self.state):
            for operation in (lambda: self.sync(), lambda: route.verify(self.state),
                              lambda: route.rollback(self.state),
                              lambda: route.export(self.state, self.root / "out", "Proxy")):
                with self.assertRaisesRegex(route.AgentRouteError, "state_busy"):
                    operation()
        self.assertEqual(route.verify(self.state, now=NOW)["status"], "verified")

    def test_strict_export_has_no_direct_routes_nodes_or_secrets_and_keeps_all_licences(self):
        self.sync()
        out = self.root / "strict"
        result = route.export(self.state, out, "安全代理", now=NOW)
        fragment = (out / "mihomo.fragment.yaml").read_text()
        self.assertNotIn("DIRECT", fragment)
        self.assertNotIn("proxies:", fragment)
        self.assertNotIn("secret:", fragment)
        self.assertIn('"MATCH,安全代理"', fragment)
        self.assertEqual({file.name for file in (out / "mihomo").iterdir()},
                         {"reject.yaml", "webrtc-guard.yaml"})
        self.assertLess(fragment.index("RULE-SET,agentroute-webrtc-guard"),
                        fragment.index("RULE-SET,agentroute-reject"))
        for name in self.release.files:
            if name in route.ROOT_NOTICES or name.startswith("licenses/"):
                self.assertEqual((out / name).read_bytes(), self.release.files[name])
                self.assertEqual(result["files"][name], self.release.manifest["files"][name])
        self.assertFalse(result["client_applied"])
        self.assertFalse(result["cage_applied"])
        self.assertFalse(result["proxy_group_validated"])
        self.assertIn("does not apply this fragment", (out / "README.agentroute.txt").read_text())

    def test_legacy_standard_export_has_explicit_full_order_and_no_resolve(self):
        self.sync()
        out = self.root / "standard"
        route.export(self.state, out, "Proxy", "standard", now=NOW, include_claude=False)
        fragment = (out / "mihomo.fragment.yaml").read_text()
        rules = [json.loads(line[4:]) for line in fragment.splitlines() if line.startswith("  - ")]
        self.assertEqual(rules, ["RULE-SET,agentroute-webrtc-guard,REJECT",
                                 "RULE-SET,agentroute-private,DIRECT",
                                 "RULE-SET,agentroute-reject,REJECT",
                                 "RULE-SET,agentroute-proxy,Proxy",
                                 "RULE-SET,agentroute-direct,DIRECT",
                                 "RULE-SET,agentroute-cn-ip,DIRECT,no-resolve", "MATCH,Proxy"])

    def test_proxy_group_rejects_rule_injection_control_characters_and_direct(self):
        self.sync()
        for name in ("DIRECT", "direct", "REJECT", "PASS", "Proxy,other", "x\ny", "x\r", "",
                     " leading", "trailing ", "x\u2028y", "x\x00y", "x\u202ey"):
            with self.subTest(name=repr(name)), self.assertRaisesRegex(route.AgentRouteError, "invalid_proxy_group"):
                route.export(self.state, self.root / "invalid", name, now=NOW)
        self.assertFalse((self.root / "invalid").exists())

    def test_export_refuses_existing_directory_without_overwriting(self):
        self.sync()
        output = self.root / "existing"
        output.mkdir()
        sentinel = output / "keep"
        sentinel.write_text("original")
        with self.assertRaisesRegex(route.AgentRouteError, "must_be_new"):
            route.export(self.state, output, "Proxy", now=NOW)
        self.assertEqual(sentinel.read_text(), "original")

    @unittest.skipIf(os.name == "nt", "symlink creation privileges differ")
    def test_symlinks_in_cache_or_export_parent_are_rejected(self):
        self.sync()
        target = self.root / "target"
        target.write_text("untouched")
        self.cached("NOTICE.md").unlink()
        self.cached("NOTICE.md").symlink_to(target)
        with self.assertRaisesRegex(route.AgentRouteError, "symlink"):
            route.verify(self.state, now=NOW)
        self.cached("NOTICE.md").unlink()
        self.cached("NOTICE.md").write_bytes(self.release.files["NOTICE.md"])
        (self.root / "alias").symlink_to(self.root, target_is_directory=True)
        with self.assertRaisesRegex(route.AgentRouteError, "symlink"):
            route.export(self.state, self.root / "alias" / "exported", "Proxy", now=NOW)
        self.assertEqual(target.read_text(), "untouched")

    @unittest.skipUnless(os.name == "posix", "POSIX FIFO and permissions")
    def test_special_files_and_writable_state_fail_instead_of_blocking(self):
        self.sync()
        self.cached("NOTICE.md").unlink()
        os.mkfifo(self.cached("NOTICE.md"))
        with self.assertRaisesRegex(route.AgentRouteError, "invalid_cached_file"):
            route.verify(self.state, now=NOW)
        self.cached("NOTICE.md").unlink()
        self.cached("NOTICE.md").write_bytes(self.release.files["NOTICE.md"])
        self.state.chmod(0o770)
        with self.assertRaisesRegex(route.AgentRouteError, "writable"):
            route.status(self.state, now=NOW)

    def test_empty_cache_and_cli_json_contract(self):
        output = io.StringIO()
        with redirect_stdout(output), mock.patch.object(route, "download", side_effect=AssertionError("network")):
            self.assertEqual(route.main(["--state-dir", str(self.state), "status"]), 0)
        self.assertEqual(json.loads(output.getvalue())["status"], "empty")
        output = io.StringIO()
        with redirect_stdout(output):
            self.assertEqual(route.main(["--state-dir", str(self.state), "verify"]), 1)
        self.assertEqual(json.loads(output.getvalue())["error"], "cache_empty")
        with redirect_stderr(io.StringIO()):
            self.assertEqual(route.main(["export"]), 2)

    def test_cli_default_pin_and_stale_flag_are_forwarded(self):
        with mock.patch.object(route, "sync", return_value={"status": "updated"}) as syncing:
            with redirect_stdout(io.StringIO()):
                self.assertEqual(route.main(["--state-dir", str(self.state), "sync", "--allow-stale"]), 0)
            syncing.assert_called_once_with(self.state, route.DEFAULT_RELEASE_SHA, True)


class DownloadTests(unittest.TestCase):
    def response(self, *, data=b"test", status=200, final=None, headers=None):
        url = route.RAW_BASE + FIRST_SHA + "/manifest.json"
        response = mock.MagicMock()
        response.__enter__.return_value = response
        response.getcode.return_value = status
        response.geturl.return_value = final or url
        response.headers = {} if headers is None else headers
        response.read.side_effect = lambda maximum: data[:maximum]
        return url, response

    def test_download_limits_timeout_and_redirect_handler(self):
        url, response = self.response(headers={"Content-Length": "4"})
        opener = types.SimpleNamespace(open=mock.Mock(return_value=response))
        with mock.patch.object(route.urllib.request, "build_opener", return_value=opener) as build:
            self.assertEqual(route.download(url), b"test")
        self.assertIsInstance(build.call_args.args[0], route._NoRedirect)
        self.assertEqual(opener.open.call_args.kwargs["timeout"], route.TIMEOUT_SECONDS)
        self.assertIsNone(build.call_args.args[0].redirect_request(None, None, 302, "found", {},
                                                                  "https://example.invalid/"))

    def test_http_error_redirect_truncation_oversize_and_compression_are_rejected(self):
        cases = [{"status": 302}, {"final": "https://example.invalid/"},
                 {"headers": {"Content-Length": "8"}},
                 {"headers": {"Content-Length": str(route.MAX_FILE_BYTES + 1)}},
                 {"headers": {"Content-Length": "-1"}},
                 {"headers": {"Content-Encoding": "gzip"}}, {"data": b""}]
        for settings in cases:
            url, response = self.response(**settings)
            opener = types.SimpleNamespace(open=mock.Mock(return_value=response))
            with self.subTest(settings=settings):
                with mock.patch.object(route.urllib.request, "build_opener", return_value=opener):
                    with self.assertRaises(route.AgentRouteError):
                        route.download(url)
        url, response = self.response(data=b"12345")
        with mock.patch.object(route, "MAX_FILE_BYTES", 4):
            with mock.patch.object(route.urllib.request, "build_opener",
                                   return_value=types.SimpleNamespace(open=mock.Mock(return_value=response))):
                with self.assertRaisesRegex(route.AgentRouteError, "size"):
                    route.download(url)

    def test_non_fixed_or_untrusted_download_urls_are_rejected_before_io(self):
        urls = ["https://example.invalid/x", route.RAW_BASE + "release/manifest.json",
                route.RAW_BASE + FIRST_SHA + "/../manifest.json",
                route.RAW_BASE + FIRST_SHA + "/manifest.json?token=x",
                "https://raw.githubusercontent.com.evil.test/" + route.REPOSITORY + "/" + FIRST_SHA + "/x",
                "http://raw.githubusercontent.com/" + route.REPOSITORY + "/" + FIRST_SHA + "/x"]
        with mock.patch.object(route.urllib.request, "build_opener", side_effect=AssertionError("network")):
            for url in urls:
                with self.subTest(url=url), self.assertRaises(route.AgentRouteError):
                    route.download(url)


if __name__ == "__main__":
    unittest.main()
