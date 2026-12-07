"""Claude overlay integration with real local AgentRoute generations.

Only upstream transport, clock and available capacity are fixtures. The actual
export, private files, validation, pointer publication and migration run here;
no proxy client, model, DNS setting or external service is invoked. Expected
targets were independently transcribed from the two user-supplied corrections.
"""
import hashlib
import json
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import unittest
from unittest import mock

from integrations import agent_route, claude_routing
from provisioning import route_prepare, update_runtime
from provisioning.common import lock, write_json, write_private
import test_agent_route_integration as fixtures


# Preserve image order and exact DOMAIN-SUFFIX semantics, including host names
# that look more specific than an ordinary suffix. The corrected image uses
# cdn.usefathom.com, whereas the preceding prose used usefathom.com.
MAIN_DOMAINS = (
    "claude.ai", "anthropic.com", "claude.com", "claudeusercontent.com",
    "claude.app", "claudemcpcontent.com", "clau.de", "claudemcpclient.com",
    "intercom.io", "intercomcdn.com", "intercomassets.com",
    "intercom-messenger.com", "siftscience.com", "claude.dev", "claude.site",
    "claudeacademy.com", "claude.new", "ant.dev", "anthropic.team",
    "antspace.dev", "chatbotclaude.com", "claudepages.dev", "claudestudio.com",
    "us5.datadoghq.com", "browser-intake-us5-datadoghq.com", "r.stripe.com",
    "us.sentry.io", "fcmtoken.googleapis.com", "servd-anthropic-website.b-cdn.net",
    "anthropic.auth0.com", "anthropic-com.ghost.io", "anthropic.com.cdn.cloudflare.net",
)
IP_NETWORKS = ("34.8.0.0/16", "160.79.104.0/21", "153.61.208.0/20", "153.61.224.0/22")
SHARED_DOMAINS = (
    "hcaptcha.com", "challenges.cloudflare.com", "withpersona.com", "yoti.com",
    "statsigapi.net", "cdn.usefathom.com",
)

# These two hashes were captured from the unchanged 4.20.0 exporter against the
# existing Release fixture and policy PROXY, before the 4.21 overlay existed.
# They test the compatibility promise independently of the new renderer.
LEGACY_FRAGMENT_SHA256 = "88afc11b07988dd28ce25391278b07cbb3ec1a7118518549d3ccbdf7a4b5bde6"
LEGACY_README_SHA256 = "c4e5ff785dbf1162ab7cd3df71618369564c3f346e13317d89a94fe4c7f51e47"
LEGACY_EXPORT_KEYS = {
    "audited_release", "cage_applied", "client_applied", "files", "generated_at_utc",
    "mode", "output", "proxy_group", "proxy_group_validated", "release_sha",
    "repository", "requires_client_validation", "schema_version", "stale", "status",
}


def expected_claude_rules(policy, *, include_shared=True):
    rows = [f"DOMAIN-SUFFIX,{domain},{policy}" for domain in MAIN_DOMAINS]
    rows += [f"IP-CIDR,{network},{policy},no-resolve" for network in IP_NETWORKS]
    if include_shared:
        rows += [f"DOMAIN-SUFFIX,{domain},{policy}" for domain in SHARED_DOMAINS]
    return rows


def exported_rules(directory):
    """Read the delivered renderer's plain string list, not arbitrary YAML."""
    raw = (Path(directory) / "mihomo.fragment.yaml").read_text(encoding="utf-8")
    body = raw.split("\nrules:\n", 1)[1]
    rows = []
    for line in body.splitlines():
        line = line.strip()
        if line.startswith("- "):
            value = line[2:]
            rows.append(json.loads(value) if value.startswith('"') else value)
    return rows


def snapshot_files(directory):
    """Observe byte identity, inode and permissions without changing a file."""
    result = {}
    for item in sorted(Path(directory).rglob("*")):
        if item.is_file():
            info = item.stat()
            result[item.relative_to(directory).as_posix()] = (
                item.read_bytes(), info.st_ino, stat.S_IMODE(info.st_mode),
            )
    return result


class ClaudeRouteIntegrationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.runtime = self.root / "runtime"
        self.release = fixtures.Release()
        original_sync = agent_route.sync

        def synchronize(directory, sha, **kwargs):
            kwargs.update(fetch=self.release.fetch, now=fixtures.NOW)
            return original_sync(directory, sha, **kwargs)

        patches = (
            mock.patch.object(agent_route, "_clock", return_value=fixtures.NOW),
            mock.patch.object(agent_route, "sync", side_effect=synchronize),
            mock.patch.object(update_runtime.shutil, "disk_usage",
                              return_value=mock.Mock(free=50 * 1024 ** 3)),
        )
        for patch in patches:
            started = patch.start()
            self.addCleanup(patch.stop)
            if patch.attribute == "sync":
                self.sync_mock = started

    def prepare(self, directory=None, **kwargs):
        return route_prepare.prepare(directory or self.root / "network", "PROXY",
                                     release_sha=self.release.sha, **kwargs)

    def update(self, **kwargs):
        return update_runtime.update_routes(self.runtime, release_sha=self.release.sha, **kwargs)

    def legacy_active(self):
        """An explicit old installation fixture, not an actual customer state."""
        directory = self.runtime / "routes"
        with lock(directory):
            update_runtime._route_directory(self.runtime, create=True)
            legacy = self.prepare(directory / "releases" / self.release.sha, include_claude=False)
            write_json(directory / "active.json", {
                "schema": 1, "current": self.release.sha,
                "previous": None, "proxy_group": "PROXY",
            })
        return legacy

    def test_corrected_targets_keep_guard_first_and_fixed_policy_before_common_routes(self):
        cache = self.root / "cache"
        agent_route.sync(cache, self.release.sha)
        for mode in ("strict", "standard"):
            with self.subTest(mode=mode):
                result = agent_route.export(cache, self.root / mode, "Fixed-Egress", mode=mode)
                rows = exported_rules(result["output"])
                self.assertEqual(rows[0], "RULE-SET,agentroute-webrtc-guard,REJECT")
                self.assertEqual(rows[1:43], expected_claude_rules("Fixed-Egress"))
                self.assertEqual(rows[-1], "MATCH,Fixed-Egress")
                expected_common = ["RULE-SET,agentroute-reject,REJECT"] if mode == "strict" else [
                    "RULE-SET,agentroute-private,DIRECT", "RULE-SET,agentroute-reject,REJECT",
                    "RULE-SET,agentroute-proxy,Fixed-Egress", "RULE-SET,agentroute-direct,DIRECT",
                    "RULE-SET,agentroute-cn-ip,DIRECT,no-resolve",
                ]
                self.assertEqual(rows[43:-1], expected_common)
                self.assertFalse(result["client_applied"])
                self.assertFalse(result["cage_applied"])
                self.assertFalse(result["proxy_group_validated"])

    def test_shared_selection_is_visible_in_export_identity_without_broadening_fathom(self):
        all_targets = self.prepare()
        essential_only = self.prepare(include_shared=False)
        self.assertNotEqual(all_targets["output"], essential_only["output"])
        self.assertNotEqual(all_targets["routing_profile_digest"], essential_only["routing_profile_digest"])
        self.assertEqual(exported_rules(all_targets["output"])[1:43], expected_claude_rules("PROXY"))
        essential = exported_rules(essential_only["output"])
        self.assertEqual(essential[1:37], expected_claude_rules("PROXY", include_shared=False))
        self.assertEqual(len(essential), 39)
        for domain in SHARED_DOMAINS:
            self.assertNotIn(f"DOMAIN-SUFFIX,{domain},PROXY", essential)
        self.assertNotIn("DOMAIN-SUFFIX,usefathom.com,PROXY", exported_rules(all_targets["output"]))

    def test_legacy_bytes_remain_compatible_and_new_generation_never_overwrites_them(self):
        legacy = self.prepare(include_claude=False)
        old = Path(legacy["output"])
        metadata = json.loads((old / "export.json").read_bytes())
        self.assertEqual(set(metadata), LEGACY_EXPORT_KEYS)
        self.assertEqual(hashlib.sha256((old / "mihomo.fragment.yaml").read_bytes()).hexdigest(),
                         LEGACY_FRAGMENT_SHA256)
        self.assertEqual(hashlib.sha256((old / "README.agentroute.txt").read_bytes()).hexdigest(),
                         LEGACY_README_SHA256)
        before = snapshot_files(old)
        current = self.prepare()
        self.assertNotEqual(current["output"], legacy["output"])
        self.assertTrue(current["claude_routing"])
        self.assertRegex(current["routing_profile_digest"], r"^[a-f0-9]{64}$")
        self.assertIn(current["routing_profile_digest"], Path(current["output"]).name)
        self.assertEqual(snapshot_files(old), before)

    def test_legacy_current_pointer_is_verified_without_claiming_overlay_is_current(self):
        legacy = self.legacy_active()
        self.release.requests.clear()
        self.sync_mock.reset_mock()
        before = snapshot_files(self.runtime)
        result = update_runtime.current_routes(self.runtime)
        self.assertEqual(result["output"], legacy["output"])
        self.assertEqual(result["release_sha"], self.release.sha)
        self.assertFalse(result["overlay_current"])
        self.assertIsNone(result["routing_profile_digest"])
        self.sync_mock.assert_not_called()
        self.assertEqual(self.release.requests, [])
        self.assertEqual(snapshot_files(self.runtime), before)

    def test_check_only_detects_same_release_migration_without_fetch_or_publication(self):
        self.legacy_active()
        self.release.requests.clear()
        self.sync_mock.reset_mock()
        before = snapshot_files(self.runtime)
        result = self.update(apply=False)
        self.assertEqual(result["status"], "available")
        self.assertEqual(snapshot_files(self.runtime), before)
        self.sync_mock.assert_not_called()
        self.assertEqual(self.release.requests, [])
        self.assertFalse(update_runtime.current_routes(self.runtime)["overlay_current"])

    def test_same_upstream_migration_keeps_previous_profile_and_is_then_idempotent(self):
        legacy = self.legacy_active()
        before = snapshot_files(legacy["output"])
        result = self.update()
        self.assertEqual(result["status"], "updated")
        self.assertNotEqual(result["output"], legacy["output"])
        self.assertEqual(snapshot_files(legacy["output"]), before)
        active = json.loads((self.runtime / "routes/active.json").read_bytes())
        self.assertEqual(active["schema"], 2)
        self.assertEqual(active["current"], self.release.sha)
        self.assertEqual(active["previous"], self.release.sha)
        self.assertIsNone(active["previous_profile"])
        self.assertEqual(active["current_profile"], result["routing_profile"])
        current = update_runtime.current_routes(self.runtime)
        self.assertTrue(current["overlay_current"])
        self.assertEqual(current["output"], result["output"])
        before = snapshot_files(self.runtime)
        self.assertEqual(self.update()["status"], "unchanged")
        self.assertEqual(snapshot_files(self.runtime), before)

    def test_pointer_commit_failure_retains_legacy_and_retry_reuses_verified_candidate(self):
        legacy = self.legacy_active()
        active = self.runtime / "routes/active.json"
        original = active.read_bytes()
        old_files = snapshot_files(legacy["output"])
        actual_write = update_runtime.write_json

        def fail_pointer(target, value):
            if Path(target) == active:
                raise OSError("explicit fixture: active pointer publication failed")
            return actual_write(target, value)

        with mock.patch.object(update_runtime, "write_json", side_effect=fail_pointer):
            with self.assertRaises(OSError):
                self.update()
        self.assertEqual(active.read_bytes(), original)
        self.assertEqual(snapshot_files(legacy["output"]), old_files)
        current = update_runtime.current_routes(self.runtime)
        self.assertEqual(current["output"], legacy["output"])
        self.assertFalse(current["overlay_current"])
        self.assertEqual(self.update()["status"], "updated")
        self.assertEqual(snapshot_files(legacy["output"]), old_files)

    def test_overlay_edit_is_rejected_even_if_its_local_inventory_is_rehashed(self):
        result = self.update()
        output = Path(result["output"])
        fragment = output / "mihomo.fragment.yaml"
        raw = fragment.read_bytes()
        altered = raw.replace(b"DOMAIN-SUFFIX,claude.ai,PROXY", b"DOMAIN-SUFFIX,claude.ai,DIRECT")
        self.assertNotEqual(raw, altered)
        write_private(fragment, altered)
        metadata = json.loads((output / "export.json").read_bytes())
        metadata["files"]["mihomo.fragment.yaml"] = hashlib.sha256(altered).hexdigest()
        write_json(output / "export.json", metadata)
        with self.assertRaises(update_runtime.RuntimeUpdateError):
            update_runtime.current_routes(self.runtime)

    def test_unknown_renderer_in_active_profile_cannot_self_attest_current_rules(self):
        self.update()
        active = self.runtime / "routes/active.json"
        value = json.loads(active.read_bytes())
        value["current_profile"]["renderer_version"] = 999
        write_json(active, value)
        with self.assertRaises(update_runtime.RuntimeUpdateError):
            update_runtime.current_routes(self.runtime)

    def test_preset_replacement_cannot_mix_rules_with_another_source_digest(self):
        cache = self.root / "cache"
        agent_route.sync(cache, self.release.sha)
        original = claude_routing.PRESET_PATH.read_bytes()
        altered = json.loads(original)
        altered["main"][0]["value"] = "changed-during-export.example"
        changed = (json.dumps(altered, ensure_ascii=False, indent=2) + "\n").encode()
        selected = self.root / "selected-preset.json"
        selected.write_bytes(original)
        original_read = claude_routing._read_regular_file
        reads = []

        def replace_after_read(filename):
            # Simulate two complete source replacements between reads, never
            # return fabricated bytes from the reader or edit product sources.
            raw = original_read(filename)
            if Path(filename) == selected:
                reads.append(raw)
                if len(reads) == 1:
                    selected.write_bytes(changed)
                elif len(reads) == 2:
                    selected.write_bytes(original)
            return raw

        output = self.root / "race-export"
        with mock.patch.object(claude_routing, "PRESET_PATH", selected), \
             mock.patch.object(claude_routing, "_read_regular_file", side_effect=replace_after_read):
            try:
                result = agent_route.export(cache, output, "PROXY")
            except (agent_route.AgentRouteError, claude_routing.ClaudeRoutingError):
                self.assertFalse(output.exists(), "a rejected mixed snapshot must not be published")
                return
        embedded_raw = (output / "claude-routing-preset.json").read_bytes()
        embedded = json.loads(embedded_raw)
        expected = [f'{row["type"]},{row["value"]},PROXY' +
                    (",no-resolve" if row["type"] == "IP-CIDR" else "")
                    for row in embedded["main"] + embedded["shared"]]
        self.assertEqual(result["routing_profile"]["preset_sha256"],
                         hashlib.sha256(embedded_raw).hexdigest())
        self.assertEqual(exported_rules(output)[1:43], expected,
                         "published rules and embedded evidence must describe one source snapshot")

    def test_prepare_source_replacement_cannot_publish_a_misnamed_generation(self):
        original = claude_routing.PRESET_PATH.read_bytes()
        altered = json.loads(original)
        altered["main"][0]["value"] = "changed-before-publication.example"
        changed = (json.dumps(altered, ensure_ascii=False, indent=2) + "\n").encode()
        selected = self.root / "selected-preset.json"
        selected.write_bytes(original)
        original_read = claude_routing._read_regular_file
        reads = []

        def replace_after_first_read(filename):
            raw = original_read(filename)
            if Path(filename) == selected:
                reads.append(raw)
                if len(reads) == 1:
                    selected.write_bytes(changed)
            return raw

        directory = self.root / "changing-source"
        with mock.patch.object(claude_routing, "PRESET_PATH", selected), \
             mock.patch.object(claude_routing, "_read_regular_file", side_effect=replace_after_first_read):
            try:
                result = self.prepare(directory)
            except (agent_route.AgentRouteError, claude_routing.ClaudeRoutingError):
                self.assertEqual(list((directory / "exports").rglob("export.json")), [])
                return
        # A future implementation may safely carry one snapshot throughout.
        # Success is valid only when the chosen path and every delivered view
        # describe that same snapshot; a clean abort is also safe.
        output = Path(result["output"])
        receipt = json.loads((output / "export.json").read_bytes())
        self.assertEqual(result["routing_profile"], receipt["routing_profile"])
        self.assertEqual(result["routing_profile_digest"], receipt["routing_profile_digest"])
        self.assertEqual(output.name, route_prepare.export_name(
            self.release.sha, "PROXY", receipt["routing_profile_digest"]))
        embedded = (output / "claude-routing-preset.json").read_bytes()
        self.assertEqual(receipt["routing_profile"]["preset_sha256"],
                         hashlib.sha256(embedded).hexdigest())
        rows = json.loads(embedded)
        expected = [f'{row["type"]},{row["value"]},PROXY' +
                    (",no-resolve" if row["type"] == "IP-CIDR" else "")
                    for row in rows["main"] + rows["shared"]]
        self.assertEqual(exported_rules(output)[1:43], expected)

    def test_python_and_desktop_exchange_both_formats_without_policy_or_rule_drift(self):
        node = shutil.which("node")
        if node is None:
            self.skipTest("Node.js is required to execute the delivered desktop routing module")
        policy = "Claude 香港: 🧭"
        cases = []
        for include_shared in (True, False):
            for format_, renderer in (("mihomo", claude_routing.render_mihomo),
                                      ("shadowrocket", claude_routing.render_shadowrocket)):
                cases.append({"format": format_, "includeShared": include_shared,
                              "text": renderer(policy, include_shared)})
        module = Path(__file__).resolve().parents[1] / "desktop/routing.cjs"
        script = """
const fs = require('node:fs');
const routing = require(process.argv[1]);
const input = JSON.parse(fs.readFileSync(0, 'utf8'));
const preset = routing.loadPreset();
const results = input.cases.map(item => {
  const parsed = routing.parseFragment(item.text);
  const rows = [...preset.main, ...(item.includeShared ? preset.shared : [])];
  return { parsed, rendered: routing.render(rows, input.policy, item.format) };
});
process.stdout.write(JSON.stringify(results));
"""
        completed = subprocess.run(
            [node, "-e", script, str(module)],
            input=json.dumps({"policy": policy, "cases": cases}, ensure_ascii=False),
            text=True, capture_output=True, timeout=15, check=False)
        self.assertEqual(completed.returncode, 0, completed.stderr)
        results = json.loads(completed.stdout)
        self.assertEqual(len(results), len(cases))
        for case, result in zip(cases, results):
            with self.subTest(format=case["format"], shared=case["includeShared"]):
                expected = claude_routing.parse_rules(case["text"])
                desktop = result["parsed"]
                self.assertEqual(desktop["format"], case["format"])
                self.assertEqual(desktop["policy"], policy)
                self.assertFalse(desktop["runtime_verified"])
                self.assertEqual(desktop["rules"], [
                    {key: value for key, value in rule.items() if key != "policy"}
                    for rule in expected["rules"]])
                returned = claude_routing.parse_rules(result["rendered"])
                self.assertEqual(returned["policy"], policy)
                self.assertEqual(returned["rules"], expected["rules"])
                self.assertFalse(returned["runtime_verified"])
                self.assertFalse(returned["client_applied"])

    def test_overlay_leaves_upstream_manifest_and_all_copied_licences_byte_exact(self):
        cache = self.root / "cache"
        agent_route.sync(cache, self.release.sha)
        generation = cache / "generations" / self.release.sha
        original = snapshot_files(generation)
        result = agent_route.export(cache, self.root / "export", "PROXY")
        output = Path(result["output"])
        names = {"manifest.json", "index.json", *agent_route.ROOT_NOTICES,
                 "mihomo/webrtc-guard.yaml", "mihomo/reject.yaml"}
        names.update(name for name in self.release.files if name.startswith("licenses/"))
        for name in names:
            with self.subTest(file=name):
                self.assertEqual((output / name).read_bytes(), self.release.files[name])
        self.assertEqual(snapshot_files(generation), original)
        self.assertFalse(result["audited_release"])
        self.assertEqual(set(snapshot_files(output)), {*result["files"], "export.json"})


if __name__ == "__main__":
    unittest.main()
