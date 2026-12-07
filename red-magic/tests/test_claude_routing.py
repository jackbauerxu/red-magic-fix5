"""Offline fixtures for the two user-supplied corrected Claude rule images."""

from contextlib import redirect_stderr, redirect_stdout
import copy
import hashlib
import io
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import types
import unittest
from unittest import mock
import urllib.request

from integrations import claude_routing as routing


# Independently transcribed, in the top-to-bottom order of BOTH corrected images.
IMAGE_MAIN_DOMAINS = (
    "claude.ai", "anthropic.com", "claude.com", "claudeusercontent.com",
    "claude.app", "claudemcpcontent.com", "clau.de", "claudemcpclient.com",
    "intercom.io", "intercomcdn.com", "intercomassets.com", "intercom-messenger.com",
    "siftscience.com", "claude.dev", "claude.site", "claudeacademy.com", "claude.new",
    "ant.dev", "anthropic.team", "antspace.dev", "chatbotclaude.com", "claudepages.dev",
    "claudestudio.com", "us5.datadoghq.com", "browser-intake-us5-datadoghq.com",
    "r.stripe.com", "us.sentry.io", "fcmtoken.googleapis.com",
    "servd-anthropic-website.b-cdn.net", "anthropic.auth0.com", "anthropic-com.ghost.io",
    "anthropic.com.cdn.cloudflare.net",
)
IMAGE_CIDRS = ("34.8.0.0/16", "160.79.104.0/21", "153.61.208.0/20", "153.61.224.0/22")
IMAGE_SHARED_DOMAINS = ("hcaptcha.com", "challenges.cloudflare.com", "withpersona.com",
                        "yoti.com", "statsigapi.net", "cdn.usefathom.com")
IMAGE_HASHES = {
    "image(20261122-212359).png": "c7ce71f13711acb60d598d111a31b45d5cd8ace253676270f9d036be17089176",
    "image(20261122-212342).png": "21d3c5258f74803ab9d2da00ae16aede121df9e8c6e5192ca09ae95f2cbca2bc",
}


def expected_lines(policy="Claude", shared=True):
    result = ["DOMAIN-SUFFIX," + value + "," + policy for value in IMAGE_MAIN_DOMAINS]
    result += ["IP-CIDR," + value + "," + policy + ",no-resolve" for value in IMAGE_CIDRS]
    if shared:
        result += ["DOMAIN-SUFFIX," + value + "," + policy for value in IMAGE_SHARED_DOMAINS]
    return result


def shadow_fragment(*lines):
    return "[Rule]\n" + "\n".join(lines) + "\n"


class ClaudeRoutingTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)

    def tearDown(self):
        self.temporary.cleanup()

    def test_all_42_entries_equal_both_corrected_images_in_order(self):
        self.assertEqual(len(IMAGE_MAIN_DOMAINS), 32)
        preset = routing.load_preset()
        expected_main = [{"type": "DOMAIN-SUFFIX", "value": value} for value in IMAGE_MAIN_DOMAINS]
        expected_main += [{"type": "IP-CIDR", "value": value, "no_resolve": True} for value in IMAGE_CIDRS]
        expected_shared = [{"type": "DOMAIN-SUFFIX", "value": value} for value in IMAGE_SHARED_DOMAINS]
        self.assertEqual(preset["main"], expected_main)
        self.assertEqual(preset["shared"], expected_shared)
        self.assertEqual(routing.rules_for(), expected_lines())

    def test_corrected_image_provenance_and_digest_are_separate_from_runtime(self):
        metadata = routing.preset_metadata()
        self.assertEqual(metadata["id"], "claude-qwerty-20261122")
        self.assertEqual(metadata["revision"], 1)
        self.assertEqual((metadata["main_count"], metadata["shared_count"], metadata["total_count"]), (36, 6, 42))
        self.assertEqual(metadata["sources"]["verified_from"], "user-supplied-corrected-images")
        self.assertEqual(metadata["sources"]["original_post"], routing.ORIGINAL_POST)
        self.assertEqual(metadata["sources"]["correction_post"], routing.CORRECTION_POST)
        self.assertEqual({entry["filename"]: entry["sha256"] for entry in metadata["sources"]["images"]}, IMAGE_HASHES)
        self.assertEqual(metadata["sha256"], hashlib.sha256(routing.PRESET_PATH.read_bytes()).hexdigest())
        self.assertIs(metadata["runtime_verified"], False)
        self.assertIs(metadata["client_applied"], False)

    def test_shared_switch_retains_all_main_rules(self):
        self.assertEqual(routing.rules_for("指定出口", False), expected_lines("指定出口", False))
        self.assertEqual(len(routing.rules_for(include_shared=False)), 36)
        self.assertEqual(len(routing.rules_for(include_shared=True)), 42)
        for value in (0, 1, None, "false", [], {}):
            with self.subTest(value=value), self.assertRaises(routing.ClaudeRoutingError):
                routing.rules_for(include_shared=value)

    def test_same_explicit_policy_is_used_for_every_rule(self):
        policy = "🇯🇵 日本出口: 稳定 🧭"
        self.assertEqual(routing.validate_policy_name(policy), policy)
        self.assertEqual(routing.rules_for(policy), expected_lines(policy))
        self.assertEqual(routing.validate_policy_name("🙂" * 128), "🙂" * 128)
        with self.assertRaises(routing.ClaudeRoutingError):
            routing.validate_policy_name("🙂" * 129)

    def test_policy_control_and_fragment_injection_is_rejected_without_echo(self):
        values = ("", " Claude", "Claude ", "x,y", "x#comment", "x'", 'x"', "x\\x",
                  "x\nproxies:", "x\r", "x\t", "x\0", "x\x7f", "x\x85", "x\u200d",
                  "x\u202e", "x\u2028", "x\u2029", "x\ue000", "x\ud800", None, 1)
        for value in values:
            with self.subTest(value=repr(value)):
                with self.assertRaisesRegex(routing.ClaudeRoutingError, "^invalid_policy_name$"):
                    routing.validate_policy_name(value)

    def test_reserved_non_proxy_actions_are_not_valid_policies(self):
        for value in ("DIRECT", "direct", "REJECT", "reject-drop", "Reject-anything", "PASS", "Compatible", "GLOBAL"):
            with self.subTest(value=value), self.assertRaisesRegex(routing.ClaudeRoutingError, "proxy_policy_required"):
                routing.rules_for(value)
        self.assertEqual(routing.validate_policy_name("Direct-VPN"), "Direct-VPN")

    def test_both_rendered_formats_roundtrip_all_rules_and_sources(self):
        for format, renderer in (("mihomo", routing.render_mihomo), ("shadowrocket", routing.render_shadowrocket)):
            for policy in ("Claude", "香港 🧭: 固定出口", "Name [A] & ! literal"):
                with self.subTest(format=format, policy=policy):
                    text = renderer(policy)
                    self.assertIn(routing.ORIGINAL_POST, text)
                    self.assertIn(routing.CORRECTION_POST, text)
                    self.assertIn("runtime_verified: false; client_applied: false", text)
                    result = routing.parse_rules(text.encode("utf-8"), format=format)
                    self.assertEqual(result["format"], format)
                    self.assertEqual(result["policy"], policy)
                    self.assertEqual([routing._rule_line(rule) for rule in result["rules"]], expected_lines(policy))
                    self.assertEqual(result["source"]["sha256"], hashlib.sha256(text.encode()).hexdigest())
                    self.assertFalse(result["runtime_verified"])
                    self.assertFalse(result["client_applied"])

    def test_plain_and_quoted_mihomo_are_supported_without_yaml_evaluation(self):
        source = ("# independent comment\r\nrules:\r\n"
                  "  - DOMAIN-SUFFIX,CLAUDE.AI,Claude\r\n"
                  '  - "DOMAIN-SUFFIX,anthropic.com,Claude"\r\n'
                  "  - 'IP-CIDR,34.8.0.0/16,Claude,no-resolve'\r\n")
        result = routing.parse_rules(source)
        self.assertEqual(result["rules"][0]["value"], "claude.ai")
        self.assertEqual(len(result["rules"]), 3)

    def test_import_and_reexport_can_change_policy_without_claiming_original_source(self):
        source = shadow_fragment("DOMAIN-SUFFIX,example.org,Old", "IP-CIDR,192.0.2.0/24,Old,no-resolve")
        parsed = routing.parse_rules(source)
        text = routing.render_mihomo("新出口", rules=parsed["rules"])
        result = routing.parse_rules(text)
        self.assertEqual(result["policy"], "新出口")
        self.assertEqual([rule["value"] for rule in result["rules"]], ["example.org", "192.0.2.0/24"])
        self.assertIn("validated-local-rule-fragment", text)
        self.assertNotIn(routing.ORIGINAL_POST, text)
        self.assertNotIn(routing.PRESET_ID, text)
        self.assertFalse(result["runtime_verified"])

    def test_reimported_preset_can_disable_shared_rules(self):
        parsed = routing.parse_rules(routing.render_shadowrocket())
        for renderer in (routing.render_mihomo, routing.render_shadowrocket):
            result = routing.parse_rules(renderer("Claude", False, rules=parsed["rules"]))
            self.assertEqual([routing._rule_line(rule) for rule in result["rules"]], expected_lines(shared=False))
        with self.assertRaisesRegex(routing.ClaudeRoutingError, "no_rules_after_shared_filter"):
            routing.render_mihomo(rules=["DOMAIN-SUFFIX,hcaptcha.com,Claude"], include_shared=False)

    def test_suffix_matching_obeys_label_boundaries(self):
        rule = "DOMAIN-SUFFIX,claude.ai,Claude"
        for host in ("claude.ai", "api.claude.ai", "nested.api.CLAUDE.AI", "claude.ai."):
            with self.subTest(host=host):
                self.assertTrue(routing.rule_matches(rule, host))
        for host in ("evilclaude.ai", "claude.ai.attacker.example", "not-claude.ai", "claudea.ai",
                     "https://claude.ai", "claude.ai:443", "*.claude.ai", " claude.ai", "34.8.1.1", "", None):
            with self.subTest(host=host):
                self.assertFalse(routing.rule_matches(rule, host))

    def test_shared_corrected_suffix_does_not_match_whole_fathom_domain(self):
        rule = routing.rules_for()[-1]
        self.assertEqual(rule, "DOMAIN-SUFFIX,cdn.usefathom.com,Claude")
        self.assertTrue(routing.rule_matches(rule, "cdn.usefathom.com"))
        self.assertTrue(routing.rule_matches(rule, "sub.cdn.usefathom.com"))
        self.assertFalse(routing.rule_matches(rule, "usefathom.com"))
        self.assertFalse(routing.rule_matches(rule, "other.usefathom.com"))

    def test_all_cidr_boundaries_and_no_resolve_semantics(self):
        cases = (
            ("34.8.0.0/16", "34.8.0.0", "34.8.255.255", "34.7.255.255", "34.9.0.0"),
            ("160.79.104.0/21", "160.79.104.0", "160.79.111.255", "160.79.103.255", "160.79.112.0"),
            ("153.61.208.0/20", "153.61.208.0", "153.61.223.255", "153.61.207.255", "153.61.224.0"),
            ("153.61.224.0/22", "153.61.224.0", "153.61.227.255", "153.61.223.255", "153.61.228.0"),
        )
        with mock.patch.object(socket, "getaddrinfo", side_effect=AssertionError("DNS forbidden")):
            for cidr, first, last, before, after in cases:
                rule = "IP-CIDR," + cidr + ",Claude,no-resolve"
                for host in (first, last):
                    self.assertTrue(routing.rule_matches(rule, host), host)
                for host in (before, after, "claude.ai", "unlisted.example", "::ffff:" + first, "2001:db8::1"):
                    self.assertFalse(routing.rule_matches(rule, host), host)

    def test_ip_cidr_requires_network_address_ipv4_and_no_resolve(self):
        invalid = ("IP-CIDR,34.8.0.0/16,Claude", "IP-CIDR,34.8.0.0/16,Claude,resolve",
                   "IP-CIDR,34.8.1.1/16,Claude,no-resolve", "IP-CIDR,034.8.0.0/16,Claude,no-resolve",
                   "IP-CIDR,34.8.0.0/016,Claude,no-resolve", "IP-CIDR,34.8.0.0/33,Claude,no-resolve",
                   "IP-CIDR,34.8.0.0/255.255.0.0,Claude,no-resolve", "IP-CIDR,999.8.0.0/16,Claude,no-resolve",
                   "IP-CIDR,2001:db8::/32,Claude,no-resolve", "IP-CIDR6,2001:db8::/32,Claude,no-resolve",
                   "IP-CIDR,34.8.0.0/16,no-resolve", "IP-CIDR,34.8.0.0/16,Claude,no-resolve,extra")
        for line in invalid:
            with self.subTest(line=line), self.assertRaises(routing.ClaudeRoutingError):
                routing.parse_rules(shadow_fragment(line))

    def test_domain_validation_rejects_wildcards_urls_paths_ip_and_unicode(self):
        for value in ("*.claude.ai", ".claude.ai", "claude.ai.", "a..com", "-a.com", "a-.com", "a_b.com",
                      "a" * 64 + ".com", "a." * 126 + "com", "localhost", "127.0.0.1", "::1",
                      "claude.ai/path", "https://claude.ai", "claude.ai:443", "例子.中国", "clаude.ai", "K.example"):
            with self.subTest(value=value), self.assertRaises(routing.ClaudeRoutingError):
                routing.parse_rules(shadow_fragment("DOMAIN-SUFFIX," + value + ",Claude"))
        result = routing.parse_rules(shadow_fragment("DOMAIN-SUFFIX,xn--fsqu00a.xn--fiqs8s,Claude"))
        self.assertEqual(result["rules"][0]["value"], "xn--fsqu00a.xn--fiqs8s")

    def test_duplicate_rules_are_rejected_even_after_domain_normalization(self):
        for duplicate in (("DOMAIN-SUFFIX,claude.ai,Claude", "DOMAIN-SUFFIX,CLAUDE.AI,Claude"),
                          ("IP-CIDR,34.8.0.0/16,Claude,no-resolve", "IP-CIDR,34.8.0.0/16,Claude,no-resolve")):
            with self.subTest(duplicate=duplicate), self.assertRaisesRegex(routing.ClaudeRoutingError, "duplicate_rule"):
                routing.parse_rules(shadow_fragment(*duplicate))

    def test_missing_and_mixed_policy_are_rejected(self):
        invalid = (shadow_fragment("DOMAIN-SUFFIX,claude.ai"), shadow_fragment("DOMAIN-SUFFIX,claude.ai,"),
                   shadow_fragment("DOMAIN-SUFFIX,claude.ai,Claude", "DOMAIN-SUFFIX,anthropic.com,Other"),
                   shadow_fragment("DOMAIN-SUFFIX,claude.ai,Claude", "DOMAIN-SUFFIX,anthropic.com,claude"))
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(routing.ClaudeRoutingError):
                routing.parse_rules(value)

    def test_arbitrary_client_configs_and_unknown_types_are_rejected(self):
        invalid = ("proxies:\n  - name: secret\nrules:\n  - DOMAIN-SUFFIX,claude.ai,Claude\n",
                   "rules:\n  - DOMAIN-SUFFIX,claude.ai,Claude\nproxies: []\n",
                   "[Proxy]\nSecret=ss,password\n[Rule]\nDOMAIN-SUFFIX,claude.ai,Claude\n",
                   shadow_fragment("DOMAIN-SUFFIX,claude.ai,Claude", "[General]", "dns-server=1.1.1.1"),
                   shadow_fragment("DOMAIN,claude.ai,Claude"), shadow_fragment("DOMAIN-KEYWORD,claude,Claude"),
                   shadow_fragment("MATCH,Claude"), shadow_fragment("FINAL,Claude"),
                   "DOMAIN-SUFFIX,claude.ai,Claude\n", "[]", "rules: []", "[rule]\nDOMAIN-SUFFIX,claude.ai,Claude")
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(routing.ClaudeRoutingError):
                routing.parse_rules(value)

    def test_yaml_object_tags_aliases_and_mapping_scalars_are_rejected(self):
        invalid = ("rules:\n  - !!python/object/apply:os.system ['echo bad']\n",
                   "rules:\n  - &anchor DOMAIN-SUFFIX,claude.ai,Claude\n", "rules:\n  - *anchor\n",
                   "rules:\n  - DOMAIN-SUFFIX,claude.ai,A: B\n",
                   "rules:\n  - DOMAIN-SUFFIX,claude.ai,A:\n",
                   "rules:\n  - {type: DOMAIN-SUFFIX, value: claude.ai, policy: Claude}\n",
                   "rules:\n  - [DOMAIN-SUFFIX,claude.ai,Claude]\n",
                   "rules:\n  - 'DOMAIN-SUFFIX,claude.ai,Claude' trailing\n",
                   'rules:\n  - "DOMAIN-SUFFIX,claude.ai,Claude" trailing\n',
                   'rules:\n  - "DOMAIN-SUFFIX,claude.ai,x\\nproxies: []"\n',
                   "rules:\n  - DOMAIN-SUFFIX,claude.ai,Claude\n   - DOMAIN-SUFFIX,anthropic.com,Claude\n")
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(routing.ClaudeRoutingError):
                routing.parse_rules(value)

    def test_control_characters_inline_comments_and_invalid_encoding_are_rejected(self):
        invalid = [b"\xff", "\ufeff[Rule]\nDOMAIN-SUFFIX,claude.ai,Claude\n", "[Rule]\rDOMAIN-SUFFIX,claude.ai,Claude"]
        for char in ("\t", "\0", "\x1b", "\x85", "\u2028", "\u2029", "\u200b"):
            invalid.append("# comment" + char + "\n" + shadow_fragment("DOMAIN-SUFFIX,claude.ai,Claude"))
        invalid.append(shadow_fragment("DOMAIN-SUFFIX,claude.ai,Claude # inline"))
        for value in invalid:
            with self.subTest(value=repr(value)), self.assertRaises(routing.ClaudeRoutingError):
                routing.parse_rules(value)

    def test_input_limits_apply_to_bytes_rules_lines_and_empty_input(self):
        invalid = ("", "# comments only\n", "[Rule]\n", "x" * (routing.MAX_INPUT_BYTES + 1),
                   "#" + "🙂" * (routing.MAX_INPUT_BYTES // 4),
                   "#" + "x" * routing.MAX_LINE_CHARS + "\n[Rule]\nDOMAIN-SUFFIX,claude.ai,Claude\n",
                   "\n" * routing.MAX_LINES + shadow_fragment("DOMAIN-SUFFIX,claude.ai,Claude"),
                   shadow_fragment(*["DOMAIN-SUFFIX,d" + str(i) + ".example,Claude" for i in range(routing.MAX_RULES + 1)]))
        for value in invalid:
            with self.subTest(length=len(value)), self.assertRaises(routing.ClaudeRoutingError):
                routing.parse_rules(value)

    def test_explicit_format_must_match_actual_header(self):
        for format in ("mihomo", "clash", "yaml", "json", "", 1):
            with self.subTest(format=format), self.assertRaises(routing.ClaudeRoutingError):
                routing.parse_rules(shadow_fragment("DOMAIN-SUFFIX,claude.ai,Claude"), format=format)

    def test_local_file_import_has_no_effect_on_original_file(self):
        file = self.root / "rules.conf"
        data = shadow_fragment("DOMAIN-SUFFIX,claude.ai,Claude").encode()
        file.write_bytes(data)
        before = file.stat()
        result = routing.import_rules(file)
        self.assertEqual(result["policy"], "Claude")
        self.assertEqual(result["source"]["sha256"], hashlib.sha256(data).hexdigest())
        self.assertFalse(result["client_applied"])
        self.assertEqual(file.read_bytes(), data)
        self.assertEqual(file.stat().st_mtime_ns, before.st_mtime_ns)
        self.assertEqual(set(self.root.iterdir()), {file})

    def test_import_rejects_symlink_files_and_parent_paths(self):
        file = self.root / "original.conf"
        file.write_text(shadow_fragment("DOMAIN-SUFFIX,claude.ai,Claude"), encoding="utf-8")
        link = self.root / "link.conf"
        try:
            link.symlink_to(file)
        except OSError:
            self.skipTest("symlinks unavailable on this platform")
        with self.assertRaisesRegex(routing.ClaudeRoutingError, "symlink_path_rejected"):
            routing.import_rules(link)
        parent_link = self.root / "alias"
        parent_link.symlink_to(self.root, target_is_directory=True)
        with self.assertRaisesRegex(routing.ClaudeRoutingError, "symlink_path_rejected"):
            routing.import_rules(parent_link / "original.conf")

    def test_import_rejects_nonregular_and_oversized_files(self):
        for path in (self.root, self.root / "missing"):
            with self.subTest(path=path), self.assertRaises(routing.ClaudeRoutingError):
                routing.import_rules(path)
        big = self.root / "big"
        big.write_bytes(b"x" * (routing.MAX_INPUT_BYTES + 1))
        with self.assertRaises(routing.ClaudeRoutingError):
            routing.import_rules(big)
        if hasattr(os, "mkfifo"):
            fifo = self.root / "fifo"
            os.mkfifo(fifo)
            with self.assertRaises(routing.ClaudeRoutingError):
                routing.import_rules(fifo)

    def test_import_rejects_hardlinks_and_invalid_paths(self):
        file = self.root / "original.conf"
        file.write_text(shadow_fragment("DOMAIN-SUFFIX,claude.ai,Claude"), encoding="utf-8")
        os.link(file, self.root / "linked.conf")
        with self.assertRaises(routing.ClaudeRoutingError):
            routing.import_rules(file)
        for path in ("\0", None):
            with self.subTest(path=repr(path)), self.assertRaises(routing.ClaudeRoutingError):
                routing.import_rules(path)

    def test_file_change_during_read_rejects_inconsistent_snapshot(self):
        file = self.root / "changing.conf"
        file.write_text(shadow_fragment("DOMAIN-SUFFIX,claude.ai,Claude"), encoding="utf-8")
        before = file.stat()
        changed = types.SimpleNamespace(**{key: getattr(before, key) for key in (
            "st_dev", "st_ino", "st_mode", "st_nlink", "st_size", "st_mtime_ns", "st_ctime_ns")})
        changed.st_mtime_ns += 1
        with mock.patch.object(routing.os, "fstat", side_effect=[before, changed]):
            with self.assertRaisesRegex(routing.ClaudeRoutingError, "invalid_or_changed_file"):
                routing.import_rules(file)

    def test_import_does_not_echo_embedded_credentials_or_change_files(self):
        file = self.root / "bad.conf"
        payload = b"proxies:\n  - password: PRIVATE_FIXTURE_SECRET\nrules: []\n"
        file.write_bytes(payload)
        with self.assertRaises(routing.ClaudeRoutingError) as error:
            routing.import_rules(file)
        self.assertNotIn("PRIVATE_FIXTURE_SECRET", str(error.exception))
        self.assertNotIn(str(file), str(error.exception))
        self.assertEqual(file.read_bytes(), payload)

    def test_preset_rejects_schema_unknown_fields_duplicates_and_untrusted_sources(self):
        original = routing.load_preset()
        variants = []
        for key, value in (("schema", True), ("revision", True), ("revision", 2), ("extra", "value")):
            preset = copy.deepcopy(original)
            preset[key] = value
            variants.append(preset)
        for section in ("main", "shared"):
            preset = copy.deepcopy(original)
            preset[section][1] = preset[section][0]
            variants.append(preset)
        preset = copy.deepcopy(original)
        preset["main"][32]["no_resolve"] = 1
        variants.append(preset)
        preset = copy.deepcopy(original)
        preset["sources"]["correction_post"] = "https://attacker.invalid/"
        variants.append(preset)
        preset = copy.deepcopy(original)
        preset["sources"]["images"][0]["filename"] = "../../secret"
        variants.append(preset)
        preset = copy.deepcopy(original)
        preset["main"][0]["policy"] = "Claude"
        variants.append(preset)
        preset_file = self.root / "preset.json"
        for preset in variants:
            preset_file.write_text(json.dumps(preset), encoding="utf-8")
            with mock.patch.object(routing, "PRESET_PATH", preset_file), self.assertRaises(routing.ClaudeRoutingError):
                routing.load_preset()
        preset_file.write_text('{"schema": 1, "schema": 1}', encoding="utf-8")
        with mock.patch.object(routing, "PRESET_PATH", preset_file), self.assertRaises(routing.ClaudeRoutingError):
            routing.load_preset()

    def test_returned_preset_can_be_changed_without_mutating_next_read(self):
        result = routing.load_preset()
        result["main"][0]["value"] = "attacker.example"
        self.assertEqual(routing.load_preset()["main"][0]["value"], "claude.ai")

    def test_snapshot_reuse_does_not_reread_and_checks_mutable_views(self):
        snapshot = routing.preset_snapshot()
        with mock.patch.object(routing, "_read_regular_file", side_effect=AssertionError("must reuse snapshot")):
            self.assertEqual(routing.rules_for(snapshot=snapshot), expected_lines())
            self.assertEqual(routing.preset_metadata(snapshot=snapshot)["sha256"], hashlib.sha256(snapshot["raw"]).hexdigest())
            self.assertEqual(routing.load_preset(snapshot=snapshot), snapshot["preset"])
            self.assertIn("claude.ai,Claude", routing.render_mihomo(snapshot=snapshot))
            self.assertIn("claude.ai,Claude", routing.render_shadowrocket(snapshot=snapshot))
        for key in ("preset", "metadata", "extra"):
            changed = copy.deepcopy(snapshot)
            if key == "preset":
                changed[key]["main"][0]["value"] = "changed.example"
            elif key == "metadata":
                changed[key]["sha256"] = "0" * 64
            else:
                changed[key] = True
            with self.subTest(key=key), self.assertRaises(routing.ClaudeRoutingError):
                routing.rules_for(snapshot=changed)

    def test_render_binds_rules_and_provenance_to_one_file_snapshot(self):
        initial = routing.PRESET_PATH.read_bytes()
        changed = json.loads(initial)
        changed["main"][0]["value"] = "changed.example"
        replacement = json.dumps(changed).encode()
        preset_file = self.root / "snapshot-preset.json"
        read_file = routing._read_regular_file
        for renderer in (routing.render_mihomo, routing.render_shadowrocket):
            preset_file.write_bytes(initial)

            def read_and_replace(path):
                value = read_file(path)
                preset_file.write_bytes(replacement)
                return value

            with mock.patch.object(routing, "PRESET_PATH", preset_file), \
                    mock.patch.object(routing, "_read_regular_file", side_effect=read_and_replace) as reader:
                result = renderer()
            self.assertEqual(reader.call_count, 1)
            self.assertIn(hashlib.sha256(initial).hexdigest(), result)
            self.assertIn("claude.ai,Claude", result)
            self.assertNotIn("changed.example", result)
            self.assertEqual(preset_file.read_bytes(), replacement)

    def test_explicit_rule_object_unknown_fields_and_false_no_resolve_fail(self):
        entries = [
            {"type": "DOMAIN-SUFFIX", "value": "claude.ai", "policy": "Claude", "command": "x"},
            {"type": "DOMAIN-SUFFIX", "value": "claude.ai", "policy": "Claude", "no_resolve": True},
            {"type": "IP-CIDR", "value": "34.8.0.0/16", "policy": "Claude", "no_resolve": False},
            {"type": "IP-CIDR", "value": "34.8.0.0/16", "policy": "Claude", "no_resolve": 1},
        ]
        for entry in entries:
            with self.subTest(entry=entry), self.assertRaises(routing.ClaudeRoutingError):
                routing.render_mihomo(rules=[entry])

    def test_cli_show_and_export_remain_offline_and_do_not_spawn(self):
        with mock.patch.object(socket, "getaddrinfo", side_effect=AssertionError("DNS forbidden")), \
                mock.patch.object(socket, "create_connection", side_effect=AssertionError("network forbidden")), \
                mock.patch.object(urllib.request, "urlopen", side_effect=AssertionError("HTTP forbidden")), \
                mock.patch.object(subprocess, "run", side_effect=AssertionError("process forbidden")):
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                self.assertEqual(routing.main(["show", "--policy", "指定出口", "--without-shared"]), 0)
            result = json.loads(stdout.getvalue())
            self.assertEqual(len(result["rules"]), 36)
            self.assertEqual(result["policy"], "指定出口")
            self.assertFalse(result["runtime_verified"])
            stdout = io.StringIO()
            with redirect_stdout(stdout):
                self.assertEqual(routing.main(["export", "--format", "mihomo"]), 0)
            self.assertEqual(len(routing.parse_rules(stdout.getvalue())["rules"]), 42)
            stderr = io.StringIO()
            with redirect_stderr(stderr):
                self.assertEqual(routing.main(["export", "--format", "shadowrocket", "--policy", "x,SECRET"]), 2)
            self.assertNotIn("SECRET", stderr.getvalue())


if __name__ == "__main__":
    unittest.main()
