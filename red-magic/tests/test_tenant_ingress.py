"""Admission-boundary regression tests without a Docker or Nginx dependency."""
from __future__ import annotations

import re
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import tenant_ingress


def record(name="alice", *, token=None, concurrency=2, rpm=60, status="active"):
    return {"name": name, "token": token or "cg_" + (name + "a" * 40),
            "max_concurrency": concurrency, "rpm": rpm, "status": status}


def render_ok(users):
    """Render for an Nginx new enough (>= 1.23.0) to see duplicated header lines."""
    return tenant_ingress.render(users, nginx_version="1.24.0")


def auth_matches(config, authorization="", api_key=""):
    """Exercise the actual generated credential regular expressions.

    Ordinary map-string matching is intentionally not simulated: credential
    entries must be case-sensitive regex entries, never plain strings.
    """
    block = config.split('map "$http_authorization:$http_x_api_key" $cg_user {', 1)[1].split("    }", 1)[0]
    for pattern, name in re.findall(r'        "~([^"]+)" "([^"]+)";', block):
        if re.search(pattern, authorization + ":" + api_key):
            return name
    return ""


def safe_query(config, args):
    """Evaluate the generated query allowlist, including its default refusal."""
    block = config.split("map $args $cg_safe_query {", 1)[1].split("    }", 1)[0]
    if args == "":
        return ""
    for pattern, replacement in re.findall(r'        "~([^"]+)" "([^"]+)";', block):
        if re.search(pattern, args):
            return replacement
    return "__invalid_query__"


class TenantIngressTests(unittest.TestCase):
    def test_exact_secret_matching_accepts_either_header_not_both(self):
        a = record()
        config = render_ok([a])
        for authorization, key, expected in (
            ("Bearer " + a["token"], "", "alice"),
            ("bearer " + a["token"], "", "alice"),
            ("", a["token"], "alice"),
            ("Bearer " + a["token"], a["token"], ""),
            ("Bearer " + a["token"].upper(), "", ""),
            ("", a["token"].upper(), ""),
            ("Bearer " + a["token"] + "suffix", "", ""),
            ("Basic " + a["token"], "", ""),
            ("", "", ""),
            ("Bearer old-legacy-key", "", ""),
            ("Bearer " + a["token"] + ", Bearer " + a["token"], "", ""),
            ("", a["token"] + ", " + a["token"], ""),
        ):
            with self.subTest(authorization=authorization, key=key):
                self.assertEqual(auth_matches(config, authorization, key), expected)

    def test_case_distinct_tokens_cannot_impersonate_each_other(self):
        lower = record("alice", token="cg_" + "a" * 40)
        upper = record("bob", token="cg_" + "A" * 40)
        config = render_ok([lower, upper])
        self.assertEqual(auth_matches(config, "Bearer " + lower["token"]), "alice")
        self.assertEqual(auth_matches(config, "Bearer " + upper["token"]), "bob")

    def test_rotated_key_is_rejected_but_stable_concurrency_zone_retained(self):
        a = record()
        before = render_ok([a])
        old_key = a["token"]
        a["token"] = "cg_" + "b" * 48
        a["max_concurrency"] = 3
        after = render_ok([a])
        zones = lambda c: re.findall(r"limit_conn_zone .*;", c)
        self.assertEqual(zones(before), zones(after))
        self.assertEqual(auth_matches(after, "Bearer " + old_key), "")
        self.assertEqual(auth_matches(after, "Bearer " + a["token"]), "alice")
        self.assertRegex(before, r"limit_conn cg_c_[a-f0-9]+ 2;")
        self.assertRegex(after, r"limit_conn cg_c_[a-f0-9]+ 3;")

    def test_disabled_pending_revoked_cannot_authenticate_but_keep_zones(self):
        a = record()
        active = render_ok([a])
        for status in ("disabled", "pending", "revoked"):
            a["status"] = status
            disabled = render_ok([a])
            with self.subTest(status=status):
                self.assertEqual(auth_matches(disabled, "Bearer " + a["token"]), "")
                self.assertNotIn(a["token"], disabled)
                self.assertEqual(re.findall(r"limit_conn_zone .*;", active),
                                 re.findall(r"limit_conn_zone .*;", disabled))

    def test_revoked_user_may_have_an_erased_token(self):
        a = record(status="revoked")
        a["token"] = ""
        config = render_ok([a])
        self.assertIn("limit_conn_zone", config)
        self.assertEqual(auth_matches(config, "Bearer cg_" + "a" * 48), "")

    def test_each_user_has_one_stable_zone_shared_across_routes(self):
        users = [record("alice"), record("bob"), record("foo-bar"), record("foo_bar")]
        config = render_ok(users)
        zones = re.findall(r"limit_conn_zone .* zone=(cg_c_[a-f0-9]+):1m;", config)
        self.assertEqual(len(zones), 4)
        self.assertEqual(len(set(zones)), 4)
        self.assertIn("variables_hash_bucket_size 128;", config)
        for zone in zones:
            self.assertEqual(config.count(f"limit_conn {zone} 2;"), 1)
        # Limits live on the server, therefore span all three proxy locations.
        first_proxy_location = config.index("        location = /v1/models {")
        self.assertLess(config.rindex("        limit_conn "), first_proxy_location)
        self.assertEqual(config.count('if ($cg_user = "") { return 401; }'), 3)

    def test_same_rate_is_grouped_but_state_keys_are_usernames(self):
        config = render_ok([record("alice"), record("bob"), record("carol", rpm=120)])
        self.assertEqual(config.count("limit_req_zone "), 2)
        self.assertIn("limit_req zone=cg_r_60 burst=1 nodelay;", config)
        self.assertIn("limit_req zone=cg_r_120 burst=2 nodelay;", config)
        block = config.split("map $cg_user $cg_rate_60 {", 1)[1].split("    }", 1)[0]
        self.assertIn('"alice" $cg_user;', block)
        self.assertIn('"bob" $cg_user;', block)
        self.assertNotIn('"carol"', block)
        self.assertIn('default "";', block)

    def test_untrusted_routing_headers_are_dropped_and_sdk_headers_retained(self):
        config = render_ok([record()])
        self.assertIn("proxy_pass_request_headers off;", config)
        self.assertIn("proxy_set_header Authorization $cg_authorization;", config)
        for name in ("anthropic-version", "anthropic-beta", "Content-Type", "Accept", "x-client-request-id"):
            self.assertIn("proxy_set_header " + name + " ", config)
        self.assertNotRegex(config.lower(), r"proxy_set_header (x-magpie-|cookie |x-api-key )")

    def test_only_exact_api_routes_are_exposed_with_query_and_streaming(self):
        config = render_ok([record()])
        for path, method in (("/v1/models", "GET"), ("/v1/messages", "POST"),
                             ("/v1/messages/count_tokens", "POST")):
            self.assertIn(f"location = {path} {{", config)
            self.assertIn(f"proxy_pass $magpie_upstream{path}$cg_safe_query;", config)
            self.assertIn(f"if ($request_method != {method}) {{ return 405; }}", config)
        for directive in ("proxy_buffering off;", "proxy_request_buffering off;", "proxy_next_upstream off;",
                          "proxy_ignore_client_abort off;", "proxy_intercept_errors off;", "proxy_cache off;",
                          "location / { return 404; }", "worker_shutdown_timeout 15m;"):
            self.assertIn(directive, config)
        self.assertNotIn("/v1/magpie/", config)

    def test_query_credentials_and_encoded_or_duplicate_arguments_are_rejected(self):
        config = render_ok([record()])
        for args, expected in (
            ("", ""), ("beta=true", "?beta=true"), ("beta=false", "?beta=false"),
            ("key=other", "__invalid_query__"),
            ("%6bey=other", "__invalid_query__"),
            ("beta=true&key=other", "__invalid_query__"),
            ("beta=true&beta=true", "__invalid_query__"),
            ("beta=true;key=other", "__invalid_query__"),
            ("beta=TRUE", "__invalid_query__"),
            ("BETA=true", "__invalid_query__"),
            ("beta=%74rue", "__invalid_query__"),
            ("%62eta=true", "__invalid_query__"),
            ("key=x&beta=true", "__invalid_query__"),
            ("beta=true&", "__invalid_query__"),
        ):
            with self.subTest(args=args):
                self.assertEqual(safe_query(config, args), expected)
        self.assertEqual(config.count('if ($cg_safe_query = "__invalid_query__") { return 400; }'), 3)
        self.assertNotIn("$is_args$args", config)
        self.assertNotRegex(config, r"proxy_pass .*\$args")

    def test_rejections_are_429_json_with_retry_after_not_upstream_interception(self):
        config = render_ok([record(rpm=1)])
        self.assertIn("limit_conn_status 429;", config)
        self.assertIn("limit_req_status 429;", config)
        self.assertIn("error_page 429 = @cg_throttled;", config)
        self.assertIn("add_header Retry-After $cg_retry_after always;", config)
        self.assertIn('"alice" 60;', config)
        self.assertIn("proxy_intercept_errors off;", config)
        self.assertIn('"type":"rate_limit_error"', config)

    def test_empty_registry_denies_every_credential_and_keeps_health(self):
        config = render_ok([])
        self.assertEqual(auth_matches(config, "Bearer cg_" + "a" * 48), "")
        self.assertIn("location = /healthz", config)
        self.assertNotIn("limit_conn_zone ", config)
        self.assertNotIn("limit_req_zone ", config)

    def test_config_generation_is_deterministic_across_input_order(self):
        a, b = record("alice", rpm=120), record("bob", rpm=60)
        self.assertEqual(render_ok([a, b]), render_ok([b, a]))

    def test_invalid_inputs_cannot_inject_nginx_configuration(self):
        for field, bad_values in (
            ("name", ["../bob", "bob;return 200;", "Bob", "foo\nbar", "a" * 33, None, 1]),
            ("token", ["cg_" + "a" * 40 + '";return 200;', "cg_short", "cg_" + "a" * 40 + "\n", None, 1]),
            ("status", ["unknown", True, 1, None, [], {}]),
            ("max_concurrency", [0, -1, 101, "2", True, 2.5, None]),
            ("rpm", [0, -1, 60_001, "60", True, 2.5, None]),
        ):
            for value in bad_values:
                a = record()
                a[field] = value
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    render_ok([a])

    def test_duplicate_names_keys_and_oversized_registry_are_rejected(self):
        a = record()
        b = record("bob", token=a["token"])
        for users in ([a, a], [a, b], [record("a" + str(i)) for i in range(101)], {}, [None]):
            with self.subTest(kind=type(users).__name__), self.assertRaises(ValueError):
                render_ok(users)

    def test_burst_is_bounded_and_validated(self):
        self.assertEqual(tenant_ingress.rate_burst(1), 1)
        self.assertEqual(tenant_ingress.rate_burst(60), 1)
        self.assertEqual(tenant_ingress.rate_burst(61), 2)
        self.assertEqual(tenant_ingress.rate_burst(60_000), 10)
        for bad in (True, 0, -1, 60_001, "60"):
            with self.assertRaises(ValueError):
                tenant_ingress.rate_burst(bad)


if __name__ == "__main__":
    unittest.main()
