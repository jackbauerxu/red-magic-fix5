"""Privacy profile contract, explicit side effects and safe TLS inheritance."""
import unittest

from integrations import cc_privacy


class PrivacyTests(unittest.TestCase):
    def test_documented_flags_and_returned_values_are_independent(self):
        minimal = {"DISABLE_TELEMETRY": "1", "DISABLE_ERROR_REPORTING": "1",
                   "CLAUDE_CODE_ATTRIBUTION_HEADER": "0"}
        self.assertEqual(cc_privacy.env_for_mode("minimal"), minimal)
        self.assertEqual(cc_privacy.env_for_mode("strict"),
                         {**minimal, "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1"})
        changed = cc_privacy.env_for_mode("minimal")
        changed["DISABLE_TELEMETRY"] = "invalid"
        self.assertEqual(cc_privacy.env_for_mode("minimal"), minimal)

    def test_off_does_not_manufacture_false_values_or_erase_user_preferences(self):
        user = {"DISABLE_TELEMETRY": "user-choice", "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
                "NODE_EXTRA_CA_CERTS": "/private/org-root.pem"}
        self.assertEqual(cc_privacy.env_for_mode("off"), {})
        self.assertEqual({**user, **cc_privacy.env_for_mode("off")}, user)

    def test_invalid_mode_error_never_reflects_the_supplied_value(self):
        private_value = "cg-secret-that-must-not-be-printed"
        for value in (None, [], {}, 1, "", "STRICT", private_value):
            with self.subTest(kind=type(value).__name__), self.assertRaises(cc_privacy.PrivacyError) as failure:
                cc_privacy.env_for_mode(value)
            self.assertNotIn(private_value, str(failure.exception))

    def test_descriptions_only_claim_process_configuration_and_explain_side_effects(self):
        for mode in cc_privacy.MODES:
            result = cc_privacy.describe(mode)
            self.assertEqual(result["environment"], cc_privacy.env_for_mode(mode))
            self.assertTrue(result["configured_only"])
            self.assertFalse(result["network_isolation"])
            self.assertTrue(result["preserves_user_settings"])
        self.assertIn("feature-flag fetching", " ".join(cc_privacy.describe("minimal")["effects"]))
        self.assertIn("自动更新", " ".join(cc_privacy.describe("strict")["effects"]))

    def test_tls_bypasses_are_removed_without_mutating_input_or_custom_ca_paths(self):
        unsafe = {"NODE_TLS_REJECT_UNAUTHORIZED": "0", "PYTHONHTTPSVERIFY": " 0 ",
                  "GIT_SSL_NO_VERIFY": "true", "NODE_EXTRA_CA_CERTS": "/org/node-ca.pem",
                  "SSL_CERT_FILE": "/org/tls.pem", "SSL_CERT_DIR": "/org/certs",
                  "REQUESTS_CA_BUNDLE": "/org/requests.pem", "CURL_CA_BUNDLE": "/org/curl.pem",
                  "HTTPS_PROXY": "http://localhost:3128", "DISABLE_TELEMETRY": "1"}
        safe = cc_privacy.sanitize_tls_environment(unsafe)
        self.assertEqual(safe, {key: value for key, value in unsafe.items()
                               if key not in {"NODE_TLS_REJECT_UNAUTHORIZED", "PYTHONHTTPSVERIFY", "GIT_SSL_NO_VERIFY"}})
        self.assertEqual(unsafe["NODE_TLS_REJECT_UNAUTHORIZED"], "0")
        enabled = {"NODE_TLS_REJECT_UNAUTHORIZED": "1", "PYTHONHTTPSVERIFY": "1", "GIT_SSL_NO_VERIFY": "false"}
        self.assertEqual(cc_privacy.sanitize_tls_environment(enabled), enabled)


if __name__ == "__main__":
    unittest.main()
