"""Native CSV contract, tenant attribution, and accounting regression tests."""
from __future__ import annotations

import csv
import io
import json
import unittest

from usage_report import UsageReportError, build_report, filtered_csv


# Current upstream CSVHeader from internal/usage/ledger.go, not a guessed
# endpoint contract. Extra native columns are deliberately NOT all exported.
NATIVE_HEADER = [
    "time", "agent", "requested_model", "provider", "host", "model", "served_model", "swapped",
    "effort", "input_tokens", "output_tokens", "cache_write_tokens", "cache_read_tokens", "reasoning_tokens",
    "cost_usd", "duration_ms", "ttft_ms", "status", "error", "session", "kind", "provider_key_id",
    "provider_key_name", "provider_account", "route_id", "request_id", "endpoint", "error_message",
    "error_type", "source", "rejected", "session_provider", "session_account", "session_official_login",
    "caller_key_id", "caller_key_name", "response_id", "upstream", "cache_write_5m_tokens",
    "cache_write_1h_tokens", "tries", "handed_on", "tier_asked", "tier_sent", "tier_served", "upstream_stop", "credits",
]


def record(**changes):
    row = dict.fromkeys(NATIVE_HEADER, "")
    row.update({
        "time": "2026-11-14T10:30:00+08:00", "provider": "anthropic", "model": "actual-model",
        "requested_model": "anthropic/actual-model", "served_model": "actual-model", "agent": "Claude Code",
        "caller_key_id": "key_alice", "caller_key_name": "alice", "input_tokens": "10", "output_tokens": "20",
        "cache_write_tokens": "30", "cache_read_tokens": "40", "reasoning_tokens": "5",
        "cache_write_5m_tokens": "10", "cache_write_1h_tokens": "20", "cost_usd": "0.100001",
        "duration_ms": "1500", "status": "200", "error": "false", "rejected": "false",
        "handed_on": "false", "swapped": "false", "session_official_login": "false",
    })
    row.update(changes)
    return row


def native_csv(rows, header=None):
    stream = io.StringIO(newline="")
    writer = csv.DictWriter(stream, fieldnames=header or NATIVE_HEADER, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(rows)
    return stream.getvalue()


class UsageReportTests(unittest.TestCase):
    def test_filter_uses_exact_case_sensitive_id_not_user_name(self):
        source = native_csv([
            record(), record(caller_key_id="key_bob", caller_key_name="alice", input_tokens="90000"),
            record(caller_key_id="key_alice_extra", input_tokens="90000"),
            record(caller_key_id="KEY_ALICE", input_tokens="90000"),
            record(caller_key_id="", caller_key_name="alice", input_tokens="90000"),
        ])
        report = build_report(source, "key_alice", "alice", "all")
        self.assertEqual(report["requests"], 1)
        self.assertEqual(report["input_tokens"], 10)
        self.assertNotIn("key_bob", json.dumps(report))
        self.assertNotIn("key_bob", filtered_csv(source, "key_alice"))

    def test_key_rename_does_not_discard_historical_usage(self):
        source = native_csv([record(caller_key_name="former-name"), record(caller_key_name="alice")])
        self.assertEqual(build_report(source, "key_alice", "alice", "all")["requests"], 2)

    def test_attempts_bill_tokens_but_do_not_duplicate_request_or_failure(self):
        source = native_csv([
            record(status="429", error="true", handed_on="true", cost_usd="0.200002"),
            record(tries="2"),
            record(status="500", error="true"),
        ])
        report = build_report(source, "key_alice", "alice", "today")
        self.assertEqual(report["requests"], 2)
        self.assertEqual(report["failures"], 1)
        self.assertEqual(report["successful_requests"], 1)
        self.assertEqual(report["handed_on_rows"], 1)
        self.assertEqual(report["retried_requests"], 1)
        self.assertEqual(report["total_recorded_tokens"], 300)
        self.assertEqual(report["estimated_cost_usd"], "0.400004")

    def test_cancellation_is_separate_from_success_and_failure(self):
        report = build_report(native_csv([record(status="499", error="false", tries="3")]), "key_alice", "alice", "7d")
        self.assertEqual(report["requests"], 1)
        self.assertEqual(report["canceled_requests"], 1)
        self.assertEqual(report["failures"], 0)
        self.assertEqual(report["successful_requests"], 0)
        self.assertEqual(report["retried_requests"], 0)

    def test_cache_write_splits_and_reasoning_are_not_added_twice(self):
        report = build_report(native_csv([record()]), "key_alice", "alice", "30d")
        self.assertEqual(report["cache_write_tokens"], 30)
        self.assertEqual(report["reasoning_tokens"], 5)
        self.assertEqual(report["total_recorded_tokens"], 100)

    def test_unknown_cost_stays_distinct_from_explicit_zero(self):
        source = native_csv([record(cost_usd=""), record(cost_usd="0.000000")])
        report = build_report(source, "key_alice", "alice", "all")
        self.assertEqual(report["unpriced_rows"], 1)
        self.assertEqual(report["priced_rows"], 1)
        self.assertEqual(report["estimated_cost_usd"], "0.000000")
        self.assertTrue(any("没有已知价格" in note for note in report["notes"]))
        parsed = list(csv.DictReader(io.StringIO(filtered_csv(source, "key_alice"))))
        self.assertEqual(parsed[0]["cost_usd"], "")
        self.assertEqual(parsed[1]["cost_usd"], "0.000000")

    def test_all_unpriced_is_null_not_zero_dollars(self):
        report = build_report(native_csv([record(cost_usd="")]), "key_alice", "alice", "all")
        self.assertIsNone(report["estimated_cost_usd"])
        self.assertIsNone(report["by_model"][0]["estimated_cost_usd"])

    def test_zero_tokens_are_explicitly_ambiguous(self):
        source = native_csv([record(input_tokens="0", output_tokens="0", cache_write_tokens="0", cache_read_tokens="0", reasoning_tokens="0")])
        report = build_report(source, "key_alice", "alice", "today")
        self.assertEqual(report["zero_token_rows"], 1)
        self.assertTrue(any("零用量或未记录" in note for note in report["notes"]))

    def test_decimal_sums_do_not_use_binary_floats(self):
        source = native_csv([record(cost_usd="0.100000"), record(cost_usd="0.200000")])
        self.assertEqual(build_report(source, "key_alice", "alice", "all")["estimated_cost_usd"], "0.300000")

    def test_safe_csv_drops_account_host_errors_and_future_private_columns(self):
        source = native_csv([record(host="secret-upstream-host", provider_account="secret@example.com",
                                    error_message="sk-secret-original-error", provider_key_id="upstream-secret-id",
                                    session="private-session", future_private="secret-new-field")],
                            NATIVE_HEADER + ["future_private"])
        result = filtered_csv(source, "key_alice")
        for private in ("secret-upstream-host", "secret@example.com", "sk-secret-original-error", "upstream-secret-id", "private-session", "secret-new-field"):
            self.assertNotIn(private, result)
        self.assertNotIn("error_message", result)
        self.assertNotIn("provider_key_id", result)

    def test_csv_formula_injection_is_escaped_even_after_whitespace(self):
        for dangerous in ("=1+1", "+cmd", "-formula", "@SUM(A1)", "  =1+1"):
            with self.subTest(dangerous=dangerous):
                source = native_csv([record(model=dangerous)])
                row = next(csv.DictReader(io.StringIO(filtered_csv(source, "key_alice"))))
                self.assertEqual(row["model"], "'" + dangerous)

    def test_bad_numbers_are_errors_not_silent_zero(self):
        for field, bad in (("input_tokens", "-1"), ("output_tokens", "1.5"), ("cache_read_tokens", ""),
                           ("cost_usd", "NaN"), ("cost_usd", "Infinity"), ("cost_usd", "-0.1"),
                           ("cost_usd", "1e9"), ("tries", "oops"), ("status", "999")):
            with self.subTest(field=field, bad=bad), self.assertRaises(UsageReportError):
                build_report(native_csv([record(**{field: bad})]), "key_alice", "alice", "all")

    def test_invalid_boolean_is_not_treated_as_truthy(self):
        for field in ("error", "handed_on", "rejected"):
            with self.subTest(field=field), self.assertRaises(UsageReportError):
                build_report(native_csv([record(**{field: "false-ish"})]), "key_alice", "alice", "all")

    def test_missing_identity_column_and_missing_attempt_column_fail_closed(self):
        for name in ("caller_key_id", "handed_on", "error"):
            with self.subTest(name=name), self.assertRaises(UsageReportError):
                build_report(native_csv([record()], [h for h in NATIVE_HEADER if h != name]), "key_alice", "alice", "all")

    def test_duplicate_header_or_wrong_row_width_is_rejected(self):
        good = native_csv([record()])
        bad_inputs = [good.replace("caller_key_id", "caller_key_name", 1), good + "extra,bad,row\n", '"unterminated']
        for payload in bad_inputs:
            with self.subTest(payload=payload[:60]), self.assertRaises(UsageReportError):
                build_report(payload, "key_alice", "alice", "all")

    def test_empty_stdout_is_failure_but_header_only_is_a_valid_empty_report(self):
        with self.assertRaises(UsageReportError):
            build_report("", "key_alice", "alice", "all")
        report = build_report(native_csv([]), "key_alice", "alice", "all")
        self.assertEqual(report["requests"], 0)
        self.assertTrue(any("没有找到" in note for note in report["notes"]))

    def test_bom_and_native_crlf_are_accepted(self):
        report = build_report("\ufeff" + native_csv([record()]), "key_alice", "alice", "all")
        self.assertEqual(report["requests"], 1)

    def test_control_characters_and_missing_timezone_are_rejected(self):
        for change in ({"model": "bad\nmodel"}, {"caller_key_name": "bad\x1bname"}, {"time": "2026-11-14T10:00:00"}):
            with self.subTest(change=change), self.assertRaises(UsageReportError):
                build_report(native_csv([record(**change)]), "key_alice", "alice", "all")

    def test_model_totals_remain_scoped_to_same_user(self):
        source = native_csv([record(), record(model="second"), record(caller_key_id="key_bob", model="secret-model")])
        report = build_report(source, "key_alice", "alice", "all")
        self.assertEqual([item["model"] for item in report["by_model"]], ["actual-model", "second"])
        self.assertEqual(sum(item["requests"] for item in report["by_model"]), report["requests"])


if __name__ == "__main__":
    unittest.main()
