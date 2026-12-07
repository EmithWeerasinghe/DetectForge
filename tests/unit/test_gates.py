"""Gate parsing/evaluation tests (PLAN.md §13.1). Offline; no live manager."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REAL_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REAL_ROOT / "pipeline"))

from detectforge.gates.gates import (  # noqa: E402
    SampleExpectation,
    evaluate_sample,
    source_verdict,
)
from detectforge.gates.logtest import (  # noqa: E402
    CLEANUP_UNVERIFIED,
    CONFIRMED_CLOSED,
    classify_delete_response,
    parse_logtest_response,
)


def _resp(rule_id=None, level=None, decoder=None, token="tok"):
    output = {}
    if decoder is not None:
        output["decoder"] = {"name": decoder}
    if rule_id is not None:
        output["rule"] = {"id": str(rule_id), "level": level}
    return {"data": {"token": token, "output": output}}


class ParseTests(unittest.TestCase):
    def test_rule_match(self):
        r = parse_logtest_response(_resp(110000, 8, "windows_eventchannel"))
        self.assertTrue(r.matched)
        self.assertEqual(r.rule_id, 110000)
        self.assertEqual(r.level, 8)
        self.assertEqual(r.decoder, "windows_eventchannel")

    def test_decoded_no_rule(self):
        r = parse_logtest_response(_resp(decoder="auditd"))
        self.assertFalse(r.matched)
        self.assertIsNone(r.rule_id)
        self.assertEqual(r.decoder, "auditd")

    def test_empty(self):
        r = parse_logtest_response({})
        self.assertFalse(r.matched)
        self.assertIsNone(r.decoder)


class DeleteClassifyTests(unittest.TestCase):
    def test_confirmed_via_affected_items(self):
        body = {"error": 0, "data": {"affected_items": ["tok1"]}}
        self.assertEqual(classify_delete_response(200, body, "tok1"), CONFIRMED_CLOSED)

    def test_http200_without_confirmation(self):
        body = {"error": 0, "data": {"affected_items": []}}
        self.assertEqual(classify_delete_response(200, body, "tok1"), CLEANUP_UNVERIFIED)

    def test_error_body(self):
        body = {"error": 7, "message": "not found"}
        self.assertEqual(classify_delete_response(200, body, "tok1"), CLEANUP_UNVERIFIED)

    def test_non_200(self):
        self.assertEqual(classify_delete_response(500, {"error": 0}, "tok1"), CLEANUP_UNVERIFIED)

    # Real Wazuh 4.14.11 DELETE /logtest/sessions/{token} shapes (G3, 2026-12-07).
    def test_live_active_close_confirmed(self):
        body = {
            "error": 0,
            "data": {
                "codemsg": 0,
                "messages": ["INFO: (7206): The session '5cf974ab' was closed successfully"],
            },
        }
        self.assertEqual(classify_delete_response(200, body, "5cf974ab"), CONFIRMED_CLOSED)

    def test_live_already_deleted_is_unverified(self):
        # codemsg -1 + the token named inside an ERROR message. The old substring
        # heuristic wrongly confirmed this; the strict classifier must not.
        body = {
            "error": 0,
            "data": {
                "codemsg": -1,
                "messages": ["ERROR: (7004): No session found for token '5cf974ab'"],
            },
        }
        self.assertEqual(classify_delete_response(200, body, "5cf974ab"), CLEANUP_UNVERIFIED)

    def test_live_unknown_token_is_unverified(self):
        body = {
            "error": 7000,
            "title": "Bad Request",
            "detail": "Error trying to get logtest response: (7309): 'deadbeef' is not valid",
        }
        self.assertEqual(classify_delete_response(400, body, "deadbeef"), CLEANUP_UNVERIFIED)

    def test_live_codemsg_zero_without_success_message_is_unverified(self):
        # Fail closed if codemsg claims success but no success message names the token.
        body = {"error": 0, "data": {"codemsg": 0, "messages": []}}
        self.assertEqual(classify_delete_response(200, body, "tok1"), CLEANUP_UNVERIFIED)


class EvaluateTests(unittest.TestCase):
    def test_sample_pass(self):
        exp = SampleExpectation("auditd", "auditd", 110130)
        obs = parse_logtest_response(_resp(110130, 8, "auditd"))
        out = evaluate_sample(exp, obs)
        self.assertTrue(out.passed)

    def test_wrong_rule_fails(self):
        exp = SampleExpectation("auditd", "auditd", 110130)
        obs = parse_logtest_response(_resp(999, 3, "auditd"))
        self.assertFalse(evaluate_sample(exp, obs).passed)

    def test_wrong_decoder_fails(self):
        exp = SampleExpectation("auditd", "auditd", 110130)
        obs = parse_logtest_response(_resp(110130, 8, "pam"))
        self.assertFalse(evaluate_sample(exp, obs).passed)

    def test_source_verdict_mixed(self):
        good = SampleExpectation("auditd", "auditd", 110130)
        bad = SampleExpectation("auth.log", "sshd", 110170)
        outs = [
            evaluate_sample(good, parse_logtest_response(_resp(110130, 8, "auditd"))),
            evaluate_sample(bad, parse_logtest_response(_resp(1, 2, "pam"))),
        ]
        v = source_verdict(outs)
        self.assertTrue(v["auditd"]["passed"])
        self.assertFalse(v["auth.log"]["passed"])
        self.assertEqual(len(v["auth.log"]["failures"]), 1)


if __name__ == "__main__":
    unittest.main()
