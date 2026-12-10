"""Unit tests for the pure R-stage replay helpers (PLAN §16.2)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "metrics"))

import replay_runs as RR  # noqa: E402

AUDIT_SPEC = {
    "expected_decoder": "auditd",
    "required_fields": ["audit.key"],
    "replay_event_source": "full_log",
    "log_format": "audit",
    "rule_ids": [110130],
}
SYSLOG_SPEC = {
    "expected_decoder": "sshd",
    "required_fields": ["data.srcip"],
    "replay_event_source": "full_log",
    "log_format": "syslog",
    "rule_ids": [110171],
}
WIN_SPEC = {"expected_decoder": "windows_eventchannel", "replay_event_source": "win_json"}


class ReconstructTests(unittest.TestCase):
    def test_syslog_single_line(self):
        ev = {"full_log": "Dec 10 sshd: Failed password", "data": {"srcip": "127.0.0.1"}}
        self.assertEqual(RR.reconstruct(ev, [ev], SYSLOG_SPEC), ["Dec 10 sshd: Failed password"])

    def test_audit_concatenates_same_id_in_order(self):
        a = {"full_log": "type=SYSCALL", "data": {"audit": {"id": "42", "key": "df_cron"}}}
        b = {"full_log": "type=EXECVE", "data": {"audit": {"id": "42"}}}
        other = {"full_log": "type=PATH", "data": {"audit": {"id": "99"}}}
        logs = RR.reconstruct(a, [a, b, other], AUDIT_SPEC)
        self.assertEqual(logs, ["type=SYSCALL", "type=EXECVE"])

    def test_win_json_not_reconstructable(self):
        self.assertEqual(RR.reconstruct({"full_log": "x"}, [], WIN_SPEC), [])


class FidelityTests(unittest.TestCase):
    def _arch(self):
        return {"decoder": {"name": "auditd"}, "data": {"audit": {"key": "df_cron"}}}

    def test_ok(self):
        output = {"decoder": {"name": "auditd"}, "data": {"audit": {"key": "df_cron"}}}
        ok, _ = RR.fidelity_ok(output, self._arch(), AUDIT_SPEC)
        self.assertTrue(ok)

    def test_decoder_mismatch(self):
        output = {"decoder": {"name": "json"}, "data": {"audit": {"key": "df_cron"}}}
        ok, reason = RR.fidelity_ok(output, self._arch(), AUDIT_SPEC)
        self.assertFalse(ok)
        self.assertIn("decoder", reason)

    def test_field_value_differs(self):
        output = {"decoder": {"name": "auditd"}, "data": {"audit": {"key": "df_systemd"}}}
        ok, reason = RR.fidelity_ok(output, self._arch(), AUDIT_SPEC)
        self.assertFalse(ok)
        self.assertIn("df_cron", reason)

    def test_missing_archived_field(self):
        arch = {"decoder": {"name": "auditd"}, "data": {"audit": {}}}
        output = {"decoder": {"name": "auditd"}, "data": {"audit": {"key": "df_cron"}}}
        ok, reason = RR.fidelity_ok(output, arch, AUDIT_SPEC)
        self.assertFalse(ok)
        self.assertIn("missing", reason)


class HmacAndMatchTests(unittest.TestCase):
    def test_hmac_stable_and_keyed(self):
        ev = {"b": 2, "a": 1}
        t1 = RR.hmac_token(ev, "k1")
        t2 = RR.hmac_token({"a": 1, "b": 2}, "k1")  # key order irrelevant
        t3 = RR.hmac_token(ev, "k2")
        self.assertEqual(t1, t2)
        self.assertNotEqual(t1, t3)
        self.assertEqual(len(t1), 64)

    def test_r_value(self):
        self.assertEqual(RR.r_value_from_match({"110130"}, {"110130"}), "rule_matches")
        self.assertEqual(RR.r_value_from_match({"80700"}, {"110130"}), "rule_no_match")


if __name__ == "__main__":
    unittest.main()
