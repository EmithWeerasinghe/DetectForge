"""LogtestSession + leak-check tests against a mock API (PLAN.md §13.3)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REAL_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REAL_ROOT / "pipeline"))

from detectforge.replay.session import (  # noqa: E402
    LeakTracker,
    LogtestSession,
    SessionLeak,
    TokenMismatch,
)


class MockTransport:
    """Scriptable logtest API. logtest() assigns a token on first call and echoes it
    after; delete_session() returns whatever was queued for that token."""

    def __init__(self, token="tokA", rule_id=110000, mismatch_on=None):
        self.token = token
        self.rule_id = rule_id
        self.calls = 0
        self.deleted: list[str] = []
        self.mismatch_on = mismatch_on  # call index at which to return a different token
        # Faithful 4.14.11 success shape: codemsg 0 + an INFO message naming the token.
        self.delete_result = (
            200,
            {
                "error": 0,
                "data": {
                    "codemsg": 0,
                    "messages": [f"INFO: (7206): The session '{token}' was closed successfully"],
                },
            },
        )

    def logtest(self, log, log_format, location, token):
        self.calls += 1
        tok = self.token
        if self.mismatch_on is not None and self.calls == self.mismatch_on:
            tok = self.token + "-DIFFERENT"
        output = {"rule": {"id": str(self.rule_id), "level": 8}, "decoder": {"name": "d"}}
        return {"data": {"token": tok, "output": output}}

    def delete_session(self, token):
        self.deleted.append(token)
        return self.delete_result


class SessionTests(unittest.TestCase):
    def test_token_reuse_and_confirmed_close(self):
        tr = LeakTracker()
        t = MockTransport(token="tokA")
        with LogtestSession(t, tr) as s:
            r1 = s.send("e1", "syslog", "/var/log/auth.log")
            r2 = s.send("e2", "syslog", "/var/log/auth.log")
            self.assertEqual(r1.rule_id, 110000)
            self.assertEqual(s.token, "tokA")
            self.assertTrue(r2.matched)
        self.assertEqual(t.deleted, ["tokA"])
        self.assertEqual(s.cleanup_status, "confirmed_closed")
        tr.assert_no_leaks()

    def test_token_mismatch_fails_scenario(self):
        tr = LeakTracker()
        t = MockTransport(token="tokA", mismatch_on=2)
        with self.assertRaises(TokenMismatch):
            with LogtestSession(t, tr) as s:
                s.send("e1", "syslog", "/x")
                s.send("e2", "syslog", "/x")  # returns a different token -> raise
        # Cleanup still runs in __exit__ for the stored token.
        self.assertEqual(t.deleted, ["tokA"])

    def test_delete_on_assertion_error(self):
        tr = LeakTracker()
        t = MockTransport(token="tokB")
        with self.assertRaises(AssertionError):
            with LogtestSession(t, tr) as s:
                s.send("e1", "syslog", "/x")
                raise AssertionError("scenario assertion failed")
        self.assertEqual(t.deleted, ["tokB"])

    def test_unconfirmed_delete_is_leak(self):
        tr = LeakTracker()
        t = MockTransport(token="tokC")
        # codemsg 0 but no success message naming the token -> not confirmed.
        t.delete_result = (200, {"error": 0, "data": {"codemsg": 0, "messages": []}})
        with LogtestSession(t, tr) as s:
            s.send("e1", "syslog", "/x")
        self.assertEqual(s.cleanup_status, "cleanup_unverified")
        with self.assertRaises(SessionLeak):
            tr.assert_no_leaks()

    def test_not_found_delete_is_leak(self):
        tr = LeakTracker()
        t = MockTransport(token="tokD")
        # Real 4.14.11 already-deleted body: codemsg -1 + the token named in an ERROR message.
        t.delete_result = (
            200,
            {
                "error": 0,
                "data": {
                    "codemsg": -1,
                    "messages": ["ERROR: (7004): No session found for token 'tokD'"],
                },
            },
        )
        with LogtestSession(t, tr) as s:
            s.send("e1", "syslog", "/x")
        self.assertEqual(s.cleanup_status, "cleanup_unverified")
        self.assertEqual(tr.unverified, ["tokD"])

    def test_delete_exception_is_unverified(self):
        tr = LeakTracker()

        class Boom(MockTransport):
            def delete_session(self, token):
                raise RuntimeError("transport down")

        t = Boom(token="tokE")
        with LogtestSession(t, tr) as s:
            s.send("e1", "syslog", "/x")
        self.assertEqual(s.cleanup_status, "cleanup_unverified")

    def test_leak_summary(self):
        tr = LeakTracker()
        for tok in ("t1", "t2"):
            t = MockTransport(token=tok)
            with LogtestSession(t, tr):
                pass  # opens no session (no send) -> token stays None, nothing recorded
        # No events sent, so no tokens were opened.
        self.assertEqual(tr.summary()["total"], 0)


if __name__ == "__main__":
    unittest.main()
