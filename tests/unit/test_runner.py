"""Replay-runner tests with a scripted mock transport (PLAN.md §13.2)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REAL_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REAL_ROOT / "pipeline"))

from detectforge.replay.fixtures import load_all  # noqa: E402
from detectforge.replay.runner import run_fixtures, summarise  # noqa: E402
from detectforge.replay.session import LeakTracker  # noqa: E402


class Scripted:
    """Returns a scripted matched rule id per send (one send per fixture case)."""

    def __init__(self, observed_ids):
        self.observed = observed_ids
        self.i = -1
        self.deleted = []

    def logtest(self, log, log_format, location, token):
        self.i += 1
        rid = self.observed[self.i]
        output = {"decoder": {"name": "d"}}
        if rid is not None:
            output["rule"] = {"id": str(rid), "level": 5}
        return {"data": {"token": f"t{self.i}", "output": output}}

    def delete_session(self, token):
        self.deleted.append(token)
        return (200, {"error": 0, "data": {"affected_items": [token]}})


class RunnerTests(unittest.TestCase):
    def setUp(self):
        self.cases = load_all()
        # An oracle: positives return their expected id, negatives match nothing.
        self.oracle = [c.expect_rule_id if c.kind == "positive" else None for c in self.cases]

    def test_all_pass_and_no_leaks(self):
        tr = LeakTracker()
        results = run_fixtures(Scripted(self.oracle), self.cases, tr)
        summary = summarise(results, tr)
        self.assertEqual(summary["fixtures"]["failed"], [])
        self.assertEqual(summary["fixtures"]["passed"], len(self.cases))
        tr.assert_no_leaks()

    def test_wrong_positive_id_fails(self):
        obs = list(self.oracle)
        idx = next(i for i, c in enumerate(self.cases) if c.kind == "positive")
        obs[idx] = 999999  # not the expected id
        tr = LeakTracker()
        results = run_fixtures(Scripted(obs), self.cases, tr)
        self.assertFalse(results[idx].passed)

    def test_negative_firing_df_rule_fails(self):
        obs = list(self.oracle)
        idx = next(i for i, c in enumerate(self.cases) if c.kind == "negative")
        obs[idx] = 110000  # a DetectForge rule firing on a negative is a failure
        tr = LeakTracker()
        results = run_fixtures(Scripted(obs), self.cases, tr)
        self.assertFalse(results[idx].passed)

    def test_negative_builtin_rule_is_ok(self):
        obs = list(self.oracle)
        idx = next(i for i, c in enumerate(self.cases) if c.kind == "negative")
        obs[idx] = 5402  # a built-in Wazuh rule, outside the DetectForge block
        tr = LeakTracker()
        results = run_fixtures(Scripted(obs), self.cases, tr)
        self.assertTrue(results[idx].passed)

    def test_sessions_all_confirmed_closed(self):
        tr = LeakTracker()
        run_fixtures(Scripted(self.oracle), self.cases, tr)
        s = tr.summary()
        self.assertEqual(s["cleanup_unverified"], 0)
        self.assertEqual(s["total"], len(self.cases))


if __name__ == "__main__":
    unittest.main()
