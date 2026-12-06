"""Baseline diff / regression gate tests (PLAN.md §13.5), incl. the broken-rule demo."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REAL_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REAL_ROOT / "pipeline"))

from detectforge.report.regression import (  # noqa: E402
    diff,
    gate_failed,
    load_results,
    render_markdown,
)

BASELINE_FILE = REAL_ROOT / "reports" / "baseline" / "detection-results.json"


def R(status, tier="A"):
    return {"status": status, "tier": tier}


class DiffTests(unittest.TestCase):
    def test_clean_run_passes(self):
        base = {"W01/positive/0": R("pass"), "W01/negative/0": R("pass")}
        cur = dict(base)
        d = diff(base, cur)
        self.assertFalse(gate_failed(d))

    def test_regression_detected(self):
        base = {"W01/positive/0": R("pass")}
        cur = {"W01/positive/0": R("fail")}
        d = diff(base, cur)
        self.assertEqual(d["regressions"], ["W01/positive/0"])
        self.assertTrue(gate_failed(d))

    def test_new_failure_detected(self):
        base = {}
        cur = {"L04/positive/0": R("fail")}
        d = diff(base, cur)
        self.assertEqual(d["new_failures"], ["L04/positive/0"])
        self.assertTrue(gate_failed(d))

    def test_fix_is_not_a_gate_failure(self):
        base = {"W01/positive/0": R("fail")}
        cur = {"W01/positive/0": R("pass")}
        d = diff(base, cur)
        self.assertEqual(d["fixed"], ["W01/positive/0"])
        self.assertFalse(gate_failed(d))

    def test_broken_rule_demo(self):
        # demo/broken-rule: W01's regex is altered so its positive no longer fires.
        # Against a green baseline the regression gate must fail at exactly W01, then
        # pass again once reverted.
        baseline = {"W01/positive/0": R("pass"), "W02/positive/0": R("pass")}
        broken = {"W01/positive/0": R("fail"), "W02/positive/0": R("pass")}
        d = diff(baseline, broken)
        self.assertTrue(gate_failed(d))
        self.assertEqual(d["regressions"], ["W01/positive/0"])
        reverted = dict(baseline)
        self.assertFalse(gate_failed(diff(baseline, reverted)))

    def test_markdown_has_tier_column(self):
        cur = {"W11/C1": R("pass", tier="A"), "W11/C4": R("pass", tier="B")}
        md = render_markdown(cur, diff({}, cur))
        self.assertIn("| Scenario | Status | Tier |", md)
        self.assertIn("W11/C4", md)
        self.assertIn("| B |", md)


class BaselineFileTests(unittest.TestCase):
    def test_baseline_present_and_pending(self):
        results = load_results(BASELINE_FILE)
        self.assertEqual(results, {})  # empty until the first green replay (HT-gated)


if __name__ == "__main__":
    unittest.main()
