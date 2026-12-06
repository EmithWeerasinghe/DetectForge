"""Hostile-telemetry robustness tests (PLAN.md §17).

Runnable under pytest and plain unittest. Asserts the compiler stays well-formed
and escaped on attacker-controlled values, the sanitiser strips control/ANSI, and
nothing is executed (the compiler only parses and emits).
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REAL_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REAL_ROOT / "pipeline"))

from detectforge.report.hostile import HOSTILE_VALUES, run_suite  # noqa: E402
from detectforge.report.sanitize import sanitize_field, strip_control_chars  # noqa: E402


class HostileSuiteTests(unittest.TestCase):
    def test_suite_passes(self):
        result = run_suite()
        self.assertTrue(result["passed"], result)
        # Every hostile value is exercised.
        self.assertEqual(len(result["cases"]), len(HOSTILE_VALUES))
        for case in result["cases"]:
            self.assertTrue(case["compiler_robust"], case)
            self.assertTrue(case["ansi_or_control_removed"], case)
            # When output was emitted it must be well-formed and fully escaped.
            if case["compiler_outcome"] == "emitted":
                self.assertTrue(case["well_formed"])
                self.assertTrue(case["no_unescaped_metacharacter"])


class SanitizerTests(unittest.TestCase):
    def test_strips_ansi_and_nulls(self):
        s = strip_control_chars("a\x1b[31mred\x1b[0m\x00\x07b​c")
        self.assertNotIn("\x1b", s)
        self.assertNotIn("\x00", s)
        self.assertNotIn("​", s)
        self.assertIn("red", s)

    def test_keeps_normal_whitespace(self):
        self.assertEqual(strip_control_chars("a\tb c"), "a\tb c")

    def test_sanitize_field_collapses_and_bounds(self):
        out = sanitize_field("x" * 5000)
        self.assertTrue(out.endswith("…[truncated]"))
        self.assertLessEqual(len(out), 2000 + len("…[truncated]"))

    def test_sanitize_field_flattens_newlines(self):
        self.assertEqual(sanitize_field("a\nb\tc"), "a b c")


if __name__ == "__main__":
    unittest.main()
