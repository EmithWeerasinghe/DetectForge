"""Unit tests for the campaign scheduler spacing (PLAN §16.2)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "purple" / "scheduler"))

import schedule as S  # noqa: E402

SPECS = {
    "W11": {
        "association": "window_attributes",
        "attributes": {"win.eventdata.targetUserName": "dftest"},
    },
    "W12": {
        "association": "window_attributes",
        "attributes": {"win.eventdata.targetSid": "S-1-5-32-544"},
    },
    "W01": {"association": "marker"},
    "W07": {"association": "marker"},
}


class SchedulerTests(unittest.TestCase):
    def test_same_signature_spaced(self):
        plan = S.plan_schedule(["W11", "W11"], SPECS, spacing_s=600)
        offs = [p["start_offset_s"] for p in plan]
        self.assertGreaterEqual(offs[1] - offs[0], 600)
        self.assertTrue(S.spacing_respected(plan, 600))

    def test_different_signatures_not_forced_apart(self):
        # W11 and W12 have different attribute keys -> no 600s constraint between them.
        plan = S.plan_schedule(["W11", "W12"], SPECS, spacing_s=600)
        self.assertTrue(S.spacing_respected(plan, 600))
        offs = sorted(p["start_offset_s"] for p in plan)
        self.assertLess(offs[1] - offs[0], 600)

    def test_marker_runs_need_no_spacing(self):
        plan = S.plan_schedule(["W01", "W07"], SPECS, spacing_s=600)
        self.assertEqual(len(plan), 2)
        self.assertTrue(all(p["association"] == "marker" for p in plan))
        self.assertTrue(S.spacing_respected(plan, 600))

    def test_unknown_df_id_skipped(self):
        plan = S.plan_schedule(["W11", "ZZ"], SPECS, spacing_s=600)
        self.assertEqual(len(plan), 1)

    def test_invariant_detects_violation(self):
        bad = [
            {"df_id": "W11", "start_offset_s": 0, "signature": "k"},
            {"df_id": "W11", "start_offset_s": 100, "signature": "k"},
        ]
        self.assertFalse(S.spacing_respected(bad, 600))


if __name__ == "__main__":
    unittest.main()
