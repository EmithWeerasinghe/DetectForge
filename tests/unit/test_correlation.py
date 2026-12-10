"""Offline validation of the correlation scenarios and tier map (PLAN.md §13.4)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REAL_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REAL_ROOT / "pipeline"))

from detectforge.replay.correlation import (  # noqa: E402
    build_sequence,
    expand_groups,
    load_scenarios,
    load_tiers,
    render_event,
)

SCEN = ("C1", "C2", "C3", "C4", "C5")
GATES = {"G1", "G2", "G3"}


class ExpandTests(unittest.TestCase):
    def test_sequential(self):
        self.assertEqual(expand_groups([["a", 3]]), ["a", "a", "a"])

    def test_interleave(self):
        self.assertEqual(expand_groups([["a", 2], ["b", 2]], interleave=True), ["a", "b", "a", "b"])

    def test_render_dict_and_str(self):
        self.assertIn('"x": "a"', render_event({"x": "{group}"}, "a"))
        self.assertEqual(render_event("ip={group}", "1.2.3.4"), "ip=1.2.3.4")


class ScenarioConsistencyTests(unittest.TestCase):
    def setUp(self):
        self.rules = load_scenarios()

    def test_both_rules_present(self):
        self.assertEqual(set(self.rules), {"W11", "L05"})

    def test_all_five_scenarios(self):
        for name, cfg in self.rules.items():
            self.assertEqual(set(cfg["scenarios"]), set(SCEN), f"{name} missing a scenario")

    def test_firing_semantics_consistent(self):
        for _name, cfg in self.rules.items():
            thr = cfg["threshold"]
            sc = cfg["scenarios"]
            # C1: a single group reaches the threshold -> fires.
            seq = build_sequence(cfg, sc["C1"], sc)
            self.assertGreaterEqual(len(seq), thr)
            self.assertTrue(sc["C1"]["expect_fire"])
            # C2: below threshold -> no fire.
            self.assertLess(sum(n for _, n in sc["C2"]["groups"]), thr)
            self.assertFalse(sc["C2"]["expect_fire"])
            # C3: no single group reaches the threshold -> no fire.
            self.assertTrue(all(n < thr for _, n in sc["C3"]["groups"]))
            self.assertFalse(sc["C3"]["expect_fire"])
            # C4, C5: never fire.
            self.assertFalse(sc["C4"]["expect_fire"])
            self.assertFalse(sc["C5"]["expect_fire"])

    def test_c5_rerun_resolves(self):
        for cfg in self.rules.values():
            seq = build_sequence(cfg, cfg["scenarios"]["C5"], cfg["scenarios"])
            # C5 reruns C2 (7 events below threshold) in the primary sequence.
            self.assertEqual(len(seq), sum(n for _, n in cfg["scenarios"]["C2"]["groups"]))


class TierMapTests(unittest.TestCase):
    def setUp(self):
        self.tiers = load_tiers()

    def test_rules_and_scenarios_covered(self):
        self.assertEqual({"W11", "L05"}, set(self.tiers))
        for rule, cfg in self.tiers.items():
            for s in SCEN:
                self.assertIn(s, cfg, f"{rule}/{s} missing from tiers.yaml")

    def test_prereq_gates_valid(self):
        for rule, cfg in self.tiers.items():
            for s in SCEN:
                for g in cfg[s]["tier_a_if"]:
                    self.assertIn(g, GATES, f"{rule}/{s} references unknown gate {g}")
                self.assertIn(cfg[s]["else"], ("B", "NA"))
                # resolved is "pending" until the scenario's gates conclude, then a
                # concrete tier (A/B/NA). An ADR-0005 amendment is required to change it.
                self.assertIn(cfg[s]["resolved"], ("pending", "A", "B", "NA"))

    def test_w11_resolved_by_g1(self):
        # G1 concluded 2026-12-10 (ADR-0005): native eventchannel logtest is NOT faithful,
        # so no W11 scenario runs in tier A. C1-C4 -> B (live integration, HT-11); the
        # logtest-only isolation scenario C5 -> NA.
        w11 = self.tiers["W11"]
        for s in ("C1", "C2", "C3", "C4"):
            self.assertEqual(w11[s]["resolved"], "B", f"W11/{s} must resolve to B after G1")
        self.assertEqual(w11["C5"]["resolved"], "NA")

    def test_c4_needs_g3(self):
        for rule, cfg in self.tiers.items():
            self.assertIn("G3", cfg["C4"]["tier_a_if"], f"{rule}/C4 must require G3")

    def test_single_vm_endpoint_mapping(self):
        # Single-VM rule (PLAN §10.2): each correlation rule binds to exactly one
        # endpoint OS, and the two rules use different endpoints (never both at once).
        self.assertEqual(self.tiers["W11"]["endpoint"], "windows")
        self.assertEqual(self.tiers["L05"]["endpoint"], "linux")
        endpoints = {cfg["endpoint"] for cfg in self.tiers.values()}
        self.assertEqual(endpoints, {"windows", "linux"})


if __name__ == "__main__":
    unittest.main()
