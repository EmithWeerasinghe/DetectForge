"""Unit tests for Phase 4 coverage/MTTD/precision (PLAN §16.3-16.4)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "metrics"))

import coverage as COV  # noqa: E402

SCORED = {"W01": "T1059.001", "W03": "T1059.001", "W07": "T1053.005", "W04": "T1003.001"}


def chain(
    df_id, E="success", D="alerted", achieved=True, sc="threat_simulation", lat=None, excl=False
):
    return {
        "df_id": df_id,
        "E": E,
        "D": D,
        "technique_objective_achieved": achieved,
        "scenario_class": sc,
        "latency_s": lat,
        "latency_excluded": excl,
    }


class TechniqueCoverageTests(unittest.TestCase):
    def test_counts_distinct_identifiers(self):
        chains = [chain("W01"), chain("W03"), chain("W07", D="not_alerted")]
        r = COV.technique_execution_coverage(chains, SCORED)
        self.assertEqual(r["denominator"], 2)  # T1059.001, T1053.005
        self.assertEqual(r["numerator"], 1)  # only T1059.001 detected
        self.assertIn("T1053.005", r["executed_not_detected"])

    def test_safe_variant_excluded(self):
        # W04 is a safe variant: objective not achieved -> never in denominator.
        chains = [chain("W04", achieved=False, sc="benign_safe_variant")]
        r = COV.technique_execution_coverage(chains, SCORED)
        self.assertEqual(r["denominator"], 0)

    def test_failed_execution_excluded(self):
        chains = [chain("W01", E="failed")]
        r = COV.technique_execution_coverage(chains, SCORED)
        self.assertEqual(r["denominator"], 0)


class RulePathCoverageTests(unittest.TestCase):
    def test_any_class_counts(self):
        chains = [chain("W04", achieved=False, sc="benign_safe_variant"), chain("W01")]
        r = COV.rule_path_coverage(chains)
        self.assertEqual(r["denominator"], 2)
        self.assertEqual(r["numerator"], 2)

    def test_ambiguous_not_in_numerator(self):
        chains = [chain("W01", D="ambiguous")]
        r = COV.rule_path_coverage(chains)
        self.assertEqual(r["numerator"], 0)
        self.assertIn("W01", r["rule_path_ambiguous"])

    def test_not_executed_excluded_from_denominator(self):
        chains = [chain("W01", E="blocked")]
        r = COV.rule_path_coverage(chains)
        self.assertEqual(r["denominator"], 0)


class MttdTests(unittest.TestCase):
    def test_headline_uses_only_objective_achieved(self):
        chains = [
            chain("W01", lat=2.0, achieved=True, sc="threat_simulation"),
            chain("W04", lat=9.0, achieved=False, sc="benign_safe_variant"),
        ]
        r = COV.mttd(chains)
        self.assertEqual(r["technique_simulation_mttd"]["n"], 1)
        self.assertEqual(r["technique_simulation_mttd"]["median"], 2.0)
        self.assertEqual(r["rule_path_latency_benign_safe_variant"]["n"], 1)

    def test_buckets_separated(self):
        chains = [
            chain("L03", lat=1.0, achieved=False, sc="benign_admin_activity"),
            chain("W03", lat=3.0, achieved=False, sc="threat_simulation"),  # declared T, unverified
        ]
        r = COV.mttd(chains)
        self.assertEqual(r["rule_path_latency_benign_admin_activity"]["n"], 1)
        self.assertEqual(r["rule_path_latency_objective_unverified"]["n"], 1)
        self.assertEqual(r["technique_simulation_mttd"]["n"], 0)

    def test_percentile(self):
        self.assertEqual(COV._percentile([1.0, 2.0, 3.0, 4.0], 90), 3.7)


class PrecisionTests(unittest.TestCase):
    def test_partition_and_bounds(self):
        rows = [
            {"behaviour": "matches_definition", "relevance": "adversary_simulated"},  # TP
            {"behaviour": "matches_definition", "relevance": "validation_variant"},  # benign_tp
            {"behaviour": "matches_definition", "relevance": "undetermined"},  # U
            {"behaviour": "does_not_match", "relevance": "benign"},  # FP
        ]
        r = COV.precision(rows)
        c = r["counts"]
        self.assertEqual((c["TP"], c["benign_tp"], c["U"], c["FP"]), (1, 1, 1, 1))
        self.assertEqual(r["behavioural_precision"], 0.75)  # (1+1+1)/4
        self.assertEqual(r["actionability_precision_lower"], 0.25)  # 1/4
        self.assertEqual(r["actionability_precision_upper"], 0.5)  # (1+1)/4

    def test_unreviewed_excluded(self):
        rows = [
            {"behaviour": "matches_definition", "relevance": ""},  # unreviewed
            {"behaviour": "matches_definition", "relevance": "adversary_simulated"},  # TP
        ]
        r = COV.precision(rows)
        self.assertEqual(r["counts"]["unreviewed"], 1)
        self.assertEqual(r["counts"]["reviewed_total"], 1)
        self.assertTrue(r["partial"])
        self.assertEqual(r["review_completeness"], 0.5)

    def test_fp_adversary_coincident(self):
        rows = [{"behaviour": "does_not_match", "relevance": "adversary_simulated"}]
        r = COV.precision(rows)
        self.assertEqual(r["counts"]["fp_adversary_coincident"], 1)
        self.assertEqual(r["counts"]["FP"], 1)


class ScoredMapTests(unittest.TestCase):
    def test_loads_real_rule_metadata(self):
        m = COV.load_scored_map()
        self.assertEqual(m.get("W01"), "T1059.001")
        self.assertEqual(m.get("L08"), "T1059.004")


if __name__ == "__main__":
    unittest.main()
