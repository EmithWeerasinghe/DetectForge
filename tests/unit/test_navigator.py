"""Unit tests for the ATT&CK Navigator layer generator (PLAN §15)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "metrics"))

import navigator as NAV  # noqa: E402

COVERAGE = {
    "technique_execution": {
        "detected_identifiers": ["T1059.001"],
        "executed_not_detected": ["T1053.005"],
    },
    "rule_path": {
        "rule_path_validated": ["W01", "W03"],
        "rule_path_ambiguous": ["W07"],
    },
}
SCORED = {"W01": "T1059.001", "W03": "T1059.001", "W07": "T1053.005"}


class NavigatorTests(unittest.TestCase):
    def setUp(self):
        self.layers = NAV.build_layers(COVERAGE, SCORED, "16.1")

    def test_two_layers_pinned_version(self):
        self.assertIn("technique_execution", self.layers)
        self.assertIn("rule_path", self.layers)
        self.assertEqual(self.layers["technique_execution"]["versions"]["attack"], "16.1")

    def test_technique_layer_colours_by_outcome(self):
        techs = {t["techniqueID"]: t for t in self.layers["technique_execution"]["techniques"]}
        self.assertEqual(techs["T1059.001"]["color"], NAV.COLOURS["detected"])
        self.assertEqual(techs["T1059.001"]["score"], 100)
        self.assertEqual(techs["T1053.005"]["color"], NAV.COLOURS["executed-not-detected"])
        self.assertEqual(techs["T1053.005"]["score"], 0)

    def test_rule_path_layer_fraction(self):
        techs = {t["techniqueID"]: t for t in self.layers["rule_path"]["techniques"]}
        # T1059.001 has W01+W03 both validated -> 100
        self.assertEqual(techs["T1059.001"]["score"], 100)
        # T1053.005 has only W07 (ambiguous) -> 0, amber
        self.assertEqual(techs["T1053.005"]["score"], 0)
        self.assertEqual(techs["T1053.005"]["color"], NAV.COLOURS["ambiguous"])


if __name__ == "__main__":
    unittest.main()
