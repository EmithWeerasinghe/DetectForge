"""Offline fixture validation (PLAN.md §13.2).

Does not replay (that is CI / HT-gated). Checks that every rule has a fixture with
at least one positive and one negative, provenance is declared, each positive's
expected rule id is a real compiled id for that rule, and negatives expect no match.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REAL_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REAL_ROOT / "pipeline"))

from detectforge.compile.compiler import SIGMA_DIR, compile_rule  # noqa: E402
from detectforge.replay.fixtures import (  # noqa: E402
    FIXTURE_DIR,
    fixture_files,
    load_all,
    provenance_of,
)


def _emitted_ids_by_df() -> dict[str, set[int]]:
    """Map df_id -> the set of Wazuh rule ids the compiler emits for it."""
    out: dict[str, set[int]] = {}
    for path in sorted(SIGMA_DIR.rglob("*.yml")):
        cr = compile_rule(path)
        ids = {cr.base_id + i for i in range(len(cr.terms))}
        if cr.correlation:
            ids.add(cr.base_id + 1)
        out[cr.df_id] = ids
    return out


class FixtureCoverageTests(unittest.TestCase):
    def setUp(self):
        self.ids = _emitted_ids_by_df()
        self.cases = load_all()

    def test_one_fixture_file_per_rule(self):
        df_ids = {p.stem for p in fixture_files()}
        self.assertEqual(df_ids, set(self.ids), "fixture files must map 1:1 to rules")

    def test_each_rule_has_pos_and_neg(self):
        for df_id in self.ids:
            pos = [c for c in self.cases if c.df_id == df_id and c.kind == "positive"]
            neg = [c for c in self.cases if c.df_id == df_id and c.kind == "negative"]
            self.assertGreaterEqual(len(pos), 1, f"{df_id}: needs >=1 positive")
            self.assertGreaterEqual(len(neg), 1, f"{df_id}: needs >=1 negative")

    def test_provenance_declared(self):
        for path in fixture_files():
            self.assertTrue(provenance_of(path), f"{path.name}: provenance is required")

    def test_positive_ids_are_real_and_negatives_null(self):
        for c in self.cases:
            if c.kind == "positive":
                self.assertIn(
                    c.expect_rule_id,
                    self.ids[c.df_id],
                    f"{c.df_id} positive expects {c.expect_rule_id}, not an emitted id",
                )
            else:
                self.assertIsNone(c.expect_rule_id, f"{c.df_id} negative must expect no match")

    def test_wire_event_serialisable(self):
        for c in self.cases:
            wire = c.wire_event()
            self.assertIsInstance(wire, str)
            self.assertTrue(wire.strip(), f"{c.df_id}/{c.kind}: empty event")
            self.assertTrue(c.log_format and c.location)

    def test_no_stray_fixture_files(self):
        # Only the per-rule YAMLs and the correlation dir live under fixtures/.
        stray = [p.name for p in FIXTURE_DIR.glob("*.yml") if p.stem not in self.ids]
        self.assertEqual(stray, [], f"unexpected fixture files: {stray}")


if __name__ == "__main__":
    unittest.main()
