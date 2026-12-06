"""Tests for the held-out evaluation guards (PLAN.md §17, §17.1, rev 3.4a Part 1).

Covers the two hardening guarantees:
  1. verify_frozen_ruleset fails closed on a missing tag or a hash mismatch.
  2. draft_labels builds rows from the sealed EXECUTION manifest only and refuses any
     manifest that smuggles in raw telemetry (alerts/archives/raw-event keys).
"""

from __future__ import annotations

import hashlib
import importlib.util
import sys
import unittest
from pathlib import Path

REAL_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REAL_ROOT / "pipeline"))

# metrics/ is not an importable package; load eval.py by path.
_spec = importlib.util.spec_from_file_location("df_eval", REAL_ROOT / "metrics" / "eval.py")
ev = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(ev)


def _write(tmp: Path, text: str) -> Path:
    p = tmp / "ruleset.xml"
    p.write_text(text, encoding="utf-8")
    return p


class FrozenRulesetTests(unittest.TestCase):
    def setUp(self):
        import tempfile

        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.xml = _write(self.tmp, "<group>rules</group>\n")
        self.sha = hashlib.sha256(self.xml.read_bytes()).hexdigest()

    def tearDown(self):
        self._tmp.cleanup()

    def prereg(self, **over):
        base = {"ruleset_tag": "rules-v1.0", "ruleset_sha256": self.sha}
        base.update(over)
        return base

    def test_ok(self):
        ok, reason = ev.verify_frozen_ruleset(self.prereg(), self.xml, tag_commit="a" * 40)
        self.assertTrue(ok, reason)

    def test_missing_tag_fails(self):
        ok, _ = ev.verify_frozen_ruleset(self.prereg(), self.xml, tag_commit=None)
        self.assertFalse(ok)

    def test_hash_mismatch_fails(self):
        ok, reason = ev.verify_frozen_ruleset(
            self.prereg(ruleset_sha256="b" * 64), self.xml, tag_commit="a" * 40
        )
        self.assertFalse(ok)
        self.assertIn("drift", reason)

    def test_wrong_tag_name_fails(self):
        ok, _ = ev.verify_frozen_ruleset(
            self.prereg(ruleset_tag="v0.9"), self.xml, tag_commit="a" * 40
        )
        self.assertFalse(ok)


class DraftLabelsTests(unittest.TestCase):
    def test_from_execution_manifest_only(self):
        manifest = {
            "campaign_id": "eval-1",
            "events": [
                {
                    "event_id": "HMAC_a",
                    "df_id": "W01",
                    "kind": "positive",
                    "expected_rule_ids": [110000],
                },
                {"event_id": "HMAC_b", "df_id": "W01", "kind": "negative", "expected_rule_ids": []},
            ],
        }
        rows = ev.draft_labels(manifest)
        self.assertEqual(rows[0]["event_id"], "HMAC_a")
        self.assertEqual(rows[0]["expected_rule_ids"], "110000")
        self.assertEqual(rows[0]["method"], "construction")
        self.assertEqual(rows[1]["expected_rule_ids"], "none")

    def test_rejects_raw_section(self):
        for bad in (
            {"events": [], "alerts": [{"rule": 1}]},
            {"events": [{"event_id": "x", "archives": "..."}]},
            {"events": [{"event_id": "x", "full_log": "sudo ..."}]},
        ):
            with self.assertRaises(ValueError):
                ev.draft_labels(bad)

    def test_requires_event_id(self):
        with self.assertRaises(ValueError):
            ev.draft_labels({"events": [{"df_id": "W01", "kind": "positive"}]})


if __name__ == "__main__":
    unittest.main()
