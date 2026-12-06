"""Tests for the rotation matcher and prune selection (PLAN.md §16.5, rev 3.4a)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REAL_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REAL_ROOT / "pipeline"))

from detectforge.evidence.archives import (  # noqa: E402
    FileRec,
    plan_prune,
    sidecar_matches,
)
from detectforge.evidence.rotation import classify  # noqa: E402


def decided(decisions, name):
    return next(d for d in decisions if d.name == name)


class RotationMatcherTests(unittest.TestCase):
    def test_primary_variants(self):
        c = classify("ossec-archive-06.json")
        self.assertIsNotNone(c)
        self.assertEqual(
            (c.kind, c.day, c.part, c.ext, c.compressed, c.is_sidecar),
            ("archive", 6, None, "json", False, False),
        )
        self.assertTrue(classify("ossec-archive-06.json.gz").compressed)
        self.assertEqual(classify("ossec-archive-06-001.json").part, 1)
        self.assertEqual(classify("ossec-alerts-06.log").kind, "alerts")
        self.assertTrue(classify("ossec-alerts-06-002.log.gz").compressed)

    def test_sidecar(self):
        c = classify("ossec-archive-06.json.sum")
        self.assertTrue(c.is_sidecar)
        self.assertEqual(c.primary_name, "ossec-archive-06.json")

    def test_near_misses_unknown(self):
        for name in (
            "ossec-archive-6.json",
            "ossec-archive-06-1.json",
            "ossec-archive-06.json.bak",
            "ossec-archive-06.txt",
            "random.json",
            "ossec-archive-.json",
        ):
            self.assertIsNone(classify(name), f"{name} must be unknown (kept)")


class PrunePrimaryTests(unittest.TestCase):
    def test_old_primary_deleted(self):
        d = plan_prune([FileRec("ossec-archive-01.json", age_days=9, is_current_day=False)], 7)
        self.assertTrue(decided(d, "ossec-archive-01.json").delete)

    def test_young_primary_kept(self):
        d = plan_prune([FileRec("ossec-archive-01.json", age_days=3, is_current_day=False)], 7)
        self.assertFalse(decided(d, "ossec-archive-01.json").delete)

    def test_current_day_kept(self):
        d = plan_prune([FileRec("ossec-archive-06.json", age_days=0, is_current_day=True)], 7)
        self.assertFalse(decided(d, "ossec-archive-06.json").delete)

    def test_offloaded_verified_deleted_even_if_young(self):
        d = plan_prune(
            [
                FileRec(
                    "ossec-archive-05.json",
                    age_days=1,
                    is_current_day=False,
                    offloaded_verified=True,
                    offload_hash_ok=True,
                )
            ],
            7,
        )
        self.assertTrue(decided(d, "ossec-archive-05.json").delete)

    def test_offloaded_hash_mismatch_kept(self):
        d = plan_prune(
            [
                FileRec(
                    "ossec-archive-05.json",
                    age_days=1,
                    is_current_day=False,
                    offloaded_verified=True,
                    offload_hash_ok=False,
                )
            ],
            7,
        )
        self.assertFalse(decided(d, "ossec-archive-05.json").delete)

    def test_unknown_name_kept(self):
        d = plan_prune([FileRec("notes.txt", age_days=99, is_current_day=False)], 7)
        self.assertFalse(decided(d, "notes.txt").delete)


class PruneSidecarTests(unittest.TestCase):
    def test_sidecar_deleted_only_with_primary(self):
        files = [
            FileRec("ossec-archive-01.json", age_days=9, is_current_day=False),
            FileRec("ossec-archive-01.json.sum", age_days=9, is_current_day=False),
        ]
        d = plan_prune(files, 7)
        self.assertTrue(decided(d, "ossec-archive-01.json").delete)
        self.assertTrue(decided(d, "ossec-archive-01.json.sum").delete)

    def test_sidecar_kept_when_primary_kept(self):
        files = [
            FileRec("ossec-archive-01.json", age_days=3, is_current_day=False),
            FileRec("ossec-archive-01.json.sum", age_days=3, is_current_day=False),
        ]
        d = plan_prune(files, 7)
        self.assertFalse(decided(d, "ossec-archive-01.json.sum").delete)

    def test_orphan_sidecar_ages_out(self):
        old = plan_prune(
            [FileRec("ossec-archive-01.json.sum", age_days=9, is_current_day=False)], 7
        )
        self.assertTrue(decided(old, "ossec-archive-01.json.sum").delete)
        young = plan_prune(
            [FileRec("ossec-archive-01.json.sum", age_days=2, is_current_day=False)], 7
        )
        self.assertFalse(decided(young, "ossec-archive-01.json.sum").delete)


class SidecarHashTests(unittest.TestCase):
    def test_matches(self):
        sha = "a" * 64
        self.assertTrue(sidecar_matches(sha, f"{sha}  ossec-archive-06.json"))
        self.assertFalse(sidecar_matches(sha, f"{'b' * 64}  ossec-archive-06.json"))
        self.assertFalse(sidecar_matches(sha, "no hash here"))


if __name__ == "__main__":
    unittest.main()
