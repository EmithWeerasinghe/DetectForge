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


class GateM1LiveListingTests(unittest.TestCase):
    """Golden fixtures: the exact names captured from the live 4.14.11 manager on a
    day-change rotation (docs/evidence/gates/archive-rotation.txt, 2026-12-07)."""

    ARCHIVES = [
        "ossec-archive-06.json.sum",  # orphan sidecar (archive bodies empty: logall off)
        "ossec-archive-06.log.sum",  # orphan sidecar
        "ossec-archive-07.log",  # current day, open
    ]
    ALERTS = [
        "ossec-alerts-06.json.gz",  # compressed primary (prev day)
        "ossec-alerts-06.json.sum",  # sidecar -> pairs with the .gz primary
        "ossec-alerts-06.log.gz",
        "ossec-alerts-06.log.sum",
        "ossec-alerts-07.json",  # current day, open
        "ossec-alerts-07.log",  # current day, open
    ]

    def test_every_live_name_classifies(self):
        for name in self.ARCHIVES + self.ALERTS:
            self.assertIsNotNone(classify(name), f"{name} must be recognised")

    def test_compressed_primary_and_sidecar(self):
        gz = classify("ossec-alerts-06.json.gz")
        self.assertTrue(gz.compressed and not gz.is_sidecar)
        sc = classify("ossec-alerts-06.json.sum")
        self.assertTrue(sc.is_sidecar)
        # The sidecar must be able to pair with the .gz primary (its name drops .gz).
        self.assertIn("ossec-alerts-06.json.gz", sc.primary_candidates)
        self.assertIn("ossec-alerts-06.json", sc.primary_candidates)

    def test_sidecar_pairs_with_compressed_primary(self):
        # Aged prev-day alerts set: the .gz primary and its .sum sidecar go together.
        files = [
            FileRec("ossec-alerts-06.json.gz", age_days=9, is_current_day=False),
            FileRec("ossec-alerts-06.json.sum", age_days=9, is_current_day=False),
        ]
        d = plan_prune(files, 7)
        self.assertTrue(decided(d, "ossec-alerts-06.json.gz").delete)
        self.assertEqual(
            decided(d, "ossec-alerts-06.json.sum").reason,
            "sidecar of deleted primary ossec-alerts-06.json.gz",
        )
        self.assertTrue(decided(d, "ossec-alerts-06.json.sum").delete)

    def test_sidecar_kept_while_compressed_primary_kept(self):
        files = [
            FileRec("ossec-alerts-06.json.gz", age_days=2, is_current_day=False),
            FileRec("ossec-alerts-06.json.sum", age_days=2, is_current_day=False),
        ]
        d = plan_prune(files, 7)
        self.assertFalse(decided(d, "ossec-alerts-06.json.sum").delete)
        self.assertIn("kept", decided(d, "ossec-alerts-06.json.sum").reason)

    def test_orphan_archive_sidecars_kept_when_young(self):
        # Archive day-06 has only .sum files (no primary) — real orphan case.
        files = [
            FileRec("ossec-archive-06.json.sum", age_days=1, is_current_day=False),
            FileRec("ossec-archive-06.log.sum", age_days=1, is_current_day=False),
        ]
        d = plan_prune(files, 7)
        self.assertFalse(decided(d, "ossec-archive-06.json.sum").delete)
        self.assertIn("orphan sidecar", decided(d, "ossec-archive-06.json.sum").reason)

    def test_full_live_set_current_day_untouched(self):
        files = [FileRec(n, age_days=1, is_current_day=False) for n in self.ALERTS]
        # mark the day-07 primaries as current/open
        files = [
            FileRec(
                n,
                age_days=(0 if n.endswith(("07.json", "07.log")) else 1),
                is_current_day=n.endswith(("07.json", "07.log")),
            )
            for n in self.ALERTS
        ]
        d = plan_prune(files, 7)
        for n in ("ossec-alerts-07.json", "ossec-alerts-07.log"):
            self.assertFalse(decided(d, n).delete, f"{n} (current day) must never be pruned")
        # prev-day files are within retention (1 day) -> kept
        for n in ("ossec-alerts-06.json.gz", "ossec-alerts-06.json.sum"):
            self.assertFalse(decided(d, n).delete)


class SidecarHashTests(unittest.TestCase):
    def test_matches(self):
        sha = "a" * 64
        self.assertTrue(sidecar_matches(sha, f"{sha}  ossec-archive-06.json"))
        self.assertFalse(sidecar_matches(sha, f"{'b' * 64}  ossec-archive-06.json"))
        self.assertFalse(sidecar_matches(sha, "no hash here"))


if __name__ == "__main__":
    unittest.main()
