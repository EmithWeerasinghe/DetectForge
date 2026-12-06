"""Tests for resource_profile parsing/percentile helpers (PLAN.md §10.1)."""

from __future__ import annotations

import importlib.util
import sys
import unittest
from pathlib import Path

REAL_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REAL_ROOT / "pipeline"))

# Load metrics/resource_profile.py by path (metrics/ is not a package).
_spec = importlib.util.spec_from_file_location(
    "resource_profile", REAL_ROOT / "metrics" / "resource_profile.py"
)
rp = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(rp)


class MemTokenTests(unittest.TestCase):
    def test_units(self):
        self.assertAlmostEqual(rp.parse_mem_token("512MiB"), 512.0, places=1)
        self.assertAlmostEqual(rp.parse_mem_token("1.5GiB"), 1536.0, places=1)
        self.assertAlmostEqual(rp.parse_mem_token("256MB"), 256.0, places=1)
        self.assertAlmostEqual(rp.parse_mem_token("0B"), 0.0, places=3)


class DockerStatsTests(unittest.TestCase):
    def test_parse(self):
        text = (
            "detectforge-wazuh.manager-1\t512MiB / 1.5GiB\n"
            "detectforge-wazuh.indexer-1\t1.2GiB / 2GiB\n"
            "junk-without-tab\n"
        )
        out = rp.parse_docker_stats(text)
        self.assertAlmostEqual(out["detectforge-wazuh.manager-1"], 512.0, places=1)
        self.assertAlmostEqual(out["detectforge-wazuh.indexer-1"], 1228.8, places=0)
        self.assertNotIn("junk-without-tab", out)


class PercentileTests(unittest.TestCase):
    def test_basic(self):
        self.assertEqual(rp.percentile([], 95), 0.0)
        self.assertEqual(rp.percentile([5], 95), 5)
        self.assertEqual(rp.percentile([0, 10], 50), 5.0)
        self.assertAlmostEqual(rp.percentile(list(range(0, 101)), 95), 95.0, places=1)


if __name__ == "__main__":
    unittest.main()
