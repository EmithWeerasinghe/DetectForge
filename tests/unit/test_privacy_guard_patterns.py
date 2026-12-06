"""Unit tests for privacy-guard rule logic (PLAN.md §16.2, §17.1), calling the
module functions directly so no Git repo is needed."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

REAL_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REAL_ROOT / "tools"))

import privacy_guard as pg  # noqa: E402

PATTERNS = pg.load_patterns()


def paths(p: str):
    return pg.check_path(p, PATTERNS)


class PathRuleTests(unittest.TestCase):
    def test_raw_dirs_rejected(self):
        for p in (
            "evidence-raw/c/alerts.json",
            "eval-sealed/c/x.json",
            "wazuh-archives/x.json",
            "a/sealed/y.json",
        ):
            self.assertTrue(paths(p), f"should reject {p}")

    def test_archive_json_rejected_outside_fixtures(self):
        self.assertTrue(paths("reports/archives.json"))
        self.assertTrue(paths("alerts.json"))

    def test_archive_json_allowed_in_fixtures(self):
        self.assertEqual(paths("tests/fixtures/W01/archives.json"), [])
        self.assertEqual(paths("tests/fixtures/L05/alerts.json"), [])

    def test_ossec_rejected_everywhere(self):
        for p in (
            "x/ossec-archive-06.json",
            "tests/fixtures/ossec-alerts-06.log",
            "ossec-archive-06-001.json.gz",
            "deep/dir/ossec-alerts-06.json.sum",
        ):
            self.assertTrue(paths(p), f"ossec name must be rejected: {p}")

    def test_binary_capture_rejected(self):
        for p in ("x.evtx", "cap/y.pcap", "z.pcapng"):
            self.assertTrue(paths(p))

    def test_ordinary_source_allowed(self):
        for p in (
            "pipeline/detectforge/compile/__init__.py",
            "rules/sigma/windows/w01.yml",
            "tests/fixtures/W01/positive/evt.json",
            "README.md",
        ):
            self.assertEqual(paths(p), [], f"should allow {p}")


class ContentScopeTests(unittest.TestCase):
    def test_scanned_targets(self):
        self.assertTrue(pg.is_content_scanned("reports/results.json"))
        self.assertTrue(pg.is_content_scanned("eval/results/c.json"))

    def test_exempt_targets(self):
        for p in (
            "docs/x.json",
            "tools/privacy_guard_patterns.txt",
            "tests/fixtures/a.json",
            "eval/corpus/synthetic/s.json",
            "PLAN.md",
            "pipeline/x.py",
        ):
            self.assertFalse(pg.is_content_scanned(p), f"should be content-exempt: {p}")

    def test_golden_exemption_narrowed(self):
        # Only the one golden rule XML is exempt...
        self.assertFalse(pg.is_content_scanned("tests/golden/detectforge_rules.xml"))
        # ...any OTHER file dropped under tests/golden/ is still content-scanned.
        for p in (
            "tests/golden/leaked-alerts.json",
            "tests/golden/other.xml",
            "tests/golden/sub/dir.json",
        ):
            self.assertTrue(pg.is_content_scanned(p), f"should be scanned now: {p}")


class ContentRuleTests(unittest.TestCase):
    def test_raw_event_keys(self):
        self.assertTrue(pg.check_content("reports/r.json", '{"full_log": "x"}'))
        self.assertTrue(pg.check_content("reports/r.json", '{"data.srcip": "x"}'))

    def test_non_allowlisted_ip(self):
        self.assertTrue(pg.check_content("reports/r.json", '{"ip": "8.8.8.8"}'))

    def test_allowlisted_ips(self):
        for ip in ("127.0.0.1", "::1", "0.0.0.0", "192.0.2.5", "198.51.100.9", "203.0.113.1"):
            self.assertEqual(
                pg.check_content("reports/r.json", f'{{"ip": "{ip}"}}'),
                [],
                f"{ip} should be allowed",
            )

    def test_labels_rules(self):
        long_line = "x" * 201
        self.assertTrue(pg.check_labels("eval/labels.csv", long_line))
        self.assertTrue(pg.check_labels("eval/labels.csv", "id,full_log,note"))
        self.assertEqual(pg.check_labels("eval/labels.csv", "tok123,W01,ran cron job"), [])


if __name__ == "__main__":
    unittest.main()
