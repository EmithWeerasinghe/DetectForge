"""privacy-guard enforcement of real Wazuh log filenames (PLAN.md §17.1).

Proves `ossec-archive-*` / `ossec-alerts-*` cannot enter Git — ignored, blocked when
force-staged (by the guard and by an installed pre-commit hook), and caught by the CI
whole-tree scan even if a commit used --no-verify. Each test runs in a THROWAWAY repo
under a temp dir, never in the DetectForge repo or any parent.
"""

from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

import _guardhelp as H

WAZUH_NAMES = [
    "ossec-archive-06.json",
    "ossec-archive-06.json.gz",
    "ossec-archive-06-001.json",
    "ossec-archive-06-001.json.gz",
    "ossec-archive-06.json.sum",
    "ossec-alerts-06.log",
    "ossec-alerts-06-002.log.gz",
    "ossec-alerts-06.json.sum",
]


class WazuhNameGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)
        self.repo = H.make_repo(self.tmp)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _write(self, name: str, data: bytes = b"x") -> None:
        (self.repo / name).write_bytes(data)

    def test_gitignore_ignores_every_wazuh_name(self) -> None:
        for name in WAZUH_NAMES:
            self._write(name)
            r = H.git(self.repo, "check-ignore", name)
            self.assertEqual(r.returncode, 0, f".gitignore should ignore {name}: {r.stderr}")

    def test_forcestage_blocked_by_guard(self) -> None:
        for name in WAZUH_NAMES:
            self._write(name)
            H.git(self.repo, "add", "-f", name)
            r = H.run_guard(self.repo, "--staged")
            self.assertEqual(r.returncode, 1, f"guard must reject staged {name}")
            self.assertIn("ossec", (r.stderr + r.stdout).lower())
            H.git(self.repo, "reset", "-q")

    def test_forcestage_blocked_by_precommit_hook(self) -> None:
        H.install_precommit_hook(self.repo, "--staged")
        self._write("ossec-archive-06-001.json.gz")
        H.git(self.repo, "add", "-f", "ossec-archive-06-001.json.gz")
        commit = H.git(self.repo, "commit", "-m", "try leak")
        self.assertNotEqual(commit.returncode, 0, "pre-commit hook must abort the commit")
        head = H.git(self.repo, "rev-parse", "HEAD")
        self.assertNotEqual(head.returncode, 0, "no commit should have been created")

    def test_noverify_bypass_is_caught_by_ci_scan(self) -> None:
        self._write("ossec-alerts-06-002.log.gz")
        H.git(self.repo, "add", "-f", "ossec-alerts-06-002.log.gz")
        commit = H.git(self.repo, "commit", "--no-verify", "-m", "sneak past hook")
        self.assertEqual(commit.returncode, 0, "--no-verify should bypass the hook")
        scan = H.run_guard(self.repo, "--all")
        self.assertEqual(scan.returncode, 1, "CI whole-tree scan must catch the committed file")
        self.assertIn("ossec", (scan.stderr + scan.stdout).lower())

    def test_detectforge_named_fixture_is_allowed(self) -> None:
        name = "df-alerts-fixture.json"
        (self.repo / name).write_text('{"rule_id": "W01"}', encoding="utf-8")
        H.git(self.repo, "add", name)
        r = H.run_guard(self.repo, "--staged")
        self.assertEqual(r.returncode, 0, f"DetectForge-named fixture must be allowed: {r.stderr}")

    def test_gitignore_and_pattern_file_agree(self) -> None:
        gitignore = (H.REAL_ROOT / ".gitignore").read_text(encoding="utf-8")
        patterns = [
            ln.strip()
            for ln in (H.REAL_ROOT / "tools" / "privacy_guard_patterns.txt")
            .read_text(encoding="utf-8")
            .splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        missing = [p for p in patterns if p not in gitignore]
        self.assertEqual(missing, [], f".gitignore is missing shared patterns: {missing}")


if __name__ == "__main__":
    unittest.main()
