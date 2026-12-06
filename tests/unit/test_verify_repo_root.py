"""Unit tests for the repository-root guard (PLAN.md §19.1)."""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REAL_ROOT = Path(__file__).resolve().parents[2]
SCRIPT = REAL_ROOT / "tools" / "verify_repo_root.py"
PY = sys.executable


def run(cwd: Path, mode: str, expected_root: Path) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["DF_EXPECTED_ROOT"] = str(expected_root)
    return subprocess.run([PY, str(SCRIPT), mode], cwd=str(cwd),
                          capture_output=True, text=True, env=env)


def git(cwd: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(["git", *args], cwd=str(cwd), capture_output=True, text=True)


class RepoRootGuardTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.tmp = Path(self._tmp.name)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def _mkroot(self, name: str = "DetectForge") -> Path:
        root = self.tmp / name
        root.mkdir()
        return root

    def test_preinit_safe_on_empty_nonrepo(self):
        root = self._mkroot()
        r = run(root, "--preinit", root)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("safe to init", r.stdout)

    def test_preinit_rejects_parent_git(self):
        root = self._mkroot()
        (self.tmp / ".git").mkdir()  # a repo marker in the parent (Documents-like)
        r = run(root, "--preinit", root)
        self.assertEqual(r.returncode, 1, "must refuse when a parent .git exists")

    def test_preinit_rejects_when_already_repo(self):
        root = self._mkroot()
        git(root, "init", "-q")
        r = run(root, "--preinit", root)
        self.assertEqual(r.returncode, 1, "must refuse when target is already a repo")

    def test_precommit_ok_in_correct_repo(self):
        root = self._mkroot()
        git(root, "init", "-q")
        r = run(root, "--precommit", root)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("repo root is", r.stdout)

    def test_precommit_fails_when_not_a_repo(self):
        root = self._mkroot()
        r = run(root, "--precommit", root)
        self.assertEqual(r.returncode, 1, "must fail when target is not a repo")

    def test_wrong_folder_name_rejected(self):
        bad = self._mkroot("NotDetectForge")
        git(bad, "init", "-q")
        r = run(bad, "--precommit", bad)
        self.assertEqual(r.returncode, 1, "folder name must be DetectForge")


if __name__ == "__main__":
    unittest.main()
