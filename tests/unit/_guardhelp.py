"""Shared helpers for guard tests. Builds throwaway Git repos in a temp dir.

Each throwaway repo gets a copy of tools/privacy_guard.py, its pattern file and the
real .gitignore, so the guard under test operates on the TEMP repo (never the real one).
"""

from __future__ import annotations

import shutil
import subprocess
import sys
from pathlib import Path

REAL_ROOT = Path(__file__).resolve().parents[2]
PY = Path(sys.executable).as_posix()


def run(cwd: Path, *args: str, env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(list(args), cwd=str(cwd), capture_output=True, text=True, env=env)


def git(cwd: Path, *args: str) -> subprocess.CompletedProcess:
    return run(cwd, "git", *args)


def make_repo(tmp: Path, name: str = "DetectForge", with_gitignore: bool = True) -> Path:
    """Create tmp/<name>, git init it, and copy the guard tooling in."""
    repo = tmp / name
    (repo / "tools").mkdir(parents=True, exist_ok=True)
    git(repo, "init", "-q")
    git(repo, "config", "user.email", "test@example.invalid")
    git(repo, "config", "user.name", "guard-test")
    git(repo, "config", "commit.gpgsign", "false")
    git(repo, "config", "core.hooksPath", ".git/hooks")
    for fn in ("privacy_guard.py", "privacy_guard_patterns.txt", "verify_repo_root.py"):
        shutil.copy2(REAL_ROOT / "tools" / fn, repo / "tools" / fn)
    if with_gitignore:
        shutil.copy2(REAL_ROOT / ".gitignore", repo / ".gitignore")
    return repo


def install_precommit_hook(repo: Path, guard_args: str = "--staged") -> None:
    hook = repo / ".git" / "hooks" / "pre-commit"
    hook.write_text(
        f'#!/bin/sh\nexec "{PY}" tools/privacy_guard.py {guard_args}\n',
        encoding="utf-8",
    )
    hook.chmod(0o755)


def run_guard(repo: Path, *args: str) -> subprocess.CompletedProcess:
    return run(repo, PY, "tools/privacy_guard.py", *args)


def run_root_guard(repo: Path, *args: str, expected_root: Path | None = None):
    import os

    env = dict(os.environ)
    if expected_root is not None:
        env["DF_EXPECTED_ROOT"] = str(expected_root)
    return run(repo, PY, "tools/verify_repo_root.py", *args, env=env)
