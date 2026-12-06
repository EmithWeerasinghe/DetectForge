#!/usr/bin/env python3
"""Repository-root guard (PLAN.md §19.1). Stdlib only.

Modes:
  --preinit    Assert it is safe to `git init`: the target is NOT already inside a
               repo, and no `.git` exists in its parent (never init under Documents).
  --precommit  (default) Assert we are inside the ONE allowed repo: git toplevel
               equals the expected root, and every staged path is contained in it.

The expected root defaults to `~/Documents/DetectForge` (resolved from the current
account's home via Path.home(), so a fresh clone verifies on any Windows account, not
only "USER") and can be overridden with DF_EXPECTED_ROOT (CI sets this to the checkout
path). The folder name must be "DetectForge" in every mode.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path


def default_root() -> Path:
    return Path.home() / "Documents" / "DetectForge"


def expected_root() -> Path:
    return Path(os.environ.get("DF_EXPECTED_ROOT", str(default_root()))).resolve()


def _git(cwd: Path, *args: str) -> tuple[int, str, str]:
    try:
        p = subprocess.run(
            ["git", "-C", str(cwd), *args],
            capture_output=True,
            text=True,
        )
    except FileNotFoundError:
        fail("git executable not found on PATH")
    return p.returncode, p.stdout.strip(), p.stderr.strip()


def fail(msg: str) -> None:
    print(f"verify-repo-root: FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def ok(msg: str) -> None:
    print(f"verify-repo-root: OK: {msg}")


def check_preinit(root: Path) -> None:
    probe = root if root.exists() else root.parent
    rc, out, _ = _git(probe, "rev-parse", "--show-toplevel")
    if rc == 0 and out:
        fail(f"{root} is already inside a git repo (toplevel {out}); refusing to init")
    parent_git = root.parent / ".git"
    if parent_git.exists():
        fail(f"{parent_git} exists; never run `git init` in a parent of the repo")
    ok(f"safe to init: {root} is not inside any repo and {parent_git} is absent")


def check_inside(root: Path) -> None:
    rc, out, err = _git(root, "rev-parse", "--show-toplevel")
    if rc != 0 or not out:
        fail(f"not a git repository at {root}: {err or 'no toplevel'}")
    toplevel = Path(out).resolve()
    if toplevel != root:
        fail(f"git toplevel {toplevel} != expected root {root}")
    rc, out, _ = _git(root, "diff", "--cached", "--name-only", "-z")
    staged = [p for p in out.split("\0") if p] if rc == 0 else []
    for rel in staged:
        resolved = (root / rel).resolve()
        try:
            resolved.relative_to(root)
        except ValueError:
            fail(f"staged path escapes the repo root: {rel}")
    ok(f"repo root is {root}; {len(staged)} staged path(s), all contained")


def main() -> None:
    mode = sys.argv[1] if len(sys.argv) > 1 else "--precommit"
    root = expected_root()
    if root.name != "DetectForge":
        fail(f"expected a root named 'DetectForge', got '{root.name}' ({root})")
    if mode == "--preinit":
        check_preinit(root)
    elif mode in ("--precommit", "--check"):
        check_inside(root)
    else:
        fail(f"unknown mode '{mode}' (use --preinit or --precommit)")


if __name__ == "__main__":
    main()
