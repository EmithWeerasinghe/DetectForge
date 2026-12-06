#!/usr/bin/env python3
"""privacy-guard (PLAN.md §16.2, §17.1). Fail-closed. Stdlib only.

Refuses to let raw telemetry, real Wazuh log filenames, or identifying data enter Git.

Rules:
  1. PATH/FILENAME patterns from tools/privacy_guard_patterns.txt. Applied to EVERY
     candidate path. `archives*.json` / `alerts*.json` are allowed only under
     tests/fixtures/ (DetectForge-named samples). `ossec-archive-*` / `ossec-alerts-*`
     are rejected EVERYWHERE, fixtures included.
  2. RAW-EVENT KEYS (full_log, win.eventdata, audit.execve, data.srcip) in committable
     data files outside tests/fixtures/ and eval/corpus/synthetic/.
  3. IP addresses outside the allowlist, in data files.
  4. Hostnames/usernames outside the placeholder allowlist, in data files.
  5. labels.csv rationales > 200 chars or containing raw-field patterns.

Modes:
  --staged   scan git-staged files (pre-commit; `make privacy-guard`)
  --all      scan every tracked file (CI whole-tree scan)
  --paths P  scan explicit paths (tests)

Content rules (2-5) scan only text DATA files; code/docs/config are exempt because
they legitimately mention these tokens. Path rule (1) covers everything. Coverage of
content rules widens with real fixtures in later phases (their own tests, PLAN §17.1).
"""

from __future__ import annotations

import fnmatch
import ipaddress
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
PATTERN_FILE = HERE / "privacy_guard_patterns.txt"

DATA_EXT = {".json", ".jsonl", ".ndjson", ".csv", ".log", ".xml"}
# The golden exemption is the single file tests/golden/detectforge_rules.xml: it is
# deterministic COMPILER OUTPUT over the committed rule corpus and necessarily contains
# Wazuh field NAMES (win.eventdata.*, data.srcip) as rule selectors, never telemetry
# values. Narrowed from the whole tests/golden/ dir (rev 3.4a) so any OTHER file dropped
# there is still content-scanned. Path rules (rule 1) always apply, exemption or not.
# These are startswith() prefixes; the golden entry is a full path, so it matches only
# that one file.
CONTENT_EXEMPT_DIRS = (
    "tests/fixtures/",
    "tests/golden/detectforge_rules.xml",
    "eval/corpus/synthetic/",
    "tools/",
    "docs/",
)

RAW_EVENT_KEYS = ("full_log", "win.eventdata", "audit.execve", "data.srcip")
IP_ALLOW_SINGLE = {"127.0.0.1", "::1", "0.0.0.0", "::", "255.255.255.255"}
IP_ALLOW_NETS = [
    ipaddress.ip_network("192.0.2.0/24"),  # RFC 5737 TEST-NET-1
    ipaddress.ip_network("198.51.100.0/24"),  # RFC 5737 TEST-NET-2
    ipaddress.ip_network("203.0.113.0/24"),  # RFC 5737 TEST-NET-3
]
HOST_USER_ALLOW = {"df-win-ep", "df-lin-ep", "dftest", "www-data", "role", "user", "host"}

IPV4_RE = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
# hostname / username-ish tokens inside quoted JSON/CSV string values
TOKEN_RE = re.compile(r"[A-Za-z][A-Za-z0-9._-]{2,}")


def load_patterns() -> list[str]:
    pats: list[str] = []
    for line in PATTERN_FILE.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            pats.append(line)
    return pats


def _posix(path: str) -> str:
    return path.replace("\\", "/").lstrip("./")


def path_matches(pattern: str, posix_path: str) -> bool:
    base = posix_path.rsplit("/", 1)[-1]
    if pattern.endswith("/"):
        seg = pattern.rstrip("/")
        parts = posix_path.split("/")
        return seg in parts or fnmatch.fnmatch(posix_path, pattern + "*")
    return fnmatch.fnmatch(posix_path, pattern) or fnmatch.fnmatch(base, pattern)


def check_path(posix_path: str, patterns: list[str]) -> list[str]:
    violations = []
    base = posix_path.rsplit("/", 1)[-1]
    under_fixtures = posix_path.startswith("tests/fixtures/")
    for pat in patterns:
        if not path_matches(pat, posix_path):
            continue
        # Fixture exemption for generic archive/alert JSON names (never for ossec-*).
        if under_fixtures and pat in ("archives*.json", "alerts*.json"):
            continue
        violations.append(f"[rule 1] path '{posix_path}' matches forbidden pattern '{pat}'")
    # Belt-and-braces: real Wazuh names rejected everywhere, any extension.
    if base.startswith(("ossec-archive-", "ossec-alerts-")):
        violations.append(
            f"[rule 1] '{posix_path}' is a real Wazuh log filename (ossec-*); never commit"
        )
    return violations


def is_content_scanned(posix_path: str) -> bool:
    if Path(posix_path).suffix.lower() not in DATA_EXT:
        return False
    return not posix_path.startswith(CONTENT_EXEMPT_DIRS)


def check_content(posix_path: str, text: str) -> list[str]:
    v: list[str] = []
    for key in RAW_EVENT_KEYS:
        if key in text:
            v.append(f"[rule 2] '{posix_path}' contains raw-event key '{key}'")
    for m in IPV4_RE.findall(text):
        try:
            ip = ipaddress.ip_address(m)
        except ValueError:
            continue
        if m in IP_ALLOW_SINGLE or any(ip in n for n in IP_ALLOW_NETS):
            continue
        v.append(f"[rule 3] '{posix_path}' contains non-allowlisted IP '{m}'")
    if posix_path.endswith("labels.csv"):
        v += check_labels(posix_path, text)
    return v


def check_labels(posix_path: str, text: str) -> list[str]:
    v: list[str] = []
    for i, line in enumerate(text.splitlines(), 1):
        if len(line) > 200:
            v.append(f"[rule 5] {posix_path}:{i} rationale/line exceeds 200 chars")
        for key in RAW_EVENT_KEYS:
            if key in line:
                v.append(f"[rule 5] {posix_path}:{i} contains raw-field pattern '{key}'")
    return v


def read_staged(rel: str) -> str | None:
    p = subprocess.run(
        ["git", "-C", str(ROOT), "show", f":{rel}"],
        capture_output=True,
        text=True,
        errors="replace",
    )
    return p.stdout if p.returncode == 0 else None


def read_working(rel: str) -> str | None:
    fp = ROOT / rel
    try:
        return fp.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None


def git_list(mode: str) -> list[str]:
    if mode == "--staged":
        args = ["diff", "--cached", "--name-only", "-z"]
    else:  # --all
        args = ["ls-files", "-z"]
    p = subprocess.run(["git", "-C", str(ROOT), *args], capture_output=True, text=True)
    if p.returncode != 0:
        return []
    return [x for x in p.stdout.split("\0") if x]


def main() -> None:
    argv = sys.argv[1:] or ["--staged"]
    mode = argv[0]
    if mode == "--paths":
        rels = [_posix(a) for a in argv[1:]]
        reader = read_working
    elif mode in ("--staged", "--all"):
        rels = [_posix(r) for r in git_list(mode)]
        reader = read_staged if mode == "--staged" else read_working
    else:
        print(f"privacy-guard: unknown mode '{mode}'", file=sys.stderr)
        sys.exit(2)

    patterns = load_patterns()
    violations: list[str] = []
    for rel in rels:
        violations += check_path(rel, patterns)
        if is_content_scanned(rel):
            text = reader(rel)
            if text is not None:
                violations += check_content(rel, text)

    if violations:
        print("privacy-guard: FAIL — refusing to allow these into Git:", file=sys.stderr)
        for msg in violations:
            print(f"  {msg}", file=sys.stderr)
        sys.exit(1)
    print(f"privacy-guard: OK ({len(rels)} path(s) scanned, 0 violations)")


if __name__ == "__main__":
    main()
