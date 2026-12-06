"""Baseline diff and regression gate (PLAN.md §13.5).

Compares a current replay-results map against the committed baseline
(reports/baseline/detection-results.json). The gate FAILS on any regression
(was pass, now fail) or new failure. The baseline changes only through an
explicit `make baseline` commit, never automatically.

Results shape: {key: {"status": "pass"|"fail", "tier": "A"|"B"|...}}, where key
is e.g. "W01/positive/0" or "W11/C1".
"""

from __future__ import annotations

import json
from pathlib import Path


def load_results(path: Path) -> dict[str, dict]:
    if not path.exists():
        return {}
    doc = json.loads(path.read_text("utf-8"))
    return doc.get("results", doc)


def _status(entry) -> str:
    return entry.get("status", "") if isinstance(entry, dict) else str(entry)


def diff(baseline: dict[str, dict], current: dict[str, dict]) -> dict:
    regressions, new_failures, fixed, new_passing, removed = [], [], [], [], []
    for key, cur in current.items():
        cs = _status(cur)
        if key in baseline:
            bs = _status(baseline[key])
            if bs == "pass" and cs == "fail":
                regressions.append(key)
            elif bs == "fail" and cs == "pass":
                fixed.append(key)
        else:
            (new_failures if cs == "fail" else new_passing).append(key)
    removed = [k for k in baseline if k not in current]
    return {
        "regressions": sorted(regressions),
        "new_failures": sorted(new_failures),
        "fixed": sorted(fixed),
        "new_passing": sorted(new_passing),
        "removed": sorted(removed),
    }


def gate_failed(d: dict) -> bool:
    return bool(d["regressions"] or d["new_failures"])


def render_markdown(current: dict[str, dict], d: dict) -> str:
    lines = ["# Regression report", ""]
    if gate_failed(d):
        lines.append(
            f"**FAIL** — {len(d['regressions'])} regression(s), "
            f"{len(d['new_failures'])} new failure(s)."
        )
    else:
        lines.append("**PASS** — no regressions or new failures.")
    lines += ["", "| Scenario | Status | Tier |", "| --- | --- | --- |"]
    for key in sorted(current):
        entry = current[key]
        tier = entry.get("tier", "-") if isinstance(entry, dict) else "-"
        lines.append(f"| {key} | {_status(entry)} | {tier} |")
    for label in ("regressions", "new_failures", "fixed"):
        if d[label]:
            lines += ["", f"## {label.replace('_', ' ').title()}", ""]
            lines += [f"- {k}" for k in d[label]]
    return "\n".join(lines) + "\n"
