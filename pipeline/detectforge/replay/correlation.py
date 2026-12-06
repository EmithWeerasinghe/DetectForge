"""Correlation-scenario loader and event builder (PLAN.md §13.4).

Expands the compact [group_value, count] scenario descriptions into the ordered
event sequence replayed through one LogtestSession (tier A) or the live manager
(tier B). Pure/offline-testable; the firing decision itself is manager-dependent.
"""

from __future__ import annotations

import json
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[3]
CORR_DIR = REPO_ROOT / "tests" / "correlation"


def load_scenarios() -> dict:
    return yaml.safe_load((CORR_DIR / "scenarios.yaml").read_text("utf-8"))["rules"]


def load_tiers() -> dict:
    return yaml.safe_load((CORR_DIR / "tiers.yaml").read_text("utf-8"))


def expand_groups(groups: list, interleave: bool = False) -> list[str]:
    """Turn [[value, count], ...] into a flat list of group values.

    interleave=True round-robins across the groups (so a split-group scenario
    never lets one group reach the threshold consecutively); otherwise the values
    are emitted group by group.
    """
    pairs = [(str(v), int(n)) for v, n in groups]
    if not interleave:
        out: list[str] = []
        for v, n in pairs:
            out.extend([v] * n)
        return out
    out = []
    remaining = {i: n for i, (_, n) in enumerate(pairs)}
    while any(remaining.values()):
        for i, (v, _) in enumerate(pairs):
            if remaining[i] > 0:
                out.append(v)
                remaining[i] -= 1
    return out


def render_event(template, group: str) -> str:
    """Substitute {group} into the template and return the wire string."""
    if isinstance(template, str):
        return template.replace("{group}", group)
    return json.dumps(template, sort_keys=True).replace("{group}", group)


def build_sequence(rule_cfg: dict, scenario: dict, all_scenarios: dict) -> list[str]:
    """The primary ordered event sequence for a scenario (wire strings).

    C5's `rerun` is resolved against the rule's other scenarios; the harness runs
    the `then_groups` / `new_session_groups` as a separate step (new wait / session).
    """
    template = rule_cfg["event_template"]
    if "rerun" in scenario:
        base = all_scenarios[scenario["rerun"]]
        groups = base["groups"]
        interleave = base.get("interleave", False)
    else:
        groups = scenario["groups"]
        interleave = scenario.get("interleave", False)
    return [render_event(template, g) for g in expand_groups(groups, interleave)]
