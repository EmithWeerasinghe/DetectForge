"""Fixture loader for logtest replay (PLAN.md §13.2, §3).

Each rule has one fixture file tests/fixtures/<DF_ID>.yml:

    df_id: W01
    provenance: synthetic (authored)   # lab-captured positives are added after Phase 4
    positive:
      - note: encoded command
        log_format: eventchannel
        location: EventChannel
        event: {win: {system: {...}, eventdata: {...}}}   # mapping -> JSON, or a raw string
        expect_rule_id: 110000
    negative:
      - note: plain powershell
        ...
        expect_rule_id: null

A mapping `event` is serialised to JSON (the eventchannel wire form); a string event
is passed verbatim (syslog/auditd lines). The offline validator checks coverage,
provenance, privacy and that each positive's expected id is a real compiled id for
that rule; actual replay against a manager is CI / HT-gated.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[3]
FIXTURE_DIR = REPO_ROOT / "tests" / "fixtures"


@dataclass(frozen=True)
class FixtureCase:
    df_id: str
    kind: str  # "positive" | "negative"
    note: str
    log_format: str
    location: str
    event: object  # str (raw line) or dict (serialised to JSON)
    expect_rule_id: int | None

    def wire_event(self) -> str:
        if isinstance(self.event, str):
            return self.event
        return json.dumps(self.event, sort_keys=True)


def _load_file(path: Path) -> list[FixtureCase]:
    doc = yaml.safe_load(path.read_text("utf-8"))
    df_id = doc["df_id"]
    cases: list[FixtureCase] = []
    for kind in ("positive", "negative"):
        for entry in doc.get(kind) or []:
            cases.append(
                FixtureCase(
                    df_id=df_id,
                    kind=kind,
                    note=entry.get("note", ""),
                    log_format=entry["log_format"],
                    location=entry["location"],
                    event=entry["event"],
                    expect_rule_id=entry.get("expect_rule_id"),
                )
            )
    return cases


def fixture_files() -> list[Path]:
    return sorted(FIXTURE_DIR.glob("[WL][0-9][0-9].yml"))


def load_all() -> list[FixtureCase]:
    cases: list[FixtureCase] = []
    for path in fixture_files():
        cases.extend(_load_file(path))
    return cases


def provenance_of(path: Path) -> str:
    return yaml.safe_load(path.read_text("utf-8")).get("provenance", "")
