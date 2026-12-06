"""Replay runner (PLAN.md §13.2, §13.5).

Drives fixtures and correlation scenarios through a LogtestTransport. Pure w.r.t.
the transport, so it is tested with a mock and run live (CI / HT-09) with
WazuhLogtestClient. Each scenario uses its own LogtestSession; the leak check runs
over the whole suite.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass

from detectforge.replay.fixtures import FixtureCase
from detectforge.replay.session import LeakTracker, LogtestSession

DF_BLOCK = range(110000, 110300)


def _is_df_rule(rule_id: int | None) -> bool:
    return rule_id is not None and rule_id in DF_BLOCK


@dataclass
class FixtureResult:
    df_id: str
    kind: str
    note: str
    expected_rule_id: int | None
    observed_rule_id: int | None
    passed: bool


def run_fixtures(transport, cases: list[FixtureCase], tracker: LeakTracker) -> list[FixtureResult]:
    results: list[FixtureResult] = []
    for c in cases:
        with LogtestSession(transport, tracker) as s:
            r = s.send(c.wire_event(), c.log_format, c.location)
        observed = r.rule_id
        if c.kind == "positive":
            passed = observed == c.expect_rule_id
        else:
            # A negative passes when NO DetectForge rule fired (a built-in Wazuh
            # rule may still match benign activity; that is fine).
            passed = not _is_df_rule(observed)
        results.append(FixtureResult(c.df_id, c.kind, c.note, c.expect_rule_id, observed, passed))
    return results


def results_map(results: list[FixtureResult]) -> dict[str, dict]:
    """Stable key -> {status} map for the regression baseline/diff (PLAN §13.5)."""
    counters: dict[tuple[str, str], int] = {}
    out: dict[str, dict] = {}
    for r in results:
        i = counters.get((r.df_id, r.kind), 0)
        counters[(r.df_id, r.kind)] = i + 1
        out[f"{r.df_id}/{r.kind}/{i}"] = {"status": "pass" if r.passed else "fail", "tier": "A"}
    return out


def summarise(results: list[FixtureResult], tracker: LeakTracker) -> dict:
    return {
        "fixtures": {
            "total": len(results),
            "passed": sum(1 for r in results if r.passed),
            "failed": [asdict(r) for r in results if not r.passed],
        },
        "results": results_map(results),
        "sessions": tracker.summary(),
        "data_class": "lab_simulation",
    }
