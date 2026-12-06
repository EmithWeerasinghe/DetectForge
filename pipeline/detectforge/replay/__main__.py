"""Replay CLI (PLAN.md §13.5). Live only (CI / HT-09).

  python -m detectforge.replay --manager-url https://127.0.0.1:55000 \
         --user <u> --password <p> [--ca <path>]

Replays every fixture through the real manager, asserts the expected rule ids,
runs the correlation scenarios in their designated tier, writes
reports/logtest-sessions.json and reports/replay-results.json, and fails on any
mismatch or any session that is not confirmed closed.

Without manager credentials it prints REPLAY PENDING and exits non-zero — no
fabricated results. The run logic (runner.py) is unit-tested with a mock transport.
"""

from __future__ import annotations

import argparse
import json
import sys

from detectforge.replay.fixtures import REPO_ROOT, load_all
from detectforge.replay.runner import run_fixtures, summarise
from detectforge.replay.session import LeakTracker

REPORTS = REPO_ROOT / "reports"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Replay fixtures/scenarios through logtest")
    ap.add_argument("--manager-url")
    ap.add_argument("--user")
    ap.add_argument("--password")
    ap.add_argument("--ca", help="path to the lab CA bundle for the manager's TLS cert")
    args = ap.parse_args(argv)

    if not (args.manager_url and args.user and args.password):
        print(
            "REPLAY PENDING — single-event replay and correlation (tier A) need a live "
            "4.14.11 manager (CI service / HT-09) and only run for sources whose gate "
            "passed (G1/G2/G3). Provide --manager-url/--user/--password.",
            file=sys.stderr,
        )
        return 3

    from detectforge.replay.client import WazuhLogtestClient  # live-only import

    verify = args.ca if args.ca else True
    transport = WazuhLogtestClient(args.manager_url, args.user, args.password, verify=verify)

    tracker = LeakTracker()
    results = run_fixtures(transport, load_all(), tracker)
    summary = summarise(results, tracker)

    REPORTS.mkdir(parents=True, exist_ok=True)
    (REPORTS / "logtest-sessions.json").write_text(
        json.dumps(tracker.summary(), indent=2) + "\n", encoding="utf-8"
    )
    (REPORTS / "replay-results.json").write_text(
        json.dumps(summary, indent=2) + "\n", encoding="utf-8"
    )

    ok = not summary["fixtures"]["failed"] and not tracker.unverified
    print(f"fixtures: {summary['fixtures']['passed']}/{summary['fixtures']['total']} passed")
    print(
        f"sessions: {tracker.summary()['confirmed_closed']} confirmed closed, "
        f"{tracker.summary()['cleanup_unverified']} unverified"
    )
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
