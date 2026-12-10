#!/usr/bin/env python3
"""Campaign run scheduler — spacing for weak association (PLAN.md §16.2).

window_attributes association is valid ONLY if no two runs that could yield
indistinguishable candidate events overlap. Marker-associated runs carry a unique
per-run marker, so they need no spacing. This planner orders a list of requested runs
and assigns each a start offset such that any two window_attributes runs sharing the same
association signature (the set of attribute keys) are at least `spacing_s` apart. Pure and
unit-tested; the wrappers consume the emitted plan. Stdlib + PyYAML only.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
EVIDENCE_SPEC = REPO_ROOT / "purple" / "evidence-spec.yaml"
DEFAULT_SPACING_S = 600  # 10 minutes (PLAN §16.2)
MARKER_GAP_S = 30  # polite minimum between any two runs


def load_spec(path: Path = EVIDENCE_SPEC) -> dict:
    return (yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}).get("rules", {})


def _signature(spec: dict) -> str | None:
    """Association signature for spacing: the sorted attribute keys, or None for marker."""
    if spec.get("association") != "window_attributes":
        return None
    return ",".join(sorted((spec.get("attributes") or {}).keys()))


def plan_schedule(
    requested: list[str], specs: dict, spacing_s: int = DEFAULT_SPACING_S
) -> list[dict]:
    """Order `requested` df_ids and assign start offsets (seconds from campaign start).

    Any two runs with the same window_attributes signature are >= spacing_s apart; all
    runs are at least MARKER_GAP_S apart. Unknown df_ids are skipped. Deterministic:
    window_attributes runs are placed first (they drive spacing), then marker runs fill
    the gaps at MARKER_GAP_S cadence."""
    wa, marker = [], []
    for df_id in requested:
        spec = specs.get(df_id)
        if spec is None:
            continue
        (wa if _signature(spec) is not None else marker).append(df_id)

    plan: list[dict] = []
    last_by_sig: dict[str, int] = {}
    t = 0
    for df_id in wa:
        sig = _signature(specs[df_id])
        earliest = last_by_sig.get(sig, -spacing_s) + spacing_s
        t = max(t + MARKER_GAP_S, earliest) if plan else max(0, earliest)
        last_by_sig[sig] = t
        plan.append(
            {
                "df_id": df_id,
                "start_offset_s": t,
                "association": "window_attributes",
                "signature": sig,
            }
        )
    for df_id in marker:
        t = (t + MARKER_GAP_S) if plan else 0
        plan.append({"df_id": df_id, "start_offset_s": t, "association": "marker"})
    return plan


def spacing_respected(plan: list[dict], spacing_s: int = DEFAULT_SPACING_S) -> bool:
    """Verify the invariant: same-signature window_attributes runs are >= spacing_s apart."""
    seen: dict[str, int] = {}
    for item in sorted(plan, key=lambda x: x["start_offset_s"]):
        sig = item.get("signature")
        if sig is None:
            continue
        if sig in seen and item["start_offset_s"] - seen[sig] < spacing_s:
            return False
        seen[sig] = item["start_offset_s"]
    return True


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="DetectForge campaign scheduler (PLAN §16.2)")
    ap.add_argument("df_ids", nargs="+", help="df_ids to schedule (repeats allowed)")
    ap.add_argument("--spacing-s", type=int, default=DEFAULT_SPACING_S)
    ap.add_argument("--out", default=None)
    args = ap.parse_args(argv)
    plan = plan_schedule(args.df_ids, load_spec(), args.spacing_s)
    if not spacing_respected(plan, args.spacing_s):
        print("scheduler invariant violated", file=sys.stderr)
        return 1
    text = json.dumps({"spacing_s": args.spacing_s, "plan": plan}, indent=2) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"wrote {args.out} ({len(plan)} runs)")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
