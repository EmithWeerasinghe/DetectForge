#!/usr/bin/env python3
"""Phase 4 coverage, MTTD and precision (PLAN.md §16.3-16.4).

Consumes the correlated chain results (metrics/correlate.py) plus the reviewed
purple/alert-review.csv, and computes four separately-reported figures that are NEVER
merged:

  1. technique_execution_detection_coverage  — per scored ATT&CK identifier, counting
     ONLY runs with technique_objective_achieved = true (safe/admin excluded).
  2. rule_path_validation_coverage           — per lab-exercisable rule, any class.
  3. MTTD                                     — technique-simulation (headline) vs three
     separate rule-path latency buckets.
  4. precision                                — behavioural vs actionability (FP in the
     denominator; U reported as bounds).

All functions are PURE and unit-tested. Every output carries provenance; with no data
the driver emits PENDING MEASUREMENT (it never fabricates). Stdlib + PyYAML only.
"""

from __future__ import annotations

import argparse
import csv
import json
import statistics
import sys
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
RULES_DIR = REPO_ROOT / "rules" / "sigma"
ALERT_REVIEW = REPO_ROOT / "purple" / "alert-review.csv"

# Expected totals from PLAN §14.4 (for the headline "x / N" denominators).
EXPECTED_TECHNIQUE_EXECUTABLE = 9
EXPECTED_LAB_EXERCISABLE_RULES = 20


def load_scored_map(rules_dir: Path = RULES_DIR) -> dict[str, str]:
    """df_id -> scored ATT&CK identifier, read from rule metadata."""
    out: dict[str, str] = {}
    for path in sorted(rules_dir.rglob("*.yml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        df = doc.get("detectforge", {})
        df_id = df.get("df_id")
        scored = (df.get("attack") or {}).get("scored")
        if df_id and scored:
            out[df_id] = scored
    return out


# --------------------------------------------------------------- coverage


def technique_execution_coverage(chains: list[dict], scored_map: dict[str, str]) -> dict:
    """Per scored identifier (PLAN §16.3). Denominator: identifiers with >=1 run where
    E=success AND technique_objective_achieved. Numerator: those also with D=alerted."""
    denom: dict[str, bool] = {}
    numer: dict[str, bool] = {}
    for c in chains:
        if c["E"] != "success" or not c["technique_objective_achieved"]:
            continue
        tech = scored_map.get(c["df_id"])
        if not tech:
            continue
        denom.setdefault(tech, True)
        if c["D"] == "alerted":
            numer[tech] = True
    detected = sorted(numer)
    in_denom = sorted(denom)
    not_detected = [t for t in in_denom if t not in numer]
    return {
        "label": "technique_execution_detection_coverage",
        "numerator": len(detected),
        "denominator": len(in_denom),
        "expected_total": EXPECTED_TECHNIQUE_EXECUTABLE,
        "detected_identifiers": detected,
        "executed_not_detected": not_detected,
    }


def rule_path_coverage(chains: list[dict]) -> dict:
    """Per lab-exercisable rule (PLAN §16.3). Denominator: df_ids with >=1 E=success run.
    Numerator: df_ids with >=1 run E=success AND D=alerted AND D not ambiguous."""
    executed: dict[str, bool] = {}
    validated: dict[str, bool] = {}
    ambiguous_only: dict[str, bool] = {}
    for c in chains:
        if c["E"] != "success":
            continue
        df = c["df_id"]
        executed[df] = True
        if c["D"] == "alerted":
            validated[df] = True
        elif c["D"] == "ambiguous":
            ambiguous_only.setdefault(df, True)
    validated_ids = sorted(validated)
    executed_ids = sorted(executed)
    amb = sorted(d for d in ambiguous_only if d not in validated)
    not_validated = [d for d in executed_ids if d not in validated and d not in amb]
    return {
        "label": "rule_path_validation_coverage",
        "numerator": len(validated_ids),
        "denominator": len(executed_ids),
        "expected_total": EXPECTED_LAB_EXERCISABLE_RULES,
        "rule_path_validated": validated_ids,
        "rule_path_ambiguous": amb,
        "rule_path_not_alerted": not_validated,
    }


# --------------------------------------------------------------- MTTD


def _latency_stats(values: list[float]) -> dict:
    vals = sorted(v for v in values if v is not None)
    if not vals:
        return {"n": 0, "median": None, "p90": None, "max": None}
    return {
        "n": len(vals),
        "median": round(statistics.median(vals), 3),
        "p90": round(_percentile(vals, 90), 3),
        "max": round(max(vals), 3),
    }


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if len(sorted_vals) == 1:
        return sorted_vals[0]
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    lo = int(k)
    hi = min(lo + 1, len(sorted_vals) - 1)
    frac = k - lo
    return sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac


def mttd(chains: list[dict]) -> dict:
    """Technique-simulation MTTD (headline) and three separate rule-path latency buckets.
    Only E=success & D=alerted runs with a measured latency contribute; clock>2s excluded."""

    def lat(c):
        return c.get("latency_s")

    usable = [c for c in chains if c["E"] == "success" and c["D"] == "alerted"]
    technique = [lat(c) for c in usable if c["technique_objective_achieved"] and lat(c) is not None]
    safe = [
        lat(c)
        for c in usable
        if c["scenario_class"] == "benign_safe_variant" and lat(c) is not None
    ]
    admin = [
        lat(c)
        for c in usable
        if c["scenario_class"] == "benign_admin_activity" and lat(c) is not None
    ]
    unverified = [
        lat(c)
        for c in usable
        if c["scenario_class"] == "threat_simulation"
        and not c["technique_objective_achieved"]
        and lat(c) is not None
    ]
    excluded = sum(1 for c in usable if c.get("latency_excluded"))
    return {
        "technique_simulation_mttd": _latency_stats(technique),  # headline
        "rule_path_latency_benign_safe_variant": _latency_stats(safe),
        "rule_path_latency_benign_admin_activity": _latency_stats(admin),
        "rule_path_latency_objective_unverified": _latency_stats(unverified),
        "clock_excluded_runs": excluded,
    }


# --------------------------------------------------------------- precision


def precision(review_rows: list[dict]) -> dict:
    """Partition reviewed alerts and compute behavioural + actionability precision
    (PLAN §16.4). A row is reviewed only when BOTH behaviour and relevance are set."""
    tp = benign_tp = u = fp = unreviewed = 0
    benign_tp_admin = benign_tp_variant = fp_adversary = 0
    for row in review_rows:
        behaviour = (row.get("behaviour") or "").strip()
        relevance = (row.get("relevance") or "").strip()
        if not behaviour or not relevance:
            unreviewed += 1
            continue
        if behaviour == "does_not_match":
            fp += 1
            if relevance == "adversary_simulated":
                fp_adversary += 1
            continue
        # behaviour == matches_definition
        if relevance == "adversary_simulated":
            tp += 1
        elif relevance == "undetermined":
            u += 1
        elif relevance == "benign":
            benign_tp += 1
            benign_tp_admin += 1
        elif relevance == "validation_variant":
            benign_tp += 1
            benign_tp_variant += 1
    nrev = tp + benign_tp + u + fp
    total = nrev + unreviewed

    def ratio(num, den):
        return round(num / den, 4) if den else None

    return {
        "counts": {
            "TP": tp,
            "benign_tp": benign_tp,
            "benign_tp_admin": benign_tp_admin,
            "benign_tp_variant": benign_tp_variant,
            "U": u,
            "FP": fp,
            "fp_adversary_coincident": fp_adversary,
            "unreviewed": unreviewed,
            "reviewed_total": nrev,
            "alerts_total": total,
        },
        "behavioural_precision": ratio(tp + benign_tp + u, nrev),
        "actionability_precision_lower": ratio(tp, nrev),
        "actionability_precision_upper": ratio(tp + u, nrev),
        "relevance_share_of_correct_lower": ratio(tp, tp + benign_tp + u),
        "relevance_share_of_correct_upper": ratio(tp + u, tp + benign_tp + u),
        "review_completeness": ratio(nrev, total),
        "partial": nrev < total,
    }


# --------------------------------------------------------------- driver


def _read_csv(path: Path) -> list[dict]:
    if not path.exists():
        return []
    with path.open(encoding="utf-8", newline="") as fh:
        return list(csv.DictReader(fh))


def build_report(chains: list[dict], review_rows: list[dict], scored_map: dict[str, str]) -> dict:
    if not chains:
        return {"status": "PENDING MEASUREMENT", "reason": "no correlated runs"}
    return {
        "status": "measured",
        "technique_execution": technique_execution_coverage(chains, scored_map),
        "rule_path": rule_path_coverage(chains),
        "mttd": mttd(chains),
        "precision": precision(review_rows) if review_rows else {"status": "PENDING MEASUREMENT"},
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="DetectForge Phase 4 metrics (PLAN §16.3-16.4)")
    ap.add_argument("chains", help="chain results JSON from metrics/correlate.py")
    ap.add_argument("--review", default=str(ALERT_REVIEW), help="purple/alert-review.csv")
    ap.add_argument("--out", default=None)
    args = ap.parse_args(argv)
    if not Path(args.chains).exists():
        print(f"chain results not found: {args.chains}", file=sys.stderr)
        return 2
    payload = json.loads(Path(args.chains).read_text(encoding="utf-8"))
    chains = payload.get("runs", payload if isinstance(payload, list) else [])
    report = build_report(chains, _read_csv(Path(args.review)), load_scored_map())
    text = json.dumps(report, indent=2) + "\n"
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        print(f"wrote {args.out}")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
