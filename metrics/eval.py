#!/usr/bin/env python3
"""Held-out evaluation driver (PLAN.md §17, §17.1).

Two guarantees are enforced here and unit-tested offline (rev 3.4a, Part 1):

  1. FROZEN RULESET. Every evaluation action first verifies that the committed
     pre-registration pins the `rules-v1.0` tag and that the compiled ruleset hash
     still equals the pre-registered `ruleset_sha256`. A missing tag or any hash
     mismatch fails closed — the ruleset drifted from what was pre-registered, so no
     result may be produced.

  2. LABELS FROM SEALED *EXECUTION* MANIFESTS ONLY. `draft_labels()` builds label rows
     purely from the sealed execution manifest (per-event HMAC token + the run's
     declared expected rule ids + execution status). It never reads raw alerts or
     archives: the manifest is asserted to carry no raw-event keys, and the function
     has no alert/archive input at all. This keeps the held-out labels independent of
     detection outcomes (no peeking before the single evaluation run).

Fail-closed CLI, owner-only lab reproduction (PLAN §17.1):
  verify        — check the frozen ruleset against the pre-registration.
  draft-labels  — write eval/labels.csv drafts from a sealed execution manifest.
  lab           — score the sealed held-out captures; needs the sealed dataset AND the
                  HMAC key. Without the dataset: `SEALED DATASET NOT PRESENT`. With the
                  dataset but no key: the owner-only message. Recomputes event ids as
                  HMAC(key, marker), gates on frozen ruleset + sealed-file SHA-256 +
                  labels/runs agreement, then writes per-rule + aggregate metrics.

Stdlib + PyYAML only. Raw telemetry is never read or written by this module.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
from collections import defaultdict
from datetime import UTC, datetime, timedelta
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_RULESET_XML = REPO_ROOT / "build" / "wazuh" / "detectforge_rules.xml"
GOLDEN_RULESET_XML = REPO_ROOT / "tests" / "golden" / "detectforge_rules.xml"
PREREG = REPO_ROOT / "eval" / "preregistration.yaml"
LABELS_CSV = REPO_ROOT / "eval" / "labels.csv"
FROZEN_TAG = "rules-v1.0"

# Keys that mark raw telemetry; a sealed EXECUTION manifest must contain none of them.
RAW_EVENT_KEYS = ("full_log", "win.eventdata", "audit.execve", "data.srcip")
RAW_SECTIONS = ("alerts", "archives", "raw", "raw_events", "telemetry")


def compute_file_sha256(path: Path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def git_tag_commit(repo: Path, tag: str) -> str | None:
    """Resolve an annotated/lightweight tag to a commit, or None if it does not exist."""
    p = subprocess.run(
        ["git", "-C", str(repo), "rev-list", "-n", "1", tag],
        capture_output=True,
        text=True,
    )
    out = p.stdout.strip()
    return out if (p.returncode == 0 and out) else None


def load_preregistration(path: Path = PREREG) -> dict:
    if not Path(path).exists():
        raise FileNotFoundError(f"pre-registration not found: {path} (authored at Phase 5, HT-14)")
    return yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}


def verify_frozen_ruleset(
    prereg: dict,
    ruleset_xml: Path,
    *,
    tag_commit: str | None,
) -> tuple[bool, str]:
    """Return (ok, reason). Fail-closed: any drift from the pre-registration is a failure."""
    if prereg.get("ruleset_tag") != FROZEN_TAG:
        return (
            False,
            f"pre-registration ruleset_tag != {FROZEN_TAG!r} (got {prereg.get('ruleset_tag')!r})",
        )
    if not tag_commit:
        return False, f"git tag {FROZEN_TAG!r} does not exist — ruleset is not frozen"
    pinned = prereg.get("ruleset_sha256")
    if not pinned:
        return False, "pre-registration has no ruleset_sha256"
    if not Path(ruleset_xml).exists():
        return False, f"compiled ruleset not found: {ruleset_xml} (run `make compile`)"
    actual = compute_file_sha256(ruleset_xml)
    if actual != pinned:
        return False, f"ruleset hash drift: compiled {actual} != pre-registered {pinned}"
    return True, f"frozen ruleset OK: {FROZEN_TAG} @ {tag_commit[:12]}, sha256 {actual[:12]}…"


def assert_manifest_is_execution_only(manifest: dict) -> None:
    """Defence in depth: refuse a manifest that smuggles raw telemetry in.

    A sealed EXECUTION manifest holds HMAC tokens + declared expectations + run status,
    never alerts/archives. Raise if any raw-event key or raw section appears.
    """
    for section in RAW_SECTIONS:
        if section in manifest:
            raise ValueError(f"manifest contains forbidden raw section '{section}'")
    for ev in manifest.get("events", []):
        for key in RAW_EVENT_KEYS:
            if key in ev:
                raise ValueError(
                    f"manifest event carries raw-event key '{key}' (no telemetry allowed)"
                )
        for section in RAW_SECTIONS:
            if section in ev:
                raise ValueError(f"manifest event carries raw section '{section}'")


def draft_labels(manifest: dict) -> list[dict]:
    """Build label rows from the sealed EXECUTION manifest ONLY (no alerts/archives).

    Each row: event_id (HMAC token), expected_rule_ids (';'-joined or 'none'),
    rationale (descriptive, from the declared scenario), labeller='draft',
    method='construction'. Operator review + sign-off happens at HT-16.
    """
    assert_manifest_is_execution_only(manifest)
    rows: list[dict] = []
    for ev in manifest.get("events", []):
        token = ev.get("event_id")
        if not token:
            raise ValueError("manifest event missing event_id (HMAC token)")
        ids = ev.get("expected_rule_ids") or []
        expected = ";".join(str(i) for i in ids) if ids else "none"
        df_id = ev.get("df_id", "?")
        kind = ev.get("kind", "?")
        rows.append(
            {
                "event_id": token,
                "expected_rule_ids": expected,
                "rationale": f"{df_id} {kind} scenario; expectation from run-sheet construction",
                "labeller": "draft",
                "method": "construction",
            }
        )
    return rows


def write_labels_csv(rows: list[dict], path: Path = LABELS_CSV) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    fields = ["event_id", "expected_rule_ids", "rationale", "labeller", "method"]
    with Path(path).open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


# --------------------------------------------------------------------------- CLI


def _ruleset_xml() -> Path:
    return DEFAULT_RULESET_XML if DEFAULT_RULESET_XML.exists() else GOLDEN_RULESET_XML


def cmd_verify(_args) -> int:
    prereg = load_preregistration()
    ok, reason = verify_frozen_ruleset(
        prereg, _ruleset_xml(), tag_commit=git_tag_commit(REPO_ROOT, FROZEN_TAG)
    )
    print(f"eval verify: {reason}", file=sys.stderr if not ok else sys.stdout)
    return 0 if ok else 1


def cmd_draft_labels(args) -> int:
    prereg = load_preregistration()
    ok, reason = verify_frozen_ruleset(
        prereg, _ruleset_xml(), tag_commit=git_tag_commit(REPO_ROOT, FROZEN_TAG)
    )
    if not ok:
        print(f"eval draft-labels: refusing — {reason}", file=sys.stderr)
        return 1
    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    rows = draft_labels(manifest)
    write_labels_csv(rows)
    print(f"wrote {LABELS_CSV} ({len(rows)} draft rows; review + sign off at HT-16)")
    return 0


# Sealed campaign subdirs -> Wazuh agent id. Owner-only; read only at `lab` time.
CAMPAIGN_AGENTS = {"HT-15-win": "004", "HT-15-lin": "001"}
# Documented, pre-registered limitations surfaced alongside the metrics (not failures).
DOCUMENTED_LIMITATIONS = {
    110030: "EV-W04: LSASS dump blocked by Defender/ASR in-lab (execution E=blocked).",
    110090: "EV-W10: regsvr32 scriptlet collection gap (ScriptBlock/4104 not emitted).",
    110160: "EV-L04: reverse-shell collection gap (no shell-child auditing in baseline).",
}
MIN_STRATUM = 5  # PLAN §17: report a per-rule rate only when P_r >= 5 AND N_r >= 5.


def _parse_ts(s: str) -> datetime | None:
    """Parse an ISO-8601 timestamp (Wazuh '+0000' or 'Z') into an aware UTC datetime."""
    s = (s or "").strip()
    if not s:
        return None
    s = s.replace("Z", "+00:00")
    m = re.search(r"([+-]\d{2})(\d{2})$", s)
    if m:
        s = s[: m.start()] + m.group(1) + ":" + m.group(2)
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    return dt.replace(tzinfo=UTC) if dt.tzinfo is None else dt


def _load_labels(path: Path) -> dict[str, set[int]]:
    """Read committed labels.csv into {event_id: {expected rule ids}} ('none' -> empty)."""
    out: dict[str, set[int]] = {}
    with Path(path).open(encoding="utf-8-sig", newline="") as fh:
        for row in csv.DictReader(fh):
            raw = (row.get("expected_rule_ids") or "").strip()
            ids = set() if raw in ("", "none") else {int(x) for x in raw.split(";") if x.strip()}
            out[row["event_id"]] = ids
    return out


def _read_sealed(sealed: Path, keyb: bytes) -> tuple[list[dict], list[dict]]:
    """Return (runs, matches) from the owner-sealed captures. Owner-only (needs key).

    Rule "fires" are read from archives.json (logall: the complete rule-match record,
    including low-level building-block rules such as 110170/110100 that never reach the
    level-filtered alerts.json). This matches the pre-registration's definition of
    expected_rule_ids as the rules a scenario is constructed to fire (i.e. to match).
    """
    runs: list[dict] = []
    matches: list[dict] = []
    for sub, agent in CAMPAIGN_AGENTS.items():
        rf, af = sealed / sub / "ev-runs.jsonl", sealed / sub / "archives.json"
        if not rf.exists():
            continue
        for line in rf.read_text(encoding="utf-8-sig", errors="replace").splitlines():
            if not line.strip():
                continue
            r = json.loads(line)
            marker = r.get("marker_token") or r.get("marker") or ""
            eid = hmac.new(keyb, str(marker).encode("utf-8"), hashlib.sha256).hexdigest()
            exp = {int(x) for x in (r.get("expected_rule_ids") or []) if str(x).isdigit()}
            runs.append(
                {
                    "event_id": eid,
                    "ev_id": r.get("ev_id"),
                    "df_id": r.get("df_id"),
                    "kind": r.get("kind"),
                    "expected": exp,
                    "agent": agent,
                    "start": _parse_ts(r.get("start_utc", "")),
                }
            )
        if not af.exists():
            continue
        for line in af.read_text(encoding="utf-8", errors="replace").splitlines():
            if not line.strip():
                continue
            try:
                o = json.loads(line)
            except json.JSONDecodeError:
                continue
            rid = str((o.get("rule") or {}).get("id") or "")
            ts = _parse_ts(str(o.get("timestamp", "")))
            if rid.isdigit() and ts is not None:
                matches.append(
                    {
                        "rule": int(rid),
                        "agent": str((o.get("agent") or {}).get("id") or ""),
                        "ts": ts,
                    }
                )
    return runs, matches


def _associate(runs: list[dict], alerts: list[dict], pre: float, post: float) -> dict[int, dict]:
    """Confusion matrix per rule via windowed, single-consumption alert association.

    Each sealed alert is assigned to at most one run (nearest start within the window),
    so N identical reps never share one alert. Positives score TP/FN on their expected
    rule ids; negatives score FP/TN on the scope rules of their df_id (from the positives).
    """
    scope: dict[str, set[int]] = defaultdict(set)
    for r in runs:
        if r["kind"] == "positive":
            scope[r["df_id"]].update(r["expected"])
    by: dict[tuple[str, int], list[dict]] = defaultdict(list)
    for a in alerts:
        by[(a["agent"], a["rule"])].append(a)
    for lst in by.values():
        lst.sort(key=lambda a: a["ts"])
    consumed: set[tuple[str, int, int]] = set()
    lo, hi = timedelta(seconds=pre), timedelta(seconds=post)

    def fired(agent: str, rule: int, start: datetime | None) -> bool:
        if start is None:
            return False
        best: tuple[str, int, int] | None = None
        best_dt: float | None = None
        for i, a in enumerate(by.get((agent, rule), [])):
            if (agent, rule, i) in consumed or not (start - lo <= a["ts"] <= start + hi):
                continue
            dt = abs((a["ts"] - start).total_seconds())
            if best_dt is None or dt < best_dt:
                best, best_dt = (agent, rule, i), dt
        if best is not None:
            consumed.add(best)
            return True
        return False

    matrix: dict[int, dict] = defaultdict(lambda: {"TP": 0, "FN": 0, "FP": 0, "TN": 0})
    for r in sorted(runs, key=lambda r: r["start"] or datetime.min.replace(tzinfo=UTC)):
        checks = r["expected"] if r["kind"] == "positive" else scope.get(r["df_id"], set())
        for rule in sorted(checks):
            hit = fired(r["agent"], rule, r["start"])
            cell = matrix[rule]
            if r["kind"] == "positive":
                cell["TP" if hit else "FN"] += 1
            else:
                cell["FP" if hit else "TN"] += 1
    return matrix


def _micro(rules: list[dict]) -> dict:
    tp = sum(r["TP"] for r in rules)
    fp = sum(r["FP"] for r in rules)
    fn = sum(r["FN"] for r in rules)
    prec = tp / (tp + fp) if (tp + fp) else None
    rec = tp / (tp + fn) if (tp + fn) else None
    f1 = (2 * prec * rec / (prec + rec)) if (prec and rec) else None
    return {
        "TP": tp,
        "FP": fp,
        "FN": fn,
        "precision": round(prec, 4) if prec is not None else None,
        "recall": round(rec, 4) if rec is not None else None,
        "f1": round(f1, 4) if f1 is not None else None,
    }


def cmd_lab(args) -> int:
    lab_dir = os.environ.get("DF_LAB_DIR")
    sealed = Path(lab_dir) / "eval-sealed" if lab_dir else None
    if not (sealed and sealed.exists() and any(sealed.iterdir())):
        print("SEALED DATASET NOT PRESENT", file=sys.stderr)
        return 3
    key = os.environ.get("DF_EVAL_HMAC_KEY")
    if not key:
        print(
            "EVAL HMAC KEY NOT PRESENT — lab metric reproduction is owner-only; "
            "run eval-verify for integrity",
            file=sys.stderr,
        )
        return 4
    prereg = load_preregistration()
    ok, reason = verify_frozen_ruleset(
        prereg, _ruleset_xml(), tag_commit=git_tag_commit(REPO_ROOT, FROZEN_TAG)
    )
    if not ok:
        print(f"eval lab: refusing — {reason}", file=sys.stderr)
        return 1
    print(f"eval lab: {reason}")

    manifest = json.loads(Path(args.manifest).read_text(encoding="utf-8"))
    assert_manifest_is_execution_only(manifest)
    drift = [
        f["name"]
        for f in manifest.get("files", [])
        if not (sealed / f["name"]).exists()
        or compute_file_sha256(sealed / f["name"]) != f.get("sha256")
    ]
    if drift:
        print(f"eval lab: refusing — sealed file integrity drift: {drift}", file=sys.stderr)
        return 1

    labels = _load_labels(Path(args.labels))
    runs, matches = _read_sealed(sealed, key.encode("utf-8"))
    if not runs:
        print("eval lab: refusing — no sealed runs found", file=sys.stderr)
        return 3
    mism = [r["event_id"] for r in runs if labels.get(r["event_id"]) != r["expected"]]
    if mism:
        print(
            f"eval lab: refusing — {len(mism)} sealed run(s) do not match committed labels "
            "(HMAC(marker) -> expected mismatch)",
            file=sys.stderr,
        )
        return 1

    matrix = _associate(runs, matches, float(args.pre), float(args.post))
    per_rule: dict[str, dict] = {}
    for rule in sorted(matrix):
        c = matrix[rule]
        p_n, n_n = c["TP"] + c["FN"], c["FP"] + c["TN"]
        prec = c["TP"] / (c["TP"] + c["FP"]) if (c["TP"] + c["FP"]) else None
        rec = c["TP"] / (c["TP"] + c["FN"]) if (c["TP"] + c["FN"]) else None
        f1 = (2 * prec * rec / (prec + rec)) if (prec and rec) else None
        per_rule[str(rule)] = {
            **c,
            "P": p_n,
            "N": n_n,
            "precision": round(prec, 4) if prec is not None else None,
            "recall": round(rec, 4) if rec is not None else None,
            "f1": round(f1, 4) if f1 is not None else None,
            "sufficient": p_n >= MIN_STRATUM and n_n >= MIN_STRATUM,
            "note": DOCUMENTED_LIMITATIONS.get(rule),
        }

    suff = [r for r in per_rule.values() if r["sufficient"]]
    pos_checks = sum(c["TP"] + c["FN"] for c in matrix.values())
    neg_checks = sum(c["FP"] + c["TN"] for c in matrix.values())
    results = {
        "campaign_id": args.campaign,
        "generated_utc": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "prereg_commit": manifest.get("prereg_commit"),
        "ruleset_tag": prereg.get("ruleset_tag"),
        "ruleset_sha256": prereg.get("ruleset_sha256"),
        "eval_script_sha256_at_run": compute_file_sha256(Path(__file__)),
        "eval_script_sha256_prereg": (prereg.get("analysis") or {}).get("eval_script_sha256"),
        "labels_committed": len(labels),
        "sealed_runs": len(runs),
        "sealed_rule_matches": len(matches),
        "scoring_source": "archives.json (logall; all rule matches incl. low-level)",
        "association_window_s": {"pre": float(args.pre), "post": float(args.post)},
        "aggregate_sufficient_only": _micro(suff),
        "aggregate_all_rules": _micro(list(per_rule.values())),
        "stratified": {
            "positive_checks": pos_checks,
            "positives_detected": sum(c["TP"] for c in matrix.values()),
            "negative_checks": neg_checks,
            "negative_false_alarms": sum(c["FP"] for c in matrix.values()),
        },
        "per_rule": per_rule,
        "documented_limitations": {str(k): v for k, v in DOCUMENTED_LIMITATIONS.items()},
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    agg = results["aggregate_sufficient_only"]
    print(f"\n=== Phase 5 held-out results — {args.campaign} (frozen {FROZEN_TAG}) ===")
    print(f"sealed runs={len(runs)}  rule_matches={len(matches)}  labels={len(labels)}")
    print(
        f"{'rule':>7} {'TP':>3} {'FN':>3} {'FP':>3} {'TN':>3} {'P':>3} {'N':>3} "
        f"{'prec':>6} {'rec':>6} {'f1':>6}  note"
    )
    for rid in sorted(per_rule, key=int):
        r = per_rule[rid]
        pr = "n/a" if r["precision"] is None else f"{r['precision']:.3f}"
        rc = "n/a" if r["recall"] is None else f"{r['recall']:.3f}"
        f1 = "n/a" if r["f1"] is None else f"{r['f1']:.3f}"
        flag = "" if r["sufficient"] else " [insufficient n<5]"
        note = f"  {r['note']}" if r["note"] else ""
        print(
            f"{rid:>7} {r['TP']:>3} {r['FN']:>3} {r['FP']:>3} {r['TN']:>3} "
            f"{r['P']:>3} {r['N']:>3} {pr:>6} {rc:>6} {f1:>6}{flag}{note}"
        )
    s = results["stratified"]
    print(f"\npositives: {s['positives_detected']}/{s['positive_checks']} expected rules detected")
    print(f"negatives: {s['negative_false_alarms']}/{s['negative_checks']} scope-rule false alarms")
    print(
        f"aggregate (sufficient rules): P={agg['precision']} R={agg['recall']} F1={agg['f1']} "
        f"(TP={agg['TP']} FP={agg['FP']} FN={agg['FN']})"
    )
    print(f"wrote {out}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="DetectForge held-out evaluation (PLAN §17)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("verify", help="verify the frozen ruleset against the pre-registration")
    dl = sub.add_parser("draft-labels", help="draft labels.csv from a sealed execution manifest")
    dl.add_argument("manifest", help="path to eval/manifests/<campaign>.json")
    lab = sub.add_parser("lab", help="score the sealed held-out captures (owner-only; fail-closed)")
    lab.add_argument("--campaign", default="HT-15")
    lab.add_argument("--manifest", default=str(REPO_ROOT / "eval" / "manifests" / "HT-15.json"))
    lab.add_argument("--labels", default=str(LABELS_CSV))
    lab.add_argument("--out", default=str(REPO_ROOT / "eval" / "results" / "HT-15.json"))
    lab.add_argument("--pre", default=3.0, type=float, help="assoc window seconds before run start")
    lab.add_argument(
        "--post", default=30.0, type=float, help="assoc window seconds after run start"
    )
    args = ap.parse_args(argv)
    return {"verify": cmd_verify, "draft-labels": cmd_draft_labels, "lab": cmd_lab}[args.cmd](args)


if __name__ == "__main__":
    raise SystemExit(main())
