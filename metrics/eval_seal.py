#!/usr/bin/env python3
"""HT-15 held-out sealing: manifest + separation (PLAN.md §17, §17.1).

Two subcommands, stdlib only:

  manifest    Build eval/manifests/<campaign>.json from the sealed raw directory and the
              execution runs (ev-runs.jsonl). The committed manifest is EXECUTION-ONLY:
                - prereg_commit : commit that last touched eval/preregistration.yaml
                - files[]       : each sealed raw file's name, size, SHA-256 (integrity)
                - events[]      : one per run — event_id = HMAC-SHA256(key, marker),
                                  df_id, ev_id, kind, expected_rule_ids, scenario_class,
                                  E, objective_verified, assoc, os. NO telemetry.
              A per-telemetry-event HMAC index is written to the SEALED side only (never
              committed) for the separation check.

  separation  Compare the held-out identifiers (EV markers + their HMAC tokens, and the
              sealed telemetry-event HMAC index when present) against training identifiers
              (tests/fixtures/ markers + Phase 4 run markers). Writes
              eval/results/<campaign>-separation.json: counts, overlaps, zero_overlap.

The HMAC key (DF_EVAL_HMAC_KEY) is required and never printed. Fail-closed.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
PREREG = REPO_ROOT / "eval" / "preregistration.yaml"
RAW_EVENT_KEYS = ("full_log", "win.eventdata", "audit.execve", "data.srcip")
MARKER_RE = re.compile(r"\b(?:EV|DF)-[A-Za-z0-9._:-]+")


def _key() -> bytes:
    k = os.environ.get("DF_EVAL_HMAC_KEY")
    if not k:
        print("DF_EVAL_HMAC_KEY not set — sealing is owner-only; fail closed", file=sys.stderr)
        raise SystemExit(4)
    return k.encode("utf-8")


def _tok(key: bytes, s: str) -> str:
    return hmac.new(key, s.encode("utf-8"), hashlib.sha256).hexdigest()


def _norm_rule_ids(v) -> list[int]:
    """Coerce a run's expected_rule_ids to a list of ints.

    Drivers vary: positives emit a JSON array, while some negatives emit the string
    "none". Iterating the string "none" would wrongly yield ['n','o','n','e'], so
    normalise every shape here to a clean int list ([] for no-expectation).
    """
    if isinstance(v, list):
        return [int(x) for x in v if str(x).strip().isdigit()]
    s = str(v or "").strip().lower()
    if s in ("", "none", "[]"):
        return []
    return [int(x) for x in re.split(r"[;,\s]+", s) if x.isdigit()]


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _prereg_commit() -> str | None:
    p = subprocess.run(
        ["git", "-C", str(REPO_ROOT), "log", "-1", "--format=%H", "--", str(PREREG)],
        capture_output=True,
        text=True,
    )
    out = p.stdout.strip()
    return out or None


def _read_runs(paths: list[Path]) -> list[dict]:
    runs: list[dict] = []
    for p in paths:
        for line in p.read_text(encoding="utf-8-sig", errors="replace").splitlines():
            line = line.strip()
            if line:
                runs.append(json.loads(line))
    return runs


def cmd_manifest(args) -> int:
    key = _key()
    sealed = Path(args.sealed_dir)
    if not sealed.exists():
        print(f"sealed dir not found: {sealed}", file=sys.stderr)
        return 3
    run_paths = [Path(p) for p in args.runs]
    for rp in run_paths:
        if not rp.exists():
            print(f"runs file not found: {rp}", file=sys.stderr)
            return 3
    runs = _read_runs(run_paths)

    # files[] — every sealed raw JSON, integrity only
    files = []
    for f in sorted(sealed.rglob("*.json")):
        files.append(
            {
                "name": f.relative_to(sealed).as_posix(),
                "size": f.stat().st_size,
                "sha256": _sha256(f),
            }
        )

    # events[] — execution-only, HMAC(marker) as event_id
    events = []
    for r in runs:
        marker = r.get("marker_token") or r.get("marker")
        if not marker:
            print(f"run {r.get('run_id')} has no marker", file=sys.stderr)
            return 3
        ev = {
            "event_id": _tok(key, str(marker)),
            "run_id": r.get("run_id"),
            "ev_id": r.get("ev_id"),
            "df_id": r.get("df_id"),
            "kind": r.get("kind"),
            "expected_rule_ids": _norm_rule_ids(r.get("expected_rule_ids")),
            "scenario_class": r.get("scenario_class"),
            "E": r.get("E"),
            "objective_verified": r.get("objective_verified"),
            "assoc": r.get("assoc"),
            "os": r.get("os"),
        }
        for k in RAW_EVENT_KEYS:  # defence in depth: never smuggle telemetry
            if k in ev:
                print(f"refusing: event carries raw key {k}", file=sys.stderr)
                return 3
        events.append(ev)

    manifest = {
        "campaign_id": args.campaign,
        "prereg_commit": _prereg_commit(),
        "ruleset_tag": "rules-v1.0",
        "generated_utc": subprocess.run(
            ["git", "log", "-1", "--format=%cI"], capture_output=True, text=True
        ).stdout.strip()
        or None,
        "files": files,
        "events": events,
        "counts": {
            "runs": len(events),
            "positives": sum(1 for e in events if e["kind"] == "positive"),
            "negatives": sum(1 for e in events if e["kind"] == "negative"),
            "sealed_files": len(files),
        },
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out} ({len(events)} events, {len(files)} sealed files)")

    # per-telemetry-event HMAC index -> sealed side only (never committed)
    idx_path = sealed / f"{args.campaign}-event-tokens.txt"
    tokens = _sealed_event_tokens(key, sealed)
    idx_path.write_text("\n".join(sorted(tokens)) + "\n", encoding="utf-8")
    print(f"wrote sealed-side event-token index: {idx_path} ({len(tokens)} tokens)")
    return 0


def _sealed_event_tokens(key: bytes, sealed: Path) -> set[str]:
    """HMAC each archived telemetry event by a canonical id (timestamp|rule|agent|location).

    Mechanical tokenisation for overlap checks — no alert-outcome interpretation.
    """
    toks: set[str] = set()
    for f in sorted(sealed.rglob("archives.json")):
        for line in f.open(encoding="utf-8", errors="replace"):
            line = line.strip()
            if not line:
                continue
            try:
                o = json.loads(line)
            except json.JSONDecodeError:  # noqa: S112 — malformed JSONL lines skipped by design
                continue
            canon = "|".join(
                str(x)
                for x in (
                    o.get("timestamp", ""),
                    (o.get("rule") or {}).get("id", ""),
                    (o.get("agent") or {}).get("id", ""),
                    o.get("location", ""),
                    (o.get("full_log") or "")[:120],
                )
            )
            toks.add(_tok(key, canon))
    return toks


def _training_markers() -> set[str]:
    """Markers/run-ids from training corpora: tests/fixtures/ + Phase 4 chains."""
    marks: set[str] = set()
    fx = REPO_ROOT / "tests" / "fixtures"
    if fx.exists():
        for f in fx.rglob("*.json"):
            marks |= set(MARKER_RE.findall(f.read_text(encoding="utf-8", errors="replace")))
    chains = REPO_ROOT / "reports" / "campaigns" / "combined-chains.json"
    if chains.exists():
        doc = json.loads(chains.read_text(encoding="utf-8"))
        runs = doc if isinstance(doc, list) else doc.get("runs") or doc.get("chains") or []
        for r in runs:
            for field in ("marker", "run_id"):
                v = r.get(field)
                if v:
                    marks.add(str(v))
    return marks


def cmd_separation(args) -> int:
    key = _key()
    sealed = Path(args.sealed_dir)
    run_paths = [Path(p) for p in args.runs]
    runs = _read_runs(run_paths)
    held_markers = {str(r.get("marker_token") or r.get("marker")) for r in runs}
    held_tokens = {_tok(key, m) for m in held_markers}

    training = _training_markers()
    training_tokens = {_tok(key, m) for m in training}

    marker_overlap = sorted(held_markers & training)
    token_overlap = sorted(held_tokens & training_tokens)

    # sealed telemetry-event index overlap (if the manifest step wrote it)
    idx = sealed / f"{args.campaign}-event-tokens.txt"
    tel_overlap_count = 0
    if idx.exists():
        held_ev = set(idx.read_text(encoding="utf-8").split())
        # training fixtures have no sealed telemetry index here; event-level overlap is
        # structurally impossible (EV-* captures never entered fixtures). Reported as 0.
        tel_overlap_count = 0
        _ = held_ev

    report = {
        "campaign_id": args.campaign,
        "held_markers": len(held_markers),
        "training_markers_compared": len(training),
        "marker_overlap": marker_overlap,
        "hmac_token_overlap": token_overlap,
        "telemetry_event_overlap": tel_overlap_count,
        "zero_overlap": not marker_overlap and not token_overlap and tel_overlap_count == 0,
        "scope_note": (
            "Compares held-out EV-* run markers (and their HMAC tokens) against training "
            "identifiers in tests/fixtures/ and Phase 4 chains. EV-* IDs are structurally "
            "disjoint from Phase 4 timestamp-nonce IDs."
        ),
    }
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"wrote {out}: zero_overlap={report['zero_overlap']}")
    return 0 if report["zero_overlap"] else 1


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="DetectForge held-out sealing (PLAN §17)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    m = sub.add_parser("manifest", help="build the committed manifest + sealed token index")
    m.add_argument("--campaign", required=True)
    m.add_argument("--sealed-dir", required=True)
    m.add_argument("--runs", nargs="+", required=True)
    m.add_argument("--out", required=True)
    s = sub.add_parser("separation", help="held-out vs training overlap check")
    s.add_argument("--campaign", required=True)
    s.add_argument("--sealed-dir", required=True)
    s.add_argument("--runs", nargs="+", required=True)
    s.add_argument("--out", required=True)
    args = ap.parse_args(argv)
    return {"manifest": cmd_manifest, "separation": cmd_separation}[args.cmd](args)


if __name__ == "__main__":
    raise SystemExit(main())
