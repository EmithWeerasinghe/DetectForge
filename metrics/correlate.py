#!/usr/bin/env python3
"""Evidence-chain correlation (PLAN.md §16.1-16.2).

Applies purple/evidence-spec.yaml to each run and computes the five-stage chain
E -> I -> Dc -> R -> D, then attributes an E=success, D=not_alerted run to exactly
one gap class. The association and stage logic are PURE functions (tested offline);
reading raw evidence from DF_LAB_DIR is a thin wrapper (`load_raw`, live only). The R
stage is supplied by metrics/replay_runs.py (replay + fidelity), never inferred here.

Field paths in evidence-spec use the Wazuh decoder field names (field-mappings.yaml):
win.eventdata.* and audit.* decode UNDER the event's `data` object, while data.srcip is
already rooted there. `_get` tries the dotted path from the root and, failing that, under
`data`, so both spellings resolve against real alerts.json/archives.json objects.

Raw telemetry is held only in memory; only sanitised results are written (the export +
sanitise step owns redaction, PLAN §9.3). Stdlib + PyYAML only.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_SPEC = REPO_ROOT / "purple" / "evidence-spec.yaml"

# --- stage value vocabularies (PLAN §16.1) ---
E_VALUES = ("success", "failed", "blocked", "unknown")
I_VALUES = ("ingested", "not_ingested", "ambiguous")
DC_VALUES = ("decoded", "not_decoded")
R_VALUES = ("rule_matches", "rule_no_match", "not_replayable", "ambiguous")
D_VALUES = ("alerted", "not_alerted", "ambiguous")

# --- gap classes (PLAN §16.1) ---
COLLECTION_GAP = "collection_gap"
DECODING_GAP = "decoding_gap"
LOGIC_GAP = "logic_gap"
RUNTIME_GAP = "runtime_gap"
UNATTRIBUTED = "unattributed_not_replayable"
UNVERIFIABLE = "unverifiable_ambiguous"
DETECTED = "detected"
NOT_CLASSIFIED = "not_classified"  # E != success (outside classification)


def load_spec(path: Path = EVIDENCE_SPEC) -> dict:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    return data.get("rules", {})


def _get(event: dict, dotted: str):
    """Resolve a dotted field path from the event root, else under `data`."""
    for base in (event, event.get("data", {}) if isinstance(event, dict) else {}):
        cur = base
        ok = True
        for part in dotted.split("."):
            if isinstance(cur, dict) and part in cur:
                cur = cur[part]
            else:
                ok = False
                break
        if ok:
            return cur
    return None


def _alert_rule_id(alert: dict) -> str | None:
    rid = _get(alert, "rule.id")
    return str(rid) if rid is not None else None


# --------------------------------------------------------------- association


def _marker_candidates(events: list[dict], spec: dict, marker: str) -> list[dict]:
    """Events whose marker_location field contains the run marker.

    The marker passed in is the bare run_id (e.g. 20261210134530-906660440), not the
    display form DF-<run_id>: the wrappers embed the run_id inside scenario-specific names
    (DFTest-<run_id> Run value / task, DFTestSvc-<run_id> service, DF-<run_id>.b64 file),
    all of which contain the run_id, so matching the run_id unifies them. W01's marker is
    only inside its base64 payload and is intentionally not literally present (documented).
    """
    loc = spec.get("marker_location")
    if not loc or loc == "none":
        return []
    out = []
    for ev in events:
        val = _get(ev, loc)
        if isinstance(val, str) and marker in val:
            out.append(ev)
    return out


def _within_window(events: list[dict], start_epoch: float | None, window_s) -> list[dict]:
    """Keep events whose timestamp is within [start, start+window_s]. If the run start or
    the window is unknown, or an event has no parseable timestamp, the event is kept
    (fail-open) so a missing timestamp never silently drops a real association."""
    if start_epoch is None or not window_s:
        return events
    hi = start_epoch + float(window_s)
    out = []
    for ev in events:
        ts = _parse_ts(_get(ev, "timestamp"))
        if ts is None or (start_epoch - 2.0) <= ts <= hi:
            out.append(ev)
    return out


def _attr_candidates(events: list[dict], spec: dict) -> list[dict]:
    """Events matching ALL window_attributes (case-insensitive string compare)."""
    attrs = spec.get("attributes") or {}
    if not attrs:
        return []
    out = []
    for ev in events:
        if all(
            str(_get(ev, k)).lower() == str(v).lower() and _get(ev, k) is not None
            for k, v in attrs.items()
        ):
            out.append(ev)
    return out


def associate(events: list[dict], spec: dict, marker: str) -> tuple[dict | None, bool]:
    """Return (candidate, ambiguous). (PLAN §16.2)

    marker (strong): the per-run marker is globally unique, so EVERY matching record
    belongs to this run. Multiple records of one run (auditd emits several per action;
    a wrapper's create+delete both carry the id) are one logical hit, never ambiguous —
    we return the earliest by timestamp as the representative (so MTTD is time-to-first).

    window_attributes (weak): attributes are not run-unique, so a single candidate is
    required and >=2 is genuinely ambiguous (valid only under the scheduler's run spacing)."""
    method = spec.get("association", "marker")
    if method == "marker":
        cands = _marker_candidates(events, spec, marker)
        if not cands:
            return None, False
        earliest = min(cands, key=lambda e: (_parse_ts(_get(e, "timestamp")) or float("inf")))
        return earliest, False
    cands = _attr_candidates(events, spec)
    if len(cands) == 1:
        return cands[0], False
    if len(cands) >= 2:
        return None, True
    return None, False


# --------------------------------------------------------------- stages


def ingestion_stage(
    archives: list[dict], spec: dict, marker: str, start_epoch: float | None = None
) -> tuple[str, dict | None]:
    win = _within_window(archives, start_epoch, spec.get("ingestion_window_s"))
    cand, ambiguous = associate(win, spec, marker)
    if ambiguous:
        return "ambiguous", None
    if cand is None:
        return "not_ingested", None
    return "ingested", cand


def decoding_stage(archived_event: dict | None, spec: dict) -> str:
    if archived_event is None:
        return "not_decoded"
    if _get(archived_event, "decoder.name") != spec.get("expected_decoder"):
        return "not_decoded"
    for fieldname in spec.get("required_fields", []):
        if _get(archived_event, fieldname) is None:
            return "not_decoded"
    return "decoded"


def detection_stage(
    alerts: list[dict], spec: dict, marker: str, start_epoch: float | None = None
) -> tuple[str, dict | None]:
    rule_ids = {str(r) for r in spec.get("rule_ids", [])}
    # restrict to this rule's alerts, within the detection window, then associate
    mine = [a for a in alerts if _alert_rule_id(a) in rule_ids]
    mine = _within_window(mine, start_epoch, spec.get("detection_window_s"))
    cand, ambiguous = associate(mine, spec, marker)
    if ambiguous:
        return "ambiguous", None
    return ("alerted", cand) if cand is not None else ("not_alerted", None)


def _parse_ts(value: str | None) -> float | None:
    """Parse an ISO-8601 timestamp (Wazuh alert.timestamp or run.start_utc) to epoch s."""
    if not value or not isinstance(value, str):
        return None
    from datetime import datetime

    v = value.strip().replace("Z", "+00:00")
    # Wazuh writes +0530 (no colon); normalise to +05:30 for fromisoformat.
    if len(v) >= 5 and v[-5] in "+-" and v[-3] != ":":
        v = v[:-2] + ":" + v[-2:]
    try:
        return datetime.fromisoformat(v).timestamp()
    except ValueError:
        return None


def classify(e: str, i: str, dc: str, r: str, d: str) -> str:
    """Attribute an E=success run to one gap class (PLAN §16.1)."""
    if e != "success":
        return NOT_CLASSIFIED
    if d == "alerted":
        return DETECTED
    if "ambiguous" in (i, r, d):
        return UNVERIFIABLE
    if i == "not_ingested":
        return COLLECTION_GAP
    if i == "ingested" and dc == "not_decoded":
        return DECODING_GAP
    if dc == "decoded" and r == "not_replayable":
        return UNATTRIBUTED
    if dc == "decoded" and r == "rule_no_match":
        return LOGIC_GAP
    if r == "rule_matches" and d == "not_alerted":
        return RUNTIME_GAP
    return UNVERIFIABLE


@dataclass
class ChainResult:
    run_id: str
    df_id: str
    scenario_class: str
    technique_objective_achieved: bool
    E: str  # noqa: E741 - PLAN §16.1 stage names E/I/Dc/R/D are the canonical output keys
    I: str  # noqa: E741
    Dc: str
    R: str
    D: str
    gap_class: str
    matched_rule_id: str | None = None
    decoder_name: str | None = None
    association: str = "marker"
    ingested_event_present: bool = False
    latency_s: float | None = None
    latency_excluded: bool = False
    notes: list[str] = field(default_factory=list)


def evidence_chain(
    run: dict,
    archives: list[dict],
    alerts: list[dict],
    spec: dict,
    *,
    replay_r: str | None = None,
) -> ChainResult:
    """Compute the full chain for one run. `replay_r` is R from metrics/replay_runs.py;
    if the rule is declared non-replayable, R = not_replayable regardless."""
    # Search token is the string the run leaves IN the telemetry. Default: the bare run_id,
    # embedded in every scenario artifact (DFTest-/DFTestSvc-/DF-…). A run may override with
    # `marker_token` where the run_id is not literally present — e.g. W01, whose only marker
    # is the per-run base64 payload on the command line (plaintext run_id absent by design).
    token = (
        str(run.get("marker_token") or "").strip()
        or str(run.get("run_id") or "").strip()
        or (run.get("marker") or "")
    )
    start_epoch = _parse_ts(run.get("start_utc"))
    e = run.get("E", "unknown")
    declared = bool(run.get("technique_objective_declared"))
    verified = bool(run.get("technique_objective_verified"))
    objective_achieved = declared and verified

    i, arch_ev = ingestion_stage(archives, spec, token, start_epoch)
    dc = decoding_stage(arch_ev, spec)
    if not spec.get("replayable", False):
        r = "not_replayable"
    elif replay_r is not None:
        r = replay_r
    else:
        r = "not_replayable"
    d, d_alert = detection_stage(alerts, spec, token, start_epoch)
    gap = classify(e, i, dc, r, d)

    res = ChainResult(
        run_id=str(run.get("run_id", "")),
        df_id=str(run.get("df_id", "")),
        scenario_class=run.get("scenario_class", spec.get("scenario_class", "")),
        technique_objective_achieved=objective_achieved,
        E=e,
        I=i,
        Dc=dc,
        R=r,
        D=d,
        gap_class=gap,
        matched_rule_id=_alert_rule_id(d_alert) if d_alert else None,
        decoder_name=_get(arch_ev, "decoder.name") if arch_ev else None,
        association=spec.get("association", "marker"),
        ingested_event_present=arch_ev is not None,
    )
    # Latency only for E=success & D=alerted with a unique/strong association (PLAN §16.3).
    clock_bad = run.get("clock_offset_s") is not None and abs(float(run["clock_offset_s"])) > 2
    if e == "success" and d == "alerted" and d_alert is not None:
        if clock_bad:
            res.latency_excluded = True
            res.notes.append("clock_offset>2s (excluded from latency)")
        else:
            start = _parse_ts(run.get("start_utc"))
            alert_ts = _parse_ts(_get(d_alert, "timestamp"))
            if start is not None and alert_ts is not None:
                res.latency_s = round(alert_ts - start, 3)
            else:
                res.notes.append("latency unavailable (missing/invalid timestamp)")
    if run.get("isolation_ok") is False:
        res.notes.append("isolation_check_failed")
    return res


# --------------------------------------------------------------- live IO wrapper


def _read_jsonl(path: Path) -> list[dict]:
    out = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            out.append(json.loads(line))
    return out


def load_raw(campaign_dir: Path) -> tuple[list[dict], list[dict], list[dict]]:
    """Live only: read runs.jsonl, archives.json, alerts.json from DF_LAB_DIR.
    Returns (runs, archives, alerts). Held in memory; never written back."""
    runs = _read_jsonl(campaign_dir / "runs.jsonl")
    archives = _read_jsonl(campaign_dir / "archives.json")
    alerts = _read_jsonl(campaign_dir / "alerts.json")
    return runs, archives, alerts


def correlate_campaign(
    campaign_dir: Path, spec_rules: dict, replay_by_run: dict[str, str] | None = None
) -> list[ChainResult]:
    runs, archives, alerts = load_raw(campaign_dir)
    replay_by_run = replay_by_run or {}
    results = []
    for run in runs:
        df_id = str(run.get("df_id", ""))
        spec = spec_rules.get(df_id)
        if spec is None:
            continue  # not a lab-exercisable rule (e.g. W02/W05 replay-only)
        results.append(
            evidence_chain(
                run,
                archives,
                alerts,
                spec,
                replay_r=replay_by_run.get(str(run.get("run_id"))),
            )
        )
    return results


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="DetectForge evidence-chain correlation (PLAN §16.1)")
    ap.add_argument("campaign", help="campaign id under %DF_LAB_DIR%/evidence-raw/")
    ap.add_argument("--out", help="write sanitised chain results JSON here", default=None)
    ap.add_argument(
        "--replay",
        help="merge R from a replay_runs.py results JSON (evidence/<campaign>/replay-results.json)",
        default=None,
    )
    args = ap.parse_args(argv)
    lab_dir = os.environ.get("DF_LAB_DIR")
    if not lab_dir:
        print("DF_LAB_DIR not set (live-only tool)", file=sys.stderr)
        return 2
    campaign_dir = Path(lab_dir) / "evidence-raw" / args.campaign
    if not campaign_dir.exists():
        print(f"campaign dir not found: {campaign_dir}", file=sys.stderr)
        return 2
    replay_by_run = None
    if args.replay:
        rp = json.loads(Path(args.replay).read_text(encoding="utf-8"))
        replay_by_run = {str(r.get("run_id")): r.get("R") for r in rp.get("runs", []) if r.get("R")}
    results = correlate_campaign(campaign_dir, load_spec(), replay_by_run)
    payload = {"campaign": args.campaign, "runs": [asdict(r) for r in results]}
    if args.out:
        Path(args.out).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {args.out} ({len(results)} runs)")
    else:
        print(json.dumps(payload, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
