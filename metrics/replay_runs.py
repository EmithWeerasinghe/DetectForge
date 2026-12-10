#!/usr/bin/env python3
"""R-stage replay with fidelity check and HMAC (PLAN.md §16.1-16.2).

For each REPLAYABLE run (Linux, G2 PASS), the raw archived event is reconstructed per
the evidence spec and replayed through the LOCAL manager's logtest API against the same
deployed ruleset hash. A result is valid ONLY if the fidelity check passes: the replayed
decoder name and every required field value must exactly equal what archives.json recorded
for that event. Otherwise R = not_replayable (never inferred). Windows rules are
replayable:false by declaration (G1), so they are skipped here and stay not_replayable.

Raw events are read from DF_LAB_DIR and held only in memory. The committed result records
an HMAC-SHA256 of the raw event (keyed by DF_EVIDENCE_HMAC_KEY in .env), never the event
itself. The reconstruction, fidelity and HMAC helpers are PURE (tested offline); the
logtest transport is live only. Stdlib + PyYAML; requests only on the live path.
"""

from __future__ import annotations

import argparse
import hashlib
import hmac
import json
import os
import sys
from pathlib import Path

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import correlate as _C  # noqa: E402  (shared, tested association + windowing)

REPO_ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_SPEC = REPO_ROOT / "purple" / "evidence-spec.yaml"


def _get(obj: dict, dotted: str):
    for base in (obj, obj.get("data", {}) if isinstance(obj, dict) else {}):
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


def load_spec(path: Path = EVIDENCE_SPEC) -> dict:
    return (yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}).get("rules", {})


# --------------------------------------------------------------- pure helpers


def reconstruct(archived_event: dict, archives: list[dict], spec: dict) -> list[str]:
    """Return the raw log line(s) to replay (PLAN §16.2 replay_event_source).

    - full_log / syslog: the single original line.
    - full_log / audit: ALL records sharing this event's audit.id, in original order.
    Returns [] if the representation is missing (-> caller records not_replayable)."""
    if spec.get("replay_event_source") != "full_log":
        return []  # win_json is G1-declared not_replayable; nothing to reconstruct
    if spec.get("log_format") == "audit":
        aid = _get(archived_event, "audit.id")
        if aid is None:
            fl = _get(archived_event, "full_log")
            return [fl] if isinstance(fl, str) else []
        records = [
            (idx, _get(e, "full_log"))
            for idx, e in enumerate(archives)
            if _get(e, "audit.id") == aid and isinstance(_get(e, "full_log"), str)
        ]
        return [fl for _, fl in sorted(records)]
    fl = _get(archived_event, "full_log")
    return [fl] if isinstance(fl, str) else []


def fidelity_ok(replayed_output: dict, archived_event: dict, spec: dict) -> tuple[bool, str]:
    """Compare the logtest replay decode against the archived decode (PLAN §16.2).

    `replayed_output` is the logtest response's `data.output` object. The decoder name and
    every required field value must match the archived event exactly."""
    want_decoder = spec.get("expected_decoder")
    got_decoder = _get(replayed_output, "decoder.name")
    arch_decoder = _get(archived_event, "decoder.name")
    if got_decoder != want_decoder:
        return False, f"replay decoder {got_decoder!r} != expected {want_decoder!r}"
    if arch_decoder != want_decoder:
        return False, f"archived decoder {arch_decoder!r} != expected {want_decoder!r}"
    for f in spec.get("required_fields", []):
        a = _get(archived_event, f)
        b = _get(replayed_output, f)
        if a is None:
            return False, f"archived event missing required field {f}"
        if str(a) != str(b):
            return False, f"field {f} differs: archived {a!r} vs replay {b!r}"
    return True, "fidelity OK"


def hmac_token(raw_event: dict, key: str) -> str:
    """HMAC-SHA256 of the canonical raw-event JSON, keyed by the local secret."""
    msg = json.dumps(raw_event, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hmac.new(key.encode("utf-8"), msg, hashlib.sha256).hexdigest()


def r_value_from_match(matched_rule_ids: set[str], expected_rule_ids: set[str]) -> str:
    """rule_matches iff one of the rule's expected ids fired in the replay; else rule_no_match."""
    return "rule_matches" if (matched_rule_ids & expected_rule_ids) else "rule_no_match"


# --------------------------------------------------------------- live driver


def _ruleset_hash() -> str | None:
    xml = REPO_ROOT / "build" / "wazuh" / "detectforge_rules.xml"
    if not xml.exists():
        xml = REPO_ROOT / "tests" / "golden" / "detectforge_rules.xml"
    return hashlib.sha256(xml.read_bytes()).hexdigest() if xml.exists() else None


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="DetectForge R-stage replay (PLAN §16.2, live)")
    ap.add_argument("campaign", help="campaign id under %DF_LAB_DIR%/evidence-raw/")
    ap.add_argument("--base-url", default="https://127.0.0.1:55000")
    ap.add_argument("--user", default=os.environ.get("WAZUH_API_USER", "wazuh"))
    ap.add_argument("--ca", default=None, help="CA bundle for the manager cert")
    args = ap.parse_args(argv)

    lab_dir = os.environ.get("DF_LAB_DIR")
    if not lab_dir:
        print("DF_LAB_DIR not set (live-only tool)", file=sys.stderr)
        return 2
    key = os.environ.get("DF_EVIDENCE_HMAC_KEY")
    if not key:
        print("DF_EVIDENCE_HMAC_KEY not set — refusing to write unkeyed results", file=sys.stderr)
        return 2
    password = os.environ.get("WAZUH_API_PASSWORD", "wazuh")

    campaign_dir = Path(lab_dir) / "evidence-raw" / args.campaign
    runs = [
        json.loads(x)
        for x in (campaign_dir / "runs.jsonl").read_text("utf-8").splitlines()
        if x.strip()
    ]
    archives = [
        json.loads(x)
        for x in (campaign_dir / "archives.json").read_text("utf-8").splitlines()
        if x.strip()
    ]
    spec_rules = load_spec()

    from pipeline.detectforge.replay.client import WazuhLogtestClient  # live import

    client = WazuhLogtestClient(args.base_url, args.user, password, verify=args.ca or False)
    results = []
    for run in runs:
        spec = spec_rules.get(str(run.get("df_id", "")))
        if spec is None or not spec.get("replayable", False):
            continue  # Windows / non-lab rules: not_replayable by declaration
        # Associate the raw event with the SAME tested logic correlate uses: a unique
        # marker matches this run however many records carry it (auditd emits several per
        # action); window_attributes needs a single in-window candidate. Windowed first.
        marker = (
            str(run.get("marker_token") or "").strip()
            or str(run.get("run_id") or "").strip()
            or (run.get("marker") or "")
        )
        start_epoch = _C._parse_ts(run.get("start_utc"))
        win = _C._within_window(archives, start_epoch, spec.get("ingestion_window_s"))
        arch_ev, ambiguous = _C.associate(win, spec, marker)
        if arch_ev is None:
            results.append(
                {
                    "run_id": run.get("run_id"),
                    "R": "not_replayable",
                    "reason": "ambiguous association" if ambiguous else "no candidate event",
                }
            )
            continue
        logs = reconstruct(arch_ev, archives, spec)
        if not logs:
            results.append(
                {
                    "run_id": run.get("run_id"),
                    "R": "not_replayable",
                    "reason": "no replayable representation",
                }
            )
            continue
        # Raw logtest (not the parsed LogtestResult): fidelity needs the decoded field
        # values in data.output. Thread the session token across a correlation set, and
        # always delete the token (session hygiene, PLAN §13.3).
        resp = None
        token = None
        try:
            for line in logs:
                resp = client.logtest(line, spec["log_format"], spec["location"], token)
                token = resp.get("data", {}).get("token", token)
        finally:
            if token:
                client.delete_session(token)
        output = (resp or {}).get("data", {}).get("output", {})
        ok, reason = fidelity_ok(output, arch_ev, spec)
        if not ok:
            results.append({"run_id": run.get("run_id"), "R": "not_replayable", "reason": reason})
            continue
        fired = {str(_get(output, "rule.id"))} if _get(output, "rule.id") else set()
        r = r_value_from_match(fired, {str(x) for x in spec.get("rule_ids", [])})
        results.append(
            {
                "run_id": run.get("run_id"),
                "df_id": run.get("df_id"),
                "R": r,
                "matched_rule_id": _get(output, "rule.id"),
                "decoder_name": _get(output, "decoder.name"),
                "ruleset_sha256": _ruleset_hash(),
                "fidelity": "ok",
                "event_hmac": hmac_token(arch_ev, key),
            }
        )

    out_dir = REPO_ROOT / "evidence" / args.campaign
    out_dir.mkdir(parents=True, exist_ok=True)
    out = out_dir / "replay-results.json"
    out.write_text(
        json.dumps({"campaign": args.campaign, "runs": results}, indent=2) + "\n", "utf-8"
    )
    print(f"wrote {out} ({len(results)} replayed)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
