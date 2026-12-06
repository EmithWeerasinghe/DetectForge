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
  lab           — recompute + diff committed results; needs the sealed dataset AND the
                  HMAC key. Without the dataset: `SEALED DATASET NOT PRESENT`. With the
                  dataset but no key: the owner-only message. (The recompute+diff is
                  completed in Phase 5; here it verifies prerequisites and reports.)

Stdlib + PyYAML only. Raw telemetry is never read or written by this module.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import os
import subprocess
import sys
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
    import json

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


def cmd_lab(_args) -> int:
    lab_dir = os.environ.get("DF_LAB_DIR")
    sealed = Path(lab_dir) / "eval-sealed" if lab_dir else None
    if not (sealed and sealed.exists() and any(sealed.iterdir())):
        print("SEALED DATASET NOT PRESENT", file=sys.stderr)
        return 3
    if not os.environ.get("DF_EVAL_HMAC_KEY"):
        print(
            "EVAL HMAC KEY NOT PRESENT — lab metric reproduction is owner-only; "
            "run eval-verify for integrity",
            file=sys.stderr,
        )
        return 4
    # Prerequisites hold; the full recompute + diff against eval/results/ is exercised
    # in Phase 5 (HT-15) against the sealed dataset.
    print(
        "LAB RECOMPUTE PENDING — prerequisites met; completed in Phase 5 (HT-15).", file=sys.stderr
    )
    return 3


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="DetectForge held-out evaluation (PLAN §17)")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("verify", help="verify the frozen ruleset against the pre-registration")
    dl = sub.add_parser("draft-labels", help="draft labels.csv from a sealed execution manifest")
    dl.add_argument("manifest", help="path to eval/manifests/<campaign>.json")
    sub.add_parser("lab", help="recompute + diff committed results (owner-only; fail-closed)")
    args = ap.parse_args(argv)
    return {"verify": cmd_verify, "draft-labels": cmd_draft_labels, "lab": cmd_lab}[args.cmd](args)


if __name__ == "__main__":
    raise SystemExit(main())
