#!/usr/bin/env python3
"""ATT&CK Navigator layer generator (PLAN.md §15).

Two SEPARATE layers, pinned to the ATT&CK version in pipeline/config/attack-version.yaml:

  1. technique-execution layer (headline): colours ONLY the technique-executable scored
     identifiers by measured outcome (detected / executed-not-detected / ambiguous /
     not-executed). Safe-variant and admin runs never colour this layer.
  2. rule-path layer: rule-level. Each lab-exercisable identifier is scored by the
     fraction of its rules that are rule-path validated, with a per-identifier comment.

Inferred identifiers appear only as comments; sub-technique scores go on the exact
identifier (a parent cell for a sub-technique-only rule carries no score of its own).
Pure `build_layers`; thin CLI. Stdlib + PyYAML only.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
ATTACK_VERSION = REPO_ROOT / "pipeline" / "config" / "attack-version.yaml"

# Outcome -> Navigator colour (colour-blind-safe; documented in docs/coverage-methodology).
COLOURS = {
    "detected": "#2e7d32",  # green
    "executed-not-detected": "#c62828",  # red
    "ambiguous": "#f9a825",  # amber
    "not-executed": "#9e9e9e",  # grey
    "replay-only": "#6a1b9a",  # purple
    "untested": "#eeeeee",  # near-white
}


def load_attack_version(path: Path = ATTACK_VERSION) -> str:
    doc = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    return str((doc.get("attack") or {}).get("version", "unknown"))


def _tech_outcome(tech: str, cov: dict) -> str:
    if tech in cov.get("detected_identifiers", []):
        return "detected"
    if tech in cov.get("executed_not_detected", []):
        return "executed-not-detected"
    return "not-executed"


def build_layers(coverage_report: dict, scored_map: dict[str, str], attack_version: str) -> dict:
    """Return {'technique_execution': <layer>, 'rule_path': <layer>} (PLAN §15)."""
    tech_cov = coverage_report.get("technique_execution", {})
    rule_cov = coverage_report.get("rule_path", {})

    # --- technique-execution layer ---
    te_techniques = []
    for tech in sorted(
        set(
            cov_list(tech_cov, "detected_identifiers") + cov_list(tech_cov, "executed_not_detected")
        )
    ):
        outcome = _tech_outcome(tech, tech_cov)
        te_techniques.append(
            {
                "techniqueID": tech,
                "score": 100 if outcome == "detected" else 0,
                "color": COLOURS[outcome],
                "comment": f"technique-execution: {outcome}",
                "enabled": True,
            }
        )

    # --- rule-path layer (per identifier, fraction of its rules validated) ---
    validated = set(cov_list(rule_cov, "rule_path_validated"))
    ambiguous = set(cov_list(rule_cov, "rule_path_ambiguous"))
    by_tech: dict[str, list[str]] = {}
    for df_id, tech in scored_map.items():
        by_tech.setdefault(tech, []).append(df_id)

    def _rp_state(d: str) -> str:
        if d in validated:
            return "rule-path validated"
        return "ambiguous" if d in ambiguous else "not validated"

    rp_techniques = []
    for tech, df_ids in sorted(by_tech.items()):
        n = len(df_ids)
        v = sum(1 for d in df_ids if d in validated)
        amb = [d for d in df_ids if d in ambiguous]
        comment = "; ".join(f"{d}: {_rp_state(d)}" for d in sorted(df_ids))
        rp_techniques.append(
            {
                "techniqueID": tech,
                "score": round(100 * v / n) if n else 0,
                "color": COLOURS["ambiguous"]
                if (amb and v == 0)
                else COLOURS["detected"]
                if v
                else COLOURS["untested"],
                "comment": comment,
                "enabled": True,
            }
        )

    def layer(name, desc, techniques):
        return {
            "name": name,
            "versions": {"layer": "4.5", "navigator": "4.9.1", "attack": attack_version},
            "domain": "enterprise-attack",
            "description": desc,
            "techniques": techniques,
            "gradient": {"colors": ["#eeeeee", "#2e7d32"], "minValue": 0, "maxValue": 100},
        }

    return {
        "technique_execution": layer(
            "DetectForge — technique-execution (headline)",
            "Scored identifiers coloured by measured technique-execution detection outcome "
            "(objective-achieved runs only). PLAN §16.3.",
            te_techniques,
        ),
        "rule_path": layer(
            "DetectForge — rule-path validation (rule-level)",
            "Per identifier, the fraction of its lab-exercisable rules that are rule-path "
            "validated. NOT ATT&CK technique coverage. PLAN §16.3.",
            rp_techniques,
        ),
    }


def cov_list(cov: dict, key: str) -> list[str]:
    v = cov.get(key)
    return list(v) if isinstance(v, list) else []


def main(argv: list[str] | None = None) -> int:
    import coverage as COV  # reuse the scored map loader

    ap = argparse.ArgumentParser(description="DetectForge ATT&CK Navigator layers (PLAN §15)")
    ap.add_argument("coverage", help="coverage report JSON from metrics/coverage.py")
    ap.add_argument("--out-dir", default=str(REPO_ROOT / "purple"))
    args = ap.parse_args(argv)
    if not Path(args.coverage).exists():
        print(f"coverage report not found: {args.coverage}", file=sys.stderr)
        return 2
    report = json.loads(Path(args.coverage).read_text(encoding="utf-8"))
    layers = build_layers(report, COV.load_scored_map(), load_attack_version())
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    for key, layer in layers.items():
        p = out_dir / f"navigator-{key.replace('_', '-')}.json"
        p.write_text(json.dumps(layer, indent=2) + "\n", encoding="utf-8")
        print(f"wrote {p}")
    return 0


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    raise SystemExit(main())
