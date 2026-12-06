"""Regression gate CLI (PLAN.md §13.5). Live path (CI after HT-09).

  python -m detectforge.report.regression_cli reports/replay-results.json

Loads the current results map and the committed baseline, writes
reports/regression-report.md, and exits non-zero on any regression or new failure.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from detectforge.compile.compiler import REPO_ROOT
from detectforge.report.regression import diff, gate_failed, load_results, render_markdown

BASELINE = REPO_ROOT / "reports" / "baseline" / "detection-results.json"
REPORT_MD = REPO_ROOT / "reports" / "regression-report.md"


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    write_baseline = "--write-baseline" in argv
    positional = [a for a in argv if not a.startswith("--")]
    if not positional:
        print("usage: regression_cli <current-results.json> [--write-baseline]", file=sys.stderr)
        return 2
    current_doc = json.loads(Path(positional[0]).read_text("utf-8"))
    current = current_doc.get("results", current_doc)

    if write_baseline:
        # Explicit, reviewed re-baseline (PLAN §13.5): overwrite only on request.
        doc = {
            "status": "measured",
            "generated_utc": current_doc.get("generated_utc"),
            "ruleset_sha256": current_doc.get("ruleset_sha256"),
            "results": current,
        }
        BASELINE.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        print(f"wrote baseline {BASELINE} ({len(current)} entries)")
        return 0

    baseline = load_results(BASELINE)
    d = diff(baseline, current)
    REPORT_MD.parent.mkdir(parents=True, exist_ok=True)
    REPORT_MD.write_text(render_markdown(current, d), encoding="utf-8")
    print(
        f"regressions={len(d['regressions'])} new_failures={len(d['new_failures'])} "
        f"fixed={len(d['fixed'])}"
    )
    return 1 if gate_failed(d) else 0


if __name__ == "__main__":
    raise SystemExit(main())
