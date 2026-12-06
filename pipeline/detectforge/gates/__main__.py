"""Gate runner CLI (PLAN.md §13.1). Executes at HT-08 against the live manager.

  python -m detectforge.gates --manager-url https://127.0.0.1:55000 \
         --samples <dir> --expectations eval/gate-expectations.yaml --out docs/evidence/gates

Without a reachable manager and real lab samples the gates CANNOT run, so this
prints a PENDING notice and exits 3 rather than inventing a result. The pure
evaluation logic (gates.py, logtest.py) is unit-tested now; only live execution
is deferred to the operator step.
"""

from __future__ import annotations

import argparse
import sys


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Run G1/G2/G3 gates against a live manager")
    ap.add_argument("--manager-url", help="Wazuh API base, e.g. https://127.0.0.1:55000")
    ap.add_argument("--samples", help="directory of real lab event samples (HT-08)")
    ap.add_argument("--expectations", help="YAML of per-sample decoder/rule expectations")
    ap.add_argument("--out", default="docs/evidence/gates", help="evidence output directory")
    args = ap.parse_args(argv)

    if not (args.manager_url and args.samples and args.expectations):
        print(
            "GATES PENDING — G1/G2/G3 require a live 4.14.11 manager and real lab "
            "samples (HT-08). Provide --manager-url, --samples and --expectations.\n"
            "Evidence will be written to docs/evidence/gates/ and recorded in ADR-0005.",
            file=sys.stderr,
        )
        return 3

    # Live path (HT-08): build a logtest session client, replay each sample,
    # parse with gates.logtest, evaluate with gates.gates, write per-source
    # verdicts + raw transcripts under --out. Intentionally not stubbed with
    # fake results: it is wired at the operator step when the manager exists.
    print(
        "Live gate execution is wired at HT-08 (manager + samples present). "
        "This build ships the tested evaluation logic only.",
        file=sys.stderr,
    )
    return 3


if __name__ == "__main__":
    raise SystemExit(main())
