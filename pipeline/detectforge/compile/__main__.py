"""DetectForge compile CLI (PLAN.md §5, §13.5).

  python -m detectforge.compile            # compile -> build/wazuh/detectforge_rules.xml
  python -m detectforge.compile --check    # compile twice; fail unless byte-identical
  python -m detectforge.compile --stdout   # print the ruleset, write nothing

Fail-closed: any CompileError prints to stderr and exits non-zero with no output.
"""

from __future__ import annotations

import argparse
import sys

from detectforge.compile.compiler import REPO_ROOT, compile_all, sha256_text
from detectforge.compile.errors import CompileError

OUT_PATH = REPO_ROOT / "build" / "wazuh" / "detectforge_rules.xml"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Compile Sigma rules to Wazuh XML")
    ap.add_argument("--check", action="store_true", help="compile twice and verify determinism")
    ap.add_argument("--stdout", action="store_true", help="print to stdout, write no file")
    args = ap.parse_args(argv)

    try:
        xml = compile_all()
        if args.check:
            again = compile_all()
            if xml != again:
                print("DETERMINISM FAILURE: two compiles differ", file=sys.stderr)
                return 1
    except CompileError as exc:
        print(f"compile failed: {exc}", file=sys.stderr)
        return 2

    digest = sha256_text(xml)
    if args.stdout:
        sys.stdout.write(xml)
        return 0

    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    OUT_PATH.write_text(xml, encoding="utf-8", newline="\n")
    print(f"wrote {OUT_PATH} ({len(xml)} bytes)")
    print(f"sha256 {digest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
