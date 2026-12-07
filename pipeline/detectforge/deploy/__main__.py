"""`python -m detectforge.deploy` -- deploy the compiled ruleset with rollback.

  python -m detectforge.deploy [--container NAME] [--src build/wazuh/detectforge_rules.xml]

Exit codes: 0 deployed; 4 rejected by analysisd; 5 rolled back (unhealthy with
new rules); 1 unrecoverable (DeployError).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .deploy import DEFAULT_CONTAINER, DEFAULT_SRC, DeployError, deploy


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Deploy DetectForge rules to the live manager")
    ap.add_argument("--container", default=DEFAULT_CONTAINER)
    ap.add_argument("--src", type=Path, default=DEFAULT_SRC)
    ap.add_argument("--health-timeout", type=int, default=90)
    args = ap.parse_args(argv)

    try:
        res = deploy(container=args.container, src=args.src, health_timeout_s=args.health_timeout)
    except DeployError as e:
        print(f"DEPLOY ERROR: {e}", file=sys.stderr)
        return 1

    print(json.dumps(res, indent=2))
    return {"deployed": 0, "rejected": 4, "rolled_back": 5}.get(res["status"], 1)


if __name__ == "__main__":
    raise SystemExit(main())
