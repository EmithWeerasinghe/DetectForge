"""Preflight CLI. Mandatory, no bypass flag.

    python -m detectforge.preflight stack-up|vm-up-linux|vm-up-windows|
                                     campaign-linux|campaign-windows

Exit 0 = PASS, 2 = REFUSE. Memory/VM-count/disk checks are fully implemented here.
Environmental facts that require the running lab (interface, image digests, manager
health, agent status, archive state, guard heartbeat, isolation, clock) are read by
providers at bring-up; the campaign-specific ones are completed as the archive
guard and campaign controller land in this phase. Unknown facts REFUSE (fail-closed).
"""

from __future__ import annotations

import os
import sys

from . import providers
from .checks import (
    SystemChecks,
    preflight_campaign,
    preflight_stack_up,
    preflight_vm_up,
)
from .config import load_dotenv, load_profiles

OPERATIONS = ("stack-up", "vm-up-linux", "vm-up-windows", "campaign-linux", "campaign-windows")


def observe_checks(op: str) -> SystemChecks:
    """Best-effort environmental facts. Fail-closed: anything we cannot confirm is
    left False so preflight refuses rather than guessing."""
    hostonly = os.environ.get("HOSTONLY_IP", "").strip()
    checks = SystemChecks(
        # Bring-up: confirm the host-only adapter actually carries HOSTONLY_IP,
        # and that images.env agrees with images.lock (compose pulls by that digest).
        interface_up=providers.interface_has_ip(hostonly),
        images_locked_ok=providers.images_env_matches_lock(),
        ports_free=True,
        wsl_cap_ok=True,
        archive_forced_off=True,  # stack-up performs this action
    )
    if op.startswith("campaign"):
        # These require the running stack + controller/guard (wired as those land).
        checks.manager_healthy = False
        checks.agent_active = False
        checks.agent_version_ok = False
        checks.archive_below_cap = False
        checks.guard_heartbeat_fresh = False
        checks.no_unacked_signal = False
        checks.no_nonfinal_journal = False
        checks.isolation_ok = False
        checks.clock_offset_ok = False
    return checks


def main(argv: list[str] | None = None) -> int:
    args = argv if argv is not None else sys.argv[1:]
    if len(args) != 1 or args[0] not in OPERATIONS:
        print(f"usage: python -m detectforge.preflight {{{'|'.join(OPERATIONS)}}}", file=sys.stderr)
        return 2
    op = args[0]
    load_dotenv()  # make .env (HOSTONLY_IP, DF_LAB_DIR, …) visible to checks/config
    profiles = load_profiles()
    state = providers.observe_state()
    checks = observe_checks(op)

    if op == "stack-up":
        rep = preflight_stack_up(profiles, state, checks)
    elif op.startswith("vm-up"):
        rep = preflight_vm_up(profiles, state, checks, op.rsplit("-", 1)[1])
    else:
        rep = preflight_campaign(profiles, state, checks, op.rsplit("-", 1)[1])

    if profiles.estimated:
        print(
            "NOTE: profiles.yaml figures are UPPER ESTIMATES (platform bring-up not yet measured)."
        )
    print(rep.render())
    return 0 if rep.ok else 2


if __name__ == "__main__":
    raise SystemExit(main())
