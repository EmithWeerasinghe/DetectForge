"""Per-operation preflight (PLAN.md §10.2). Composes VM-count rules, the combined
memory model and environmental checks into a pass/fail Report. Environmental facts
arrive via `SystemChecks` (filled by providers; set directly in tests)."""

from __future__ import annotations

from dataclasses import dataclass, field

from .model import Profiles, SystemState, evaluate_memory

ENDPOINTS = ("linux", "windows")


@dataclass
class SystemChecks:
    images_locked_ok: bool = True
    interface_up: bool = True
    ports_free: bool = True
    wsl_cap_ok: bool = True
    archive_forced_off: bool = True  # stack-up forces logall_json off + prune
    manager_healthy: bool = True
    agent_active: bool = True
    agent_version_ok: bool = True
    archive_below_cap: bool = True
    guard_heartbeat_fresh: bool = True  # rev 3.4
    no_unacked_signal: bool = True  # rev 3.4
    no_nonfinal_journal: bool = True  # rev 3.4
    isolation_ok: bool = True
    clock_offset_ok: bool = True


@dataclass
class Check:
    name: str
    ok: bool
    detail: str = ""


@dataclass
class Report:
    operation: str
    checks: list[Check] = field(default_factory=list)

    def add(self, name: str, ok: bool, detail: str = "") -> None:
        self.checks.append(Check(name, ok, detail))

    @property
    def ok(self) -> bool:
        return all(c.ok for c in self.checks)

    def failures(self) -> list[Check]:
        return [c for c in self.checks if not c.ok]

    def render(self) -> str:
        head = f"preflight[{self.operation}]: {'PASS' if self.ok else 'REFUSE'}"
        lines = [head] + [
            f"  [{'ok' if c.ok else 'XX'}] {c.name}" + (f" — {c.detail}" if c.detail else "")
            for c in self.checks
        ]
        return "\n".join(lines)


def _mem_check(
    report: Report,
    profiles: Profiles,
    state: SystemState,
    starting_stack: set[str],
    starting_endpoints: set[str],
) -> None:
    r = evaluate_memory(
        profiles, state, starting_stack=starting_stack, starting_endpoints=starting_endpoints
    )
    report.add("combined-memory-model", r.ok, r.reason())


def preflight_stack_up(
    profiles: Profiles,
    state: SystemState,
    checks: SystemChecks,
    requested_services: set[str] | None = None,
) -> Report:
    requested = requested_services or {"manager"}
    rep = Report("stack-up")
    n = len(state.running_endpoints)
    rep.add("endpoint-count", n <= 1, f"{n} endpoint VM(s) running (0 or 1 allowed; 2 refuses)")
    rep.add("images-locked", checks.images_locked_ok, "digests match images.lock")
    rep.add("host-only-interface", checks.interface_up, "interface up with HOSTONLY_IP")
    rep.add("ports-free", checks.ports_free, "ports free or owned by DetectForge containers")
    rep.add("wsl-cap", checks.wsl_cap_ok, "WSL memory cap present")
    rep.add(
        "disk-d-free",
        state.d_free_gb >= profiles.d_free_min_gb,
        f"D: {state.d_free_gb:.1f} GB free (>= {profiles.d_free_min_gb})",
    )
    rep.add("archive-forced-off", checks.archive_forced_off, "logall_json forced off + pruned")
    starting = {s for s in requested if s not in state.running_stack_services}
    _mem_check(rep, profiles, state, starting_stack=starting, starting_endpoints=set())
    return rep


def preflight_vm_up(
    profiles: Profiles, state: SystemState, checks: SystemChecks, which: str
) -> Report:
    if which not in ENDPOINTS:
        raise ValueError(f"unknown endpoint '{which}'")
    rep = Report(f"vm-up-{which}")
    rep.add(
        "no-endpoint-running",
        len(state.running_endpoints) == 0,
        f"running endpoints: {sorted(state.running_endpoints) or 'none'} (must be none)",
    )
    rep.add("host-only-interface", checks.interface_up, "interface up with HOSTONLY_IP")
    rep.add(
        "disk-d-free",
        state.d_free_gb >= profiles.d_free_min_gb,
        f"D: {state.d_free_gb:.1f} GB free (>= {profiles.d_free_min_gb})",
    )
    starting = {which} if which not in state.running_endpoints else set()
    _mem_check(rep, profiles, state, starting_stack=set(), starting_endpoints=starting)
    return rep


def preflight_campaign(
    profiles: Profiles, state: SystemState, checks: SystemChecks, which: str
) -> Report:
    if which not in ENDPOINTS:
        raise ValueError(f"unknown endpoint '{which}'")
    rep = Report(f"campaign-{which}")
    rep.add(
        "exact-endpoint",
        state.running_endpoints == {which},
        f"running endpoints {sorted(state.running_endpoints)} must be exactly {{{which}}}",
    )
    rep.add("images-locked", checks.images_locked_ok, "digests match images.lock")
    rep.add("host-only-interface", checks.interface_up, "interface up with HOSTONLY_IP")
    rep.add("manager-healthy", checks.manager_healthy, "manager API healthy on 127.0.0.1")
    rep.add(
        "agent-active",
        checks.agent_active and checks.agent_version_ok,
        "endpoint agent active and version 4.14.11",
    )
    rep.add("archive-below-cap", checks.archive_below_cap, "archives below 2 GB soft stop")
    rep.add("guard-heartbeat-fresh", checks.guard_heartbeat_fresh, "guard heartbeat <= 180 s old")
    rep.add("no-unacked-signal", checks.no_unacked_signal, "no unacknowledged emergency-stop")
    rep.add("no-nonfinal-journal", checks.no_nonfinal_journal, "no non-final campaign journal")
    rep.add("isolation", checks.isolation_ok, "no default route; host-only only")
    rep.add("clock-offset", checks.clock_offset_ok, "host/endpoint clock offset < 2 s")
    rep.add(
        "disk-d-free",
        state.d_free_gb >= profiles.d_free_min_gb,
        f"D: {state.d_free_gb:.1f} GB free (>= {profiles.d_free_min_gb})",
    )
    # Current-state memory with a live free-RAM floor of the safety margin.
    _mem_check(rep, profiles, state, starting_stack=set(), starting_endpoints=set())
    return rep
