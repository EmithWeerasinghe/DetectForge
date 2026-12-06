"""Pure preflight logic (PLAN.md §10.2). No I/O here, so it is fully unit-testable.

The combined memory model:

    committed = host_baseline + wsl_overhead
              + Σ stack_service_mb   (running OR about to start)
              + Σ endpoint_mb        (running OR about to start)
              + Σ foreign_vm_mb      (unreadable memsize -> refuse before we get here)

    pass iff  committed + safety_margin <= physical_ram
         and  free_ram >= Σ(about-to-start mb) + safety_margin

`safety_margin = max(floor, measured_p95)`, floor permanently 1536 MB.
"""

from __future__ import annotations

from dataclasses import dataclass, field


@dataclass(frozen=True)
class Profiles:
    host_baseline_mb: int
    wsl_overhead_mb: int
    stack_services_mb: dict[str, int]
    endpoints_mb: dict[str, int]
    safety_margin_floor_mb: int = 1536
    measured_p95_mb: int | None = None
    d_free_min_gb: int = 30
    estimated: bool = True

    @property
    def safety_margin_mb(self) -> int:
        """Floor is permanent; measurement may only raise it (PLAN §10.2 K7)."""
        floor = self.safety_margin_floor_mb
        if floor < 1536:
            raise ValueError("safety_margin_floor_mb must be >= 1536 (permanent floor)")
        measured = self.measured_p95_mb or 0
        return max(floor, measured)


@dataclass
class SystemState:
    """Observed state (populated by providers; set directly in tests)."""

    physical_ram_mb: int
    free_ram_mb: int
    d_free_gb: float
    running_stack_services: set[str] = field(default_factory=set)
    running_endpoints: set[str] = field(default_factory=set)  # subset of {"linux","windows"}
    # foreign VMs: name -> memsize_mb, or None if the .vmx memsize is unreadable
    foreign_vms: dict[str, int | None] = field(default_factory=dict)


@dataclass
class MemResult:
    ok: bool
    committed_mb: int
    starting_mb: int
    margin_mb: int
    physical_ram_mb: int
    free_ram_mb: int
    cond_total_ok: bool
    cond_free_ok: bool
    foreign_unreadable: list[str]

    def reason(self) -> str:
        if self.foreign_unreadable:
            return f"foreign VM memsize unreadable: {self.foreign_unreadable}; refusing"
        bits = []
        if not self.cond_total_ok:
            bits.append(
                f"committed {self.committed_mb} + margin {self.margin_mb} "
                f"> physical {self.physical_ram_mb} MB"
            )
        if not self.cond_free_ok:
            bits.append(
                f"free {self.free_ram_mb} < starting {self.starting_mb} "
                f"+ margin {self.margin_mb} MB"
            )
        return "; ".join(bits) if bits else "memory OK"


def evaluate_memory(
    profiles: Profiles,
    state: SystemState,
    *,
    starting_stack: set[str],
    starting_endpoints: set[str],
) -> MemResult:
    """Evaluate both memory conditions. `starting_*` are components about to start
    that are not already running."""
    unreadable = [n for n, mb in state.foreign_vms.items() if mb is None]
    margin = profiles.safety_margin_mb

    running_stack_mb = sum(profiles.stack_services_mb[s] for s in state.running_stack_services)
    starting_stack_mb = sum(profiles.stack_services_mb[s] for s in starting_stack)
    running_ep_mb = sum(profiles.endpoints_mb[e] for e in state.running_endpoints)
    starting_ep_mb = sum(profiles.endpoints_mb[e] for e in starting_endpoints)
    foreign_mb = sum(mb for mb in state.foreign_vms.values() if mb is not None)

    committed = (
        profiles.host_baseline_mb
        + profiles.wsl_overhead_mb
        + running_stack_mb
        + starting_stack_mb
        + running_ep_mb
        + starting_ep_mb
        + foreign_mb
    )
    starting = starting_stack_mb + starting_ep_mb

    cond_total = (committed + margin) <= state.physical_ram_mb
    cond_free = state.free_ram_mb >= (starting + margin)
    ok = cond_total and cond_free and not unreadable
    return MemResult(
        ok=ok,
        committed_mb=committed,
        starting_mb=starting,
        margin_mb=margin,
        physical_ram_mb=state.physical_ram_mb,
        free_ram_mb=state.free_ram_mb,
        cond_total_ok=cond_total,
        cond_free_ok=cond_free,
        foreign_unreadable=unreadable,
    )
