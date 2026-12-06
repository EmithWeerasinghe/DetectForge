# ADR-0003 — Lab profiles and mandatory per-operation preflight

- **Status:** Accepted
- **Date:** 2026-12-06
- **Context:** The lab host has ~15 GB RAM and little free at rest (PLAN §2). Running the Wazuh stack plus an endpoint VM, with foreign VMs or heavy apps also present, can exhaust memory and corrupt a campaign. The platform must refuse unsafe operations rather than discover pressure mid-run. It must also run exactly one DetectForge endpoint at a time (PLAN §4, §8).

## Decision

1. **Resource profiles live in `infra/profiles.yaml`; endpoint identity in `infra/endpoints.yaml`.** Profiles hold per-component memory figures. Until Phase 1 measures them, they carry the PLAN §10.1 upper estimates flagged `estimated: true`; `metrics/resource_profile.py` replaces them with measured `measured_p95_mb` values (`estimated: false`) at HT-08.

2. **Preflight is mandatory and per-operation, with no bypass flag** (`pipeline/detectforge/preflight/`). Each operation (`stack-up`, `vm-up-linux`, `vm-up-windows`, `campaign-linux`, `campaign-windows`) runs its own check matrix (PLAN §10.2). The orchestration targets (`make stack-up` / `tasks.ps1 stack-up`, `vm-up-*`) call preflight **first** and touch Docker/VMware only if it passes.

3. **Combined memory model.** Every operation evaluates
   `committed = host_baseline + Σ stack_service_rss + wsl_overhead + Σ endpoint_memsize + Σ foreign_vm_memsize`
   and passes iff `committed + safety_margin ≤ physical_ram` **and** `live_free_ram ≥ Σ(about-to-start) + safety_margin`. A foreign VM with an unreadable `.vmx` memsize → refuse (unknown usage).

4. **Safety margin has a permanent floor.** `safety_margin = max(1536 MB, measured_p95_swing)`. Measurement can only raise it. `model.safety_margin_mb` raises if the floor is ever configured below 1536 MB, and a unit test asserts this.

5. **One endpoint at a time, enforced by count.** `stack-up` allows 0 or 1 running endpoint and refuses 2; `vm-up-*` refuses if any endpoint is already running; `campaign-*` requires exactly the matching endpoint. Endpoints are identified by the `.vmx` paths in `endpoints.yaml` compared with `vmrun list`; any other running VM is foreign and is counted.

6. **Fail-closed.** Unknown operations, unreadable inputs, a missing host-only interface, or digest drift cause refusal, never a best-effort continue. The provider layer (`vmrun`/API/CIM) is mocked in unit tests; the matrix covers 0/1/2 endpoints, wrong-endpoint, foreign VMs (incl. unreadable memsize), and memory boundary cases (at threshold, 1 MB over, free RAM below floor).

## Consequences

- Operations are gated on measured reality, so a campaign does not start into memory pressure.
- The estimate → measurement swap is explicit and auditable (the `estimated` flag), so no number silently masquerades as measured.
- Orchestration is a thin, honest layer: preflight decides, then compose/Vagrant/vmrun act. There is no way to "force" an unsafe start.
- Campaign-stage archive and isolation checks (heartbeat, marker, no default route, clock offset) extend the same matrix (PLAN §10.2, ADR-0016).
