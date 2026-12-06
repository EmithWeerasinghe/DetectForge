# ADR-0008 — Windows endpoint: Server 2025 eval (build 26100)

- **Status:** Accepted (rev 3.4a, 2026-12-07). Supersedes the original Server 2022 pin.
- **Context:** PLAN.md originally pinned the Windows endpoint to a Windows Server **2022**
  evaluation VM (§8, §11 decision table, §14.1). During Phase 1 host bring-up the only
  Windows Server eval ISO present on the host was
  `26100.*.SERVER_EVAL_x64FRE_en-us.iso` — build **26100**, which is Windows **Server
  2025**, not 2022. Obtaining a separate Server 2022 eval ISO would stall the Windows
  endpoint for no detection-relevant benefit.
- **Decision:** Use the **Windows Server 2025 eval (build 26100)** ISO already on the
  host for the `df-win-ep` endpoint. The operator confirmed this choice (rev 3.4a Part 2).
- **Why this is safe for DetectForge:** every Windows rule (W01–W13) depends on telemetry
  that is version-independent between Server 2022 and 2025:
  - **Sysmon** (process_creation / process_access / registry_set) — same event schema;
    the pinned sysmon-modular config + overlay apply unchanged.
  - **PowerShell 4104** ScriptBlock logging — same provider and event id.
  - **Security/System channels** (1102, 4625, 4732, 4769, 104, 7045) and the audit
    policy — same ids and fields.
  - The custom `DetectForgeTest` event channel (W08) is created by `provision.ps1`
    identically on either build.
  - Eval terms match (180-day evaluation, no TPM requirement, comparable RAM footprint).
- **Consequences:**
  - `provision.ps1`, HT-05 and the §8 architecture / §10.1 estimate / §27 assumptions in
    PLAN.md now say Server 2025 (build 26100). The §11 decision row records the change.
  - **Gate G1** (Windows eventchannel replay fidelity) is still run on the live manager
    at HT-08; its evidence is captured against this 2025 build. If any decoder/channel
    path differs from the committed `logsource-anchors.yaml` / `field-mappings.yaml`,
    the configs are reconciled, rules recompiled and golden fixtures updated **before**
    Phase 4 (PLAN Part-2 reconciliation rule), exactly as they would be for 2022.
  - No rule logic or ATT&CK mapping changes.
- **Reversibility:** if a Server 2022 endpoint is later required, swap the ISO and
  re-provision; nothing in the ruleset or compiler is tied to the build.
