# DetectForge gap log (PLAN.md §16.1)

Every E=success, D=not_alerted run is attributed to exactly one gap class and recorded
here. The class comes from the evidence chain (metrics/correlate.py), never guessed:

| class | meaning |
|---|---|
| `collection_gap` | I = not_ingested (sensor / agent / config did not emit the event) |
| `decoding_gap` | I = ingested, Dc = not_decoded (decoder or field-mapping) — NOT a logic failure |
| `logic_gap` | Dc = decoded, R = rule_no_match (the rule's own logic) |
| `runtime_gap` | R = rule_matches, D = not_alerted (shadowing / deployment drift / level filtering) |
| `unattributed_not_replayable` | Dc = decoded, R = not_replayable (no faithful replay; neither logic nor runtime claimed) |
| `unverifiable_ambiguous` | I / R / D = ambiguous (never forced into a class) |

Windows single-event rules are `replayable: false` (G1), so an undetected Windows run with
a decoded event lands in `unattributed_not_replayable` unless I/Dc already explain it.

---

## Known gaps carried into the Windows campaign (HT-11)

These were found during the G1 live re-anchor (2026-12-10, ADR-0005 "G1 outcomes") and are
to be closed when the campaign generates the real events.

### W06 (110050) — registry Run-key — `decoding_gap` candidate (field reconcile)
- **Observed:** Sysmon EID13 flows abundantly (181 events / 6 min) with **no competing
  built-in** on the `sysmon_event_13` group, yet the DetectForge rule did not fire on a
  `New-ItemProperty` HKCU Run write.
- **Hypothesis:** the decoded `win.eventdata.targetObject` for an HKCU write is
  `HKU\<SID>\...\CurrentVersion\Run\...`, not `HKCU\...\Run\`, so the rule's
  `\CurrentVersion\Run\` substring may still match but another field/casing differs —
  reconcile the rule's pcre2 against a captured EID13 event.
- **Action (HT-11):** capture one real EID13, compare `targetObject` to the rule regex,
  adjust the Sigma selection if needed, recompile, redeploy, re-fire. Record the class
  from the chain (expected `decoding_gap` or `logic_gap`, not `collection_gap`).

### W10 (110090) — regsvr32 scriptlet — `collection_gap` (confirmed)
- **Observed:** the regsvr32 process creation was captured **only** by Windows Security
  4688 (built-in rule 67027), not by Sysmon EID1 (`EID1_regsvr32=0` in-guest while other
  EID1 flowed). The DetectForge rule is anchored to `sysmon_event1`, so no telemetry
  reaches it — a collection gap, not an anchor/logic bug.
- **Options (HT-11), pick one and record it:**
  1. Adjust `infra/windows/sysmon-config.xml` so regsvr32 process creation is not excluded
     (re-hash and re-pin the config; document the change here and in ADR-0009).
  2. Add a Security-4688 sibling anchor for W10 (the 4688 path already captures it).
- **Decision:** _pending HT-11_ (favour option 2 if the sysmon-modular exclusion is
  deliberate noise reduction; otherwise option 1). A Defender block is recorded as
  `E=blocked`, not a gap.

### W05, W08, W11, W12, W13 — Security/System channel anchors (pending)
- Still `decoded_as` / `replay: unproven`. Their version-specific `if_group`
  (`windows_security` vs `windows_logs` vs `windows_system`) and the per-term anchors for
  the multi-channel rules (W08: 104/1102; W13: Sysmon 1 / System 7045) are pinned against
  real events during HT-11 (4625 burst, 1102/104 clears, 4732, 7045; 4769 needs a DC and
  stays `replay: unproven` — W05 is replay-only). Each anchor change updates
  `logsource-anchors.yaml`, the golden, and this log together.

---

## Campaign findings

_None recorded yet — populated by metrics/correlate.py after HT-10 (Linux) and HT-11
(Windows). Each row: run_id, df_id, E, I, Dc, R, D, gap_class, and the remediation._

| run_id | df_id | E | I | Dc | R | D | gap_class | remediation |
|---|---|---|---|---|---|---|---|---|
| _(pending campaign execution)_ | | | | | | | | |
