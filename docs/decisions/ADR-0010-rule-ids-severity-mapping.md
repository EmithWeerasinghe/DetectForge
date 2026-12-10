# ADR-0010 — Rule ids, severity mapping, and ATT&CK mapping confidence

- **Status:** Accepted
- **Date:** 2026-12-06
- **Context:** Emitted Wazuh rules need stable, collision-free ids; a defensible
  Sigma-level → Wazuh-level mapping; and an honest ATT&CK annotation that does not
  inflate coverage (PLAN.md §11, §14, §15).

## Decision

1. **Rule ids come from a registry, not a hash.** `rules/id-registry.yaml` reserves
   block **110000–110299** and gives each catalogue id a 10-id slot. The base id is
   the primary rule; `base+1`/`base+2` are OR-sibling rules (max 3); for correlation
   rules the base is the silent selection rule and `base+1` the frequency rule. The
   compiler verifies each rule's `wazuh_rule_id` equals the registry base and that no
   two rules share a slot; a collision is a hard error.

2. **Severity is a fixed table** (`severity-map.yaml`): low→5, medium→8, high→12,
   critical→14. Mid-high band so DetectForge rules surface without claiming Wazuh's
   reserved top levels. Correlation selection rules emit at level 0 (processed, not
   alerted) so only the frequency rule alerts.

3. **ATT&CK mapping carries confidence, and only `observed` is scored.** Each rule's
   metadata has exactly one `attack.scored` identifier with
   `mapping_confidence: observed`; `secondary[]` (also observed) and `inferred[]`
   (hypotheses, e.g. W02 T1204.002, L08 T1505.003) are annotated but never scored.
   Identifiers are validated for well-formedness at compile time; the Navigator render
   pins the ATT&CK version (`attack-version.yaml`).

4. **Counting convention.** A parent technique and its sub-techniques are distinct
   scored identifiers; the parent roll-up is a clearly labelled secondary view. These
   counts are derived from rule metadata (not hand-maintained) and CI fails if the
   generated catalogue or README disagrees.

5. **Per-rule level override for anchored Windows rules (`wazuh_level`, G1 2026-12-10).**
   Wazuh emits one alert per event. A rule anchored under a built-in decoder group
   (`if_group`/`if_sid`, required so it is not shadowed — ADR-0005 G1) competes with the
   built-in detections in that group, and the higher level wins. Where a DetectForge rule
   would otherwise lose to a higher-level built-in on the same event, its Sigma metadata
   carries `wazuh_level: <int 1..15>`, which overrides the severity-map default in the
   emitter. The override is minimal (one above the specific competing built-in, confirmed
   live), recorded here, and the base `severity-map.yaml` table is unchanged.

   | df_id | severity default | `wazuh_level` | beats built-in | status |
   |---|---|---|---|---|
   | W01 | medium (8) | **13** | 92057 (level 12, "base64 encoded command", `sysmon_event1`) | verified live firing on df-win-ep (replaces 92057) |

   Rules whose natural level already wins need no override: W03 (12), W07 (8), W09 (12)
   were verified firing live at their severity-map levels (no higher built-in matched the
   same event). W02 (Replay-only, no Office), W04 (lab-safe LSASS, Defender risk), and the
   Security/System-channel rules (W05, W08, W11, W12, W13) are not yet anchored/level-tuned
   — their anchor and any level bump are pinned against real events during the Phase 4
   Windows campaign (HT-11), per ADR-0005 "G1 outcomes".

## Consequences

- Ids are predictable and auditable; a reviewer can map any Wazuh alert id back to a
  df_id and Sigma source.
- The level band is deliberate and documented, so alert levels are not mistaken for an
  external severity standard.
- A `wazuh_level` override is the only way a rule departs from the severity table; each is
  listed above with the built-in it must out-level, so the departure is auditable and not
  a silent severity inflation.
- Coverage numbers cannot be inflated by counting inferred techniques or by summing
  parents with sub-techniques.
