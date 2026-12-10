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
   same event). W02 (Replay-only, no Office) and W04 (lab-safe LSASS, Defender risk) remain
   fixture/replay only.

6. **Security/System-channel anchors pinned in HT-11 (2026-12-10).** The Phase 4 Windows
   campaign generated the real events (archiving on) and each remaining rule was anchored
   under the exact Wazuh 4.14.11 built-in it rides. Multi-channel rules (W08, W13) use a new
   emitter feature, `wazuh_anchors.by_event_id`, giving each provider sibling its own anchor,
   keyed by EventID (ordering-independent). **No new `wazuh_level` bump was required:** a
   matching child rule (anchored via `if_sid`/`if_group`) is deeper in the rule tree than its
   built-in parent and therefore wins the single alert slot regardless of level, and the
   DetectForge defaults already met or exceeded the competing built-ins.

   | df_id | channel / EventID | anchor | built-in level | DF level | note |
   |---|---|---|---|---|---|
   | W11 | Security 4625 | `if_sid 60122` | 5 | base **2** (quiet) → burst **8** | base deliberately below alert threshold; counted for the frequency sibling (110101) |
   | W12 | Security 4732 | `if_sid 60154` | 12 | **12** | child wins the slot at equal level |
   | W08 | System 104 | `if_sid 63104` | 5 | **12** | lab-exercised sibling |
   | W08 | Security 1102 | `if_sid 60117` | 9 | **12** | fixture-only sibling |
   | W13 | Sysmon EID1 (sc.exe) | `if_group sysmon_event1` | — | **8** | same group proven by W01 |
   | W13 | System 7045 | `if_sid 61138` | 5 | **8** | service-install sibling |
   | W06 | Sysmon EID13 Run key | `if_sid 92300` | 0 | **8** | child of the built-in Run-key rule 92300, which otherwise shadowed W06 as a sibling (see gap-log); also needed the `\x5c+` backslash fix to match the doubled path separators |

   W05 (Kerberos 4769) cannot be anchored live — 4769 is DC-only and the single-host lab has
   no DC — so it remains `replay: unproven` / `replayable: false` (ADR-0005 G1, gap-log).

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
