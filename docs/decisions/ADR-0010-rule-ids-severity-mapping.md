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

## Consequences

- Ids are predictable and auditable; a reviewer can map any Wazuh alert id back to a
  df_id and Sigma source.
- The level band is deliberate and documented, so alert levels are not mistaken for an
  external severity standard.
- Coverage numbers cannot be inflated by counting inferred techniques or by summing
  parents with sub-techniques.
