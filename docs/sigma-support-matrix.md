# Sigma support matrix (compiler v1)

What the DetectForge compiler (`pipeline/detectforge/compile`) accepts and emits.
The subset is exactly what the 22 core rules need (PLAN.md §12). **Anything not
listed as supported raises a `CompileError` and no output is written** — the
compiler is fail-closed and deterministic (byte-identical output across runs).

## Supported constructs

| Construct | Used by | Emission |
|---|---|---|
| Logsources via anchors (`logsource-anchors.yaml`) | all | `<decoded_as>` + fixed `match_fields` (channel) + EventID; see below |
| Equality `field: value` | many | `<field type="pcre2">(?i)^value$</field>` |
| Value list `field: [a, b]` (same field, OR) | W02, W04, L07, … | folded to one field: `(?i)(^a$\|^b$)` |
| `\|contains` / `\|startswith` / `\|endswith` | most | pcre2 with `.*` where the wildcard sits |
| `\|contains\|all: [a, b]` | W03, W09, W10 | AND of same-field matchers → **two `<field>` lines** (both must match) |
| `\|re: '…'` | W01, L02, L04, L06 | pass-through pcre2 after a compile check; `(?i)` prefixed |
| `sel and not filter` (single-field filter, incl. same-field value list) | W04, W05, W06, L01, L07 | `<field … negate="yes">` |
| `sel_a or sel_b` across different fields | W08, W09, W13, L06 | sibling rules sharing the Sigma id and df_id (**max 3**) |
| Correlation (DetectForge metadata block) | W11, L05 | silent selection rule (level 0) + a `frequency`/`timeframe`/`same_field` sibling via `if_matched_sid` |
| Full-log regex (fields mapped to `__pcre2__`) | L02–L06, L08, L09 | top-level `<pcre2>` over the decoded log, where Wazuh exposes no per-field value |

### How a condition becomes rules

The parsed Sigma condition is converted to disjunctive normal form after folding
same-field ORs into a single alternation field. Each resulting AND-term becomes one
Wazuh rule (a sibling); within a term, multiple predicates on the same field emit as
multiple ANDed `<field>` lines. OR across *different* fields therefore produces
sibling rules, capped at 3. Negation is supported only for a single leaf or a
single-field value-list (`negate="yes"`); negating a multi-field group is rejected.

### Determinism

Output carries no timestamps; match conditions within a rule are sorted; rules are
ordered by base id. Each rule's `<info>` carries `sigma_id`, `df_id` and the source
file's SHA-256. CI compiles twice and compares the hash.

## Rejected (fail closed) — each raises `CompileError`

- Modifiers: `windash`, `base64`/`base64offset`, `utf16`/`utf16le`/`utf16be`/`wide`,
  `cidr`, `exists`, numeric comparisons (`lt`/`lte`/`gt`/`gte` as value modifiers),
  `fieldref`, `expand`, `cased`.
- Keywords / field-less matches; `all of them`/`all of sel_*`; null values.
- Multi-field negated filters.
- `value_count` and temporal/near correlation beyond the single frequency form.
- Unknown logsources (no anchor) → `UnknownLogsource`.
- Unmapped fields (not in the logsource family) → `UnmappedField`.
- Field-to-field comparison (relevant to A02; see ADR-0018) — unexpressible in Wazuh.
- Metadata failures (missing `detectforge` block, malformed `df_id`/`attack.scored`,
  a `wazuh_rule_id` that disagrees with `id-registry.yaml`, an invalid level or
  validation label) → `MetadataError`.
- A correlation rule whose base selection is not a single variant.
- More than 3 sibling rules.

Each rejection has a unit test asserting the error (`tests/unit/test_compiler_failclosed.py`).

## Anchors and field names are gate-confirmed

`logsource-anchors.yaml` and `field-mappings.yaml` hold the Wazuh decoder names,
channels and field names. These are **best-effort until confirmed against real
4.14.11 lab samples at gates G1 (Windows) / G2 (Linux)** and recorded in ADR-0005.
A gate disagreement updates the config and the golden fixture together, never
silently. Syslog `auth` rules (L03, L05, L09) currently emit as bare `<pcre2>`
matches; G2 pins their parent anchor (`if_sid`/`if_group`).
