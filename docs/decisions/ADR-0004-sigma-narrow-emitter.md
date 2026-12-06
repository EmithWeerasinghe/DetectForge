# ADR-0004 — Sigma canonical + a narrow custom Wazuh emitter

- **Status:** Accepted
- **Date:** 2026-12-06
- **Context:** DetectForge's source of truth is Sigma YAML, but the detections must
  run on Wazuh 4.14.11 analysisd. The options (PLAN.md §12): a pySigma search
  backend, an existing Sigma→Wazuh converter, hand-written XML, or a hybrid.

## Decision

1. **Hybrid: Sigma is canonical; pySigma parses and validates; a narrow emitter
   we own renders the XML.** pySigma backends target search queries (Lucene, ES),
   not analysisd rules, so no stock backend fits. Existing Sigma→Wazuh converters
   are incomplete. Hand-written XML has no portable source. We reuse pySigma for
   parsing/validation and emit Wazuh XML from the parsed condition tree ourselves.

2. **The supported subset is exactly what the 22 rules need** (docs/sigma-support-matrix.md).
   The emitter walks the parsed condition, folds same-field ORs into one
   alternation field, converts the rest to DNF (OR→sibling rules, capped at 3),
   and emits AND-terms as ANDed `<field>`/`<pcre2>` matchers, with `negate="yes"`
   for single-field negations.

3. **Fail-closed, no partial output.** Any construct outside the subset, any
   unmapped field, unknown logsource, or metadata error raises a `CompileError`;
   the CLI exits non-zero and writes nothing. Every rejection has a unit test.

4. **Deterministic.** No timestamps; sorted match conditions; rules ordered by id.
   Each rule carries its Sigma id, df_id and source SHA-256 in `<info>`. CI compiles
   twice and compares the hash; a golden fixture locks the emitted XML.

5. **Full-log regex escape hatch.** Where Wazuh exposes no per-field value for a
   construct (auditd EXECVE command lines, syslog free text), a field mapped to
   `__pcre2__` emits a top-level `<pcre2>` over the decoded log. This is a named,
   documented part of the subset, not an exception to fail-closed behaviour.

## Consequences

- The compiler is small and auditable, and every emitted rule is traceable to its
  Sigma source by hash.
- New detections may need new supported constructs; adding one means a parser branch,
  a support-matrix entry, a golden update and tests (unit + golden + logtest).
- Decoder/field/channel names live in config and are confirmed at G1/G2 (ADR-0005);
  the compiler does not hard-code them.
- Field-to-field comparison (A02) stays out of scope: Wazuh cannot express it, so
  neither can the emitter (ADR-0018).
