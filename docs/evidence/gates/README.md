# Gate evidence (G1/G2/G3)

This directory holds the **real** logtest output captured when the gates run at
**HT-08**, against the pinned Wazuh 4.14.11 manager with samples from the live lab
(PLAN.md §13.1). Nothing here is synthetic.

Expected files (written by `python -m detectforge.gates ... --out docs/evidence/gates`):

- `g1-windows.json` — per Windows eventchannel sample: the decoder it took and the
  rule id it hit, vs. the live-lab rule id. Verdict labelled per source.
- `g2-<source>.json` — one per Linux source (`auth.log`, `auditd`), same shape.
- `g3-correlation.json` — frequency-at-threshold, `same_field` grouping, timeframe
  expiry behaviour, and the exact `DELETE /logtest/sessions/{token}` response bodies
  for existing / already-deleted / unknown tokens.
- `archive-rotation.txt` — gate M1 rotation listings (PLAN §16.5), captured here too.

Outcomes are recorded in [ADR-0005](../../decisions/ADR-0005-logtest-gates.md).

**Until HT-08 these files do not exist.** A source whose gate fails does not block
the build: its rules are labelled `replay: unproven` and validated in tier B
(PLAN §5, §13.1). The gate runner never fabricates a pass — with no live manager it
reports `GATES PENDING` and exits non-zero.
