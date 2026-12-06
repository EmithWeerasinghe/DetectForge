# ADR-0005 — Logtest replay, sessions, and gates G1/G2/G3

- **Status:** Accepted (gate outcomes PENDING until HT-08)
- **Date:** 2026-12-06
- **Context:** CI must prove rules fire on real events through the real analysisd,
  not a re-implementation. Wazuh exposes a logtest API (`PUT /logtest`) that runs
  events through the live decoding + rule engine. But two things are uncertain
  until measured on 4.14.11 with real lab samples: whether each source's decoding
  path in logtest matches the live lab, and the exact session/correlation/timeframe
  semantics (PLAN.md §13).

## Decision

1. **Replay is the logtest API with explicit sessions.** A `LogtestSession`
   (Phase 3) opens a session per scenario, reuses its token across the scenario's
   events, and deletes it in `finally`. A token mismatch fails the scenario; a
   session that is not body-confirmed closed is `cleanup_unverified` and fails the
   leak check. The parsing of logtest and DELETE responses is pure and tested now
   (`pipeline/detectforge/gates/logtest.py`).

2. **Three gates decide what CI may claim, assessed per event source:**
   - **G1 (Windows eventchannel):** real Sysmon/Security/System/PowerShell samples
     decode with the expected decoder and hit the same rule id as the live lab.
   - **G2 (Linux, per source):** `auth.log` (L03, L05, L09) and `auditd`
     (L01, L02, L04, L06, L07, L08) assessed separately.
   - **G3 (correlation semantics):** frequency-at-threshold, `same_field` grouping,
     whether logtest honours `timeframe` expiry, and the exact DELETE response
     bodies for existing / already-deleted / unknown tokens.

3. **A failed gate never blocks the build and is never faked.** Its rules are
   labelled `replay: unproven`, get `replayable: false` in `evidence-spec.yaml`, and
   are moved to tier-B integration validation. CI replay is claimed only for sources
   whose gate passed. The gate runner reports `GATES PENDING` and exits non-zero when
   no live manager is present.

4. **Anchors and field names are gate-confirmed.** `logsource-anchors.yaml` and
   `field-mappings.yaml` are best-effort until G1/G2; a disagreement updates the
   config and the golden fixture in the same commit. Syslog `auth` rules emit as
   bare `<pcre2>` until G2 pins their parent anchor.

## Consequences

- CI makes only claims backed by real decoding on the pinned engine.
- Gate evidence (real output) lands in `docs/evidence/gates/` at HT-08; the outcomes
  and any config/golden adjustments are appended to this ADR then.
- The frequency threshold semantics (Wazuh's `frequency` off-by-one history) are a
  measured G3 result, not an assumption; C4 (timeframe expiry) moves to tier B if
  logtest does not honour expiry.
