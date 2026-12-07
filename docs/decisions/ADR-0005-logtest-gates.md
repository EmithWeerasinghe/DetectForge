# ADR-0005 — Logtest replay, sessions, and gates G1/G2/G3

- **Status:** Accepted. G2 (Linux) and G3 PASSED on the live 4.14.11 manager
  (2026-12-07); G1 (Windows) PENDING the Windows endpoint (HT-05 / ISO).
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

## Gate outcomes — 2026-12-07 (live 4.14.11 manager; evidence in `docs/evidence/gates/G2-G3-linux.md`)

**G2 (Linux) — PASS, per source.** Real endpoint samples replayed through `PUT /logtest`
decode with the expected decoder and are attributed to the DetectForge rule id. Two
findings changed the emitter (both covered by tests, golden regenerated):

1. A `<match type="pcre2">` matches the **post-predecoder** log (timestamp/host/program
   stripped), so full-log patterns must not include the `program:` prefix (L03).
2. A bare rule loses to the decoder's built-in; DetectForge rules are anchored into the
   decoder tree via `if_sid`/`if_group` (new per-rule `wazuh_anchor` and an anchor-level
   `if_sid`): sudo → `if_sid 5400` (L03), sshd → `if_sid 5760` (L05 base), auditd →
   `if_sid 80700` (L01/L02/L04/L06/L07/L08); usermod (L09) needs none. Verified firing:
   L02, L03, L05-base, L07, L09; L01/L04/L06/L08 share the proven decoder+anchor and are
   finalised from the Phase 4 capture.

**G3 (correlation/session) — PASS (Linux).** Measured, not assumed:

1. logtest honours `frequency` within a session and fires at **exactly** the threshold
   (no off-by-one): L05 110171 fires on event 8/8; 7 events and a split-IP 4+4 do not.
2. `<same_field>srcip</same_field>` does **not** group; Wazuh's dedicated
   `<same_source_ip/>` does — the compiler now maps `srcip` to it.
3. A **level-0** correlation base is **not counted**; the base compiles at level 2
   (quiet, below the alert-log threshold, still counted).
4. Session cleanup: all tokens `confirmed_closed`, zero leaks, and the DELETE body
   **does** distinguish a real close from a not-found token (PLAN §13.1/§13.3,
   strict body check, 2026-12-07). The full `DELETE /logtest/sessions/{token}`
   bodies on 4.14.11 are:
   - **active token closed** — HTTP 200, `error:0`, `data.codemsg:0`,
     `data.messages:["INFO: (7206): The session '<token>' was closed successfully"]`;
   - **already-deleted** — HTTP 200, `error:0`, `data.codemsg:-1`,
     `data.messages:["ERROR: (7004): No session found for token '<token>'"]`;
   - **unknown/malformed** — HTTP 400, `error:7000`,
     `"(7309): '<token>' is not a valid token"`.

   The field the plan hypothesised (`data.affected_items` / `data.total_affected_items`)
   is **absent** on this endpoint — but the bodies are **not** identical, so §13.1's
   "no distinguishing field → escalate" branch does **not** apply. The distinguishing
   signal is `data.codemsg` (0 = closed, −1 = not found) plus the INFO-vs-ERROR message.
   `classify_delete_response` was tightened to require `codemsg == 0` **and** a success
   message naming the token for `confirmed_closed`; a `-1`/`No session found` body (or
   the HTTP 400 unknown-token body) is `cleanup_unverified`. This fixed a latent
   false-positive: the token string also appears inside the "No session found for token
   '<token>'" ERROR body, so the previous "token in any message" heuristic would have
   confirmed an already-deleted session. The `affected_items` path is kept only as a
   forward-compatible fallback for envelopes that omit `codemsg`. Closure is also real
   empirically (a reused token yields a new session). C4 (timeframe expiry) remains a
   tier-B timing scenario.

**G1 (Windows) — PENDING** the Windows Server 2025 endpoint (HT-05 / ISO). Until it runs,
Windows rules stay `replay: unproven` and W11's `same_field win.eventdata.targetUserName`
is unconfirmed.

**Operational note:** the manager API currently authenticates with the default
`wazuh:wazuh` credential. It is bound to loopback only (SEC-1), so exposure is contained,
but the credential should be rotated before any non-loopback use.
