# ADR-0005 — Logtest replay, sessions, and gates G1/G2/G3

- **Status:** Accepted. G2 (Linux) and G3 PASSED on the live 4.14.11 manager
  (2026-12-07); G1 (Windows) RESOLVED on the live df-win-ep endpoint (2026-12-10):
  native logtest replay FAILS (not faithful for eventchannel) → Windows rules stay
  `replay: unproven`; the live integration tier proved the correct anchor
  (`if_group`/`if_sid` into the decoder tree, out-levelling the built-in detection). The
  Sysmon/PowerShell rules were re-anchored and verified firing live (W01/W03/W07/W09);
  the Security/System-channel rules are anchored in the Phase 4 campaign (HT-11). See
  "G1 outcomes" below.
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

## G1 outcomes — 2026-12-10 (live df-win-ep Windows Server 2025 endpoint; evidence in `docs/evidence/gates/G1-windows.md`)

Telemetry confirmed flowing after a provisioning fix (below): agent id 004 `active`;
Sysmon (EID 1/7/11/13/17), PowerShell 4104 and Security 4688 all reach the manager,
decode via the **compiled-in `windows_eventchannel` decoder**, and hit Wazuh built-in
rules (encoded PowerShell → 92057; 4104 IEX/download → 91837; process → 67027/92027).

**G1 candidate (a) — native logtest replay: FAIL (not faithful).** `PUT /logtest` with
`log_format: eventchannel` (and `windows_eventchannel`) and the agent-form event
`{"win":{"system":{…},"eventdata":{…}}}` is decoded by the generic **`json`** decoder,
not the internal `windows_eventchannel` decoder (which is C-compiled, has no XML
definition, and is not reachable through the logtest JSON path on 4.14.11). Both the
synthetic W01 fixture and the real captured event decode as `json` with no DetectForge
match. So eventchannel replay cannot be proven faithful in CI. Per §13.1 / the decision
above, every Windows rule stays `replay: unproven`, keeps `replayable: false`, and is
validated in the tier-B integration tier (done live, below). Candidate (b) — a CI-only
test-decoder overlay — is not pursued now (recorded as future work; it would re-implement
the C decoder in XML, whose divergence would itself need documenting).

**Integration tier (live) — the `decoded_as` anchor does NOT fire; `if_group` does.**
On real events, DetectForge W01 (110000) and W03 (110020) produced **zero** alerts while
the built-ins fired. A probe rule with W01's exact command-line logic but anchored
`<if_group>sysmon_event1</if_group>` at level 13 **fired and REPLACED** built-in 92057
(level 12) on the same encoded-PowerShell event. Conclusions, consistent with the G2
Linux finding (a bare rule loses to the decoder's built-ins):

1. **Wazuh emits one alert per event** (confirmed: after the probe deployed, the encoded
   event produced only 199990, not 92057).
2. **`<decoded_as>windows_eventchannel</decoded_as>` is not enough** for Windows: the
   DetectForge rule is shadowed and never fires live.
3. **The Windows rules must anchor into the decoder tree** the same way the Linux rules
   do — `if_group`/`if_sid` on the built-in Sysmon/PowerShell/Security groups — which
   the emitter already supports (`wazuh_anchor` / logsource `if_sid`/`if_group`, replacing
   `decoded_as`). Candidate anchors: Sysmon EID1 (W01/W02/W07/W09/W10/W13-sysmon) →
   `if_group sysmon_event1`; EID10 (W04) → `sysmon_event_10`; EID13 (W06) →
   `sysmon_event_13`; PowerShell 4104 (W03) → `if_sid 91802` (or `if_group powershell`);
   Security/System (W05/W08/W11/W12/W13-system) → the matching windows groups. **These are
   candidates, not yet verified per rule.**
4. **Extra wrinkle vs. Linux:** several built-in Sysmon/PowerShell rules are themselves
   high-level `if_group sysmon_event1` *detections* (92057 = level 12), so a DetectForge
   sibling must **out-level** the competing built-in to win the single alert. This
   interacts with the severity→level map (`severity-map.yaml`) and is a design decision:
   either raise the affected Windows rules' levels above the competing built-in, or accept
   the built-in's alert where it already covers the behaviour (then DetectForge cannot
   claim its own rule id fired). Not yet decided.
5. **Flagged loader quirk:** a probe with `<field name="win.eventdata.image" …>` under
   `<if_group>` raised `(5107) Syntax error on tag 'win.eventdata.image'` and crashed
   analysisd; the winning probe used `win.eventdata.commandLine` only (the exact field the
   built-in 92057 uses). The emitter's Windows field emission must be validated under the
   `if_group` form before the goldens are regenerated.

**field-mappings:** the live decoded field names match `field-mappings.yaml`
(`win.eventdata.image`/`commandLine`/`parentImage`, `win.system.channel`/`eventID`); only
the **anchor model** changes, not the field names. W11's
`same_field win.eventdata.targetUserName` is still unconfirmed (needs a 4625 burst).

**Provisioning fix (prerequisite, baked into `infra/windows/provision.ps1`).** The agent
MSI subscribed only to Application/Security/System, so Sysmon EID1 and PowerShell 4104
never reached the manager. provision.ps1 now (a) adds
`Microsoft-Windows-Sysmon/Operational` and `Microsoft-Windows-PowerShell/Operational`
eventchannel subscriptions to the agent `ossec.conf`, and (b) **disables
auto-enrollment** after the MSI's first enrol so a later service restart reconnects with
the stored key instead of re-enrolling (the manager has no `<force>`, so a re-enrol is
rejected as a duplicate name and would knock the agent offline). A stale key from an
earlier SEC-1 test-4 probe (an `agent-auth` that silently overwrote `client.keys` as
`df-sec1-nopass`) was corrected by deleting the stale manager agent and re-enrolling
df-win-ep fresh (now id 004, active).

**Net G1 status:** native CI replay NOT faithful for eventchannel (Windows rules
`replay: unproven`, integration-validated); the live tier proved telemetry + decoding +
the correct anchor model.

**Re-anchor implemented + verified (2026-12-10, Option A).** The Sysmon/PowerShell
logsource anchors in `logsource-anchors.yaml` were changed from `<decoded_as>` to
`<if_group>`/`<if_sid>` into the built-in decoder base groups, the emitter gained a
`wazuh_level` override (ADR-0010) and a windows-family `\x5c` backslash transform (for the
image-field loader quirk), the golden was regenerated, and the ruleset was deployed (28
rules load clean, `analysisd -t` via the rollback deploy). Live verification on df-win-ep:

| df_id | anchor | level | live result |
|---|---|---|---|
| W01 | if_group sysmon_event1 | 13 (bump) | **fires** (replaces built-in 92057) |
| W03 | if_sid 91802 (+EID 4104) | 12 | **fires** |
| W07 | if_group sysmon_event1 | 8 | **fires** |
| W09 | if_group sysmon_event1 | 12 | **fires** |
| W06 | if_group sysmon_event_13 | 8 | no alert — EID13 flows (181/6min) with no competing built-in, so a **field-match** gap (targetObject); reconcile against a captured event (HT-11) |
| W10 | if_group sysmon_event1 | 12 | no alert — **collection gap**: sysmon-config excludes regsvr32 from EID1 (Security 4688 caught it); sysmon-config/rule-source fix (HT-11) |
| W02 | if_group sysmon_event1 | 8 | load-verified only (Replay-only; no Office in lab) |
| W04 | if_group sysmon_event_10 | 12 | load-verified only (lab-safe LSASS handle; Defender/ASR risk — deferred to HT-11) |

The Security/System-channel rules (W05, W08, W11, W12, W13) remain on `<decoded_as>` and
`replay: unproven`; their correct `if_group` (version-specific: `windows_security` vs
`windows_logs` vs `windows_system`) and the per-term anchor for the multi-channel rules
(W08, W13) are pinned against real events in the Phase 4 Windows campaign (HT-11), where
those event types (4625 burst, 1102/104 clears, 4732, 7045, 4769-needs-DC) are generated.

**Operational note:** the manager API currently authenticates with the default
`wazuh:wazuh` credential. It is bound to loopback only (SEC-1), so exposure is contained,
but the credential should be rotated before any non-loopback use.
