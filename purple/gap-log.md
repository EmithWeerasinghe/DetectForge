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
| `telemetry_collection_gap` | a `collection_gap` accepted as by-design: the sensor config deliberately does not emit the event, and the DetectForge decision is to preserve that config rather than widen collection |

Windows single-event rules are `replayable: false` (G1), so an undetected Windows run with
a decoded event lands in `unattributed_not_replayable` unless I/Dc already explain it.

---

## Gaps found at the G1 re-anchor, resolved in HT-11 (2026-12-10)

These were found during the G1 live re-anchor (ADR-0005 "G1 outcomes"). HT-11 generated the
real Security/System/EID13 events (archiving on) and reconciled each one below.

### W06 (110050) — registry Run-key — RESOLVED (two causes: `logic_gap` + `runtime_gap`)
Two independent faults both had to be fixed; W06 now fires live (110050, level 8) on an
HKCU `\CurrentVersion\Run\` write, confirmed on df-win-ep.

1. **`logic_gap` (emitter, doubled backslashes).** The Windows eventchannel decoder stores
   backslashes **doubled** in field values. A captured `New-ItemProperty` HKCU write decoded
   as `win.eventdata.targetObject = HKU\\<SID>\\…\\CurrentVersion\\Run\\DFTest-…`. The emitted
   pcre2 used a single `\x5c` per literal backslash, which only matched where the token was
   end-anchored (`.*\x5cpowershell\.exe$` — the greedy `.*` absorbs the extra backslash).
   W06's **mid-string** `\x5cCurrentVersion\x5cRun\x5c` did not match the doubled separators.
   Fix: `_win_backslash` now emits `\x5c+` (one or more) for the `windows_eventchannel` family
   (correct both end-anchored and mid-string; the shipped built-ins use the same idea as
   `\\\\`). The field now matches the real value.
2. **`runtime_gap` (sibling shadowing).** Even with the field fixed, the built-in `92300`
   (level 0, group `sysmon_event_13`, "Added registry content to be executed on next logon")
   matches the same Run-key write and, as an earlier sibling under the EID13 base, is taken in
   the rule descent — so a sibling W06 was never selected (no alert at all). Fix: anchor W06
   as a **child of 92300** (`wazuh_anchor: if_sid 92300`); a matching child always wins the
   descent over its parent, and W06 out-levels it (8 > 0). 92300 covers the `Run` ASEP (the
   lab's path). **RunOnce** has no competing built-in and is retained in W06's `targetObject`
   alternation for fixture/replay validation; the lab scenario exercises `Run`.

### W10 (110090) — regsvr32 scriptlet — `telemetry_collection_gap` (accepted by design)
- **Observed:** the regsvr32 process creation is captured **only** by Windows Security 4688,
  not by Sysmon EID1 (`EID1_regsvr32=0` in-guest while other EID1 flowed). W10 is anchored to
  `sysmon_event1`, so no telemetry reaches it.
- **Decision (HT-11):** **leave `infra/windows/sysmon-config.xml` untouched** to preserve the
  realistic upstream Sysmon filtering, and **do not** add a 4688 sibling. W10 is recorded
  here as a `telemetry_collection_gap`: the rule logic is correct and fixture-proven, but the
  pinned sensor config deliberately does not emit the EID1 for this launcher. A Defender block
  is recorded as `E=blocked`, not a gap. W10 stays rule-path validation only (safe variant).

### W08 / W11 / W12 / W13 — Security/System anchors — RESOLVED (pinned to real built-ins)
Anchors pinned from the captured events (built-in rule + group confirmed live), replacing the
deferred `decoded_as`. Per-rule `wazuh_anchor(s)` in each Sigma file; multi-channel rules use
per-term anchors keyed by EventID (emitter feature added in HT-11):

| df_id | channel / EventID | built-in anchor (level, group) | DetectForge level |
|---|---|---|---|
| W11 | Security 4625 | `if_sid 60122` (5, authentication_failed) | base 2 (quiet) → burst 8 |
| W12 | Security 4732 | `if_sid 60154` (12, win_group_changed) | 12 |
| W08 | System 104 (lab) | `if_sid 63104` (5, log_clearing) | 12 |
| W08 | Security 1102 (fixture) | `if_sid 60117` (9, logs_cleared) | 12 |
| W13 | Sysmon EID1 sc.exe | `if_group sysmon_event1` (proven by W01) | 8 |
| W13 | System 7045 | `if_sid 61138` (5, windows_system) | 8 |

### W05 (110040) — Kerberos RC4 (4769) — remains `replay: unproven` (no DC)
- 4769 is emitted only by a domain controller; the single-host lab has none, so no 4769
  telemetry exists to pin a live anchor. W05 stays replay-only / `replayable: false`. Not a
  campaign gap — it is outside the lab's exercisable set and is reported as such.

---

## Campaign findings

Populated by metrics/correlate.py from committed chains. Each row: df_id, E, I, Dc, R, D,
gap_class. Windows is `replayable:false` (G1), so R is `not_replayable` by declaration for
every Windows run — never a logic/runtime claim.

### HT-11 — Windows campaign (2026-12-10, df-win-ep, archiving on)

Source: `reports/campaigns/HT-11-chains.json` (11 runs). **No post-reconcile gap remains:**
every rule that executed its behaviour successfully also alerted. W04/W10 did not execute
(Defender/launcher blocked), so they are outside the detection denominator — not gaps.

| df_id | E | I | Dc | R | D | gap_class | note |
|---|---|---|---|---|---|---|---|
| W01 | success | ambiguous | not_decoded | not_replayable | **alerted** (110000) | detected | marker_token = per-run base64 |
| W03 | success | ambiguous | not_decoded | not_replayable | **alerted** (110020) | detected | downloader 4104; nonce objective met |
| W04 | blocked | not_ingested | — | not_replayable | not_alerted | not_classified | E=blocked (handle variant not executed) |
| W06 | success | ambiguous | not_decoded | not_replayable | **alerted** (110050) | detected | `\x5c+` + if_sid 92300 fix confirmed live |
| W07 | success | ambiguous | not_decoded | not_replayable | **alerted** (110060) | detected | create+delete both carry run_id (→ I ambiguous) |
| W08 | success | ingested | decoded | not_replayable | **alerted** (110071) | detected | System 104, if_sid 63104 |
| W09 | success | ambiguous | not_decoded | not_replayable | **alerted** (110080) | detected | certutil -decode |
| W10 | blocked | ingested | not_decoded | not_replayable | not_alerted | not_classified | E=blocked; telemetry_collection_gap (above) |
| W11 | success | ambiguous | not_decoded | not_replayable | **alerted** (110101) | detected | 8-logon burst (lockout disabled for clean run) |
| W12 | success | ingested | decoded | not_replayable | **alerted** (110110) | detected | Security 4732, if_sid 60154 |
| W13 | success | ambiguous | not_decoded | not_replayable | **alerted** (110120) | detected | sc.exe EID1 + 7045 siblings |

Coverage (`reports/campaigns/HT-11-coverage.json`): technique-execution detection **6/6**
Windows identifiers (T1059.001, T1547.001, T1053.005, T1140, T1110.001, T1098.007);
rule-path validation **9/9** Windows rules; technique-simulation MTTD median **4.86 s**,
p90 **7.0 s**, max **9.96 s** (n=7). Behavioural precision **1.0** (TP=5, benign_tp_variant=1,
FP=0); actionability precision **5/6 = 0.83**; review completeness **6/9 = PARTIAL** — W08,
W11, W12 (window_attributes association) are UNREVIEWED in `alert-review.csv`, awaiting HT-13.

Notes: `I=ambiguous` on several detected rows is honest — the wrapper's create+delete pair
both embed the run_id, so the raw-event ingestion stage sees two candidates; the detection
verdict (single rule-specific alert) is unaffected. W04/W10 `E=blocked` are legitimate
non-destructive outcomes (never disable Defender), not collection gaps.

### HT-10 — Linux campaign

_Pending HT-10 execution (df-lin-ep)._
