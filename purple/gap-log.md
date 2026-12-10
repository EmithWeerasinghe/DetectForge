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
every Windows run — never a logic/runtime claim. Linux is `replayable:true` (G2): R comes
from metrics/replay_runs.py replaying the captured event through the live logtest API.

Association (HT-10/HT-11 refinement): the per-run marker is **globally unique**, so every
record carrying it belongs to that run. Multiple records of one action (auditd emits several
per event; a create+delete pair both carry the id) are one logical hit — `ingested`, not
`ambiguous`. `ambiguous` is reserved for the **weak** `window_attributes` method (non-unique
attributes, so >=2 in-window candidates are genuinely ambiguous).

### HT-11 — Windows campaign (2026-12-10, df-win-ep, archiving on)

Source: `reports/campaigns/HT-11-chains.json` (11 runs). **No post-reconcile gap remains:**
every rule that executed its behaviour successfully also alerted. W04/W10 did not execute
(Defender/launcher blocked), so they are outside the detection denominator — not gaps.

| df_id | E | I | Dc | R | D | gap_class | note |
|---|---|---|---|---|---|---|---|
| W01 | success | ingested | not_decoded | not_replayable | **alerted** (110000) | detected | marker_token = per-run base64 |
| W03 | success | ingested | not_decoded | not_replayable | **alerted** (110020) | detected | downloader 4104; nonce objective met |
| W04 | blocked | not_ingested | — | not_replayable | not_alerted | not_classified | E=blocked (handle variant not executed) |
| W06 | success | ingested | not_decoded | not_replayable | **alerted** (110050) | detected | `\x5c+` + if_sid 92300 fix confirmed live |
| W07 | success | ingested | not_decoded | not_replayable | **alerted** (110060) | detected | schtasks create |
| W08 | success | ingested | decoded | not_replayable | **alerted** (110071) | detected | System 104, if_sid 63104 |
| W09 | success | ingested | not_decoded | not_replayable | **alerted** (110080) | detected | certutil -decode |
| W10 | blocked | ingested | not_decoded | not_replayable | not_alerted | not_classified | E=blocked; telemetry_collection_gap (above) |
| W11 | success | ambiguous | not_decoded | not_replayable | **alerted** (110101) | detected | 8-logon burst (window_attributes, non-unique) |
| W12 | success | ingested | decoded | not_replayable | **alerted** (110110) | detected | Security 4732, if_sid 60154 |
| W13 | success | ingested | not_decoded | not_replayable | **alerted** (110120) | detected | sc.exe EID1 + 7045 siblings |

Coverage (`reports/campaigns/HT-11-coverage.json`): technique-execution detection **6/6**
Windows identifiers (T1059.001, T1547.001, T1053.005, T1140, T1110.001, T1098.007);
rule-path validation **9/9** Windows rules; technique-simulation MTTD median **4.86 s**,
p90 **7.0 s**, max **9.96 s** (n=7). Behavioural precision **1.0** (TP=5, benign_tp_variant=1,
FP=0); actionability precision **5/6 = 0.83**; review completeness **6/9 = PARTIAL** — W08,
W11, W12 (window_attributes association) are UNREVIEWED in `alert-review.csv`, awaiting HT-13.

W11 `I=ambiguous` is honest: the 4625 burst is associated by `window_attributes`
(targetUserName=dftest), which sees many in-window candidates. The detection verdict (the
110101 frequency alert) is unaffected. W04/W10 `E=blocked` are legitimate non-destructive
outcomes (never disable Defender), not collection gaps.

### HT-10 — Linux campaign (2026-12-10, df-lin-ep, isolated, archiving on)

Source: `reports/campaigns/HT-10-chains.json` (9 runs). df-lin-ep booted via vmrun and the NAT
NIC brought down in-guest (no default route; only lo + host-only eth1 up; agent active).
**8/9 detected**; L04 is the one documented lab-partial gap.

| df_id | E | I | Dc | R | D | gap_class | note |
|---|---|---|---|---|---|---|---|
| L01 | success | ingested | decoded | **rule_matches** | **alerted** (110130) | detected | cron logger exec; replay-confirmed |
| L02 | success | ingested | decoded | **rule_matches** | **alerted** (110140) | detected | setuid safe variant; replay-confirmed |
| L03 | success | ambiguous | not_decoded | not_replayable | **alerted** (110150) | detected | sudo (window_attributes dstuser=dftest) |
| L04 | success | not_ingested | — | not_replayable | not_alerted | **collection_gap** | `bash -c 'echo>/dev/tcp'` is a bash builtin → NO execve emitted (documented L04 lab-partial); rule is fixture/replay-validated |
| L05 | success | ambiguous | not_decoded | not_replayable | **alerted** (110171) | detected | sshd burst (frequency; window_attributes srcip) |
| L06 | success | ingested | decoded | rule_no_match | **alerted** (110180) | detected | audit tamper; single-event replay hit built-in 80700 in isolation, but fires 110180 live |
| L07 | success | ingested | decoded | **rule_matches** | **alerted** (110190) | detected | systemd unit enable; replay-confirmed |
| L08 | success | ingested | not_decoded | not_replayable | **alerted** (110200) | detected | CGI www-data; marker also in web-accesslog (replay decoder mismatch) |
| L09 | success | ambiguous | not_decoded | not_replayable | **alerted** (110210) | detected | usermod (window_attributes dstuser=dftest) |

Coverage (`reports/campaigns/HT-10-coverage.json`): technique-execution detection **5/5**
Linux identifiers (T1053.003, T1543.002, T1059.004, T1110.001, T1098.007); rule-path validation
**8/9** Linux rules (L04 = collection_gap); technique-simulation MTTD median **1.63 s**, p90
**16.0 s**, max **25.6 s** (n=5; L01's cron/journal path dominates the tail). Linux replay
independently confirmed **R=rule_matches** for L01, L02, L07.

**Combined (HT-11 + HT-10): technique-execution detection 9/9** distinct technique-executable
identifiers (exceeds the ≥7/9 DoD target); rule-path validation 17/18 lab-exercisable rules
with an E=success run (L04 the sole non-alert); 18/20 lab-exercisable rules reached E=success
(W04/W10 Defender/launcher-blocked). 6 UNREVIEWED window_attributes alerts (W08/W11/W12/L03/
L05/L09) await HT-13.

### L04 — reverse-shell pattern — `collection_gap` (documented lab-partial)
`bash -c 'echo DF-<id> > /dev/tcp/127.0.0.1/4444'`: the `/dev/tcp` redirection and `echo` are
bash **builtins**, so no `execve` is emitted for the technique — only the `nc -l` listener
execve appears (correctly unmatched, not a reverse shell). The rule logic is validated by
fixtures/replay; the live safe variant cannot produce the matching execve on this sensor. This
is the plan's declared L04 limitation ("no execve when used inside a running shell"), not a
logic defect. A test-harness note: an earlier `python3` emit() call leaked the marker into
audited argv and false-associated L04; emit() was rewritten in pure bash so no marker reaches
any audited execve.
