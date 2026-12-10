# Gate G1 — Windows eventchannel replay fidelity (live df-win-ep)

- **Date:** 2026-12-10
- **Manager:** detectforge-wazuh.manager-1, Wazuh 4.14.11 @digest (single-node, loopback API)
- **Endpoint:** df-win-ep, Windows Server 2025 Desktop Experience, Wazuh agent 4.14.11,
  agent id **004**, status **active**, VMnet via NAT (host-only switch deferred, §8.1).
- **Outcome:** native logtest replay **FAIL** (not faithful for eventchannel) →
  Windows rules `replay: unproven`, integration-validated. Correct live anchor
  **proven** (`if_group`/`if_sid` into the decoder tree, out-levelling the built-in).

## 1. Telemetry reaches the manager and decodes as `windows_eventchannel`

After the provisioning fix (§4), real events flow and decode via the compiled-in
`windows_eventchannel` decoder, hitting Wazuh built-in rules:

| Trigger (benign, run-id marked) | Channel | Built-in rule that fired |
|---|---|---|
| Encoded PowerShell (`-EncodedCommand`) | Microsoft-Windows-Sysmon/Operational (EID 1) | **92057** level 12 "…executed a base64 encoded command" |
| Download-cradle 4104 scriptblock | Microsoft-Windows-PowerShell/Operational (EID 4104) | **91837** level 4 "Get-Content -Stream or Invoke-Expression" |
| Process creation | Security (4688) | 67027 / Sysmon 92027 |

Channel-arrival counts after one trigger: Sysmon/Operational ×28, PowerShell/Operational ×10.
The decoded field names match `field-mappings.yaml`: `win.eventdata.image`,
`win.eventdata.commandLine`, `win.eventdata.parentImage`, `win.system.channel`,
`win.system.eventID`.

## 2. Native logtest replay (candidate a) — NOT faithful

`PUT /logtest` with `log_format: eventchannel` (also tried `windows_eventchannel`) and the
agent-form event `{"win":{"system":{…},"eventdata":{…}}}`:

```
decoder: json          # generic JSON decoder, NOT windows_eventchannel
matched rule: (none)   # no DetectForge or built-in match
```

Tried with both the synthetic W01 fixture event and a real captured event — both decode as
`json`. The `windows_eventchannel` decoder is C-compiled (no XML definition under
`ruleset/decoders/`) and is not reached through the logtest JSON path on 4.14.11, so
eventchannel replay cannot be proven faithful in CI. → §13.1 G1-fail branch.

## 3. Integration tier (live) — decoded_as shadowed; if_group wins

DetectForge rules as deployed (anchored `<decoded_as>windows_eventchannel</decoded_as>`,
loaded + enabled per API: 110000 level 8, 110020 level 12, 28 df rules enabled):

```
110000 (W01, decoded_as) on real encoded-PS event:   0 alerts
110020 (W03, decoded_as) on real 4104 event:         0 alerts
```

Probe rule — W01's exact command-line logic, anchored `<if_group>sysmon_event1</if_group>`
at level 13:

```
199990 (if_group, level 13):   FIRED (1 alert) on the encoded-PS event
92057  (built-in, level 12):   did NOT fire on that same event (replaced)
```

Timestamps: earlier encoded event (03:25:08) → 92057; after the probe deployed, the next
encoded event (03:35:21) → 199990 only. Confirms: **one alert per event; the higher-level
`if_group` child into the decoder tree wins.**

Loader note: a probe variant adding `<field name="win.eventdata.image">` under `if_group`
raised `(5107) Syntax error on tag 'win.eventdata.image'` and crashed analysisd (reverted,
manager restored healthy). The winning probe used `win.eventdata.commandLine` only. The
Windows emitter's field emission must be validated under the `if_group` form before golden
regeneration.

## 4. Provisioning fix (baked into infra/windows/provision.ps1)

- The agent MSI subscribed only to Application/Security/System → added
  `Microsoft-Windows-Sysmon/Operational` and `Microsoft-Windows-PowerShell/Operational`
  eventchannel `<localfile>` entries.
- Disabled agent auto-enrollment after the MSI's first enrol (manager has no `<force>`;
  a restart-time re-enrol is rejected as a duplicate name and knocks the agent offline).
- Corrected a stale `client.keys` left by the first SEC-1 test-4 probe (an `agent-auth`
  without `-P` silently enrolled `df-sec1-nopass` and overwrote the key): deleted the
  stale manager agent, re-enrolled df-win-ep fresh (id 004).

## 5. Re-anchor implemented + verified (2026-12-10, Option A)

- `logsource-anchors.yaml`: Sysmon/PowerShell sources changed `decoded_as` → `if_group`
  (`sysmon_event1`/`sysmon_event_10`/`sysmon_event_13`) / `if_sid 91802` (+EID 4104),
  dropping the redundant channel/eventID matches.
- Emitter (`compiler.py`): `wazuh_level` override (ADR-0010) + windows-family `\x5c`
  backslash transform (resolves the `win.eventdata.image`+`\\` loader quirk; `\x5c` loads).
- W01 `wazuh_level: 13` to beat built-in 92057. Golden regenerated; 180 tests pass; ruff
  clean; deployed (28 rules load clean via the rollback deploy).
- **Live on df-win-ep:** W01 (110000, L13), W03 (110020, L12), W07 (110060, L8),
  W09 (110080, L12) fire with decoder `windows_eventchannel`. W01 replaces built-in 92057.

### Remaining (Phase 4 Windows campaign, HT-11)

- **W06** (110050): EID13 flows (181 events/6 min) with no competing built-in, but the
  rule did not match → reconcile `win.eventdata.targetObject` against a captured event.
- **W10** (110090): sysmon-config excludes regsvr32 from Sysmon EID1 (only Security 4688
  captured it) → sysmon-config/rule-source fix (collection gap, not an anchor bug).
- **W02** (Replay-only, no Office), **W04** (lab-safe LSASS handle; Defender/ASR risk):
  load-verified only.
- **W05, W08, W11, W12, W13** (Security/System channels): still `decoded_as` /
  `replay: unproven`. Pin the version-specific `if_group` (windows_security vs
  windows_logs vs windows_system) and the W08/W13 per-term (EventID→group) anchors against
  real events (4625 burst, 1102/104 clears, 4732, 7045, 4769-needs-DC).
- Confirm W11 `same_field win.eventdata.targetUserName` on a real 4625 burst.
