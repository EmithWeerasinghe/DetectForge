# DetectForge — Purple-team run sheet (HT-10 sign-off)

> **Status: SIGNED OFF (HT-10) — 2026-12-10.** Scenario classes and declared objectives
> below are approved and frozen; the campaign tooling may run against this sheet.
> This sheet defines one **primary scenario per lab-exercisable rule** (20 rules), each
> with a `scenario_class` and a `technique_objective_declared` flag. Per PLAN §16.4 these
> fields are **signed off before** any campaign and are the *only* source of a run's
> security `relevance`. A `benign_safe_variant` can never yield `adversary_simulated`.
>
> **How to sign off:** review each row's `scenario_class` and declared objective; mark the
> sheet signed (name + UTC) at the bottom, or return edits. The campaign tooling refuses to
> run against an unsigned sheet.

## Scenario-class legend (PLAN §16.4)

| class | objective declared | meaning |
|---|---|---|
| `threat_simulation` | **true** | performs the technique's defined behaviour with a harmless payload |
| `benign_safe_variant` | **false** (fixed) | exercises the rule's telemetry but does **not** achieve the technique objective |
| `benign_admin_activity` | **false** | legitimate administrative behaviour |

> **`technique_objective_achieved = declared ∧ verified`.** For every `benign_safe_variant`
> row (W04, W08, W10, W13, L02, L04, L06) and every `benign_admin_activity` row (L03),
> `technique_objective_achieved` is **false** and fixed — these runs report under **rule-path
> validation coverage** only and never enter technique-execution coverage or the headline
> MTTD (PLAN §16.3/§16.4). L01-exec stays `threat_simulation` (objective true): the cron job
> actually executes; the comment-only cron write is the optional `L01-safe` variant.

Counts (must total the 20 lab-exercisable rules): `threat_simulation` 12 + `benign_safe_variant` 7 + `benign_admin_activity` 1 = **20**.
Replay-only rules (W02, W05) are **not** in this sheet — no lab scenario.

Every run also carries: a `DF-<run-id>` marker where the behaviour allows (association,
§16.2), an independent execution check (E), the objective check below (sets
`technique_objective_verified`), the in-VM isolation check, and the host/endpoint clock
offset. `technique_objective_achieved = declared ∧ verified`.

---

## Windows (df-win-ep, Windows Server 2025, agent id 004)

> **G1 status (2026-12-10, ADR-0005 / docs/evidence/gates/G1-windows.md).** The Sysmon /
> PowerShell rules are anchored `if_group`/`if_sid` and the four live-triggerable ones are
> **verified firing**. The remaining rows carry a **collection/field/anchor caveat** to be
> reconciled *during* this campaign (that is the point of HT-11). Rows are not blocked on
> the caveat — the campaign captures the real event and the gap is attributed per §16.1.

| df_id | rule id | primary scenario (benign) | scenario_class | obj. declared | objective check (sets verified) | G1 live status |
|---|---|---|---|---|---|---|
| W01 | 110000 | `powershell -EncodedCommand` of base64(`Write-Output DF-<run-id>`) | `threat_simulation` | **true** | PowerShell output contains the marker (decoded command ran) | **fires** (L13, replaces 92057) |
| W03 | 110020 | download-cradle fetches `/df-<run-id>.ps1` from a wrapper loopback listener; body prints `DF-<run-id>-<nonce>` | `threat_simulation` | **true** | all 3: one GET→200 with exact byte count; served-body SHA-256 == recorded; stdout == nonce line (§16.4) | **fires** (L12) |
| W06 | 110050 | HKCU Run value `DFTest-<run-id>` = `cmd.exe /c exit`, then deleted | `threat_simulation` | **true** | Run value present pre-cleanup **and** its data is a valid command line whose exe exists | EID13 flows; **field reconcile** (targetObject) this campaign |
| W07 | 110060 | `schtasks /create` task `DFTest-<run-id>`, far-future trigger, then deleted | `threat_simulation` | **true** | task registered with a trigger **and** its action exe resolves | **fires** (L8) |
| W09 | 110080 | `certutil -decode` a benign `DF-<run-id>.b64` | `threat_simulation` | **true** | decoded file hash matches | **fires** (L12) |
| W11 | 110100 | scripted failed local logons for `dftest` (lockout threshold checked first), burst ≥ 8 / 120 s | `threat_simulation` | **true** | failed-attempt count ≥ threshold | Security-channel: **anchor pinned this campaign** (tier B) |
| W12 | 110110 | add then remove `dftest` in local Administrators | `threat_simulation` | **true** | membership present before removal | Security-channel: **anchor pinned this campaign** |
| W04 | 110030 | open an LSASS handle with `0x1010` then close it (no read/dump) | `benign_safe_variant` | false | n/a (registration-only; handle opened) | anchor set; **live deferred** (Defender/ASR risk) |
| W08 | 110070 | clear the custom `DetectForgeTest` channel (System 104). Security 1102 is fixture-only — **never** clear the Security log | `benign_safe_variant` | false | n/a | System/Security: **anchor pinned this campaign** |
| W10 | 110090 | `regsvr32 /i:http://127.0.0.1:<port>/df-<run-id>.sct scrobj.dll` — loopback 404, nothing loads | `benign_safe_variant` | false | n/a (a Defender block is recorded as E=blocked) | **collection gap**: sysmon-config excludes regsvr32 EID1 — fix sysmon-config/source this campaign |
| W13 | 110120 | `sc.exe create DFTestSvc-<run-id> binPath= "cmd.exe /c exit" start= auto`, never started, deleted | `benign_safe_variant` | false | n/a (StartType + binPath recorded as registration evidence only) | multi-channel (Sysmon 1 + System 7045): **per-term anchor pinned this campaign** |

---

## Linux (df-lin-ep, Ubuntu 24.04, agent id 001) — G2 PASSED (ADR-0005)

| df_id | rule id | primary scenario (benign) | scenario_class | obj. declared | objective check (sets verified) |
|---|---|---|---|---|---|
| L01 | (L01-exec) | `/etc/cron.d/df-<run-id>` running `logger -t dftest DF-<run-id>`; wait ≤ 90 s for the marker in the journal, then delete | `threat_simulation` | **true** | cron-emitted marker appears in the journal (a job actually ran) |
| L03 | — | `sudo -i` as `dftest` | `benign_admin_activity` | false | n/a (use, not abuse; most hits expected `benign_tp`) |
| L05 | — | `sshpass` loop with a wrong password to 127.0.0.1 for `dftest`, burst ≥ 8 / 120 s | `threat_simulation` | **true** | failed-attempt count ≥ threshold |
| L07 | (L07-exec) | `df-<run-id>.service` (Type=oneshot, ExecStart=/bin/true) **enabled**, never started, then disabled + removed | `threat_simulation` | **true** | `is-enabled` = enabled **and** `systemd-analyze verify` passes |
| L08 | — | Apache mod_cgid `/cgi-bin/df-test.sh` (`#!/bin/sh`→`id`) via `curl http://127.0.0.1/cgi-bin/df-test.sh?DF-<run-id>` | `threat_simulation` | **true** | CGI response contains `uid=33` (shell ran as www-data) |
| L09 | — | `usermod -aG sudo dftest`, then `gpasswd -d` | `threat_simulation` | **true** | membership present before removal |
| L02 | — | `chmod u+s /tmp/df-<run-id>` (empty, non-executable file) | `benign_safe_variant` | false | n/a |
| L04 | — | `bash -c 'echo DF-<run-id> > /dev/tcp/127.0.0.1/4444'` to a local listener | `benign_safe_variant` | false | n/a (one-line write to a local listener, no shell) |
| L06 | — | add then remove an auditd watch `-k df_test_<run-id>` (auditing never disabled) | `benign_safe_variant` | false | n/a (removes only our own test watch; auditing not impaired) |

Optional extra scenarios (listed, not counted; objective false): L01-safe (comment-only cron
file), L07-safe (unenabled unit).

---

## Operator sign-off (HT-10)

By signing, you confirm each `scenario_class` and declared objective above, and that every
`benign_safe_variant` / `benign_admin_activity` row is understood **not** to simulate an
adversary (it validates the rule path only).

```
Signed-off-by: operator (DetectForge owner)   UTC: 2026-12-10
HT-10 approved: scenario_class + technique_objective_declared per the table above.
L01-exec confirmed threat_simulation (9 technique-executable identifiers unchanged).
```
