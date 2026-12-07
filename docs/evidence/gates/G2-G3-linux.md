# Gate evidence — G2 (Linux decoding) and G3 (correlation/session), real 4.14.11 manager

- **Date:** 2026-12-07
- **Manager:** detectforge-wazuh.manager-1 (Wazuh 4.14.11, pinned by digest), API on 127.0.0.1:55000.
- **Samples:** real events generated on the live Ubuntu endpoint (df-lin-ep, 192.168.72.20)
  and replayed through `PUT /logtest`. Raw endpoint data is not committed (privacy-guard);
  the representative lines below are sanitised (lab placeholder IPs/users).
- **Deployed ruleset:** `build/wazuh/detectforge_rules.xml` via `make deploy`
  (analysisd -t -> backup -> restart -> health -> rollback-on-failure).

## G2 — Linux decoding and rule attribution (per source)

General finding: a Wazuh `<match type="pcre2">` runs against the **post-predecoder**
log (timestamp, hostname and the `program:` tag stripped). Patterns must match that
text, not the raw line (built-in 5402 uses ` ; USER=root ; COMMAND=`, not `sudo:...`).
A bare full-log rule also loses to the decoder's built-in rule, so DetectForge rules
are anchored into the decoder tree with `if_sid`/`if_group`.

| Source | Decoder | Anchor | Result on a real sample |
|---|---|---|---|
| auth.log sudo (L03) | `sudo` | `if_sid 5400` | sudo→shell COMMAND fires **110150** (level 5); sudo→apt falls through to built-in 5403. PASS |
| auth.log sshd (L05 base) | `sshd` | `if_sid 5760` | "Failed password" fires base **110170**. PASS |
| auth.log usermod/gpasswd (L09) | `usermod` | native (no competing built-in) | "add 'dftest' to group 'sudo'" fires **110210** (level 8). PASS |
| auditd (L02) | `auditd` | `if_sid 80700` | `chmod 4755` EXECVE fires **110140** (level 12); `audit.execve.a0=chmod`, setuid match. PASS |
| auditd (L07) | `auditd` | `if_sid 80700` | systemd-unit write (key `df_systemd`, exe `/usr/bin/tee`) fires **110190** (level 8). PASS |
| auditd (L01, L04, L06, L08) | `auditd` | `if_sid 80700` | share the verified decoder + anchor; full real-sample capture completes in the Phase 4 Linux campaign (HT-10). |

G2 verdict: **auth.log and auditd decoding paths confirmed**; DetectForge rules fire
on real decoded events and are attributed to the expected rule id. CI replay (tier A)
is therefore claimable for the Linux sources, with L01/L04/L06/L08 evidence finalised
from the campaign capture.

## G3 — correlation and session semantics (logtest, L05)

- **Frequency is honoured in a logtest session, and fires at EXACTLY the threshold.**
  Built-in 5712 and DetectForge 110171 both fire on event 8 of 8 — no off-by-one.
- **`<same_field>srcip</same_field>` does NOT group** (burst never fired); Wazuh's
  dedicated **`<same_source_ip/>`** does. The compiler maps `group_by: srcip` to it.
- **A level-0 base selection is NOT counted** for frequency. The correlation base
  compiles at **level 2** — below the default alert-log threshold (3), so it is silent
  in alerts.json, yet still counted (Wazuh's own 5710/5760 bases are non-zero too).
- **Scenarios:** C1 (8 same-ip failures) → 110171 on event 8; C2 (7 failures) → no fire;
  C3 (split 4+4 ips) → no fire. PASS.
- **Session cleanup:** every LogtestSession token is `confirmed_closed` (0 leaks),
  and the DELETE body **does** distinguish a real close from a not-found token (strict
  body check, PLAN §13.1/§13.3). Full `DELETE /logtest/sessions/{token}` bodies on
  4.14.11, captured live (two passes, deterministic):

  | Case | HTTP | `error` | `data.codemsg` | `data.messages[0]` |
  |---|---|---|---|---|
  | active token closed | 200 | 0 | `0` | `INFO: (7206): The session '<token>' was closed successfully` |
  | already-deleted (same token again) | 200 | 0 | `-1` | `ERROR: (7004): No session found for token '<token>'` |
  | unknown / malformed token | 400 | 7000 | — | `(7309): '<token>' is not a valid token` |

  The plan's hypothesised `data.affected_items` / `data.total_affected_items` are
  **absent** on this endpoint. The bodies are **not** identical, so §13.1's escalation
  (no distinguishing field) does not apply. `classify_delete_response` now requires
  `codemsg == 0` **and** a success message naming the token, which fixed a latent
  false-positive (the token also appears in the `No session found for token '<token>'`
  ERROR body, so a "token in any message" check would have confirmed an already-deleted
  session). Verified live: active → `confirmed_closed`; already-deleted and unknown →
  `cleanup_unverified`. Closure is also real empirically (a reused token yields a new
  session).

G3 verdict: **frequency, same-field grouping and session handling confirmed** for the
Linux source; C1–C3 pass tier A. C4 (timeframe expiry) is a timing scenario left to
tier B. W11 (Windows) correlation is **pending G1** (needs the Windows endpoint).

## G1 — Windows eventchannel: PENDING

Blocked on the Windows Server 2025 eval endpoint (HT-05 / ISO). Until G1 runs, all
Windows rules remain `replay: unproven` and `<same_field>win.eventdata.targetUserName</same_field>`
for W11 is unconfirmed.
