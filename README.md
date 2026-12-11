# DetectForge

A reproducible detection-as-code lab. Sigma rules are compiled deterministically into
Wazuh rules, validated in CI by replaying positive and negative events through the real
`analysisd`, deployed to a single-node Wazuh manager, and exercised against two isolated
VMware endpoints with non-destructive purple-team simulations. Every number reported here
comes from committed evidence, measured once against a frozen ruleset.

The detection ruleset is frozen at tag `rules-v1.0`
(SHA-256 `0f5c35302c54012c43997e4ee035d03aef8ae822e58ccffb9243f39eb8a5c4b2`).

## Architecture

```
Sigma YAML (rules/sigma/)
  -> deterministic compiler (pySigma parse + narrow custom Wazuh XML emitter)
  -> Wazuh 4.14.11 manager (Docker, single node)
  -> logtest replay CI (positive + negative fixtures, stateful correlation scenarios)
  -> isolated endpoints (Windows + Linux VMware VMs, one at a time, host-only network)
  -> metrics (coverage, precision, MTTD) and a post-freeze held-out evaluation
```

The compiler is fail-closed: it parses each Sigma rule, assigns a deterministic rule id
from `rules/id-registry.yaml`, emits Wazuh XML, and refuses to produce output on any id
collision, unmapped field, or ambiguous log source. Raw telemetry never enters the
repository; a pre-commit and CI privacy guard rejects raw Wazuh log filenames, raw event
keys, and identifying data.

## Lab topology

| Component | Detail |
|---|---|
| Manager | Wazuh 4.14.11 in Docker (`detectforge-wazuh.manager-1`), agent ports bound to the host-only interface, API on loopback |
| Windows endpoint | `df-win-ep`, agent id `004`, `192.168.72.21`, Sysmon + PowerShell logging + custom event channel |
| Linux endpoint | `df-lin-ep`, agent id `001`, `192.168.72.20`, auditd `df_*` rules + Apache CGI |

Endpoints run on host-only networking with no default route during campaigns, so a
simulation cannot reach anything outside the lab.

## Rule inventory (110000-110210)

Twenty-two detections: thirteen Windows and nine Linux. Each rule owns a contiguous id
slot; correlation rules use a base selection rule plus a frequency sibling.

| Id | Ref | Detection |
|---|---|---|
| 110000 | W01 | Encoded PowerShell command line |
| 110010 | W02 | Office spawned a command interpreter (replay-only) |
| 110020 | W03 | PowerShell download cradle |
| 110030 | W04 | LSASS handle opened (memory read) |
| 110040 | W05 | Kerberos RC4 service ticket (replay-only) |
| 110050 | W06 | Registry Run-key value set |
| 110060 | W07 | Scheduled task created via schtasks |
| 110070 | W08 | Event log cleared (siblings 110071) |
| 110080 | W09 | Certutil decode or download |
| 110090 | W10 | Regsvr32 scriptlet from URL |
| 110100 | W11 | Failed logon burst (frequency sibling 110101) |
| 110110 | W12 | Member added to local Administrators |
| 110120 | W13 | Service created via sc.exe (siblings) |
| 110130 | L01 | Cron configuration modified |
| 110140 | L02 | Setuid bit set via chmod |
| 110150 | L03 | Interactive root shell via sudo |
| 110160 | L04 | Reverse-shell command-line pattern |
| 110170 | L05 | SSH failed-password burst (frequency sibling 110171) |
| 110180 | L06 | Audit configuration tampering (siblings) |
| 110190 | L07 | Systemd unit created or modified |
| 110200 | L08 | Shell executed under a web-service account |
| 110210 | L09 | User added to a privileged group |

## Results

### Benign baseline: zero false positives

Four isolated hours on each endpoint (eight hours total, 6,225 archived agent events)
with normal administrative activity produced **no** DetectForge rule firings on the benign
workload. One Linux alert fired (110150) and was the sudo used to launch the baseline
harness itself, correctly classified as benign administrative activity rather than a
workload false positive.

| Endpoint | Hours | Archived events | DetectForge alerts | False positives |
|---|---|---|---|---|
| df-win-ep | 4 | 2,667 | 0 | 0 |
| df-lin-ep | 4 | 3,558 | 1 (launch sudo, benign) | 0 |
| Total | 8 | 6,225 | 1 | 0 |

### Held-out evaluation

After the freeze, a pre-registered held-out campaign ran 256 scenarios (positives plus
near-miss benign negatives, eight repetitions each) on the two isolated endpoints. Raw
captures were sealed outside the repository, labels were drafted blind from the execution
manifest, and the ruleset was scored once. Across the fourteen rules with at least five
positive and five negative observations:

| Metric | Value |
|---|---|
| Precision | 0.912 |
| Recall | 0.830 |
| F1 | 0.869 |
| True positives / false positives / false negatives | 93 / 9 / 19 |

![Live Wazuh manager status and both enrolled agents](docs/screenshots/wazuh-manager-live.png)

![Held-out evaluation summary with a passing frozen-ruleset verification](docs/screenshots/heldout-eval-results.png)

![A sanitised DetectForge alert alongside passing tests and linters](docs/screenshots/alert-and-tests.png)

### Documented coverage limitations

These are known gaps, carried honestly rather than tuned away after the freeze:

- **W04 (110030):** the LSASS memory-read simulation is blocked by Defender/ASR in the
  lab, so no telemetry is produced and the rule cannot be exercised live.
- **W10 (110090):** regsvr32 scriptlet execution is a collection gap; the Sysmon
  configuration excludes regsvr32 from script-block logging, so the event is not emitted.
- **L04 (110160):** the reverse-shell pattern is a collection gap; the baseline does not
  audit shell-child process creation.
- **W06 (110050):** the Run-key write executed but did not match live; the registry path
  casing in the decoded event differs from the rule anchor.
- **W11 (110100/110101):** the failed-logon burst detects reliably at the base rule, but
  the brute-force frequency sibling crossed its threshold in only one of eight runs.

## Quickstart

Prerequisites: Python 3.13+ and Git. The lab additionally needs Docker Desktop (WSL2),
VMware Workstation, and Vagrant.

```powershell
# Offline validation (no lab required)
python tools\verify_repo_root.py        # confirm a safe repository root
python -m pytest -q                     # full unit, golden, hostile-input and correlation suite
python -m ruff check .                  # lint
python metrics\eval.py verify           # confirm the compiled ruleset matches the frozen hash
```

```powershell
# Lab operations
make stack-up                           # preflight, then start the Wazuh manager
make vm-up-windows                      # bring up the Windows endpoint (refuses if the other VM runs)
make vm-up-linux                        # bring up the Linux endpoint
```

## Safety and privacy

- No raw telemetry or identifying data is committed. All raw captures live under
  `DF_LAB_DIR`, outside the repository, and a fail-closed privacy guard enforces this in
  pre-commit and CI.
- Simulations are harmless variants run by the operator on isolated VMs; nothing targets a
  third party.
- Held-out lab metrics are reproducible by the key holder and integrity-verifiable by any
  holder of the sealed dataset. Independent third-party reproduction is not claimed.

## License

MIT, see [LICENSE](LICENSE).
