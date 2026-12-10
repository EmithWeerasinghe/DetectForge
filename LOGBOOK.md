# DetectForge LOGBOOK

Chronological record of build decisions, measurements and operator hand-offs. Append-only; newest at the bottom of each phase.

Dates are UTC.

---

## Phase 0 — Bootstrap

### 2026-12-06 — Repository root established

- **Safety pre-checks (read-only) passed** before any `git init`:
  - Target `C:\Users\USER\Documents\DetectForge` exists and was empty.
  - `git rev-parse --show-toplevel` failed at both the target and `C:\Users\USER\Documents` (exit 128) — not inside any existing repository.
  - `C:\Users\USER\Documents\.git` does not exist.
- Toolchain present: Python 3.13.9, Git 2.51.2.
- Created the directory skeleton (PLAN.md §24) and core files: `PLAN.md` (approved revision 3.4a), `.gitignore`, `.gitattributes`, `.env.example`, `README.md`, `LICENSE`, `HUMAN_TASKS.md`, this logbook, `docs/decisions/ADR-0001-process.md`, `Makefile`, `tasks.ps1`, `pyproject.toml`, `requirements.in`, `.pre-commit-config.yaml`, `.gitleaks.toml`.
- Added guard tooling: `tools/verify_repo_root.py`, `tools/privacy_guard.py`, `tools/privacy_guard_patterns.txt`, plus unit tests under `tests/unit/`.

- **Guard unit tests:** 24 tests pass under stdlib `unittest` (no third-party install needed) — `python -m unittest discover -s tests/unit`. Coverage includes force-staging (`git add -f`) and `--no-verify` bypass of real Wazuh log filenames, the fixture exemption, IP/raw-key content rules, and the repo-root guard.
- **First commit:** `a4490be` — `chore(bootstrap)` scaffold + guards (committed by the user's configured git identity; no email set or exposed by the build). `git rev-parse --show-toplevel` = `C:/Users/USER/Documents/DetectForge`.

### 2026-12-06 — Dev tooling installed (operator-approved downloads)

- Created `.venv` (Python 3.13.9) and installed, **hash-verified**, from `requirements.lock`:
  pysigma 2.4.0, PyYAML 6.0.4, requests 2.34.2, jsonschema 4.26.0, pytest 9.2.0,
  ruff 0.17.6, yamllint 1.38.0, pre-commit 4.7.0, pip-tools 7.7.0 (+ transitive).
- Generated the hashed lock with `pip-compile --generate-hashes --strip-extras` from `requirements.in`
  (dropped the non-existent `pysigma-backend-test` placeholder; the emitter is custom, no backend needed).
- Added `.yamllint` config; scoped `ruff` `S104` false positives (the `"0.0.0.0"` IP-allowlist literals)
  via per-file ignores in `pyproject.toml`. `ruff-format` normalised 16 files.
- `pre-commit install` done. **`pre-commit run --all-files` is fully green**:
  verify-repo-root, privacy-guard, gitleaks (0 findings), ruff, ruff-format, yamllint.
  pre-commit 4.7.0 bootstrapped its own Go toolchain for gitleaks — no system Go install needed.
- `pytest tests/unit` → **24 passed**.

**Phase 0 (Bootstrap) acceptance: MET.** Root guards pass before init and in pre-commit; toplevel is
`C:/Users/USER/Documents/DetectForge`; privacy-guard blocks every negative sample incl. force-staged
Wazuh names; pre-commit clean; gitleaks 0; guard + privacy-guard unit tests pass.

---

## Phase 1 — Platform

### 2026-12-06 — Platform code/config authored (lab bring-up deferred to operator)

Authoring progress (no containers/VMs started; verified against the live lab at HT-08):

- **Wazuh pin (`641ac04`).** `lock_images.py` resolved real 4.14.11 digests from Docker Hub →
  `images.lock` / `images.env`. `compose.yml`: prebuilt pinned images (ADR-0002 deviation —
  no local build), agent ports 1514/1515 on `HOSTONLY_IP` only, API/dashboard on loopback,
  indexer unpublished, 514/udp removed, mem limits, healthcheck incl. guard heartbeat, df-state
  volume, guard entrypoint, indexer/dashboard behind profiles. Validated with `docker compose config`.
- **Preflight (`fea49d7`).** `infra/{endpoints,profiles}.yaml` + `pipeline/detectforge/preflight`:
  pure combined-memory model (committed+margin ≤ physical AND free ≥ starting+margin; permanent
  1536 MB floor), per-op checks (stack-up 0/1 endpoints, vm-up none, campaign exact), providers
  (RAM/disk/vmrun/.vmx), fail-closed CLI. Smoke-tested on the real host (correctly refuses).
- **Archives (`d256eef`).** `evidence/rotation.py` anchored matcher (`ossec-(archive|alerts)-DD[-NNN]`
  `.(json|log)[.gz]` + `.sum`, near-misses kept) and `evidence/archives.py` pure prune selection
  (age, current-day, offloaded-verified, sidecar-after-primary, orphan ages out); gate-M1 dry-run gate.
- **Guard/controller (`0ca1de0`).** Container `df-archive-guard/*.sh` (container-local only) vs host
  `campaign/controller.py` (journal state machine, poll, ordered stop routine, recover, journal scan);
  `docker_io.py` real `docker compose exec` IO (export/manifest/prune delegate to Phase 4).

**Tests:** 68 unit tests pass (`pytest tests/unit`). pre-commit green on every commit.

### 2026-12-06 — Resource profiler, exposure check and endpoint provisioning authored

- **Resource profiler + exposure (`e582f54`).** `metrics/resource_profile.py`
  (stdlib-pure `docker stats`/mem-token/percentile parsing + live sampling; writes
  `reports/resources.json`, `--write-profiles` note at HT-08) and
  `infra/windows-host/verify-exposure.ps1` (SEC-1 host checks: listener table,
  host self-probe matrix, firewall scope; writes `evidence/exposure/*.json`,
  exit 1 on failure). PS syntax validated.
- **Linux provisioning.** `infra/vagrant/Vagrantfile` (bento/ubuntu-24.04 pinned
  `202502.21.0`, `vmware_desktop`, host-only private network, `ansible_local`,
  temporary NAT at HT-04 then disconnect) + `infra/ansible/provision.yml`
  (auditd `df_cron`/`df_exec`/`df_systemd` rules, `dftest` user, Apache2 + mod_cgid
  `/cgi-bin/df-test.sh` for L08, Wazuh agent 4.14.11 pinned/held and authd-enrolled
  to `HOSTONLY_IP`). Non-destructive; no simulation here. yamllint clean.
- **Windows provisioning.** `infra/windows/provision.ps1` (fail-closed SHA-256 checks
  on copied-in Sysmon/config/MSI; pinned Sysmon + sysmon-modular config; PS 4104
  ScriptBlock logging + 4688 cmdline; audit subcategories; custom `DetectForgeTest`
  event channel for the W08 safe variant; `dftest` local user with a locally generated
  password; pinned Wazuh agent MSI enrolled to `HOSTONLY_IP` as `df-win-ep`). Elevated-only;
  PS syntax validated.
- **Orchestration wiring.** `tasks.ps1` + `Makefile` gained real `stack-up`/`stack-down`
  (mandatory preflight → `docker compose` with both env files + `authd.pass` write +
  optional indexer/dashboard profiles) and `vm-up-linux`/`vm-up-windows` (preflight →
  `vagrant up` / `vmrun start`). Preflight runs first; Docker/VMware is touched only on pass.
- **ADRs.** `ADR-0002` (Wazuh prebuilt digest-pinned images; upstream build deviation) and
  `ADR-0003` (profiles + mandatory per-operation preflight; 1536 MB margin floor).

**Tests:** 71 unit tests pass (`pytest tests/unit`); ruff + yamllint clean.

**Phase 1 authoring complete.** **Bring-up (HT-01..06), SEC-1, gate M1, measured
resources and the margin p95 all execute at the operator step**, not here. The acceptance
criteria that need the live lab (SEC-1 real output, manager-restart/soft-stop/killed-guard
demonstrations, gate-M1 rotation listings, measured `profiles.yaml`) remain open until then.

---

## Phase 2 — Rules as code

### 2026-12-06 — Compiler, 22 rules and gate logic authored (gates run at HT-08)

- **Compiler (`pipeline/detectforge/compile`).** Sigma is canonical; pySigma parses
  and validates; a narrow emitter we own renders Wazuh 4.14.11 XML for the supported
  subset only (ADR-0004). The emitter walks the parsed condition tree: same-field ORs
  fold into one alternation `<field>`, the rest goes to DNF (OR → sibling rules, max 3),
  AND-terms emit as ANDed `<field>`/`<pcre2>` matchers, single-field negation →
  `negate="yes"`. Correlation rules emit a silent (level 0) selection rule plus a
  `frequency`/`timeframe`/`same_field` sibling via `if_matched_sid`. **Fail-closed:** any
  unsupported construct, unmapped field, unknown logsource or metadata error raises a
  `CompileError` and writes nothing. **Deterministic:** no timestamps, sorted conditions,
  source SHA-256 + Sigma id + df_id in each rule's `<info>`; `--check` compiles twice and
  compares the hash.
- **Config.** `pipeline/config/{logsource-anchors,field-mappings,severity-map,attack-version}.yaml`
  and `rules/id-registry.yaml` (block 110000-110299, 10-id slots) + `rules/schema/`.
  Decoder/channel/field names are best-effort pending G1/G2 confirmation (ADR-0005).
- **22 core rules** (`rules/sigma/{windows,linux}`): 13 Windows + 9 Linux, compiling to
  **28 Wazuh rules** (W08/W09/W13/L06 siblings, W11/L05 frequency). XML well-formed;
  output locked by the golden fixture `tests/golden/detectforge_rules.xml`.
- **Gates G1/G2/G3** (`pipeline/detectforge/gates`): pure logtest-response parsing and
  per-source verdict logic, unit-tested now. The runner reports `GATES PENDING` and exits
  non-zero without a live manager — **no fabricated passes**. Live execution + evidence in
  `docs/evidence/gates/` is HT-08 (ADR-0005).
- **Wiring.** `compile` / `compile-check` targets in `tasks.ps1` + `Makefile`.
- **ADRs:** 0004 (Sigma + narrow emitter), 0005 (logtest replay/sessions/gates, outcomes
  PENDING), 0010 (rule ids, severity, mapping confidence). `docs/sigma-support-matrix.md`.
- **privacy-guard:** exempted `tests/golden/` from the raw-content scan (it holds compiler
  output with Wazuh field *names*, never telemetry); path rules still apply.

**Tests:** 104 unit tests pass (`pytest tests/unit`); ruff + yamllint clean; compile
deterministic. **Gates G1/G2/G3 and CI replay execute at HT-08** against the live manager;
until then Windows/Linux rules are `replay: unproven` by design.


---

## Phase 3 — Test harness & CI

### 2026-12-07 — Fixtures, logtest sessions, correlation, CI and regression gate authored (live replay at HT-09)

- **Fixtures (`tests/fixtures/W01..W13.yml`, `L01..L09.yml`).** One file per rule, each
  with `provenance: synthetic (authored)` and ≥ 1 positive / ≥ 1 negative case. Positives
  target real compiled rule ids (siblings and correlation selection ids included);
  negatives expect no DetectForge rule (`null`). Windows cases carry an eventchannel JSON
  `event` object; auditd/syslog cases carry the verbatim raw log line. These are
  development fixtures (PLAN §17): never held-out, never real telemetry.
- **Logtest sessions (`pipeline/detectforge/replay/session.py`).** `LogtestSession` context
  manager reuses one token per scenario, fails the scenario on a token mismatch, and in
  `finally` issues `DELETE /logtest/sessions/{token}`, classifying the body as
  `confirmed_closed` vs `cleanup_unverified` (HTTP 200 alone is never enough, per G3/§13.3).
  `LeakTracker` records every token; any unverified cleanup fails the suite. Transport is a
  `Protocol`, so the runner is unit-tested with a mock and run live with `WazuhLogtestClient`
  (`client.py`, live-only).
- **Correlation (`tests/correlation/scenarios.yaml`, `tiers.yaml`;
  `replay/correlation.py`).** W11/L05 scenarios C1–C5 (threshold reached, below, split
  group-by, timeframe expiry, session-isolation) with their designated tiers. Tier is
  `pending` until G1–G3 run (§13.4); C4 needs G3, C5 is tier-A-or-N/A. Firing semantics are
  validated offline against the thresholds.
- **Runner + replay CLI (`replay/runner.py`, `replay/__main__.py`).** `run_fixtures` drives
  fixtures through a transport, asserts expected ids, and builds the regression results map
  (with a `tier` field). Without `--manager-url/--user/--password` the CLI prints
  `REPLAY PENDING` and exits 3 — **no fabricated results**.
- **Regression gate (`report/regression.py`, `regression_cli.py`).** Diffs a results map
  against the committed baseline `reports/baseline/detection-results.json`
  (`status: PENDING MEASUREMENT`, empty results until HT-09) and fails on regressions or new
  failures; renders a Scenario|Status|Tier table. A `test_broken_rule_demo` test exercises
  the fail-then-fix path offline.
- **Hostile suite (`report/hostile.py`, `report/sanitize.py`, `tests/hostile/`).** Feeds XML
  metacharacters, markup, ANSI, template/shell metacharacters and instruction-like text
  through the compiler and the report sanitiser. A pathological control-char value exposed a
  real gap — the compiler now fails closed on control characters (`_has_control_char` guard
  in `_core_from_value`), and a fail-closed rejection counts as robust. Sanitiser strips
  ANSI/Cc/Cf.
- **CI (`.github/workflows/ci.yml`, `docs/ci.md`).** Jobs: lint → secrets → privacy-guard →
  compile (×2 + golden diff) → test (unit + hostile) → replay. The `replay` job is gated
  behind repo variable `DF_ENABLE_REPLAY` and stays off until G1/G2 pass and a GitHub remote
  exists (HT-09); until then the pipeline is `ci-local`.
- **Wiring.** `compile-check`, `hostile`, `replay`, `it-correlation`, `baseline` targets added
  to `tasks.ps1` + `Makefile`; `test` now runs `tests/unit tests/hostile`. `.yamllint` ignores
  long data lines in `rules/sigma/`, `tests/fixtures/`, `tests/correlation/`.

**Tests:** 144 tests pass (`pytest tests/unit tests/hostile`); ruff + ruff-format + yamllint
clean; pre-commit (`verify-repo-root`, `privacy-guard`, gitleaks, ruff, yamllint) green;
compile deterministic and byte-identical to the golden fixture. **Live single-event replay,
correlation tier A, the regression baseline and the broken-rule CI demo execute at HT-09**
against the live manager and a GitHub remote; the baseline is `PENDING MEASUREMENT` by design.

## 2026-12-07 — G3 strict DELETE-body check, Gate M1, P0/P1 profiling, HT-05 handoff

- **G3 strict session-close (PLAN §13.1/§13.3).** Captured the FULL
  `DELETE /logtest/sessions/{token}` JSON body on the live 4.14.11 manager for active /
  already-deleted / unknown tokens (two deterministic passes). The hypothesised
  `data.affected_items` / `total_affected_items` fields are **absent**, but the bodies are
  **not** identical: active → HTTP 200, `data.codemsg:0`, `INFO … closed successfully`;
  already-deleted → HTTP 200, `data.codemsg:-1`, `ERROR … No session found`; unknown →
  HTTP 400, `error:7000`. So §13.1's "no distinguishing field → escalate" branch does not
  apply. Tightened `classify_delete_response` to require `codemsg == 0` **and** a success
  message naming the token, fixing a latent false-positive (the token string also appears in
  the "No session found for token '<token>'" ERROR body, so the old "token in any message"
  heuristic would have confirmed an already-deleted session). Verified live: active →
  `confirmed_closed`; already-deleted and unknown → `cleanup_unverified`. ADR-0005 and
  `docs/evidence/gates/G2-G3-linux.md` updated; new unit tests for all three real shapes.
- **Gate M1 (PLAN §16.5).** Captured real 4.14.11 `archives/` and `alerts/` rotation listings
  on a day-change rotation → `docs/evidence/gates/archive-rotation.txt`. Findings: the `.sum`
  checksum sidecar is named on the uncompressed base even when the primary is `.gz`
  (`ossec-alerts-06.json.sum` ↔ `ossec-alerts-06.json.gz`), and orphan sidecars occur for real
  (archive day-06 had `.sum` files with no primary). Widened the matcher (`primary_candidates`
  = base + `.gz`) and the pruner to pair a sidecar with its compressed primary; golden-fixture
  tests built from the live names. No `-NNN` size-rotation parts are produced under the default
  config (kept as an anchored, not-observed superset). Marker `archive-rotation.PASSED` written
  (prune may now leave dry-run; nothing on disk is near the 7-day retention yet).
- **P0/P1 profiling (PLAN §10.1/§10.2).** `metrics/resource_profile.py` measured: physical RAM
  15674 MB, manager RSS ~614 MB, Ubuntu memsize 1536 MB (confirms the lean estimate), p95
  free-RAM swing 26.6 MB (<< the permanent 1536 MB floor). P1 (manager + Ubuntu) live free =
  4231 MB; after halting the VM, P0 (manager only) live free = 4911 MB. Both pass the 1536 MB
  floor with margin. Recorded in `infra/profiles.yaml` (measured block) and
  `reports/resources.json`. `host_baseline` stays an estimate until a heavy-apps-closed
  baseline is taken (HT-07), so `estimated:` remains true.
- **Transition to HT-05.** Ubuntu VM df-lin-ep halted (0 VMs running) to stay within the
  single-VM RAM ceiling; manager remains healthy. `infra/windows/provision.ps1` reviewed: it
  needs three hash-checked artefacts copied into `infra/windows/` — `Sysmon64.exe`,
  `sysmon-config.xml` (sysmon-modular), `wazuh-agent.msi` (4.14.11) — plus `-ManagerIp`
  (192.168.72.1) and `-AuthdPass` (from `.env`). VM creation, Windows install, snapshots, NIC
  changes and the in-guest provision run are HT-05 operator steps; G1 and P2 profiling follow
  once the Windows agent is enrolled.

## 2026-12-10 — HT-05 Windows provisioning, Gate G1 (live), P2 profiling

- **df-win-ep provisioned and enrolled.** Windows Server 2025 Desktop Experience VM at
  `D:\detectforge-lab\vms\df-win-ep`. Verified the three artefact SHA-256 hashes
  (wazuh-agent.msi, Sysmon64.exe, sysmon-config.xml) and the `.gitignore` exclusions
  (`infra/windows/*.exe|*.msi|*.zip|sysmon-config.xml` ignored; provision.ps1 still tracked).
  Copied provision.ps1 + artefacts into the guest and ran provision.ps1 elevated (scheduled
  task, `/rl highest`). Agent enrolled, SEC-1 Windows tests 2 & 4 passed (1514/1515 reachable,
  55000/8443 refused, passwordless enrolment rejected — evidence in
  `evidence/exposure/sec1-win-side.txt`). `provisioned` snapshot taken. NIC NAT→VMnet1 switch
  deferred (VMware GUI; not needed for G1/P2).
- **Provisioning gaps found and fixed (baked into provision.ps1).** (1) The agent MSI
  subscribed only to Application/Security/System, so Sysmon EID1 and PowerShell 4104 never
  reached the manager — added `Microsoft-Windows-Sysmon/Operational` and
  `Microsoft-Windows-PowerShell/Operational` eventchannel subscriptions. (2) Disabled agent
  auto-enrollment after the MSI's first enrol (the manager has no `<force>`; a restart-time
  re-enrol is rejected as a duplicate name and knocks the agent offline). (3) A stale
  `client.keys` from the first SEC-1 test-4 probe (an `agent-auth` without `-P` silently
  enrolled `df-sec1-nopass` and overwrote the key) was corrected: deleted the stale manager
  agent, re-enrolled df-win-ep fresh — now **id 004, active**.
- **Gate G1 (Windows eventchannel) — RESOLVED** (`docs/evidence/gates/G1-windows.md`,
  ADR-0005 "G1 outcomes"). Native logtest replay is **not faithful**: `PUT /logtest` with
  `log_format: eventchannel` + the agent `{"win":{…}}` event decodes via the generic `json`
  decoder, not the C-compiled `windows_eventchannel` decoder → Windows rules stay
  `replay: unproven`, validated in the integration tier. Live integration tier proved the
  anchor model: the deployed `<decoded_as>windows_eventchannel</decoded_as>` rules (110000,
  110020) fired **0** times on real events (shadowed by built-ins 92057/91837), while a probe
  with identical logic anchored `<if_group>sysmon_event1</if_group>` at level 13 **fired and
  replaced** built-in 92057. Wazuh emits one alert per event; the higher-level `if_group`
  child into the decoder tree wins — same lesson as the G2 Linux anchoring. Decoded field
  names match `field-mappings.yaml`; only the anchor model must change. Flagged: a probe with
  `win.eventdata.image` under `if_group` crashed analysisd (5107); needs resolving before the
  Windows goldens are regenerated. The Windows emitter re-anchor (+ level policy to out-level
  built-in detections, + golden regeneration, + per-rule live verification) is pending a
  scope decision.
- **P2 profiling (PLAN §10.1/§10.2).** manager + df-win-ep running: physical RAM 15674 MB,
  live free 3055 MB (with the Claude desktop app + browser still open), df-win-ep memsize
  3584 MB (VMware host working set ~2672 MB), manager RSS 828 MiB (cap 1.465 GiB), Docker/WSL
  ~1703 MB. committed_est 11734 MB; live free 3055 >> 1536 MB floor → PASS. Confirms the
  single-VM ceiling holds for the heavier Windows endpoint. Recorded in `infra/profiles.yaml`
  (measurements.P2) and `reports/resources.json`.

### 2026-12-10 (cont.) — df-win-ep isolation, Windows re-anchor (G1 Option A)

- **Host-only isolation verified + snapshot `isolated`.** Operator switched df-win-ep to
  VMnet1 (static 192.168.72.21/24, no gateway). In-guest check: only 192.168.72.21 on
  Ethernet0, no default route, internet unreachable (8.8.8.8:53 fail), manager
  192.168.72.1:1514 reachable; agent id 004 stayed active from the new IP
  (`evidence/exposure/df-win-ep-isolation.txt`). `isolated` snapshot saved (alongside
  `provisioned`). `infra/endpoints.yaml` updated with the static IP.
- **Windows re-anchor implemented (Option A) + verified live.** Emitter changes
  (`pipeline/detectforge/compile/compiler.py`): per-rule `wazuh_level` override (so an
  anchored rule out-levels the built-in it competes with — ADR-0010) and a windows-family
  `\x5c` backslash transform (literal `\` on `win.eventdata.image` under a child anchor
  crashes analysisd with 5107; `\x5c` is identical and loads — pinned via `analysisd -t`:
  `image`+`\` fails, `image`+`\x5c` and `commandLine`+`\` pass). `logsource-anchors.yaml`:
  the Sysmon/PowerShell sources changed from `decoded_as` to `if_group sysmon_event1` /
  `sysmon_event_10` / `sysmon_event_13` and `if_sid 91802` (+EID 4104), dropping the now
  redundant channel/eventID matches. W01 set `wazuh_level: 13` to beat built-in 92057.
  Golden regenerated; 180 tests pass; ruff clean; deployed (28 rules load clean via the
  rollback deploy). **Live on df-win-ep: W01, W03, W07, W09 fire** with decoder
  `windows_eventchannel` at the expected ids/levels (W01 replaces 92057). W06 (EID13 flows
  but no match → targetObject field reconcile) and W10 (sysmon-config excludes regsvr32
  EID1 → collection gap) are HT-11 items; W02 (Replay/no Office) and W04 (LSASS/Defender)
  load-verified only. The Security/System rules (W05, W08, W11, W12, W13) stay `decoded_as`
  / `replay: unproven` — their version-specific `if_group` and the W08/W13 per-term anchors
  are pinned during the Phase 4 Windows campaign (HT-11). `tests/correlation/tiers.yaml`:
  W11 scenarios resolved to tier B (C5 → NA) since G1 native replay is not faithful.

---

## Phase 4 — Purple-team validation

### 2026-12-10 — HT-11 + HT-10 campaigns, HT-13 review, consolidated report

- **HT-11 (Windows, df-win-ep id 004) + HT-10 (Linux, df-lin-ep id 001)** ran live against the
  isolated single-host lab with archiving on (11 + 9 = 20 runs). Consolidated report
  `reports/campaigns/CAMPAIGN-SUMMARY.md`; metrics `combined-coverage.json` (scored vs ATT&CK
  v16.1). Headline: **technique-execution 9/9** distinct identifiers (DoD ≥ 7/9), **rule-path
  17/18** lab-exercisable rules (L04 the one documented `collection_gap`). Two Navigator layers
  emitted. No post-reconcile detection gap remains.
- **HT-13 (precision review, signed off 2026-12-10).** The 6 `window_attributes` alerts
  (W08, W11, W12, L03, L05, L09) were human-reviewed → `behaviour = matches_definition`. Final
  precision over all 17 campaign alerts: **behavioural 1.0** (TP 12, benign_tp 5, U 0, **FP 0**),
  **actionability 12/17 = 0.71**, **review completeness 17/17 = 1.0**.

### 2026-12-10 — HT-12 benign baseline (false-positive validation)

- Two 4-hour benign-activity runs, one per endpoint, archiving on, no adversary behaviour;
  deterministic SHA-256-pinned drivers in `purple/baseline/`. Marker set with true-UTC
  `Set-BaselineMarker.ps1` (≥ 4.5 h floor, fail-closed); torn down each time with the marker
  retired (`mv`) and `logall_json=no`.
  - **HT-12-win** df-win-ep (004), SYSTEM task `DF-Baseline`, 10:05:58 → 14:05:58Z, 240 cycles,
    **2667** archived agent events, driver `Invoke-DFBaseline.ps1` `F34FAA81…DF7721C6` —
    **0** DetectForge alerts.
  - **HT-12-lin** df-lin-ep (001), detached root (eth0/NAT down; only `lo` + host-only `eth1`,
    no default route), 15:32:23 → 19:32:23Z, 240 cycles, **3558** archived agent events, driver
    `df-baseline.sh` `F9E4BEF5…D94F1B5` — **1** DetectForge alert: `110150` (L03, L5) at
    15:32:23.925Z, which fired on the launch-time `sudo` (vagrant→root) that started the harness
    (`COMMAND=/bin/bash /home/vagrant/lin-setup.sh`) — a correct `benign_tp_admin` detection,
    **not** a workload false positive.
  - **Baseline workload FP rate = 0** over 8 isolated benign hours / 6225 archived agent events.
    Recorded in `combined-coverage.json` → `baseline` and CAMPAIGN-SUMMARY §8. Raw window exports
    kept local under `evidence-raw\HT-12-{win,lin}\` (privacy-guard; never committed).
- **Operational note.** A mid-run host power event interrupted the first HT-12-lin attempt and
  stopped Docker Desktop; the manager was restarted (auto-recovered healthy) and HT-12-lin was
  relaunched clean from the `provisioned` snapshot. Only the second, complete run was scored —
  the window was filtered strictly to agent 001 within 15:32:23–19:32:23Z, excluding the
  interrupted attempt.

### 2026-12-10 — Phase 4 complete; ruleset frozen for Phase 5

- Phase 4 acceptance met (PLAN §19): coverage DoD passed, every run carries a full
  E→(I→Dc→R)→D chain, privacy-guard clean, metrics regenerate from committed evidence. The
  ruleset is unchanged since the campaign and is frozen for Phase 5: compiled ruleset SHA-256
  `0f5c35302c54012c43997e4ee035d03aef8ae822e58ccffb9243f39eb8a5c4b2`
  (`tests/golden/detectforge_rules.xml` == `build/wazuh/detectforge_rules.xml`), tagged
  **`rules-v1.0`** on the Phase 4 completion commit. Phase 5 pre-registration and HT-14 sign-off
  follow next; no held-out campaign has been run.
