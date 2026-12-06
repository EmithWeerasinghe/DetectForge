# DetectForge — PLAN.md (Stage 1, revision 3.4 targeted revision — proposal awaiting review)

> Status of everything in this document: **Planned**. No code, containers, VMs, installs or commits exist.
> Every resource figure is a *planning estimate* until Phase 1 measures it. Every metric is **PENDING MEASUREMENT**.
> On approval this file becomes `DetectForge/PLAN.md`.

---

## 0. Change log

### Revision 3.4a (hardening pass — no redesign; architecture, 22-rule core, scope and phases unchanged)

| # | Point | Correction | Where |
|---|---|---|---|
| H1 | `df-archive-guard` stop race | The emergency stop now persists `emergency-stop.json` **before** disabling `logall_json` and restarting. During a `size_soft_stop` trip the `campaign.active` marker is still valid, so a restart in the old gap could boot with a valid marker and no signal and resume logging. Writing the signal first makes the stop crash-safe. A shell-level unit test asserts the ordering. | §16.5, §10.2, `guardlib.sh`, `loop.sh`, `tests/unit/test_archive_guard_sh.py` |
| H2 | Phase 1 dependency deadlock | Phase 1 human tasks are split into three gated groups: **HT-01..03** prerequisites (before scripts are exercised); **HT-04..06** a mid-phase gate run *after* the compose override, preflight and provisioning/exposure scripts are authored (SEC-1 must pass or the phase stops); **HT-07..08 + Gate M1** close the phase. | §19, HUMAN_TASKS |
| H3 | HT renumbering | The evaluation human tasks are renumbered to chronological order: **HT-14** sign off the pre-registration → **HT-15** run the sealed post-freeze campaign → **HT-16** sign off the held-out labels (drafted strictly from sealed execution manifests, zero telemetry/alert inspection). | §17, §19, §21, HUMAN_TASKS |
| H4 | Guard/eval hardening | • privacy-guard content-scan exemption narrowed from all of `tests/golden/` to the single file `tests/golden/detectforge_rules.xml` (any other file dropped there is scanned).<br>• `verify_repo_root.py` resolves the expected root dynamically as `Path.home()/Documents/DetectForge` (overridable with `DF_EXPECTED_ROOT`), so a fresh clone verifies on any Windows account.<br>• `tests/correlation/tiers.yaml` binds each correlation rule to one endpoint and `make it-correlation-{linux,windows}` run the matching campaign preflight — the single-VM rule is enforced and no target boots both VMs.<br>• `metrics/eval.py` verifies the frozen `rules-v1.0` tag + ruleset hash and drafts `eval/labels.csv` solely from sealed **execution** manifests (never raw alerts/archives). | §16.2, §17.1, §19.1, `tools/`, `metrics/eval.py`, tiers.yaml |

### Revision 3.4 (final targeted revision — architecture, 22-rule core, scope and phases unchanged)

| # | Point | Correction | Where |
|---|---|---|---|
| V1 | HMAC vs reproducibility | • **Owner-only lab evaluation reproduction.** Only the owner holds the HMAC key, so only the owner can turn raw sealed events into the HMAC tokens that `labels.csv` and the results are keyed by, and therefore only the owner can re-run `eval-lab`.<br>• Reviewers can: (a) check whole-file SHA-256 integrity (`eval-verify`, no key needed) if the owner gives them the dataset; (b) inspect the sanitised results; (c) fully reproduce the synthetic slice.<br>• **No claim of independent reviewer reproduction of lab metrics.** That needs authorised access to the key, which is the owner's decision and not the default.<br>• Updated: §17.1, `docs/evaluation-reproduction.md`, `docs/limitations.md`, Phase 5 and DoD. | §17, §17.1, §19, §25, DoD |
| V2 | Archive guard vs host orchestration | • **Container side, `df-archive-guard`:** can only set `logall_json=no`, restart the manager, and write an `emergency-stop.json` signal plus a heartbeat to the shared DetectForge volume.<br>• **Host side, a new `campaign_controller`** (Python, run by the `make campaign-*` targets on Windows): polls the signal and heartbeat, and owns every campaign-stop duty — export, manifest verification, marker cleanup and final report.<br>• A container never calls a host Make target.<br>• Recovery is defined for a guard failure, a controller failure, and both failing. | §10.2, §16.5, §19, §22 |
| V3 | Rule-path wording | • Renamed to **rule-path validation coverage**, a per-rule metric.<br>• The numerator, denominator, ambiguous handling, not-executed handling and report label are all stated in rule terms.<br>• Identifier-level wording stays only in the technique-execution metric. | §5, §15, §16.3, §19, DoD |
| V4 | W13 objective | • `sc.exe create … binPath= cmd.exe … start= auto` proves only that an **auto-start service registration** exists. `cmd.exe` is not a service binary: the Service Control Manager would fail it at start (error 1053), and we never start it.<br>• W13 is therefore reclassified as `benign_safe_variant` (rule-path validation). Its evidence is described as "registration only".<br>• Persistence objectives for W06, W07 and L07 are given explicit validity checks (the configured payload is valid for its mechanism).<br>• Recount: **9** technique-executable and 7 rule-path-only identifiers. Target **≥ 7 of 9** (≈ 78 %, close to the former 80 %). | §5, §14.1, §14.4, §15, §16.4, DoD |
| V5 | MTTD | • **Technique-simulation MTTD** (headline) uses only runs with technique_objective_achieved = true.<br>• **Rule-path alert latency** is reported separately for safe-variant runs, admin runs, and threat-simulation runs whose objective was not verified. These are never pooled. | §16.3, §19, DoD |
| V7 | Final corrections (3.4a) | • **W03:** the nonce is absent from the command line, the *initial downloader* script block and the environment. The payload's own 4104 record may contain it; that is expected, and the alert is associated with the downloader block. The independent checks are unchanged.<br>• **Archive rotation:** an anchored matcher for `ossec-(archive\|alerts)-DD[-NNN].(json\|log)[.gz]`; sidecars are handled safely; **gate M1** captures real 4.14.11 listings, and pruning stays dry-run only until M1 passes.<br>• **privacy-guard / .gitignore:** reject every `ossec-archive-*` and `ossec-alerts-*` name, fixtures included, from one shared pattern list. Throwaway-repo tests cover `git add -f` (blocked by the hook) and `--no-verify` (blocked by CI). | §14.1, §16.2, §16.4, §16.5, §17.1, Phase 1 |
| V6 | W03 evidence | • The served file holds a per-run 128-bit **nonce** that appears nowhere in the command line or initial downloader script block.<br>• The objective is verified only when three things hold: the loopback listener log shows one GET answered 200 with the exact byte count; the SHA-256 of the served body equals the file's hash; and the PowerShell output equals the nonce line, which can only have come from the retrieved content.<br>• Still loopback-only. | §14.1, §16.4 |

### Revision 3.3 (targeted — architecture, 22-rule core and scope unchanged)

| # | Point | Correction | Where |
|---|---|---|---|
| T1 | Held-out corpus privacy | • **All raw telemetry now lives outside the repo** in `DF_LAB_DIR` (D:): Phase 4 raw evidence → `%DF_LAB_DIR%\evidence-raw\`; sealed held-out captures → `%DF_LAB_DIR%\eval-sealed\`.<br>• Git holds only the pre-registration, manifests (whole-file SHA-256 + per-event HMAC tokens), labels keyed by HMAC token, and sanitised results.<br>• New `.gitignore` patterns, a pre-commit `privacy-guard` and a CI `privacy-guard` job.<br>• Fresh-clone verification and supply procedure (§17.1). | §16.2, §17, §24, §25 |
| T2 | Archive retention | • A Wazuh archive file is deleted **only** when (a) it is older than 7 days, or (b) the **entire** rotated file has been copied off and verified byte-identical.<br>• A single campaign-window export never justifies deletion.<br>• The 2 GB figure is a **soft stop**; the only hard limit is the Docker Desktop virtual-disk size, which is documented.<br>• An in-container `df-archive-guard` (entrypoint + 60 s loop) forces `logall_json` off at every manager start and whenever no valid campaign marker exists. | §16.5 |
| T3 | Technique vs safe validation | • New per-scenario fields: `technique_objective_declared` (run sheet, signed off) and `technique_objective_verified` (wrapper check). **technique_objective_achieved = declared ∧ verified.**<br>• Two separate metrics: **technique-execution detection coverage** (objective-achieving runs only) and **rule-path validation rate** (any successful run, including safe and admin).<br>• L01, L06 and L07 reviewed: the comment-only cron file, removing our own test audit rule, and an unenabled unit **do not** achieve their technique, so the classification follows that.<br>• L01, L07 and W13 receive justified harmless objective-achieving scenarios (cron job running `logger`; unit enabled with `/bin/true`; service `start= auto`), clearly marked for your review.<br>• L06 → safe variant.<br>• Recount: **10** technique-executable scored identifiers.<br>• Target changed from "12 of 16" to **≥ 8 of 10 technique-executable identifiers** plus **≥ 18 of 20 lab-exercisable rules** for rule-path validation. | §5, §14, §15, §16.3, §16.4, §19 |
| T4 | DoD gates | Separate DoD items for G1 (Windows sources) and G2 (each Linux source): CI replay is claimed only for passed sources; failed sources must pass tier-B and stay `replay: unproven`. | DoD |
| T5 | Session cleanup | • A close is **confirmed** only by the DELETE response *body*: the API's success indicator, with the affected-item/message naming that token. G3 records the exact response shape.<br>• G3 also checks empirically that a confirmed token is really gone, because reusing it yields a new token.<br>• Not-found, evicted, or an HTTP 200 without confirmation → **cleanup_unverified**, which fails the leak check. | §13.1, §13.3 |

### Revision 3.2 (consistency check — no redesign)

| # | Point | Correction | Where |
|---|---|---|---|
| K1 | G2 consistency | A G2 failure is handled per Linux event source exactly like G1: affected rules get `replay: unproven` and **must** pass tier-B integration validation. Success criteria and Phase 2 acceptance promise CI replay only for sources whose gate passed. | §5, §13.1, §19 |
| K2 | SEC-1 test 3 | The VM→host-LAN probe is removed: with no default route, a refusal can mean "no route" rather than "not listening". It is replaced by a **host self-probe matrix**: from the host, connect to each DetectForge port on every local IPv4/IPv6 address. Only the designed address may accept. Every route is local, so the test checks binding independently of the firewall. The no-wildcard requirement is kept. | §8.1 |
| K3 | Precision | Reviewed alerts are partitioned into TP / benign_tp / U / FP. **Actionability precision** = TP ÷ (TP + benign_tp + U + FP), so FP is in the denominator. The former formula is renamed "relevance share of correct alerts". Bounds for U are defined over the same denominator. | §16.4 |
| K4 | L04 | Its local probe does not give a shell, so it is reclassified as `benign_safe_variant`. Scenario classes are now 14 / 5 / 1. | §16.4 |
| K5 | Held-out corpus | Phase 4 captures are **development data only** and are never used for evaluation. Held-out lab data comes from a **separate post-freeze evaluation campaign**: its runs are pre-registered (commit hash before execution) and its captures are sealed until the single evaluation run. Synthetic corpus events are labelled `synthetic (author-aware)` and are not described as independent. | §17, §19, §21 |
| K6 | Archive retention | Wazuh archive handling is now defined separately from `evidence/raw`:<br>• `logall_json` is on only between `campaign-start` and `campaign-stop`; the stop runs in a `finally`, and `stack-up` forces it off.<br>• Manager-side cap of 2 GB.<br>• Retention: archives 7 days, alerts logs 30 days, indexer ISM 7 days.<br>• Safe pruning runs on every `stack-up` and `campaign-stop`, so nothing accumulates silently. | §16.5 |
| K7 | Safety margin | `safety_margin = max(1536 MB, measured p95 swing)`. The floor is permanent. | §10.2 |

### Revision 3.1 (final consistency pass — no redesign)

Unchanged: architecture, the 22-rule core, scope, phases and decisions.

| # | Point | Correction | Where |
|---|---|---|---|
| F1 | Resource preflight | • `stack-up` allows 0 or 1 DetectForge endpoint and **refuses 2**.<br>• `stack-up`, `vm-up` and campaigns all check a **combined committed-memory formula**: stack services + endpoint(s) + foreign VMs + host baseline + safety margin, together with live free RAM. | §10.2 |
| F2 | Precision auto-labelling | • A new `scenario_class` (`threat_simulation` / `benign_safe_variant` / `benign_admin_activity`) is set per run-sheet entry and signed off by you.<br>• A marker match sets **behaviour only**.<br>• **Relevance** comes from the signed-off scenario class or a human review.<br>• A safe variant can **never** be labelled `adversary_simulated`. | §16.4 |
| F3 | Archived-event replay | • `evidence-spec.yaml` gains `replay_event_source`, `log_format`, `location` and `replayable`.<br>• Replay runs locally from gitignored raw evidence. Only results plus keyed hashes are committed.<br>• A fidelity check compares the replayed decode against the archived decode.<br>• Any event that cannot be reconstructed is recorded as `not_replayable`, never as a rule result. | §16.1–16.2 |
| F4 | Network security | • Firewall-only fallback **removed**.<br>• If the host-only and localhost bindings cannot be verified, **Phase 1 stops**.<br>• Any alternative needs your explicit approval of a revised acceptance test **SEC-1′**, with the DoD updated to match. | §8.1, §27, DoD |
| F5 | Correlation acceptance | • Each scenario has a **designated tier** in `tests/correlation/tiers.yaml`, fixed after G1–G3.<br>• Success criteria and DoD require a pass **in that tier**.<br>• Tier-B results are reported as "locally verified (integration)" and never as CI. | §5, §13.4, DoD |
| F6 | ATT&CK reporting | • "18" is defined as **18 distinct scored ATT&CK identifiers**.<br>• Parent and sub-technique IDs count separately.<br>• A parent roll-up (13 parent techniques) is reported as a secondary view. | §14.4, §15 |
| F7 | Repository safety | • Dedicated root `Documents\DetectForge`.<br>• Audited: currently empty; neither it nor `Documents` is a Git repo.<br>• Git-root guard runs before `git init` and before the first commit.<br>• Never init in `Documents`; never touch AegisTriage or Meridian; tooling has a path guard. | §19 Phase 0, §24 |

### Revision 3

Unchanged: the architecture, the 22-rule core, the Wazuh 4.14.11 pin, the narrow compiler, the non-destructive policy and the measurement approach.

| # | Issue raised | Change | Where |
|---|---|---|---|
| R3-1 | Preflight logic | Preflight is split per operation:<br>• `stack-up` has **no VM-count condition**.<br>• `vm-up-<os>` rejects any running DetectForge endpoint VM.<br>• `campaign-linux` / `campaign-windows` require **exactly** the matching endpoint to be running, its agent to be active, and isolation verified. | §10.2 |
| R3-2 | Logtest sessions | A `LogtestSession` context manager reuses a token for each scenario, uses a new session for every scenario, and calls `DELETE /logtest/sessions/{token}` in `finally`. A leak check runs at the end. W11/L05 each have 4 positive and negative correlation scenarios. New **Gate G3** verifies the timeframe semantics in logtest. | §13.3, §13.4 |
| R3-3 | Network exposure | • 1514/1515 are bound to the **VMware host-only IP only**.<br>• API 55000 and dashboard are bound to **127.0.0.1**.<br>• Indexer 9200 is **not published**.<br>• **514/udp is removed**.<br>• Agent enrollment needs a password.<br>• The firewall rule is scoped to the host-only interface and subnet.<br>• `verify-exposure.ps1` checks real Windows listeners and firewall state.<br>• Campaigns run on host-only networking with no default route. | §8.1 |
| R3-4 | Telemetry measurement | The single T axis becomes a **4-stage evidence chain**: Ingested → Decoded (expected decoder + required fields) → Rule-evaluated (captured event replayed through logtest) → Alerted.<br>• Received-but-undecoded events are classed as a *decoding gap*, not a logic failure.<br>• A per-rule evidence spec defines the association method.<br>• An `ambiguous` outcome is supported. | §16.1–16.3 |
| R3-5 | Precision | **Behavioural correctness** (did the rule fire on its defined behaviour?) is now separated from **security relevance** (does the behaviour matter?).<br>• `benign_tp` counts as *correct* in behavioural precision and as *not relevant* in relevance precision. Both are reported, and it is never silently excluded.<br>• Undetermined relevance is reported as lower and upper bounds.<br>• Unreviewed alerts are excluded, and review completeness is reported. | §16.4 |
| R3-6 | Evaluation quality | • Per-rule **n is defined** as P_r (positives) and N_r (in-scope negatives).<br>• A metric is reported only if P_r ≥ 5 and N_r ≥ 5.<br>• The plan states that 50 events overall ≠ per-rule sufficiency.<br>• The corpus is **held out** from development fixtures: it is created after the rule freeze tag, a CI hash check blocks overlap with fixtures, and lab captures are split deterministically before results are seen. | §17 |
| R3-7 | W02 mapping | W02 becomes a **behavioural analytic**: "Office application spawned a command interpreter".<br>• Primary mapping is T1059 (observed: an interpreter ran).<br>• T1204.002 is an **inferred hypothesis, not scored**.<br>• Every rule gains `mapping_confidence: observed\|inferred`.<br>• Stronger supporting telemetry (VBE7.DLL load) is documented as future work. | §14.1, §15 |
| R3-8 | A02 | No Wazuh rule can compare two fields within a single event, so a hand-written rule cannot do it either. **The cross-field comparison is deferred.** A02 v1 is "CreateAccessKey issued for an explicitly named IAM user", which fits the existing subset plus an AWS logsource extension (Phase 6 only). It has no effect on the core. | §14.3 |
| R3-9 | Recheck | Counts recomputed: Execution now lists T1059 instead of T1204.002, and the total stays 18 unique primary techniques. Dependencies, acceptance criteria, HT list and repo tree were updated. | §14.4, §19, §21, §24 |

### Revision 2 (summary, still in force)

- AegisTriage and AI triage are removed from core; they exist only as a future note.
- Hostile-telemetry suite added.
- Catalogue: 22 core + 3 optional.
- W12 and L08 descriptions corrected; W13 replaced by a service-creation rule.
- Non-destructive validation for W04/W08/W09/W10/L02/L04/L06.
- Independent execution/telemetry/detection measurement.
- Narrow compiler.
- Wazuh 4.14.11 pinned by digest, with Gate G1.
- Preflight mandatory; one VM at a time.

---

## 1. Executive summary

DetectForge is a standalone detection-as-code platform.

1. **Source of truth:** Sigma YAML rules.
2. **Compiler:** deterministic and fail-closed (pySigma parsing plus a narrow custom emitter). It turns the rules into Wazuh 4.14.11 XML.
3. **CI:** replays positive and negative fixtures, including session-based correlation scenarios, through the real analysisd via the logtest API.
4. **Lab validation:** rules are deployed to a local single-node Wazuh. You run non-destructive simulations on one isolated VMware endpoint at a time.
5. **Measurement:** scripts in `metrics/` measure execution, ingestion, decoding, rule evaluation and alerting independently. They report behavioural precision and security relevance separately, and attach provenance to every number.

## 2. Environment audit (read-only, 2026-12-06)

| Item | Finding | Implication |
|---|---|---|
| OS | Windows 11 Home SL 10.0.26300; hypervisor present | VMware runs on WHP |
| CPU | Ryzen 7 8845HS 8C/16T, virtualisation enabled | Not the constraint |
| RAM | **15.3 GB total; 0.6 GB free at audit** | Binding constraint; preflight enforces limits |
| Disk | C: 102.6 GB free; **D: 324.9 GB free** | Repo on C:. VMs, Docker disk and media on D: |
| Docker | 28.5.1 / Compose v2.40.3; engine never initialised; no WSL distro | HT-01 |
| WSL | No distros, no `.wslconfig` | HT-02 |
| Python / Git | 3.13.9 / 2.51.2; `gh` absent | venv; manual publishing |
| VMware / Vagrant | WS 17.6.3; Vagrant 2.4.3 + vagrant-vmware-desktop 3.0.5 | Linux VM via Vagrant |
| Ansible / Terraform | Absent | `ansible_local` inside the VM; Terraform containerised (optional phase) |
| PowerShell | 5.1 | Windows scripts target 5.1 |

## 3. Existing project discovery

- **AegisTriage:** not used. Recorded facts for the future note: ingest models lack `extra="forbid"`, there is no API auth, and ingest expects a flattened alert.
- **Meridian Logistics:** sizing reference only (its defender VM ran manager + indexer in about 5 GB). Nothing reused.

## 4. Project definition

- **In scope:**
  1. Sigma authoring, validation and compilation
  2. Logtest replay CI with regression gating
  3. Local Wazuh single-node
  4. Linux and Windows endpoint telemetry
  5. Non-destructive purple-team validation
  6. Metrics
  7. Held-out detection-quality evaluation
  8. Documentation
- **Out of scope:**
  - AI triage / AegisTriage (future note only)
  - Caldera
  - Multi-node Wazuh
  - Custom UI
  - Active response
  - Simultaneous endpoints

## 5. Five measurable success criteria

1. **Deterministic compile:** all 22 core rules compile; two consecutive compiles are byte-identical (CI hash check).
2. **Replay and correlation:**
   - Every Linux rule whose event source passed **G2** passes ≥ 1 positive and ≥ 1 negative logtest fixture in CI (tier A). Rules on a source that failed G2 are reported as `replay: unproven` and must pass their positive and negative cases in tier-B integration validation instead.
   - Every W11/L05 correlation scenario passes **in its designated tier**, as recorded in `tests/correlation/tiers.yaml` once G1–G3 conclude (§13.4).
   - Only tier-A scenarios are claimed as CI-validated. Tier-B scenarios are reported as "locally verified (integration)".
   - Windows single-event rules are CI-replayed **only if G1 passes**. Otherwise they are reported as `replay: unproven` and validated in tier B.
   - No CI replay is claimed for any event source whose gate did not pass.
3. **Regression gate:** a deliberately broken rule fails CI at that rule and passes after the fix. Real logs are captured.
4. **Lab validation.** After you sign off the run sheet (scenario class + declared technique objective), on isolated endpoints:
   - (a) ≥ **7 of the 9** technique-executable scored ATT&CK identifiers (§14.4) have ≥ 1 run with E = success **and** technique_objective_achieved = true;
   - (b) ≥ **18 of the 20** lab-exercisable rules have ≥ 1 run with E = success, of any scenario class.

   Every run has a complete evidence chain (§16). Technique-execution detection coverage, rule-path validation coverage, technique-simulation MTTD and rule-path alert latency are computed from committed artefacts. Detection outcomes are measured, not targeted.
5. **Reproducibility:** a fresh clone reaches green `make preflight-stack` → `make test` (offline tier) using only README steps, verified by you.

## 6. Differentiators

- Fail-closed compiler with Sigma ID and source hash in every rule.
- Real-engine replay, including stateful correlation sessions.
- Baseline-diff regression reports.
- Five-stage evidence chain that attributes each failure to simulation, collection, decoding, rule logic or runtime.
- Behavioural precision and actionability precision kept separate.
- Held-out evaluation corpus.
- Honest validation labels and ATT&CK mapping confidence per rule.

## 7. Hiring-manager criticism → mitigation

| Criticism | Mitigation |
|---|---|
| "Synthetic fixtures prove nothing" | Fixtures carry provenance labels. Lab-captured positives are added after Phase 4. The evaluation uses a held-out corpus. |
| "Coverage % is vanity" | Tested techniques only, with numerator and denominator shown and a per-stage funnel. |
| "Safe variants aren't real attacks" | Each one states what it proves (the rule logic fires on that telemetry) and what it does not (adversary success). |
| "ATT&CK mapping is inflated" | `mapping_confidence`; inferred techniques are never scored (W02, L08). |
| "Precision is meaningless in a lab" | Behavioural vs actionability precision over all reviewed alerts (FP included), review-gated, with completeness reported. |
| "Toy lab" | Limitations documented: one host per OS, no AD, scripted baseline. |

## 8. Architecture

```
 [Windows Server 2025 eval VM]              [Ubuntu 24.04 server VM]
  Sysmon (pinned cfg) + PS 4104             auditd (df_* keys) + auth/journald
  Security/System auditing                  Apache2 + 1 CGI test script (L08)
  Wazuh agent 4.14.11                       Wazuh agent 4.14.11
         └──────── one VM at a time (preflight-enforced) ────────┘
     VMware host-only vmnet (campaigns: host-only NIC only, no default route)
                     │ TCP 1514 (events) / 1515 (enrollment, password)
                     v  bound to host-only IP only
 ┌──────── Docker Desktop / WSL2 (memory-capped) ─────────────────┐
 │ wazuh.manager 4.14.11 @digest  (always)                         │
 │   API 55000 → 127.0.0.1 only                                    │
 │   alerts.json · archives.json (logall_json, campaigns only)     │
 │ wazuh.indexer @digest (optional) — no published port            │
 │ wazuh.dashboard @digest (optional) — 127.0.0.1:8443 only        │
 └─────────────────────────────────────────────────────────────────┘
        ^ deploy: analysisd -t → backup → copy → restart → health → auto-rollback
 ┌──── pipeline/detectforge ───────────────────────────────────────┐
 │ validate → compile → emit → replay (LogtestSession) → report    │
 └─────────────────────────────────────────────────────────────────┘
  GitHub Actions: lint · secrets · compile×2 · replay · correlation · regression
  purple/: wrappers, runs/, evidence-spec.yaml, alert-review.csv · metrics/
```

### 8.1 Network exposure design

| Port | Purpose | Binding | Rationale |
|---|---|---|---|
| 1514/tcp | Agent events | `${HOSTONLY_IP}:1514` | Reachable only from the lab vmnet |
| 1515/tcp | Agent enrollment | `${HOSTONLY_IP}:1515` + enrollment password (`authd.pass` from `.env`) | No open enrollment |
| 55000/tcp | Wazuh API (logtest, agent status) | `127.0.0.1:55000` | Host tooling only |
| 443→5601 | Dashboard (optional) | `127.0.0.1:8443` | Screenshots from host browser only |
| 9200 | Indexer | **not published** (internal Docker network) | Only the dashboard and filebeat use it |
| 514/udp | Syslog | **removed** | No documented requirement; all endpoints use agents |

Supporting controls:

- **Interface IP:** `HOSTONLY_IP` (e.g. the VMnet1 address) is read from `.env`. Preflight checks that the interface exists with that address **before** compose starts, because a missing address would make the bind fail.
- **Firewall:** HT-06 adds an inbound Windows Firewall rule allowing TCP 1514–1515 only on `InterfaceAlias = VMware Network Adapter VMnet1` and only from `RemoteAddress = <host-only subnet>`. There is no rule for other profiles or interfaces.
- **`infra/windows-host/verify-exposure.ps1`** (read-only, run by you, output stored in `evidence/exposure/`):
  - It lists the real listeners with `Get-NetTCPConnection -State Listen` and `Get-NetUDPEndpoint`, plus the owning process, for ports 1514, 1515, 55000, 8443, 9200 and 514. It **fails** if any of these is bound to `0.0.0.0`/`::`, or to an address that isn't the host-only IP or loopback.
  - It dumps the DetectForge firewall rules (`Get-NetFirewallRule` / `Get-NetFirewallAddressFilter` / `Get-NetFirewallInterfaceFilter`) and checks their scope.
  - From the endpoint VM it confirms that 1514/1515 are reachable, and that 55000 and 8443 are *not* reachable from the VM.

  Docker Desktop's port proxy (`com.docker.backend`/`wslrelay`) is exactly why the actual listeners are verified rather than assumed from compose.
- **Security acceptance test SEC-1 (Phase 1 exit criterion; all of these must hold):**
  1. Every listener on ports 1514, 1515, 55000, 8443 and 9200 is bound **only** to `HOSTONLY_IP` (1514/1515) or `127.0.0.1` (55000/8443). Nothing listens on 9200 or 514, and **no wildcard (`0.0.0.0`/`::`) listener exists on any DetectForge port**.
  2. From the endpoint VM, 1514/1515 on `HOSTONLY_IP` are reachable, while 55000/8443 on `HOSTONLY_IP` are refused.
  3. **Host self-probe matrix** (run on the Windows host by `verify-exposure.ps1`).
     - Probe set: every local address from `Get-NetIPAddress` (Wi-Fi/LAN, VMnet1, VMnet8, vEthernet/WSL, 127.0.0.1, ::1, link-local), each tested with a TCP connect on 1514, 1515, 55000, 8443 and 9200.
     - Allowed to accept: only `HOSTONLY_IP`:1514/1515 and `127.0.0.1`:55000/8443.
     - Fail condition: **any other address:port that accepts**.
     - Why it is valid: every destination is a local address, so routing cannot cause a false pass, and the result reflects real binding.
     - What it does not test: Windows Firewall, which does not filter traffic from the host to itself. That is the job of test 5 and of test 2, which runs from the VM over the real host-only path.
     - Its results must agree with test 1's listener table. Any disagreement fails SEC-1.
  4. Enrollment without the password is rejected.
  5. The DetectForge firewall rule is scoped to the VMnet1 interface and the host-only subnet.
- **If SEC-1 cannot be met** (for example, Docker Desktop will not honour host-IP binding): **Phase 1 stops**, and I report the actual listener output and options. No firewall-only fallback is applied. An alternative can proceed only after you explicitly approve a revised test (SEC-1′). The Definition of Done is then amended in the same commit, so it never contradicts the implemented design.
- **Isolation:**
  - Provisioning uses a temporary NAT NIC. Downloads are approved by you.
  - After provisioning: snapshot `provisioned`, then the NAT NIC is disconnected.
  - Campaign preflight runs inside the VM via the wrapper. It is read-only and sends no packets off-host: it checks the routing table for **no default route** and only the host-only adapter up.
  - All simulation listeners (W03, W09, W10, L04, L08) are loopback inside the VM.

## 9. Data flow

1. **Run wrapper** (`df-run.sh` / `Invoke-DFRun.ps1`). It embeds a run marker `DF-<run-id>` wherever the behaviour allows, then records:
   - run ID, rule and technique
   - UTC start, command, exit code
   - an **independent execution check** of the expected artefact
   - cleanup result
   - clock offset
   - the isolation check result
2. **Endpoint → agent → manager.** Events go to `archives.json` (with decoder output) and `alerts.json`.
3. **`evidence/export.py`.** For the campaign window it collects both files, writes the raw slices to `%DF_LAB_DIR%\evidence-raw\<campaign>\` (outside the repo) with a SHA-256 manifest, then writes a sanitised copy (hostnames and IPs become placeholders, usernames become role tokens) to `evidence/<campaign>/`. The host controller runs it (§16.5).
4. **`metrics/correlate.py`.** It applies `purple/evidence-spec.yaml` to compute each run's evidence chain (§16).
5. **Outputs.** Reports, the Navigator layer and the README table are rendered from `reports/*.json`.

## 10. Resources and preflight

### 10.1 Resource estimates (planning only; replaced by Phase 1 measurements)

Phase 1 measures real usage with `metrics/resource_profile.py`. Its sources are `docker stats --no-stream`, `Win32_OperatingSystem` free memory, `.vmx` memsize and `vmrun list`. The output goes to `reports/resources.json` and becomes the source of the preflight thresholds in `infra/profiles.yaml`.

| Component | Est. RAM | Est. disk (D:) |
|---|---|---|
| Host baseline (heavy apps closed) | 4–5 GB | — |
| WSL2/Docker overhead | 0.5–1 GB | Docker disk 8–15 GB |
| wazuh.manager | 0.6–1.0 GB | ~1 GB + campaign archives (rotated) |
| wazuh.indexer (1 GB heap) | 1.5–2.0 GB | 2–5 GB |
| wazuh.dashboard | 0.4–0.7 GB | — |
| Ubuntu VM | 1.5–2 GB | 15 GB |
| Windows Server 2025 VM | 3.5 GB | 40 GB |

| Profile | Contents | Est. total |
|---|---|---|
| P0 | manager | ~6–7 GB |
| P1 Lab-Linux | manager + Ubuntu VM (indexer and dashboard optional) | ~8–10.5 GB |
| P2 Lab-Windows | manager + Windows VM (indexer and dashboard off during runs) | ~10–12 GB |

Two VMs at once is not supported.

### 10.2 Preflight by operation (mandatory, no bypass flag)

**Inputs:**
- Endpoint VMs are identified by the `.vmx` paths in `infra/endpoints.yaml`, compared with `vmrun list`. Any other running VMware VM is a **foreign VM**.
- Memory figures come from `infra/profiles.yaml`. Until Phase 1 measures them, these hold the §10.1 upper estimates, flagged `estimated: true`.

**Combined memory model** (all values in MB, evaluated by every operation):

```
committed = host_baseline
          + Σ stack_service_rss   (services running or about to start: manager, optional indexer, optional dashboard)
          + wsl_overhead
          + Σ endpoint_memsize    (DetectForge endpoints running or about to start)
          + Σ foreign_vm_memsize  (from each foreign .vmx memsize; if unreadable → refuse, unknown usage)
pass iff  committed + safety_margin ≤ physical_ram
     and  live_free_ram ≥ Σ(memory of components about to start) + safety_margin
```

`safety_margin = max(1536 MB, measured_p95_swing)`. Phase 1 measures the p95 host-memory swing during a P2 session, and the 1536 MB floor is **permanent**: measurements can raise the margin but never lower it below 1536 MB. Preflight unit tests assert this floor. The second condition catches real pressure that the first misses, for example open browsers.

| Check | `stack-up` | `vm-up-linux` / `vm-up-windows` | `campaign-linux` | `campaign-windows` |
|---|---|---|---|---|
| Image digests match `images.lock` | ✔ | — | ✔ | ✔ |
| WSL cap present; `vm.max_map_count` if indexer requested | ✔ | — | — | — |
| Host-only interface up with `HOSTONLY_IP` | ✔ | ✔ | ✔ | ✔ |
| Ports free or owned by DetectForge containers | ✔ | — | — | — |
| **Running DetectForge endpoint VMs** | **0 or 1 allowed; 2 → refuse** | **must be 0** (refuses if either endpoint runs) | **exactly {linux}** | **exactly {windows}** |
| **Combined memory model**: components "about to start" | requested stack services, counting any running endpoint as already committed | the requested VM, counting the running stack as already committed | none; verifies the **current** state (stack + that endpoint + foreign VMs) meets the model **plus** a live free-RAM floor of `safety_margin` | same as Linux campaign |
| Foreign VMs | counted and reported | counted and reported | counted; campaign refused if the model fails | same |
| D: free ≥ 30 GB | ✔ | ✔ | ✔ | ✔ |
| Manager healthy (API 127.0.0.1) | — | — | ✔ | ✔ |
| The endpoint's agent `active` via API; agent version 4.14.11 | — | — | ✔ | ✔ |
| Archive state (§16.5): `stack-up` runs `campaign-recover` if needed, **forces `logall_json` off** and prunes. Campaigns require: archives below the 2 GB soft stop; a guard heartbeat ≤ 180 s old; no unacknowledged `emergency-stop.json`; no non-final campaign journal | ✔ (recover + off + prune + heartbeat after start) | — | ✔ | ✔ |
| Endpoint isolation check (no default route, host-only only) returned by wrapper | — | — | ✔ | ✔ |
| Host and endpoint clock offset < 2 s | — | — | ✔ | ✔ |
| `gitleaks protect` on staged files | commit hook | — | — | — |

Preflight logic is unit-tested with a mocked `vmrun`/API/CIM layer. The test matrix covers:

- 0, 1 and 2 running endpoints, for every operation
- the wrong endpoint running for a campaign
- a foreign VM present, including one with an unreadable memsize
- combined-memory boundary cases (exactly at the threshold, 1 MB over, and live free RAM below the floor)
- the interface missing
- digest mismatch

## 11. Technical decisions and trade-offs

| Decision | Alternatives | Choice and reason |
|---|---|---|
| Deployment | Native in a VM; OVA; wazuh-docker | **wazuh-docker single-node v4.14.11, digests locked.** It's official and reproducible, and services can be stopped individually. |
| Version | Latest 4.14.x; 5.0-rc | **4.14.11 exactly.** Upgrades only via ADR plus CI replay. |
| Linux endpoint | Container; VM | **VM.** auditd needs the kernel audit subsystem. |
| Linux provisioning | Host Ansible; container; `ansible_local` | **Vagrant + `ansible_local`.** Nothing installed on Windows. |
| Windows endpoint | Win11 eval; Server 2022 eval; Server 2025 eval | **Server 2025 eval (build 26100).** 180-day eval, lower RAM, no TPM. Originally pinned to Server 2022; changed to the Server 2025 eval ISO already on the host (rev 3.4a, ADR-0008). Sysmon + PS 4104 + the audit policy are version-independent for the W-rules. |
| Sysmon config | SwiftOnSecurity; sysmon-modular; custom | **sysmon-modular pinned + overlay** |
| Detection evidence | Indexer; `alerts.json` | **`alerts.json`** |
| Telemetry evidence | Infer from alerts; `archives.json` | **`archives.json`** (campaigns only). It includes decoder output, which lets us separate ingestion from decoding. |
| Replay | Python matcher; logtest CLI; logtest API | **Logtest API with explicit sessions** |
| Exposure | Default compose (`0.0.0.0`) | **Explicit host-IP and loopback binds + verification script** |
| Secrets | gitleaks; trufflehog | **gitleaks** |
| Rule IDs | Hash; registry | **Registry, block 110000–110299** |

## 12. Sigma-to-Wazuh strategy

**Options considered:**

| Option | Verdict |
|---|---|
| pySigma Lucene backend | ✗ produces queries, not analysisd rules |
| theflakes/sigma_to_wazuh | ✗ described by its author as incomplete |
| Hand-written XML | ✗ no portable source |
| **Hybrid** | ✓ Sigma canonical; pySigma parse/validate/pipeline; narrow emitter |

**Supported subset (v1). Exactly what the 22 core rules need:**

| Construct | Needed by | Emission |
|---|---|---|
| Logsources: Sysmon process_creation/process_access/registry_set; ps_script 4104; Security 1102/4625/4732/4769; System 104/7045; auditd (key/type); linux auth (sudo, sshd, usermod/gpasswd) | all | Parent anchor from `logsource-anchors.yaml` (verified in G1/G2) + EventID field |
| Equality, value lists | all | `<field type="pcre2">(?i)^(a\|b)$</field>` |
| `contains` / `startswith` / `endswith` | most | escaped pcre2 |
| `contains\|all` | W03, W09, W10 | one pcre2 with lookaheads `(?i)(?=.*a)(?=.*b)` |
| `re` | W01, L02, L04 | pass-through after pcre2 compile check + `analysisd -t` |
| `sel` / `sel and not filter` (single-field filter) / `1 of sel_*` over the same field set | all | single rule; `negate="yes"` |
| `sel_a or sel_b` across different fields | W08, W13, L06 | sibling rules sharing the Sigma ID; max 3 |
| Correlation `event_count` + one `group-by` + `timespan` + `gte` | W11, L05 | `frequency` / `timeframe` / `if_matched_sid` / `same_field` |

**Fail-closed:** any other construct raises `UnsupportedSigmaFeature`, exits non-zero and writes no partial output. This covers:
- the modifiers `windash`, `base64*`, `utf16*`, `wide`, `cidr`, `exists`, numeric comparisons, `fieldref`, `expand` and `cased`;
- keywords, wildcards in values, `all of`, nulls and multi-field negated filters;
- `value_count` and temporal correlation;
- unknown logsources and unmapped fields;
- **field-to-field comparison** (relevant to A02).

**Determinism:** sorted output and no timestamps. Every rule carries the Sigma UUID group, a source SHA-256 in `<info>`, and `<mitre>` with the **scored** technique only.

**Tests required per supported construct:** a unit test of the emitted fragment, a golden file, and a logtest positive/negative test. Each fail-closed item gets a test asserting the error.

## 13. CI replay strategy, gates and logtest sessions

### 13.1 Gates (start of Phase 2, real output stored in `docs/evidence/gates/`, recorded in ADR-0005)

| Gate | What it checks | If it fails |
|---|---|---|
| **G1 Windows** | Agent-format Sysmon/Security events sampled from the lab VM, sent through `PUT /logtest`, follow the `windows_eventchannel` decoding path and hit the same rule ID as in the live lab. Tried in order: (a) native logtest location/log_format; (b) a CI-only test decoder overlay that is never deployed and whose divergence is documented. | Windows rules get compile and syntax checks only, labelled `replay: unproven`, and are validated in the integration tier. |
| **G2 Linux** (assessed **per source**: auth.log syslog → L03, L05, L09; auditd → L01, L02, L04, L06, L07, L08) | Real samples from the Ubuntu VM replayed through `PUT /logtest` decode with the expected decoder and hit the same rule ID as the live lab | Identical to the G1 fallback: rules on the failed source keep compile/syntax checks in CI, are labelled `replay: unproven`, are **required** to pass tier-B integration validation, and get `replayable: false` in `evidence-spec.yaml` |
| **G3 Correlation semantics** | Within one session, with token reuse:<br>• a frequency rule fires exactly at the threshold;<br>• `same_field` grouping holds;<br>• whether `timeframe` expiry is honoured in logtest (Wazuh documents that firedtimes persists for the session; expiry behaviour is to be **measured, not assumed**);<br>• **session-close semantics**: capture the exact `DELETE /logtest/sessions/{token}` response body for an existing token, an already-deleted token and an unknown token; confirm empirically that a confirmed-closed token is gone (a later `PUT` with it returns a *different* token, and that probe session is itself closed with a confirmed response). | The expiry scenario moves to the integration tier (live manager, real waiting). This is documented. If no response field distinguishes "closed" from "not found", **every** cleanup is recorded as unverified and the leak check fails, so tier-A correlation cannot be claimed until this is resolved (escalated to you). |

### 13.2 Test tiers

- **A. Offline / CI:**
  - lint, schema, compile ×2, golden and unit tests
  - hostile-input suite
  - logtest replay (single events)
  - **correlation scenarios**
  - regression diff
- **B. Integration (local, P1/P2):**
  - deploy to the live manager
  - generate events on the endpoint
  - assert alerts in `alerts.json`
  - covers the timeframe-expiry scenario if G3 shows logtest does not honour it
- **C. Simulation:** manual, run by you. Never in CI.

### 13.3 Logtest session handling (`pipeline/detectforge/replay/session.py`)

- **`LogtestSession`** is a context manager:
  - On enter: no token yet.
  - First `PUT /logtest`: sent without a token; the response token is stored.
  - Every later event in the same scenario: sent **with that token**.
  - On exit (in `finally`, including on assertion errors): `DELETE /logtest/sessions/{token}`.
- **Scenario isolation:** each scenario opens a **new session**, so firedtimes and history cannot leak between scenarios. Single-event fixtures also use one session each.
- **Token integrity:** if the API returns a token that differs from the one sent (Wazuh silently creates a new session for an invalid token), the harness **fails the scenario**. It never continues on a fresh session.
- **Cleanup status per token**, recorded in `reports/logtest-sessions.json`:
  - `confirmed_closed`: the DELETE response **body** reports success for that specific token, matching the shape recorded in G3 (e.g. `error == 0` plus an affected-item or message that names the token). HTTP 200 alone is never enough.
  - `cleanup_unverified`: HTTP 200 without that confirmation; an error or "not found" body (the session was already missing or evicted); a timeout; or a transport error.
- **Leak check:** the harness records every token it opens. After the suite, every token must be `confirmed_closed`; **any `cleanup_unverified` fails the job**, and it is never treated as a pass.
  - The test manager's `<rule_test>` settings are set explicitly in the CI overlay: `max_sessions` well above the suite's peak concurrency, and `session_timeout` well above the suite's duration. Eviction during a run therefore points to a real defect rather than an expected event.
- **Unit tests against a mocked API** cover:
  - token reuse
  - deletion on success and on failure
  - token mismatch
  - confirmed vs unconfirmed vs not-found DELETE bodies
  - an HTTP 200 without confirmation
  - leak detection

### 13.4 Correlation scenarios (W11, L05; both thresholds ≥ 8 in 120 s)

| # | Scenario | Events in one session | Expected |
|---|---|---|---|
| C1 positive | Threshold reached | 8 failures, same group-by value (W11: TargetUserName; L05: srcip) | Base rule on events 1–7; **correlation rule ID on event 8** |
| C2 negative | Below threshold | 7 failures, same group-by value | Correlation rule **never** fires |
| C3 negative | Split group-by | 8 failures across 2 values (4 + 4), interleaved | Never fires |
| C4 negative | Timeframe expiry | 7 failures, wait > 120 s, 1 failure | Never fires. **Tier A if G3 proves logtest honours timeframe; otherwise tier B** with the real live manager |
| C5 negative (isolation) | Session reset | Run C2 then a new session with 1 event | Never fires; proves no cross-session state |

**Designated tiers.** These are fixed in `tests/correlation/tiers.yaml` once G1–G3 conclude, and changing them later requires an ADR-0005 amendment.

| Scenario | L05 (needs G2) | W11 (needs G1) |
|---|---|---|
| C1, C2, C3 | A if G2 passes, else B | A if G1 passes, else B |
| C4 (timeframe expiry) | A only if G2 **and** G3 pass, else B | A only if G1 **and** G3 pass, else B |
| C5 (session isolation) | A if G2 passes, else **N/A** (logtest-specific) | A if G1 passes, else **N/A** |

- **Pass rule:** a scenario passes only in its designated tier.
- **Reporting:** `regression-report.md` shows a `tier` column for every scenario.
  - Tier-A results are "CI-validated".
  - Tier-B results are "locally verified (integration)", with the evidence bundle path.
  - Tier B is never presented as CI.

Tier-B execution (`make it-correlation`): run on the live manager with the matching endpoint (P1/P2), generating the events on the endpoint. C4 waits for real time to pass (> 120 s). on the Windows lab VM with generated 4625 events for `dftest`.

### 13.5 CI jobs and regression

- **Jobs:** `lint` → `secrets` → `compile` (×2, hash compare) → `replay` (manager 4.14.11 @digest service; deploy, `analysisd -t`, single-event replay) → `correlation` → `regression`.
- **Baseline:** results are compared with the committed `reports/baseline/detection-results.json`. The job fails on new failures or regressions and publishes JSON + Markdown. The baseline changes only through an explicit `make baseline` commit.
- **Broken-rule demo:** on branch `demo/broken-rule`, W01's regex is altered so the W01 positive fails. Then revert and re-run to green. The demo runs as `ci-local` until HT-09 provides a GitHub remote, and is labelled as such.

## 14. Detection catalogue — 22 core + 3 optional

**Validation labels:**
- **Lab:** complete logic exercised by a non-destructive simulation.
- **Lab-safe:** complete logic exercised by a harmless variant. Proves the telemetry → rule path, not adversary success.
- **Lab-partial:** some branches in the lab; the others are fixture-only.
- **Replay:** fixtures only.

**Mapping confidence:**
- **observed:** the technique is directly evidenced by the telemetry. Scored.
- **inferred:** a plausible hypothesis. Not scored, annotated only.

### 14.1 Windows (13)

| ID | Name | Sev | Scored technique (tactic) / inferred | Telemetry | Logic | Validation and what it proves | FP / limitation |
|---|---|---|---|---|---|---|---|
| W01 | Encoded PowerShell command line | med | T1059.001 (Execution) · secondary T1027.010 (observed) | Sysmon 1 | Image powershell/pwsh & CommandLine `re` matching token `-(e\|ec\|en\|enc…\|encodedcommand)\s` excluding `-ep`/`-ex` | **Lab:** `-EncodedCommand` of base64(`Write-Output DF-<run-id>`) | Mgmt agents; parameter obfuscation beyond regex |
| W02 | Office application spawned a command interpreter (behavioural analytic) | med | **T1059 (Execution), observed:** an interpreter executed · **T1204.002 inferred, not scored** | Sysmon 1 | ParentImage in winword/excel/powerpnt/outlook & Image in cmd/powershell/wscript/cscript/mshta | **Replay.** The parent/child pair alone does not prove a malicious file was opened. Corroborating telemetry (Sysmon 7 VBE7.DLL load, document file origin) needs cross-event correlation outside v1 (future). | Add-ins, legitimate macros; no Office in the lab |
| W03 | PowerShell download cradle | high | T1059.001 · secondary T1105 (observed) | PS 4104 | ScriptBlockText exec-verb selection AND download-API selection | **Lab:** the cradle fetches and runs `/df-<run-id>.ps1` from a wrapper-started loopback listener (127.0.0.1) inside the VM. The file's only content is `Write-Output 'DF-<run-id>-<nonce>'`, where the nonce is 128 random bits generated per run. It is **absent from the command line, the initial downloader script block and the environment**. The downloaded script may appear in its own separate 4104 record when it executes, and that is expected. Objective check in §16.4. | Bootstrap scripts; needs ScriptBlock logging |
| W04 | LSASS handle opened with memory-read rights | high | T1003.001 (Credential Access) | Sysmon 10 (overlay) | TargetImage lsass.exe & GrantedAccess in {0x1010, 0x1410, 0x1438, 0x143a, 0x1fffff} & SourceImage not in allowlist | **Lab-safe:** handle opened with 0x1010 and closed. No read, no dump, no exclusion. | AV/EDR; handle duplication missed |
| W05 | Kerberos service ticket with RC4 | med | T1558.003 | Security 4769 (DC) | EncType 0x17 & ServiceName not `$`-suffixed & not krbtgt | **Replay** (no DC) | Legacy RC4 |
| W06 | Registry Run-key value set | med | T1547.001 (Persistence) | Sysmon 13 | TargetObject contains `\CurrentVersion\Run\` or `\RunOnce\` & Image not installer | **Lab:** HKCU Run value `DFTest-<run-id>` = `cmd.exe /c exit`, deleted; no logoff | Installers |
| W07 | Scheduled task created via schtasks | med | T1053.005 | Sysmon 1 | schtasks.exe & `/create` | **Lab:** task `DFTest-<run-id>`, far-future trigger, then deleted | Admin tasks; API/COM creation missed |
| W08 | Event log cleared | high | T1070.001 (Defense Evasion) | Security 1102; System 104 | 1102 **or** 104 (Eventlog provider), as siblings | **Lab-partial:** clear the custom channel `DetectForgeTest` (104). 1102 fixture-only; the Security log is never cleared. | Admin maintenance |
| W09 | Certutil decode or download | high | T1140 · secondary T1105 | Sysmon 1 | certutil & (`-decode` **or** contains\|all `-urlcache`,`-f`) | **Lab-partial:** decode a benign file `DF-<run-id>.b64`. urlcache fixture-only. | Cert admins |
| W10 | Regsvr32 scriptlet from URL | high | T1218.010 | Sysmon 1 | regsvr32 & contains\|all `/i:http`,`scrobj` | **Lab-safe:** loopback URL (with run id) returns 404, so nothing executes. A Defender block is recorded as E=blocked. | Rare |
| W11 | Failed logon burst for one account | med | T1110.001 (Credential Access) | Security 4625 | Correlation ≥ 8 / TargetUserName / 120 s | **Lab:** scripted failed local auth for `dftest` (lockout threshold checked first). Correlation scenarios in §13.4. | Expired credentials |
| W12 | Member added to local Administrators | high | T1098.007 (Persistence) | Security 4732 | 4732 & TargetSid S-1-5-32-544 | **Lab:** add, then remove `dftest`. Makes no claim about account creation. | Onboarding |
| W13 | Windows service created via sc.exe | med | T1543.003 | Sysmon 1; System 7045 | (sc.exe & `create`) **or** 7045, as siblings | **Lab** (complete rule logic; scenario class `benign_safe_variant` since rev 3.4): `sc.exe create DFTestSvc-<run-id> binPath= "C:\Windows\System32\cmd.exe /c exit" start= auto`. **Never started**, deleted before any reboot. The wrapper records StartType = Automatic and the binPath as **registration evidence only**. That proves an auto-start service *registration* exists and that the rule fires on it. It does **not** prove operational service persistence, because `cmd.exe` is not a service binary (the Service Control Manager would fail it at start, error 1053). Proving that safely would mean starting a SYSTEM service or installing a custom service binary, which is outside the non-destructive policy. → rule-path validation only. | Installers |

### 14.2 Linux (9)

| ID | Name | Sev | Scored technique / inferred | Telemetry | Logic | Validation and what it proves | FP / limitation |
|---|---|---|---|---|---|---|---|
| L01 | Cron configuration modified | med | T1053.003 (Persistence) | auditd watches (key `df_cron`) | key & exe not in {dpkg, apt, unattended-upgrade} | **Lab** (rev 3.3, for your review):<br>• **Primary scenario L01-exec:** `/etc/cron.d/df-<run-id>` containing `* * * * * root /usr/bin/logger -t dftest DF-<run-id>`. The wrapper waits ≤ 90 s until the marker appears in the endpoint journal (objective verified: a cron job actually executed), then deletes the file.<br>• **The former comment-only write** is kept as an optional `benign_safe_variant` (L01-safe): file-write telemetry only, no technique objective. | Package mgmt |
| L02 | Setuid bit set via chmod | high | T1548.001 (Priv Esc) | auditd EXECVE `df_exec` | a0 chmod & args `re` `(\+s\|u\+s\|^[4-7][0-7]{3}$)` | **Lab-safe:** `chmod u+s /tmp/df-<run-id>` (empty, non-executable) | Programmatic chmod() missed |
| L03 | Interactive root shell via sudo | low | T1548.003 (Priv Esc) | auth.log sudo | command is a shell or `-i`/`-s` | **Lab:** `sudo -i` as `dftest`. Proves use, not abuse; most hits are expected to be `benign_tp`. | Admins |
| L04 | Reverse-shell command-line pattern | high | T1059.004 (Execution) | auditd EXECVE `df_exec` | `/dev/tcp/` \| `nc -e` \| `ncat -e` \| `socat … exec:` \| `mkfifo` | **Lab-partial:** `bash -c 'echo DF-<run-id> > /dev/tcp/127.0.0.1/4444'` to a local listener; other branches fixture-only | No execve when used inside a running shell |
| L05 | SSH failed-password burst | med | T1110.001 | sshd auth.log | Correlation ≥ 8 / srcip / 120 s | **Lab:** `sshpass` loop with wrong password to 127.0.0.1 for `dftest`. Scenarios in §13.4. | Automation misconfig |
| L06 | Audit configuration tampering | high | T1562.012 (Defense Evasion) | auditd CONFIG_CHANGE; EXECVE | CONFIG_CHANGE `remove_rule` **or** `auditctl -D`/`-e 0`/stop auditd, as siblings | **Lab-partial:** add then remove watch `-k df_test_<run-id>`. Auditing never disabled; other branches fixture-only. | Admin maintenance |
| L07 | Systemd unit created or modified | med | T1543.002 (Persistence) | auditd watches (key `df_systemd`) | key & exe not in {dpkg, apt, systemctl} | **Lab** (rev 3.3, for your review):<br>• **Primary scenario L07-exec:** `df-<run-id>.service` (Type=oneshot, ExecStart=/bin/true) **enabled** with `systemctl enable` and never started. The wrapper verifies `systemctl is-enabled` = enabled (objective: persistence established), then disables and removes it.<br>• **The former unenabled-unit write** is kept as an optional `benign_safe_variant` (L07-safe). | Package installs |
| L08 | Shell executed under web-service account | high | T1059.004 · **T1505.003 inferred, not scored** | auditd EXECVE/SYSCALL `df_exec` | uid = www-data UID & exe in {dash, bash, sh} | **Lab:** Apache2 mod_cgid `/cgi-bin/df-test.sh` (`#!/bin/sh` → `id`) called with `curl http://127.0.0.1/cgi-bin/df-test.sh?DF-<run-id>`. Proves a shell ran as www-data, not that a web shell exists. | Legit CGI; UID configurable |
| L09 | User added to privileged group | med | T1098.007 (Persistence) | auth.log usermod/gpasswd | group in {sudo, wheel, adm} | **Lab:** `usermod -aG sudo dftest`, then `gpasswd -d` | Onboarding |

### 14.3 Optional AWS (3) — Phase 6 only; does not affect the core

| ID | Name | Scored technique | Logic | Compiler status |
|---|---|---|---|---|
| A01 | CloudTrail logging stopped, deleted or modified | T1562.008 | eventName in StopLogging / DeleteTrail / UpdateTrail / PutEventSelectors | Needs the **AWS logsource extension** (new anchor + tests) |
| A02 | Access key created for an explicitly named IAM user | T1098.001 | eventName CreateAccessKey & requestParameters.userName `re` `.+` | AWS extension only. The **cross-identity comparison** (userName ≠ caller) is **deferred**: Wazuh rules cannot compare two fields within one event (`same_field`/`different_field` apply across correlated events), so neither the compiler nor a hand-written rule can express it. It is documented as a limitation, with a future candidate of post-alert enrichment in `metrics/` or a Wazuh integration script. Not an exception to the compiler. |
| A03 | AdministratorAccess policy attached | T1098.003 | Attach{User,Role,Group}Policy & policyArn endswith `/AdministratorAccess` | AWS extension only |

### 14.4 Recomputed counts

- **Rules:** 13 Windows + 9 Linux = **22 core**; + 3 optional AWS = **25**.
- **Validation (core, 22 in total):**

| Label | Count | Rules |
|---|---|---|
| Lab | **13** | W01, W03, W06, W07, W11, W12, W13; L01, L03, L05, L07, L08, L09 |
| Lab-safe | **3** | W04, W10, L02 |
| Lab-partial | **4** | W08, W09, L04, L06 |
| Replay-only | **2** | W02, W05 |

Check: 13 + 3 + 4 + 2 = 22 ✓. Lab-exercisable rules: **20**.

- **Unique scored (primary) techniques: 18.** Primary tactic is the one used for reporting; the Navigator shows every tactic.

| Tactic | Count | Techniques (rules) |
|---|---|---|
| Execution | 3 | T1059 (W02), T1059.001 (W01, W03), T1059.004 (L04, L08) |
| Persistence | 6 | T1547.001, T1053.005, T1098.007 (W12, L09), T1543.003, T1053.003, T1543.002 |
| Privilege Escalation | 2 | T1548.001, T1548.003 |
| Defense Evasion | 4 | T1070.001, T1140, T1218.010, T1562.012 |
| Credential Access | 3 | T1003.001, T1558.003, T1110.001 (W11, L05) |

Check: 3 + 6 + 2 + 4 + 3 = 18 ✓.

- **Not scored:**
  - observed secondaries: T1027.010, T1105
  - inferred: T1204.002 (W02), T1505.003 (L08)
- **Lab-exercisable scored identifiers (rule path): 16.** All except T1059 (only W02, replay-only) and T1558.003 (only W05). Some can be reached only through safe or admin scenarios.
- **Technique-executable scored identifiers: 9** (rev 3.4: T1543.003 moved to rule-path-only). These are identifiers with ≥ 1 primary scenario whose `technique_objective_declared = true` (§16.4):

  | Identifier | Scenario(s) |
  |---|---|
  | T1059.001 | W01, W03 |
  | T1547.001 | W06 |
  | T1053.005 | W07 |
  | T1140 | W09 |
  | T1110.001 | W11, L05 |
  | T1098.007 | W12, L09 |
  | T1053.003 | L01-exec |
  | T1543.002 | L07-exec |
  | T1059.004 | L08 |

- **Rule-path-only identifiers: 7.** The technique objective is deliberately **not** achieved, under the non-destructive policy:

  | Identifier | Scenario | Reason |
  |---|---|---|
  | T1003.001 | W04 | handle only, no memory read |
  | T1070.001 | W08 | test channel, not Security |
  | T1218.010 | W10 | 404, nothing loaded |
  | T1548.001 | L02 | empty non-executable file |
  | T1548.003 | L03 | admin use, not abuse |
  | T1562.012 | L06 | removing our own test rule does not impair auditing |
  | T1543.003 | W13 | auto-start service registration only. `cmd.exe` is not a service binary and is never started (rev 3.4). |

  Check: 9 + 7 + 2 replay-only = 18 ✓.
- These three groups are reported separately and never summed into one "coverage" figure.
- **Counting convention.** Every number above counts **distinct scored ATT&CK identifiers**.
  - A parent technique and its sub-techniques are separate identifiers. T1059 (W02), T1059.001 (W01, W03) and T1059.004 (L04, L08) are **three** identifiers, and T1059 counts as tested or detected **only through W02**, never through its sub-techniques.
  - **Parent roll-up** (a secondary view, always labelled as such). Identifiers are collapsed to their parent, and a parent counts as tested or detected if any scored identifier under it is.
  - Roll-up result: **13 parent techniques**:

    | Parent | Scored identifiers under it |
    |---|---|
    | T1059 | T1059, T1059.001, T1059.004 |
    | T1003 | T1003.001 |
    | T1558 | T1558.003 |
    | T1547 | T1547.001 |
    | T1053 | T1053.005, T1053.003 |
    | T1098 | T1098.007 |
    | T1543 | T1543.003, T1543.002 |
    | T1548 | T1548.001, T1548.003 |
    | T1070 | T1070.001 |
    | T1140 | T1140 |
    | T1218 | T1218.010 |
    | T1110 | T1110.001 |
    | T1562 | T1562.012 |

  - Lab-testable parents in the roll-up: **12** (all except T1558).
  - Neither number is a share of the ATT&CK framework.
- **Counts are generated:** `metrics/catalogue_stats.py` derives them from rule metadata, and CI fails if `docs/detection-catalogue.md` or the README disagree.

## 15. ATT&CK mapping

- Rule metadata: `attack.scored` (exactly one technique), `attack.secondary[]` and `attack.inferred[]`, each with `mapping_confidence`.
- The Navigator layer (`metrics/navigator.py`) is pinned to the ATT&CK Enterprise version in `pipeline/config/attack-version.yaml`.
- The **technique-execution layer** (headline) colours only the 9 technique-executable identifiers by measured outcome.
- A separate **rule-path layer** is rule-level. Each of the 16 lab-exercisable identifiers carries a comment listing its rules and each rule's rule-path result, for example "W13: rule-path validated (not technique-executed)". The cell score is the fraction of that identifier's lab-exercisable rules that are rule-path validated. It is a rule metric and does not mean technique coverage. Outcome colours in both layers:
  - detected
  - executed-not-detected (with gap class)
  - ambiguous
  - not-executed
  - replay-only
  - untested
- Inferred techniques appear only as comments.
- **Headline coverage is computed per scored identifier** (§16.3). The parent roll-up is a secondary table, named "parent-technique roll-up" and never mixed into the headline.
- In the Navigator, scores go on the exact identifier. Parent cells for sub-technique-only rules carry no score of their own (only the roll-up comment).

## 16. Measurement methodology

### 16.1 Evidence chain per run (each stage determined from its own artefact)

| Stage | Values | Source |
|---|---|---|
| **E Execution** | success / failed / blocked / unknown | Wrapper exit code **and** the wrapper's own artefact check (file, registry value, service, group membership, listener hit) |
| **I Ingestion** | ingested / not_ingested / ambiguous | `archives.json`: a raw event matching the rule's evidence spec (§16.2) on the run's agent within the ingestion window |
| **Dc Decoding** | decoded / not_decoded | The same archived event: `decoder.name` equals the expected decoder **and** every field the rule needs is present |
| **R Rule evaluation** | rule_matches / rule_no_match / **not_replayable** / ambiguous | The **raw, unsanitised** archived event is reconstructed per the rule's replay spec (§16.2) and replayed through the **local** manager's logtest API (127.0.0.1) against the **same deployed ruleset hash**. Correlation rules replay the run's full associated event set in one `LogtestSession`. The result is valid only if the fidelity check passes (§16.2); otherwise R = not_replayable. If the event association was ambiguous, R = ambiguous. |
| **D Detection** | alerted / not_alerted / ambiguous | `alerts.json`: the expected rule ID on the run's agent, associated per the evidence spec, within the detection window |

Only E=success runs go through classification (attribution of E=success, D=not_alerted runs):

| Condition | Class | Logged to |
|---|---|---|
| I = not_ingested | **collection gap** (sensor, agent or config) | `gap-log.md` |
| I = ingested, Dc = not_decoded | **decoding / field-mapping gap**. Not a logic failure. | `gap-log.md` |
| Dc = decoded, R = rule_no_match | **logic gap** | `gap-log.md` |
| R = rule_matches but D = not_alerted | **runtime gap** (shadowing, deployment drift, level filtering) | `gap-log.md` |
| Dc = decoded, R = not_replayable | **unattributed (not replayable)**. Neither a logic nor a runtime gap is claimed. | `gap-log.md` |
| I, R or D = ambiguous | **unverifiable**. Never forced into a class. | `gap-log.md` |

### 16.2 Rule-specific evidence spec (`purple/evidence-spec.yaml`, one entry per lab-exercisable rule)

Each entry defines:
- `expected_decoder`
- `required_fields`
- `marker_location` (where `DF-<run-id>` appears, or `none`)
- `association: marker | window_attributes`
- `attributes` (e.g. TargetUserName=dftest, srcip=127.0.0.1, uid=www-data)
- `ingestion_window_s`
- `detection_window_s`
- `expected_event_count` (for correlation rules)
- **`replayable`**: `true | false`. False means R = not_replayable by declaration, for example if G1 fails for Windows.
- **`replay_event_source`**: which archived representation is replayed.
  - `full_log`: the original log line(s) as received. Used for syslog-type sources.
  - `win_json`: the agent's eventchannel JSON object. Used only if G1 proved this path faithful.
- **`log_format`** and **`location`**: the values passed to `PUT /logtest`. They must equal what the agent declares for that source, as recorded in the archived event's `location` field.

**Replay spec per source** (values confirmed in G1/G2 and recorded in ADR-0005):

| Source | Rules | replay_event_source | log_format | location |
|---|---|---|---|---|
| auth.log (sudo, sshd, usermod/gpasswd) | L03, L05, L09 | `full_log` | `syslog` | `/var/log/auth.log` (or the journald location the agent reports) |
| auditd | L01, L02, L04, L06, L07, L08 | `full_log` (all records of one audit event ID, concatenated in their original order) | `audit` | `/var/log/audit/audit.log` |
| Windows eventchannel (Sysmon, Security, System, PowerShell) | W01, W03, W04, W06–W13 | `win_json` | `eventchannel` (G1 candidate a) | `EventChannel` |

If G1 fails, all Windows entries have `replayable: false` and R = not_replayable.

**Handling raw evidence** (raw telemetry and identifying data never enter Git):
- **Location outside the repository.** The export step writes raw `alerts.json`/`archives.json` slices to **`%DF_LAB_DIR%\evidence-raw\<campaign>\`** (on D:, outside the Git working tree).
  - `safe_path()` permits raw writes **only** under `DF_LAB_DIR`, never under the repo root.
  - Contents are deleted after 30 days (`make evidence-prune`, documented in retention-gdpr.md).
- **Defence in depth inside the repo:**
  - `.gitignore` also lists `evidence-raw/`, `eval-sealed/`, `**/sealed/`, `wazuh-archives/`, `archives*.json`, `alerts*.json` (outside `tests/fixtures/`), **`ossec-archive-*` and `ossec-alerts-*`** (every extension: `.json`, `.log`, `.gz`, `.sum` and numbered `-NNN` parts), `*.evtx` and `*.pcap`. The same pattern list is the single source for both `.gitignore` and privacy-guard rule 1 (`tools/privacy_guard_patterns.txt`). A CI check fails if the two disagree.
  - The pre-commit and CI **`privacy-guard`** (§17.1) blocks them.
- `metrics/replay_runs.py` reads raw events only from `DF_LAB_DIR`, replays them through the local manager (`127.0.0.1:55000`), and holds them only in memory.
- It writes `evidence/<campaign>/replay-results.json`, containing per run:
  - run_id and rule_id
  - R value
  - matched rule ID and decoder name
  - ruleset hash
  - fidelity result
  - **HMAC-SHA256 of the raw event**, keyed by a local secret in `.env` (not committed). A plain hash of a short log line could be reversed by guessing.
- Only the sanitised evidence and this results file are committed.

**Fidelity check (prevents invented results):**
- The replayed event's logtest decoder name and the values of every `required_fields` entry must **exactly equal** the decoder and field values recorded for that event in `archives.json`.
- Any difference, a missing representation, a truncated `full_log`, a member of a correlation set that cannot be reconstructed, or a `log_format`/`location` mismatch → **R = not_replayable**, with the reason recorded.
- A rule outcome is never inferred without a faithful replay.

| Method | Rules | Rule for association |
|---|---|---|
| **marker** (strong) | W01, W03, W04*, W06, W07, W09, W10, W13, L01-exec (cron file name + logger marker), L02, L04, L06, L07-exec, L08 | Exactly one candidate event or alert containing the marker. Two or more → ambiguous. |
| **window_attributes** (weak) | W08, W11, W12, L03, L05, L09 (and W04 if the PS script path cannot carry the marker in SourceImage) | Valid only if the campaign scheduler guarantees **no overlapping runs** of rules sharing attributes (≥ 10 min spacing, enforced by `campaign` tooling) **and** exactly one matching candidate in the window. Otherwise ambiguous. |

*W04 carries the marker in the PS script filename, which appears in Sysmon 10 SourceImage only if the script is launched via a run-specific copy; this is verified in Phase 4, with fallback to window_attributes.*

### 16.3 Coverage, funnel and MTTD

- **Technique-execution detection coverage** (headline, per scored ATT&CK identifier as defined in §14.4):
  - **Numerator:** identifiers with ≥ 1 run where E = success **∧ technique_objective_achieved = true** ∧ D = alerted.
  - **Denominator:** identifiers with ≥ 1 run where E = success ∧ technique_objective_achieved = true.
  - Safe-variant and admin runs **never** enter either side.
  - The parent roll-up is reported separately with the same formula.
  - An identifier with ≥ 1 objective-achieving run stays in the denominator, whatever happens at I/Dc/R/D. If all its objective-achieving runs have D = ambiguous, it is in the denominator but not the numerator, and it is listed explicitly.
  - Report label: `technique_execution_detection_coverage` → "Technique-execution detection coverage: x / y technique-executable identifiers".
- **Rule-path validation coverage** (separate, rule-level, never merged with the above):
  - **Unit:** a lab-exercisable rule (20).
  - **Numerator:** rules with ≥ 1 run, of any scenario class, where E = success ∧ D = alerted and the alert association is not ambiguous.
  - **Denominator:** rules with ≥ 1 run where E = success, of any scenario class.
  - **Ambiguous:** a rule whose E = success runs all have D = ambiguous counts in the denominator, not the numerator, and is listed as `rule_path_ambiguous`.
  - **Not executed:** a rule with no E = success run (failed, blocked or unknown only) is outside the denominator. It is listed as `rule_path_not_executed`, with run counts per E value.
  - **Report:** for each rule, its result (`rule_path_validated` / `rule_path_not_alerted` / `rule_path_ambiguous` / `rule_path_not_executed`) and the scenario class of the validating run. The label is `rule_path_validation_coverage` → "Rule-path validation coverage: x / y lab-exercisable rules (rule-level; not ATT&CK coverage)".
  - It shows that the telemetry → decoder → rule → alert path works for that rule. It makes no claim about any technique.
- **Funnel per rule and per tactic:** executed → ingested → decoded → rule-matched → alerted, each with counts plus an ambiguous column. Each row also shows the scenario class.
- **Latency.** The two kinds are never pooled. Both use `alert.timestamp − run.start_utc` and only E = success ∧ D = alerted runs with strong or unique association.
  - **Technique-simulation MTTD** (headline) uses **only** runs with technique_objective_achieved = true. It is reported per technique-executable identifier and overall.
  - **Rule-path alert latency** (secondary) is reported in three separate buckets, never merged with each other or with the headline:
    - `benign_safe_variant` runs;
    - `benign_admin_activity` runs;
    - `threat_simulation` runs whose objective was not verified (declared true, verified false).
  - Each value is reported as n, median, p90 and max. Missing or invalid timestamps are counted and listed, never imputed. Runs with clock offset > 2 s are excluded from latency only, and counted.
- **Provenance** on every output: `inputs[{path, sha256}]`, `script`, `git_sha`, `eval_version`, `generated_utc`, `data_class ∈ {synthetic, lab_simulation, real_observed}`.
  - The README is generated by `metrics/render_readme.py`.
  - No data → **PENDING MEASUREMENT**.

### 16.4 Precision (behavioural correctness vs security relevance)

**Scenario classification.** Every run-sheet entry has a `scenario_class`, set **before** the campaign and **signed off by you** (HT-10 prerequisite):

There is one **primary scenario** per lab-exercisable rule (20 in total). Optional extra scenarios are listed separately and never change these counts.

| scenario_class | technique_objective_declared | Meaning | Primary scenarios |
|---|---|---|---|
| `threat_simulation` (12) | **true** | Performs the technique's defined behaviour with a harmless payload | W01, W03, W06, W07, W09, W11, W12, L01-exec, L05, L07-exec, L08, L09 |
| `benign_safe_variant` (7) | **false** (fixed; cannot be overridden) | Exercises the rule's telemetry but **does not achieve the technique's objective** | W04 (handle, no read), W08 (test channel, not Security), W10 (404, nothing loaded), **W13** (auto-start registration only; `cmd.exe` is not a service binary and is never started), L02 (empty non-executable file), L04 (one-line write to a local listener, no shell), L06 (removes only our own test watch; auditing is not impaired) |
| `benign_admin_activity` (1) | **false** | Legitimate administrative behaviour | L03 (`sudo -i`); also every action in the benign-baseline script |

Optional extra scenarios (`benign_safe_variant`, objective false): L01-safe (comment-only cron file) and L07-safe (unenabled unit).

**Technique objective fields** (per run, in the run JSONL):
- `technique_objective_declared`: copied from the signed-off run sheet.
- `technique_objective_verified`: set by the wrapper's own **objective check**, which is independent of Wazuh. Examples:

  | Scenario | Objective check |
  |---|---|
  | W06 | Run value present before cleanup, **and** its data is a valid Run command line whose executable exists (`cmd.exe`) |
  | W07 | Task registered with a trigger, **and** its action executable exists (`Get-ScheduledTask` action path resolves) |
  | L01-exec | Cron-emitted marker in the journal (the configured job actually executed) |
  | L07-exec | `is-enabled` = enabled **and** `systemd-analyze verify` passes on the unit (a valid ExecStart, `/bin/true`) |
  | W12/L09 | Membership present |
  | W11/L05 | Number of failed attempts made ≥ threshold |
  | W01 | PowerShell output contains the marker. The marker appears only inside the base64 payload, so the output proves the decoded command ran. |
  | **W03** | All three must hold: (1) the wrapper-started loopback listener's log shows **exactly one** `GET /df-<run-id>.ps1` from 127.0.0.1 answered `200`, with a byte count equal to the served file's length; (2) the SHA-256 of the body the listener sent equals the SHA-256 the wrapper recorded when it wrote the file; (3) the captured PowerShell output equals `DF-<run-id>-<nonce>`. Before execution, the nonce is absent from the command line, the **initial downloader** script block, and the environment; it exists only in the served file.<br>**Script Block Logging caveat:** when the downloaded content runs, PowerShell may log it as its **own, separate 4104 record**, which then contains the nonce. That is expected; it is not a leak. The check therefore never treats "nonce absent from all 4104 telemetry" as a condition. Checks (1)–(3) come from the listener log, the wrapper's file hash and the captured stdout, all independent of Wazuh telemetry. The second 4104 record is recorded only as supporting evidence, and the evidence spec associates W03's alert with the **downloader** script block (the one with the exec verb and download API), not with the payload record.<br>(1) and (2) prove the expected local content was retrieved; (3) proves it was used. Any failure → verified = false. |
  | W09 | Decoded file hash matches |
  | L08 | CGI response contains `uid=33` |

  **Persistence objectives (W06, W07, L07-exec) are configuration-level.** They mean the mechanism is registered **and** its configured payload is valid for that mechanism, so it would execute through the platform's normal path; none is triggered, except L01-exec, which observes a real execution. W13 fails the validity condition, because `cmd.exe` is not a service binary, and so is a `benign_safe_variant`. Its wrapper records StartType and binPath as registration evidence only, with technique_objective_verified not applicable.

- **technique_objective_achieved = declared ∧ verified.** For safe and admin scenarios it is always false.

**Alert review labels** (`purple/alert-review.csv`; two independent fields, each with source, reviewer and rationale):
- `behaviour`: `matches_definition` | `does_not_match`. Did the rule fire on the behaviour its definition describes?
- `relevance`: `adversary_simulated` | `validation_variant` | `benign` | `undetermined`. Does the underlying activity represent a threat?

**How each field may be set:**

| Field | Automatic source | Otherwise |
|---|---|---|
| behaviour | `matches_definition` **only** when the alert is marker-associated (§16.2) to a run of that rule, and the run's E = success | human review |
| relevance | **Only** from the signed-off `scenario_class` of the associated run: `threat_simulation` → `adversary_simulated`; `benign_safe_variant` → `validation_variant`; `benign_admin_activity` → `benign` | human review. Alerts with no associated run (e.g. baseline window) are **always** human-reviewed. |

Rules for these fields:
- Marker association never sets relevance.
- An unsigned run sheet gives no automatic relevance.
- **A `benign_safe_variant` run can never yield `adversary_simulated`.**

**Partition of reviewed alerts.** An alert is *reviewed* only when **both** fields are set; otherwise it is **UNREVIEWED**. Every reviewed alert falls into exactly one category:

| Category | behaviour | relevance |
|---|---|---|
| **TP** | matches_definition | adversary_simulated |
| **benign_tp** | matches_definition | benign or validation_variant (two sub-counts: `benign_tp_admin`, `benign_tp_variant`) |
| **U** | matches_definition | undetermined |
| **FP** | does_not_match | any. FP alerts whose activity happened to be adversarial are also counted as `fp_adversary_coincident`; the rule fired for the wrong reason, so it gets no credit. |

Reviewed total `Nrev = TP + benign_tp + U + FP`.

**Metrics:**

| Metric | Formula | Role of benign_tp | Role of FP | U handling |
|---|---|---|---|---|
| **Behavioural precision** | (TP + benign_tp + U) ÷ Nrev | **correct** | incorrect (denominator) | correct (relevance doesn't affect behaviour) |
| **Actionability precision** (headline relevance metric) | TP ÷ Nrev | **not actionable** (denominator) | **not actionable** (denominator) | bounds over the **same** denominator: lower = TP ÷ Nrev (U not actionable); upper = (TP + U) ÷ Nrev (U actionable) |
| *Relevance share of correct alerts* (secondary, renamed former formula) | TP ÷ (TP + benign_tp + U) | not relevant | excluded by definition (the metric asks only about correctly matched alerts), FP count printed next to it | bounds: lower TP ÷ (TP + benign_tp + U), upper (TP + U) ÷ (TP + benign_tp + U) |

**Always reported alongside:**
- review completeness = reviewed ÷ total alerts, plus the per-field fill rate. If < 100 %, results are labelled **PARTIAL**.
- the raw counts: TP, benign_tp_admin, benign_tp_variant, U, FP, fp_adversary_coincident, unreviewed.
- the benign baseline duration, event volume (`archives.json` count) and the activity script hash.

Unreviewed alerts are never included in any precision value.

### 16.5 Wazuh archive and alert-log retention (manager side; separate from `%DF_LAB_DIR%\evidence-raw\`)

| Item | Policy |
|---|---|
| `logall_json` default | **Off.** The manager's config template sets `logall_json=no`. |
| Shared state volume `df-state` (mounted in the manager at `/df-state`) | Holds:<br>• `campaign.active`: the marker (campaign ID, OS, expiry = start + 4 h);<br>• `emergency-stop.json`: the signal (campaign ID, reason `size_soft_stop` / `marker_expired` / `marker_missing`, UTC time, archive size);<br>• `guard.heartbeat`: UTC time, rewritten every loop.<br>The host never reads it through a host path. It reads and writes only through `docker compose exec -T wazuh.manager …`, which the host starts. |
| Campaign marker | `make campaign-start-<os>` → the host controller (below) writes the marker, sets `logall_json=yes` and restarts the manager. This happens only after campaign preflight passes. `make campaign-stop` → the controller runs the stop routine. |
| **Manager guard (`df-archive-guard`, inside the manager container). Scope: container-local actions only** | **Allowed actions, and nothing else:** set `logall_json=no`; run `wazuh-control restart`; write `emergency-stop.json`; write `guard.heartbeat`; append to `/var/ossec/logs/df-archive-guard.log`. It **cannot and does not** run host Make targets, export evidence, delete markers or write reports.<br><br>• **Entrypoint step**, before Wazuh starts: render `logall_json=no` unless a **valid, unexpired** marker exists **and** there is no unacknowledged `emergency-stop.json`. This covers every container start: `stack-up`, a Docker restart policy, a host reboot, or crash recovery.<br>• **Loop, every 60 s:**<br>  – while `logall_json=yes`, if the marker is missing or expired, **or** `archives/` is ≥ 2 GB: **write `emergency-stop.json` with the reason FIRST**, then set `logall_json=no` and restart the manager;<br>  – always rewrite `guard.heartbeat`.<br>• **Crash-safe ordering (rev 3.4a).** During a `size_soft_stop` trip the `campaign.active` marker is still valid (the soft stop is unrelated to expiry), and the entrypoint keeps archiving on when it sees a valid marker and **no** unacknowledged signal. The signal is therefore persisted **before** the off+restart, so a container restart at any point after the trip boots with the signal present and archiving off — it can never race a still-valid marker back into a logging state. (A unit test asserts `emergency-stop.json` exists before `logall_json=no` and the restart.)<br>• The container healthcheck fails if the heartbeat is more than 180 s old. |
| **Host controller (`pipeline/detectforge/campaign/controller.py`, Windows host, started by `make campaign-*`)** | Owns **every** campaign-stop responsibility.<br><br>• **Campaign journal** `%DF_LAB_DIR%\campaigns\<id>\state.json` (outside the repo). States: `started` → `running` → `stopping` → `stopped_normal` \| `stopped_emergency` \| `recovered_incomplete`.<br>• **Polling:** every 30 s while a campaign is active, **and** before each wrapper run, it reads the signal and the heartbeat via `docker compose exec`. If a signal is present, the heartbeat is stale, or the container is unhealthy, it refuses any further runs and starts the stop routine.<br>• **Stop routine (normal or emergency):**<br>  1. make sure `logall_json=no` (sets it itself through exec if needed);<br>  2. export the campaign window (start → signal time, stop time or marker expiry) to `%DF_LAB_DIR%\evidence-raw\<id>\`;<br>  3. write the SHA-256 manifest and verify every file against it;<br>  4. delete the marker;<br>  5. acknowledge the signal by moving it to `emergency-stop.acked-<utc>.json` in the volume, with a copy in `reports/archive-state.log`;<br>  6. run `archives-prune`;<br>  7. write the final report `reports/campaigns/<id>.json` with the state and reason.<br>• The routine runs from a `finally`/trap on wrapper failure or `Ctrl+C`. |
| **Recovery** | **Guard fails** (process dies or hangs):<br>• the heartbeat goes stale → the healthcheck fails;<br>• the controller treats this as an emergency: it disables `logall_json` and restarts the manager through `docker compose exec`, runs the stop routine, and records `guard_failure` in the report;<br>• `stack-up` and campaign preflight **refuse** to run until a fresh heartbeat exists after restart.<br><br>**Controller fails** (crash, terminal closed, host reboot):<br>• the guard still turns archiving off when the marker expires (≤ 4 h + 60 s) or at the 2 GB soft stop, and on any container start;<br>• the journal stays at `running` or `stopping`;<br>• the **next** `make` stack or campaign target runs `make campaign-recover` first. It finds the non-final journal or an unacknowledged signal and runs the stop routine for that window.<br><br>**Recovery outcomes:**<br>• If the export or manifest check fails, the campaign is `recovered_incomplete`. Its runs are excluded from metrics and listed with the reason. Nothing is guessed.<br>• Preflight refuses new campaigns while any journal is non-final.<br>• Recovery must happen within the 7-day archive retention. Preflight warns from day 5 onwards.<br><br>**Both fail:** the entrypoint default (off) and the 4 h marker expiry stop archiving at the next guard start or loop. The D: ≥ 30 GB check and the Docker disk size are the final backstops. |
| `stack-up` | Runs `campaign-recover` if needed; removes any marker that has no matching active journal; **forces `logall_json` off** as defence in depth. |
| Archive size threshold | `/var/ossec/logs/archives/` at **2 GB** is a **soft stop**. Campaign preflight refuses to start above it. The guard enforces it in-container (signal + off + restart, in that order), and the host controller runs the stop routine.<br>It is **not** a hard quota, because Docker named volumes have none. **The only hard limit** is the Docker Desktop virtual-disk size (set in HT-01, documented). Preflight's D: free-space check (≥ 30 GB) is the host-side backstop. |
| Retention | Archives: **7 days**. `/var/ossec/logs/alerts/` rotated files: **30 days**. Indexer (if used): ISM policy deletes `wazuh-alerts-*` and `wazuh-archives-*` indices older than **7 days**. |
| Campaign evidence export | `campaign-stop` copies the **campaign window** to `%DF_LAB_DIR%\evidence-raw\<campaign>\` with a SHA-256 manifest. **This does not make any archive file eligible for deletion**, because a daily archive file may contain other events. |
| Whole-file offload (optional, `make archives-offload`) | Copies a **rotated (closed, not the current day)** archive file in full to `%DF_LAB_DIR%\wazuh-archives\`, then verifies it is **byte-identical** (SHA-256 of source and copy). Only then is the file marked `offloaded_verified` in `reports/prune-log.json`. The offloaded copy falls under the 30-day raw retention. |
| **Rotation-name matcher** (`pipeline/detectforge/evidence/rotation.py`, used by prune and offload) | • **Candidate grammar.** These names are confirmed against real 4.14.11 output before use (gate below). Under `archives/YYYY/Mon/` or `alerts/YYYY/Mon/`, the primary file is `ossec-(archive\|alerts)-DD[-NNN].(json\|log)[.gz]`. That covers:<br>  – unnumbered daily files (`ossec-archive-06.json`);<br>  – numbered size or interval rotations (`ossec-archive-06-001.json`, `-002`, …);<br>  – uncompressed and `.gz` forms, if the pinned release produces them;<br>  – both `.json` and `.log` variants.<br>• Each name is matched whole (anchored). Anything else is **unknown and kept**, and recorded in `reports/prune-log.json`.<br>• **Checksum sidecars** (`<primary>.sum`, or whatever sidecar form the gate observes):<br>  – they are never pruned on their own while their primary exists;<br>  – they are deleted only **after** their primary has been deleted in the same prune run;<br>  – an orphan sidecar is kept and reported, and is deleted only once it is older than its directory's retention;<br>  – offload copies the sidecar with its primary. Where the sidecar records a checksum, it must match the primary before offload proceeds; a mismatch → `offload_refused`, and the file is kept.<br>• A **rotation set** (a day's base file plus its `-NNN` parts and sidecars) is evaluated per file. Deleting one part never implies deleting another.<br>• **Gate M1 (Phase 1, before pruning is enabled):**<br>  – on the pinned 4.14.11 manager, with a test-only config forcing size-based rotation and campaign archiving on, capture the real directory listings of `archives/` and `alerts/` after a rotation and after the day changes, plus the compressed and sidecar outputs actually produced;<br>  – store them in `docs/evidence/gates/archive-rotation.txt`;<br>  – the listings become golden fixtures for the matcher's unit tests, and the grammar is narrowed or widened to fit them exactly;<br>  – **until M1 passes, `archives-prune` runs in dry-run only and deletes nothing**, and `archives-offload` is disabled. |
| Safe pruning (`make archives-prune`) | • Runs automatically on **every `stack-up` and `campaign-stop`**, and can be run manually. It runs dry-run only until gate M1 passes.<br>• Deletes a file **only if** the rotation-name matcher classifies it as a primary or sidecar (above) **and** either (a) it is older than its retention period, or (b) it is `offloaded_verified` and the SHA-256 recorded at offload still matches the file at prune time.<br>• Otherwise the file is **kept** until it reaches its retention age.<br>• Never touches the current day's open file or anything outside those two directories.<br>• Prints a dry-run list first and records the result in `reports/prune-log.json`. |
| Visibility | `reports/storage.json` (archive and alert sizes, oldest file date) is regenerated on every prune. Preflight **refuses** `campaign-*` if it shows a file older than retention, which can only happen if pruning failed. |
| `%DF_LAB_DIR%\evidence-raw\` and `wazuh-archives\` (host, outside the repo) | Separate 30-day retention via `make evidence-prune` (§16.2) |

Tests:
- prune selector: age boundary, current-day exclusion, *window-export does not qualify*, offload-hash mismatch keeps the file, path-escape refusal;
- the rotation matcher, using the M1 golden listings plus synthetic cases:
  - unnumbered and `-NNN` names, `.json`/`.log`, plain and `.gz`;
  - sidecar deleted only after its primary;
  - an orphan sidecar kept until retention;
  - a sidecar checksum mismatch refusing offload;
  - unknown or near-miss names kept (`ossec-archive-6.json`, `ossec-archive-06-1.json`, `ossec-archive-06.json.bak`);
  - dry-run-only behaviour while M1 is unpassed;
- the guard's entrypoint decision table: no marker, valid marker, expired marker, corrupt marker, valid marker plus an unacknowledged signal;
- the loop: expiry, missing marker, size soft stop (signal written, no host action attempted), heartbeat;
- the controller, against a mocked `docker compose exec`:
  - signal detection;
  - stale heartbeat or unhealthy container treated as an emergency;
  - the stop-routine order;
  - manifest-failure leading to `recovered_incomplete`;
  - `campaign-recover` on a non-final journal;
  - preflight refusal while a journal is non-final;
- the `finally` stop path.

## 17. Detection-quality evaluation (held-out corpus)

### Corpus separation

| Set | Location | Source | May influence rules? | Held out? |
|---|---|---|---|---|
| Development fixtures | `tests/fixtures/` | Synthetic (authored) + **all Phase 4 captures** | Yes | **No** |
| Phase 4 validation evidence | `evidence/<campaign>/` | Phase 4 campaigns | Yes (gap fixes) | **No.** Never eligible for `eval/corpus/`. |
| Held-out lab corpus | **raw:** `%DF_LAB_DIR%\eval-sealed\<campaign>\` (outside the repo). **In Git:** `eval/manifests/<campaign>.json` and sanitised results only. | **Separate post-freeze evaluation campaign** (HT-15) | No | **Yes** |
| Held-out synthetic corpus | `eval/corpus/synthetic/` | Authored after freeze | No | Yes, but labelled **`synthetic (author-aware)`**: the author knew the rules, so it is not an independent test and is reported separately |

**Post-freeze evaluation protocol:**
1. **Freeze.** Tag `rules-v1.0`. The ruleset hash is recorded.
2. **Pre-registration.** Before execution, `eval/preregistration.yaml` lists:
   - the scenarios (run IDs, scenario_class, expected rule IDs or none — the list includes benign and near-miss admin scenarios, not only attacks);
   - the frozen ruleset hash;
   - the analysis script version.

   It is committed, and its commit hash is the pre-registration timestamp. You sign it off (HT-14).
3. **Capture and seal.**
   - The campaign runs with the Phase 4 tooling. Raw captures go **only** to `%DF_LAB_DIR%\eval-sealed\<campaign>\`, outside the repo.
   - A manifest is generated immediately and committed as `eval/manifests/<campaign>.json`. It holds:
     - per file: name, size, **SHA-256 of the whole file** (not reversible for multi-KB files, and verifiable by anyone who holds the data);
     - per event: an **HMAC-SHA256 token** keyed by the local secret, used as the event ID and for overlap checks;
     - the pre-registration commit hash.
   - **Nobody inspects the event contents or alert outcomes before step 4.** Only the run sheet's execution status (E) and objective check are reviewed.
4. **Single evaluation run.** `metrics/eval.py` reads the sealed raw data locally. It first verifies every file against the manifest, then runs once against the frozen ruleset.
   - It writes **sanitised results** to `eval/results/<campaign>.json`: per-rule counts, confusion matrices, event IDs as HMAC tokens only, and provenance.
   - The results commit references both the manifest and the pre-registration.
5. **Contamination.** Any rule change after step 4 marks that rule's results `contaminated`. A new held-out claim needs a **new** pre-registered campaign. The old captures may then become development fixtures, **after sanitisation**.

**Separation controls:**
- **`make eval-separation-check`** runs locally, since raw data is not available to GitHub CI. It compares HMAC tokens and markers of sealed events against the HMAC tokens of `tests/fixtures/` and of Phase 4 evidence manifests. It writes `eval/results/<campaign>-separation.json` (counts and token lists only).
- **GitHub CI** checks that:
  - the separation report exists, references the current manifest hash and reports zero overlaps;
  - every manifest was committed **after** its pre-registration commit;
  - no Phase 4 run ID appears in any pre-registration.

### 17.1 Privacy protections and fresh-clone reproducibility of the evaluation

**What Git may contain:** pre-registrations; manifests (file SHA-256 + HMAC tokens); `labels.csv` keyed by HMAC token; sanitised results and separation reports; synthetic corpus events (fabricated values only); sanitised fixtures.

**`privacy-guard`** (a pre-commit hook **and** a CI job; fails closed). It refuses:
1. any path matching `evidence-raw/`, `eval-sealed/`, `**/sealed/`, `wazuh-archives/`, `*.evtx`, `*.pcap`, or `archives*.json`/`alerts*.json` outside `tests/fixtures/`. It also rejects **any filename beginning `ossec-archive-` or `ossec-alerts-` anywhere in the tree, including `tests/fixtures/`**, whatever the extension: `.json`, `.log`, `.json.gz`, `.log.gz`, `.sum`, and numbered `-NNN` variants. Fixtures must use DetectForge names, never real Wazuh log filenames.
2. any file outside `tests/fixtures/` and `eval/corpus/synthetic/` containing raw-event keys (`full_log`, `win.eventdata`, `audit.execve`, `data.srcip`);
3. any committed IP address outside the allowlist (`127.0.0.1`, `::1`, RFC 5737 TEST-NET ranges, and the documented lab placeholder range);
4. any hostname or username not in the placeholder allowlist (`df-win-ep`, `df-lin-ep`, `dftest`, role tokens);
5. any `labels.csv` rationale longer than 200 characters or containing raw-field patterns. Rationales must describe, not quote.

It has unit tests with positive and negative samples for each pattern.

**Wazuh-filename enforcement tests** (`tests/unit/test_privacy_guard_wazuh_names.py`):
- **Setup.** Each test runs in a **throwaway Git repository created under the test's temp directory**, never in the DetectForge repo or any parent folder.
- **Pattern coverage.** Every name in the M1 golden listing (§16.5) is rejected. So are synthetic variants: `ossec-archive-06.json`, `ossec-archive-06-001.json.gz`, `ossec-alerts-06.log`, `ossec-alerts-06-002.log.gz` and `ossec-alerts-06.json.sum`. Near-miss DetectForge names (`df-alerts-fixture.json`) are allowed.
- **Ignored.** `git check-ignore` reports each Wazuh name as ignored, which proves that `.gitignore` matches.
- **Force-staged.**
  - `git add -f ossec-archive-06-001.json.gz`, then commit with the pre-commit hook installed: the hook **rejects** the commit. This proves `-f` does not get past privacy-guard, because the hook inspects staged paths regardless of `.gitignore`.
  - A commit made with `--no-verify` that contains such a file is caught by the **CI privacy-guard job**, which scans every path in the pushed tree and every commit in the push range. The test simulates this by running the CI scan mode on that throwaway repo and asserting failure.
- **Consistency.** `.gitignore` and `privacy_guard_patterns.txt` contain the same Wazuh-name patterns.

**Reproduction model: owner-only for lab metrics (rev 3.4)**

**Why.** Labels, results and separation reports identify lab events only by `HMAC-SHA256(DF_EVAL_HMAC_KEY, event)`.
- The key lives only in the owner's `.env` (never committed). The owner also keeps an offline backup.
- Without the key, nobody can compute an event's token from the raw data. So nobody can link a raw event to its label, and nobody can recompute per-rule results.
- Sharing the raw data does not change this.

| Capability | Owner (holds the key and the sealed dataset) | Reviewer with a supplied dataset, no key | Reviewer with a fresh clone only |
|---|---|---|---|
| Whole-file integrity (`make eval-verify DF_LAB_DIR=<path>`: SHA-256, file count, sizes; **no key needed**) | ✔ | ✔ | — |
| Inspect sanitised results, manifests, pre-registration and commit order | ✔ | ✔ | ✔ |
| Reproduce the synthetic slice (`make eval-synthetic`) | ✔ | ✔ | ✔ |
| Link events to labels; recompute lab metrics (`make eval-lab`); re-run the separation check | ✔ | **✘** | **✘** |

**Target behaviour, which fails closed and never fabricates:**
- **`make eval-lab`**:
  - with no dataset: prints `SEALED DATASET NOT PRESENT` and exits non-zero;
  - with a dataset but no key: prints `EVAL HMAC KEY NOT PRESENT — lab metric reproduction is owner-only; run eval-verify for integrity` and exits non-zero;
  - with both: runs `eval-verify` first, then recomputes and diffs against the committed `eval/results/`.
- **`make eval-separation-check`** needs the key; without it, it exits non-zero.

**Claims wording** (README, `docs/evaluation-reproduction.md`, `docs/limitations.md`):
- The lab held-out results are **"reproducible by the project owner; integrity-verifiable by any holder of the dataset"**.
- They are **not** described as independently reproducible by reviewers.
- A reviewer can reproduce them only if the owner deliberately grants **authorised access to the key** (out-of-band, recorded in LOGBOOK). That is not the default, and it is not assumed anywhere.
- If the key is lost, the committed lab results stay integrity-checkable, are relabelled `owner_reproduction_unavailable`, and are never regenerated.

**Supply procedure** (`docs/evaluation-reproduction.md`):
- The owner may send an encrypted archive (7-Zip AES-256, passphrase shared out-of-band) to a reviewer they choose.
- The reviewer extracts it into their own `DF_LAB_DIR` and runs `eval-verify`.
- The guide states exactly what this does and does not prove, using the table above.

### Labels

- `eval/labels.csv`: event_id (**HMAC token**), expected_rule_ids (or none), rationale (descriptive, no raw values), labeller, method (construction | run-log | human-review). Only the key holder can link an event to its label (§17.1).
- You review and sign off the labels (HT-16), drafted strictly from the sealed **execution** manifests with zero telemetry/alert inspection. No model output is ever used.

### Definition of per-rule n

- **P_r** = corpus events labelled "rule r should fire".
- **N_r** = corpus events labelled "rule r should not fire" **that are in r's logsource scope**: same expected decoder and EventID/key family. Out-of-scope events are excluded because they are trivially negative and would inflate specificity.
- **Precision_r and recall_r are reported only if P_r ≥ 5 and N_r ≥ 5.** Otherwise the result is `INSUFFICIENT DATA (P_r=…, N_r=…)`.
- **Aggregate micro-averaged metrics** are reported with the total n and the number of contributing rules.

### Sufficiency statement

- The minimum corpus of 50 events is about 2 per rule. **Most per-rule results are expected to be INSUFFICIENT DATA at that size**, and they will be reported that way.
- The stretch target is ≥ 10 events per rule in scope (≥ 220 events), as far as the post-freeze campaign allows.
- Per-rule results are always shown separately for **lab held-out** and **synthetic (author-aware)**. Only the lab held-out figures are described as held-out evidence.
- Results are split by data_class.

### Hostile-telemetry robustness suite

- **Location:** `tests/hostile/`, unchanged from revision 2.
- **Payloads:** XML metacharacters, Markdown/HTML, ANSI, template syntax, shell metacharacters and instruction-like text, placed in command lines, filenames, user-agents, messages and metadata.
- **Assertions:**
  - compiler output stays well-formed with unchanged semantics;
  - reports are escaped;
  - the sanitiser strips control characters;
  - nothing is executed or interpreted.
- **Output:** `reports/hostile-input.json`.

## 18. Prompt-injection testing

Out of core scope, because DetectForge has no LLM. The design is preserved in `docs/future/aegistriage-integration.md` for a separately approved future project. The core equivalent is the hostile-telemetry suite (§17).

## 19. Phase breakdown

| Phase | Tasks | Depends on | Acceptance criteria | Tests | Effort | Profile | Manual |
|---|---|---|---|---|---|---|---|
| **0 Bootstrap** | **Repository-root guard (before `git init`, see §19.1)**; `git init` in `Documents\DetectForge` only; skeleton; `.gitignore` (incl. `evidence-raw/`, `eval-sealed/`, `**/sealed/`, `wazuh-archives/`, `.env`, `build/`)/`.gitattributes`/`.env.example` (incl. `DF_LAB_DIR`); pre-commit (gitleaks, ruff, yamllint, **git-root guard**, **`privacy-guard`** §17.1); hashed lock; Makefile + `tasks.ps1`; LOGBOOK; HUMAN_TASKS; ADR-0001 | approval | root guard passes before init **and** before first commit; `git rev-parse --show-toplevel` = `Path.home()/Documents/DetectForge` (here `C:/Users/USER/Documents/DetectForge`); pre-commit clean; gitleaks 0; privacy-guard blocks every pattern in its negative samples, including `ossec-archive-*`/`ossec-alerts-*` names force-staged with `git add -f` (throwaway-repo test); `.gitignore` and the guard pattern list agree | pre-commit `--all-files`; guard and privacy-guard unit tests | 0.5 d | — | — |
| **1 Platform** | Verify the 4.14.11 tag and lock digests (stop if unavailable); compose override (explicit binds, 514/udp removed, no indexer publish, enrollment password, heap and mem limits, healthchecks, cert script); **per-operation preflight + `endpoints.yaml` + `profiles.yaml`**; resource profiler; Ubuntu Vagrant + `ansible_local` (agent, auditd `df_*`, Apache CGI, `dftest`); Windows `provision.ps1` (hash-checked Sysmon/config/agent MSI, PS logging, audit policy, `dftest`, custom `DetectForgeTest` channel); `verify-exposure.ps1`; isolation check in wrappers; `verify-telemetry`; deploy with rollback; **`df-archive-guard`** entrypoint + loop (container-local actions only: off, restart, signal, heartbeat); **host `campaign/controller.py`** (journal, signal/heartbeat polling via `docker compose exec`, stop routine, `campaign-recover`); `archives-prune`/`archives-offload` | **HT-01..03 (prereq, before scripts are exercised); HT-04..06 (mid-phase gate, run *after* the compose override, preflight and provisioning/exposure scripts are authored — SEC-1 must pass here or the phase stops); HT-07..08 + Gate M1 (phase close)** | preflight matrix tests pass (incl. combined-memory boundaries); `vm-up` refuses when any endpoint runs; `stack-up` accepts 0 or 1 endpoint and refuses 2; **SEC-1 passes with real output, otherwise the phase stops (§8.1)**; each VM enrols with the password and passes verify-telemetry; measured resources and safety margin replace the estimates in `profiles.yaml`; a manager restart with no valid marker comes up with `logall_json=no` (shown with real output); a simulated size soft stop on a test volume yields the guard's signal, followed by a controller stop routine and a `stopped_emergency` report; a killed guard is detected through a stale heartbeat (real output); **gate M1:** real 4.14.11 rotation listings are captured and the matcher passes on them before pruning leaves dry-run | preflight unit tests; health; exposure; telemetry; archive-guard, controller, recovery and prune tests | 4–5 d | P0→P1→P2 | HT-01..08 |
| **2 Rules as code** | **Gates G1, G2, G3** (real output); metadata schema incl. `mapping_confidence`; ID registry; pySigma pipeline + narrow emitter; support matrix; 22 rules | 1 (manager + lab samples for G1/G2) | G1–G3 outcomes recorded in ADR-0005 with real output, **per event source**; for every source whose gate passed, every supported construct passes unit, golden and logtest tests; for every source whose gate failed, the rules are labelled `replay: unproven`, given `replayable: false`, and entered as tier-B integration validation obligations; every unsupported construct errors; deterministic hash | compiler suite | 5–6 d | P0 (+P1/P2 to sample) | HT-08 (samples) |
| **3 Test harness & CI** | Fixtures (≥ 1 pos/neg per rule, provenance); `LogtestSession` + leak check; correlation scenarios C1–C5 + `tests/correlation/tiers.yaml`; tier-B runner `make it-correlation`; CI; baseline + regression (with tier column); hostile suite; broken-rule demo | 2 (G1–G3 outcomes fix tiers) | CI (or `ci-local`) green; session unit tests pass; zero leaked sessions; **each W11/L05 scenario passes in its designated tier**; tier-B results labelled "locally verified (integration)"; demo fails at W01 and recovers with real logs | CI, session tests, tier-B runner | 3–4 d | P0 (+P1/P2 for tier B) | HT-09; tier-B runs need the matching VM |
| **4 Purple-team validation** | Run sheet with `scenario_class` and `technique_objective_declared` (safe variants; pinned ART commit where an atomic is used); wrappers (marker, E check, **objective check**, isolation, clock); `evidence-spec.yaml` incl. replay fields; campaign scheduler (spacing); campaign marker; export to `%DF_LAB_DIR%\evidence-raw\` + sanitised committed; `replay_runs.py` with fidelity check and HMAC; correlate E/I/Dc/R/D; **technique-execution detection coverage** (identifier + parent roll-up), **rule-path validation coverage** (per rule), **technique-simulation MTTD** and separate **rule-path alert latency**; W03 nonce listener and objective check; behaviour/relevance auto-labelling + review workflow; two Navigator layers; gap log | 1–3 | run sheet signed off before the campaign; **≥ 7 of 9 technique-executable identifiers** with E = success ∧ objective achieved; **≥ 18 of 20 lab-exercisable rules** with ≥ 1 E = success run; every run has a full chain; no R value without a passed fidelity check; privacy-guard clean; metrics regenerate from committed evidence; ambiguous and not_replayable listed | metrics tests on fixture campaigns (incl. undecoded, ambiguous, overlap, fidelity-mismatch, safe-variant-relevance, safe-variant-excluded-from-technique-coverage, safe/admin-excluded-from-headline-MTTD, rule-path ambiguous and not-executed, and W03 objective-failure cases) | 3–4 d + lab time | P1 then P2 | HT-10..13 |
| **5 Evaluation** | Freeze tag `rules-v1.0`; pre-registration; **post-freeze evaluation campaign** with captures sealed in `%DF_LAB_DIR%\eval-sealed\`; manifests (SHA-256 + HMAC); synthetic (author-aware) slice; local separation check + CI manifest-order checks; labels (HMAC-keyed) + rubric; single eval run; sanitised results; `eval-verify`/`eval-lab`/`eval-synthetic` targets; `docs/evaluation-reproduction.md` | 3, 4 (tooling only; Phase 4 data excluded); HT-14 → HT-15 → HT-16 | pre-registration committed before capture; zero overlaps in the separation report; no raw evaluation data in Git (privacy-guard); labels signed off; one eval run; `eval-lab` without the dataset exits with the NOT PRESENT message and without the key exits with the owner-only message; owner `eval-lab` reproduces the committed results exactly; the reproduction guide and limitations state the owner-only model; INSUFFICIENT DATA where P_r or N_r < 5 | eval tests; privacy-guard; CI separation checks | 2–3 d + lab time | P1 then P2 | HT-14, HT-15, HT-16 |
| **6 AWS (optional, explicit approval)** | AWS logsource extension (anchors + tests); A01–A03 + fixtures; Terraform (CloudTrail→S3, least privilege, $1 budget) in a container; destroy runbook | approval; 3 | extension constructs tested; validate/plan clean; apply/destroy by you only | replay, tflint/validate | 2 d | P0 | HT-17..19 |
| **7 Packaging** | README (generated), docs §25, diagrams, 3 runbooks, demo script, evidence checklist, interview prep, STAR templates, future note | 0–5 | checklist complete; fresh clone verified by you | markdownlint, link check | 2–3 d | — | HT-20..22 |

### 19.1 Repository safety (Phase 0 and every later phase)

**State verified at audit (read-only, 2026-12-06):**
- `C:\Users\USER\Documents\DetectForge` exists and is **empty**.
- `git rev-parse` reports that **neither it nor `C:\Users\USER\Documents` is inside a Git repository**.
- `Documents\.git` does not exist.

**Root guard `tools/verify_repo_root.py`** (a stdlib script, also wired as a local pre-commit hook). The expected root is resolved **dynamically** as `Path.home() / "Documents" / "DetectForge"` (overridable with `DF_EXPECTED_ROOT`, which CI sets to the checkout path), so a fresh clone verifies on any Windows account — not only the `USER` profile. On this host that resolves to `C:\Users\USER\Documents\DetectForge`.
- **Before `git init`:**
  - The target path resolves exactly to `Path.home()/Documents/DetectForge` (here `C:\Users\USER\Documents\DetectForge`), and its folder name is `DetectForge`.
  - `git -C <target> rev-parse --show-toplevel` must **fail**, meaning the target is not already inside any repo, `Documents` included.
  - `Documents\.git` must not exist.
  - Any failure → stop and report.
- **Before the first commit and in every pre-commit run:**
  - `git rev-parse --show-toplevel` equals that exact path.
  - Every staged path resolves inside it.
  - `privacy-guard` (§17.1) passes. In particular, there is no staged raw-evidence, sealed-evaluation or archive path.

**Prohibitions:**
- `git init` is never run in `Documents` or any other parent folder.
- Nothing is ever written to `Documents\aegistriage`, `Documents\meridian-logistics` or `D:\meridian-build`.
- All DetectForge tooling resolves file outputs through one `safe_path()` helper. It refuses paths outside the repo root, apart from the explicitly configured lab data directory on D: (`DF_LAB_DIR`, e.g. `D:\detectforge-lab`) for VMs and the Docker disk.
- Unit tests cover parent-directory traversal and symlink escapes.

## 20. Automation vs manual

- **Automated by me in build mode:**
  - code, configs, fixtures, CI, metrics, reports, docs;
  - local Docker start/stop after preflight, with your OK at each phase start.
- **Manual (you):**
  - Docker Desktop first run, `.wslconfig`
  - all downloads; VM creation, snapshots and NIC changes
  - firewall rule; running `verify-exposure.ps1`
  - every simulation; returning run logs and evidence bundles
  - alert review and label sign-off
  - screenshots
  - GitHub repo and push
  - all AWS actions

## 21. HUMAN_TASKS.md preview

Each entry: priority, steps, commands, prerequisites, expected output, verification, how to return evidence.

| ID | Pri | Task |
|---|---|---|
| HT-01 | P0 | Start Docker Desktop; WSL2 backend; move disk image to `D:\DockerDesktop` |
| HT-02 | P0 | `.wslconfig` (memory=5GB, swap=4GB, `kernelCommandLine=sysctl.vm.max_map_count=262144`); `wsl --shutdown` |
| HT-03 | P1 | Confirm VMnet1 host-only subnet and host IP; put `HOSTONLY_IP` in `.env` |
| HT-04 | P1 | Approve the pinned `bento/ubuntu-24.04` box download → `vagrant up` (temporary NAT) → snapshot → disconnect NAT |
| HT-05 | P1 | Windows Server 2025 (build 26100) eval ISO → VM on D: (2 vCPU, 3.5 GB, 40 GB) → `provision.ps1` with copied Sysmon/config/MSI → snapshot `provisioned` → disconnect NAT |
| HT-06 | P1 | Create the scoped firewall rule (exact command supplied); run `verify-exposure.ps1`; return the report |
| HT-07 | P1 | Close heavy apps before lab sessions |
| HT-08 | P1 | Return preflight/health/verify-telemetry output and the G1/G2 event samples |
| HT-09 | P2 | Create the GitHub repo and authorise the push |
| HT-10 | P2 | **First sign off the run sheet's `scenario_class` values**; then run the Linux campaign via wrapper + scheduler; return run JSONL + evidence bundle; revert snapshot |
| HT-11 | P2 | Windows campaign; same |
| HT-12 | P2 | Benign baseline ≥ 4 h per endpoint |
| HT-13 | P2 | Review UNREVIEWED alerts (behaviour + relevance) |
| HT-14 | P2 | Sign off the evaluation pre-registration before the evaluation campaign |
| HT-15 | P2 | Run the post-freeze evaluation campaign: sealed captures, no inspection before the evaluation run |
| HT-16 | P2 | Sign off the held-out corpus labels (drafted strictly from sealed execution manifests; zero telemetry/alert inspection) |
| HT-17..19 | P4 | AWS account/budget; approve apply/destroy (optional) |
| HT-20..22 | P2 | Screenshots; fresh-clone test; final publish approval |

## 22. Risk register

| # | Risk | L | I | Mitigation |
|---|---|---|---|---|
| R1 | Windows logtest not faithful | M | H | G1; `replay: unproven`; integration tier |
| R2 | Logtest timeframe semantics differ from analysisd | M | M | G3; C4 moved to tier B if needed |
| R3 | Session leaks or eviction hide bugs | L | M | `LogtestSession` finally-delete, token check, leak assertion, explicit `max_sessions` |
| R4 | RAM exhaustion | H | M | Per-operation preflight; one endpoint enforced; measured thresholds |
| R5 | Docker Desktop binds wider than configured | M | H | `verify-exposure.ps1` checks real listeners; scoped firewall |
| R6 | Host-only IP absent at stack start | M | L | Preflight interface check |
| R7 | Built-in rules shadow ours | M | M | Exact rule-ID assertions; runtime-gap class |
| R8 | Ambiguous associations inflate or deflate metrics | M | M | Markers, spacing scheduler, explicit ambiguous class |
| R9 | Corpus contamination | M | M | Phase 4 data never eligible; pre-registered sealed post-freeze campaign; overlap and manifest-order checks; contamination flag |
| R9b | Archive accumulation on the Docker volume | M | M | `logall_json` forced off on `stack-up`; 2 GB soft stop; automatic prune on `stack-up`/`campaign-stop`; preflight refusal on stale files |
| R9c | Guard or host controller dies mid-campaign | M | M | Heartbeat + healthcheck; controller emergency path; marker expiry; `campaign-recover` before any stack/campaign target; non-final journals block new campaigns (§16.5) |
| R9d | HMAC key lost or leaked | L | M | Owner-only key with an offline backup. If lost, results are relabelled `owner_reproduction_unavailable` and are never regenerated. If leaked, the key is rotated and a new pre-registered campaign is needed for new claims. |
| R10 | Defender blocks safe variants | M | L | E = blocked outcome; never disable protection |
| R11 | 4.14.11 tag or digests unavailable | L | M | Stop and ask |
| R12 | Evidence leaks PII | M | H | Sanitiser, evidence allowlist, gitleaks, retention doc |
| R13 | Overstated metrics | L | H | Provenance, generated README, review gating, PARTIAL/INSUFFICIENT labels |
| R14 | Scope creep | M | H | Cut order §23 |

## 23. Scope-cut order

1. AWS
2. Dashboards and extra screenshots
3. Corpus beyond 50
4. Lab-partial extra branches
5. Reduce to 18 rules, keeping both OSes, all 5 tactics, and W11/L05 correlation

Never cut: Wazuh core, compiler, pos/neg + correlation replay, regression gate, preflight, exposure controls, evidence chain, provenance, limitations.

## 24. Repository structure

```
DetectForge/
  README.md PLAN.md HUMAN_TASKS.md LOGBOOK.md LICENSE
  .env.example .gitignore .gitattributes .pre-commit-config.yaml .gitleaks.toml
  Makefile tasks.ps1 pyproject.toml requirements.lock
  rules/sigma/{windows,linux}/   rules/id-registry.yaml   rules/schema/
  pipeline/detectforge/{validate,compile,emit_wazuh,deploy,replay(session.py),report,evidence,preflight}/
  pipeline/config/{field-mappings,logsource-anchors,severity-map,attack-version}.yaml
  build/ (generated, gitignored)
  tests/{unit,golden,hostile,correlation(tiers.yaml),integration}/   tests/fixtures/<RULE_ID>/{positive,negative,correlation}/
  tools/verify_repo_root.py
  infra/docker/{compose.override.yml, images.lock, certs/, logtest-ci-overlay/}
  infra/{endpoints.yaml, profiles.yaml}   infra/vagrant/   infra/ansible/   infra/windows/   infra/windows-host/verify-exposure.ps1
  purple/{run-sheet.md, evidence-spec.yaml, runs/, atomic-runs.csv, alert-review.csv, gap-log.md, navigator-layer.json, wrappers/, scheduler/}
  metrics/   reports/{baseline/, latest/}   evidence/{<campaign>/ (sanitised only), exposure/}
  eval/{preregistration.yaml, corpus/synthetic/, manifests/, results/, labels.csv, LABELLING.md}
  tools/privacy_guard.py
  infra/docker/df-archive-guard/   (entrypoint + loop script, mounted into the manager; container-local actions only)
  pipeline/detectforge/campaign/controller.py   (host-side campaign controller and recovery)   reports/campaigns/

  Outside the repository, never in Git: %DF_LAB_DIR%\ (D:)  {vms\, evidence-raw\, eval-sealed\, wazuh-archives\, campaigns\ (journals)}
  docs/{architecture, detection-catalogue (generated), sigma-support-matrix, ci, purple-team, coverage-methodology,
        precision-methodology, network-exposure, retention-gdpr, limitations, demo-script, evidence-checklist,
        interview-prep, resume-bullets}.md  docs/runbooks/  docs/decisions/  docs/evidence/gates/
        docs/future/aegistriage-integration.md
  .github/workflows/ci.yml
```

`rules/sigma/aws/` and `infra/terraform/` are created only if Phase 6 is approved. There are no `integration/` or `triage/` directories.

## 25. Documentation checklist

1. README (generated results)
2. Architecture
3. Requirements
4. Install
5. Fresh-clone guide
6. Wazuh deployment + **network exposure**
7. Sigma guide + support matrix
8. Generated catalogue
9. Coverage methodology
10. **Precision methodology**
11. CI docs
12. Purple-team guide
13. Three runbooks (PowerShell execution, Linux persistence, credential access)
14. Retention and privacy
15. Limitations
16. HUMAN_TASKS
17. LOGBOOK
18. ADRs
19. Six-minute demo
20. Evidence checklist
21. Interview prep
22. STAR templates
22a. Evaluation reproduction guide (`docs/evaluation-reproduction.md`): the owner-only lab reproduction model; the capability table (§17.1); sealed-dataset supply; `eval-verify` for reviewers. Mirrored in `docs/limitations.md`.
23. Future integration note

## 26. ADR index

| ADR | Topic |
|---|---|
| 0001 | Process |
| 0002 | Wazuh 4.14.11 docker single-node, digests |
| 0003 | Profiles and per-operation preflight |
| 0004 | Sigma canonical + narrow emitter |
| 0005 | Logtest replay, sessions, gates G1–G3 |
| 0006 | Evidence sources (alerts/archives) |
| 0007 | Linux endpoint |
| 0008 | Windows endpoint |
| 0009 | Sysmon config |
| 0010 | Rule IDs, severity, mapping confidence |
| 0011 | Non-destructive validation |
| 0012 | Evidence chain and association methods |
| 0013 | Behavioural vs actionability precision; review partition |
| 0014 | Held-out evaluation and per-rule n |
| 0015 | Network exposure and isolation |
| 0016 | Sanitisation and retention |
| 0017 | AegisTriage deferred |
| 0018 | AWS gating and A02 deferral |

## 27. Assumptions

- Wazuh 4.14.11 is a published stable tag (verified at Phase 1 start; stop if not).
- Docker Desktop honours host-IP-specific and loopback port binds on Windows. This is verified by SEC-1. If it doesn't, Phase 1 **stops**. There is no automatic fallback, and any alternative requires your approval of SEC-1′ (§8.1).
- The GitHub ubuntu runner can run the manager image.
- You can obtain a Windows Server eval ISO (Server 2025 build 26100 is already on this host; ADR-0008).
- Clocks are NTP-synced.

## 28. Unresolved blockers

1. Docker Desktop is not initialised (HT-01/02).
2. Outcomes of gates G1/G3 are unknown (Windows replay and timeframe semantics).
3. There is no GitHub remote (HT-09); CI evidence starts as `ci-local`.
4. The 4.14.11 tag and digests have not been resolved yet.
5. The host-only IP is not yet confirmed (HT-03).
6. Free RAM at audit was 0.6 GB.

## Definition of done

- [ ] A fresh clone reproduces the core lab.
- [ ] The repository root is exactly `Documents\DetectForge`; root guards pass; no other project was modified.
- [ ] Wazuh 4.14.11 is pinned by digest and healthy.
- [ ] SEC-1 passes with recorded output: no wildcard listeners, loopback-only API and dashboard, host-only agent ports, scoped firewall rule. (Amended only via an approved SEC-1′.)
- [ ] Windows and Linux telemetry are verified.
- [ ] All 22 rules compile deterministically.
- [ ] Every supported construct is tested and every unsupported one fails closed.
- [ ] **G1 (Windows eventchannel sources):**
  - If G1 passed, every Windows rule's positive and negative fixtures pass logtest replay in CI, and CI replay is claimed for them.
  - If G1 failed, no CI replay is claimed. Every Windows rule is labelled `replay: unproven` and has passed its designated tier-B integration validation.
- [ ] **G2 (each Linux source separately: auth.log syslog → L03, L05, L09; auditd → L01, L02, L04, L06, L07, L08):**
  - For each source that passed, its rules' positive and negative fixtures pass logtest replay in CI, and CI replay is claimed.
  - For each source that failed, no CI replay is claimed. Its rules are labelled `replay: unproven` and have passed their designated tier-B integration validation.
- [ ] Every correlation scenario passes in its designated tier, and every logtest session is `confirmed_closed` (zero `cleanup_unverified`). Only tier-A scenarios are described as CI-validated.
- [ ] CI catches the broken rule.
- [ ] Regression reports are generated.
- [ ] Lab runs carry the full E/I/Dc/R/D chain, with ambiguous and not_replayable results explicit.
- [ ] No raw telemetry or identifying endpoint data is committed. Raw data lives only in `DF_LAB_DIR`, and privacy-guard passes in pre-commit and CI.
- [ ] Technique-execution detection coverage counts only runs with objective achieved, over the 9 technique-executable identifiers. Rule-path validation coverage is reported separately, per rule, over the lab-exercisable rules with an E = success run. Safe and admin scenarios never enter technique coverage. W13 is reported as rule-path validation only.
- [ ] Technique-simulation MTTD uses only runs with objective achieved. Rule-path alert latency is reported separately for the safe-variant, admin and objective-unverified buckets.
- [ ] Behavioural precision and actionability precision (FP included) are computed from committed artefacts, with provenance and review completeness. Relevance comes only from a signed-off scenario class or human review.
- [ ] The held-out evaluation uses only the pre-registered, sealed post-freeze campaign plus the separately labelled synthetic (author-aware) slice. It reports per-rule n and INSUFFICIENT DATA where applicable.
  - `eval-verify` succeeds against the committed manifests on the owner's dataset.
  - The owner's `eval-lab` reproduces the committed results.
  - The docs describe lab reproduction as **owner-only**, with reviewer-side integrity verification only. Independent reviewer reproduction is not claimed.
- [ ] Archive retention is enforced:
  - `logall_json` is off at every manager start without a valid marker (`df-archive-guard` log present);
  - the guard acts only inside the container, and every campaign stop (normal, emergency or recovered) is performed by the host controller with a final report;
  - no campaign journal is left non-final;
  - the 2 GB soft stop works;
  - pruning deletes only expired or fully offloaded-and-verified files;
  - prune logs are present.
- [ ] Hostile-input tests pass.
- [ ] Docs and limitations are complete.
- [ ] HUMAN_TASKS is accurate.

## Plan self-check (revision 3.4)

| Check | Result |
|---|---|
| Counts | • 22 core = 13 Lab + 3 Lab-safe + 4 Lab-partial + 2 Replay. These validation labels are unchanged; they describe rule-logic coverage, a separate dimension from scenario class, so W13 keeps "Lab".<br>• 18 distinct scored identifiers = 3 + 6 + 2 + 4 + 3.<br>• 16 lab-exercisable identifiers = **9 technique-executable** + **7 rule-path-only**; plus 2 replay-only = 18.<br>• 13 parent techniques in the roll-up: 12 lab-exercisable, of which **7** are technique-executable (T1059, T1547, T1053, T1140, T1110, T1098, T1543 via T1543.002).<br>• Primary scenario classes **12 + 7 + 1 = 20** = the lab-exercisable rules. |
| Rev 3.4 consistency | • The 7-of-9 / 18-of-20 targets agree across §5, Phase 4 and the DoD.<br>• "Rule-path validation coverage" is rule-level everywhere (§5, §15, §16.3, Phase 4, DoD); identifier wording appears only in technique-execution coverage.<br>• The headline MTTD uses objective-achieved runs only (§16.3, Phase 4, DoD).<br>• Owner-only lab reproduction is stated in §17, §17.1, Phase 5, docs 22a, limitations and the DoD; no section claims independent reviewer reproduction.<br>• The guard is container-local and the controller is host-side, in §10.2, §16.5, Phase 1, §22, §24 and the DoD.<br>• W03's nonce check is in §14.1 and §16.4. |
| Rev 3.3 consistency (counts and targets superseded by 3.4) | • The 8-of-10 / 18-of-20 targets agree across §5, Phase 4 and the DoD.<br>• "Technique-execution" vs "rule-path" metrics are used consistently in §14.4, §15, §16.3 and the DoD.<br>• Raw data is stored only in `DF_LAB_DIR` (§16.2, §16.5, §17, §24, Phase 0/5, DoD).<br>• G1 and G2 have explicit, parallel DoD items.<br>• Session cleanup requires a body-confirmed close (§13.1 G3, §13.3, DoD). |
| Dependencies | Phase 2 gates need Phase 1 manager and lab samples (HT-08). Phase 3 correlation depends on G3. Phase 5 depends on the freeze after Phases 3–4. Phase 6 is independent of the core. |
| Acceptance criteria | Each phase has a test-backed criterion; no criterion depends on AegisTriage or AWS |
| Structure | Rev 3 added `session.py`, `tests/correlation`, `endpoints.yaml`, `profiles.yaml`, `verify-exposure.ps1`, `evidence-spec.yaml`, `scheduler/`. Rev 3.1 added `tests/correlation/tiers.yaml`, `tools/verify_repo_root.py`, `metrics/replay_runs.py` and the gitignored `evidence/raw/`. Rev 3.2 replaced `eval/split.yaml` with `eval/preregistration.yaml`, `eval/corpus/{lab/sealed,synthetic}` and `eval/manifests/`, and added `reports/{storage.json, prune-log.json, archive-state.log}`. Rev 3.3 moved all raw data out of the repo to `DF_LAB_DIR` (`evidence-raw\`, `eval-sealed\`, `wazuh-archives\`); removed `evidence/raw/` and `eval/corpus/lab/`; added `eval/results/`, `tools/privacy_guard.py`, `infra/docker/df-archive-guard/` and `reports/logtest-sessions.json`. Rev 3.4 added `pipeline/detectforge/campaign/controller.py`, `reports/campaigns/`, the `df-state` volume, and the host journal `%DF_LAB_DIR%\campaigns\`. |
| Rev 3.2 consistency (counts superseded by 3.3) | • Scenario classes 14 + 5 + 1 = 20 = the lab-exercisable rules (L04 moved to safe variant).<br>• G1 and G2 fallbacks are identical, per source, across §5, §13.1, Phase 2 and the DoD.<br>• SEC-1 uses only valid probes (listener table, host self-probe, VM→host-only, enrollment, firewall rule scope).<br>• The precision partition TP / benign_tp / U / FP covers every reviewed alert, and actionability includes FP.<br>• Held-out data = post-freeze sealed campaign only.<br>• Archive retention is in §16.5, preflight and the DoD.<br>• Safety margin floor is 1536 MB. |
| Rev 3.1 consistency (superseded counts) | Scenario classes 15 + 4 + 1 = 20 = the lab-exercisable rules. The SEC-1 Phase 1 criterion, §27 assumption and DoD agree (no fallback). The correlation tiers in §5, §13.4, Phase 3 and DoD agree. 18 identifiers / 13 parents are stated in §14.4, §15 and §16.3. |
| Stage 1 boundary | Nothing installed, started, created or committed |
