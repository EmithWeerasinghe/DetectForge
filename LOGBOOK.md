# Engineering changelog

A dated record of build decisions, measurements, and operator hand-offs. Newest at the
bottom. Dates are UTC.

---

## 2026-12-06 - Repository, tooling, and platform scaffolding

- Established the repository root after read-only safety checks (empty target, not inside
  any existing repo). Toolchain: Python 3.13.9, Git 2.51.2.
- Added the guard tooling (`tools/verify_repo_root.py`, `tools/privacy_guard.py` and its
  pattern list) with unit tests, and wired pre-commit: repo-root guard, privacy guard,
  gitleaks, ruff, ruff-format, yamllint. First green pre-commit run and commit.
- Created `.venv` and installed hash-verified dependencies from a pinned lock (pySigma,
  PyYAML, requests, jsonschema, pytest, ruff, yamllint, pre-commit, pip-tools).
- Authored the platform layer (containers and VMs brought up later by the operator):
  - Wazuh 4.14.11 pinned by digest; `compose.yml` binds agent ports to the host-only
    interface, keeps the API and dashboard on loopback, leaves the indexer unpublished,
    removes 514/udp, sets memory limits and a healthcheck, and runs the archive-guard
    entrypoint. The indexer and dashboard sit behind compose profiles so the lab runs lean.
  - A fail-closed preflight (combined-memory model with a 1536 MB floor), the archive
    rotation matcher and prune selection, and the archive guard plus host campaign
    controller.
  - A resource profiler, a host network-exposure check, and endpoint provisioning: a
    Vagrant/Ansible Ubuntu guest (auditd `df_*` rules, a test user, Apache CGI) and a
    Windows `provision.ps1` (hash-checked Sysmon/agent artefacts, PowerShell and audit
    logging, a custom event channel, a local test user).

## 2026-12-06 - Compiler and the 22 detections

- Built the deterministic, fail-closed compiler: pySigma parses each rule, a narrow custom
  emitter renders Wazuh 4.14.11 XML for the supported subset, OR conditions fold into
  siblings (max 3), and correlation rules emit a silent selection rule plus a frequency
  sibling. Any unsupported construct, unmapped field, or unknown log source raises and
  writes nothing. Output is deterministic (sorted conditions, source hash in each rule) and
  `--check` compiles twice and compares.
- Authored the 22 core detections (13 Windows, 9 Linux) compiling to 28 Wazuh rules. The
  XML is locked by the golden fixture `tests/golden/detectforge_rules.xml`.
- Added the logtest gate logic; it reports pending and exits non-zero without a live manager
  (no fabricated passes).

## 2026-12-07 - Test harness, CI, and gate confirmation

- Added one fixture file per rule (synthetic, with positive and negative cases), the logtest
  session manager with strict session-close classification and leak tracking, the
  correlation scenarios for the burst rules, the replay runner and CLI, and the regression
  gate against a committed baseline. The hostile-input suite feeds metacharacters and
  markup through the compiler and sanitiser; a pathological control-character value exposed
  a real gap, so the compiler now fails closed on control characters.
- Authored the CI workflow (lint, secrets, privacy guard, compile twice with a golden diff,
  tests, replay). The replay job stays off until a live manager and remote exist.
- Confirmed the strict session-close behaviour against the live 4.14.11 manager and
  captured real archive rotation listings, widening the matcher and pruner for the real
  `.sum` sidecar and compressed-primary pairing. Measured platform resources (physical RAM
  ~15.7 GB, manager RSS ~0.6 GB, Ubuntu guest 1.5 GB) all clear the memory floor with margin.

## 2026-12-10 - Windows endpoint, live anchoring, and the campaigns

- Provisioned and enrolled df-win-ep (Windows Server 2025, agent id 004). Fixed three
  provisioning gaps and baked them into `provision.ps1`: subscribe the agent to the Sysmon
  and PowerShell operational channels, disable agent auto-enrollment after first enroll, and
  clean up a stale key from an exposure probe. Verified host-only isolation (static
  192.168.72.21, no default route) and saved the `isolated` snapshot.
- Re-anchored the Windows emitter after finding that native eventchannel logtest replay is
  not faithful: rules now anchor to confirmed built-in groups, a per-rule level override
  lets an anchored rule out-level the built-in it competes with, and a backslash transform
  avoids an analysisd crash on literal backslashes. The golden was regenerated and the rules
  deployed cleanly; W01, W03, W07, W09 verified firing live.
- Ran the two live campaigns against the isolated lab with archiving on (11 Windows runs,
  9 Linux). Headline: technique-execution 9/9 distinct identifiers, rule-path 17/18
  lab-exercisable rules (L04 the one documented collection gap). Precision review signed off:
  behavioural precision 1.0, zero false positives over all 17 alerts, review completeness
  100%. Full detail in `reports/campaigns/CAMPAIGN-SUMMARY.md`.

## 2026-12-10 - Benign baseline (false-positive validation)

- Ran two 4-hour benign-activity baselines, one per endpoint, archiving on, with
  deterministic SHA-256-pinned drivers. The archiving window was armed with a true-UTC,
  fail-closed marker and torn down each time with the marker retired and archiving off.
- Windows baseline (004): 240 cycles, 2,667 archived agent events, 0 DetectForge alerts.
  Linux baseline (001): 240 cycles, 3,558 archived agent events, 1 alert (110150), which
  fired on the sudo that launched the harness itself, a correct benign-admin detection, not
  a workload false positive.
- Baseline workload false-positive rate = 0 over 8 isolated benign hours and 6,225 archived
  agent events. A mid-run host power event interrupted the first Linux attempt; only the
  second complete run was scored, with the window filtered strictly to agent 001.

## 2026-12-10 - Ruleset freeze

- The ruleset was unchanged since the campaigns and was frozen for evaluation: compiled
  SHA-256 `0f5c35302c54012c43997e4ee035d03aef8ae822e58ccffb9243f39eb8a5c4b2`
  (`tests/golden/detectforge_rules.xml` equals `build/wazuh/detectforge_rules.xml`), tagged
  `rules-v1.0`.

## 2026-12-10 - Held-out evaluation

- Pre-registered the held-out campaign (scenarios, frozen hash, analysis version) and signed
  it off before capturing anything.
- Built the held-out harness and ran 256 scenarios on the two isolated endpoints (136
  Windows, 120 Linux): positives plus near-miss benign negatives, eight repetitions each.
  Raw captures were sealed outside the repository with a committed manifest (per-file
  SHA-256, per-run HMAC tokens, pre-registration commit). The separation check reported zero
  overlap with the training identifiers.
- Drafted the ground-truth labels blind from the execution manifest (no alert inspection),
  signed them off, and committed them before scoring.
- Implemented the scorer and ran the single official scoring against the frozen ruleset,
  reading rule matches from the archives (the complete match record, including low-level
  building-block rules that the level-filtered alerts drop). Result over the 14 rules with
  at least five observations on each side: precision 0.912, recall 0.830, F1 0.869
  (TP 93, FP 9, FN 19). Documented gaps were carried honestly rather than tuned away:
  W04 (blocked by Defender/ASR), W10 and L04 (collection gaps), W06 (run-key did not match
  live), and the W11 brute-force frequency sibling (low recall). Full result in
  `eval/results/run-v1.json`.

## 2026-12-10 - Documentation and final verification

- Rewrote the project documentation for a clean, direct read, removing internal workflow
  scaffolding. Captured live terminal evidence under `docs/screenshots/`.
- Final verification: full test suite, linters, and the privacy guard pass; a fresh-clone
  check confirms the frozen-ruleset verification and tests pass from a clean checkout; zero
  VMs running and the `rules-v1.0` hash unchanged.
