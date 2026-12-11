# ADR-0001 - Process and ground rules

- **Status:** Accepted
- **Date:** 2026-12-06
- **Context:** DetectForge is built in phases from an approved plan ([the design notes](../../the design notes), revision 3.4a). The work spans a Git repository on C: and a lab (Docker + VMware) whose data must never enter Git. Two unrelated projects (`AegisTriage`, `Meridian Logistics`) live elsewhere under the same user and must not be touched.

## Decision

1. **Phased delivery.** Phases 0-7 as in the design notes Each phase has test-backed acceptance criteria; a phase is not "done" until its criteria pass with real output (or `ci-local` where no remote exists yet).

2. **Repository root is fixed.** The only Git root is `C:\Users\USER\Documents\DetectForge`. `tools/verify_repo_root.py` runs before `git init`, before the first commit, and in every pre-commit run. `git init` is **never** run in `Documents` or any parent. Nothing is ever written to the other projects.

3. **No raw data in Git.** Raw telemetry, sealed evaluation captures and Wazuh archives live only under `DF_LAB_DIR` (outside the repo). A fail-closed `privacy-guard` (pre-commit + CI) enforces this and rejects real Wazuh log filenames (`ossec-archive-*`, `ossec-alerts-*`). See the design notes

4. **Honesty of results.** No metric is fabricated. Unmeasured values are `PENDING MEASUREMENT`; insufficient samples are `INSUFFICIENT DATA`. Validation labels, ATT&CK mapping confidence, and technique-vs-rule-path coverage are reported exactly as earned.

5. **Non-destructive validation.** All simulations are harmless variants run by the operator on isolated, host-only VMs with no default route. The platform never launches an attack against any third party and never disables a security protection.

6. **Conventional Commits.** Commit messages follow the Conventional Commits style (`type(scope): subject`). History is kept linear and reviewable.

7. **Reproducibility over convenience.** Wazuh is pinned to 4.14.11 by image digest; Python dependencies are locked; the compiler is deterministic (byte-identical output across runs).

## Consequences

- Early overhead (guards, locks, pinning) is accepted in exchange for a repository that a reviewer can trust and reproduce.
- Some capabilities depend on operator hand-offs (HUMAN_TASKS); the build is structured so automated work can proceed up to each hand-off point.
- Decisions that change any of the above are recorded in later ADRs (index in the design notes).
