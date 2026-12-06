# DetectForge

A standalone, reproducible **detection-as-code** platform: Sigma rules → deterministic compile → Wazuh 4.14.11 → positive/negative replay CI → non-destructive purple-team validation → honest metrics (coverage, precision, MTTD) → regression reports.

> **Status:** Phase 0 (Bootstrap) in progress. This repository is being built in phases per [PLAN.md](PLAN.md).
> Every metric in this project is **PENDING MEASUREMENT** until the lab produces committed evidence. No metric is fabricated.

## What this is

1. **Source of truth:** Sigma YAML rules (`rules/sigma/`).
2. **Compiler:** deterministic, fail-closed (pySigma parse + a narrow custom Wazuh XML emitter).
3. **CI:** replays positive and negative fixtures — including stateful correlation scenarios — through the real `analysisd` via the logtest API.
4. **Lab validation:** rules deployed to a local single-node Wazuh; non-destructive simulations run on one isolated VMware endpoint at a time.
5. **Measurement:** execution, ingestion, decoding, rule evaluation and alerting measured independently, with provenance on every number.

## Scope

22 core detections (13 Windows + 9 Linux) plus 3 optional AWS rules (Phase 6). See [PLAN.md](PLAN.md) §14 for the full catalogue and §4 for scope boundaries.

## Repository layout

See [PLAN.md](PLAN.md) §24. Key directories:

| Path | Purpose |
|---|---|
| `rules/sigma/` | Canonical Sigma detections |
| `pipeline/detectforge/` | Validate → compile → emit → deploy → replay → report → evidence → preflight → campaign |
| `tests/` | Unit, golden, hostile-input, correlation, integration fixtures |
| `tools/` | Repo-root guard, privacy guard, shared pattern list |
| `infra/` | Docker (Wazuh), Vagrant/Ansible endpoints, host verification scripts |
| `purple/` | Run sheets, wrappers, evidence spec, alert review |
| `metrics/` · `reports/` · `evidence/` · `eval/` | Measurement, reports, sanitised evidence, held-out evaluation |
| `docs/` | Architecture, methodology, runbooks, ADRs |

## Getting started (offline tier)

Prerequisites: Python 3.13+, Git. Lab phases additionally need Docker Desktop (WSL2), VMware Workstation and Vagrant — see [HUMAN_TASKS.md](HUMAN_TASKS.md).

```powershell
# From the repo root:
python tools\verify_repo_root.py        # confirm safe repository root
python -m pytest tests\unit             # guard + tooling unit tests (once deps are installed)
```

Full fresh-clone and lab-bring-up steps are documented under `docs/` as each phase lands.

## Safety and privacy

- **No raw telemetry or identifying data in Git.** All raw captures live only in `DF_LAB_DIR` (outside the repo). A pre-commit and CI `privacy-guard` enforces this and rejects real Wazuh log filenames. See [PLAN.md](PLAN.md) §16.2, §17.1.
- **Non-destructive validation.** Simulations are harmless variants executed by the operator on isolated VMs; nothing attacks a third party.
- **Owner-only evaluation reproduction.** Lab metrics are reproducible by the key holder and integrity-verifiable by any dataset holder; independent reviewer reproduction is not claimed. See [PLAN.md](PLAN.md) §17.1.

## License

MIT — see [LICENSE](LICENSE).
