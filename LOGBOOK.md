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

