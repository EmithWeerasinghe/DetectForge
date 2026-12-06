# CI and the regression gate

The workflow is [`.github/workflows/ci.yml`](../.github/workflows/ci.yml). It is
authored now and runs once a GitHub remote exists (HT-09). Until then the same
checks run locally (`ci-local`) via `make` / `tasks.ps1`.

## Jobs

| Job | What it does | Runs when |
|---|---|---|
| `lint` | `ruff check` + `yamllint` | always |
| `secrets` | gitleaks over the full history | always |
| `privacy-guard` | `tools/privacy_guard.py --all` (no raw telemetry / Wazuh names / PII) | always |
| `compile` | compile **twice** and compare the hash (determinism); diff against the golden fixture | always |
| `test` | `pytest tests/unit tests/hostile`; write `reports/hostile-input.json` | always |
| `replay` | start the pinned 4.14.11 manager, replay every fixture through logtest, run correlation (tier A), then the regression gate | **only when `DF_ENABLE_REPLAY=true`** |

The `replay` job is gated behind the repo variable `DF_ENABLE_REPLAY`, flipped to
`true` only after gates **G1/G2** pass (ADR-0005). This is how CI avoids ever
claiming replay for a source whose decoding path has not been confirmed on the real
engine. Offline, `make replay` prints `REPLAY PENDING` and exits non-zero rather than
inventing a result.

## Regression gate (PLAN §13.5)

`python -m detectforge.report.regression_cli reports/replay-results.json` compares the
current per-scenario results against the committed baseline
[`reports/baseline/detection-results.json`](../reports/baseline/detection-results.json).
It **fails on any regression** (was pass, now fail) **or new failure**, and writes
`reports/regression-report.md` with a `tier` column (CI-validated tier A vs
locally-verified tier B). The baseline is empty (`PENDING MEASUREMENT`) until the first
green replay and changes only through an explicit `make baseline` commit, reviewed in
the diff.

## Broken-rule demo

Proves the regression gate actually catches a broken detection:

1. On branch `demo/broken-rule`, alter W01's regex (e.g. drop the `-enc` alternation)
   so `tests/fixtures/W01.yml`'s positive no longer fires.
2. Run the replay + regression gate. It must **fail at exactly `W01/positive/0`** as a
   regression, with real logtest output attached.
3. Revert the change and re-run; the gate returns to green.

Until HT-09 the end-to-end demo runs as `ci-local`. The regression **logic** itself is
proven offline now in `tests/unit/test_regression.py::DiffTests::test_broken_rule_demo`,
which drives a green→broken→reverted sequence through the diff.
