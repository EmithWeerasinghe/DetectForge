# Held-out evaluation

A post-freeze detection-quality evaluation run once against the frozen ruleset. The driver
is [`metrics/eval.py`](../metrics/eval.py), with `verify`, `draft-labels`, and `lab`
subcommands.

## State

| Item | Value |
|---|---|
| Ruleset freeze tag | `rules-v1.0` (annotated) |
| Frozen ruleset SHA-256 | `0f5c35302c54012c43997e4ee035d03aef8ae822e58ccffb9243f39eb8a5c4b2` |
| Pre-registration | [`preregistration.yaml`](preregistration.yaml), signed off |
| Held-out campaign | run (256 scenarios, two endpoints, sealed) |
| Labels | drafted blind, signed off, committed |
| Scoring | complete, see [`results/run-v1.json`](results/run-v1.json) |

`python metrics/eval.py verify` confirms the compiled ruleset still matches the
pre-registered hash and fails closed on any drift.

## Protocol

The steps run in order and are not reordered:

1. **Freeze.** Tag `rules-v1.0` and record the ruleset hash.
2. **Pre-register.** Commit `preregistration.yaml` (scenarios, frozen hash, analysis
   version). Its commit hash is the pre-registration timestamp, and the operator signs it
   off before anything is captured.
3. **Capture and seal.** Run the scenarios on the isolated endpoints. Raw captures go only
   to `%DF_LAB_DIR%\eval-sealed\` (outside the repository). A manifest
   (`manifests/run-v1.json`: per-file SHA-256, per-run HMAC tokens, and the pre-registration
   commit hash) is generated and committed immediately. No outcome is inspected first.
4. **Label blind.** Draft labels from the execution manifest alone (no alert or telemetry
   inspection), review, and commit them before scoring.
5. **Score once.** `eval.py lab` verifies the sealed files against the manifest, checks
   that every sealed run matches a committed label, then scores against the frozen ruleset
   and writes sanitised results to `results/`.

Any rule change after scoring would invalidate the result; a new claim requires a new
pre-registered campaign.

## Separation

Held-out run identifiers use the `EV-*` scheme and never reuse a training run id. The
separation check compares the HMAC tokens of sealed events against the training fixtures
and chains and reports zero overlap, recorded in `results/run-v1-separation.json`.

## Reproduction

Reproduction of the lab metrics is owner-only by design:

- **Integrity** (`verify`): any holder of the dataset, no key needed.
- **Metric recomputation** (`lab`): needs the sealed dataset and `DF_EVAL_HMAC_KEY`, held
  only by the owner. Without the dataset it prints `SEALED DATASET NOT PRESENT`; with the
  dataset but no key it prints the owner-only message. Both exit non-zero and never
  fabricate a result.

## Directories

- `corpus/synthetic/`: author-aware synthetic events, reported separately and never
  described as held-out evidence.
- `manifests/`: sealed-capture manifests (SHA-256 plus HMAC tokens).
- `results/`: sanitised results and the separation report.

Raw evaluation telemetry is never committed; the privacy guard enforces this and fails
closed.
