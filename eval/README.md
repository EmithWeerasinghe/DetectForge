# DetectForge — held-out evaluation (Phase 5)

Post-freeze detection-quality evaluation. Full protocol: **PLAN.md §17 / §17.1**.
Driver: [`metrics/eval.py`](../metrics/eval.py); make targets `eval-verify`,
`eval-lab`, `eval-synthetic`, `eval-separation-check`.

## State

| item | value |
|---|---|
| ruleset freeze tag | **`rules-v1.0`** (annotated) |
| frozen ruleset SHA-256 | `0f5c35302c54012c43997e4ee035d03aef8ae822e58ccffb9243f39eb8a5c4b2` |
| pre-registration | [`preregistration.yaml`](preregistration.yaml) — **awaiting HT-14 sign-off** |
| held-out campaign (HT-15) | **not run** |
| labels + rubric (HT-16) | not drafted |

`python metrics/eval.py verify` confirms the compiled ruleset still matches the
pre-registered hash (fail-closed).

## Protocol order (do not reorder)

1. **Freeze** — tag `rules-v1.0`, record the ruleset hash. *(done)*
2. **Pre-register** — commit `preregistration.yaml` (scenarios, frozen hash,
   analysis-script version). Its commit hash is the pre-registration timestamp;
   the operator signs it off (**HT-14**).
3. **Capture + seal** — run the HT-15 scenarios; raw captures go **only** to
   `%DF_LAB_DIR%\eval-sealed\HT-15\` (outside the repo). A manifest
   (`manifests/HT-15.json`: file SHA-256 + per-event HMAC tokens + this
   pre-registration's commit hash) is generated and committed immediately. No
   outcome is inspected before step 4.
4. **Single eval run** — `eval.py` verifies files against the manifest, then runs
   once against the frozen ruleset; writes sanitised results to
   `results/HT-15.json` (counts, HMAC token IDs only).
5. **Contamination** — any rule change after step 4 marks that rule's results
   `contaminated`; a new claim needs a new pre-registered campaign.

## Separation

- Held-out run IDs use the `EV-*` scheme and never reuse a Phase 4 run ID.
- `make eval-separation-check` compares HMAC tokens of sealed events against
  `tests/fixtures/` and the Phase 4 evidence manifests; it must report **zero
  overlaps**. CI checks the report exists, references the current manifest, and
  that every manifest was committed **after** its pre-registration.

## Reproduction (owner-only lab metrics, PLAN §17.1)

- Integrity (`eval-verify`): any holder of the dataset, **no key needed**.
- Lab metric recomputation (`eval-lab`): needs the sealed dataset **and**
  `DF_EVAL_HMAC_KEY` (owner only). Without the dataset it prints
  `SEALED DATASET NOT PRESENT`; with the dataset but no key it prints the
  owner-only message. Both exit non-zero — it never fabricates.

## Directories

- `corpus/synthetic/` — author-aware synthetic events (reported separately; **never**
  described as held-out evidence).
- `manifests/` — sealed-capture manifests (SHA-256 + HMAC tokens).
- `results/` — sanitised results and separation reports.

Raw evaluation telemetry is never committed (privacy-guard, fail-closed).
