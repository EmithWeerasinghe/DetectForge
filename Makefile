# DetectForge Makefile (Linux/CI entry point). On Windows use tasks.ps1 (same targets).
# Phase 0 targets are implemented. Later-phase targets are honest stubs that exit non-zero
# until their phase lands, so the task surface is discoverable without pretending to work.

PY ?= python

.DEFAULT_GOAL := help
.PHONY: help verify-root privacy-guard lint test compile compile-check precommit \
        hostile replay it-correlation it-correlation-linux it-correlation-windows baseline \
        preflight-stack preflight-vm-linux preflight-vm-windows \
        preflight-campaign-linux preflight-campaign-windows \
        stack-up stack-down vm-up-linux vm-up-windows \
        campaign-linux campaign-windows campaign-recover \
        archives-prune archives-offload \
        eval-synthetic eval-verify eval-lab eval-separation-check

# Compose invocation shared by stack-up / stack-down (both env files, pinned digests).
COMPOSE = docker compose --env-file .env --env-file infra/docker/images.env -f infra/docker/compose.yml

help:
	@echo "DetectForge targets:"
	@echo "  verify-root        Confirm the repository root is exactly Documents/DetectForge"
	@echo "  privacy-guard      Fail-closed scan for raw telemetry / Wazuh filenames / PII"
	@echo "  lint               ruff + yamllint"
	@echo "  test               Offline unit tests (tests/unit)"
	@echo "  compile            Compile Sigma rules -> build/wazuh/detectforge_rules.xml"
	@echo "  compile-check      Compile twice; fail unless byte-identical"
	@echo "  hostile            Hostile-telemetry robustness suite -> reports/hostile-input.json"
	@echo "  replay             Live logtest replay (PENDING without a manager; CI/HT-09)"
	@echo "  it-correlation     Tier-B correlation on the live manager (HT-10/HT-11)"
	@echo "  baseline           Re-baseline from a reviewed green replay (explicit)"
	@echo "  precommit          Run all pre-commit hooks over all files"
	@echo "  preflight-stack    Preflight the stack-up operation (memory/VM/env)"
	@echo "  preflight-vm-*     Preflight vm-up-linux / vm-up-windows"
	@echo "  preflight-campaign-*  Preflight campaign-linux / campaign-windows"
	@echo "  stack-up           Preflight, then start the Wazuh stack (manager)"
	@echo "  stack-down         Stop the Wazuh stack"
	@echo "  vm-up-*            Host-only (VMware); use tasks.ps1 on the Windows host"
	@echo "  (later phases)     campaign-*, archives-*, eval-* [not yet implemented]"

# --- Phase 0 (implemented) ---
verify-root:
	$(PY) tools/verify_repo_root.py

privacy-guard:
	$(PY) tools/privacy_guard.py --staged

lint:
	ruff check .
	yamllint .

test:
	$(PY) -m pytest tests/unit tests/hostile

# --- Phase 2: Sigma -> Wazuh compile ---
compile:
	$(PY) -m detectforge.compile

compile-check:
	$(PY) -m detectforge.compile --check

# Deploy the compiled ruleset to the live manager with rollback
# (analysisd -t -> backup -> copy -> restart -> health -> auto-rollback; PLAN §8).
deploy:
	$(PY) -m detectforge.deploy

# --- Phase 3: test harness ---
hostile:
	$(PY) -m detectforge.report.hostile

# Live single-event replay + correlation (tier A). PENDING without a manager;
# runs in CI (replay job) once HT-09 + G1/G2 enable it.
replay:
	$(PY) -m detectforge.replay

# Tier-B correlation on the live manager with the matching endpoint (P1/P2).
# Operator-driven (HT-10/HT-11); not an offline target.
# Tier-B correlation runs on the live manager with EXACTLY ONE matching endpoint
# (single-VM rule, PLAN §10.2 / tests/correlation/tiers.yaml). There is deliberately
# NO target that boots both VMs. Each per-OS target runs the campaign-<os> preflight,
# which requires exactly that endpoint running and refuses if the other one is up.
it-correlation:
	@echo "Pick one endpoint (single-VM rule, PLAN §10.2):" >&2
	@echo "  make it-correlation-linux    (L05, Ubuntu endpoint, HT-10)" >&2
	@echo "  make it-correlation-windows  (W11, Windows endpoint, HT-11)" >&2
	@echo "Running both OSes at once is forbidden." >&2
	@exit 2

it-correlation-linux:
	$(PY) -m detectforge.preflight campaign-linux
	@echo "L05 tier-B correlation runs on the live manager with the Linux endpoint (HT-10)." >&2
	@exit 3

it-correlation-windows:
	$(PY) -m detectforge.preflight campaign-windows
	@echo "W11 tier-B correlation runs on the live manager with the Windows endpoint (HT-11)." >&2
	@exit 3

# Capture the current replay results as the new regression baseline. Run only
# after a reviewed green replay; the change is committed explicitly (PLAN §13.5).
baseline:
	$(PY) -m detectforge.report.regression_cli reports/replay-results.json --write-baseline

precommit:
	pre-commit run --all-files

# --- Phase 1: per-operation preflight (mandatory, no bypass) ---
preflight-stack:
	$(PY) -m detectforge.preflight stack-up
preflight-vm-linux:
	$(PY) -m detectforge.preflight vm-up-linux
preflight-vm-windows:
	$(PY) -m detectforge.preflight vm-up-windows
preflight-campaign-linux:
	$(PY) -m detectforge.preflight campaign-linux
preflight-campaign-windows:
	$(PY) -m detectforge.preflight campaign-windows

# --- Phase 1 orchestration: preflight (fail-closed) THEN bring the component up ---
# stack-up runs the mandatory preflight first; Docker is only touched if it passes.
stack-up:
	$(PY) -m detectforge.preflight stack-up
	$(COMPOSE) up -d
	@echo "Stack started. Check: $(COMPOSE) ps"

stack-down:
	$(COMPOSE) down

# VMware endpoints are host operations (vmware_desktop / vmrun). On the Windows host,
# run `.\tasks.ps1 vm-up-linux` / `vm-up-windows`, which preflight then drive VMware.
vm-up-linux vm-up-windows:
	@echo "Target '$@' is a Windows-host operation. Run '.\\tasks.ps1 $@' on the lab host." >&2
	@exit 2

# --- Later phases (stubs: exit non-zero so nothing silently "passes") ---
campaign-linux campaign-windows campaign-recover archives-prune archives-offload eval-synthetic eval-verify eval-lab eval-separation-check:
	@echo "Target '$@' is not yet implemented (see PLAN.md §19 for its phase)." >&2
	@exit 2
