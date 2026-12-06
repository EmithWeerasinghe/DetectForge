# DetectForge Makefile (Linux/CI entry point). On Windows use tasks.ps1 (same targets).
# Phase 0 targets are implemented. Later-phase targets are honest stubs that exit non-zero
# until their phase lands, so the task surface is discoverable without pretending to work.

PY ?= python

.DEFAULT_GOAL := help
.PHONY: help verify-root privacy-guard lint test compile compile-check precommit \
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
	$(PY) -m pytest tests/unit

# --- Phase 2: Sigma -> Wazuh compile ---
compile:
	$(PY) -m detectforge.compile

compile-check:
	$(PY) -m detectforge.compile --check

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
