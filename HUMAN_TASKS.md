# DetectForge — HUMAN_TASKS

Tasks only the operator can perform (installs, downloads, VM creation, simulations, sign-offs, publishing). Each entry: priority, prerequisites, steps/commands, expected output, verification, and how to return evidence. See [PLAN.md](PLAN.md) §20–§21.

> **Phase 0 needs no human task.** The first operator tasks are HT-01..03 (Phase 1 platform bring-up).

> **Phase 1 runs as three gated groups (PLAN §19):**
> **(a) prerequisites** HT-01..03 (Docker/WSL, host-only network) must complete before any infra/scripts can be exercised;
> **(b) mid-phase gate** HT-04..06 (VM provisioning + firewall + SEC-1 exposure check) run *after* the compose override, preflight, provisioning scripts and `verify-exposure.ps1` are authored — SEC-1 must pass here or the phase stops;
> **(c) phase close** HT-07..08 plus Gate **M1** (measured resources, live telemetry, archive-rotation listings) close Phase 1.

| ID | Pri | Phase | Task |
|---|---|---|---|
| HT-01 | P0 | 1 (prereq) | Start Docker Desktop; WSL2 backend; move the disk image to `D:\DockerDesktop` |
| HT-02 | P0 | 1 (prereq) | Create `.wslconfig` (memory=5GB, swap=4GB, `kernelCommandLine=sysctl.vm.max_map_count=262144`); `wsl --shutdown` |
| HT-03 | P1 | 1 (prereq) | Confirm the VMnet1 host-only subnet and host IP; put `HOSTONLY_IP` / `HOSTONLY_SUBNET` in `.env` |
| HT-04 | P1 | 1 (mid gate) | Approve the pinned `bento/ubuntu-24.04` box download → `vagrant up` (temporary NAT) → snapshot → disconnect NAT |
| HT-05 | P1 | 1 (mid gate) | Windows Server 2025 (build 26100) eval ISO → VM on D: (2 vCPU, 3.5 GB, 40 GB) → `provision.ps1` → snapshot `provisioned` → disconnect NAT |
| HT-06 | P1 | 1 (mid gate) | Create the scoped firewall rule (command supplied); run `verify-exposure.ps1`; **SEC-1 must pass or the phase stops**; return the report |
| HT-07 | P1 | 1 (close) | Close heavy apps before lab sessions |
| HT-08 | P1 | 1 (close) | Return preflight / health / verify-telemetry output, measured `profiles.yaml`, Gate M1 rotation listings and the G1/G2/G3 event samples |
| HT-09 | P2 | 3 | Create the GitHub repo and authorise the push |
| HT-10 | P2 | 4 | Sign off the run sheet's `scenario_class`; run the Linux campaign; return run JSONL + evidence bundle; revert snapshot |
| HT-11 | P2 | 4 | Windows campaign; same as HT-10 |
| HT-12 | P2 | 4 | Benign baseline ≥ 4 h per endpoint |
| HT-13 | P2 | 4 | Review UNREVIEWED alerts (behaviour + relevance) |
| HT-14 | P2 | 5 | Sign off the evaluation pre-registration before the evaluation campaign |
| HT-15 | P2 | 5 | Run the post-freeze evaluation campaign: sealed captures, no inspection before the eval run |
| HT-16 | P2 | 5 | Sign off the held-out corpus labels (drafted strictly from sealed **execution** manifests; zero telemetry/alert inspection) |
| HT-17..19 | P4 | 6 | AWS account/budget; approve apply/destroy (optional) |
| HT-20..22 | P2 | 7 | Screenshots; fresh-clone test (HT-21); final publish approval |

---

## HT-01 — Start Docker Desktop (WSL2), relocate disk to D:

- **Priority:** P0 · **Phase:** 1 · **Prerequisite:** Docker Desktop 28.5.1 installed (present per audit); WSL2 available.
- **Steps:**
  1. Launch Docker Desktop and complete first-run so the WSL2 engine initialises.
  2. Settings → Resources → Advanced → move the disk image location to `D:\DockerDesktop` (keeps the large virtual disk off C:).
  3. Settings → set the **virtual disk size** limit deliberately; record the value (this is the only hard archive limit — PLAN §16.5).
- **Expected output:** `docker version` shows a running engine; `docker info` reports the data-root under D:.
- **Verification / evidence to return:** paste `docker version` and the `docker info | findstr "Docker Root"` line into the LOGBOOK or an evidence file.

## HT-02 — WSL memory cap and map_count

- **Priority:** P0 · **Phase:** 1 · **Prerequisite:** HT-01.
- **Steps:** create `C:\Users\USER\.wslconfig` with:
  ```
  [wsl2]
  memory=5GB
  swap=4GB
  kernelCommandLine=sysctl.vm.max_map_count=262144
  ```
  then run `wsl --shutdown` and restart Docker Desktop.
- **Expected output:** inside the Docker WSL distro, `sysctl vm.max_map_count` returns `262144`.
- **Verification / evidence:** return the `sysctl vm.max_map_count` value.

## HT-03 — Confirm host-only network

- **Priority:** P1 · **Phase:** 1 · **Prerequisite:** VMware Workstation installed (present).
- **Steps:** open the VMware Virtual Network Editor; note the VMnet1 (host-only) subnet and the host adapter IPv4 address. Put `HOSTONLY_IP` and `HOSTONLY_SUBNET` in `.env`.
- **Expected output:** `.env` has both values; `Get-NetIPAddress -InterfaceAlias "VMware Network Adapter VMnet1"` shows the same IP.
- **Verification / evidence:** return the `Get-NetIPAddress` line (IP only; no other PII).

---

_Later HT entries (HT-04 onward) are expanded in place when their phase begins, so the operator always has exact commands at the point of use._
