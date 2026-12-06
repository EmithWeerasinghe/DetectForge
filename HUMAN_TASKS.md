# DetectForge — HUMAN_TASKS

Tasks only the operator can perform (installs, downloads, VM creation, simulations, sign-offs, publishing). Each entry: priority, prerequisites, steps/commands, expected output, verification, and how to return evidence. See [PLAN.md](PLAN.md) §20–§21.

> **Phase 0 needs no human task.** The first operator tasks are HT-01..03 (Phase 1 platform bring-up).

| ID | Pri | Phase | Task |
|---|---|---|---|
| HT-01 | P0 | 1 | Start Docker Desktop; WSL2 backend; move the disk image to `D:\DockerDesktop` |
| HT-02 | P0 | 1 | Create `.wslconfig` (memory=5GB, swap=4GB, `kernelCommandLine=sysctl.vm.max_map_count=262144`); `wsl --shutdown` |
| HT-03 | P1 | 1 | Confirm the VMnet1 host-only subnet and host IP; put `HOSTONLY_IP` / `HOSTONLY_SUBNET` in `.env` |
| HT-04 | P1 | 1 | Approve the pinned `bento/ubuntu-24.04` box download → `vagrant up` (temporary NAT) → snapshot → disconnect NAT |
| HT-05 | P1 | 1 | Windows Server 2022 eval ISO → VM on D: (2 vCPU, 3.5 GB, 40 GB) → `provision.ps1` → snapshot `provisioned` → disconnect NAT |
| HT-06 | P1 | 1 | Create the scoped firewall rule (command supplied); run `verify-exposure.ps1`; return the report |
| HT-07 | P1 | 1 | Close heavy apps before lab sessions |
| HT-08 | P1 | 2 | Return preflight / health / verify-telemetry output and the G1/G2 event samples |
| HT-09 | P2 | 3 | Create the GitHub repo and authorise the push |
| HT-10 | P2 | 4 | Sign off the run sheet's `scenario_class`; run the Linux campaign; return run JSONL + evidence bundle; revert snapshot |
| HT-11 | P2 | 4 | Windows campaign; same as HT-10 |
| HT-12 | P2 | 4 | Benign baseline ≥ 4 h per endpoint |
| HT-13 | P2 | 4 | Review UNREVIEWED alerts (behaviour + relevance) |
| HT-14a | P2 | 5 | Sign off the evaluation pre-registration before the evaluation campaign |
| HT-15 | P2 | 5 | Run the post-freeze evaluation campaign: sealed captures, no inspection before the eval run |
| HT-14 | P2 | 5 | Sign off the held-out corpus labels |
| HT-17..19 | P4 | 6 | AWS account/budget; approve apply/destroy (optional) |
| HT-20..22 | P2 | 7 | Screenshots; fresh-clone test; final publish approval |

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
