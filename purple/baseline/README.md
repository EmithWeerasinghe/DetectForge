# HT-12 — benign baseline (≥ 4 h per endpoint)

Measures the live ruleset's **false-positive / actionability** behaviour against a
deterministic, purely benign workload. Baseline-window alerts have **no associated run**,
so every one is **human-reviewed** (PLAN §16.4). Run **once per endpoint** — the lab is
single-VM (campaign preflight refuses two endpoints), so df-win-ep and df-lin-ep get
**separate** 4 h windows, never concurrent.

Artifacts in this directory:

| file | runs on | purpose |
|---|---|---|
| `Set-BaselineMarker.ps1` | Windows **host** | write the guard marker with a **≥ 4.5 h** expiry, turn archiving on, restart the manager |
| `df-baseline.sh` | df-lin-ep **in-guest** | deterministic benign Linux workload (default 4 h) |
| `Invoke-DFBaseline.ps1` | df-win-ep **in-guest** | deterministic benign Windows workload (default 4 h) |

The drivers embed **no marker** and replicate **none** of the W/L adversary scenarios, so a
clean ruleset should fire few or zero alerts during the window. Each driver prints its own
SHA-256 (the "activity script hash") and logs every action to `df-baseline-activity.log`.

---

## 0. Expiry window (the ≥ 4.5 h requirement)

`df-archive-guard` reads `expiry_epoch` from `/df-state/campaign.active` and trips archiving
**off** the moment it is reached (loop interval 60 s) or at the 2 GB archive soft stop.
For a 4 h run the marker must outlast the run **plus buffer**. `Set-BaselineMarker.ps1`
enforces a **4.5 h floor** (`16200 s`); use a larger `-WindowSeconds` for more head-room
(e.g. `18000` = 5 h). The benign workload is low-volume, so the 2 GB soft stop is not a
concern over 4 h.

---

## 1. Per-endpoint procedure

### A. Windows — df-win-ep (192.168.72.21)

```powershell
# --- on the Windows host, from the repo root ---
.\tasks.ps1 preflight-campaign-windows      # one VM only; must pass
.\tasks.ps1 stack-up                         # manager up + fresh guard heartbeat
# archiving ON with a 4.5 h (floor) expiry; restarts the manager:
powershell -ExecutionPolicy Bypass -File purple\baseline\Set-BaselineMarker.ps1 -Os win

# boot df-win-ep already network-isolated (VMnet1, no gateway) from the 'isolated' snapshot:
vmrun -T ws revertToSnapshot "$env:DF_LAB_DIR\vms\df-win-ep\df-win-ep.vmx" isolated
vmrun -T ws start            "$env:DF_LAB_DIR\vms\df-win-ep\df-win-ep.vmx" nogui
```

In-guest (df-win-ep), confirm isolation then run the driver for 4 h:

```powershell
# no default route, manager reachable, agent id 004 active
Get-NetRoute -DestinationPrefix "0.0.0.0/0"          # expect: nothing
powershell -ExecutionPolicy Bypass -File Invoke-DFBaseline.ps1 -DurationHours 4 -IntervalSeconds 60
```

### B. Linux — df-lin-ep (192.168.72.20)

```powershell
# --- on the Windows host, from the repo root ---
.\tasks.ps1 preflight-campaign-linux
.\tasks.ps1 stack-up
powershell -ExecutionPolicy Bypass -File purple\baseline\Set-BaselineMarker.ps1 -Os lin

# boot df-lin-ep from the 'provisioned' snapshot via vmrun (glob resolves the clone dir):
$lin = (Resolve-Path "$env:DF_LAB_DIR\vms\*\ubuntu-24.04-amd64.vmx").Path
vmrun -T ws revertToSnapshot $lin provisioned
vmrun -T ws start            $lin nogui
```

In-guest (df-lin-ep), **bring eth0 (NAT) down** so only `lo` + the host-only `eth1` remain
(this is how HT-10 was isolated), confirm, then run the driver for 4 h:

```bash
sudo ip link set eth0 down                    # drop the NAT NIC
ip route show default                         # expect: empty (no default route)
ip -br addr                                    # expect: lo + eth1 (192.168.72.20) only
ping -c1 -W2 192.168.72.1 >/dev/null && echo "manager reachable"   # host-only manager
chmod +x df-baseline.sh
DF_BASELINE_SECONDS=14400 ./df-baseline.sh    # 4 h; refuses to run if a default route exists
```

> The driver's own isolation check (`df-baseline.sh` / `Invoke-DFBaseline.ps1`) refuses to
> start while a default route exists, so it cannot generate baseline traffic on an
> un-isolated VM.

---

## 2. Stop + export (per endpoint, before the marker expires)

Export the archiving window from the manager, then tear the marker down. (The Phase-4
controller stop routine is the eventual home for this; until `evidence/export.py` lands,
the manual `cat` below is the working export — the same shape as the HT-11/HT-10 evidence.)

```powershell
# --- Windows host, from the repo root. <os> = win | lin ---
$dest = "$env:DF_LAB_DIR\evidence-raw\HT-12-<os>"
New-Item -ItemType Directory -Force $dest | Out-Null
$ca = @("compose","--env-file",".env","--env-file","infra\docker\images.env","-f","infra\docker\compose.yml")

docker @ca exec -T wazuh.manager cat /var/ossec/logs/archives/archives.json > "$dest\archives.json"
docker @ca exec -T wazuh.manager cat /var/ossec/logs/alerts/alerts.json     > "$dest\alerts.json"
# also keep the in-guest activity log (copy out of the VM) as df-baseline-activity.log

# teardown: marker off + archiving off (or: .\tasks.ps1 campaign-recover once wired)
docker @ca exec -T wazuh.manager rm -f /df-state/campaign.active
docker @ca exec -T wazuh.manager sh -c "sed -i 's|<logall_json>yes</logall_json>|<logall_json>no</logall_json>|g' /var/ossec/etc/ossec.conf"
docker @ca exec -T wazuh.manager /var/ossec/bin/wazuh-control restart | Out-Null

# halt the endpoint to return to the single-VM ceiling before the other endpoint's run
```

`archives.json` / `alerts.json` are gitignored (raw telemetry, PLAN §16.2) — they stay under
`%DF_LAB_DIR%\evidence-raw\` and are **never** committed.

---

## 3. Scoring (baseline false-positive / actionability precision)

1. **Event volume:** line count of `archives.json` = the baseline event volume (report it
   with the duration and the activity-script SHA-256 the driver printed — PLAN §16.4).
2. **Review every alert** in `alerts.json`. Each has **no associated run**, so add a row to
   `purple/alert-review.csv` with `run_id`/`df_id` blank and **both** fields set by human
   review: `behaviour` = `matches_definition` | `does_not_match`; `relevance` = `benign`
   (benign admin/user activity) or `does_not_match` → FP. A clean baseline yields **0 FP**.
3. **Metrics:** `metrics/coverage.py` `precision()` consumes the reviewed rows. Report the
   baseline window's FP count and the actionability precision separately from the HT-11/HT-10
   campaign figures; do **not** merge baseline and campaign alert sets.

A fully-reviewed baseline with 0 FP confirms the ruleset is not noisy on ordinary activity;
any FP is attributed to the firing rule and fed back as a tuning item.
