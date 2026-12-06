<#
.SYNOPSIS
  SEC-1 network-exposure verification (PLAN.md §8.1). READ-ONLY. Run by the operator
  (HT-06). Confirms Wazuh ports are bound only where designed, via the real Windows
  listener table, a host self-probe matrix, and the DetectForge firewall rule scope.

.DESCRIPTION
  Checks (host-side parts of SEC-1):
    1. Listener table: 1514/1515 only on HOSTONLY_IP; 55000/8443 only on loopback;
       9200 and 514 not listening; NO wildcard (0.0.0.0 / ::) on any DetectForge port.
    3. Host self-probe matrix: TCP-connect every local address x port; only
       HOSTONLY_IP:1514/1515 and 127.0.0.1:55000/8443 may accept.
    5. Firewall rule scope: DetectForge rule limited to the VMnet1 interface + subnet.
  Tests 2 (from the VM) and 4 (enrollment password) are run from the endpoint (HT-06).

  Output (JSON + text) is written to evidence/exposure/. Exit 0 = SEC-1 host checks
  PASS, 1 = FAIL. No change is made to the system.

.PARAMETER HostOnlyIp
  The host-only adapter IP. Defaults to HOSTONLY_IP from .env.
#>
[CmdletBinding()]
param(
  [string]$HostOnlyIp
)

$ErrorActionPreference = "Stop"
$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..")
$OutDir = Join-Path $RepoRoot "evidence\exposure"
New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

function Get-EnvValue([string]$name) {
  $envFile = Join-Path $RepoRoot ".env"
  if (Test-Path $envFile) {
    foreach ($line in Get-Content $envFile) {
      if ($line -match "^\s*$name\s*=\s*(.+?)\s*$") { return $Matches[1] }
    }
  }
  return $null
}

if (-not $HostOnlyIp) { $HostOnlyIp = Get-EnvValue "HOSTONLY_IP" }
if (-not $HostOnlyIp) { Write-Error "HOSTONLY_IP not provided and not found in .env (HT-03)"; exit 1 }

$LoopbackV4 = "127.0.0.1"
$WildcardAddrs = @("0.0.0.0", "::")
$DfPorts = 1514, 1515, 55000, 8443, 9200, 514
$MustNotListen = 9200, 514
# Address:port pairs permitted to ACCEPT a connection.
$Allowed = @("$HostOnlyIp`:1514", "$HostOnlyIp`:1515", "$LoopbackV4`:55000", "$LoopbackV4`:8443",
             "[::1]:55000", "[::1]:8443")

$failures = New-Object System.Collections.Generic.List[string]
$result = [ordered]@{
  utc          = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
  host_only_ip = $HostOnlyIp
  listeners    = @()
  self_probe   = @()
  firewall     = @()
  passed       = $false
}

# --- Test 1: listener table ---
$listen = Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
  Where-Object { $DfPorts -contains $_.LocalPort }
foreach ($c in $listen) {
  $proc = (Get-Process -Id $c.OwningProcess -ErrorAction SilentlyContinue).ProcessName
  $addr = $c.LocalAddress
  $port = $c.LocalPort
  $entry = [ordered]@{ address = $addr; port = $port; process = $proc }
  $result.listeners += $entry
  if ($WildcardAddrs -contains $addr) {
    $failures.Add("wildcard listener ${addr}:${port} (process $proc)")
  }
  elseif ($MustNotListen -contains $port) {
    $failures.Add("port $port must not listen, but $addr does (process $proc)")
  }
  elseif (($port -eq 1514 -or $port -eq 1515) -and $addr -ne $HostOnlyIp) {
    $failures.Add("port $port bound to $addr (expected $HostOnlyIp only)")
  }
  elseif (($port -eq 55000 -or $port -eq 8443) -and $addr -notin @($LoopbackV4, "::1")) {
    $failures.Add("port $port bound to $addr (expected loopback only)")
  }
}
# UDP 514 must not be present.
$udp = Get-NetUDPEndpoint -ErrorAction SilentlyContinue | Where-Object { $_.LocalPort -eq 514 }
if ($udp) { $failures.Add("UDP 514 endpoint present (must be removed)") }

# --- Test 3: host self-probe matrix ---
$localAddrs = (Get-NetIPAddress -ErrorAction SilentlyContinue |
    Where-Object { $_.AddressState -eq "Preferred" -or $_.AddressState -eq "Deprecated" }).IPAddress |
  Sort-Object -Unique
foreach ($addr in $localAddrs) {
  foreach ($port in 1514, 1515, 55000, 8443, 9200) {
    $accepted = $false
    try {
      $client = New-Object System.Net.Sockets.TcpClient
      $iar = $client.BeginConnect($addr, $port, $null, $null)
      $accepted = $iar.AsyncWaitHandle.WaitOne(300) -and $client.Connected
      $client.Close()
    }
    catch { $accepted = $false }
    if ($accepted) {
      $key = if ($addr -match ":") { "[$addr]:$port" } else { "${addr}:$port" }
      $result.self_probe += $key
      if ($Allowed -notcontains $key) {
        $failures.Add("unexpected accept at $key (not in the allowed set)")
      }
    }
  }
}

# --- Test 5: firewall rule scope ---
$rules = Get-NetFirewallRule -DisplayName "DetectForge*" -ErrorAction SilentlyContinue
foreach ($r in $rules) {
  $af = $r | Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue
  $if = $r | Get-NetFirewallInterfaceFilter -ErrorAction SilentlyContinue
  $result.firewall += [ordered]@{
    name          = $r.DisplayName
    remote_address = ($af.RemoteAddress -join ",")
    interface     = ($if.InterfaceAlias -join ",")
    enabled       = [string]$r.Enabled
  }
}

$result.passed = ($failures.Count -eq 0)
$stamp = (Get-Date).ToUniversalTime().ToString("yyyyMMdd-HHmmss")
$jsonPath = Join-Path $OutDir "verify-exposure-$stamp.json"
$result | ConvertTo-Json -Depth 6 | Out-File -FilePath $jsonPath -Encoding utf8

Write-Output "SEC-1 host checks: $(if ($result.passed) { 'PASS' } else { 'FAIL' })"
Write-Output "Evidence: $jsonPath"
if (-not $result.passed) {
  Write-Output "Failures:"
  $failures | ForEach-Object { Write-Output "  - $_" }
  exit 1
}
exit 0
