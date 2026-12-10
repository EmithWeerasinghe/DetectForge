<#
.SYNOPSIS
  DetectForge Windows Server endpoint provisioning (PLAN.md §8, §11, §14.1).
  Target: Windows Server 2025 eval, build 26100 (ADR-0008; originally pinned to 2022).
  Version-independent: Sysmon, PS 4104 ScriptBlock logging and the audit policy behave
  the same on 2025 as on 2022 for the W-rules.
  Run INSIDE the Windows VM by the operator (HT-05), from an elevated PowerShell,
  after the required installers have been copied in and hash-checked.

.DESCRIPTION
  Non-destructive endpoint setup only. It does NOT perform any attack behaviour;
  simulations are run later through the campaign wrappers. Steps:
    1. Verify + install the pinned Sysmon with the pinned sysmon-modular config.
    2. Enable PowerShell Script Block logging (4104) and process-creation auditing.
    3. Enable the Security auditing subcategories the rules need.
    4. Create a custom Windows event channel `DetectForgeTest` (W08 safe variant).
    5. Create the unprivileged `dftest` local user.
    6. Verify + install the pinned Wazuh agent MSI and point it at the host-only
       manager, enrolling with the enrollment password.

  Every downloaded artefact is verified against an expected SHA-256 passed in by
  the operator. The script refuses to proceed on a hash mismatch (fail-closed).

.PARAMETER ManagerIp
  The host-only manager address (HOSTONLY_IP from .env / HT-03). Required.

.PARAMETER AuthdPass
  The agent enrollment password (authd.pass). Required to enroll.

.PARAMETER SourceDir
  Directory holding the copied-in installers and config. Defaults to the folder
  this script lives in.

.PARAMETER SysmonSha256 / SysmonConfigSha256 / WazuhMsiSha256
  Expected SHA-256 of Sysmon64.exe, the sysmon-modular config, and the Wazuh
  agent MSI. The script will not run an artefact whose hash does not match.

.PARAMETER WazuhVersion
  Expected Wazuh agent version (default 4.14.11). Recorded in the summary.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)][string]$ManagerIp,
  [Parameter(Mandatory = $true)][string]$AuthdPass,
  [string]$SourceDir = $PSScriptRoot,
  [Parameter(Mandatory = $true)][string]$SysmonSha256,
  [Parameter(Mandatory = $true)][string]$SysmonConfigSha256,
  [Parameter(Mandatory = $true)][string]$WazuhMsiSha256,
  [string]$WazuhVersion = "4.14.11"
)

$ErrorActionPreference = "Stop"

function Assert-Hash {
  param([string]$Path, [string]$Expected, [string]$What)
  if (-not (Test-Path $Path)) {
    throw "$What not found at $Path. Copy it in before running (HT-05)."
  }
  $actual = (Get-FileHash -Algorithm SHA256 -Path $Path).Hash.ToLower()
  $want = $Expected.ToLower()
  if ($actual -ne $want) {
    throw "$What SHA-256 mismatch. expected=$want actual=$actual. Refusing to proceed."
  }
  Write-Output "  [ok] $What hash verified ($actual)"
}

# Fail fast if not elevated: every step below needs admin.
$principal = New-Object Security.Principal.WindowsPrincipal(
  [Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "This script must run elevated (Administrator)."
}

$Sysmon = Join-Path $SourceDir "Sysmon64.exe"
$SysmonConfig = Join-Path $SourceDir "sysmon-config.xml"
$WazuhMsi = Join-Path $SourceDir "wazuh-agent.msi"

Write-Output "== DetectForge Windows endpoint provisioning =="
Write-Output "Verifying copied-in artefacts against expected hashes..."
Assert-Hash -Path $Sysmon -Expected $SysmonSha256 -What "Sysmon64.exe"
Assert-Hash -Path $SysmonConfig -Expected $SysmonConfigSha256 -What "sysmon-modular config"
Assert-Hash -Path $WazuhMsi -Expected $WazuhMsiSha256 -What "Wazuh agent MSI"

# --- 1. Sysmon with the pinned config ---
# Sysmon writes its progress banner to stderr; under $ErrorActionPreference="Stop"
# that stderr becomes a terminating NativeCommandError even on a successful install.
# Localise EAP to Continue around the native calls and key off the exit code instead.
Write-Output "Installing Sysmon with the pinned config..."
$prevEAP = $ErrorActionPreference
$ErrorActionPreference = "Continue"
& $Sysmon -accepteula -i $SysmonConfig 2>&1 | ForEach-Object { Write-Output "  $_" }
$sysmonExit = $LASTEXITCODE
if ($sysmonExit -ne 0 -and $sysmonExit -ne 1242) {
  # 1242 = already installed; -i on an installed Sysmon returns non-zero. Update config instead.
  Write-Output "  Sysmon -i returned $sysmonExit; updating config instead..."
  & $Sysmon -c $SysmonConfig 2>&1 | ForEach-Object { Write-Output "  $_" }
  $sysmonExit = $LASTEXITCODE
}
$ErrorActionPreference = $prevEAP
if ($sysmonExit -ne 0 -and $sysmonExit -ne 1242) {
  throw "Sysmon install/config failed (exit $sysmonExit)."
}

# --- 2. PowerShell Script Block logging (4104) + process creation auditing ---
Write-Output "Enabling PowerShell Script Block logging (4104)..."
$sbl = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
New-Item -Path $sbl -Force | Out-Null
New-ItemProperty -Path $sbl -Name "EnableScriptBlockLogging" -Value 1 -PropertyType DWord -Force | Out-Null

Write-Output "Enabling command-line capture in 4688 process-creation events..."
$auditReg = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
New-Item -Path $auditReg -Force | Out-Null
New-ItemProperty -Path $auditReg -Name "ProcessCreationIncludeCmdLine_Enabled" `
  -Value 1 -PropertyType DWord -Force | Out-Null

# --- 3. Security auditing subcategories (4625, 4732, 4769, 1102, 4688) ---
Write-Output "Enabling Security audit subcategories..."
$subs = @(
  "Logon",                       # 4625 failed logon (W11)
  "Security Group Management",   # 4732 member added to a group (W12)
  "Kerberos Service Ticket Operations", # 4769 (W05, replay-only but enabled for completeness)
  "Audit Policy Change",         # 1102-adjacent policy changes
  "Process Creation"             # 4688
)
$prevEAP2 = $ErrorActionPreference
$ErrorActionPreference = "Continue"
foreach ($s in $subs) {
  & auditpol.exe /set /subcategory:"$s" /success:enable /failure:enable 2>&1 | Out-Null
}
$ErrorActionPreference = $prevEAP2

# --- 4. Custom event channel for the W08 safe variant (clear channel 104, not Security) ---
Write-Output "Creating the DetectForgeTest custom event log/source..."
if (-not [System.Diagnostics.EventLog]::SourceExists("DetectForgeTest")) {
  New-EventLog -LogName "DetectForgeTest" -Source "DetectForgeTest"
}
Write-EventLog -LogName "DetectForgeTest" -Source "DetectForgeTest" `
  -EventId 1 -EntryType Information -Message "DetectForgeTest channel initialised (provision)."

# --- 5. Unprivileged dftest local user (not added to Administrators here) ---
Write-Output "Creating the dftest local user..."
if (-not (Get-LocalUser -Name "dftest" -ErrorAction SilentlyContinue)) {
  # A random password is set so the account is usable for scripted local logons;
  # the operator rotates/records it out-of-band. It is never written to Git.
  Add-Type -AssemblyName System.Web
  $pw = [System.Web.Security.Membership]::GeneratePassword(20, 4)
  $sec = ConvertTo-SecureString $pw -AsPlainText -Force
  New-LocalUser -Name "dftest" -Password $sec -FullName "DetectForge Test" `
    -Description "DetectForge non-destructive lab test account" `
    -PasswordNeverExpires | Out-Null
  Write-Output "  dftest created. Its password was generated locally; record it out-of-band (HT-05)."
}
else {
  Write-Output "  dftest already exists; leaving it unchanged."
}

# --- 6. Wazuh agent MSI, pinned, enrolled to the host-only manager ---
Write-Output "Installing the Wazuh agent (pinned $WazuhVersion), enrolling to $ManagerIp..."
$msiArgs = @(
  "/i", "`"$WazuhMsi`"", "/q",
  "WAZUH_MANAGER=$ManagerIp",
  "WAZUH_REGISTRATION_SERVER=$ManagerIp",
  "WAZUH_AGENT_NAME=df-win-ep",
  "WAZUH_REGISTRATION_PASSWORD=$AuthdPass"
)
$p = Start-Process -FilePath "msiexec.exe" -ArgumentList $msiArgs -Wait -PassThru
if ($p.ExitCode -ne 0) {
  throw "Wazuh agent MSI install failed (msiexec exit $($p.ExitCode))."
}

# --- 6b. Subscribe the agent to the Sysmon and PowerShell Operational channels ---
# The MSI's default ossec.conf reads only Application/Security/System. The DetectForge
# Sysmon rules (W01, W02, W04, W06, W07, W09, W10, W13-sysmon) need the Sysmon channel,
# and the PS 4104 rule (W03) needs the PowerShell channel (G1 finding, 2026-12-10).
# Insert both idempotently before the final </ossec_config>.
Write-Output "Subscribing the agent to the Sysmon and PowerShell eventchannels..."
$agentConf = "C:\Program Files (x86)\ossec-agent\ossec.conf"
$conf = Get-Content $agentConf -Raw
$channels = @("Microsoft-Windows-Sysmon/Operational", "Microsoft-Windows-PowerShell/Operational")
$block = ""
foreach ($ch in $channels) {
  if ($conf -notmatch [regex]::Escape("<location>$ch</location>")) {
    $block += "  <localfile>`r`n    <location>$ch</location>`r`n    <log_format>eventchannel</log_format>`r`n  </localfile>`r`n"
    Write-Output "  + $ch"
  }
}
if ($block -ne "") {
  # Insert before the FIRST </ossec_config> (robust string insert, no end-anchored regex).
  $idx = $conf.IndexOf("</ossec_config>")
  if ($idx -lt 0) { throw "agent ossec.conf has no </ossec_config>; cannot add channels." }
  $conf = $conf.Substring(0, $idx) + $block + $conf.Substring($idx)
}
else { Write-Output "  Sysmon/PowerShell subscriptions already present" }

# Enroll ONCE: the MSI already enrolled during install, so disable auto-enrollment so
# every later service restart reconnects with the existing key instead of re-enrolling
# (the manager has no <force>, so a re-enroll is rejected as a duplicate name and would
# otherwise knock the agent offline). G1 finding, 2026-12-10.
$conf = $conf -replace '(?s)(<enrollment>\s*<enabled>)yes(</enabled>)', '${1}no${2}'
Set-Content -Path $agentConf -Value $conf -Encoding utf8
Write-Output "  auto-enrollment disabled (enroll-once); restarts reconnect with the stored key"

Write-Output "Starting the Wazuh agent service..."
Set-Service -Name "WazuhSvc" -StartupType Automatic -ErrorAction SilentlyContinue
# Restart so the new channel subscriptions take effect even if the service was running.
Restart-Service -Name "WazuhSvc" -ErrorAction SilentlyContinue

Write-Output ""
Write-Output "== Provisioning complete =="
Write-Output "  Sysmon: installed with pinned config"
Write-Output "  PowerShell 4104 + 4688 cmdline: enabled"
Write-Output "  Audit subcategories: enabled"
Write-Output "  DetectForgeTest channel: created"
Write-Output "  Agent eventchannels: Application/Security/System + Sysmon + PowerShell"
Write-Output "  dftest user: present"
Write-Output "  Wazuh agent ${WazuhVersion}: installed, enrolled to $ManagerIp as df-win-ep"
Write-Output ""
Write-Output "Next (HT-05): snapshot 'provisioned', then disconnect the NAT NIC so the"
Write-Output "VM runs host-only with no default route during campaigns."
