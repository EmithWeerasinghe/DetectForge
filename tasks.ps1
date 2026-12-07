<#
.SYNOPSIS
  DetectForge task runner for Windows (PowerShell 5.1). Mirrors the Makefile.

.EXAMPLE
  .\tasks.ps1 verify-root
  .\tasks.ps1 privacy-guard
  .\tasks.ps1 test
#>
[CmdletBinding()]
param(
  [Parameter(Position = 0)]
  [string]$Task = "help",
  [Parameter(ValueFromRemainingArguments = $true)]
  [string[]]$Rest
)

$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RepoRoot

# Prefer a project venv python if present, else system python.
$Py = Join-Path $RepoRoot ".venv\Scripts\python.exe"
if (-not (Test-Path $Py)) { $Py = "python" }

function Invoke-Step([string]$Exe, [string[]]$Args) {
  & $Exe @Args
  if ($LASTEXITCODE -ne 0) { throw "Step failed ($Exe): exit $LASTEXITCODE" }
}

# Parse .env into a hashtable (KEY=VALUE lines; # comments and blanks ignored).
function Get-DotEnv {
  $map = @{}
  $envFile = Join-Path $RepoRoot ".env"
  if (Test-Path $envFile) {
    foreach ($line in Get-Content $envFile) {
      if ($line -match "^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*$") {
        $map[$Matches[1]] = $Matches[2].Trim('"')
      }
    }
  }
  return $map
}

# docker compose with both env files, scoped to the DetectForge compose.
function Invoke-Compose([string[]]$ComposeArgs) {
  $compose = Join-Path $RepoRoot "infra\docker\compose.yml"
  $imagesEnv = Join-Path $RepoRoot "infra\docker\images.env"
  $dotEnv = Join-Path $RepoRoot ".env"
  if (-not (Test-Path $imagesEnv)) {
    throw "infra\docker\images.env not found. Run lock_images.py first (HT-01) to pin digests."
  }
  if (-not (Test-Path $dotEnv)) {
    throw ".env not found. Create it from .env.example and set HOSTONLY_IP (HT-03)."
  }
  $base = @("compose", "--env-file", $dotEnv, "--env-file", $imagesEnv, "-f", $compose)
  Invoke-Step "docker" ($base + $ComposeArgs)
}

switch ($Task) {
  "help" {
    Write-Output "DetectForge tasks:"
    Write-Output "  verify-root     Confirm the repository root is exactly Documents\DetectForge"
    Write-Output "  privacy-guard   Fail-closed scan for raw telemetry / Wazuh filenames / PII"
    Write-Output "  lint            ruff + yamllint"
    Write-Output "  test            Offline unit tests (tests\unit)"
    Write-Output "  compile         Compile Sigma rules -> build\wazuh\detectforge_rules.xml"
    Write-Output "  compile-check   Compile twice; fail unless byte-identical"
    Write-Output "  deploy          Deploy the compiled ruleset to the live manager (rollback on failure)"
    Write-Output "  hostile         Hostile-telemetry robustness suite -> reports\hostile-input.json"
    Write-Output "  replay          Live logtest replay (PENDING without a manager; CI/HT-09)"
    Write-Output "  precommit       Run all pre-commit hooks over all files"
    Write-Output "  preflight-stack / preflight-vm-* / preflight-campaign-*   Per-operation preflight"
    Write-Output "  stack-up [indexer] [dashboard]   Preflight, then start the Wazuh stack (manager; profiles optional)"
    Write-Output "  stack-down      Stop the Wazuh stack (containers kept)"
    Write-Output "  vm-up-linux     Preflight, then vagrant up the Ubuntu endpoint (vmware_desktop)"
    Write-Output "  vm-up-windows   Preflight, then start the Windows endpoint VM (vmrun, headless)"
    Write-Output "  (later phases)  campaign-*, archives-*, eval-* [not yet implemented]"
  }
  "preflight-stack"            { Invoke-Step $Py @("-m", "detectforge.preflight", "stack-up") }
  "preflight-vm-linux"         { Invoke-Step $Py @("-m", "detectforge.preflight", "vm-up-linux") }
  "preflight-vm-windows"       { Invoke-Step $Py @("-m", "detectforge.preflight", "vm-up-windows") }
  "preflight-campaign-linux"   { Invoke-Step $Py @("-m", "detectforge.preflight", "campaign-linux") }
  "preflight-campaign-windows" { Invoke-Step $Py @("-m", "detectforge.preflight", "campaign-windows") }
  "verify-root"   { Invoke-Step $Py @("tools\verify_repo_root.py") }
  "privacy-guard" { Invoke-Step $Py @("tools\privacy_guard.py", "--staged") }
  "lint" {
    Invoke-Step "ruff" @("check", ".")
    Invoke-Step "yamllint" @(".")
  }
  "test"     { Invoke-Step $Py @("-m", "pytest", "tests\unit", "tests\hostile") }
  "compile"       { Invoke-Step $Py @("-m", "detectforge.compile") }
  "compile-check" { Invoke-Step $Py @("-m", "detectforge.compile", "--check") }
  "deploy" {
    # Deploy the compiled ruleset to the live manager with rollback (PLAN §8).
    & $Py -m detectforge.deploy @Rest
    exit $LASTEXITCODE
  }
  "hostile"       { Invoke-Step $Py @("-m", "detectforge.report.hostile") }
  "replay" {
    # Passes through the exit code; 3 = PENDING (no live manager), not a crash.
    & $Py -m detectforge.replay @Rest
    exit $LASTEXITCODE
  }
  "precommit" { Invoke-Step "pre-commit" @("run", "--all-files") }
  "baseline" {
    # Re-baseline from a reviewed green replay (explicit; PLAN §13.5).
    Invoke-Step $Py @("-m", "detectforge.report.regression_cli", "reports\replay-results.json", "--write-baseline")
  }
  # Tier-B correlation: single-VM rule (PLAN §10.2). Exactly one endpoint, never both.
  "it-correlation" {
    Write-Error ("Pick one endpoint (single-VM rule, PLAN 10.2): " +
      "'.\tasks.ps1 it-correlation-linux' (L05) or '.\tasks.ps1 it-correlation-windows' (W11). " +
      "Running both OSes at once is forbidden.")
    exit 2
  }
  "it-correlation-linux" {
    # campaign-linux preflight requires exactly the Linux endpoint running and refuses
    # if the Windows endpoint is up -> enforces the single-VM rule.
    Invoke-Step $Py @("-m", "detectforge.preflight", "campaign-linux")
    Write-Warning "L05 tier-B correlation runs on the live manager with the Linux endpoint (HT-10)."
    exit 3
  }
  "it-correlation-windows" {
    Invoke-Step $Py @("-m", "detectforge.preflight", "campaign-windows")
    Write-Warning "W11 tier-B correlation runs on the live manager with the Windows endpoint (HT-11)."
    exit 3
  }

  # --- Phase 1 orchestration: preflight (fail-closed) THEN bring the component up ---
  "stack-up" {
    # 1. Mandatory preflight. If it refuses, we never touch Docker.
    Invoke-Step $Py @("-m", "detectforge.preflight", "stack-up")
    # 2. Write the enrollment password file (gitignored) from the env, if supplied.
    $envMap = Get-DotEnv
    if ($envMap.ContainsKey("WAZUH_AUTHD_PASS") -and $envMap["WAZUH_AUTHD_PASS"]) {
      $cfgDir = Join-Path $RepoRoot "infra\docker\config"
      New-Item -ItemType Directory -Force -Path $cfgDir | Out-Null
      $passFile = Join-Path $cfgDir "authd.pass"
      # No trailing newline: authd reads the file verbatim.
      [System.IO.File]::WriteAllText($passFile, $envMap["WAZUH_AUTHD_PASS"])
      Write-Output "Wrote infra\docker\config\authd.pass (gitignored)."
    }
    else {
      Write-Warning "WAZUH_AUTHD_PASS not set in .env; agent enrollment will be rejected (HT-03)."
    }
    # 3. Optional profiles (indexer/dashboard) from the remaining args.
    $profileArgs = @()
    foreach ($p in $Rest) {
      if ($p -in @("indexer", "dashboard")) { $profileArgs += @("--profile", $p) }
    }
    Invoke-Compose ($profileArgs + @("up", "-d"))
    Write-Output "Stack started. Check health with: docker compose ... ps"
  }
  "stack-down" {
    Invoke-Compose @("down")
  }
  "vm-up-linux" {
    Invoke-Step $Py @("-m", "detectforge.preflight", "vm-up-linux")
    # Vagrantfile reads HOSTONLY_IP / DF_LIN_EP_IP / WAZUH_AUTHD_PASS from the environment.
    # Export them from .env so the agent enrolls to the right manager with the password.
    $envMap = Get-DotEnv
    foreach ($k in @("HOSTONLY_IP", "DF_LIN_EP_IP", "WAZUH_AUTHD_PASS")) {
      if ($envMap.ContainsKey($k) -and $envMap[$k]) { Set-Item -Path "Env:$k" -Value $envMap[$k] }
    }
    if (-not $env:HOSTONLY_IP) { throw "HOSTONLY_IP missing in .env (HT-03); agent cannot reach the manager." }
    if (-not $env:WAZUH_AUTHD_PASS) { Write-Warning "WAZUH_AUTHD_PASS missing; agent will NOT enrol (manager requires a password)." }
    $vagrantDir = Join-Path $RepoRoot "infra\vagrant"
    Push-Location $vagrantDir
    try {
      Invoke-Step "vagrant" @("up", "--provider", "vmware_desktop")
    }
    finally { Pop-Location }
    Write-Output "Linux endpoint up. After provisioning, snapshot 'provisioned' and disconnect NAT (HT-04)."
  }
  "vm-up-windows" {
    Invoke-Step $Py @("-m", "detectforge.preflight", "vm-up-windows")
    $envMap = Get-DotEnv
    $labDir = $envMap["DF_LAB_DIR"]
    if (-not $labDir) { throw "DF_LAB_DIR not set in .env; cannot locate the Windows VM (HT-03)." }
    $vmx = Join-Path $labDir "vms\df-win-ep\df-win-ep.vmx"
    if (-not (Test-Path $vmx)) {
      Write-Error "Windows VM not found at $vmx. Create it manually per HT-05 (eval ISO, provision.ps1), then re-run."
      exit 2
    }
    Invoke-Step "vmrun" @("start", $vmx, "nogui")
    Write-Output "Windows endpoint started (headless): $vmx"
  }

  default {
    $later = @("campaign-linux","campaign-windows","campaign-recover",
               "archives-prune","archives-offload",
               "eval-synthetic","eval-verify","eval-lab","eval-separation-check")
    if ($later -contains $Task) {
      Write-Error "Task '$Task' is not yet implemented (see PLAN.md §19 for its phase)."
      exit 2
    }
    Write-Error "Unknown task '$Task'. Run '.\tasks.ps1 help'."
    exit 2
  }
}
