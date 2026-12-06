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

switch ($Task) {
  "help" {
    Write-Output "DetectForge tasks:"
    Write-Output "  verify-root     Confirm the repository root is exactly Documents\DetectForge"
    Write-Output "  privacy-guard   Fail-closed scan for raw telemetry / Wazuh filenames / PII"
    Write-Output "  lint            ruff + yamllint"
    Write-Output "  test            Offline unit tests (tests\unit)"
    Write-Output "  precommit       Run all pre-commit hooks over all files"
    Write-Output "  preflight-stack / preflight-vm-* / preflight-campaign-*   Per-operation preflight"
    Write-Output "  (later phases)  stack-up, vm-up-*, campaign-*, archives-*, eval-* [not yet implemented]"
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
  "test"     { Invoke-Step $Py @("-m", "pytest", "tests\unit") }
  "precommit" { Invoke-Step "pre-commit" @("run", "--all-files") }
  default {
    $later = @("preflight-stack","stack-up","vm-up-linux","vm-up-windows",
               "campaign-linux","campaign-windows","campaign-recover",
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
