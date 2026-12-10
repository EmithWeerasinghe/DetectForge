<#
  DetectForge benign baseline driver — Windows (HT-12, PLAN.md §16.4).

  Generates a DETERMINISTIC, purely benign background workload on the isolated
  df-win-ep VM for a fixed duration (default 4 h). It is the baseline counterpart
  to the per-scenario wrapper (Invoke-DFRun.ps1): it embeds NO per-run marker and
  replicates NONE of the W adversary scenarios, so every alert that fires during
  the window is a candidate FALSE POSITIVE for human review (baseline alerts have
  no associated run — PLAN §16.4). Its purpose is false-positive / actionability
  scoring of the live ruleset against ordinary admin + user activity.

  SAFETY: read-mostly. The only writes are a temp file under $env:TEMP that is
  created, read and removed within the same cycle, and a benign REGISTRY READ (never
  a Run-key write). No encoded PowerShell, no schtasks/service create, no certutil
  decode, no Administrators-group change, no failed-logon burst, no event-log clear,
  no network egress (the isolation check refuses to run if a default route exists).

  Usage:   powershell -ExecutionPolicy Bypass -File Invoke-DFBaseline.ps1
           powershell -ExecutionPolicy Bypass -File Invoke-DFBaseline.ps1 -DurationHours 4 -IntervalSeconds 60
           powershell -ExecutionPolicy Bypass -File Invoke-DFBaseline.ps1 -DurationSeconds 14400 -IntervalSeconds 60
  Determinism: the action for cycle N is N mod 8 (a fixed rotation). The script
  prints its own SHA-256 at start, recorded as the "activity script hash" alongside
  the baseline duration and the archives.json event count (PLAN §16.4).
#>
param(
  [int]$DurationSeconds = 14400,                       # 4 h (used unless -DurationHours is given)
  [double]$DurationHours = 0,                          # if > 0, overrides -DurationSeconds
  [int]$IntervalSeconds = 60,
  [string]$LogPath = $(if ($env:DF_BASELINE_LOG) { $env:DF_BASELINE_LOG } else { ".\df-baseline-activity.log" })
)
$ErrorActionPreference = "Continue"
if ($DurationHours -gt 0) { $DurationSeconds = [int]($DurationHours * 3600) }
$startUtc   = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
$endTime    = (Get-Date).AddSeconds($DurationSeconds)
$selfSha    = (Get-FileHash -Algorithm SHA256 -Path $PSCommandPath).Hash

# isolation check (read-only): refuse if a default route exists (PLAN §8.1)
if (Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue) {
  Write-Error "df-baseline: REFUSING -- a default route exists (VM is not isolated)."
  exit 3
}

function Write-Act([int]$cycle, [string]$action) {
  $ts = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
  "$ts cycle=$cycle action=$action" | Out-File -FilePath $LogPath -Append -Encoding utf8
}

Write-Output "df-baseline (Windows): start_utc=$startUtc duration_s=$DurationSeconds interval_s=$IntervalSeconds"
Write-Output "df-baseline: activity_script_sha256=$selfSha"
Write-Output "df-baseline: log=$LogPath  (every alert in this window is human-reviewed -- PLAN 16.4)"
"# df-baseline start_utc=$startUtc duration_s=$DurationSeconds interval_s=$IntervalSeconds sha256=$selfSha" |
  Out-File -FilePath $LogPath -Append -Encoding utf8

$cycle = 0
while ((Get-Date) -lt $endTime) {
  switch ($cycle % 8) {
    0 { [void](whoami); [void](Get-Date); Write-Act $cycle "whoami+date" }
    1 { [void](Get-Process | Select-Object -First 10); Write-Act $cycle "process-list" }
    2 { [void](Get-ChildItem $env:USERPROFILE -ErrorAction SilentlyContinue); Write-Act $cycle "ls-userprofile" }
    3 { [void](Get-Content "$env:WINDIR\win.ini" -ErrorAction SilentlyContinue); Write-Act $cycle "read-win.ini" }
    4 { [void](Get-Service | Select-Object -First 5); Write-Act $cycle "service-status-read" }
    5 { $f = Join-Path $env:TEMP "df-baseline-work.tmp"; "routine" | Out-File -FilePath $f -Encoding ascii;
        [void](Get-Content $f -ErrorAction SilentlyContinue); Remove-Item $f -ErrorAction SilentlyContinue;
        Write-Act $cycle "tmpfile-rw" }
    6 { [void](Get-ChildItem Env: | Select-Object -First 5); Write-Act $cycle "env-read" }
    7 { [void](Get-ItemProperty "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -ErrorAction SilentlyContinue);
        Write-Act $cycle "registry-run-READ-only" }
  }
  $cycle++
  $remaining = [int]($endTime - (Get-Date)).TotalSeconds
  if ($remaining -le 0) { break }
  Start-Sleep -Seconds ([Math]::Min($IntervalSeconds, $remaining))
}

$endUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
Write-Output "df-baseline (Windows): done end_utc=$endUtc cycles=$cycle"
"# df-baseline end_utc=$endUtc cycles=$cycle" | Out-File -FilePath $LogPath -Append -Encoding utf8
