<#
  DetectForge HT-12 baseline marker helper (host side, PLAN.md §16.5).

  Writes the df-archive-guard campaign marker (/df-state/campaign.active) with an
  expiry window that COVERS THE FULL 4 h BASELINE PLUS BUFFER (>= 4.5 h, enforced),
  turns archiving on (logall_json=yes) and restarts the manager -- i.e. the
  "campaign-start" step of PLAN §16.5, scoped for the benign baseline. The in-container
  df-archive-guard reads "expiry_epoch" from this marker and trips archiving off the
  moment it is reached (or at the 2 GB soft stop), so the window must outlast the run.

  This runs on the WINDOWS HOST (where `docker compose` reaches the manager). It uses
  the same compose + env-file invocation as pipeline/detectforge/campaign/docker_io.py.
  It does NOT boot any VM and does NOT run the baseline driver -- see README.md.

  Usage (from repo root):
    powershell -ExecutionPolicy Bypass -File purple\baseline\Set-BaselineMarker.ps1 -Os win
    powershell -ExecutionPolicy Bypass -File purple\baseline\Set-BaselineMarker.ps1 -Os lin -WindowSeconds 18000

  Teardown is the controller stop routine (make campaign-recover / the stop routine),
  which deletes the marker, forces logall_json=no and exports the window. As a manual
  fallback the README shows how to delete the marker and flip archiving off.
#>
param(
  [Parameter(Mandatory = $true)][ValidateSet("win", "lin")][string]$Os,
  [int]$WindowSeconds = 16200,                 # 4.5 h floor (4 h run + 30 min buffer)
  [string]$CampaignId
)
$ErrorActionPreference = "Stop"
$MIN_WINDOW = 16200                            # >= 4.5 h, per the HT-12 requirement

if ($WindowSeconds -lt $MIN_WINDOW) {
  Write-Error ("df-baseline: REFUSING -- WindowSeconds=$WindowSeconds is below the 4.5 h floor " +
    "($MIN_WINDOW s). The marker must outlast the 4 h run plus buffer.")
  exit 2
}

$repoRoot   = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path
$composeFile = Join-Path $repoRoot "infra\docker\compose.yml"
$envMain     = Join-Path $repoRoot ".env"
$envImages   = Join-Path $repoRoot "infra\docker\images.env"
foreach ($f in @($composeFile, $envImages)) {
  if (-not (Test-Path $f)) { Write-Error "missing required file: $f"; exit 2 }
}
$composeArgs = @("compose")
if (Test-Path $envMain)   { $composeArgs += @("--env-file", $envMain) }
$composeArgs += @("--env-file", $envImages, "-f", $composeFile)

if (-not $CampaignId) { $CampaignId = "HT-12-$Os-" + (Get-Date -Format "yyyyMMdd") }
# Use a true UTC epoch. NOTE: `Get-Date -UFormat %s` is broken on Windows PowerShell 5.1
# (it returns local-time-as-epoch, so in a non-UTC zone the marker expiry is skewed by the
# UTC offset). DateTimeOffset.UtcNow.ToUnixTimeSeconds() is correct and matches the manager
# container's `date -u +%s` clock, which is what df-archive-guard compares against.
$now    = [int][DateTimeOffset]::UtcNow.ToUnixTimeSeconds()
$expiry = $now + $WindowSeconds
$expiryUtc = [DateTimeOffset]::FromUnixTimeSeconds($expiry).UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ")

# Marker JSON. marker_valid() only requires expiry_epoch; campaign_id/os are recorded
# for the signal writer and the final report.
$marker = ('{{"campaign_id":"{0}","os":"{1}","scenario_class":"benign_baseline",' +
           '"start_epoch":{2},"expiry_epoch":{3}}}') -f $CampaignId, $Os, $now, $expiry

Write-Output "df-baseline: campaign_id=$CampaignId window_s=$WindowSeconds expiry_epoch=$expiry (UTC $expiryUtc)"
Write-Output "df-baseline: marker = $marker"

# 1. write the marker into the shared df-state volume (via the manager container)
$marker | & docker @composeArgs exec -T wazuh.manager sh -c "cat > /df-state/campaign.active"
# 2. turn archiving on (flip the shipped logall_json=no -> yes)
& docker @composeArgs exec -T wazuh.manager sh -c `
  "sed -i 's|<logall_json>no</logall_json>|<logall_json>yes</logall_json>|g' /var/ossec/etc/ossec.conf"
# 3. restart the manager so the change takes effect
& docker @composeArgs exec -T wazuh.manager /var/ossec/bin/wazuh-control restart | Out-Null

# 4. read the marker back and confirm it is valid/unexpired
$check = & docker @composeArgs exec -T wazuh.manager cat /df-state/campaign.active
Write-Output "df-baseline: marker on volume -> $check"
$on = & docker @composeArgs exec -T wazuh.manager sh -c `
  "grep -q '<logall_json>yes</logall_json>' /var/ossec/etc/ossec.conf && echo yes || echo no"
Write-Output "df-baseline: logall_json=$($on.Trim())  (archiving is now ON until expiry or 2 GB soft stop)"
Write-Output "df-baseline: NEXT -> boot the $Os endpoint from 'provisioned', then run the baseline driver in-guest."
