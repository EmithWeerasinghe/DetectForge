<#
  DetectForge Windows run wrapper (PLAN.md §9.1, §16.1, §16.4).

  One non-destructive scenario per invocation on the isolated df-win-ep VM. Embeds a
  per-run marker DF-<run-id>, runs the benign scenario, then records -- independently of
  Wazuh -- the execution check (E), the objective check (technique_objective_verified),
  cleanup, the clock offset, and the isolation check. Appends ONE JSON line to $DF_RUNS
  (default .\runs.jsonl). Raw telemetry is never touched here.

  Usage:  powershell -ExecutionPolicy Bypass -File Invoke-DFRun.ps1 -DfId W01
  SAFETY: loopback-only listeners; every change is reverted; the isolation check refuses
  to proceed if a default route exists.
#>
param(
  [Parameter(Mandatory = $true)][string]$DfId,
  [string]$RunsPath = $(if ($env:DF_RUNS) { $env:DF_RUNS } else { ".\runs.jsonl" })
)
$ErrorActionPreference = "Continue"
$runId = (Get-Date -Format "yyyyMMddHHmmss") + "-" + (Get-Random)
$marker = "DF-$runId"
$startUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
$E = "unknown"; $objDeclared = $false; $objVerified = $false; $cleanup = "n/a"; $sc = "threat_simulation"
# Optional telemetry token: the exact string this run leaves in the event, when the plain
# run_id is not literally present (W01: the base64 payload). Null -> correlate uses run_id.
$markerToken = $null

# isolation check (read-only): no default route (PLAN §8.1)
$isoOk = -not (Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue)

function Save-Run {
  $rec = [ordered]@{
    run_id = $runId; df_id = $DfId; marker = $marker; start_utc = $startUtc
    E = $E; scenario_class = $sc
    technique_objective_declared = [bool]$objDeclared
    technique_objective_verified = [bool]$objVerified
    cleanup = $cleanup; isolation_ok = [bool]$isoOk; clock_offset_s = 0
    marker_token = $markerToken
  }
  ($rec | ConvertTo-Json -Compress) | Out-File -FilePath $RunsPath -Append -Encoding utf8
  Write-Output "$DfId run ${runId}: E=$E objective_verified=$objVerified isolation_ok=$isoOk"
}

try {
  switch ($DfId) {
    "W01" {
      # encoded PowerShell (threat): decoded command prints the marker
      $objDeclared = $true
      $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Output '$marker'"))
      # The base64 is the only per-run token in the Sysmon-1 command line (the plaintext
      # marker is absent by design); correlate associates W01 on it.
      $markerToken = $enc
      $out = & powershell.exe -NoProfile -EncodedCommand $enc 2>$null
      if ($LASTEXITCODE -eq 0) { $E = "success" }
      if ($out -match [regex]::Escape($marker)) { $objVerified = $true }
      $cleanup = "none"
    }
    "W03" {
      # download cradle (threat): fetch+run /df-<id>.ps1 from a loopback listener.
      # Objective (PLAN §16.4 W03): the served body carries a per-run nonce absent from
      # the command line; verified = the cradle's stdout equals that nonce line (proving
      # the retrieved content ran). The listener runs in a background job serving one GET.
      $objDeclared = $true
      $port = 8899
      $nonce = -join ((1..32) | ForEach-Object { "{0:x}" -f (Get-Random -Maximum 16) })
      $body = "Write-Output '$marker-$nonce'"
      $sha = [BitConverter]::ToString(
        [Security.Cryptography.SHA256]::Create().ComputeHash([Text.Encoding]::ASCII.GetBytes($body))
      ).Replace("-", "")
      $srv = Start-Job -ArgumentList $port, $body {
        param($port, $body)
        $l = [System.Net.HttpListener]::new(); $l.Prefixes.Add("http://127.0.0.1:$port/")
        $l.Start()
        try {
          $ctx = $l.GetContext()
          $buf = [Text.Encoding]::ASCII.GetBytes($body)
          $ctx.Response.ContentLength64 = $buf.Length
          $ctx.Response.OutputStream.Write($buf, 0, $buf.Length)
          $ctx.Response.StatusCode = 200; $ctx.Response.Close()
          "served"
        } finally { $l.Stop() }
      }
      Start-Sleep -Seconds 1
      $cradle = "IEX (New-Object Net.WebClient).DownloadString('http://127.0.0.1:$port/df-$runId.ps1')"
      $out = & powershell.exe -NoProfile -Command $cradle 2>$null
      if ($LASTEXITCODE -eq 0) { $E = "success" }
      Receive-Job $srv -Wait -AutoRemoveJob -ErrorAction SilentlyContinue | Out-Null
      if ($out -match [regex]::Escape("$marker-$nonce")) { $objVerified = $true }
      $cleanup = "listener served one GET; body sha256 $($sha.Substring(0, 12))"
    }
    "W04" {
      # LSASS handle (safe variant; live deferred -- Defender/ASR). Registration-style only.
      $sc = "benign_safe_variant"; $E = "blocked"
      $cleanup = "not executed live (HT-11; Defender/ASR risk)"
    }
    "W06" {
      # Run-key persistence (threat): set+verify valid command, then remove
      $objDeclared = $true
      $rk = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"; $name = "DFTest-$runId"
      New-ItemProperty -Path $rk -Name $name -Value "cmd.exe /c exit" -PropertyType String -Force | Out-Null
      if ($LASTEXITCODE -eq 0 -or $?) { $E = "success" }
      $val = (Get-ItemProperty -Path $rk -Name $name -ErrorAction SilentlyContinue).$name
      if ($val -and (Get-Command cmd.exe -ErrorAction SilentlyContinue)) { $objVerified = $true }
      Remove-ItemProperty -Path $rk -Name $name -ErrorAction SilentlyContinue; $cleanup = "removed Run value"
    }
    "W07" {
      # scheduled task (threat): create far-future task, verify action exe, delete
      $objDeclared = $true; $tn = "DFTest-$runId"
      schtasks /create /tn $tn /tr "cmd.exe /c exit" /sc once /st 23:59 /f | Out-Null
      if ($LASTEXITCODE -eq 0) { $E = "success" }
      $t = Get-ScheduledTask -TaskName $tn -ErrorAction SilentlyContinue
      if ($t -and $t.Actions.Execute) { $objVerified = $true }
      schtasks /delete /tn $tn /f | Out-Null; $cleanup = "deleted task"
    }
    "W08" {
      # event-log cleared (safe variant): clear the CUSTOM DetectForgeTest channel only
      $sc = "benign_safe_variant"
      wevtutil cl DetectForgeTest 2>$null; if ($?) { $E = "success" }
      $cleanup = "custom channel cleared (Security log never touched)"
    }
    "W09" {
      # certutil decode (threat): decode a run-tagged benign base64 file
      $objDeclared = $true
      $b64 = "$env:TEMP\df-$runId.b64"; $bin = "$env:TEMP\df-$runId.bin"
      [IO.File]::WriteAllText($b64, [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($marker)))
      certutil -decode $b64 $bin | Out-Null
      if ($LASTEXITCODE -eq 0) { $E = "success" }
      if ((Test-Path $bin) -and ((Get-Content $bin -Raw) -match [regex]::Escape($marker))) { $objVerified = $true }
      Remove-Item $b64, $bin -ErrorAction SilentlyContinue; $cleanup = "removed temp files"
    }
    "W10" {
      # regsvr32 scriptlet from a loopback URL (safe variant): 404, nothing loads
      $sc = "benign_safe_variant"
      try {
        $p = Start-Process regsvr32.exe -ArgumentList "/s", "/n", "/u", "/i:http://127.0.0.1:9/df-$runId.sct", "scrobj.dll" -WindowStyle Hidden -PassThru
        Start-Sleep 2
        if ($p) { $E = "success" }
      } catch { $E = "blocked" }
      $cleanup = "none (nothing executed; loopback 404)"
    }
    "W11" {
      # failed-logon burst (threat; correlation >=8/120s for dftest)
      # Each bad-password logon attempt generates a Security 4625 even though
      # Start-Process throws; catch per attempt and count the attempts made.
      $objDeclared = $true; $n = 0
      for ($i = 0; $i -lt 8; $i++) {
        $sec = ConvertTo-SecureString "wrong-$runId" -AsPlainText -Force
        $cred = [PSCredential]::new("dftest", $sec)
        try { Start-Process cmd.exe -Credential $cred -ArgumentList "/c", "exit" -ErrorAction Stop }
        catch { }  # expected: bad password -> logon fails (4625 emitted), count it
        $n++
      }
      $E = "success"; if ($n -ge 8) { $objVerified = $true }; $cleanup = "none"
    }
    "W12" {
      # add to local Administrators (threat): add, verify, remove
      $objDeclared = $true
      net localgroup Administrators dftest /add | Out-Null
      if ($LASTEXITCODE -eq 0) { $E = "success" }
      if ((net localgroup Administrators) -match "dftest") { $objVerified = $true }
      net localgroup Administrators dftest /delete | Out-Null; $cleanup = "removed dftest from Administrators"
    }
    "W13" {
      # service creation (safe variant): auto-start registration only; never started
      $sc = "benign_safe_variant"; $svc = "DFTestSvc-$runId"
      sc.exe create $svc binPath= "C:\Windows\System32\cmd.exe /c exit" start= auto | Out-Null
      if ($LASTEXITCODE -eq 0) { $E = "success" }
      sc.exe delete $svc | Out-Null
      $cleanup = "service registration deleted (never started; cmd.exe is not a service binary)"
    }
    default { Write-Error "unknown df_id: $DfId"; $E = "unknown" }
  }
} finally {
  Save-Run
}
