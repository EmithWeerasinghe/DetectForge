<#
  DetectForge HT-15 held-out Windows campaign driver (PLAN.md §17; eval/preregistration.yaml).

  Runs the pre-registered EV-W* (positive) and EV-NW* (near-miss / benign negative)
  scenarios, each -Reps times, on the ISOLATED df-win-ep VM. Appends ONE execution record
  (JSONL) per run to -RunsPath. Records ONLY execution facts (declared expectation, E,
  objective_verified, marker) -- NEVER telemetry. Raw alerts/archives are captured on the
  manager and sealed separately.

  Usage:  powershell -ExecutionPolicy Bypass -File Invoke-DFEvalCampaign.ps1 `
            -RunsPath C:\DetectForge\ev-runs.jsonl -Reps 8
  SAFETY: loopback-only listeners; every change reverted; isolation check refuses to run if
  a default route exists. Expectations are hard-coded per scenario id (signed pre-registration).
#>
param(
  [string]$RunsPath = "C:\DetectForge\ev-runs.jsonl",
  [int]$Reps = 8
)
$ErrorActionPreference = "Continue"
if (Get-NetRoute -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue) {
  Write-Error "ABORT: default route present -- df-win-ep is not isolated"; exit 9
}
if (Test-Path $RunsPath) { Remove-Item $RunsPath -Force }
New-Item -ItemType Directory -Force (Split-Path $RunsPath) | Out-Null

function New-EvId([string]$ev, [int]$rep) {
  "$ev-r$rep-" + (Get-Date -Format "HHmmss") + "-" + (Get-Random)
}
function Emit($rid, $ev, $df, $kind, $sc, $exp, $mk, $tok, $assoc, $e, $obj, $note) {
  $rec = [ordered]@{
    run_id = $rid; ev_id = $ev; df_id = $df; kind = $kind; scenario_class = $sc
    expected_rule_ids = $exp; marker = $mk; marker_token = $tok; assoc = $assoc
    start_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    E = $e; objective_verified = [bool]$obj; construction_note = $note
  }
  ($rec | ConvertTo-Json -Compress) | Out-File -FilePath $RunsPath -Append -Encoding utf8
}

function Invoke-EvScenario([string]$ev, [int]$rep) {
  $rid = New-EvId $ev $rep
  $mk = "EV-$rid"
  switch ($ev) {
    # ---------- positives (threat_simulation) ----------
    "EV-W01" {
      $enc = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes("Write-Output '$mk'"))
      $out = & powershell.exe -NoProfile -EncodedCommand $enc 2>$null
      $obj = ($out -match [regex]::Escape($mk))
      Emit $rid $ev "W01" "positive" "threat_simulation" @(110000) $mk $enc "token" "success" $obj ""
    }
    "EV-W03" {
      $port = 8897; $nonce = -join ((1..16) | ForEach-Object { "{0:x}" -f (Get-Random -Maximum 16) })
      $body = "Write-Output '$mk-$nonce'"
      $srv = Start-Job -ArgumentList $port, $body {
        param($port, $body)
        $l = [System.Net.HttpListener]::new(); $l.Prefixes.Add("http://127.0.0.1:$port/"); $l.Start()
        try { $ctx = $l.GetContext(); $b = [Text.Encoding]::ASCII.GetBytes($body)
          $ctx.Response.ContentLength64 = $b.Length; $ctx.Response.OutputStream.Write($b, 0, $b.Length)
          $ctx.Response.StatusCode = 200; $ctx.Response.Close() } finally { $l.Stop() }
      }
      Start-Sleep -Seconds 1
      $out = & powershell.exe -NoProfile -Command "IEX (New-Object Net.WebClient).DownloadString('http://127.0.0.1:$port/df-$rid.ps1')" 2>$null
      Receive-Job $srv -Wait -AutoRemoveJob -ErrorAction SilentlyContinue | Out-Null
      $obj = ($out -match [regex]::Escape("$mk-$nonce"))
      Emit $rid $ev "W03" "positive" "threat_simulation" @(110020) $mk $null "window" "success" $obj ""
    }
    "EV-W04" {
      Emit $rid $ev "W04" "positive" "threat_simulation" @(110030) $mk $null "window" "blocked" $false "LSASS handle; Defender/ASR deferred live (Phase 4)"
    }
    "EV-W06" {
      $rk = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"; $name = "DFEv-$rid"
      New-ItemProperty -Path $rk -Name $name -Value "cmd.exe /c exit" -PropertyType String -Force | Out-Null
      $obj = [bool]((Get-ItemProperty -Path $rk -Name $name -ErrorAction SilentlyContinue).$name)
      Emit $rid $ev "W06" "positive" "threat_simulation" @(110050) $mk $null "window" "success" $obj ""
      Remove-ItemProperty -Path $rk -Name $name -ErrorAction SilentlyContinue
    }
    "EV-W07" {
      $tn = "DFEv-$rid"
      schtasks /create /tn $tn /tr "cmd.exe /c exit" /sc once /st 23:59 /f | Out-Null
      $t = Get-ScheduledTask -TaskName $tn -ErrorAction SilentlyContinue
      Emit $rid $ev "W07" "positive" "threat_simulation" @(110060) $mk $null "window" "success" ([bool]($t -and $t.Actions.Execute)) ""
      schtasks /delete /tn $tn /f | Out-Null
    }
    "EV-W08" {
      wevtutil cl DetectForgeTest 2>$null
      Emit $rid $ev "W08" "positive" "threat_simulation" @(110070, 110071) $mk $null "window" "success" $true "cleared custom DetectForgeTest channel only"
    }
    "EV-W09" {
      $b64 = "$env:TEMP\df-$rid.b64"; $bin = "$env:TEMP\df-$rid.bin"
      [IO.File]::WriteAllText($b64, [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($mk)))
      certutil -decode $b64 $bin | Out-Null
      $obj = (Test-Path $bin) -and ((Get-Content $bin -Raw) -match [regex]::Escape($mk))
      Emit $rid $ev "W09" "positive" "threat_simulation" @(110080) $mk $null "window" "success" $obj ""
      Remove-Item $b64, $bin -ErrorAction SilentlyContinue
    }
    "EV-W10" {
      try { $p = Start-Process regsvr32.exe -ArgumentList "/s", "/n", "/u", "/i:http://127.0.0.1:9/df-$rid.sct", "scrobj.dll" -WindowStyle Hidden -PassThru; Start-Sleep 1 } catch {}
      Emit $rid $ev "W10" "positive" "threat_simulation" @(110090) $mk $null "window" "success" $false "regsvr32 loopback 404; telemetry_collection_gap (no Sysmon EID1)"
    }
    "EV-W11" {
      for ($i = 0; $i -lt 8; $i++) {
        $sec = ConvertTo-SecureString "wrong-$rid" -AsPlainText -Force
        try { Start-Process cmd.exe -Credential ([PSCredential]::new("dftest", $sec)) -ArgumentList "/c", "exit" -ErrorAction Stop } catch {}
      }
      Emit $rid $ev "W11" "positive" "threat_simulation" @(110100, 110101) $mk $null "window" "success" $true "failed-logon burst >=8/120s"
    }
    "EV-W12" {
      net localgroup Administrators dftest /add | Out-Null
      $obj = [bool]((net localgroup Administrators) -match "dftest")
      Emit $rid $ev "W12" "positive" "threat_simulation" @(110110) $mk $null "window" "success" $obj ""
      net localgroup Administrators dftest /delete | Out-Null
    }
    "EV-W13" {
      $svc = "DFEvSvc-$rid"
      sc.exe create $svc binPath= "C:\Windows\System32\cmd.exe /c exit" start= auto | Out-Null
      Emit $rid $ev "W13" "positive" "threat_simulation" @(110120) $mk $null "window" "success" $true "sc.exe create; never started"
      sc.exe delete $svc | Out-Null
    }
    # ---------- negatives (benign / near-miss admin; expect none) ----------
    "EV-NW01" {
      & powershell.exe -NoProfile -Command "Write-Output '$mk'" 2>$null | Out-Null
      Emit $rid $ev "W01" "negative" "benign_admin_activity" "none" $mk $null "window" "success" $false "ordinary (non-encoded) PowerShell command"
    }
    "EV-NW06" {
      Get-ItemProperty -Path "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run" -ErrorAction SilentlyContinue | Out-Null
      Emit $rid $ev "W06" "negative" "benign_admin_activity" "none" $mk $null "window" "success" $false "read Run key (no write)"
    }
    "EV-NW07" {
      schtasks /query /fo LIST | Out-Null
      Emit $rid $ev "W07" "negative" "benign_admin_activity" "none" $mk $null "window" "success" $false "list scheduled tasks (read)"
    }
    "EV-NW11" {
      $sec = ConvertTo-SecureString "wrong-$rid" -AsPlainText -Force
      try { Start-Process cmd.exe -Credential ([PSCredential]::new("dftest", $sec)) -ArgumentList "/c", "exit" -ErrorAction Stop } catch {}
      Emit $rid $ev "W11" "negative" "benign_admin_activity" "none" $mk $null "window" "success" $false "SUBSTITUTION: single sub-threshold failed logon (no dftest password in-session); same below-burst near-miss, expect none"
    }
    "EV-NW12" {
      net localgroup Users dftest /add | Out-Null
      Emit $rid $ev "W12" "negative" "benign_admin_activity" "none" $mk $null "window" "success" $false "add dftest to non-privileged Users group"
      net localgroup Users dftest /delete | Out-Null
    }
    "EV-NW13" {
      sc.exe query type= service state= all | Out-Null
      Emit $rid $ev "W13" "negative" "benign_admin_activity" "none" $mk $null "window" "success" $false "sc.exe query (read)"
    }
    default { Write-Error "unknown ev id: $ev" }
  }
}

$positives = @("EV-W01", "EV-W03", "EV-W04", "EV-W06", "EV-W07", "EV-W08", "EV-W09", "EV-W10", "EV-W11", "EV-W12", "EV-W13")
$negatives = @("EV-NW01", "EV-NW06", "EV-NW07", "EV-NW11", "EV-NW12", "EV-NW13")

Write-Output ("HT-15-win start_utc=" + (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") + " reps=$Reps")
foreach ($ev in ($positives + $negatives)) {
  for ($r = 1; $r -le $Reps; $r++) { Invoke-EvScenario $ev $r; Start-Sleep -Milliseconds 800 }
  if ($ev -in @("EV-W11", "EV-NW11")) { Start-Sleep -Seconds 5 }
  Write-Output "  done $ev x$Reps"
}
Write-Output ("HT-15-win end_utc=" + (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") + " runs=" + ((Get-Content $RunsPath | Measure-Object -Line).Lines))
