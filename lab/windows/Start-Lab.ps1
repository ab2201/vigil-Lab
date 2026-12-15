<#
.SYNOPSIS
  Start (or stop) the Vigil Lab services on the Windows host: WSL, Docker, Wazuh, Vigil,
  and check that the Ollama model server is reachable. Prints one status table at the end.

.DESCRIPTION
  Everything runs inside the WSL distro, as in the lab runbook:
    1. WSL distro up, kept alive by a hidden background process (WSL stops idle distros).
    2. Docker answering inside WSL (starts Docker Desktop, or the docker service, if needed).
    3. Wazuh single-node:  cd <WazuhDir> && docker compose up -d
    4. Vigil:              cd <VigilDir> && ./start.sh -d   (also starts the SOC daemon)
    5. Ollama:             GET <OllamaUrl>/api/version, if -OllamaUrl is given
  Each step waits for its service to answer and records OK / FAIL / SKIP. A transcript is
  written to %LOCALAPPDATA%\VigilLab\logs.

  -Stop shuts Vigil down with ./shutdown_all.sh -d (containers stopped, data KEPT) and runs
  docker compose down for Wazuh (volumes kept). It never deletes data.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Start-Lab.ps1
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Start-Lab.ps1 -OllamaUrl http://127.0.0.1:11434
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Start-Lab.ps1 -Stop
.EXAMPLE
  powershell -ExecutionPolicy Bypass -File .\Start-Lab.ps1 -RegisterAtLogon
#>
[CmdletBinding()]
param(
    # WSL distro name as `wsl -l` shows it. Empty = the first distro with dockerd and the
    # Wazuh folder, else the WSL default.
    [string]$Distro = "",
    # Paths inside WSL. ~ is the WSL user's home.
    [string]$WazuhDir = "~/wazuh-docker/single-node",
    [string]$VigilDir = "~/vigil-lab",
    # Where Vigil's gateway reaches Ollama, as seen from WSL. Empty = skip the check.
    [string]$OllamaUrl = "",
    [switch]$SkipWazuh,
    [switch]$SkipVigil,
    [switch]$Stop,
    # Register this script to run at Windows logon (current user), then exit.
    [switch]$RegisterAtLogon,
    [int]$TimeoutSeconds = 300
)

$ErrorActionPreference = "Stop"
$script:Results = New-Object System.Collections.Generic.List[object]
$LogDir = Join-Path $env:LOCALAPPDATA "VigilLab\logs"
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
$Stamp = Get-Date -Format "yyyyMMdd-HHmmss"
Start-Transcript -Path (Join-Path $LogDir "start-lab-$Stamp.log") | Out-Null

function Write-Step([string]$Text) { Write-Host "`n==> $Text" -ForegroundColor Cyan }

function Add-Result([string]$Service, [string]$State, [string]$Detail) {
    $script:Results.Add([pscustomobject]@{ Service = $Service; State = $State; Detail = $Detail })
    $color = switch ($State) { "OK" { "Green" } "FAIL" { "Red" } default { "Yellow" } }
    Write-Host ("    {0,-8} {1}" -f $State, $Detail) -ForegroundColor $color
}

function Get-WslArgs([switch]$Root) {
    $a = @()
    if ($Distro) { $a += @("-d", $Distro) }
    if ($Root) { $a += @("-u", "root") }
    return $a
}

# Run a bash command inside WSL. -Interactive loads ~/.bashrc (nvm, uv) for start.sh.
function Invoke-Wsl([string]$Command, [switch]$Root, [switch]$Interactive) {
    # Windows PowerShell 5.1 turns native stderr into errors under "Stop"; read it as text.
    $ErrorActionPreference = "Continue"
    $shellFlags = if ($Interactive) { "-lic" } else { "-lc" }
    $wslArgs = (Get-WslArgs -Root:$Root) + @("--", "bash", $shellFlags, $Command)
    $output = & wsl.exe @wslArgs 2>&1 | ForEach-Object { "$_" } |
        Where-Object { $_ -notmatch "no job control in this shell|cannot set terminal process group" }
    return [pscustomobject]@{ ExitCode = $LASTEXITCODE; Output = ($output -join "`n") }
}

# Poll an HTTP(S) endpoint from inside WSL until its status code is one of $Codes.
function Wait-Http([string]$Url, [int[]]$Codes, [int]$Seconds) {
    $deadline = (Get-Date).AddSeconds($Seconds)
    $last = ""
    while ((Get-Date) -lt $deadline) {
        $r = Invoke-Wsl "curl -sk -o /dev/null -m 5 -w '%{http_code}' '$Url'"
        $last = $r.Output.Trim()
        if ($Codes -contains [int]("0" + ($last -replace '\D', ''))) { return $last }
        Start-Sleep -Seconds 5
    }
    throw "no answer from $Url within $Seconds s (last status '$last')"
}

function Show-Summary {
    $width = [Math]::Max(7, ($script:Results | ForEach-Object { $_.Service.Length } | Measure-Object -Maximum).Maximum)
    Write-Host ""
    Write-Host ("{0}  {1,-5} {2}" -f "Service".PadRight($width), "State", "Detail")
    Write-Host ("{0}  {1,-5} {2}" -f ("-" * $width), "-----", "------")
    foreach ($r in $script:Results) {
        $color = switch ($r.State) { "OK" { "Green" } "FAIL" { "Red" } default { "Yellow" } }
        Write-Host ("{0}  {1,-5} {2}" -f $r.Service.PadRight($width), $r.State, $r.Detail) -ForegroundColor $color
    }
    Write-Host ""
}

function Test-Docker { (Invoke-Wsl "docker info >/dev/null 2>&1 && echo up").Output -match "up" }

# --- register at logon -------------------------------------------------------------
if ($RegisterAtLogon) {
    $self = $MyInvocation.MyCommand.Path
    $argList = "-NoProfile -ExecutionPolicy Bypass -WindowStyle Minimized -File `"$self`""
    if ($Distro) { $argList += " -Distro `"$Distro`"" }
    if ($OllamaUrl) { $argList += " -OllamaUrl `"$OllamaUrl`"" }
    $action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument $argList
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $env:USERNAME
    $trigger.Delay = "PT1M"
    Register-ScheduledTask -TaskName "Vigil Lab - start services" -Action $action -Trigger $trigger `
        -Description "Starts WSL, Docker, Wazuh and Vigil for the Vigil Lab" -Force | Out-Null
    Write-Host "Registered 'Vigil Lab - start services' to run 1 minute after you sign in." -ForegroundColor Green
    Write-Host "Remove it with: Unregister-ScheduledTask -TaskName 'Vigil Lab - start services'"
    Stop-Transcript | Out-Null
    exit 0
}

# --- preflight ---------------------------------------------------------------------
Write-Step "WSL"
if (-not (Get-Command wsl.exe -ErrorAction SilentlyContinue)) {
    Add-Result "WSL" "FAIL" "wsl.exe not found. Install WSL: wsl --install -d Ubuntu-24.04"
    Show-Summary; Stop-Transcript | Out-Null; exit 1
}
# wsl -l -q prints UTF-16; strip the NULs before comparing names.
$distros = (& wsl.exe -l -q) -replace "`0", "" | Where-Object { $_.Trim() } | ForEach-Object { $_.Trim() }
if ($Distro -and ($distros -notcontains $Distro)) {
    Add-Result "WSL" "FAIL" "Distro '$Distro' not found. Installed: $($distros -join ', ')"
    Show-Summary; Stop-Transcript | Out-Null; exit 1
}
# No -Distro: use the distro that holds the lab (has dockerd and the Wazuh folder),
# not just the WSL default, which may be another Ubuntu or Docker Desktop's own.
if (-not $Distro) {
    foreach ($candidate in ($distros | Where-Object { $_ -notmatch "^docker-desktop" })) {
        $Distro = $candidate
        $probe = Invoke-Wsl "command -v dockerd >/dev/null && test -d $WazuhDir && echo lab"
        if ($probe.Output -match "lab") { break }
        $Distro = ""
    }
    if ($Distro) { Write-Host "    found the lab in distro $Distro" }
}
$who = Invoke-Wsl "echo `$(whoami)@`$(hostname)"
if ($who.ExitCode -ne 0) {
    Add-Result "WSL" "FAIL" "Could not start the distro: $($who.Output)"
    Show-Summary; Stop-Transcript | Out-Null; exit 1
}
$whoName = $who.Output.Trim()
if ($whoName -match "@docker-desktop") {
    Add-Result "WSL" "FAIL" "the default distro is Docker Desktop's own; pass -Distro Ubuntu-24.04 (installed: $($distros -join ', '))"
    Show-Summary; Stop-Transcript | Out-Null; exit 1
}
Add-Result "WSL" "OK" ("distro " + $(if ($Distro) { $Distro } else { "(default)" }) + ", $whoName")

# --- stop --------------------------------------------------------------------------
if ($Stop) {
    if (-not $SkipVigil) {
        Write-Step "Stopping Vigil (data kept)"
        $r = Invoke-Wsl "cd $VigilDir && ./shutdown_all.sh -d" -Interactive
        Add-Result "Vigil" $(if ($r.ExitCode -eq 0) { "OK" } else { "FAIL" }) "shutdown_all.sh -d (exit $($r.ExitCode))"
    }
    if (-not $SkipWazuh) {
        Write-Step "Stopping Wazuh (volumes kept)"
        $r = Invoke-Wsl "cd $WazuhDir && docker compose down"
        Add-Result "Wazuh" $(if ($r.ExitCode -eq 0) { "OK" } else { "FAIL" }) "docker compose down (exit $($r.ExitCode))"
    }
    Get-CimInstance Win32_Process -Filter "Name = 'wsl.exe'" |
        Where-Object { $_.CommandLine -match "vigil-lab-keepalive" } |
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Add-Result "Keep-alive" "OK" "stopped"
    Show-Summary
    Stop-Transcript | Out-Null
    exit 0
}

# Keep the distro running after this script exits; WSL stops a distro with no clients.
$alive = Get-CimInstance Win32_Process -Filter "Name = 'wsl.exe'" |
    Where-Object { $_.CommandLine -match "vigil-lab-keepalive" }
if (-not $alive) {
    $keepArgs = (Get-WslArgs) + @("--", "bash", "-c", "exec -a vigil-lab-keepalive sleep infinity")
    Start-Process -FilePath "wsl.exe" -ArgumentList $keepArgs -WindowStyle Hidden | Out-Null
}

# --- docker ------------------------------------------------------------------------
# The lab runs Docker Engine inside WSL (decided 2026-10-23: lighter, works with mirrored
# networking), not Docker Desktop. Docker Desktop is used only when the distro has no
# dockerd of its own.
Write-Step "Docker"
if (-not (Test-Docker)) {
    $hasEngine = (Invoke-Wsl "command -v dockerd >/dev/null && echo yes").Output -match "yes"
    if ($hasEngine) {
        Write-Host "    starting Docker Engine inside WSL"
        $r = Invoke-Wsl "systemctl start docker 2>/dev/null || service docker start" -Root
        if ($r.ExitCode -ne 0) { Write-Host "    $($r.Output)" -ForegroundColor Yellow }
    } else {
        $desktop = Join-Path $env:ProgramFiles "Docker\Docker\Docker Desktop.exe"
        if (Test-Path $desktop) {
            Write-Host "    no dockerd in the distro; starting Docker Desktop (needs WSL integration on for this distro)"
            Start-Process -FilePath $desktop | Out-Null
        } else {
            Add-Result "Docker" "FAIL" "no dockerd in the distro and no Docker Desktop. Install Docker Engine in WSL"
            Show-Summary; Stop-Transcript | Out-Null; exit 1
        }
    }
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    while (-not (Test-Docker) -and (Get-Date) -lt $deadline) { Start-Sleep -Seconds 5 }
}
if (Test-Docker) {
    $ver = (Invoke-Wsl "docker version --format '{{.Server.Version}}'").Output.Trim()
    Add-Result "Docker" "OK" "server $ver"
} else {
    $diag = (Invoke-Wsl "docker info 2>&1 | tail -n 3").Output -replace "\s+", " "
    Add-Result "Docker" "FAIL" "docker is not answering inside WSL after $TimeoutSeconds s: $diag"
    Show-Summary; Stop-Transcript | Out-Null; exit 1
}

# --- wazuh -------------------------------------------------------------------------
if ($SkipWazuh) {
    Add-Result "Wazuh" "SKIP" "-SkipWazuh"
} else {
    Write-Step "Wazuh"
    $r = Invoke-Wsl "cd $WazuhDir && docker compose up -d"
    if ($r.ExitCode -ne 0) {
        Add-Result "Wazuh" "FAIL" "docker compose up failed: $($r.Output.Split("`n")[-1])"
    } else {
        foreach ($check in @(
                @{ Name = "Wazuh indexer"; Url = "https://localhost:9200"; Codes = @(200, 401) },
                @{ Name = "Wazuh manager API"; Url = "https://localhost:55000"; Codes = @(200, 401) },
                @{ Name = "Wazuh dashboard"; Url = "https://localhost"; Codes = @(200, 302, 401) })) {
            try {
                $code = Wait-Http $check.Url $check.Codes $TimeoutSeconds
                Add-Result $check.Name "OK" "$($check.Url) answered $code"
            } catch {
                Add-Result $check.Name "FAIL" $_.Exception.Message
            }
        }
    }
}

# --- ollama ------------------------------------------------------------------------
if (-not $OllamaUrl) {
    Add-Result "Ollama" "SKIP" "pass -OllamaUrl to check it (e.g. the SSH tunnel address)"
} else {
    Write-Step "Ollama"
    $r = Invoke-Wsl "curl -s -m 5 '$OllamaUrl/api/version'"
    if ($r.Output -match '"version"\s*:\s*"([^"]+)"') {
        Add-Result "Ollama" "OK" "$OllamaUrl version $($Matches[1])"
    } else {
        Add-Result "Ollama" "FAIL" "$OllamaUrl did not answer; on the Mac check Ollama is running and the tunnel is up"
    }
}

# --- vigil -------------------------------------------------------------------------
if ($SkipVigil) {
    Add-Result "Vigil" "SKIP" "-SkipVigil"
} else {
    Write-Step "Vigil"
    $exists = Invoke-Wsl "test -x $VigilDir/start.sh && echo yes"
    if ($exists.Output -notmatch "yes") {
        Add-Result "Vigil" "SKIP" "$VigilDir/start.sh not found; clone vigil-lab there or pass -VigilDir"
    } else {
        $r = Invoke-Wsl "cd $VigilDir && ./start.sh -d" -Interactive
        $tail = ($r.Output.Split("`n") | Select-Object -Last 15) -join "`n"
        Write-Host $tail
        if ($r.ExitCode -ne 0) {
            Add-Result "Vigil" "FAIL" "start.sh -d exited $($r.ExitCode); see the log in $LogDir"
        } else {
            foreach ($check in @(
                    @{ Name = "Vigil API"; Url = "http://localhost:6987/docs"; Codes = @(200) },
                    @{ Name = "Vigil console"; Url = "http://localhost:6988"; Codes = @(200) })) {
                try {
                    $code = Wait-Http $check.Url $check.Codes $TimeoutSeconds
                    Add-Result $check.Name "OK" "$($check.Url) answered $code"
                } catch {
                    Add-Result $check.Name "FAIL" $_.Exception.Message
                }
            }
        }
    }
}

# --- summary -----------------------------------------------------------------------
Show-Summary
$failed = @($script:Results | Where-Object { $_.State -eq "FAIL" }).Count
if ($failed) {
    Write-Host "$failed check(s) failed. Log: $LogDir" -ForegroundColor Red
} else {
    Write-Host "Lab is up. Console: http://localhost:6988   Wazuh: https://localhost" -ForegroundColor Green
}
Stop-Transcript | Out-Null
if ($failed) { exit 1 } else { exit 0 }
