<#
.SYNOPSIS
  Start (or stop) the Vigil Lab services on the Windows host: WSL, Docker, Wazuh, Vigil,
  and check that the Ollama model server is reachable. Prints one status table at the end.

.DESCRIPTION
  Everything runs inside the WSL distro, as in the lab runbook:
    1. WSL distro up, kept alive by a hidden background process (WSL stops idle distros).
    2. Docker answering inside WSL (starts Docker Desktop, or the docker service, if needed).
    3. Wazuh single-node:  cd <WazuhDir> && docker compose up -d
    4. Vigil:              systemctl --user start vigil, when that service is installed in the
                           distro; otherwise cd <VigilDir> && ./start.sh -d
    5. Ollama:             GET <OllamaUrl>/api/version, if -OllamaUrl is given
  Each step waits for its service to answer and records OK / FAIL / SKIP. A transcript is
  written to %LOCALAPPDATA%\VigilLab\logs.

  A Vigil that already answers is left alone, so running this twice is safe.

  -Stop stops the vigil service (if installed), runs ./shutdown_all.sh -d (containers stopped,
  data KEPT) and runs docker compose down for Wazuh (volumes kept). It never deletes data.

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
    # Also stop the old stack (Shuffle, DFIR-IRIS, Tenzir), turn off its autostart and remove
    # EVERY swarm service on this Docker. Off by default: Wazuh may still send alerts to Shuffle.
    [switch]$StopRetired,
    [string]$ShuffleDir = "~/Shuffle",
    [string]$IrisDir = "~/iris-web",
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
    # --exec skips the distro's default shell, which would expand $variables a second time.
    # Base64 because Windows PowerShell 5.1 drops double quotes inside native arguments.
    $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Command))
    $wslArgs = (Get-WslArgs -Root:$Root) + @("--exec", "bash", $shellFlags, "source <(echo $b64 | base64 -d)")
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

# --- Vigil's own service -----------------------------------------------------------
# On a host where the user service vigil.service is installed, systemd starts Vigil as soon
# as the distro starts. Everything here then goes through systemctl: it waits for a start
# already in progress, where a second ./start.sh -d would collide with it.
$VigilService = "vigil.service"
$UserSystemd = 'export XDG_RUNTIME_DIR=/run/user/$(id -u); '

# "loaded" = installed and systemd answers; "unreachable" = installed, but systemd does not
# answer; "none" = not installed. The distro may have just booted, so allow systemd 60 s.
function Get-VigilService {
    $installed = (Invoke-Wsl "test -e ~/.config/systemd/user/$VigilService && echo installed").Output -match "installed"
    $deadline = (Get-Date).AddSeconds(60)
    do {
        $r = Invoke-Wsl ($UserSystemd + "systemctl --user show $VigilService -p LoadState")
        if ($r.Output -match "LoadState=loaded") { return "loaded" }
        if (-not $installed) { return "none" }
        Start-Sleep -Seconds 5
    } while ((Get-Date) -lt $deadline)
    return "unreachable"
}

function Test-VigilUp {
    foreach ($url in $VigilApiUrl, $VigilConsoleUrl) {
        $r = Invoke-Wsl "curl -s -o /dev/null -m 5 -w '%{http_code}' '$url'"
        if ($r.Output.Trim() -ne "200") { return $false }
    }
    return $true
}

# The [a] keeps pgrep from matching the shell that runs it.
function Test-VigilBackend { (Invoke-Wsl "pgrep -f 'uvicorn services.api.main:[a]pp' >/dev/null && echo running").Output -match "running" }

$VigilApiUrl = "http://localhost:6987/api/health"
$VigilConsoleUrl = "http://localhost:6988"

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
    if ($StopRetired) { $argList += " -StopRetired" }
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
        # Stop the service first, or systemd would go on reporting it as active and a later
        # start would do nothing. This also cancels a start still in progress.
        if ((Get-VigilService) -eq "loaded") {
            $r = Invoke-Wsl ($UserSystemd + "systemctl --user stop $VigilService")
            Add-Result "Vigil service" $(if ($r.ExitCode -eq 0) { "OK" } else { "FAIL" }) "systemctl --user stop (exit $($r.ExitCode)); it starts again when the distro next starts"
        }
        $r = Invoke-Wsl "cd $VigilDir && ./shutdown_all.sh -d" -Interactive
        Add-Result "Vigil" $(if ($r.ExitCode -eq 0) { "OK" } else { "FAIL" }) "shutdown_all.sh -d (exit $($r.ExitCode))"
    }
    if (-not $SkipWazuh) {
        Write-Step "Stopping Wazuh (volumes kept)"
        $r = Invoke-Wsl "cd $WazuhDir && docker compose down"
        Add-Result "Wazuh" $(if ($r.ExitCode -eq 0) { "OK" } else { "FAIL" }) "docker compose down (exit $($r.ExitCode))"
    }
    Get-CimInstance Win32_Process -Filter "Name = 'wsl.exe'" |
        Where-Object { $_.CommandLine -match "vigil-lab-keepalive" } |  # every distro's
        ForEach-Object { Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue }
    Add-Result "Keep-alive" "OK" "stopped"
    Show-Summary
    Stop-Transcript | Out-Null
    exit 0
}

# Keep the distro running after this script exits. WSL stops a distro a few seconds after
# its last client exits, which kills dockerd and every container with it (they come back
# "Up 30 seconds" on the next wsl command). A hidden `sleep infinity` per distro prevents
# that; its marker names the distro so a keep-alive for another distro does not count.
$marker = "vigil-lab-keepalive-$($Distro -replace '[^A-Za-z0-9._-]', '_')"
$alive = Get-CimInstance Win32_Process -Filter "Name = 'wsl.exe'" |
    Where-Object { $_.CommandLine -match [regex]::Escape($marker) }
if (-not $alive) {
    # One quoted string: Windows PowerShell 5.1 joins an argument array without quoting.
    $keepArgs = $(if ($Distro) { "-d `"$Distro`" " } else { "" }) + "-- bash -c `"exec -a $marker sleep infinity`""
    Start-Process -FilePath "wsl.exe" -ArgumentList $keepArgs -WindowStyle Hidden | Out-Null
    Start-Sleep -Seconds 2
}
$running = (& wsl.exe -l --running -q) -replace "`0", "" | ForEach-Object { $_.Trim() }
if ($Distro -and ($running -notcontains $Distro)) {
    Add-Result "Keep-alive" "WARN" "$Distro is not listed as running; containers may stop when this window closes"
} else {
    Add-Result "Keep-alive" "OK" "hidden process keeps $(if ($Distro) { $Distro } else { 'the distro' }) running"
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

# --- old stack (opt-in) --------------------------------------------------------------
# With -StopRetired: stop Shuffle (compose + the swarm services its orborus spawns), DFIR-IRIS
# and Tenzir, and turn their restart policy off. Containers and volumes are kept, so
# `docker compose up -d` in their folders brings them back; the swarm services are removed
# (every one on this Docker), and Shuffle's orborus creates its own again.
function Stop-Retired {
    Write-Step "Old stack (Shuffle, IRIS, Tenzir)"
    $cmd = @(
        "for d in $ShuffleDir $IrisDir; do [ -f `$d/docker-compose.yml ] || [ -f `$d/compose.yaml ] || continue;",
        "  ids=`$(cd `$d && docker compose ps -aq); [ -n `"`$ids`" ] && docker update --restart=no `$ids >/dev/null;",
        "  (cd `$d && docker compose stop >/dev/null 2>&1) && echo stopped:`$d; done;",
        "if docker info --format '{{.Swarm.LocalNodeState}}' 2>/dev/null | grep -q active; then",
        "  svc=`$(docker service ls -q); [ -n `"`$svc`" ] && docker service rm `$svc >/dev/null && echo removed-swarm-services; fi;",
        "if docker ps -aq -f name=^tenzir-node`$ | grep -q .; then docker update --restart=no tenzir-node >/dev/null; docker stop tenzir-node >/dev/null && echo stopped:tenzir; fi"
    ) -join " "
    $r = Invoke-Wsl $cmd
    $done = ($r.Output.Split("`n") | Where-Object { $_ -match "^(stopped|removed)" }) -join ", "
    if (-not $done) { $done = "nothing running" }
    Add-Result "Old stack" "OK" "$done; autostart off"
}

# --- wazuh -------------------------------------------------------------------------
if ($StopRetired) { Stop-Retired } else { Add-Result "Old stack" "SKIP" "left as it is; -StopRetired stops Shuffle, IRIS and Tenzir" }

if ($SkipWazuh) {
    Add-Result "Wazuh" "SKIP" "-SkipWazuh"
} else {
    Write-Step "Wazuh"
    $r = Invoke-Wsl "cd $WazuhDir && docker compose up -d"
    if ($r.ExitCode -ne 0) {
        Add-Result "Wazuh" "FAIL" "docker compose up failed: $($r.Output.Split("`n")[-1])"
    } else {
        # Indexer: a 401 only proves the port is open. With credentials, wait for the
        # cluster to report green or yellow, which is when the dashboard can use it.
        try {
            Wait-Http "https://localhost:9200" @(200, 401) $TimeoutSeconds | Out-Null
            $user = $env:LAB_INDEXER_USER
            $pass = $env:LAB_INDEXER_PASSWORD
            if ($user -and $pass) {
                $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
                $status = ""
                while ((Get-Date) -lt $deadline) {
                    $h = Invoke-Wsl "curl -sk -m 5 -u '${user}:${pass}' 'https://localhost:9200/_cluster/health'"
                    if ($h.Output -match '"status"\s*:\s*"(\w+)"') { $status = $Matches[1] }
                    if ($status -in @("green", "yellow")) { break }
                    Start-Sleep -Seconds 5
                }
                if ($status -in @("green", "yellow")) {
                    Add-Result "Wazuh indexer" "OK" "cluster health $status"
                } else {
                    Add-Result "Wazuh indexer" "FAIL" "cluster health '$status' after $TimeoutSeconds s"
                }
            } else {
                Add-Result "Wazuh indexer" "WARN" "port open; set LAB_INDEXER_USER and LAB_INDEXER_PASSWORD to check cluster health"
            }
        } catch {
            Add-Result "Wazuh indexer" "FAIL" $_.Exception.Message
        }
        # Manager: after an unclean stop (WSL shutting the distro down) it can come back
        # with stale PID files, so its daemons, the API among them, never start and the
        # dashboard answers 503. Give it 90 s to start them itself, then start them.
        $mgr = (Invoke-Wsl "cd $WazuhDir && docker compose ps -q wazuh.manager").Output.Trim()
        if ($mgr) {
            $statusCmd = "docker exec $mgr /var/ossec/bin/wazuh-control status 2>&1 | grep -c 'not running'"
            $deadline = (Get-Date).AddSeconds(90)
            $down = 99
            while ((Get-Date) -lt $deadline) {
                $down = [int]("0" + ((Invoke-Wsl $statusCmd).Output.Trim() -replace '\D', ''))
                if ($down -eq 0) { break }
                Start-Sleep -Seconds 10
            }
            if ($down -gt 0) {
                Write-Host "    $down manager daemon(s) not running; running wazuh-control start"
                Invoke-Wsl "docker exec $mgr /var/ossec/bin/wazuh-control start" | Out-Null
                $down = [int]("0" + ((Invoke-Wsl $statusCmd).Output.Trim() -replace '\D', ''))
            }
            if ($down -eq 0) {
                Add-Result "Wazuh manager" "OK" "all daemons running"
            } else {
                Add-Result "Wazuh manager" "FAIL" "$down daemon(s) still not running; see: docker exec $mgr /var/ossec/bin/wazuh-control status"
            }
        }
        foreach ($check in @(
                @{ Name = "Wazuh manager API"; Url = "https://localhost:55000"; Codes = @(200, 401) },
                @{ Name = "Wazuh dashboard"; Url = "https://localhost"; Codes = @(200, 302, 401) })) {
            try {
                $code = Wait-Http $check.Url $check.Codes $TimeoutSeconds
                Add-Result $check.Name "OK" "$($check.Url) answered $code"
            } catch {
                Add-Result $check.Name "FAIL" $_.Exception.Message
            }
        }
        # A container that keeps restarting answers now and then; settle, then look again.
        Start-Sleep -Seconds 20
        $bad = (Invoke-Wsl "cd $WazuhDir && docker compose ps -a --format '{{.Name}} {{.State}}' | grep -v ' running`$'").Output.Trim()
        if ($bad) {
            Add-Result "Wazuh containers" "FAIL" "not steadily running: $($bad -replace "`n", '; ')"
        } else {
            Add-Result "Wazuh containers" "OK" "all running after 20 s"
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
        Add-Result "Ollama" "FAIL" "$OllamaUrl did not answer; on MODEL-HOST check Ollama is running and the tunnel is up"
    }
}

# --- vigil -------------------------------------------------------------------------
if ($SkipVigil) {
    Add-Result "Vigil" "SKIP" "-SkipVigil"
} else {
    Write-Step "Vigil"
    $exists = Invoke-Wsl "test -x $VigilDir/start.sh && echo yes"
    $service = Get-VigilService
    $started = $null   # result of whichever start command ran
    if ($exists.Output -notmatch "yes") {
        Add-Result "Vigil" "SKIP" "$VigilDir/start.sh not found; clone vigil-lab there or pass -VigilDir"
    } elseif (Test-VigilUp) {
        Add-Result "Vigil" "OK" "already running, left alone ($VigilConsoleUrl)"
    } elseif ($service -eq "unreachable") {
        # Not ./start.sh: systemd may be starting Vigil right now.
        Add-Result "Vigil" "FAIL" "$VigilService is installed but 'systemctl --user' does not answer; check systemd=true in /etc/wsl.conf"
    } elseif ($service -eq "loaded") {
        Write-Host "    starting $VigilService (waits for a start already in progress)"
        $started = Invoke-Wsl ($UserSystemd + "systemctl --user start $VigilService")
        # After a manual shutdown_all.sh the service still counts as active, so start did
        # nothing. No backend process means it is safe to restart.
        if ($started.ExitCode -eq 0 -and -not (Test-VigilBackend)) {
            Write-Host "    no Vigil process after start; restarting the service"
            $started = Invoke-Wsl ($UserSystemd + "systemctl --user restart $VigilService")
        }
        $hint = "see: systemctl --user status vigil"
    } else {
        $started = Invoke-Wsl "cd $VigilDir && ./start.sh -d" -Interactive
        $hint = "see the log in $LogDir"
    }
    if ($started) {
        Write-Host (($started.Output.Split("`n") | Select-Object -Last 15) -join "`n")
        if ($started.ExitCode -ne 0) {
            Add-Result "Vigil" "FAIL" "start exited $($started.ExitCode); $hint"
        } else {
            foreach ($check in @(
                    @{ Name = "Vigil API"; Url = $VigilApiUrl },
                    @{ Name = "Vigil console"; Url = $VigilConsoleUrl })) {
                try {
                    $code = Wait-Http $check.Url @(200) $TimeoutSeconds
                    Add-Result $check.Name "OK" "$($check.Url) answered $code"
                } catch {
                    Add-Result $check.Name "FAIL" "$($_.Exception.Message); $hint"
                }
            }
        }
    }
}

# --- summary -----------------------------------------------------------------------
$mem = (Invoke-Wsl "free -m | awk '/^Mem:/ {print `$2, `$7}'").Output.Trim().Split(" ")
if ($mem.Count -eq 2) {
    $state = if ([int]$mem[1] -lt 2048) { "WARN" } else { "OK" }
    Add-Result "WSL memory" $state "$($mem[1]) MB available of $($mem[0]) MB"
}
Show-Summary
$failed = @($script:Results | Where-Object { $_.State -eq "FAIL" }).Count
if ($failed) {
    Write-Host "$failed check(s) failed. Log: $LogDir" -ForegroundColor Red
} else {
    Write-Host "Lab is up. Console: http://localhost:6988   Wazuh: https://localhost" -ForegroundColor Green
}
Stop-Transcript | Out-Null
if ($failed) { exit 1 } else { exit 0 }
