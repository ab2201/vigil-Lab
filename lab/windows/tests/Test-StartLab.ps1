# Runs Start-Lab.ps1 against a stand-in wsl.exe that records every command and plays a small
# Vigil. Touches no real WSL, Docker or service. Needs only PowerShell 5.1 or 7:
#   powershell -ExecutionPolicy Bypass -File lab\windows\tests\Test-StartLab.ps1
$ErrorActionPreference = "Stop"
$script = Join-Path (Split-Path $PSScriptRoot) "Start-Lab.ps1"
$global:Fake = $null
$failures = 0

function wsl.exe {
    $global:LASTEXITCODE = 0
    if ($args -contains "-l") { return "Ubuntu-24.04" }
    $command = "$($args[-1])"
    if ($args -notcontains "--exec") { throw "wsl.exe called without --exec: $args" }
    if ($command -notmatch '^source <\(echo (\S+) \| base64 -d\)$') { throw "unexpected transport: $command" }
    $command = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($Matches[1]))
    $global:Fake.Commands.Add($command)
    switch -Regex ($command) {
        'whoami' { return "user@lab" }
        'echo lab$' { return "lab" }
        'test -e .*vigil\.service' { if ($global:Fake.Service) { return "installed" }; $global:LASTEXITCODE = 1; return }
        'show vigil\.service' { if ($global:Fake.Service) { return "LoadState=loaded" }; return "LoadState=not-found" }
        '--user start' {
            if ($global:Fake.StartFails) { $global:LASTEXITCODE = 1; return "Job failed" }
            if (-not $global:Fake.Active) { $global:Fake.Active = $true; $global:Fake.Up = $true }
            return
        }
        '--user restart' { $global:Fake.Up = $true; return }
        '--user stop' { $global:Fake.Up = $false; return }
        'start\.sh -d' { $global:Fake.Up = $true; return "Ready" }
        'test -x' { return "yes" }
        'pgrep' { if ($global:Fake.Up) { return "running" }; $global:LASTEXITCODE = 1; return }
        ':698[78]' { if ($global:Fake.Up) { return "200" }; return "000" }
        'echo up$' { return "up" }
        'free -m' { return "20000 9000" }
    }
}
function Get-CimInstance { }
function Start-Process { }
function Start-Sleep { }

function Test-Case([string]$Name, [hashtable]$State, [hashtable]$Params, [int]$ExitCode, [string[]]$Ran, [string[]]$NotRan) {
    $global:Fake = @{ Service = $true; Active = $false; Up = $false; StartFails = $false
        Commands = New-Object System.Collections.Generic.List[string] }
    foreach ($key in $State.Keys) { $global:Fake[$key] = $State[$key] }
    & $script -SkipWazuh @Params 6>$null | Out-Null
    $code = $LASTEXITCODE
    $all = $global:Fake.Commands -join "`n"
    $problems = @()
    if ($code -ne $ExitCode) { $problems += "exit $code, expected $ExitCode" }
    $from = 0
    foreach ($text in $Ran) {   # in this order
        $at = $all.IndexOf($text, $from)
        if ($at -lt 0) { $problems += "did not run (in order): $text" } else { $from = $at + 1 }
    }
    foreach ($text in $NotRan) { if ($all.Contains($text)) { $problems += "ran: $text" } }
    if ($problems) { $script:failures++; Write-Host "FAIL $Name`n  $($problems -join "`n  ")`n$all" }
    else { Write-Host "ok   $Name" }
}

$start = "--user start vigil.service"; $restart = "--user restart vigil.service"; $byHand = "./start.sh -d"
$old = "docker service rm"

Test-Case "service installed: started through systemd only" @{} @{} 0 @($start) @($byHand, $restart, $old)
Test-Case "service active but Vigil dead: restarted" @{ Active = $true } @{} 0 @($start, $restart) @($byHand)
Test-Case "Vigil already up: left alone" @{ Active = $true; Up = $true } @{} 0 @() @($start, $restart, $byHand)
Test-Case "service start fails: reported, not retried" @{ StartFails = $true } @{} 1 @($start) @($restart, $byHand)
Test-Case "no service: start.sh" @{ Service = $false } @{} 0 @($byHand) @($start, $restart)
Test-Case "-Stop with service: service first, then containers" @{ Active = $true; Up = $true } @{ Stop = $true } 0 `
    @("--user stop vigil.service", "./shutdown_all.sh -d") @($start, $byHand)
Test-Case "-Stop without service" @{ Service = $false; Up = $true } @{ Stop = $true } 0 @("./shutdown_all.sh -d") @("--user stop")
Test-Case "-StopRetired stops the old stack" @{} @{ StopRetired = $true } 0 @($old, $start) @($byHand)

if ($failures) { Write-Host "$failures failed"; exit 1 }
exit 0
