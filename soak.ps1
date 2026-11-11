<#
ultrafast elevated soak - live end-to-end test against scratch fixtures.

Drives the real engine against a synthetic blocks.txt and a scratch state
file (the --state/--events/--seed flags), asserting firewall rules, the
activity stream, both sync directions, gates, the blocked-attempt probe,
crash reconcile, and --stop. It NEVER touches your real
%LOCALAPPDATA%\ultrafast state, and refuses to run if real UF-BLOCK rules
are already registered (stop the tray app first).

Usage, from an ADMIN PowerShell:
    powershell -ExecutionPolicy Bypass -File soak.ps1 [-Cli <path\to\ultrafast-cli.exe>]

Exit code = number of failed tests (0 = soak clean).
Everything the soak produces lands in %TEMP%\ultrafast-soak for inspection.
#>
param(
    [string]$Cli = (Join-Path $PSScriptRoot "ultrafast-cli.exe")
)

$ErrorActionPreference = "Stop"
$script:failures = 0

function Pass([string]$n) { Write-Host ("[PASS] " + $n) -ForegroundColor Green }
function Fail([string]$n, [string]$why) {
    Write-Host ("[FAIL] " + $n + " - " + $why) -ForegroundColor Red
    $script:failures++
}
function Info([string]$n) { Write-Host ("[info] " + $n) -ForegroundColor DarkGray }

# -- pre-flight -------------------------------------------------------------

$ident = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($ident)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Host "refused: the soak needs an elevated PowerShell (the firewall is machine state)" -ForegroundColor Red
    exit 2
}
if (-not (Test-Path $Cli)) {
    Write-Host ("refused: cli not found: " + $Cli + "  (pass -Cli <path-to-ultrafast-cli.exe>)") -ForegroundColor Red
    exit 2
}
$preexisting = @(Get-NetFirewallRule -DisplayName "UF-BLOCK *" -ErrorAction SilentlyContinue)
if ($preexisting.Count -gt 0) {
    Write-Host ("refused: " + $preexisting.Count + " real UF-BLOCK rule(s) already registered - stop the running ultrafast (tray -> Stop) before soaking") -ForegroundColor Red
    exit 2
}

# -- fixtures (RFC 5737/5737 test ranges: unroutable documentation IPs) ------

$dir = Join-Path $env:TEMP "ultrafast-soak"
Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Path $dir | Out-Null
$state  = Join-Path $dir "soak-state.json"
$events = Join-Path $dir "soak-events.jsonl"
$seedF  = Join-Path $dir "blocks.txt"
$elog   = Join-Path $dir "engine-out.log"

$ip1 = "192.0.2.10"      # fixture, seeded
$ip2 = "192.0.2.11"      # fixture, later revoked
$ip3 = "192.0.2.12"      # fixture, added mid-soak
$ipUser = "198.51.100.7" # user block, must outrank the sync

function SeedLine([string]$ip) {
    "v3|ip|$ip|2026-11-11T00:00:00Z|svchost||soak-test|monitor|soak|on|2026-11-11T00:00:00Z"
}
function OffLine([string]$ip) {
    "v3|ip|$ip|2026-11-11T00:00:00Z|svchost||soak-test|monitor|soak|off|2026-11-11T00:00:00Z"
}

function UfRules { @(Get-NetFirewallRule -DisplayName "UF-BLOCK *" -ErrorAction SilentlyContinue) }
function HasRule([string]$ip) {
    [bool](Get-NetFirewallRule -DisplayName ("UF-BLOCK " + $ip) -ErrorAction SilentlyContinue)
}
function EventHas([string]$pattern) {
    (Test-Path $events) -and ((Select-String -Path $events -Pattern $pattern -Quiet) -eq $true)
}
function Wait-For([int]$seconds, [scriptblock]$cond) {
    $deadline = (Get-Date).AddSeconds($seconds)
    while ((Get-Date) -lt $deadline) {
        if (& $cond) { return $true }
        Start-Sleep -Milliseconds 500
    }
    return (& $cond)
}

$engine = $null
function Start-Engine([switch]$NoSync, [string]$FaultIp = "") {
    $cliArgs = @("--enforce", "--interval", "1",
                 "--state", $state, "--events", $events, "--seed", $seedF)
    if (-not $NoSync) { $cliArgs = @("--from-autocommand") + $cliArgs }
    if ($FaultIp -ne "") { $cliArgs = $cliArgs + @("--fault-inject", $FaultIp) }
    $engine = Start-Process -FilePath $Cli -ArgumentList $cliArgs -WindowStyle Hidden `
        -RedirectStandardOutput $elog -RedirectStandardError ($elog + ".err") -PassThru
    return $engine
}
function Kill-Engine {
    if ($engine -and -not $engine.HasExited) { Stop-Process -Id $engine.Id -Force }
    Start-Sleep -Milliseconds 500
}

# -- T1: first sync -----------------------------------------------------------

@((SeedLine $ip1), (SeedLine $ip2)) | Set-Content -Path $seedF
$engine = Start-Engine
if (Wait-For 15 { (HasRule $ip1) -and (HasRule $ip2) }) {
    Pass "T1 first sync: $ip1 + $ip2 enforced"
} else {
    Fail "T1 first sync" "rules for the two fixture IPs did not appear within 15 s"
}

# -- T2: sync adds -------------------------------------------------------------

Add-Content -Path $seedF -Value (SeedLine $ip3)
if ((Wait-For 10 { HasRule $ip3 }) -and (EventHas ('"' + $ip3 + '"'))) {
    Pass "T2 sync add: $ip3 enforced + logged"
} else {
    Fail "T2 sync add" "$ip3 rule or event missing"
}

# -- T3: sync removes ----------------------------------------------------------

@((SeedLine $ip1), (SeedLine $ip3)) | Set-Content -Path $seedF   # ip2 revoked
if ((Wait-For 10 { -not (HasRule $ip2) }) -and (EventHas "unblocked in AutoCommand")) {
    Pass "T3 sync remove: $ip2 released + logged"
} else {
    Fail "T3 sync remove" "$ip2 rule still present or event missing"
}

# -- T4: user blocks outrank the sync -----------------------------------------

& $Cli --block-ip $ipUser --note soak --state $state --events $events | Out-Null
if (-not (Wait-For 8 { HasRule $ipUser })) {
    Fail "T4 ownership" "user block $ipUser never enforced"
} else {
    Start-Sleep -Seconds 4   # several sync ticks; fixture never lists it
    if (HasRule $ipUser) {
        Pass "T4 ownership: user block survives syncs"
    } else {
        Fail "T4 ownership" "sync revoked the user's own block"
    }
}

# -- T5: torn write never mass-removes ----------------------------------------

Set-Content -Path $seedF -Value ""   # blank file
Start-Sleep -Seconds 4
if ((HasRule $ip1) -and (HasRule $ip3)) {
    Pass "T5 torn write: blank blocks.txt removed nothing"
} else {
    Fail "T5 torn write" "a blank file revoked seeded blocks"
}

# -- T6: gate cycle --------------------------------------------------------------

@((SeedLine $ip1), (SeedLine $ip3)) | Set-Content -Path $seedF   # healthy again
& $Cli --gate $ip1 --for 1 --state $state --events $events | Out-Null
if (-not (Wait-For 10 { -not (HasRule $ip1) })) {
    Fail "T6 gate cycle" "rule for $ip1 not lifted by --gate"
} else {
    Info "gate open; waiting ~75 s for expiry + auto re-block..."
    if ((Wait-For 100 { HasRule $ip1 }) -and (EventHas "re-blocked")) {
        Pass "T6 gate cycle: lifted, expired, re-blocked + logged"
    } else {
        Fail "T6 gate cycle" "gate did not expire back into a block"
    }
}

# -- T7: blocked-attempt probe ---------------------------------------------------

$socks = New-Object System.Collections.ArrayList
1..3 | ForEach-Object {
    $c = New-Object System.Net.Sockets.TcpClient
    $c.ConnectAsync($ip3, 443) | Out-Null   # fire SYN, leave hanging
    [void]$socks.Add($c)
}
if (Wait-For 20 { EventHas '"kind":"blocked-attempt"' }) {
    Pass "T7 probe: blocked attempt observed in the activity stream"
    if (EventHas '"kind":"auto-gate"') {
        Info "auto-gate fired too (soak console was foreground) - by design"
    } else {
        Info "no auto-gate (probe was not the foreground app) - by design"
    }
} else {
    Fail "T7 probe" "no blocked-attempt event within 20 s"
}
$socks | ForEach-Object { $_.Close() }

# -- T10: CLI <-> engine interop ---------------------------------------------------

& $Cli --pause --for 2 --state $state --events $events | Out-Null
if (Wait-For 10 { (UfRules).Count -eq 0 }) {
    & $Cli --unpause --state $state --events $events | Out-Null
    if (Wait-For 10 { (UfRules).Count -ge 2 }) {
        Pass "T10 interop: pause lifted rules within a tick; resume re-armed"
    } else {
        Fail "T10 interop" "rules did not come back after --unpause"
    }
} else {
    Fail "T10 interop" "--pause did not lift rules while the engine ran"
}

# -- T11: drift - self-heal, then degraded via fault injection ----------
Remove-NetFirewallRule -DisplayName ("UF-BLOCK " + $ip1) -ErrorAction SilentlyContinue
if (Wait-For 10 { HasRule $ip1 }) {
    Pass "T11a self-heal: hand-deleted rule restored within a tick"
} else {
    Fail "T11a self-heal" "rule for $ip1 not re-added after hand deletion"
}

Kill-Engine
$engine = Start-Engine -FaultIp $ip3
if ((Wait-For 25 { EventHas '"kind":"protection-degraded"' }) -and
    (Wait-For 5 { -not (HasRule $ip3) })) {
    Kill-Engine
    $engine = Start-Engine
    if ((Wait-For 20 { EventHas '"kind":"protection-recovered"' }) -and
        (Wait-For 10 { HasRule $ip3 })) {
        Pass "T11b drift detector: degraded under injected fault, recovered after"
    } else {
        Fail "T11b drift detector" "no recovery after the fault cleared"
    }
} else {
    Kill-Engine
    $engine = Start-Engine
    Fail "T11b drift detector" "degraded event or missing rule not observed"
}

# -- T8: crash reconcile + orphan adoption ---------------------------------------

Kill-Engine
Remove-Item -Force $state -ErrorAction SilentlyContinue   # crash + torn state
Info "engine killed, state deleted; UF rules are now orphans"
$engine = Start-Engine -NoSync                            # no sync: pure adoption path
if ((Wait-For 15 { (Test-Path $state) -and (HasRule $ip1) }) -and
    (Select-String -Path $state -Pattern '"Adopted"' -Quiet)) {
    Pass "T8 crash reconcile: orphans adopted, still blocked"
} else {
    Fail "T8 crash reconcile" "rules/state did not converge (or origin not Adopted)"
}

# -- T9: stop ----------------------------------------------------------------------

Kill-Engine
& $Cli --stop --why soak --state $state --events $events | Out-Null
if ((Wait-For 10 { (UfRules).Count -eq 0 }) -and (EventHas "protection STOPPED") -and
    (Select-String -Path $state -Pattern '"blocked"' -Quiet)) {
    Pass "T9 stop: rules lifted, blocked set kept, stop logged"
} else {
    Fail "T9 stop" "rules remain, event missing, or blocked set lost"
}

# -- summary ------------------------------------------------------------------------

Kill-Engine
Write-Host ""
if ($script:failures -eq 0) {
    Write-Host ("SOAK CLEAN - artifacts kept in " + $dir) -ForegroundColor Green
} else {
    Write-Host ($script:failures.ToString() + " test(s) failed - artifacts in " + $dir) -ForegroundColor Red
}
exit $script:failures
