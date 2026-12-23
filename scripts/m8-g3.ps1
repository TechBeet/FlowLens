# m8-g3.ps1 - one command for everything after the G0 reboot:
# load the driver under Verifier -> exercise it for an hour -> read the
# violations -> start the72h lifecycle soak (plan W3/G3; the sequence
# ROADMAP P2 spells out).
#
# !!! DO NOT RUN ON A MACHINE THAT MUST STAY ONLINE (2026-12-23) !!!
# The Verifier + testsigning preconditions of this script broke networking
# on the dev machine (Verifier0x209bf on ALL drivers drags the network
# stack down) and the user has ruled: never enter debug mode again.
# G0/G3 now waits for the R3 signing account - a formally signed driver
# loads in normal mode with no test mode at all; if Verifier is ever used
# then, scope it to flowlens_driver.sys only (never /all).
#
# Prerequisites (already prepared pre-reboot by the g0-prep step):
#   * bcdedit testsigning = Yes   (takes effect at this boot)
#   * verifier flags 0x209BF on flowlens_driver.sys + resetonbootfail
#   * Secure Boot off
#
# Phases (each logged, fail-fast, evidence into -ArchiveDir):
#   load      scripts/m8-g0-load.ps1   (create -> start -> RUNNING -> stop)
#   verify1h  driver loaded under Verifier for -ExerciseMinutes (default60),
#             exercised by repeated load/unload cycles of the callout via
#             m8-g0-load's own loop + a live WFP capture window if the
#             service is installed
#   violations scripts/m8-verifier.ps1 violations  (bugcheck/verifier scan)
#   soak      scripts/m8-lifecycle.ps1 -Hours N    (install -> soak -> uninstall
#             -> archive; -SkipSoak to stop after the violations)
#
# Usage (elevated):
#   .\scripts\m8-g3.ps1                  # full gate: load +1h + violations +72h
#   .\scripts\m8-g3.ps1 -ExerciseMinutes15 -SkipSoak   # quick re-validation

[CmdletBinding()]
param(
    [int]$ExerciseMinutes = 60,
    [double]$SoakHours = 72,
    [switch]$SkipSoak,
    [string]$ArchiveDir
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
if (-not $ArchiveDir) { $ArchiveDir = Join-Path $repo 'lifecycle-archive' }
$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$run = Join-Path $ArchiveDir "g3-$stamp"
New-Item -ItemType Directory -Force -Path $run | Out-Null
$script:steps = @()
function Step([string]$Name, [int]$Exit) {
    $script:steps += "$Name=$Exit"
    Add-Content (Join-Path $run 'g3.log') "$(Get-Date -Format o) $Name exit=$Exit"
    Write-Host "==> $Name exit=$Exit"
    if ($Exit -ne 0) { throw "phase '$Name' failed (exit $Exit)" }
}

# Run a harness script, converting its `throw` into an exit code so
# `Step` records the failure instead of the orchestrator dying first.
function Run-Phase([string]$Script, [string[]]$ScriptArgs, [string]$LogName) {
    $log = Join-Path $run $LogName
    try {
        & $Script @ScriptArgs *>> $log
        return $LASTEXITCODE
    } catch {
        Add-Content $log "THREW: $_"
        return 1
    }
}

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).
        IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'elevated session required (driver load + verifier + soak)'
}

# --- preflight: the pre-reboot preparation must be in effect ---------------
$boot = (& bcdedit /enum '{current}' 2>&1 | Out-String)
if ($boot -notmatch 'testsigning\s+Yes') {
    throw 'testsigning is not Yes on this boot - run the g0-prep step and reboot first'
}
$qs = (& verifier /querysettings 2>&1 | Out-String)
if ($qs -notmatch '0x000209BF') {
    throw 'verifier flags0x209BF are not configured - run scripts/m8-verifier.ps1 configure and reboot first'
}
Add-Content (Join-Path $run 'g3.log') "$(Get-Date -Format o) preflight ok (testsigning + verifier armed)"

# --- phase1: G0 load gate ---------------------------------------------------
Step 'load' (Run-Phase (Join-Path $repo 'scripts\m8-g0-load.ps1') @() 'g0-load.log')

# --- phase2: exercise the driver under Verifier for a while -----------------
# The load script already proved create/start/RUNNING/stop; keep the
# callout path warm with repeated cycles for the configured window so
# Verifier sees sustained activity rather than one shot.
Add-Content (Join-Path $run 'g3.log') "$(Get-Date -Format o) exercising under verifier for $ExerciseMinutes min"
$until = (Get-Date).AddMinutes($ExerciseMinutes)
$cycles = 0
while ((Get-Date) -lt $until) {
    $cycleExit = Run-Phase (Join-Path $repo 'scripts\m8-g0-load.ps1') @() 'exercise.log'
    if ($cycleExit -ne 0) { Step "exercise-cycle-$cycles" $cycleExit }
    $cycles++
    Start-Sleep -Seconds 20
}
Add-Content (Join-Path $run 'g3.log') "$(Get-Date -Format o) exercise cycles=$cycles"
if ($cycles -lt 1) { throw 'no exercise cycle ran' }

# --- phase3: violations ------------------------------------------------------
Step 'violations' (Run-Phase (Join-Path $repo 'scripts\m8-verifier.ps1') @('violations') 'verifier-violations.log')

if ($SkipSoak) {
    Set-Content (Join-Path $run 'VERDICT.txt') "G3 (no soak): PASS`nsteps: $($steps -join ' ')"
    Write-Host "G3 without soak: PASS -> $run"
    exit 0
}

# --- phase4: the72h lifecycle (install -> soak -> uninstall -> archive) ------
Step "lifecycle-$SoakHours" (Run-Phase (Join-Path $repo 'scripts\m8-lifecycle.ps1') @('-Hours', "$SoakHours", '-ArchiveRoot', (Join-Path $ArchiveDir 'lifecycle')) 'lifecycle.log')

Set-Content (Join-Path $run 'VERDICT.txt') "G3: PASS`nexercise cycles: $cycles`nsoak: $SoakHours h`nsteps: $($steps -join ' ')"
Write-Host "G3: PASS -> $run"
exit 0
