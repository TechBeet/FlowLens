# m8-lifecycle.ps1 — the full GA lifecycle gate in one command:
# install -> soak (default72h) -> uninstall -> archive the evidence
# (plan W5 item4: "完整安装 ->72h稳定 -> 卸载" + 日志归档).
#
# Composition of the tested pieces: scripts/m8-installer-e2e.ps1 does
# install/verify, scripts/m8-soak.ps1 does the stability watch, and the
# uninstall + residue check closes the loop. Everything (install state,
# soak log/report, verifier snapshot, uninstall verdict) is copied into
# one timestamped archive directory for the release record.
#
# Prerequisites (external, gate G0): the driver must load
# (scripts/m8-g0-load.ps1 + testsigning) or the soak's driver-liveness
# check fails honestly. Run elevated.
#
# Usage:
#   .\scripts\m8-lifecycle.ps1 -Hours 72
#   .\scripts\m8-lifecycle.ps1 -Hours 1 -Package dist\FlowLens-0.1.0-x64.msi

[CmdletBinding()]
param(
    [double]$Hours = 72,
    [string]$Package = (Join-Path (Split-Path -Parent $PSScriptRoot) 'dist\FlowLens-0.1.0-x64-setup.exe'),
    [string]$ArchiveRoot,
    # Passed through to the soak's driver-liveness check. The strict
    # default (`flowlens*`) is the gate's meaning: a soak without OUR
    # driver running fails honestly. Hosts without the driver loaded
    # (wrapper smoke before G0) pass '*' explicitly.
    [string]$SoakDriverPattern = 'flowlens*'
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
if (-not $ArchiveRoot) { $ArchiveRoot = Join-Path $repo 'lifecycle-archive' }

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).
        IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'elevated session required (install + soak + uninstall)'
}
if (-not (Test-Path $Package)) { throw "package not found: $Package" }

$stamp = Get-Date -Format 'yyyyMMdd-HHmmss'
$archive = Join-Path $ArchiveRoot $stamp
New-Item -ItemType Directory -Force -Path $archive | Out-Null
$script:steps = @()
function Step([string]$Name, [int]$Exit) {
    $script:steps += "$Name=$Exit"
    Add-Content (Join-Path $archive 'lifecycle.log') "$(Get-Date -Format o) $Name exit=$Exit"
}

$channel = if ([IO.Path]::GetExtension($Package) -eq '.msi') { 'msi' } else { 'nsis' }
Write-Host "== lifecycle: install ($channel) =="
& (Join-Path $PSScriptRoot 'm8-installer-e2e.ps1') -Channel $channel -Package $Package
Step 'install-verify-uninstall-e2e' $LASTEXITCODE
if ($LASTEXITCODE -ne 0) { throw 'install phase failed' }

# Re-install for the soak window (the E2E above uninstalled again).
Write-Host "== lifecycle: install for soak =="
if ($channel -eq 'msi') {
    $p = Start-Process msiexec -ArgumentList @('/i', $Package, '/qn', '/norestart') -Wait -PassThru
} else {
    $p = Start-Process $Package -ArgumentList @('/S') -Wait -PassThru
}
Step 'reinstall' $p.ExitCode
if ($p.ExitCode -ne 0) { throw 'reinstall failed' }

Write-Host "== lifecycle: soak $Hours h =="
& (Join-Path $PSScriptRoot 'm8-soak.ps1') -Hours $Hours `
    -DriverPattern $SoakDriverPattern `
    -LogPath (Join-Path $archive 'soak.log') `
    -ReportPath (Join-Path $archive 'soak-report.txt')
Step 'soak' $LASTEXITCODE
$soakExit = $LASTEXITCODE

Write-Host "== lifecycle: uninstall =="
if ($channel -eq 'msi') {
    $p = Start-Process msiexec -ArgumentList @('/x', $Package, '/qn', '/norestart') -Wait -PassThru
} else {
    $un = Join-Path ${env:ProgramFiles} 'FlowLens\Uninstall.exe'
    $p = if (Test-Path $un) { Start-Process $un -ArgumentList '/S' -Wait -PassThru } else { $null }
}
$unExit = if ($p) { $p.ExitCode } else { 1 }
Step 'uninstall' $unExit
$residue = (Test-Path (Join-Path ${env:ProgramFiles} 'FlowLens')) -or
    [bool](Get-Service FlowLensSvc -ErrorAction SilentlyContinue)
if ($residue) { Add-Content (Join-Path $archive 'lifecycle.log') 'RESIDUE: install remains after uninstall' }
Step 'residue-free' ([int]$residue)

# Verifier snapshot for the archive (works unconfigured too: "no drivers").
& verifier /query *> (Join-Path $archive 'verifier-query.txt')

$steps | ForEach-Object { Add-Content (Join-Path $archive 'lifecycle.log') "step $_" }
$failed = $steps | Where-Object { $_ -notmatch '=0$' }
$verdict = if ($failed -or $residue) { 'FAIL' } else { 'PASS' }
Set-Content (Join-Path $archive 'VERDICT.txt') @"
FlowLens lifecycle gate ($stamp)
package: $Package
soak:    $Hours h (exit $soakExit)
steps:   $($steps -join ' ')
verdict: $verdict
"@
Write-Host "lifecycle $verdict -> $archive"
if ($verdict -eq 'FAIL') { exit 1 }
exit 0
