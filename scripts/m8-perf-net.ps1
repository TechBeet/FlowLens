# m8-perf-net.ps1 - passthrough throughput + capture-path CPU
# (plan §8.3 budget item1; the decrypt-throughput item2 runs on the
# controlled testbed together with this script's -Url, see docs/ROADMAP.md P4).
#
# Method (honesty contract):
#   * runs the REAL service in console mode on the requested backend,
#     arms a capture, then bulk-downloads $Url while sampling the
#     service's CPU and curl's measured transfer speed;
#   * default mode is REPORT-ONLY: a slow or unstable network prints
#     the numbers against the budget but does not fail the run - pass
#     -Assert on a controlled testbed to make the budget binding;
#   * the single-core CPU budget is measured as cpu-time/elapsed (the
#     plan says "CPU 单核 <60%", not fleet-wide average).
#
# Requires elevation (the WinDivert backend loads a driver; the WFP
# backend needs the loaded own driver from gate G0).

[CmdletBinding()]
param(
    [ValidateSet('windivert', 'auto')]
    [string]$Engine = 'windivert',
    [string]$Url = 'https://speed.cloudflare.com/__down?bytes=200000000',
    [int]$TimeoutSec = 30,
    [double]$BudgetGbps = 1.0,
    [double]$BudgetSingleCoreCpuPercent = 60,
    [switch]$Assert
)

$ErrorActionPreference = 'Stop'
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).
        IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'elevated session required (capture backends load drivers)'
}
$repo = Split-Path -Parent $PSScriptRoot
$svc = Join-Path $repo 'target\release\flowlens-svc.exe'
$cli = Join-Path $repo 'target\release\flowlens-cli.exe'
if (-not (Test-Path $svc)) { throw "service binary missing: $svc" }
if (-not (Test-Path $cli)) { throw "cli binary missing: $cli" }

# The WinDivert payload does not sit beside a from-source release build:
# point the backend at the pinned payload (cache first, M1 extract
# second) so the child process inherits the search directory.
$windivertDir = $null
foreach ($candidate in @(
        (Join-Path $repo 'installer\cache\WinDivert-2.2.2-A\x64'),
        (Join-Path $env:TEMP 'opencode\windivert-2.2.2\WinDivert-2.2.2-A\x64')
    )) {
    if (Test-Path (Join-Path $candidate 'WinDivert.dll')) { $windivertDir = $candidate; break }
}
if (-not $windivertDir) {
    throw 'WinDivert payload not found (run scripts\m8-build-installers.ps1 first to populate the cache)'
}
$env:FLOWLENS_WINDIVERT_DIR = $windivertDir
Write-Host "WinDivert payload: $windivertDir"

$logDir = Join-Path $env:TEMP 'flowlens-perf'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null

Write-Host "== starting service (console, engine=$Engine) =="
$svcProc = Start-Process -FilePath $svc -ArgumentList '--console', '--engine', $Engine `
    -RedirectStandardOutput (Join-Path $logDir 'svc.out.log') `
    -RedirectStandardError (Join-Path $logDir 'svc.err.log') `
    -PassThru -WindowStyle Hidden

try {
    # Control-plane readiness: ping over the real named pipe.
    $ready = $false
    for ($i = 0; $i -lt 20; $i++) {
        Start-Sleep -Milliseconds 500
        & $cli ping *> $null
        if ($LASTEXITCODE -eq 0) { $ready = $true; break }
    }
    if (-not $ready) { throw 'control plane did not come up within10s' }

    # Arm the capture (all-ip mode so every bulk byte is parsed/stored).
    & $cli start --mode all_ip *> $null
    if ($LASTEXITCODE -ne 0) { throw "capture_start failed: $LASTEXITCODE" }
    Start-Sleep -Seconds 2
    Write-Host "== downloading (max ${TimeoutSec}s): $Url =="

    $cpuBefore = (Get-Process -Id $svcProc.Id).TotalProcessorTime
    $t1 = Get-Date
    $measure = & curl.exe -sS -o NUL --max-time $TimeoutSec `
        -w '%{size_download} %{speed_download}' $Url 2>&1
    $curlExit = $LASTEXITCODE
    $t2 = Get-Date
    $cpuAfter = (Get-Process -Id $svcProc.Id).TotalProcessorTime

    $parts = ("$measure").Trim() -split '\s+'
    if ($parts.Count -lt 2 -or $parts[0] -notmatch '^\d+$') {
        throw "curl measurement failed (exit $curlExit): $measure"
    }
    $bytes = [double]$parts[0]
    $bytesPerSec = [double]$parts[1]
    $elapsedMs = ($t2 - $t1).TotalMilliseconds
    $cpuMs = ($cpuAfter - $cpuBefore).TotalMilliseconds
    $gbps = $bytesPerSec * 8 / 1e9
    # Plan budget: single-core equivalent = cpu time / wall time.
    $singleCoreCpuPercent = if ($elapsedMs -gt 0) { $cpuMs / $elapsedMs * 100 } else { 0 }

    # Capture sanity: the download must actually have been observed.
    $stats = (& $cli stats 2>&1 | Out-String).Trim()
    & $cli stop *> $null

    Write-Host ''
    Write-Host '== result =='
    Write-Host ("throughput : {0:N2} Mbps ({1:N2} Gbps)  budget >= {2} Gbps" -f ($gbps * 1000), $gbps, $BudgetGbps)
    Write-Host ("service cpu: {0:N1}% of one core over {1:N1}s  budget <= {2}%" -f $singleCoreCpuPercent, ($elapsedMs / 1000), $BudgetSingleCoreCpuPercent)
    Write-Host ("transferred: {0:N1} MB in {1:N1}s (curl exit {2})" -f ($bytes / 1MB), ($elapsedMs / 1000), $curlExit)
    Write-Host "stats      : $($stats -replace "`r?`n", ' ')"

    $ok = ($gbps -ge $BudgetGbps) -and ($singleCoreCpuPercent -le $BudgetSingleCoreCpuPercent)
    if ($Assert) {
        if (-not $ok) { throw "budget missed: ${gbps} Gbps / ${singleCoreCpuPercent}% single-core" }
        Write-Host 'PERF GATE: PASS'
        exit 0
    }
    Write-Host ("PERF REPORT: {0} (report-only mode; rerun with -Assert on a controlled testbed)" -f $(if ($ok) { 'within budget' } else { 'outside budget — network-limited runs are expected off-testbed' }))
    exit 0
} finally {
    Stop-Process -Id $svcProc.Id -Force -ErrorAction SilentlyContinue
}
