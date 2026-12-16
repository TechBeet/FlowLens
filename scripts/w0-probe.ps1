<#
.SYNOPSIS
  W0 probe driver: G0 gate evidence for M2 (see docs/M2_PLAN.md).

.DESCRIPTION
  Runs three measurements against the real desktop shell (Tauri 2 + WebView2)
  and the real named-pipe control plane (mock engine, no driver needed):
    1. fps   - 10k-row virtualized table scroll, P5 fps (DoD >= 50)
    2. fps50 - 50k-row observation baseline (budget section 8.3)
    3. stress- 10k events svc -> pipe -> shell -> webview, zero-loss check

  Every probe writes a JSON report; this script prints them and fails (exit 1)
  when a gate is missed.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts/w0-probe.ps1
#>
param(
    [switch]$SkipBuild,
    [int]$FpsRows = 10000,
    [int]$BaselineRows = 50000,
    [int]$StressEvents = 10000,
    [int]$DurationMs = 10000
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$outDir = Join-Path $env:TEMP "flowlens-w0"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

$uiExe = Join-Path $root "target\debug\flowlens-ui.exe"
$svcExe = Join-Path $root "target\debug\flowlens-svc.exe"
$cliExe = Join-Path $root "target\debug\flowlens-cli.exe"

function Write-Step([string]$text) { Write-Host "== $text" -ForegroundColor Cyan }

if (-not $SkipBuild) {
    Write-Step "building frontend"
    & npm --prefix (Join-Path $root "ui") run build
    if ($LASTEXITCODE -ne 0) { throw "frontend build failed" }
    Write-Step "building workspace"
    & cargo build --workspace --quiet
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
}

foreach ($exe in @($uiExe, $svcExe, $cliExe)) {
    if (-not (Test-Path $exe)) { throw "missing $exe (run without -SkipBuild)" }
}

Write-Step "starting service (console, mock engine)"
$svcLog = Join-Path $outDir "svc.log"
$svc = Start-Process -FilePath $svcExe -ArgumentList "--console", "--engine", "mock" `
    -PassThru -NoNewWindow -RedirectStandardError $svcLog -RedirectStandardOutput "$svcLog.out"
try {
    $ready = $false
    for ($i = 0; $i -lt 50; $i++) {
        Start-Sleep -Milliseconds 200
        & $cliExe ping *> $null
        if ($LASTEXITCODE -eq 0) { $ready = $true; break }
    }
    if (-not $ready) { throw "service never answered ping (see $svcLog)" }

    function Invoke-Probe([string]$name, [hashtable]$envs) {
        $out = Join-Path $outDir "$name.json"
        Remove-Item $out -ErrorAction SilentlyContinue
        Write-Step "probe: $name"
        $psi = @{ FLOWLENS_PROBE_OUT = $out; FLOWLENS_PROBE_EXIT = "1" }
        foreach ($k in $envs.Keys) { $psi[$k] = [string]$envs[$k] }
        foreach ($k in $psi.Keys) { Set-Item -Path "Env:$k" -Value $psi[$k] }
        try {
            $proc = Start-Process -FilePath $uiExe -PassThru `
                -RedirectStandardOutput (Join-Path $outDir "$name.stdout.log") `
                -RedirectStandardError (Join-Path $outDir "$name.stderr.log")
            $null = $proc.WaitForExit(180000)
            if (-not $proc.HasExited) { Stop-Process -Id $proc.Id -Force; throw "${name}: probe hung" }
        }
        finally {
            foreach ($k in $psi.Keys) { Remove-Item "Env:$k" -ErrorAction SilentlyContinue }
        }
        if (-not (Test-Path $out)) {
            throw "${name}: no report written (see $outDir\$name.stderr.log)"
        }
        Get-Content $out -Raw
    }

    $fpsJson = Invoke-Probe "fps" @{
        FLOWLENS_PROBE = "fps"; FLOWLENS_PROBE_ROWS = $FpsRows; FLOWLENS_PROBE_DURATION_MS = $DurationMs
    }
    $fps = $fpsJson | ConvertFrom-Json

    $baseJson = Invoke-Probe "fps50k" @{
        FLOWLENS_PROBE = "fps"; FLOWLENS_PROBE_ROWS = $BaselineRows; FLOWLENS_PROBE_DURATION_MS = $DurationMs
    }
    $base = $baseJson | ConvertFrom-Json

    $stressJson = Invoke-Probe "stress" @{
        FLOWLENS_PROBE = "stress"; FLOWLENS_PROBE_EVENTS = $StressEvents
    }
    $stress = $stressJson | ConvertFrom-Json

    Write-Host ""
    Write-Host "---- W0 probe summary ----"
    "fps  {0} rows: P5={1} fps, P50={2} fps, p95 frame={3} ms" -f $fps.rows, $fps.fpsP5, $fps.fpsP50, $fps.frameMsP95 | Write-Host
    "fps  {0} rows: P5={1} fps, P50={2} fps, p95 frame={3} ms" -f $base.rows, $base.fpsP5, $base.fpsP50, $base.frameMsP95 | Write-Host
    "stress: received {0}/{1} in {2} ms ({3} ev/s), dropped={4}" -f $stress.received, $stress.expected, $stress.elapsedMs, $stress.eventsPerSecond, $stress.dropped | Write-Host

    $ok = $true
    if ([double]$fps.fpsP5 -lt 50) { Write-Host "GATE FAIL: 10k rows P5 < 50 fps" -ForegroundColor Red; $ok = $false }
    if ([int]$stress.received -ne [int]$stress.expected) {
        Write-Host "GATE FAIL: stress lost $($stress.dropped) event(s)" -ForegroundColor Red; $ok = $false
    }
    if ($ok) { Write-Host "W0 PROBE: PASS" -ForegroundColor Green } else { Write-Host "W0 PROBE: FAIL" -ForegroundColor Red }
    if (-not $ok) { exit 1 }
}
finally {
    if ($svc -and -not $svc.HasExited) { Stop-Process -Id $svc.Id -Force -ErrorAction SilentlyContinue }
}
