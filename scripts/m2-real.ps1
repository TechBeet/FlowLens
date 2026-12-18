<#
.SYNOPSIS
  M2 real-machine capture test (W5): real WinDivert driver, real traffic.

.DESCRIPTION
  The WinDivert driver needs administrator rights, so this script
  self-elevates (approve the UAC prompt). The elevated run then:
    1. starts flowlens-svc with the real engine (--engine windivert)
    2. launches flowlens-ui in replay-wait mode against the live capture
       (no mock script: rows must come from the wire)
    3. generates real traffic: curl against a plaintext-HTTP URL plus the
       default browser
    4. asserts rows landed in the virtualized table (connection, http with
       detail, rendered DOM window)
    5. stops everything; report lands in %TEMP%\flowlens-m2\real-report.json
  Exit codes: 0 = PASS, 1 = assertions failed, 2 = blocked (no elevation).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts/m2-real.ps1
#>
param(
    [string]$WinDivertDir = "",
    [string]$Url = "http://example.com/",
    [switch]$SkipBuild
)

$ErrorActionPreference = "Continue"
$root = Split-Path -Parent $PSScriptRoot
$outDir = Join-Path $env:TEMP "flowlens-m2"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

$uiExe = Join-Path $root "target\debug\flowlens-ui.exe"
$svcExe = Join-Path $root "target\debug\flowlens-svc.exe"
$cliExe = Join-Path $root "target\debug\flowlens-cli.exe"

function Write-Step([string]$text) { Write-Host "== $text" -ForegroundColor Cyan }

function Test-IsAdministrator {
    ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
    ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# ------------------------------------------------- locate WinDivert (x64)
function Find-WinDivertDir {
    if ($WinDivertDir) { return $WinDivertDir }
    if ($env:FLOWLENS_WINDIVERT_DIR -and
        (Test-Path (Join-Path $env:FLOWLENS_WINDIVERT_DIR "WinDivert.dll"))) {
        return $env:FLOWLENS_WINDIVERT_DIR
    }
    $dll = Get-ChildItem -Path $env:TEMP -Filter "WinDivert.dll" -Recurse -Depth 5 `
        -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match '\\x64\\' } |
        Select-Object -First 1
    if ($dll) { return $dll.DirectoryName }
    return ""
}

$WinDivertDir = Find-WinDivertDir
if (-not $WinDivertDir -or -not (Test-Path (Join-Path $WinDivertDir "WinDivert.dll"))) {
    Write-Host "M2 REAL: BLOCKED - WinDivert 2.2.x x64 directory not found (pass -WinDivertDir)" -ForegroundColor Red
    exit 2
}

# ------------------------------------------------------- build (before UAC)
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

# ---------------------------------------------------------- self-elevate
if (-not (Test-IsAdministrator)) {
    Write-Step "requesting elevation (approve the UAC prompt)"
    $argList = @(
        "-ExecutionPolicy", "Bypass", "-File", "`"$PSCommandPath`"",
        "-WinDivertDir", "`"$WinDivertDir`"",
        "-Url", "`"$Url`""
    )
    # The parent already built; never rebuild as admin (that would leave
    # target/ files owned by the elevated user).
    $argList += "-SkipBuild"
    try {
        $proc = Start-Process -FilePath "powershell.exe" -ArgumentList $argList `
            -Verb RunAs -PassThru -Wait
        exit $proc.ExitCode
    } catch {
        Write-Host "M2 REAL: BLOCKED - elevation declined: $($_.Exception.Message)" -ForegroundColor Red
        exit 2
    }
}

# ------------------------------------------------- elevated run from here
Write-Step "starting service (console, real WinDivert engine)"
$svcLog = Join-Path $outDir "svc-real.log"
$env:FLOWLENS_WINDIVERT_DIR = $WinDivertDir
$svc = Start-Process -FilePath $svcExe -ArgumentList "--console", "--engine", "windivert" `
    -PassThru -NoNewWindow -RedirectStandardError $svcLog -RedirectStandardOutput "$svcLog.out"
try {
    $deadline = (Get-Date).AddSeconds(30)
    $ready = $false
    do {
        Start-Sleep -Milliseconds 300
        & $cliExe ping *> $null
        if ($LASTEXITCODE -eq 0) { $ready = $true }
    } until ($ready -or ((Get-Date) -gt $deadline))
    if (-not $ready) { throw "service did not answer ping within 30s (log: $svcLog)" }

    Write-Step "starting UI probe (live capture, no script)"
    $reportPath = Join-Path $outDir "real-report.json"
    Remove-Item $reportPath -ErrorAction SilentlyContinue
    $env:FLOWLENS_PROBE = "replay"
    $env:FLOWLENS_PROBE_OUT = $reportPath
    $env:FLOWLENS_PROBE_EXIT = "1"
    $env:FLOWLENS_PROBE_SCRIPT = ""
    $uiProc = Start-Process -FilePath $uiExe -PassThru `
        -RedirectStandardOutput (Join-Path $outDir "real.stdout.log") `
        -RedirectStandardError (Join-Path $outDir "real.stderr.log")

    Write-Step "generating real traffic ($Url + default browser)"
    # The replay probe polls for up to 15s after its capture_start; keep
    # traffic flowing across that window.
    $trafficScript = @"
`$u = '$Url'
for (`$i = 0; `$i -lt 6; `$i++) {
    curl.exe -s -o NUL --max-time 5 `$u
    Start-Sleep -Milliseconds 700
}
Start-Process `$u
"@
    $trafficProc = Start-Process -FilePath "powershell.exe" `
        -ArgumentList @("-NoProfile", "-Command", $trafficScript) -PassThru -WindowStyle Hidden

    $null = $uiProc.WaitForExit(90000)
    if (-not $uiProc.HasExited) {
        Stop-Process -Id $uiProc.Id -Force
        throw "UI probe hung"
    }
    if (-not $trafficProc.HasExited) {
        Stop-Process -Id $trafficProc.Id -Force -ErrorAction SilentlyContinue
    }
    Remove-Item Env:FLOWLENS_PROBE, Env:FLOWLENS_PROBE_OUT, Env:FLOWLENS_PROBE_EXIT, `
        Env:FLOWLENS_PROBE_SCRIPT -ErrorAction SilentlyContinue

    if (-not (Test-Path $reportPath)) {
        throw "UI probe wrote no report (see $outDir\real.stderr.log)"
    }
    $report = Get-Content $reportPath -Raw | ConvertFrom-Json

    Write-Host ""
    Write-Host "---- M2 real-machine summary ----"
    "rows : store={0} connection={1} http={2} closed={3} detail={4} rendered={5} ({6} ms)" -f `
        $report.storeRows, $report.connectionRows, $report.httpRows, $report.closedRows, `
        $report.detailRows, $report.renderedRows, $report.elapsedMs | Write-Host
    "hosts: {0}" -f ($report.httpHosts -join ", ") | Write-Host

    $ok = $true
    if ([int]$report.storeRows -lt 3) { Write-Host "FAIL: too few table rows" -ForegroundColor Red; $ok = $false }
    if ([int]$report.connectionRows -lt 1) { Write-Host "FAIL: no connection row" -ForegroundColor Red; $ok = $false }
    if ([int]$report.httpRows -lt 1) { Write-Host "FAIL: no http row from real traffic" -ForegroundColor Red; $ok = $false }
    if ([int]$report.detailRows -lt 1) { Write-Host "FAIL: http row without detail" -ForegroundColor Red; $ok = $false }
    if ([int]$report.renderedRows -lt 1) { Write-Host "FAIL: table rendered no rows" -ForegroundColor Red; $ok = $false }
    if ($report.httpHosts -notcontains "example.com") {
        Write-Host "FAIL: expected an example.com http row, got: $($report.httpHosts -join ', ')" -ForegroundColor Red
        $ok = $false
    }

    if ($ok) { Write-Host "M2 REAL: PASS" -ForegroundColor Green } else { Write-Host "M2 REAL: FAIL" -ForegroundColor Red }
    if (-not $ok) { exit 1 }
}
finally {
    Remove-Item Env:FLOWLENS_WINDIVERT_DIR -ErrorAction SilentlyContinue
    if ($svc -and -not $svc.HasExited) { Stop-Process -Id $svc.Id -Force -ErrorAction SilentlyContinue }
}