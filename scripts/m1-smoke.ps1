# M1 end-to-end smoke (no driver, no admin):
#   1. console service with the mock engine on the real named pipe
#   2. control-plane ping/status/stats
#   3. live capture: subscribe -> capture_start -> traffic-event JSONL
#   4. SCM install without admin must fail and leave nothing installed
# Usage: powershell -ExecutionPolicy Bypass -File scripts/m1-smoke.ps1

$ErrorActionPreference = 'Continue'
$root = Split-Path -Parent $PSScriptRoot
$svcExe = Join-Path $root 'target\debug\flowlens-svc.exe'
$cliExe = Join-Path $root 'target\debug\flowlens-cli.exe'
$temp = Join-Path $env:TEMP 'flowlens-m1'
New-Item -ItemType Directory -Force $temp | Out-Null

if (-not (Test-Path $svcExe) -or -not (Test-Path $cliExe)) {
    throw "binaries missing; run 'cargo build --workspace' first"
}

function Assert-Contains([string]$haystack, [string]$needle, [string]$what) {
    if (-not $haystack.Contains($needle)) {
        throw "$what : expected to find '$needle' in output:`n$haystack"
    }
}

# ---------------------------------------------------------------- replay data
$scriptPath = Join-Path $temp 'demo.jsonl'
@(
    '# deterministic replay for the E2E smoke',
    '{"direction":"outbound","hex":"4500003c000000004006b1bd0a0000010a00000201bb0050"}',
    '{"direction":"inbound","hex":"4500002c000000004006b1cd0a0000020a000001005001bb"}',
    '{"direction":"outbound","hex":"deadbeef"}'
) | Set-Content -Path $scriptPath -Encoding ascii

# ------------------------------------------------- 1/2/3: control plane + E2E
$svcLog = Join-Path $temp 'svc.err.log'
$svc = Start-Process -FilePath $svcExe -ArgumentList '--console', '--engine', 'mock' `
    -PassThru -NoNewWindow -RedirectStandardError $svcLog

try {
    $deadline = (Get-Date).AddSeconds(15)
    $cliOk = $false
    do {
        Start-Sleep -Milliseconds 200
        & $cliExe ping *> $null
        if ($LASTEXITCODE -eq 0) { $cliOk = $true }
    } until ($cliOk -or ((Get-Date) -gt $deadline))
    if (-not $cliOk) { throw "service did not answer within 15s (log: $svcLog)" }

    Write-Output '--- flowlens-cli status ---'
    $status = & $cliExe status | Out-String
    Assert-Contains $status '"engine": "mock"' 'status'
    Assert-Contains $status '"running": false' 'status'

    Write-Output '--- flowlens-cli capture (3 replayed packets) ---'
    $captureOut = & $cliExe capture --script $scriptPath --limit 3 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "capture command failed:`n$captureOut" }
    $lines = @($captureOut -split "`r?`n" | Where-Object { $_.Trim().StartsWith('{') })
    if ($lines.Count -ne 3) {
        throw "expected 3 traffic-event lines, got $($lines.Count):`n$captureOut"
    }
    Assert-Contains $lines[0] '"preview_hex":"4500003c' 'first event'
    Assert-Contains $lines[2] '"preview_hex":"deadbeef"' 'third event'
    Assert-Contains $lines[1] '"direction":"inbound"' 'second event direction'

    Write-Output '--- flowlens-cli stats ---'
    $stats = & $cliExe stats | Out-String
    Assert-Contains $stats '"packets": 3' 'stats'

    # ------------------------------------------------- 4: SCM install without admin
    Write-Output '--- flowlens-svc install without admin must fail (rollback) ---'
    $installOut = & $svcExe install --engine mock 2>&1 | Out-String
    if ($LASTEXITCODE -eq 0) {
        # Elevated shell: remove it again so the machine is left clean.
        & $svcExe uninstall | Out-Null
        Write-Output '    (elevated shell: install succeeded, uninstalled again)'
    } else {
        Write-Output "    install failed as expected: $($installOut.Trim())"
    }
    & $svcExe query *> $null
    if ($LASTEXITCODE -eq 0) { throw 'service still registered after a failed install' }
}
finally {
    if (-not $svc.HasExited) { Stop-Process -Id $svc.Id -Force }
}

Write-Output "M1 SMOKE: PASS (logs in $temp)"
