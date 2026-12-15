# M0 end-to-end smoke: run the console service, ping/status via the real
# named pipe with the CLI, then stop the service.
# Usage: powershell -ExecutionPolicy Bypass -File scripts/m0-smoke.ps1

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$svcExe = Join-Path $root 'target\debug\flowlens-svc.exe'
$cliExe = Join-Path $root 'target\debug\flowlens-cli.exe'

if (-not (Test-Path $svcExe) -or -not (Test-Path $cliExe)) {
    throw "binaries missing; run 'cargo build --workspace' first"
}

$svc = Start-Process -FilePath $svcExe -ArgumentList '--console' -PassThru -NoNewWindow `
    -RedirectStandardError (Join-Path $env:TEMP 'flowlens-m0-svc.err.log')

try {
    # Poll until the control plane answers (service start + pipe creation).
    $deadline = (Get-Date).AddSeconds(10)
    $cliOk = $false
    do {
        Start-Sleep -Milliseconds 200
        & $cliExe ping *> $null
        if ($LASTEXITCODE -eq 0) { $cliOk = $true }
    } until ($cliOk -or ((Get-Date) -gt $deadline))
    if (-not $cliOk) { throw 'service did not answer within 10s' }

    Write-Output '--- flowlens-cli ping ---'
    & $cliExe ping
    if ($LASTEXITCODE -ne 0) { throw 'ping failed' }

    Write-Output '--- flowlens-cli status ---'
    & $cliExe status
    if ($LASTEXITCODE -ne 0) { throw 'status failed' }

    Write-Output 'M0 SMOKE: PASS'
}
finally {
    if (-not $svc.HasExited) { Stop-Process -Id $svc.Id -Force }
}
