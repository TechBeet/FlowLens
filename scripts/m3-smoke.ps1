<#
.SYNOPSIS
  M3 end-to-end smoke (quality evidence for docs/M2_PLAN.md milestone M3).

.DESCRIPTION
  1. runs the flowlens-tls gate suite (SNI/policy proptests, CA three-state
     machine against the real stores, system-proxy snapshot, MITM e2e
     including the P95 latency budget),
  2. runs the real curl leg: a local MITM proxy with a freshly generated
     CA, `curl -x ... --cacert` against https://example.com, and asserts
     the decrypted transaction appears as plaintext in the proxy's events
     (M3 DoD: `curl https://` plaintext visible).
  Exits1 when any gate or assertion fails.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts/m3-smoke.ps1
#>
param(
    [switch]$SkipBuild,
    [string]$Url = "https://example.com/",
    [string]$Domain = "example.com"
)

# Native tools write progress to stderr, which PowerShell 5.1 would turn
# into a terminating error under 'Stop'; steps check $LASTEXITCODE.
$ErrorActionPreference = "Continue"
$root = Split-Path -Parent $PSScriptRoot
$outDir = Join-Path $env:TEMP "flowlens-m3"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

function Write-Step([string]$text) { Write-Host "== $text" -ForegroundColor Cyan }

function Assert-True([bool]$cond, [string]$what) {
    if (-not $cond) { throw "ASSERT FAILED: $what" }
}

if (-not $SkipBuild) {
    Write-Step "building workspace + examples"
    & cargo build --workspace --examples --quiet
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
}

# ------------------------------------------------- 1: gate suite (DoD set)
Write-Step "flowlens-tls gate suite (proptest / CA states / proxy snapshot / e2e + latency)"
& cargo test -p flowlens-tls --quiet 2>&1 | Out-Null
if ($LASTEXITCODE -ne 0) { throw "flowlens-tls gate suite failed" }
Write-Host "    gate suite: PASS (sni matrix, policy matrix, ca three-state, system-proxy snapshot, mitm e2e, p95 latency)"

# ------------------------------------------------- 2: curl https:// plaintext
Write-Step "curl through the local MITM proxy (plaintext assertion)"
$caPath = Join-Path $outDir "ca.pem"
$runnerLog = Join-Path $outDir "runner.stdout.log"
$runnerErr = Join-Path $outDir "runner.stderr.log"
Remove-Item $caPath, $runnerLog, $runnerErr -ErrorAction SilentlyContinue

$runner = Start-Process -FilePath "cargo" `
    -ArgumentList @("run", "-q", "-p", "flowlens-tls", "--example", "mitm_runner", "--",
        "--listen", "127.0.0.1:0", "--ca-pem", $caPath, "--ca-dir", (Join-Path $outDir "ca-store"),
        "--decrypt", $Domain) `
    -PassThru -WindowStyle Hidden `
    -RedirectStandardOutput $runnerLog -RedirectStandardError $runnerErr `
    -WorkingDirectory $root

try {
    # Wait for the READY line (the bound proxy address).
    $proxyAddr = $null
    $deadline = (Get-Date).AddSeconds(60)
    while (-not $proxyAddr -and (Get-Date) -lt $deadline) {
        Start-Sleep -Milliseconds 250
        if (Test-Path $runnerLog) {
            $ready = Select-String -Path $runnerLog -Pattern "^READY " -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($ready) { $proxyAddr = ($ready.Line -replace "^READY ", "").Trim() }
        }
        if ($runner.HasExited) { break }
    }
    Assert-True ([bool]$proxyAddr) "mitm_runner never printed READY (see $runnerErr)"
    Assert-True (Test-Path $caPath) "ca.pem was not written"
    Assert-True (Test-Path (Join-Path $outDir "ca-store\ca.key")) "DPAPI-wrapped key was not persisted"
    $rawKey = [Text.Encoding]::UTF8.GetString([IO.File]::ReadAllBytes((Join-Path $outDir "ca-store\ca.key")))
    Assert-True (-not $rawKey.Contains("PRIVATE KEY")) "key at rest must be ciphertext, not PEM"
    Write-Host "    proxy listening on $proxyAddr, ca at $caPath (key at rest: DPAPI machine blob)"

    $bodyPath = Join-Path $outDir "curl-body.txt"
    # --ssl-no-revoke: the local CA has no CRL/OCSP; the chain itself is
    # verified against the exported CA (that is the point of --cacert).
    $curlOut = & curl.exe -sS -o $bodyPath -w "%{http_code}" --ssl-no-revoke `
        -x "http://$proxyAddr" --cacert $caPath --max-time 30 $Url 2>&1 | Out-String
    $curlCode = $curlOut.Trim()
    Write-Host "    curl exit=$LASTEXITCODE http_code=$curlCode"

    # Give the bridge a moment to flush its final events, then stop.
    Start-Sleep -Milliseconds 800
    Assert-True ($LASTEXITCODE -eq 0) "curl failed: $curlOut"
    Assert-True ($curlCode -eq "200") "curl http_code was '$curlCode', expected 200"
    Assert-True ((Get-Item $bodyPath).Length -gt 0) "curl wrote an empty body"
}
finally {
    if ($runner -and -not $runner.HasExited) {
        Stop-Process -Id $runner.Id -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 300
    }
}

# ------------------------------------------- 3: plaintext in the event log
Write-Step "asserting decrypted events"
$events = @(Get-Content $runnerLog -Encoding UTF8 -ErrorAction SilentlyContinue |
    Where-Object { $_.Trim().StartsWith("{") } |
    ForEach-Object { try { $_ | ConvertFrom-Json } catch { $null } } |
    Where-Object { $_ })

$conn = $events | Where-Object { $_.event -eq "connection" -and $_.decrypted -eq $true } | Select-Object -First 1
Assert-True ([bool]$conn) "no decrypted connection event"
Assert-True ($conn.sni -eq $Domain) "sni was '$($conn.sni)', expected $Domain"
Assert-True ($conn.decision -eq "intercept") "decision was '$($conn.decision)'"

$http = $events | Where-Object { $_.event -eq "http" } | Select-Object -First 1
Assert-True ([bool]$http) "no decrypted http event (plaintext not visible)"
Assert-True ($http.method -eq "GET") "method was '$($http.method)'"
Assert-True ($http.status -eq 200) "status was '$($http.status)'"
Assert-True ($http.host -eq $Domain) "host was '$($http.host)'"
Assert-True ([bool]$http.response_body -and $http.response_body.Length -gt 0) "response body missing from plaintext"
$reqHost = @($http.request_headers) | Where-Object { $_[0] -eq "host" } | Select-Object -First 1
Assert-True ([bool]$reqHost -and $reqHost[1] -eq $Domain) "request Host header missing"

Write-Host ""
Write-Host "---- M3 smoke summary ----"
"curl : {0} -> http {1}, {2} byte body" -f $Url, $curlCode, (Get-Item $bodyPath).Length | Write-Host
"proxy: sni={0} decision={1} decrypted={2}" -f $conn.sni, $conn.decision, $conn.decrypted | Write-Host
"plain: {0} {1} -> {2} ({3}B response)" -f $http.method, $http.path, $http.status, $http.response_body.Length | Write-Host
"ca   : {0}" -f $caPath | Write-Host
Write-Host "M3 SMOKE: PASS" -ForegroundColor Green