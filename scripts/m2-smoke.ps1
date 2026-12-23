<#
.SYNOPSIS
  M2 end-to-end smoke (W5) - quality gate #6 in docs/M2_PLAN.md.

.DESCRIPTION
  Replays one deterministic HTTP conversation (handshake + GET + response +
  FINs) through the mock engine and asserts it reaches both channels:
    1. CLI  - flowlens-cli capture prints the http event row (host, method,
              status, detail headers/body) as JSONL on stdout.
    2. UI   - flowlens-ui replay probe reports what landed in the
              virtualized table: store rows, http row content, detail
              presence and the rendered DOM window.
  Then re-runs the probe baseline (10k-row fps, gate >= 50 P5).
  Exits 1 when any assertion or gate is missed.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts/m2-smoke.ps1
#>
param(
    [switch]$SkipBuild,
    [int]$FpsRows = 10000,
    [int]$DurationMs = 10000
)

# Native tools write progress to stderr, which PowerShell 5.1 would turn
# into a terminating error under 'Stop'; every step below checks
# $LASTEXITCODE and throws explicitly instead.
$ErrorActionPreference = "Continue"
$root = Split-Path -Parent $PSScriptRoot
$outDir = Join-Path $env:TEMP "flowlens-m2"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

$uiExe = Join-Path $root "target\debug\flowlens-ui.exe"
$svcExe = Join-Path $root "target\debug\flowlens-svc.exe"
$cliExe = Join-Path $root "target\debug\flowlens-cli.exe"

function Write-Step([string]$text) { Write-Host "== $text" -ForegroundColor Cyan }

function Assert-Contains([string]$haystack, [string]$needle, [string]$what) {
    if (-not $haystack.Contains($needle)) {
        throw "$what : expected to find '$needle' in:`n$haystack"
    }
}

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

# --------------------------------------------------------------- replay data
# Byte layout mirrors flowlens_reassembly::ip::ipv4_tcp_packet (checksums
# are not verified by segment_from_ip, so they stay zero).

function New-U16([int]$v) {
    # Unary comma keeps the byte[] from being unrolled on return.
    return , [byte[]]([byte](($v -shr 8) -band 0xFF), [byte]($v -band 0xFF))
}

function New-U32([uint32]$v) {
    return , [byte[]](
        [byte](($v -shr 24) -band 0xFF),
        [byte](($v -shr 16) -band 0xFF),
        [byte](($v -shr 8) -band 0xFF),
        [byte]($v -band 0xFF)
    )
}

function New-TcpPacket {
    param(
        [string]$Src, [string]$Dst,
        [int]$Sport, [int]$Dport,
        [uint32]$Seq, [uint32]$Ack,
        [int]$Flags, [byte[]]$Payload
    )
    if ($null -eq $Payload) { $Payload = [byte[]]::new(0) }
    $total = 20 + 20 + $Payload.Length
    $bytes = New-Object System.Collections.Generic.List[byte]
    # IPv4 header (20 bytes).
    $bytes.Add(0x45); $bytes.Add(0x00)
    $bytes.AddRange((New-U16 $total))
    $bytes.AddRange([byte[]](0x00, 0x00, 0x40, 0x00))
    $bytes.Add(64); $bytes.Add(6)
    $bytes.AddRange([byte[]](0x00, 0x00))
    $bytes.AddRange(([System.Net.IPAddress]::Parse($Src)).GetAddressBytes())
    $bytes.AddRange(([System.Net.IPAddress]::Parse($Dst)).GetAddressBytes())
    # TCP header (20 bytes).
    $bytes.AddRange((New-U16 $Sport))
    $bytes.AddRange((New-U16 $Dport))
    $bytes.AddRange((New-U32 $Seq))
    $bytes.AddRange((New-U32 $Ack))
    $bytes.Add(0x50)           # data offset = 5 words
    $bytes.Add($Flags)
    $bytes.AddRange([byte[]](0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00))
    $bytes.AddRange($Payload)
    return , $bytes.ToArray()
}

function To-Hex([byte[]]$b) {
    return ($b | ForEach-Object { $_.ToString("x2") }) -join ""
}

# Conversation constants (same topology as the pipeline tests).
$clientIp = "10.0.0.1"
$serverIp = "10.0.0.2"
$clientPort = 40000
$serverPort = 80
$clientIsn = 1000
$serverIsn = 5000

$req = [Text.Encoding]::ASCII.GetBytes(
    "GET /smoke HTTP/1.1`r`nHost: smoke.test`r`nUser-Agent: m2-smoke`r`n`r`n")
$resp = [Text.Encoding]::ASCII.GetBytes(
    "HTTP/1.1 200 OK`r`nContent-Type: text/plain`r`nContent-Length: 2`r`n`r`nok")
$reqEnd = $clientIsn + 1 + $req.Length       # next client seq
$respEnd = $serverIsn + 1 + $resp.Length     # next server seq

$packets = @(
    @{ dir = "outbound"; pkt = (New-TcpPacket $clientIp $serverIp $clientPort $serverPort $clientIsn 0 0x02 $null) },
    @{ dir = "inbound";  pkt = (New-TcpPacket $serverIp $clientIp $serverPort $clientPort $serverIsn ($clientIsn + 1) 0x12 $null) },
    @{ dir = "outbound"; pkt = (New-TcpPacket $clientIp $serverIp $clientPort $serverPort ($clientIsn + 1) $serverIsn 0x10 $null) },
    @{ dir = "outbound"; pkt = (New-TcpPacket $clientIp $serverIp $clientPort $serverPort ($clientIsn + 1) $serverIsn 0x18 $req) },
    @{ dir = "inbound";  pkt = (New-TcpPacket $serverIp $clientIp $serverPort $clientPort ($serverIsn + 1) $reqEnd 0x18 $resp) },
    @{ dir = "outbound"; pkt = (New-TcpPacket $clientIp $serverIp $clientPort $serverPort $reqEnd $respEnd 0x11 $null) },
    @{ dir = "inbound";  pkt = (New-TcpPacket $serverIp $clientIp $serverPort $clientPort $respEnd $reqEnd 0x11 $null) }
)

$scriptPath = Join-Path $outDir "http-replay.jsonl"
@($packets | ForEach-Object {
    '{"direction":"' + $_.dir + '","hex":"' + (To-Hex $_.pkt) + '"}'
}) | Set-Content -Path $scriptPath -Encoding ascii
$scriptText = Get-Content $scriptPath -Raw

# ------------------------------------------------------------- service
Write-Step "starting service (console, mock engine)"
$svcLog = Join-Path $outDir "svc.log"
$svc = Start-Process -FilePath $svcExe -ArgumentList "--console", "--engine", "mock" `
    -PassThru -NoNewWindow -RedirectStandardError $svcLog -RedirectStandardOutput "$svcLog.out"
try {
    $deadline = (Get-Date).AddSeconds(15)
    $ready = $false
    do {
        Start-Sleep -Milliseconds 200
        & $cliExe ping *> $null
        if ($LASTEXITCODE -eq 0) { $ready = $true }
    } until ($ready -or ((Get-Date) -gt $deadline))
    if (-not $ready) { throw "service did not answer ping within 15s (log: $svcLog)" }

    # ------------------------------------------------- channel 1: CLI JSONL
    Write-Step "channel 1: flowlens-cli capture (http row over JSONL)"
    $captureOut = & $cliExe capture --script $scriptPath --limit 20 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "capture failed:`n$captureOut" }
    $lines = @($captureOut -split "`r?`n" | Where-Object { $_.Trim().StartsWith('{') })
    Assert-Contains $captureOut '"type":"connection"' "cli connection row"
    Assert-Contains $captureOut '"type":"closed"' "cli closed row"
    $httpLine = $lines | Where-Object { $_ -match '"type"\s*:\s*"http"' } | Select-Object -First 1
    if (-not $httpLine) {
        throw "cli: no http row among $($lines.Count) event lines:`n$captureOut"
    }
    Assert-Contains $httpLine '"host":"smoke.test"' "cli http host"
    Assert-Contains $httpLine '"method":"GET"' "cli http method"
    Assert-Contains $httpLine '"/smoke"' "cli http path"
    Assert-Contains $httpLine '"status":200' "cli http status"
    Assert-Contains $httpLine '"detail"' "cli http detail"
    Assert-Contains $httpLine '"response_body":"ok"' "cli http response body preview"
    Assert-Contains $httpLine '"request_headers"' "cli http request headers"
    $cli = @{ rows = $lines.Count; http = $httpLine }

    # -------------------------------------------------- channel 2: UI table
    Write-Step "channel 2: flowlens-ui replay probe (rows in the table)"
    $replayOut = Join-Path $outDir "replay.json"
    Remove-Item $replayOut -ErrorAction SilentlyContinue
    $env:FLOWLENS_PROBE = "replay"
    $env:FLOWLENS_PROBE_OUT = $replayOut
    $env:FLOWLENS_PROBE_EXIT = "1"
    $env:FLOWLENS_PROBE_SCRIPT = $scriptText
    try {
        $proc = Start-Process -FilePath $uiExe -PassThru `
            -RedirectStandardOutput (Join-Path $outDir "replay.stdout.log") `
            -RedirectStandardError (Join-Path $outDir "replay.stderr.log")
        $null = $proc.WaitForExit(60000)
        if (-not $proc.HasExited) {
            Stop-Process -Id $proc.Id -Force
            throw "replay probe hung"
        }
    }
    finally {
        Remove-Item Env:FLOWLENS_PROBE, Env:FLOWLENS_PROBE_OUT, Env:FLOWLENS_PROBE_EXIT, `
            Env:FLOWLENS_PROBE_SCRIPT -ErrorAction SilentlyContinue
    }
    if (-not (Test-Path $replayOut)) {
        throw "replay probe wrote no report (see $outDir\replay.stderr.log)"
    }
    $replay = Get-Content $replayOut -Raw -Encoding UTF8 | ConvertFrom-Json
    foreach ($field in @("storeRows", "httpRows", "detailRows", "renderedRows")) {
        if ($null -eq $replay.$field) { throw "replay report missing $field" }
    }
    if ([int]$replay.storeRows -lt 10) { throw "ui: expected 10 table rows, got $($replay.storeRows)" }
    if ([int]$replay.connectionRows -lt 1) { throw "ui: no connection row" }
    if ([int]$replay.httpRows -lt 1) { throw "ui: no http row" }
    if ([int]$replay.closedRows -lt 1) { throw "ui: no closed row" }
    if ([int]$replay.detailRows -lt 1) { throw "ui: http row has no detail" }
    if (-not $replay.httpHostOk) { throw "ui: http row host mismatch" }
    if (-not $replay.httpMethodOk) { throw "ui: http row method/path mismatch" }
    if (-not $replay.httpStatusOk) { throw "ui: http row status mismatch" }
    # P6.1: the table must expose the HDP-style14-column contract and the
    # http row must decode into real cell values (not a synthetic blob).
    if ([int]$replay.columnCount -ne 14) { throw "ui: expected14 columns, got $($replay.columnCount)" }
    $cells = $replay.httpCells
    if (-not $cells) { throw "ui: replay report has no httpCells" }
    if ($cells.method -ne "GET") { throw "ui: cell method was '$($cells.method)'" }
    if ($cells.status -ne "200") { throw "ui: cell status was '$($cells.status)'" }
    if (-not "$($cells.url)".Contains("smoke.test")) { throw "ui: cell url was '$($cells.url)'" }
    if (-not "$($cells.type)".Contains("text/plain")) { throw "ui: cell type was '$($cells.type)'" }
    if ($cells.size -eq "—") { throw "ui: cell size was empty" }
    if ([int]$replay.renderedRows -lt 1) { throw "ui: table rendered no rows" }

    # ------------------------------------------------ probe baseline (gate)
    Write-Step "probe baseline: fps $FpsRows rows (gate P5 >= 50)"
    $fpsOut = Join-Path $outDir "fps.json"
    Remove-Item $fpsOut -ErrorAction SilentlyContinue
    $env:FLOWLENS_PROBE = "fps"
    $env:FLOWLENS_PROBE_OUT = $fpsOut
    $env:FLOWLENS_PROBE_EXIT = "1"
    $env:FLOWLENS_PROBE_ROWS = "$FpsRows"
    $env:FLOWLENS_PROBE_DURATION_MS = "$DurationMs"
    try {
        $proc = Start-Process -FilePath $uiExe -PassThru `
            -RedirectStandardOutput (Join-Path $outDir "fps.stdout.log") `
            -RedirectStandardError (Join-Path $outDir "fps.stderr.log")
        $null = $proc.WaitForExit(180000)
        if (-not $proc.HasExited) {
            Stop-Process -Id $proc.Id -Force
            throw "fps probe hung"
        }
    }
    finally {
        Remove-Item Env:FLOWLENS_PROBE, Env:FLOWLENS_PROBE_OUT, Env:FLOWLENS_PROBE_EXIT, `
            Env:FLOWLENS_PROBE_ROWS, Env:FLOWLENS_PROBE_DURATION_MS -ErrorAction SilentlyContinue
    }
    if (-not (Test-Path $fpsOut)) { throw "fps probe wrote no report" }
    $fps = Get-Content $fpsOut -Raw -Encoding UTF8 | ConvertFrom-Json

    # ------------------------------------------------------------- summary
    Write-Host ""
    Write-Host "---- M2 smoke summary ----"
    "CLI : {0} event rows, http host=smoke.test method=GET status=200 detail=ok" -f $cli.rows | Write-Host
    "UI  : storeRows={0} connection={1} http={2} closed={3} detail={4} rendered={5} ({6} ms)" -f `
        $replay.storeRows, $replay.connectionRows, $replay.httpRows, $replay.closedRows, `
        $replay.detailRows, $replay.renderedRows, $replay.elapsedMs | Write-Host
    "base: fps {0} rows P5={1} fps P50={2} fps" -f $fps.rows, $fps.fpsP5, $fps.fpsP50 | Write-Host

    $ok = $true
    if ([double]$fps.fpsP5 -lt 50) {
        Write-Host "GATE FAIL: $FpsRows rows P5 < 50 fps" -ForegroundColor Red
        $ok = $false
    }
    if ($ok) { Write-Host "M2 SMOKE: PASS" -ForegroundColor Green } else { Write-Host "M2 SMOKE: FAIL" -ForegroundColor Red }
    if (-not $ok) { exit 1 }
}
finally {
    if ($svc -and -not $svc.HasExited) { Stop-Process -Id $svc.Id -Force -ErrorAction SilentlyContinue }
}