<#
.SYNOPSIS
  M4 end-to-end smoke (persistence DoD: 重启后会话完整回归).

.DESCRIPTION
  Runs the real service with FLOWLENS_DATA_DIR persistence enabled:
    1. replays one HTTP conversation (handshake + GET + response + FINs)
       through the mock engine and reads it back with `flowlens-cli
       sessions` (host/method/status annotated),
    2. restarts the service over the same data dir and asserts the very
       same session row comes back intact while new captures continue
       numbering past it (ids are never reused),
    3. checks the SQLite database file exists on disk.
  Exits1 when any assertion fails.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts/m4-smoke.ps1
#>
param([switch]$SkipBuild)

# Native tools write progress to stderr, which PowerShell 5.1 would turn
# into a terminating error under 'Stop'; steps check $LASTEXITCODE.
$ErrorActionPreference = "Continue"
$root = Split-Path -Parent $PSScriptRoot
$outDir = Join-Path $env:TEMP "flowlens-m4"
$dataDir = Join-Path $outDir "data"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
Remove-Item -Recurse -Force $dataDir -ErrorAction SilentlyContinue

$svcExe = Join-Path $root "target\debug\flowlens-svc.exe"
$cliExe = Join-Path $root "target\debug\flowlens-cli.exe"

function Write-Step([string]$text) { Write-Host "== $text" -ForegroundColor Cyan }

function Assert-Contains([string]$haystack, [string]$needle, [string]$what) {
    if (-not $haystack.Contains($needle)) {
        throw "$what : expected to find '$needle' in:`n$haystack"
    }
}

if (-not $SkipBuild) {
    Write-Step "building workspace"
    & cargo build --workspace --quiet
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
}
foreach ($exe in @($svcExe, $cliExe)) {
    if (-not (Test-Path $exe)) { throw "missing $exe (run without -SkipBuild)" }
}

# ------------------------------------------------------- replay data
# Byte layout mirrors flowlens_reassembly::ip::ipv4_tcp_packet (checksums
# are not verified by segment_from_ip, so they stay zero).

function New-U16([int]$v) {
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
    $bytes.Add(0x45); $bytes.Add(0x00)
    $bytes.AddRange((New-U16 $total))
    $bytes.AddRange([byte[]](0x00, 0x00, 0x40, 0x00))
    $bytes.Add(64); $bytes.Add(6)
    $bytes.AddRange([byte[]](0x00, 0x00))
    $bytes.AddRange(([System.Net.IPAddress]::Parse($Src)).GetAddressBytes())
    $bytes.AddRange(([System.Net.IPAddress]::Parse($Dst)).GetAddressBytes())
    $bytes.AddRange((New-U16 $Sport))
    $bytes.AddRange((New-U16 $Dport))
    $bytes.AddRange((New-U32 $Seq))
    $bytes.AddRange((New-U32 $Ack))
    $bytes.Add(0x50)
    $bytes.Add($Flags)
    $bytes.AddRange([byte[]](0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00))
    $bytes.AddRange($Payload)
    return , $bytes.ToArray()
}

function To-Hex([byte[]]$b) {
    return ($b | ForEach-Object { $_.ToString("x2") }) -join ""
}

$clientIp = "10.0.0.1"
$serverIp = "10.0.0.2"
$clientPort = 40000
$serverPort = 80
$clientIsn = 1000
$serverIsn = 5000

$req = [Text.Encoding]::ASCII.GetBytes(
    "GET /m4 HTTP/1.1`r`nHost: smoke.test`r`nUser-Agent: m4-smoke`r`n`r`n")
$resp = [Text.Encoding]::ASCII.GetBytes(
    "HTTP/1.1 200 OK`r`nContent-Type: text/plain`r`nContent-Length: 2`r`n`r`nok")
$reqEnd = $clientIsn + 1 + $req.Length
$respEnd = $serverIsn + 1 + $resp.Length

$packets = @(
    @{ dir = "outbound"; pkt = (New-TcpPacket $clientIp $serverIp $clientPort $serverPort $clientIsn 0 0x02 $null) },
    @{ dir = "inbound";  pkt = (New-TcpPacket $serverIp $clientIp $serverPort $clientPort $serverIsn ($clientIsn + 1) 0x12 $null) },
    @{ dir = "outbound"; pkt = (New-TcpPacket $clientIp $serverIp $clientPort $serverPort ($clientIsn + 1) $serverIsn 0x10 $null) },
    @{ dir = "outbound"; pkt = (New-TcpPacket $clientIp $serverIp $clientPort $serverPort ($clientIsn + 1) $serverIsn 0x18 $req) },
    @{ dir = "inbound";  pkt = (New-TcpPacket $serverIp $clientIp $serverPort $clientPort ($serverIsn + 1) $reqEnd 0x18 $resp) },
    @{ dir = "outbound"; pkt = (New-TcpPacket $clientIp $serverIp $clientPort $serverPort $reqEnd $respEnd 0x11 $null) },
    @{ dir = "inbound";  pkt = (New-TcpPacket $serverIp $clientIp $serverPort $clientPort $respEnd $reqEnd 0x11 $null) }
)

$scriptPath = Join-Path $outDir "m4-replay.jsonl"
@($packets | ForEach-Object {
    '{"direction":"' + $_.dir + '","hex":"' + (To-Hex $_.pkt) + '"}'
}) | Set-Content -Path $scriptPath -Encoding ascii

# ------------------------------------------------------- svc lifecycle
function Start-Svc([string]$logName) {
    $log = Join-Path $outDir $logName
    $proc = Start-Process -FilePath $svcExe -ArgumentList "--console", "--engine", "mock" `
        -PassThru -NoNewWindow -RedirectStandardError $log -RedirectStandardOutput "$log.out"
    $deadline = (Get-Date).AddSeconds(15)
    do {
        Start-Sleep -Milliseconds 200
        & $cliExe ping *> $null
        if ($LASTEXITCODE -eq 0) { return $proc }
    } until ((Get-Date) -gt $deadline)
    throw "service did not answer ping (log: $log)"
}

function Stop-Svc($proc) {
    if ($proc -and -not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 300
    }
}

# Persistence must be ON for both service lives.
$env:FLOWLENS_DATA_DIR = $dataDir

$svc = $null
try {
    # ------------------------------------------------- round1: capture
    Write-Step "round1: capture an annotated HTTP conversation"
    $svc = Start-Svc "svc-round1.log"
    $captureOut = & $cliExe capture --script $scriptPath --limit 20 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "capture failed:`n$captureOut" }
    Assert-Contains $captureOut '"type":"http"' "round1 http event"

    $sessions1 = & $cliExe sessions 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "sessions failed:`n$sessions1" }
    $page1 = $sessions1 | ConvertFrom-Json
    $row1 = $page1.sessions | Where-Object { $_.host -eq "smoke.test" } | Select-Object -First 1
    if (-not $row1) { throw "round1: no smoke.test session:`n$sessions1" }
    if ($row1.status -ne 200 -or $row1.method -ne "GET") {
        throw "round1: annotation wrong: status=$($row1.status) method=$($row1.method)"
    }
    $savedId = $row1.session_id
    Write-Host "    session $savedId persisted (host=smoke.test method=GET status=200)"

    # ------------------------------------- round2: restart, full recovery
    # The pipeline (and therefore the restore) is created per capture, so
    # the check runs after the first post-restart capture.
    Write-Step "round2: restart the service over the same data dir"
    Stop-Svc $svc
    $svc = Start-Svc "svc-round2.log"

    $capture2 = & $cliExe capture --script $scriptPath --limit 20 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "capture after restart failed:`n$capture2" }

    $sessions2 = & $cliExe sessions 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "sessions after restart failed:`n$sessions2" }
    $page2 = $sessions2 | ConvertFrom-Json
    $back = $page2.sessions | Where-Object { $_.session_id -eq $savedId } | Select-Object -First 1
    if (-not $back) {
        throw "restart regression: session $savedId missing after restart:`n$sessions2"
    }
    if ($back.host -ne "smoke.test" -or $back.status -ne 200 -or $back.method -ne "GET") {
        throw "restart regression: row changed: host=$($back.host) status=$($back.status)"
    }
    if ($back.state -ne "closed") {
        throw "restart regression: state=$($back.state)"
    }
    Write-Host "    session $savedId restored intact after restart"

    # New captures continue numbering past the restored rows (ids are
    # never reused) and do not clobber them.
    $stillThere = $page2.sessions | Where-Object { $_.session_id -eq $savedId }
    if (-not $stillThere) { throw "restored row was clobbered by the new capture" }
    $newIds = @($page2.sessions | Where-Object { $_.session_id -gt $savedId })
    if ($newIds.Count -lt 1) { throw "new capture did not get fresh ids" }
    Write-Host "    new sessions continue at id $($newIds[0].session_id) (restored row kept)"

    # ------------------------------------------------- artifacts
    $dbPath = Join-Path $dataDir "sessions.db"
    if (-not (Test-Path $dbPath)) { throw "sessions.db was not written" }
    $dbSize = (Get-Item $dbPath).Length
    if ($dbSize -le 0) { throw "sessions.db is empty" }
    Write-Host "    database: $dbPath ($dbSize bytes)"

    Write-Host ""
    Write-Host "---- M4 smoke summary ----"
    "rows : session $savedId survived restart, new ids continue at $($newIds[0].session_id)" | Write-Host
    "http : host=smoke.test method=GET status=200 (annotated + persisted)" | Write-Host
    "db   : $dbPath ($dbSize bytes)" | Write-Host
    Write-Host "M4 SMOKE: PASS" -ForegroundColor Green
}
finally {
    Stop-Svc $svc
    Remove-Item Env:FLOWLENS_DATA_DIR -ErrorAction SilentlyContinue
}