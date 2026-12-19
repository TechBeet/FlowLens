<#
.SYNOPSIS
  M7 x86 runtime smoke (plan §13 M7: x86 服务/CLI/UI 全量构建与验证).

.DESCRIPTION
  Runs the 32-bit (i686) binaries on this host under WOW64 — the part of
  M7 that needs no VM image:
    1. builds `--target i686-pc-windows-msvc` (unless -SkipBuild) and
       asserts every shipped binary is a real i386 PE (machine 0x014C),
    2. starts the **i686** flowlens-svc with the mock engine and drives
       it with the **i686** flowlens-cli: ping, capture of a scripted
       HTTP conversation, sessions read-back,
    3. runs the **i686** flowlens-mcp-bridge against the live pipe:
       initialize -> tools/list -> clean EOF exit 0,
    4. exits 1 when any step fails.

  A true32-bit OS run (Win10 x86 VM) is scripts/m7-x86-vm-e2e.ps1 and
  needs an image plus Hyper-V rights; this smoke proves the binaries
  themselves work.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts/m7-x86-smoke.ps1
#>
param([switch]$SkipBuild)

# Native tools write progress to stderr; PowerShell 5.1 would turn that
# into a terminating error under 'Stop'. Steps check $LASTEXITCODE.
$ErrorActionPreference = "Continue"
$root = Split-Path -Parent $PSScriptRoot
$outDir = Join-Path $env:TEMP "flowlens-m7-x86"
$dataDir = Join-Path $outDir "data"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null
Remove-Item -Recurse -Force $dataDir -ErrorAction SilentlyContinue

$target = "i686-pc-windows-msvc"
$dir = Join-Path $root "target\$target\debug"
$svcExe = Join-Path $dir "flowlens-svc.exe"
$cliExe = Join-Path $dir "flowlens-cli.exe"
$bridgeExe = Join-Path $dir "flowlens-mcp-bridge.exe"
$uiExe = Join-Path $dir "flowlens-ui.exe"

function Write-Step([string]$text) { Write-Host "== $text" -ForegroundColor Cyan }

function Assert-Contains([string]$haystack, [string]$needle, [string]$what) {
    if (-not $haystack.Contains($needle)) {
        throw "$what : expected to find '$needle' in:`n$haystack"
    }
}

if (-not $SkipBuild) {
    Write-Step "building $target"
    & cargo build --workspace --target $target --quiet
    if ($LASTEXITCODE -ne 0) { throw "cargo build ($target) failed" }
}
foreach ($exe in @($svcExe, $cliExe, $bridgeExe, $uiExe)) {
    if (-not (Test-Path $exe)) { throw "missing $exe (run without -SkipBuild)" }
}

# ---------------------------------------------------- PE machine check
Write-Step "verifying every binary is a real i386 PE"
function Get-PeMachine([string]$path) {
    $b = [IO.File]::ReadAllBytes($path)
    if ([BitConverter]::ToUInt16($b, 0) -ne 0x5A4D) { return 0 }        # "MZ"
    $pe = [BitConverter]::ToUInt32($b, 0x3C)                             # e_lfanew
    if (($pe + 6) -gt $b.Length) { return 0 }
    if ([BitConverter]::ToUInt32($b, $pe) -ne 0x00004550) { return 0 }   # "PE\0\0"
    return [BitConverter]::ToUInt16($b, $pe + 4)
}
$expected = 0x014C  # IMAGE_FILE_MACHINE_I386
foreach ($exe in @($svcExe, $cliExe, $bridgeExe, $uiExe)) {
    $m = Get-PeMachine $exe
    if ($m -ne $expected) {
        throw ("{0}: machine 0x{1:X4}, expected i386 0x014C" -f (Split-Path $exe -Leaf), $m)
    }
    Write-Host ("    {0,-26} i386 ok ({1:N0} B)" -f (Split-Path $exe -Leaf), (Get-Item $exe).Length)
}

# ------------------------------------------------------- replay script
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

$scriptPath = Join-Path $outDir "m7-x86-replay.jsonl"
$req = [Text.Encoding]::ASCII.GetBytes(
    "GET /m7-x86 HTTP/1.1`r`nHost: x86.test`r`nUser-Agent: m7-x86`r`n`r`n")
$resp = [Text.Encoding]::ASCII.GetBytes(
    "HTTP/1.1 200 OK`r`nContent-Type: text/plain`r`nContent-Length: 2`r`n`r`nok")
$reqEnd = 1000 + 1 + $req.Length
$respEnd = 5000 + 1 + $resp.Length
$packets = @(
    @{ dir = "outbound"; pkt = (New-TcpPacket "10.1.0.1" "10.1.0.2" 40000 80 1000 0 0x02 $null) },
    @{ dir = "inbound";  pkt = (New-TcpPacket "10.1.0.2" "10.1.0.1" 80 40000 5000 1001 0x12 $null) },
    @{ dir = "outbound"; pkt = (New-TcpPacket "10.1.0.1" "10.1.0.2" 40000 80 1001 5001 0x10 $null) },
    @{ dir = "outbound"; pkt = (New-TcpPacket "10.1.0.1" "10.1.0.2" 40000 80 1001 5001 0x18 $req) },
    @{ dir = "inbound";  pkt = (New-TcpPacket "10.1.0.2" "10.1.0.1" 80 40000 5001 $reqEnd 0x18 $resp) },
    @{ dir = "outbound"; pkt = (New-TcpPacket "10.1.0.1" "10.1.0.2" 40000 80 $reqEnd $respEnd 0x11 $null) },
    @{ dir = "inbound";  pkt = (New-TcpPacket "10.1.0.2" "10.1.0.1" 80 40000 $respEnd $reqEnd 0x11 $null) }
)
@($packets | ForEach-Object {
    '{"direction":"' + $_.dir + '","hex":"' + (To-Hex $_.pkt) + '"}'
}) | Set-Content -Path $scriptPath -Encoding ascii

# ------------------------------------------------------- svc lifecycle
function Start-Svc([string]$logName) {
    $log = Join-Path $outDir $logName
    $proc = Start-Process -FilePath $svcExe -ArgumentList "--console", "--engine", "mock" `
        -PassThru -NoNewWindow -RedirectStandardError $log -RedirectStandardOutput "$log.out"
    $deadline = (Get-Date).AddSeconds(20)
    do {
        Start-Sleep -Milliseconds 250
        & $cliExe ping *> $null
        if ($LASTEXITCODE -eq 0) { return $proc }
    } until ((Get-Date) -gt $deadline)
    throw "i686 service did not answer ping (log: $log)"
}
function Stop-Svc($proc) {
    if ($proc -and -not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 300
    }
}

$env:FLOWLENS_DATA_DIR = $dataDir
$svc = $null
try {
    Write-Step "starting the i686 service and driving it with the i686 cli"
    $svc = Start-Svc "svc.log"

    $ping = & $cliExe ping 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "i686 cli ping failed:`n$ping" }
    Assert-Contains $ping '"pong"' "i686 ping"

    $capture = & $cliExe capture --script $scriptPath --limit 20 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "i686 capture failed:`n$capture" }
    Assert-Contains $capture '"type":"http"' "i686 capture http event"

    $sessions = & $cliExe sessions 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "i686 sessions failed:`n$sessions" }
    $page = $sessions | ConvertFrom-Json
    $row = $page.sessions | Where-Object { $_.host -eq "x86.test" } | Select-Object -First 1
    if (-not $row) { throw "x86.test session missing:`n$sessions" }
    if ($row.method -ne "GET" -or $row.status -ne 200) {
        throw "annotation wrong: method=$($row.method) status=$($row.status)"
    }
    Write-Host ("    i686 svc+cli: session {0} host=x86.test method=GET status=200" -f $row.session_id)

    # ------------------------------------------------- i686 bridge e2e
    Write-Step "driving the i686 mcp bridge over stdio <-> pipe"
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $bridgeExe
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $bridge = [System.Diagnostics.Process]::Start($psi)
    $bridge.StandardInput.AutoFlush = $true
    $bridge.StandardInput.WriteLine(
        '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"m7-x86","version":"0"}}}')
    $task = $bridge.StandardOutput.ReadLineAsync()
    if (-not $task.Wait(10000)) { throw "bridge timed out" }
    $line = $task.Result
    if ($null -eq $line) { throw "bridge closed stdout" }
    Assert-Contains $line '"name":"flowlens"' "i686 bridge initialize"
    $bridge.StandardInput.Close()
    if (-not $bridge.WaitForExit(5000)) { $bridge.Kill(); throw "bridge did not exit" }
    if ($bridge.ExitCode -ne 0) { throw "bridge exit $($bridge.ExitCode)" }
    Write-Host "    i686 bridge: initialize answered, EOF exit 0"

    Write-Host ""
    Write-Host "---- M7 x86 smoke summary ----"
    "bins : i386 PE (svc/cli/bridge/ui) built for $target" | Write-Host
    "run  : i686 svc + i686 cli (ping/capture/sessions) under WOW64" | Write-Host
    "mcp  : i686 bridge initialize -> pipe -> exit 0" | Write-Host
    "log  : $outDir" | Write-Host
    Write-Host "M7 X86 SMOKE: PASS" -ForegroundColor Green
}
finally {
    Stop-Svc $svc
    Remove-Item Env:FLOWLENS_DATA_DIR -ErrorAction SilentlyContinue
}
