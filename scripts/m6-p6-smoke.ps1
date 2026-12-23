<#
.SYNOPSIS
  P6.6 end-to-end smoke: 真机"装 CA -> 解密 HTTPS -> UI 显示完整请求"
  (quality gate for docs/ROADMAP.md section 8, P6.6).

.DESCRIPTION
  Three legs, all against real artifacts on this machine:
    1. 装 CA   - ca_tool generates/persists the local CA, installs it into
                 the real Current User\Root store (three-state check), then
                 the smoke uninstalls it again in `finally` (no leftovers).
    2. 解密    - mitm_runner (same CA dir) terminates CONNECT for $Domain;
                 curl goes through the proxy. The first attempt trusts the
                 *installed store CA* (no --cacert): a real client accepting
                 the installed CA. On failure it falls back to --cacert
                 (m3 behaviour) and the summary says storeTrust=false.
                 The decrypted transaction is asserted from the event log.
    3. UI 显示 - the capture path never decrypts (plan section 6.2), so the
                 decrypted plaintext is replayed as TCP payloads through the
                 mock engine into the real UI (svc -> pipe -> webview). The
                 replay probe reports the HDP-style 14-column cells of that
                 transaction and the smoke asserts they decoded correctly.

  Exits 1 when any assertion fails. Network: the default $Url is fetched
  through the proxy (same dependency as m3-smoke).

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts/m6-p6-smoke.ps1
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
$outDir = Join-Path $env:TEMP "flowlens-m6"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

$uiExe = Join-Path $root "target\debug\flowlens-ui.exe"
$svcExe = Join-Path $root "target\debug\flowlens-svc.exe"
$cliExe = Join-Path $root "target\debug\flowlens-cli.exe"
$caTool = Join-Path $root "target\debug\examples\ca_tool.exe"
$runnerExe = Join-Path $root "target\debug\examples\mitm_runner.exe"

function Write-Step([string]$text) { Write-Host "== $text" -ForegroundColor Cyan }

function Assert-True([bool]$cond, [string]$what) {
    if (-not $cond) { throw "ASSERT: $what" }
}

if (-not $SkipBuild) {
    Write-Step "building frontend"
    & npm --prefix (Join-Path $root "ui") run build
    if ($LASTEXITCODE -ne 0) { throw "frontend build failed" }
    Write-Step "building workspace (incl. ca_tool / mitm_runner examples)"
    & cargo build --workspace --examples --quiet
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
}

foreach ($exe in @($uiExe, $svcExe, $cliExe, $caTool, $runnerExe)) {
    if (-not (Test-Path $exe)) { throw "missing $exe (run without -SkipBuild)" }
}

# ------------------------------------------------------- packet scaffolding
# Same byte layout as m2-smoke (checksums are not verified downstream).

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
    $bytes.Add(0x50)           # data offset = 5 words
    $bytes.Add($Flags)
    $bytes.AddRange([byte[]](0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00))
    $bytes.AddRange($Payload)
    return , $bytes.ToArray()
}

function To-Hex([byte[]]$b) {
    return ($b | ForEach-Object { $_.ToString("x2") }) -join ""
}

# ------------------------------------------------- 1: 装 CA (real store)
Write-Step "leg 1: real trust-store install (CurrentUser\Root)"
$caDir = Join-Path $outDir "ca-store"
$caPem = Join-Path $outDir "ca.pem"
Remove-Item $caPem -ErrorAction SilentlyContinue

function Invoke-CaTool([string[]]$toolArgs) {
    $out = & $caTool @toolArgs 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "ca_tool $($toolArgs[0]) failed:`n$out" }
    $line = @($out -split "`r?`n" | Where-Object { $_.Trim().StartsWith("{") }) | Select-Object -First 1
    if (-not $line) { throw "ca_tool $($toolArgs[0]) printed no JSON:`n$out" }
    return ($line.Trim() | ConvertFrom-Json)
}

try {
    $gen = Invoke-CaTool @("generate", "--ca-dir", $caDir, "--pem", $caPem)
    Assert-True (Test-Path $caPem) "ca.pem was not written"
    Assert-True (Test-Path (Join-Path $caDir "ca.key")) "CA key was not persisted"
    # Deterministic start: clear any leftover from an aborted earlier run.
    $null = Invoke-CaTool @("uninstall", "--ca-dir", $caDir, "--scope", "user")
    $st = Invoke-CaTool @("status", "--ca-dir", $caDir)
    Assert-True ($st.status -eq "not_installed") "pre-install status was '$($st.status)'"

    $inst = Invoke-CaTool @("install", "--ca-dir", $caDir, "--scope", "user")
    Assert-True ($inst.status -eq "installed_user") "install status was '$($inst.status)'"
    $st = Invoke-CaTool @("status", "--ca-dir", $caDir)
    Assert-True ($st.status -eq "installed_user") "post-install status was '$($st.status)'"
    Write-Host "    CA installed into Current User\Root (status=$($st.status))"

    # ------------------------------------------- 2: 解密 HTTPS (real MITM)
    Write-Step "leg 2: decrypt https://$Domain through the local MITM proxy"
    $runnerLog = Join-Path $outDir "runner.stdout.log"
    $runnerErr = Join-Path $outDir "runner.stderr.log"
    Remove-Item $runnerLog, $runnerErr -ErrorAction SilentlyContinue

    $runner = Start-Process -FilePath $runnerExe `
        -ArgumentList @("--listen", "127.0.0.1:0", "--ca-pem", $caPem,
            "--ca-dir", $caDir, "--decrypt", $Domain) `
        -PassThru -WindowStyle Hidden `
        -RedirectStandardOutput $runnerLog -RedirectStandardError $runnerErr
    try {
        $proxyAddr = $null
        $deadline = (Get-Date).AddSeconds(60)
        while (-not $proxyAddr -and (Get-Date) -lt $deadline) {
            Start-Sleep -Milliseconds 250
            if (Test-Path $runnerLog) {
                $ready = Select-String -Path $runnerLog -Pattern "^READY " -ErrorAction SilentlyContinue |
                    Select-Object -First 1
                if ($ready) { $proxyAddr = ($ready.Line -replace "^READY ", "").Trim() }
            }
            if ($runner.HasExited) { break }
        }
        Assert-True ([bool]$proxyAddr) "mitm_runner never printed READY (see $runnerErr)"
        Write-Host "    proxy listening on $proxyAddr (decrypt: $Domain)"

        $bodyPath = Join-Path $outDir "curl-body.txt"
        # First attempt: trust the *installed store CA* (no --cacert) - the
        # point of leg 1. Fallback: m3's explicit --cacert verification.
        $storeTrust = $true
        $curlCode = & curl.exe -sS -o $bodyPath -w "%{http_code}" --ssl-no-revoke `
            -x "http://$proxyAddr" --max-time 30 $Url 2>$null
        if ($LASTEXITCODE -ne 0 -or "$curlCode".Trim() -ne "200") {
            $storeTrust = $false
            Write-Host "    store-trust curl failed (exit=$LASTEXITCODE code=$curlCode); falling back to --cacert"
            $curlCode = & curl.exe -sS -o $bodyPath -w "%{http_code}" --ssl-no-revoke `
                -x "http://$proxyAddr" --cacert $caPem --max-time 30 $Url 2>$null
        }
        Write-Host "    curl exit=$LASTEXITCODE http_code=$($curlCode.Trim()) storeTrust=$storeTrust"
        Assert-True ($LASTEXITCODE -eq 0) "curl through the proxy failed"
        Assert-True ("$curlCode".Trim() -eq "200") "curl http_code was '$curlCode', expected 200"
        Assert-True ((Get-Item $bodyPath).Length -gt 0) "curl wrote an empty body"

        # Give the bridge a moment to flush its final events, then stop.
        Start-Sleep -Milliseconds 800
    }
    finally {
        if ($runner -and -not $runner.HasExited) {
            Stop-Process -Id $runner.Id -Force -ErrorAction SilentlyContinue
            Start-Sleep -Milliseconds 300
        }
    }

    Write-Step "asserting decrypted events"
    $events = @(Get-Content $runnerLog -Encoding UTF8 -ErrorAction SilentlyContinue |
        Where-Object { $_.Trim().StartsWith("{") } |
        ForEach-Object { try { $_ | ConvertFrom-Json } catch { $null } } |
        Where-Object { $_ })

    $conn = $events | Where-Object { $_.event -eq "connection" -and $_.decrypted -eq $true } |
        Select-Object -First 1
    Assert-True ([bool]$conn) "no decrypted connection event"
    Assert-True ($conn.sni -eq $Domain) "sni was '$($conn.sni)', expected $Domain"

    $http = $events | Where-Object { $_.event -eq "http" } | Select-Object -First 1
    Assert-True ([bool]$http) "no decrypted http event (plaintext not visible)"
    Assert-True ([bool]$http.method -and [bool]$http.path) "decrypted request line missing"
    Assert-True ($http.host -eq $Domain) "host was '$($http.host)', expected $Domain"
    Assert-True ([bool]$http.status) "decrypted status missing"
    Assert-True ([bool]$http.response_body -and $http.response_body.Length -gt 0) `
        "response body missing from plaintext"
    $decryptedHeaders = @($http.request_headers).Count + @($http.response_headers).Count
    Assert-True ($decryptedHeaders -gt 0) "decrypted headers missing"
    Write-Host "    decrypted: $($http.method) $($http.path) -> $($http.status) ($decryptedHeaders headers)"

    # --------------------------------- 3: UI 显示完整请求 (replay probe)
    # The capture path never decrypts (plan section 6.2): the MITM leg is
    # the decryptor, and this leg proves the UI renders the decrypted
    # transaction end-to-end (svc -> pipe -> webview) with the full
    # HDP-style column set.
    Write-Step "leg 3: UI renders the decrypted transaction (14 columns)"
    $method = [string]$http.method
    $path = [string]$http.path
    $host_ = [string]$http.host
    $status = [int]$http.status
    $reqBody = [string]$http.request_body
    $respBody = [string]$http.response_body

    $frameSkip = @("content-length", "transfer-encoding")
    $reqLines = @($http.request_headers |
        Where-Object { $frameSkip -notcontains ([string]$_[0]).ToLower() } |
        ForEach-Object { "$($_[0]): $($_[1])" })
    if ($reqBody.Length -gt 0) {
        $reqLines += "Content-Length: $([Text.Encoding]::UTF8.GetByteCount($reqBody))"
    }
    $reqText = "$method $path HTTP/1.1`r`n" + ($reqLines -join "`r`n") + "`r`n`r`n" + $reqBody

    $respLines = @($http.response_headers |
        Where-Object { $frameSkip -notcontains ([string]$_[0]).ToLower() } |
        ForEach-Object { "$($_[0]): $($_[1])" })
    $respLines += "Content-Length: $([Text.Encoding]::UTF8.GetByteCount($respBody))"
    $reason = if ($status -eq 200) { " OK" } else { "" }
    $respText = "HTTP/1.1 $status$reason`r`n" + ($respLines -join "`r`n") + "`r`n`r`n" + $respBody

    $clientIp = "10.9.0.1"
    $serverIp = "10.9.0.2"
    $clientPort = 42000
    $serverPort = 443
    $clientIsn = 3000
    $serverIsn = 8000

    $reqBytes = [Text.Encoding]::UTF8.GetBytes($reqText)
    $respBytes = [Text.Encoding]::UTF8.GetBytes($respText)
    $packets = New-Object System.Collections.Generic.List[object]
    $packets.Add(@{ dir = "outbound"; pkt = (New-TcpPacket $clientIp $serverIp $clientPort $serverPort $clientIsn 0 0x02 $null) })
    $packets.Add(@{ dir = "inbound"; pkt = (New-TcpPacket $serverIp $clientIp $serverPort $clientPort $serverIsn ($clientIsn + 1) 0x12 $null) })
    $packets.Add(@{ dir = "outbound"; pkt = (New-TcpPacket $clientIp $serverIp $clientPort $serverPort ($clientIsn + 1) $serverIsn 0x10 $null) })

    # Payloads are chunked at 1400 bytes so a large decrypted body stays
    # within a plausible segment size while keeping sequence continuity.
    function Add-Seq {
        param(
            [System.Collections.Generic.List[object]]$List,
            [string]$Dir, [string]$Src, [string]$Dst,
            [int]$Sport, [int]$Dport,
            [uint32]$Seq, [uint32]$Ack,
            [byte[]]$Payload
        )
        $off = 0
        while ($off -lt $Payload.Length) {
            $take = [Math]::Min(1400, $Payload.Length - $off)
            $chunk = [byte[]]$Payload[$off..($off + $take - 1)]
            $List.Add(@{ dir = $Dir; pkt = (New-TcpPacket $Src $Dst $Sport $Dport ($Seq + $off) $Ack 0x18 $chunk) })
            $off += $take
        }
        return [uint32]($Seq + $Payload.Length)
    }

    $seqC = Add-Seq $packets "outbound" $clientIp $serverIp $clientPort $serverPort ($clientIsn + 1) $serverIsn $reqBytes
    $seqS = Add-Seq $packets "inbound" $serverIp $clientIp $serverPort $clientPort ($serverIsn + 1) $seqC $respBytes
    $packets.Add(@{ dir = "outbound"; pkt = (New-TcpPacket $clientIp $serverIp $clientPort $serverPort $seqC $seqS 0x11 $null) })
    $packets.Add(@{ dir = "inbound"; pkt = (New-TcpPacket $serverIp $clientIp $serverPort $clientPort $seqS $seqC 0x11 $null) })

    $scriptPath = Join-Path $outDir "decrypted-replay.jsonl"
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
        Assert-True $ready "service did not answer ping within 15s (log: $svcLog)"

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
            $null = $proc.WaitForExit(90000)
            if (-not $proc.HasExited) {
                Stop-Process -Id $proc.Id -Force
                throw "replay probe hung"
            }
        }
        finally {
            Remove-Item Env:FLOWLENS_PROBE, Env:FLOWLENS_PROBE_OUT, Env:FLOWLENS_PROBE_EXIT, `
                Env:FLOWLENS_PROBE_SCRIPT -ErrorAction SilentlyContinue
        }
        Assert-True (Test-Path $replayOut) "replay probe wrote no report (see $outDir\replay.stderr.log)"
        $replay = Get-Content $replayOut -Raw -Encoding UTF8 | ConvertFrom-Json

        Assert-True ([int]$replay.httpRows -ge 1) "ui: no http row for the decrypted transaction"
        Assert-True ([int]$replay.detailRows -ge 1) "ui: http row has no detail"
        Assert-True ([int]$replay.httpDetailHeaders -ge 1) "ui: detail carries no request headers"
        Assert-True ([int]$replay.columnCount -eq 14) "ui: expected14 columns, got $($replay.columnCount)"

        $cells = $replay.httpCells
        Assert-True ([bool]$cells) "ui: replay report has no httpCells"
        Assert-True ($cells.method -eq $method) "ui: cell method '$($cells.method)' != decrypted '$method'"
        Assert-True ($cells.status -eq "$status") "ui: cell status '$($cells.status)' != decrypted '$status'"
        Assert-True ("$($cells.url)".Contains($host_) -and "$($cells.url)".Contains($path)) `
            "ui: cell url '$($cells.url)' misses $host_$path"
        Assert-True ($cells.domain -eq $host_) "ui: cell domain '$($cells.domain)' != '$host_'"
        Assert-True ($cells.type -ne "—" -and "$($cells.type)".Length -gt 0) "ui: cell type is empty"
        Assert-True ($cells.size -ne "—") "ui: cell size is empty"
        Assert-True ($cells.dur -ne "—") "ui: cell duration is empty"
        Assert-True ([int]$replay.renderedRows -ge 1) "ui: table rendered no rows"

        # --------------------------------------------------------- summary
        Write-Host ""
        Write-Host "---- P6.6 smoke summary ----"
        "ca   : installed Current User\Root -> $($inst.status), pem at $caPem" | Write-Host
        "tls  : $($http.method) $($http.path) -> $($http.status), $decryptedHeaders headers, storeTrust=$storeTrust" | Write-Host
        "ui   : columns=$($replay.columnCount) url=$($cells.url)" | Write-Host
        "cells: method=$($cells.method) status=$($cells.status) type=$($cells.type) size=$($cells.size) dur=$($cells.dur)" | Write-Host
        Write-Host "P6.6 SMOKE: PASS" -ForegroundColor Green
    }
    finally {
        if ($svc -and -not $svc.HasExited) { Stop-Process -Id $svc.Id -Force -ErrorAction SilentlyContinue }
    }
}
finally {
    # Leave the machine exactly as we found it: the CA comes back out of
    # the trust store on every path (including assertion failures).
    try {
        $null = Invoke-CaTool @("uninstall", "--ca-dir", $caDir, "--scope", "user")
        $left = Invoke-CaTool @("status", "--ca-dir", $caDir)
        if ($left -and $left.status -ne "not_installed") {
            Write-Host "WARNING: CA still installed after cleanup ($($left.status))" -ForegroundColor Yellow
        } else {
            Write-Host "cleanup: CA removed from the trust store" -ForegroundColor DarkGray
        }
    } catch {
        Write-Host "WARNING: CA cleanup failed: $_" -ForegroundColor Yellow
    }
}
