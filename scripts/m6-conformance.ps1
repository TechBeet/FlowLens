<#
.SYNOPSIS
  M6 MCP conformance (plan §13 M6 DoD: MCP conformance) plus the bridge
  E2E that proves §9.3's topology.

.DESCRIPTION
  1. starts flowlens-svc with the opt-in streamable-HTTP MCP endpoint
     (FLOWLENS_MCP_HTTP) and the conformance fixtures enabled
     (FLOWLENS_MCP_CONFORMANCE),
  2. runs the official `@modelcontextprotocol/conformance` server suite
     for the plan's target revision (2026-07-28) and asserts every
     SCORED check passes, reporting the real passed/denominator — the
     suite grows between releases, so the number is measured, not
     assumed (the plan's "110/110" was the count at plan time),
  3. runs the 2025-11-25 requirement set for the record: that revision
     speaks the stateful `initialize` handshake, and rust-mcp-schema
     compiles exactly one wire version (the SDK is built on
     `2026_07_28`), so this leg is informational and never gates,
  4. drives `flowlens-mcp-bridge` over real stdio against the named
     pipe: initialize -> tools/list -> tools/call, asserting the
     service answers the envelope the bridge merely relays,
  5. exits 1 when the target revision has a failing scored check or the
     bridge round-trip does not come back.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts/m6-conformance.ps1
#>
param([switch]$SkipBuild)

# Native tools write progress to stderr, which PowerShell 5.1 would turn
# into a terminating error under 'Stop'; steps check $LASTEXITCODE.
$ErrorActionPreference = "Continue"
$root = Split-Path -Parent $PSScriptRoot
$outDir = Join-Path $env:TEMP "flowlens-m6"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

$svcExe = Join-Path $root "target\debug\flowlens-svc.exe"
$bridgeExe = Join-Path $root "target\debug\flowlens-mcp-bridge.exe"
$port = 8097
$baseUrl = "http://127.0.0.1:$port"
$targetRevision = "2026-07-28"

function Write-Step([string]$text) { Write-Host "== $text" -ForegroundColor Cyan }

function Assert-Contains([string]$haystack, [string]$needle, [string]$what) {
    if (-not $haystack.Contains($needle)) {
        throw "$what : expected to find '$needle' in:`n$haystack"
    }
}

# Split a suite run into per-scenario check counts and the set of
# scenarios the requirement file marks `not_scored`.
function Get-ScoredTally([string]$raw) {
    $pass = @{}
    $fail = @{}
    foreach ($line in ($raw -split "`r?`n")) {
        if ($line -match '([A-Za-z0-9_./-]+):\s*(\d+) passed,\s*(\d+) failed') {
            $name = $Matches[1]
            if ($name -eq 'Total') { continue }
            $pass[$name] = [int]$Matches[2]
            $fail[$name] = [int]$Matches[3]
        }
    }
    $notScored = New-Object 'System.Collections.Generic.HashSet[string]'
    $inBlock = $false
    foreach ($line in ($raw -split "`r?`n")) {
        if ($line -match 'Not scored for') { $inBlock = $true; continue }
        if ($inBlock) {
            # Lines look like "  <glyph>scenario-name (reason)".
            $entry = $line.TrimStart() -replace '^[^A-Za-z0-9]+', ''
            if ($entry -match '^([A-Za-z0-9_./-]+)\s+\(') {
                [void]$notScored.Add($Matches[1])
            } elseif ($line.Trim() -ne '' -and $line -notmatch '^\s') {
                $inBlock = $false
            }
        }
    }
    $scoredPass = 0
    $scoredFail = 0
    $unscoredPass = 0
    $unscoredFail = 0
    foreach ($name in $pass.Keys) {
        if ($notScored.Contains($name)) {
            $unscoredPass += $pass[$name]
            $unscoredFail += $fail[$name]
        } else {
            $scoredPass += $pass[$name]
            $scoredFail += $fail[$name]
        }
    }
    return @{
        scoredPass     = $scoredPass
        scoredFail     = $scoredFail
        unscoredPass   = $unscoredPass
        unscoredFail   = $unscoredFail
        scenarios      = @($pass.Keys)
    }
}

if (-not $SkipBuild) {
    Write-Step "building workspace"
    & cargo build --workspace --quiet
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed" }
}
foreach ($exe in @($svcExe, $bridgeExe)) {
    if (-not (Test-Path $exe)) { throw "missing $exe (run without -SkipBuild)" }
}

function Start-Svc([string]$logName) {
    $log = Join-Path $outDir $logName
    $proc = Start-Process -FilePath $svcExe -ArgumentList "--console", "--engine", "mock" `
        -PassThru -NoNewWindow -RedirectStandardError $log -RedirectStandardOutput "$log.out"
    $deadline = (Get-Date).AddSeconds(20)
    do {
        Start-Sleep -Milliseconds 250
        try {
            $r = Invoke-WebRequest -Uri "$baseUrl/health" -UseBasicParsing -TimeoutSec 2
            if ($r.StatusCode -eq 200) { return $proc }
        } catch { }
    } until ((Get-Date) -gt $deadline)
    throw "MCP HTTP endpoint never became healthy (log: $log)"
}

function Stop-Svc($proc) {
    if ($proc -and -not $proc.HasExited) {
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
        Start-Sleep -Milliseconds 300
    }
}

$svc = $null
try {
    # The suite exercises the reference fixtures, which stay out of
    # production tool lists behind this flag (plan §9.3 / §13 M6).
    $env:FLOWLENS_MCP_HTTP = "127.0.0.1:$port"
    $env:FLOWLENS_MCP_CONFORMANCE = "1"

    Write-Step "starting service with the MCP HTTP endpoint on $baseUrl/mcp"
    $svc = Start-Svc "svc-conformance.log"

    # --------------------------------------- target revision (scored)
    Write-Step "conformance: requirements $targetRevision"
    $raw = & npx -y @modelcontextprotocol/conformance server `
        --url "$baseUrl/mcp" --requirements $targetRevision 2>&1 | Out-String
    $code = $LASTEXITCODE
    $raw | Set-Content -Path (Join-Path $outDir "conformance-$targetRevision.txt") -Encoding utf8

    $tally = Get-ScoredTally $raw
    $scoredTotal = $tally.scoredPass + $tally.scoredFail
    if ($scoredTotal -eq 0) { throw "no scored checks parsed from the suite output" }
    Write-Host ("    scored  : {0}/{1} passed" -f $tally.scoredPass, $scoredTotal)
    Write-Host ("    other   : {0} passed / {1} failed in not-scored scenarios (extensions, pending)" -f `
        $tally.unscoredPass, $tally.unscoredFail)
    if ($code -ne 0) {
        throw "conformance exited $code (output: $outDir\conformance-$targetRevision.txt)"
    }
    if ($tally.scoredFail -ne 0) {
        throw "conformance: $($tally.scoredFail) scored check(s) failed"
    }

    # ------------------------------------- prior revision (record only)
    # The dated revisions use the stateful `initialize` handshake; the
    # SDK compiles a single wire version (`2026_07_28`), so this leg is
    # reported, never gated.
    Write-Step "conformance: requirements 2025-11-25 (informational)"
    $raw25 = & npx -y @modelcontextprotocol/conformance server `
        --url "$baseUrl/mcp" --requirements 2025-11-25 2>&1 | Out-String
    $code25 = $LASTEXITCODE
    $raw25 | Set-Content -Path (Join-Path $outDir "conformance-2025-11-25.txt") -Encoding utf8
    $tally25 = Get-ScoredTally $raw25
    Write-Host ("    scored  : {0}/{1} passed (exit {2}; single-wire SDK, see M6_REPORT)" -f `
        $tally25.scoredPass, ($tally25.scoredPass + $tally25.scoredFail), $code25)

    # --------------------------------------------------- bridge E2E
    # §9.3: the bridge is a pure byte relay; the service speaks MCP on
    # the pipe. Drive it over real stdio.
    Write-Step "bridge round-trip over stdio <-> named pipe"
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $bridgeExe
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $bridge = [System.Diagnostics.Process]::Start($psi)
    $bridge.StandardInput.AutoFlush = $true

    # Notifications carry no id: the service never answers them, so this
    # one only writes.
    function Send-Bridge([string]$payload) {
        $bridge.StandardInput.WriteLine($payload)
        $bridge.StandardInput.Flush()
    }

    function Invoke-Bridge([string]$payload, [string]$what) {
        Send-Bridge $payload
        $task = $bridge.StandardOutput.ReadLineAsync()
        if (-not $task.Wait(10000)) { throw "$what : bridge timed out after 10s" }
        $line = $task.Result
        if ($null -eq $line) { throw "$what : bridge closed stdout" }
        return $line
    }

    $init = Invoke-Bridge '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"m6-smoke","version":"0"}}}' "initialize"
    Assert-Contains $init '"protocolVersion":"2025-11-25"' "initialize response"
    Assert-Contains $init '"name":"flowlens"' "initialize serverInfo"
    Send-Bridge '{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}'

    $tools = Invoke-Bridge '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' "tools/list"
    foreach ($tool in @("get_capture_status", "list_transactions", "get_transaction",
                        "export_as_curl", "search_transactions", "list_endpoints",
                        "get_session_stats", "diagnose_capture")) {
        Assert-Contains $tools "`"$tool`"" "tools/list"
    }
    # The conformance fixtures ride along because this run keeps
    # FLOWLENS_MCP_CONFORMANCE=1 for the HTTP leg; gating itself is
    # unit-tested in flowlens-mcp.
    Assert-Contains $tools '"test_simple_text"' "tools/list with the conformance flag"

    $call = Invoke-Bridge '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_capture_status","arguments":{}}}' "tools/call"
    Assert-Contains $call '"capturing"' "tools/call structuredContent"
    Assert-Contains $call '"isError":false' "tools/call result"

    # A fixture answers identically on the pipe (same tool core).
    $fixture = Invoke-Bridge '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"test_simple_text","arguments":{}}}' "fixture tools/call"
    Assert-Contains $fixture "This is a simple text response for testing." "fixture tools/call"

    # Closing stdin ends the relay cleanly (RE §5/§6: EOF -> exit 0).
    $bridge.StandardInput.Close()
    if (-not $bridge.WaitForExit(5000)) {
        $bridge.Kill()
        throw "bridge did not exit after stdin EOF"
    }
    $bridgeExit = $bridge.ExitCode
    $bridgeErr = $bridge.StandardError.ReadToEnd()
    if ($bridgeExit -ne 0) {
        throw "bridge exit code $bridgeExit (stderr: $bridgeErr)"
    }
    Write-Host "    initialize/tools/list/tools/call answered through the relay (exit 0)"

    Write-Host ""
    Write-Host "---- M6 conformance summary ----"
    "http : $baseUrl/mcp (FLOWLENS_MCP_HTTP, FLOWLENS_MCP_CONFORMANCE=1)" | Write-Host
    "set  : requirements $targetRevision -> $($tally.scoredPass)/$scoredTotal scored checks passed" | Write-Host
    "set  : requirements 2025-11-25 -> $($tally25.scoredPass)/$($tally25.scoredPass + $tally25.scoredFail) (informational)" | Write-Host
    "pipe : bridge initialize/tools/list/tools/call -> exit 0" | Write-Host
    "log  : $outDir" | Write-Host
    Write-Host "M6 CONFORMANCE: PASS" -ForegroundColor Green
}
finally {
    Stop-Svc $svc
    Remove-Item Env:FLOWLENS_MCP_HTTP -ErrorAction SilentlyContinue
    Remove-Item Env:FLOWLENS_MCP_CONFORMANCE -ErrorAction SilentlyContinue
}
