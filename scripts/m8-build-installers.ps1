# m8-build-installers.ps1 - stage the payload and build BOTH installers
# (M8 W4 item 2: MSI + NSIS, x64 channel first).
#
# Payload contract (identical for both channels, asserted by
# scripts/m8-installer-e2e.ps1):
#   flowlens-svc.exe flowlens-cli.exe flowlens-mcp-bridge.exe
#   flowlens-ui.exe flowlens-wfp.sys WinDivert.dll WinDivert64.sys
#   WinDivert-LICENSE.txt
#
# WinDivert payload resolution (pinned third-party binary, never built
# from source here): installer/cache -> the M1 extract in TEMP ->
# download the pinned release zip.
#
# Usage (repo root or anywhere; needs makensis + candle/light on PATH -
# choco install nsis wixtoolset):
#   .\scripts\m8-build-installers.ps1 [-Version 0.1.0] [-Sign [-CertThumbprint ..]]

[CmdletBinding()]
param(
    [string]$Version,
    [string]$StageDir,
    [string]$OutDir,
    [switch]$Sign,
    [string]$CertThumbprint
)

$ErrorActionPreference = 'Stop'
$repo = Split-Path -Parent $PSScriptRoot
if (-not $Version) {
    $m = Select-String -Path (Join-Path $repo 'Cargo.toml') -Pattern '^version = "([^"]+)"' | Select-Object -First 1
    if (-not $m) { throw 'cannot read workspace version from Cargo.toml' }
    $Version = $m.Matches[0].Groups[1].Value
}
if (-not $StageDir) { $StageDir = Join-Path $repo 'installer\stage' }
if (-not $OutDir) { $OutDir = Join-Path $repo 'dist' }
$stage = [IO.Path]::GetFullPath($StageDir)
$out = [IO.Path]::GetFullPath($OutDir)

# --- stage payload ---------------------------------------------------------
Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $stage, $out | Out-Null

$bin = Join-Path $repo 'target\release'
foreach ($f in 'flowlens-svc.exe', 'flowlens-cli.exe', 'flowlens-mcp-bridge.exe', 'flowlens-ui.exe') {
    Copy-Item (Join-Path $bin $f) $stage -ErrorAction Stop
}

$drv = Join-Path $repo 'kernel\flowlens-driver\target\release\flowlens_driver.dll'
if (-not (Test-Path $drv)) {
    throw "driver release image missing: $drv (run cargo build --release in kernel\flowlens-driver with the WDK env)"
}
Copy-Item $drv (Join-Path $stage 'flowlens-wfp.sys') -ErrorAction Stop

# WinDivert: pinned third-party payload (v2.2.2-A), three sources in order.
$windivertVersion = '2.2.2-A'
$windivertUrl = "https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-$windivertVersion.zip"
$cache = Join-Path $repo "installer\cache\WinDivert-$windivertVersion\x64"
$x64dir = $null
if (Test-Path (Join-Path $cache 'WinDivert.dll')) {
    $x64dir = $cache
    Write-Host "WinDivert payload: cache ($cache)"
} else {
    $m1 = Join-Path $env:TEMP "opencode\windivert-2.2.2\WinDivert-$windivertVersion\x64"
    if (Test-Path (Join-Path $m1 'WinDivert.dll')) {
        $x64dir = $m1
        Write-Host "WinDivert payload: M1 extract ($m1)"
    } else {
        $zip = Join-Path $env:TEMP "WinDivert-$windivertVersion.zip"
        Write-Host "WinDivert payload: downloading $windivertUrl"
        Invoke-WebRequest -Uri $windivertUrl -OutFile $zip -UseBasicParsing -TimeoutSec 120
        $extract = Join-Path $env:TEMP "windivert-extract-$windivertVersion"
        Remove-Item -Recurse -Force $extract -ErrorAction SilentlyContinue
        Expand-Archive -Path $zip -DestinationPath $extract -Force
        $found = Get-ChildItem $extract -Recurse -Filter 'WinDivert.dll' |
            Where-Object { $_.Directory.Name -eq 'x64' } | Select-Object -First 1
        if (-not $found) { throw "WinDivert.dll not found inside $zip" }
        $x64dir = $found.Directory.FullName
        New-Item -ItemType Directory -Force -Path $cache | Out-Null
        Copy-Item (Join-Path $x64dir '*') $cache -Force
        # The license sits at the package root, one level above x64 -
        # cache it too so later runs find it walking up from the cache.
        $pkgLicense = Join-Path (Split-Path -Parent $x64dir) 'LICENSE'
        if (Test-Path $pkgLicense) {
            Copy-Item $pkgLicense (Join-Path (Split-Path -Parent $cache) 'LICENSE') -Force
        }
        $x64dir = $cache
    }
}
Copy-Item (Join-Path $x64dir 'WinDivert.dll') $stage -ErrorAction Stop
Copy-Item (Join-Path $x64dir 'WinDivert64.sys') $stage -ErrorAction Stop
# Ship the upstream license text next to its binary (compliance): the
# LICENSE lives at the package root, so walk up from the x64 dir.
$license = $null
$probe = $x64dir
for ($i = 0; $i -lt 4 -and $probe; $i++) {
    $candidate = Join-Path $probe 'LICENSE'
    if (Test-Path $candidate) { $license = $candidate; break }
    $probe = Split-Path -Parent $probe
}
if (-not $license) { throw "WinDivert LICENSE file not found above $x64dir" }
Copy-Item $license (Join-Path $stage 'WinDivert-LICENSE.txt') -Force

Write-Host "staged payload in $stage"
Get-ChildItem $stage | ForEach-Object { "  $($_.Name) ($($_.Length))" }

# --- NSIS channel ----------------------------------------------------------
# Resolve the tools ourselves: choco's nsis package installs to
# "Program Files (x86)\NSIS" WITHOUT a PATH shim (observed on the CI
# runner), and PATH changes from an installer only reach new processes.
function Find-Tool([string]$Name, [string[]]$StandardDirs) {
    $cmd = Get-Command $Name -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    foreach ($dir in $StandardDirs) {
        if (-not $dir) { continue }
        $exe = Join-Path $dir "$Name.exe"
        if (Test-Path $exe) { return $exe }
    }
    throw "$Name not found (install: choco install nsis wixtoolset)"
}
$nsisDirs = @()
if (${env:ProgramFiles(x86)}) { $nsisDirs += Join-Path ${env:ProgramFiles(x86)} 'NSIS' }
if ($env:ProgramFiles) { $nsisDirs += Join-Path $env:ProgramFiles 'NSIS' }
$wixDirs = @()
if (${env:ProgramFiles(x86)}) {
    $wixDirs += Get-ChildItem ${env:ProgramFiles(x86)} -Directory -Filter 'WiX Toolset v*' -ErrorAction SilentlyContinue |
        ForEach-Object { Join-Path $_.FullName 'bin' }
}
$makensisPath = Find-Tool 'makensis' $nsisDirs
$setup = Join-Path $out "FlowLens-$Version-x64-setup.exe"
& $makensisPath "-DVERSION=$Version" "-DSTAGEDIR=$stage" "-DOUTFILE=$setup" `
    (Join-Path $repo 'installer\nsis\flowlens.nsi') | ForEach-Object { "  $_" }
if ($LASTEXITCODE -ne 0) { throw "makensis failed: $LASTEXITCODE" }
if (-not (Test-Path $setup)) { throw "NSIS output missing: $setup" }

# --- WiX channel -----------------------------------------------------------
$candlePath = Find-Tool 'candle' $wixDirs
$lightPath = Find-Tool 'light' $wixDirs
$msi = Join-Path $out "FlowLens-$Version-x64.msi"
$wixobj = Join-Path $stage 'flowlens.wixobj'
# `-out` takes a SEPARATE argument (gluing it into -out<path> makes
# candle report CNDL1098 and skip producing the object).
& $candlePath -nologo -arch x64 "-dVersion=$Version" "-dStageDir=$stage" `
    -out $wixobj (Join-Path $repo 'installer\wix\flowlens.wxs')
if ($LASTEXITCODE -ne 0) { throw "candle failed: $LASTEXITCODE" }
& $lightPath -nologo -out $msi $wixobj
if ($LASTEXITCODE -ne 0) { throw "light failed: $LASTEXITCODE" }
if (-not (Test-Path $msi)) { throw "MSI output missing: $msi" }

# --- optional test signing (attestation signing is the external M8 W4
# step; scripts/m8-sign.ps1 documents the production path) --------------
if ($Sign) {
    & (Join-Path $PSScriptRoot 'm8-sign.ps1') -Files @($setup, $msi) -Thumbprint $CertThumbprint
}

Write-Host ''
Write-Host "installers built:"
Write-Host "  $setup ($((Get-Item $setup).Length) bytes)"
Write-Host "  $msi ($((Get-Item $msi).Length) bytes)"
