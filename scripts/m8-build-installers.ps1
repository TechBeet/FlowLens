# m8-build-installers.ps1 - stage the payload and build BOTH installers
# (M8 W4 item 2; M8 P3 adds the arm64 channel).
#
# Payload contract:
#   x64  : svc/cli/mcp-bridge/ui + flowlens-wfp.sys + WinDivert.dll +
#          WinDivert64.sys + WinDivert-LICENSE.txt   (asserted by
#          scripts/m8-installer-e2e.ps1, which runs the x64 packages)
#   arm64: svc/cli/mcp-bridge/ui + flowlens-wfp.sys ONLY - WinDivert
#          ships no ARM64 driver, and the `auto` selector has nothing
#          to fall back to there (the own driver IS the backend). The
#          arm64 packages cannot execute on an x64 host, so their
#          content is validated by an MSI administrative extraction
#          instead of an install/uninstall run.
#
# WinDivert payload resolution (pinned third-party binary, never built
# from source here): installer/cache -> the M1 extract in TEMP ->
# download the pinned release zip. x64 only.
#
# Usage (repo root or anywhere; needs makensis + candle/light on PATH -
# choco install nsis wixtoolset):
#   .\scripts\m8-build-installers.ps1 [-Arch x64|arm64] [-Version 0.1.0]
#   .\scripts\m8-build-installers.ps1 [-Sign [-CertThumbprint ..]]

[CmdletBinding()]
param(
    [ValidateSet('x64', 'arm64')]
    [string]$Arch = 'x64',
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

# Expected PE machine of the payload images (IMAGE_FILE_MACHINE_*).
$expectedMachine = if ($Arch -eq 'arm64') { 0xAA64 } else { 0x8664 }
function Assert-PeMachine([string]$Path, [int]$Expected, [string]$What) {
    $bytes = [IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -lt 64) { throw "$What is not a PE: $Path" }
    $pe = [BitConverter]::ToInt32($bytes, 0x3C)
    $machine = [BitConverter]::ToUInt16($bytes, $pe + 4)
    if ($machine -ne $Expected) {
        throw ("{0}: machine 0x{1:X4}, expected 0x{2:X4} ({3})" -f $What, $machine, $Expected, $Path)
    }
}

# --- stage payload ---------------------------------------------------------
Remove-Item -Recurse -Force $stage -ErrorAction SilentlyContinue
New-Item -ItemType Directory -Force -Path $stage, $out | Out-Null

$bin = if ($Arch -eq 'arm64') {
    Join-Path $repo 'target\aarch64-pc-windows-msvc\release'
} else {
    Join-Path $repo 'target\release'
}
foreach ($f in 'flowlens-svc.exe', 'flowlens-cli.exe', 'flowlens-mcp-bridge.exe', 'flowlens-ui.exe') {
    $src = Join-Path $bin $f
    if (-not (Test-Path $src)) { throw "usermode $Arch binary missing: $src" }
    Copy-Item $src $stage -ErrorAction Stop
    Assert-PeMachine (Join-Path $stage $f) $expectedMachine $f
}

$drv = if ($Arch -eq 'arm64') {
    Join-Path $repo 'kernel\flowlens-driver\target\aarch64-pc-windows-msvc\release\flowlens_driver.dll'
} else {
    Join-Path $repo 'kernel\flowlens-driver\target\release\flowlens_driver.dll'
}
if (-not (Test-Path $drv)) {
    throw "driver $Arch release image missing: $drv (run cargo build --release --target $Arch-pc-windows-msvc in kernel\flowlens-driver with the WDK env; CI's kernel job builds it)"
}
Copy-Item $drv (Join-Path $stage 'flowlens-wfp.sys') -ErrorAction Stop
Assert-PeMachine (Join-Path $stage 'flowlens-wfp.sys') $expectedMachine 'flowlens-wfp.sys'

if ($Arch -eq 'x64') {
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
} else {
    Write-Host 'arm64: no WinDivert payload (upstream ships no ARM64 driver)'
}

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
$setup = Join-Path $out "FlowLens-$Version-$Arch-setup.exe"
$nsisDefines = @("-DVERSION=$Version", "-DSTAGEDIR=$stage", "-DOUTFILE=$setup")
if ($Arch -eq 'arm64') { $nsisDefines += '-DARM64' }
& $makensisPath @nsisDefines (Join-Path $repo 'installer\nsis\flowlens.nsi') | ForEach-Object { "  $_" }
if ($LASTEXITCODE -ne 0) { throw "makensis failed: $LASTEXITCODE" }
if (-not (Test-Path $setup)) { throw "NSIS output missing: $setup" }

# --- WiX channel -----------------------------------------------------------
$candlePath = Find-Tool 'candle' $wixDirs
$lightPath = Find-Tool 'light' $wixDirs
$msi = Join-Path $out "FlowLens-$Version-$Arch.msi"
$wixobj = Join-Path $stage "flowlens-$Arch.wixobj"
# `-out` takes a SEPARATE argument (gluing it into -out<path> makes
# candle report CNDL1098 and skip producing the object). `-arch` and
# `-dArch` follow the same parameter: WiX's Package/@Platform and the
# candle toolchain target.
& $candlePath -nologo -arch $Arch "-dVersion=$Version" "-dStageDir=$stage" "-dArch=$Arch" `
    -out $wixobj (Join-Path $repo 'installer\wix\flowlens.wxs')
if ($LASTEXITCODE -ne 0) { throw "candle failed: $LASTEXITCODE" }
& $lightPath -nologo -out $msi $wixobj
if ($LASTEXITCODE -ne 0) { throw "light failed: $LASTEXITCODE" }
if (-not (Test-Path $msi)) { throw "MSI output missing: $msi" }

# --- arm64 content validation (no execution possible on an x64 host) ------
# MSI administrative extraction copies every installed file without
# running any of them; NSIS cannot extract without running, so its
# content guarantee is the stage listing above plus a size floor here.
if ($Arch -eq 'arm64') {
    $extractDir = Join-Path $out 'arm64-extract'
    Remove-Item -Recurse -Force $extractDir -ErrorAction SilentlyContinue
    $p = Start-Process msiexec -ArgumentList @('/a', $msi, '/qn', "TARGETDIR=$extractDir") -Wait -PassThru
    if ($p.ExitCode -ne 0) { throw "msiexec /a failed: $($p.ExitCode)" }
    $installed = Join-Path $extractDir 'FlowLens'
    foreach ($f in 'flowlens-svc.exe', 'flowlens-cli.exe', 'flowlens-mcp-bridge.exe',
                   'flowlens-ui.exe', 'flowlens-wfp.sys') {
        $path = Join-Path $installed $f
        if (-not (Test-Path $path)) { throw "arm64 MSI extraction missing $f" }
        Assert-PeMachine $path $expectedMachine "extracted $f"
    }
    if ((Get-Item $setup).Length -lt 1MB) { throw "arm64 NSIS package looks empty" }
    Remove-Item -Recurse -Force $extractDir -ErrorAction SilentlyContinue
    Write-Host 'arm64 content validation: MSI extraction + PE machines OK'
}

# --- optional test signing (attestation signing is the external M8 W4
# step; scripts/m8-sign.ps1 documents the production path) --------------
if ($Sign) {
    & (Join-Path $PSScriptRoot 'm8-sign.ps1') -Files @($setup, $msi) -Thumbprint $CertThumbprint
}

Write-Host ''
Write-Host "installers built ($Arch):"
Write-Host "  $setup ($((Get-Item $setup).Length) bytes)"
Write-Host "  $msi ($((Get-Item $msi).Length) bytes)"
