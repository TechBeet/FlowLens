# m8-build-installers.ps1 - stage the payload and build BOTH installers
# (M8 W4 item 2; M8 P3 adds the arm64 channel, §14.4/R5 the x86 one).
#
# Payload contract per -Arch (identical for all three):
#   svc/cli/mcp-bridge/ui  (e2e by scripts/m8-installer-e2e.ps1, which
#   runs the x64 packages; arm64 content is validated by MSI
#   administrative extraction, x86 runs the same e2e under WoW64).
# Capture runs on the netfilter2.sys kernel driver (netfilter engine,
# configured via the nf_driver_path setting) — no driver payload ships
# in the installers.
#
# Usage (repo root or anywhere; needs makensis + candle/light on PATH -
# choco install nsis wixtoolset):
#   .\scripts\m8-build-installers.ps1 [-Arch x64|x86|arm64] [-Version 0.1.0]
#   .\scripts\m8-build-installers.ps1 [-Sign [-CertThumbprint ..]]

[CmdletBinding()]
param(
    [ValidateSet('x64', 'x86', 'arm64')]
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

# PE machine per arch (plan §14.4 / R5): the payload is user-mode only.
$expectedMachine = switch ($Arch) {
    'arm64' { 0xAA64 }
    'x86' { 0x014C }
    default { 0x8664 }
}
$nsisArchDefine = switch ($Arch) {
    'x64' { '-DARCH_X64' }
    'x86' { '-DARCH_X86' }
    'arm64' { '-DARCH_ARM64' }
}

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

$bin = switch ($Arch) {
    'arm64' { Join-Path $repo 'target\aarch64-pc-windows-msvc\release' }
    'x86' { Join-Path $repo 'target\i686-pc-windows-msvc\release' }
    default { Join-Path $repo 'target\release' }
}
foreach ($f in 'flowlens-svc.exe', 'flowlens-cli.exe', 'flowlens-mcp-bridge.exe', 'flowlens-ui.exe') {
    $src = Join-Path $bin $f
    if (-not (Test-Path $src)) { throw "usermode $Arch binary missing: $src" }
    Copy-Item $src $stage -ErrorAction Stop
    Assert-PeMachine (Join-Path $stage $f) $expectedMachine $f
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
$nsisDefines = @("-DVERSION=$Version", "-DSTAGEDIR=$stage", "-DOUTFILE=$setup", $nsisArchDefine)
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
$candleDefines = @("-dVersion=$Version", "-dStageDir=$stage", "-dArch=$Arch")
# Component/@Win64 follows the package arch (ICE80: a64-bit component
# inside an x86 package fails the Template Summary check).
$candleDefines += if ($Arch -eq 'x86') { '-dWin64=no' } else { '-dWin64=yes' }
& $candlePath -nologo -arch $Arch @candleDefines `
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
                   'flowlens-ui.exe') {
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
