<#
.SYNOPSIS
  M7 ARM64 build verification (plan §13 M7: ARM64 构建).

.DESCRIPTION
  What can run on any host: builds the whole workspace for
  `aarch64-pc-windows-msvc` and asserts every shipped binary is a real
  ARM64 PE (machine 0xAA64). The *execution* half of the ARM64 milestone
  lives in scripts/m7-arm64-vm-e2e.ps1 and needs an ARM64 host.

  Toolchain prerequisites (both in PATH):
    - portable NASM  (aws-lc-sys)
    - VS clang       (ring aarch64 assembly)

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts/m7-arm64-build.ps1
#>
param([switch]$SkipBuild)

$ErrorActionPreference = "Continue"
$root = Split-Path -Parent $PSScriptRoot
$target = "aarch64-pc-windows-msvc"
$dir = Join-Path $root "target\$target\debug"
$bins = @("flowlens-svc.exe", "flowlens-cli.exe", "flowlens-mcp-bridge.exe", "flowlens-ui.exe")

function Write-Step([string]$t) { Write-Host "== $t" -ForegroundColor Cyan }

# Toolchain: without nasm/clang the ring/aws-lc build scripts fail with a
# confusing "failed to find tool clang" halfway through the build.
$nasm = "C:\Users\21306\AppData\Local\Temp\nasm-portable\nasm-3.02"
$clang = "C:\Program Files\Microsoft Visual Studio\18\Enterprise\VC\Tools\Llvm\x64\bin"
$extra = @()
if (Test-Path $nasm) { $extra += $nasm }
if (Test-Path $clang) { $extra += $clang }
if ($extra.Count -gt 0) { $env:Path = ($env:Path.TrimEnd(";")) + ";" + ($extra -join ";") }

function Get-PeMachine([string]$path) {
    $b = [IO.File]::ReadAllBytes($path)
    if ([BitConverter]::ToUInt16($b, 0) -ne 0x5A4D) { return 0 }        # "MZ"
    $pe = [BitConverter]::ToUInt32($b, 0x3C)                             # e_lfanew
    if (($pe + 6) -gt $b.Length) { return 0 }
    if ([BitConverter]::ToUInt32($b, $pe) -ne 0x00004550) { return 0 }   # "PE\0\0"
    return [BitConverter]::ToUInt16($b, $pe + 4)
}

if (-not $SkipBuild) {
    Write-Step "building $target"
    & cargo build --workspace --target $target --quiet
    if ($LASTEXITCODE -ne 0) { throw "cargo build ($target) failed" }
}

Write-Step "verifying every binary is a real ARM64 PE"
$expected = 0xAA64  # IMAGE_FILE_MACHINE_ARM64
foreach ($exe in $bins) {
    $path = Join-Path $dir $exe
    if (-not (Test-Path $path)) { throw "missing $path (run without -SkipBuild)" }
    $m = Get-PeMachine $path
    if ($m -ne $expected) {
        throw ("{0}: machine 0x{1:X4}, expected ARM64 0xAA64" -f $exe, $m)
    }
    Write-Host ("    {0,-26} ARM64 ok ({1:N0} B)" -f $exe, (Get-Item $path).Length)
}

Write-Host ""
Write-Host "---- M7 ARM64 build summary ----"
"target: $target" | Write-Host
"bins  : svc/cli/bridge/ui are ARM64 PE (0xAA64)" | Write-Host
"next  : scripts/m7-arm64-vm-e2e.ps1 on an ARM64 host for execution" | Write-Host
Write-Host "M7 ARM64 BUILD: PASS" -ForegroundColor Green
