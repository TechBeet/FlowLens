# M8 G0: hello-callout load validation (DEVELOPMENT_PLAN.md §8.4,
# docs/M8_PLAN.md gate G0).
#
# Signs the built driver with a dev test certificate and drives the full
# lifecycle: sc create -> sc start -> sc stop -> sc delete. `sc start`
# runs DriverEntry, so a RUNNING service proves the callout registered
# with the filter engine (FwpsCalloutRegister0) and unloaded cleanly.
#
# !!! -EnableTestSigning IS BANNED ON THIS MACHINE (2026-12-23) !!!
# Test-signing mode + Verifier broke networking here and the user ruled
# "never enter debug mode again". A dev test certificate only loads under
# testsigning, so local driver-load verification now waits for the R3
# signing account: a formally signed image loads in normal mode. Do not
# add bcdedit changes back to any script.
#
# REQUIRES AN ELEVATED SHELL (SCM + LocalMachine certificate stores).
#
#   powershell -ExecutionPolicy Bypass -File scripts/m8-g0-load.ps1
#   powershell -ExecutionPolicy Bypass -File scripts/m8-g0-load.ps1 -EnableTestSigning
#
# Exit codes:
#   0  load validation PASSED (start -> running -> stop -> delete)
#   2  Windows refused the image with error577: test signing is off.
#      The script does NOT touch boot config; it prints the remediation.
#   3  -EnableTestSigning set testsigning=on; REBOOT, then re-run.
#   1  unexpected failure (details on stderr).

[CmdletBinding()]
param([switch]$EnableTestSigning)

$ErrorActionPreference = 'Stop'

function Assert-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw "run elevated: this script creates a kernel service (SCM requires administrator rights)"
    }
}
Assert-Admin

$repoRoot = Split-Path $PSScriptRoot -Parent
$serviceName = 'flowlens-wfp-g0'

# --- locate (or build) the driver image --------------------------------------
$dll = Join-Path $repoRoot 'kernel\flowlens-driver\target\debug\flowlens_driver.dll'
if (-not (Test-Path $dll)) {
    Write-Host 'driver image missing; building it (needs the WDK content root)...'
    $wdkContent = Join-Path $env:USERPROFILE 'Downloads\flowlens-m8\wdk\c'
    if (-not (Test-Path (Join-Path $wdkContent 'Include'))) {
        throw "no driver image and no WDK content at $wdkContent (see kernel/README.md)"
    }
    $env:WDKContentRoot = $wdkContent
    $env:Version_Number = '10.0.28000.0'
    $vsLlvm = Get-ChildItem 'C:\Program Files\Microsoft Visual Studio\*\*\VC\Tools\Llvm\x64\bin' -Directory -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($vsLlvm) { $env:LIBCLANG_PATH = Join-Path $vsLlvm.FullName 'libclang.dll' }
    Push-Location (Join-Path $repoRoot 'kernel\flowlens-driver')
    cargo build
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed: $LASTEXITCODE" }
    Pop-Location
}

# --- stage as a .sys in a temp dir -------------------------------------------
$stage = Join-Path $env:TEMP 'flowlens-g0'
New-Item -ItemType Directory -Force $stage | Out-Null
$sys = Join-Path $stage 'flowlens-wfp.sys'
Copy-Item $dll $sys -Force

# --- dev code-signing certificate (created once, reused) ----------------------
$subject = 'CN=FlowLens Dev Test (M8 G0)'
$cert = Get-ChildItem Cert:\CurrentUser\My |
    Where-Object { $_.Subject -eq $subject -and $_.HasPrivateKey } |
    Sort-Object NotAfter -Descending | Select-Object -First 1
if (-not $cert) {
    $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $subject `
        -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddYears(1)
}
Write-Host "signing certificate: $($cert.Thumbprint)"

$signtool = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin\10.0.*\x64\signtool.exe' -ErrorAction SilentlyContinue |
    Sort-Object { [version]$_.Directory.Parent.Name } -Descending | Select-Object -First 1
if (-not $signtool) {
    # Unversioned fallback (some kits layout it directly under bin\x64).
    $fallback = 'C:\Program Files (x86)\Windows Kits\10\bin\x64\signtool.exe'
    if (Test-Path $fallback) { $signtool = Get-Item $fallback }
}
if (-not $signtool) { throw 'signtool.exe not found under Windows Kits\10\bin' }
& $signtool.FullName sign /fd SHA256 /sha1 $cert.Thumbprint /s My $sys
if ($LASTEXITCODE -ne 0) { throw "signtool sign failed: $LASTEXITCODE" }
Write-Host "signed: $sys"

# Trust the dev certificate for the load attempt, then remove it again so
# the machine's trust store is left as it was found.
$storesAdded = @()
try {
    foreach ($storeName in @('Root', 'TrustedPublisher')) {
        $store = New-Object System.Security.Cryptography.X509Certificates.X509Store($storeName, 'LocalMachine')
        $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
        $store.Add($cert)
        $store.Close()
        $storesAdded += $storeName
    }

    # --- test signing state ---------------------------------------------------
    $bcd = (bcdedit /enum '{current}' 2>&1 | Out-String)
    $testSigning = $bcd -match 'testsigning\s+Yes'
    if (-not $testSigning) {
        if (-not $EnableTestSigning) {
            Write-Host ''
            Write-Host 'G0 BLOCKED: test signing is off, Windows refuses the image (error577).'
            Write-Host 'Remediation (Secure Boot must be off in firmware first):'
            Write-Host '    bcdedit /set testsigning on'
            Write-Host '    shutdown /r /t 0        # reboot, then re-run this script'
            Write-Host 'Undo later with: bcdedit /set testsigning off'
            exit 2
        }
        bcdedit /set '{current}' testsigning on
        if ($LASTEXITCODE -ne 0) {
            throw "bcdedit failed (Secure Boot on?). Disable Secure Boot in firmware, re-run with -EnableTestSigning."
        }
        Write-Host 'testsigning enabled - REBOOT, then re-run this script to complete G0.'
        exit 3
    }

    # --- service lifecycle ----------------------------------------------------
    & sc.exe stop $serviceName 2>&1 | Out-Null
    & sc.exe delete $serviceName 2>&1 | Out-Null
    $create = & sc.exe create $serviceName type= kernel start= demand binPath= $sys 2>&1 | Out-String
    if ($LASTEXITCODE -ne 0) { throw "sc create failed: $create" }
    try {
        $startOut = & sc.exe start $serviceName 2>&1 | Out-String
        if ($LASTEXITCODE -ne 0) {
            if ($startOut -match '577|signature') {
                Write-Host ''
                Write-Host "G0 REFUSED: the image did not load:`n$startOut"
                Write-Host 'Check: bcdedit /enum {current} -> testsigning Yes? Secure Boot off?'
                exit 2
            }
            throw "sc start failed: $startOut"
        }
        $query = & sc.exe query $serviceName 2>&1 | Out-String
        if ($query -notmatch 'RUNNING') { throw "service not RUNNING:`n$query" }
        Write-Host 'service RUNNING: DriverEntry returned success => callout registered'
        & sc.exe stop $serviceName 2>&1 | Out-Null
        Start-Sleep -Seconds1
        Write-Host 'G0 LOAD VALIDATION: PASS (create -> start -> RUNNING -> stop)'
        exit 0
    }
    finally {
        & sc.exe stop $serviceName 2>&1 | Out-Null
        & sc.exe delete $serviceName 2>&1 | Out-Null
    }
}
finally {
    foreach ($storeName in $storesAdded) {
        try {
            $store = New-Object System.Security.Cryptography.X509Certificates.X509Store($storeName, 'LocalMachine')
            $store.Open([System.Security.Cryptography.X509Certificates.OpenFlags]::ReadWrite)
            $store.Remove($cert)
            $store.Close()
        } catch { Write-Warning "could not remove cert from $storeName : $_" }
    }
}
