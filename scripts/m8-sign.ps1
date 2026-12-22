# m8-sign.ps1 - code-signing helper (M8 W4 item 1: attestation pipeline).
#
# What this script DOES: sign files with signtool using an existing
# code-signing certificate (by thumbprint) - the mechanics of the
# pipeline, runnable end-to-end with a locally-created test certificate.
#
# What it deliberately does NOT do: attestation/HLK submission. That half
# needs the external signing account (plan R3, section 14.3) - the production
# runbooks below are the only difference:
#
#   Microsoft Trusted Signing (attestation):
#     signtool sign /fd SHA256 /td SHA256 /tr http://timestamp.digicert.com `
#       /dlib <attestation-dll> /dmdf <metadata-xml> <files>
#     (account + azure creds from the signing service; lead-time risk R3)
#
#   Partner Center (classic):
#     signtool sign /fd SHA256 /ac MSFT1.cab /n "FlowLens" ... <files>
#     (cross-cert from the signing account, then HLK submission per section 14.3)
#
# Usage:
#   .\scripts\m8-sign.ps1 -CreateTestCert            # once: mint a cert
#   .\scripts\m8-sign.ps1 -Files a.exe,b.msi -Thumbprint <sha1>
#   .\scripts\m8-sign.ps1 -Files a.exe -CreateTestCert   # mint + sign

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string[]]$Files,
    [string]$Thumbprint,
    [switch]$CreateTestCert,
    [string]$Subject = 'CN=FlowLens Test Signing',
    [string]$TimestampUrl = 'http://timestamp.digicert.com',
    [switch]$NoTimestamp,
    # Self-signed test certificates chain to an untrusted root, so
    # `/pa` verification fails by design; production signing must NOT
    # pass this flag.
    [switch]$SkipVerify
)

$ErrorActionPreference = 'Stop'

function Find-SignTool {
    $kits = 'C:\Program Files (x86)\Windows Kits\10\bin'
    if (Test-Path $kits) {
        $tool = Get-ChildItem $kits -Directory |
            Where-Object { $_.Name -match '^\d+\.\d+\.\d+\.\d+$' } |
            Sort-Object { [version]$_.Name } -Descending |
            ForEach-Object { Join-Path $_.FullName 'x64\signtool.exe' } |
            Where-Object { Test-Path $_ } |
            Select-Object -First 1
        if ($tool) { return $tool }
    }
    $onPath = Get-Command signtool.exe -ErrorAction SilentlyContinue
    if ($onPath) { return $onPath.Source }
    throw 'signtool.exe not found (install the Windows SDK/WDK)'
}

if ($CreateTestCert) {
    $existing = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert -ErrorAction SilentlyContinue |
        Where-Object { $_.Subject -eq $Subject -and $_.NotAfter -gt (Get-Date) } |
        Select-Object -First 1
    if ($existing) {
        $Thumbprint = $existing.Thumbprint
        Write-Host "reusing test cert $Thumbprint ($Subject)"
    } else {
        $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $Subject `
            -CertStoreLocation Cert:\CurrentUser\My -NotAfter (Get-Date).AddYears(1)
        $Thumbprint = $cert.Thumbprint
        Write-Host "created test cert $Thumbprint ($Subject) - self-signed, TESTSIGNING only"
    }
}
if (-not $Thumbprint) { throw 'pass -Thumbprint or -CreateTestCert' }

$signtool = Find-SignTool
Write-Host "signtool: $signtool"

foreach ($file in $Files) {
    if (-not (Test-Path $file)) { throw "file not found: $file" }
    $args = @('sign', '/fd', 'SHA256', '/sha1', $Thumbprint, '/d', 'FlowLens')
    if (-not $NoTimestamp) {
        $args += @('/td', 'SHA256', '/tr', $TimestampUrl)
    }
    $args += $file
    & $signtool @args
    if ($LASTEXITCODE -ne 0) { throw "sign failed for ${file}: $LASTEXITCODE" }
    if ($SkipVerify) {
        Write-Host "signed (verify skipped: test certificate): $file"
    } else {
        & $signtool verify /pa $file
        if ($LASTEXITCODE -ne 0) { throw "verify failed for ${file}: $LASTEXITCODE" }
        Write-Host "signed + verified: $file"
    }
}
