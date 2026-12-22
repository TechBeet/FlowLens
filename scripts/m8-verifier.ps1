# m8-verifier.ps1 — Driver Verifier harness for flowlens_driver (M8 W3).
#
# G3 half: "Verifier 零违规". The actual run needs the driver LOADED,
# which needs testsigning + a reboot (gate G0, scripts/m8-g0-load.ps1) —
# this script is the固化 half: configure -> reboot -> workload -> read
# violations -> reset, with a self-healing boot mode so a verifier hit
# can never leave the machine unbootable.
#
# Flag values are the authoritative ones from `verifier /?` on the host:
#   0x00000001 special pool          0x00000002 force IRQL checking
#   0x00000008 pool tracking         0x00000010 I/O verification
#   0x00000020 deadlock detection    0x00000080 DMA checking
#   0x00000100 security checks       0x00000800 misc checks
#   0x00020000 DDI compliance        0x00000004 randomized low-resource sim
# The default below is the standard set (0x209BB) + low-resource (0x4).
#
# Usage (elevated):
#   .\scripts\m8-verifier.ps1 configure    # apply flags, asks for reboot
#   .\scripts\m8-verifier.ps1 status       # verifier /querysettings
#   .\scripts\m8-verifier.ps1 violations   # stats + bugcheck scan since -Since
#   .\scripts\m8-verifier.ps1 reset        # verifier /reset

[CmdletBinding()]
param(
    [Parameter(Position = 0)]
    [ValidateSet('configure', 'status', 'violations', 'reset')]
    [string]$Phase = 'status',

    [string]$Driver = 'flowlens_driver.sys',

    # standard set + randomized low-resource simulation (see header).
    [string]$Flags = '0x209BF',

    # For `violations`: earliest time to scan the System log from
    # (defaults to the last boot — a verifier hit bugchecks, so anything
    # since boot counts).
    [datetime]$Since = [datetime]::MinValue
)

$ErrorActionPreference = 'Stop'

function Require-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $principal = New-Object Security.Principal.WindowsPrincipal($id)
    if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
        throw 'elevated session required (UAC)'
    }
}

function Invoke-Verifier([string[]]$VerifierArgs) {
    # verifier writes to stdout via the console host; capture as text.
    $out = & verifier @VerifierArgs 2>&1 | Out-String
    return $out
}

switch ($Phase) {
    'configure' {
        Require-Admin
        Write-Host "applying verifier flags $Flags to $Driver"
        # Self-healing boot mode: if the flagged driver takes the boot
        # down, the next boot clears the configuration automatically.
        Invoke-Verifier @('/bootmode', 'resetonbootfail') | Write-Host
        $out = Invoke-Verifier @('/flags', $Flags, '/driver', $Driver)
        Write-Host $out
        if ($LASTEXITCODE -ne 0) {
            throw ("verifier /flags failed: {0} - hint: a /reset that has not been " +
                "rebooted yet blocks re-configuring (verifier applies transitions at " +
                "boot); reboot and retry, and confirm the .sys name matches an " +
                "installed driver.") -f $LASTEXITCODE
        }
        Write-Host ''
        Write-Host 'REBOOT REQUIRED — the flags bind when the driver loads.'
        Write-Host 'Next: reboot, run scripts/m8-g0-load.ps1, exercise the'
        Write-Host 'driver, then: m8-verifier.ps1 violations'
    }

    'status' {
        Invoke-Verifier @('/querysettings') | Write-Host
    }

    'violations' {
        Require-Admin
        if ($Since -eq [datetime]::MinValue) {
            $Since = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
        }
        Write-Host "== verifier statistics since $Since =="
        Invoke-Verifier @('/query') | Write-Host

        Write-Host "== system log scan (bugchecks / verifier violations) =="
        $events = Get-WinEvent -FilterHashtable @{
            LogName   = 'System'
            StartTime = $Since
        } -ErrorAction SilentlyContinue |
            Where-Object {
                # System-level failures only: a bugcheck report (provider
                # BugCheck / WER-SystemErrorReporting), not every app-crash
                # WER1001 on the box (that would false-fail the gate).
                ($_.Id -eq 1001 -and $_.ProviderName -match 'BugCheck|SystemErrorReporting') -or
                $_.Id -eq 1011 -or
                $_.ProviderName -match 'BugCheck'
            }
        if ($events) {
            $events | Format-List TimeCreated, Id, ProviderName, Message
            throw 'FAIL: bugcheck/verifier events found in the scan window'
        }
        Write-Host 'PASS: no bugcheck or verifier violation events since boot'
    }

    'reset' {
        Require-Admin
        Invoke-Verifier @('/reset') | Write-Host
        # The exit code is not trustworthy here (observed: /reset returned
        #2 while querysettings already read0x0) — the STATE is the truth.
        $settings = Invoke-Verifier @('/querysettings')
        if ($settings -notmatch '0x00000000') {
            throw "verifier /reset did not clear the flags:`n$settings"
        }
        Write-Host 'verifier configuration cleared (flags read0x0)'
    }
}
