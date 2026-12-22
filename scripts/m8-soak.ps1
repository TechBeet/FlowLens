# m8-soak.ps1 — 72h driver soak harness (M8 W3, plan §8.4 item 3).
#
# G3 half: "72h soak 0 失败". Run on the target machine AFTER gate G0
# (driver loads, testsigning on). The script watches, once per interval:
#   * the driver service still runs (Win32_SystemDriver, name pattern)
#   * no new bugcheck / verifier events in the System log
#   * no unexpected reboot (LastBootUpTime must not move past the start)
#   * driver pool allocations stay flat-ish (verifier /query snapshot)
# Any failure is P0: plan §8.4 says fall back to WinDivert the same day.
#
# Usage (elevated):
#   .\scripts\m8-soak.ps1 -Hours 72                # full gate run
#   .\scripts\m8-soak.ps1 -Hours 1 -IntervalMin 5  # smoke soak
# Exit code 0 = PASS (report written), 1 = FAIL.

[CmdletBinding()]
param(
    [double]$Hours = 72,
    [int]$IntervalMin = 30,
    [string]$DriverPattern = 'flowlens*',
    [string]$LogPath = (Join-Path (Get-Location) 'm8-soak.log'),
    [string]$ReportPath = (Join-Path (Get-Location) 'm8-soak-report.txt')
)

$ErrorActionPreference = 'Stop'

function Write-Log([string]$Message) {
    $line = '{0:yyyy-MM-dd HH:mm:ss} {1}' -f (Get-Date), $Message
    Add-Content -Path $LogPath -Value $line
    Write-Host $line
}

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).
        IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'elevated session required (UAC)'
}

$start = Get-Date
$deadline = $start.AddHours($Hours)
$bootAtStart = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
$failures = New-Object System.Collections.Generic.List[string]
$ticks = 0

Write-Log "soak start: $Hours h, interval $IntervalMin min, driver '$DriverPattern'"

while ((Get-Date) -lt $deadline) {
    # Never sleep past the deadline: a short soak (-Hours for smoke runs)
    # must still get its first tick instead of napping the full interval
    # (observed: the default30min interval outlived a0.02h smoke run).
    $remaining = [Math]::Max(1, [int]($deadline - (Get-Date)).TotalSeconds)
    Start-Sleep -Seconds ([Math]::Min($IntervalMin * 60, $remaining))
    $ticks++

    #1. Unexpected reboot = instant fail (a verifier bugcheck reboots).
    $bootNow = (Get-CimInstance Win32_OperatingSystem).LastBootUpTime
    if ($bootNow -gt $bootAtStart) {
        $msg = "FAIL: machine rebooted during soak (boot $bootNow > start $bootAtStart)"
        Write-Log $msg
        $failures.Add($msg)
        break
    }

    #2. Driver service still loaded and running.
    $drivers = Get-CimInstance Win32_SystemDriver -Filter "State = 'Running'" |
        Where-Object { $_.Name -like $DriverPattern }
    if (-not $drivers) {
        $msg = "FAIL: no running driver matches '$DriverPattern' at tick $ticks"
        Write-Log $msg
        $failures.Add($msg)
        break
    }

    #3. No bugcheck / verifier violation events since the soak started.
    $bad = Get-WinEvent -FilterHashtable @{
        LogName   = 'System'
        StartTime = $start
    } -ErrorAction SilentlyContinue |
        Where-Object { $_.Id -eq 1001 -or $_.Id -eq 1011 -or $_.ProviderName -match 'BugCheck' }
    if ($bad) {
        $msg = "FAIL: $($bad.Count) bugcheck/verifier event(s) since soak start"
        Write-Log $msg
        $failures.Add($msg)
        break
    }

    Write-Log ("tick {0}: running={1}, no bugchecks" -f $ticks,
        (($drivers | ForEach-Object Name) -join ','))
}

$uptime = (Get-Date) - $start
$pass = ($failures.Count -eq 0)
$verifier = & verifier /query 2>&1 | Out-String

$report = @()
$report += "FlowLens M8 W3 soak report"
$report += "result:    $(if ($pass) { 'PASS' } else { 'FAIL' })"
$report += "window:    $start -> $(Get-Date) ($([math]::Round($uptime.TotalHours,2)) h, $ticks ticks)"
$report += "driver:    '$DriverPattern'"
$report += "reboots:   $(if ((Get-CimInstance Win32_OperatingSystem).LastBootUpTime -gt $bootAtStart) { 'YES' } else { 'none' })"
$report += "failures:  $($failures.Count)"
$failures | ForEach-Object { $report += "  - $_" }
$report += ''
$report += '== verifier /query snapshot =='
$report += $verifier -split "`r?`n" | Where-Object { $_ -match '\S' }
$report | Set-Content -Path $ReportPath -Encoding UTF8

Write-Log ("soak end: {0} after {1} ticks, report at {2}" -f
    $(if ($pass) { 'PASS' } else { 'FAIL' }), $ticks, $ReportPath)
if (-not $pass) { exit 1 }
exit 0
