# m8-installer-e2e.ps1 - "install -> verify -> uninstall -> verify no
# residue" for BOTH installer channels (M8 W4 gate G4a's CI half; the
# "capture" step needs the driver loaded - gate G0 - and stays external,
# see docs/M8_PLAN.md section 8).
#
# Runs elevated (the installers register services). Driven by the CI
# `installer` job for each channel; also runnable by hand:
#   .\scripts\m8-installer-e2e.ps1 -Channel msi  -Package dist\FlowLens-0.1.0-x64.msi
#   .\scripts\m8-installer-e2e.ps1 -Channel nsis -Package dist\FlowLens-0.1.0-x64-setup.exe

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [ValidateSet('msi', 'nsis')]
    [string]$Channel,

    [Parameter(Mandatory = $true)]
    [string]$Package,

    [string]$InstallDir,

    # Which channel build this package is: x86 ships no own driver
    # (wdk-build refuses x86 - roadmap L5), so the payload list and the
    # driver-service assertion adapt to it.
    [ValidateSet('x64', 'x86')]
    [string]$Arch = 'x64',

    # MSI only: hosts without the WebView2 runtime (CI images) pass the
    # documented escape hatch; the detection itself is asserted by the
    # package's LaunchCondition, not skipped silently here.
    [switch]$SkipWebView2Check
)

$ErrorActionPreference = 'Stop'

$id = [Security.Principal.WindowsIdentity]::GetCurrent()
if (-not (New-Object Security.Principal.WindowsPrincipal($id)).
        IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'elevated session required (the installers register services)'
}
if (-not (Test-Path $Package)) { throw "package not found: $Package" }
$Package = (Resolve-Path $Package).Path

$script:failures = New-Object System.Collections.Generic.List[string]
function Check([bool]$Cond, [string]$Msg) {
    if ($Cond) { Write-Host "  ok   $Msg" }
    else { Write-Host "  FAIL $Msg"; $script:failures.Add($Msg) }
}

# The payload contract — identical in installer/nsis/flowlens.nsi and
# installer/wix/flowlens.wxs (both channels must ship the same bytes);
# x86 adds no own driver (see the -Arch param).
$PayloadFiles = @(
    'flowlens-svc.exe', 'flowlens-cli.exe', 'flowlens-mcp-bridge.exe',
    'flowlens-ui.exe', 'WinDivert.dll',
    $(if ($Arch -eq 'x64') { 'flowlens-wfp.sys' } else { $null }),
    $(if ($Arch -eq 'x64') { 'WinDivert64.sys' } else { 'WinDivert32.sys' }),
    'WinDivert-LICENSE.txt'
) | Where-Object { $_ }

if (-not $InstallDir) {
    # x86 packages install into the (x86) folder (plan §14.4/R5).
    $base = if ($Arch -eq 'x86') { ${env:ProgramFiles(x86)} } else { $env:ProgramFiles }
    $InstallDir = Join-Path $base 'FlowLens'
}

function Assert-Installed([string]$Dir) {
    Write-Host "== verify installed state ($Dir) =="
    foreach ($f in $PayloadFiles) {
        Check (Test-Path (Join-Path $Dir $f)) "file $f"
    }
    $svc = Get-Service -Name 'FlowLensSvc' -ErrorAction SilentlyContinue
    Check ($null -ne $svc) "service FlowLensSvc registered"
    if ($svc) { Check ($svc.Status -ne $null) "service queryable" }

    # The kernel-driver half (drivers are invisible to Get-Service);
    # x86 ships no own driver, so the service never registers one there.
    if ($Arch -eq 'x64') {
        $drv = & sc.exe query flowlens-wfp 2>&1 | Out-String
        Check ($LASTEXITCODE -eq 0 -and $drv -match 'flowlens-wfp') "driver service flowlens-wfp registered"
    } else {
        & sc.exe query flowlens-wfp *> $null
        Check ($LASTEXITCODE -ne 0) "no stray flowlens-wfp service on the x86 channel"
    }

    # The service binary answers its own lifecycle query.
    $q = & (Join-Path $Dir 'flowlens-svc.exe') query 2>&1 | Out-String
    Check ($LASTEXITCODE -eq 0) "flowlens-svc query exits 0 (got: $($q.Trim() -split "`r?`n" | Select-Object -First 1))"
}

function Assert-Removed([string]$Dir) {
    Write-Host "== verify removal =="
    foreach ($f in $PayloadFiles) {
        Check (-not (Test-Path (Join-Path $Dir $f))) "file $f removed"
    }
    Check (-not (Test-Path $Dir)) "install dir removed"
    $svc = Get-Service -Name 'FlowLensSvc' -ErrorAction SilentlyContinue
    Check ($null -eq $svc) "service FlowLensSvc removed"
    & sc.exe query flowlens-wfp *> $null
    Check ($LASTEXITCODE -ne 0) "driver service flowlens-wfp removed (x64 only, absent everywhere else)"
}

# --- install ---------------------------------------------------------------
Write-Host "== install ($Channel) =="
switch ($Channel) {
    'msi' {
        $log = Join-Path $env:TEMP 'flowlens-e2e-install.log'
        $args = @('/i', $Package, '/qn', '/norestart', "/l*v", $log)
        if ($SkipWebView2Check) { $args += 'FLOWLENS_SKIP_WEBVIEW2=1' }
        $p = Start-Process -FilePath 'msiexec.exe' -ArgumentList $args -Wait -PassThru
        Check (@(0, 1641, 3010) -contains $p.ExitCode) "msiexec install exit $($p.ExitCode)"
        if ($p.ExitCode -notin @(0, 1641, 3010) -and (Test-Path $log)) {
            Get-Content $log | Select-Object -Last 40 | ForEach-Object { "    | $_" }
        }
    }
    'nsis' {
        # /D must be the last, unquoted argument (NSIS contract).
        $p = Start-Process -FilePath $Package -ArgumentList @('/S', "/D=$InstallDir") -Wait -PassThru
        Check ($p.ExitCode -eq 0) "setup exit $($p.ExitCode)"
    }
}
if ($failures.Count -gt 0) { throw "install phase failed: $($failures -join '; ')" }

Assert-Installed $InstallDir
if ($failures.Count -gt 0) { throw "post-install verification failed: $($failures -join '; ')" }

# --- uninstall -------------------------------------------------------------
Write-Host "== uninstall ($Channel) =="
switch ($Channel) {
    'msi' {
        $p = Start-Process -FilePath 'msiexec.exe' -ArgumentList @('/x', $Package, '/qn', '/norestart') -Wait -PassThru
        Check (@(0, 1641, 3010) -contains $p.ExitCode) "msiexec uninstall exit $($p.ExitCode)"
    }
    'nsis' {
        $un = Join-Path $InstallDir 'Uninstall.exe'
        Check (Test-Path $un) "uninstaller present at $un"
        if (Test-Path $un) {
            $p = Start-Process -FilePath $un -ArgumentList @('/S') -Wait -PassThru
            Check ($p.ExitCode -eq 0) "uninstaller exit $($p.ExitCode)"
        }
    }
}

Assert-Removed $InstallDir

if ($failures.Count -gt 0) {
    Write-Host ''
    Write-Host "E2E FAIL ($Channel): $($failures.Count) problem(s)"
    $failures | ForEach-Object { Write-Host "  - $_" }
    exit 1
}
Write-Host ''
Write-Host "E2E PASS ($Channel): install -> verify -> uninstall -> no residue"
exit 0
