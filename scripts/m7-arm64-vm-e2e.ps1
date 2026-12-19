<#
.SYNOPSIS
  M7 ARM64 VM end-to-end (plan §13 M7 DoD: "ARM64 VM E2E").

.DESCRIPTION
  Same shape as scripts/m7-x86-vm-e2e.ps1 but for an ARM64 Windows
  guest, which needs an **ARM64 host**: x64 Hyper-V cannot boot ARM64
  guests, so the script refuses to start anywhere else instead of
  failing halfway through.
    1. prerequisites: ARM64 host, elevated shell, Hyper-V module, a
       Win11 ARM64 VHDX (-Vhd),
    2. creates a **Generation 2** VM (ARM64 guests are UEFI-only) and
       boots it,
    3. copies the aarch64 svc/cli/bridge + scripted replay in over
       PowerShell Direct,
    4. in-guest E2E: install -> start -> ping -> scripted capture ->
       sessions read-back -> mcp bridge initialize -> stop -> uninstall,
    5. tears the VM down (unless -Keep), exits 1 on any failure.

  On a non-ARM64 host this script exits with the reason and a pointer to
  scripts/m7-arm64-build.ps1, which is what can run here.

.EXAMPLE
  powershell -ExecutionPolicy Bypass -File scripts/m7-arm64-vm-e2e.ps1 -Vhd C:\vm\win11-arm64.vhdx -Credential (Get-Credential)
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string]$Vhd,
    [string]$VmName = "flowlens-m7-arm64",
    [int]$MemoryMB = 4096,
    [int]$CpuCount = 4,
    [pscredential]$Credential,
    [switch]$Keep
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$binDir = Join-Path $root "target\aarch64-pc-windows-msvc\debug"
$outDir = Join-Path $env:TEMP "flowlens-m7-arm64-vm"
New-Item -ItemType Directory -Force -Path $outDir | Out-Null

function Write-Step([string]$t) { Write-Host "== $t" -ForegroundColor Cyan }
function Fail([string]$m) { throw $m }

# ------------------------------------------------------- prerequisites
Write-Step "checking prerequisites"

# Windows PowerShell 5.1 reports [Environment]::OSArchitecture as null on
# some builds, so take the .NET RuntimeInformation value and fall back to
# WMI (localized strings) only if that is unavailable.
$hostArch = ""
try {
    $hostArch = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString()
} catch {
    $hostArch = ""
}
if ($hostArch -eq "") {
    $hostArch = (Get-CimInstance Win32_OperatingSystem -ErrorAction SilentlyContinue).OSArchitecture
}
if ($hostArch -ne "Arm64") {
    Fail ("ARM64 VMs need an ARM64 host (this host is {0}). Run scripts/m7-arm64-build.ps1 here, and this script on an ARM64 machine." -f $hostArch)
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Fail "Hyper-V VM creation needs an elevated shell."
}
if (-not (Get-Module -ListAvailable -Name Hyper-V)) {
    Fail "Hyper-V PowerShell module is missing."
}
if (-not (Test-Path $Vhd)) { Fail "guest image not found: $Vhd" }
foreach ($exe in @("flowlens-svc.exe", "flowlens-cli.exe", "flowlens-mcp-bridge.exe")) {
    if (-not (Test-Path (Join-Path $binDir $exe))) {
        Fail "missing $exe - run: cargo build --workspace --target aarch64-pc-windows-msvc"
    }
}
if (-not $Credential) { $Credential = Get-Credential -Message "Credentials for the ARM64 Windows guest" }

function Assert-PeArm64([string]$path) {
    $b = [IO.File]::ReadAllBytes($path)
    if ([BitConverter]::ToUInt16($b, 0) -ne 0x5A4D) { return $false }
    $pe = [BitConverter]::ToUInt32($b, 0x3C)
    return ([BitConverter]::ToUInt32($b, $pe) -eq 0x00004550) -and
        ([BitConverter]::ToUInt16($b, $pe + 4) -eq 0xAA64)
}
foreach ($exe in @("flowlens-svc.exe", "flowlens-cli.exe", "flowlens-mcp-bridge.exe")) {
    if (-not (Assert-PeArm64 (Join-Path $binDir $exe))) { Fail "$exe is not an ARM64 PE" }
}
Write-Host "    ARM64 host, elevated, Hyper-V present, image + ARM64 binaries ok"

# -------------------------------------------------------- replay script
$scriptPath = Join-Path $outDir "m7-arm64-vm-replay.jsonl"
function New-U16([int]$v) { return , [byte[]]([byte](($v -shr 8) -band 0xFF), [byte]($v -band 0xFF)) }
function New-U32([uint32]$v) {
    return , [byte[]](
        [byte](($v -shr 24) -band 0xFF), [byte](($v -shr 16) -band 0xFF),
        [byte](($v -shr 8) -band 0xFF), [byte]($v -band 0xFF)
    )
}
function New-TcpPacket {
    param([string]$Src, [string]$Dst, [int]$Sport, [int]$Dport,
        [uint32]$Seq, [uint32]$Ack, [int]$Flags, [byte[]]$Payload)
    if ($null -eq $Payload) { $Payload = [byte[]]::new(0) }
    $total = 20 + 20 + $Payload.Length
    $bytes = New-Object System.Collections.Generic.List[byte]
    $bytes.Add(0x45); $bytes.Add(0x00)
    $bytes.AddRange((New-U16 $total))
    $bytes.AddRange([byte[]](0x00, 0x00, 0x40, 0x00))
    $bytes.Add(64); $bytes.Add(6)
    $bytes.AddRange([byte[]](0x00, 0x00))
    $bytes.AddRange(([System.Net.IPAddress]::Parse($Src)).GetAddressBytes())
    $bytes.AddRange(([System.Net.IPAddress]::Parse($Dst)).GetAddressBytes())
    $bytes.AddRange((New-U16 $Sport)); $bytes.AddRange((New-U16 $Dport))
    $bytes.AddRange((New-U32 $Seq)); $bytes.AddRange((New-U32 $Ack))
    $bytes.Add(0x50); $bytes.Add($Flags)
    $bytes.AddRange([byte[]](0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00))
    $bytes.AddRange($Payload)
    return , $bytes.ToArray()
}
function To-Hex([byte[]]$b) { return ($b | ForEach-Object { $_.ToString("x2") }) -join "" }

$req = [Text.Encoding]::ASCII.GetBytes(
    "GET /m7-arm64 HTTP/1.1`r`nHost: arm64vm.test`r`nUser-Agent: m7-arm64`r`n`r`n")
$resp = [Text.Encoding]::ASCII.GetBytes(
    "HTTP/1.1 200 OK`r`nContent-Type: text/plain`r`nContent-Length: 2`r`n`r`nok")
$reqEnd = 1000 + 1 + $req.Length
$respEnd = 5000 + 1 + $resp.Length
$packets = @(
    @{ d = "outbound"; p = (New-TcpPacket "10.3.0.1" "10.3.0.2" 40000 80 1000 0 0x02 $null) },
    @{ d = "inbound"; p = (New-TcpPacket "10.3.0.2" "10.3.0.1" 80 40000 5000 1001 0x12 $null) },
    @{ d = "outbound"; p = (New-TcpPacket "10.3.0.1" "10.3.0.2" 40000 80 1001 5001 0x10 $null) },
    @{ d = "outbound"; p = (New-TcpPacket "10.3.0.1" "10.3.0.2" 40000 80 1001 5001 0x18 $req) },
    @{ d = "inbound"; p = (New-TcpPacket "10.3.0.2" "10.3.0.1" 80 40000 5001 $reqEnd 0x18 $resp) },
    @{ d = "outbound"; p = (New-TcpPacket "10.3.0.1" "10.3.0.2" 40000 80 $reqEnd $respEnd 0x11 $null) },
    @{ d = "inbound"; p = (New-TcpPacket "10.3.0.2" "10.3.0.1" 80 40000 $respEnd $reqEnd 0x11 $null) }
)
@($packets | ForEach-Object { '{"direction":"' + $_.d + '","hex":"' + (To-Hex $_.p) + '"' } + '}') |
    Set-Content -Path $scriptPath -Encoding ascii

# ------------------------------------------------------------ the VM
$session = $null
try {
    Write-Step "creating Generation2 VM '$VmName'"
    Get-VM -Name $VmName -ErrorAction SilentlyContinue | ForEach-Object {
        Stop-VM -Name $VmName -Force -TurnOff -ErrorAction SilentlyContinue
        Remove-VM -Name $VmName -Force
    }
    $null = New-VM -Name $VmName -Generation2 -MemoryStartupBytes ($MemoryMB * 1MB) `
        -VHDPath $Vhd -SwitchName (Get-VMSwitch | Select-Object -First 1).Name
    Set-VMProcessor -Name $VmName -Count $CpuCount
    Set-VMMemory -Name $VmName -DynamicMemoryEnabled $false
    # Secure Boot with the Microsoft Windows template (ARM64 guests need it).
    Set-VMFirmware -Name $VmName -EnableSecureBoot On -SecureBootTemplate "MicrosoftWindows"
    Start-VM -Name $VmName
    Write-Host "    VM started (Gen2/UEFI, $MemoryMB MB, $CpuCount vCPU)"

    Write-Step "waiting for PowerShell Direct (guest boot)"
    $deadline = (Get-Date).AddMinutes(8)
    while ((Get-Date) -lt $deadline) {
        try {
            $session = New-PSSession -VMName $VmName -Credential $Credential -ErrorAction Stop
            break
        } catch {
            Start-Sleep -Seconds 10
        }
    }
    if (-not $session) { Fail "guest never accepted PowerShell Direct (8 min timeout)" }
    Write-Host "    guest session established"

    Write-Step "copying the aarch64 product into the guest"
    $guestDir = "C:\flowlens"
    Invoke-Command -Session $session -ScriptBlock {
        param($dir)
        if (Test-Path $dir) { Remove-Item -Recurse -Force $dir }
        New-Item -ItemType Directory -Path $dir | Out-Null
    } -ArgumentList $guestDir
    foreach ($exe in @("flowlens-svc.exe", "flowlens-cli.exe", "flowlens-mcp-bridge.exe")) {
        Copy-Item -Path (Join-Path $binDir $exe) -Destination "$guestDir\$exe" -ToSession $session
    }
    Copy-Item -Path $scriptPath -Destination "$guestDir\replay.jsonl" -ToSession $session

    Write-Step "in-guest E2E: install, capture, verify, mcp, uninstall"
    $result = Invoke-Command -Session $session -ScriptBlock {
        param($dir)
        Set-Location $dir
        $ErrorActionPreference = "Continue"
        $log = @()

        $out = & .\flowlens-svc.exe install --engine mock 2>&1 | Out-String
        $log += "install: $out"
        if ($LASTEXITCODE -ne 0) { return @{ ok = $false; stage = "install"; log = ($log -join "`n") } }
        $out = & .\flowlens-svc.exe start 2>&1 | Out-String
        $log += "start: $out"
        if ($LASTEXITCODE -ne 0) { return @{ ok = $false; stage = "start"; log = ($log -join "`n") } }

        $deadline = (Get-Date).AddSeconds(30)
        $pong = $false
        do {
            $out = & .\flowlens-cli.exe ping 2>&1 | Out-String
            if ($out -match '"pong"') { $pong = $true; break }
            Start-Sleep -Milliseconds 500
        } while ((Get-Date) -lt $deadline)
        $log += "ping: $out"
        if (-not $pong) { return @{ ok = $false; stage = "ping"; log = ($log -join "`n") } }

        $out = & .\flowlens-cli.exe capture --script .\replay.jsonl --limit 20 2>&1 | Out-String
        $log += "capture: $out"
        if ($LASTEXITCODE -ne 0 -or $out -notmatch '"type":"http"') {
            return @{ ok = $false; stage = "capture"; log = ($log -join "`n") }
        }
        $out = & .\flowlens-cli.exe sessions 2>&1 | Out-String
        $log += "sessions: $out"
        $page = $out | ConvertFrom-Json
        $row = $page.sessions | Where-Object { $_.host -eq "arm64vm.test" } | Select-Object -First 1
        if (-not $row -or $row.method -ne "GET" -or $row.status -ne 200) {
            return @{ ok = $false; stage = "sessions"; log = ($log -join "`n") }
        }

        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = ".\flowlens-mcp-bridge.exe"
        $psi.WorkingDirectory = (Get-Location).Path
        $psi.RedirectStandardInput = $true
        $psi.RedirectStandardOutput = $true
        $psi.UseShellExecute = $false
        $bridge = [System.Diagnostics.Process]::Start($psi)
        $bridge.StandardInput.AutoFlush = $true
        $bridge.StandardInput.WriteLine(
            '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"m7-vm","version":"0"}}}')
        $task = $bridge.StandardOutput.ReadLineAsync()
        $line = if ($task.Wait(10000)) { $task.Result } else { $null }
        $bridge.StandardInput.Close()
        $exited = $bridge.WaitForExit(5000)
        if ($null -eq $line -or $line -notmatch '"name":"flowlens"' -or -not $exited -or $bridge.ExitCode -ne 0) {
            return @{ ok = $false; stage = "bridge"; log = ($log -join "`n") }
        }

        $out = & .\flowlens-svc.exe stop 2>&1 | Out-String
        $log += "stop: $out"
        $out = & .\flowlens-svc.exe uninstall 2>&1 | Out-String
        $log += "uninstall: $out"
        if ($LASTEXITCODE -ne 0) { return @{ ok = $false; stage = "uninstall"; log = ($log -join "`n") } }

        return @{ ok = $true; stage = "done"; log = ($log -join "`n") }
    } -ArgumentList $guestDir

    $result.log | Set-Content -Path (Join-Path $outDir "guest.log") -Encoding utf8
    if (-not $result.ok) {
        Fail "in-guest E2E failed at stage '$($result.stage)' (log: $outDir\guest.log)"
    }
    Write-Host "    install/ping/capture/sessions/bridge/uninstall all green on the guest"

    Write-Host ""
    Write-Host "---- M7 ARM64 VM E2E summary ----"
    "vm   : $VmName (Gen2, ARM64 guest)" | Write-Host
    "bins : aarch64 svc/cli/bridge executed natively in the guest" | Write-Host
    "e2e  : install -> ping -> capture -> sessions -> bridge -> uninstall" | Write-Host
    "log  : $outDir\guest.log" | Write-Host
    Write-Host "M7 ARM64 VM E2E: PASS" -ForegroundColor Green
}
finally {
    if ($session) { Remove-PSSession $session -ErrorAction SilentlyContinue }
    if (-not $Keep) {
        Get-VM -Name $VmName -ErrorAction SilentlyContinue | ForEach-Object {
            Stop-VM -Name $VmName -Force -TurnOff -ErrorAction SilentlyContinue
            Remove-VM -Name $VmName -Force -ErrorAction SilentlyContinue
        }
    }
}
