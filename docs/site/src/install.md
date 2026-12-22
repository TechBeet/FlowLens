# Installation

FlowLens ships **two installer channels** with an identical machine
state (M8 W4; CI proves it with an install/uninstall E2E per channel):

| Channel | Artifact | Built by |
|---|---|---|
| MSI | `FlowLens-<version>-x64.msi` | WiX v3 (`installer/wix/flowlens.wxs`) |
| NSIS | `FlowLens-<version>-x64-setup.exe` | NSIS (`installer/nsis/flowlens.nsi`) |

Both channels install the same payload into `Program Files\FlowLens`:

```
flowlens-svc.exe            capture service (SCM: FlowLensSvc)
flowlens-cli.exe            command-line client
flowlens-mcp-bridge.exe     MCP bridge transport
flowlens-ui.exe             desktop shell (Tauri + WebView2)
flowlens-wfp.sys            own WFP kernel driver (SCM: flowlens-wfp)
WinDivert.dll / .sys        fallback backend payload (v2.2.2-A)
WinDivert-LICENSE.txt       upstream license text
```

## Silent install / uninstall

```powershell
# MSI (unattended)
msiexec /i FlowLens-0.1.0-x64.msi /qn
msiexec /x FlowLens-0.1.0-x64.msi /qn

# NSIS (unattended; /D must be the last, unquoted argument)
FlowLens-0.1.0-x64-setup.exe /S /D=C:\Program Files\FlowLens
"C:\Program Files\FlowLens\Uninstall.exe" /S
```

The MSI treats a **missing WebView2 runtime** as a prerequisite and
aborts with a clear message; unattended hosts that provide it separately
pass `FLOWLENS_SKIP_WEBVIEW2=1`. The NSIS channel only warns (non-fatal)
because the service and CLI do not need WebView2 — only `flowlens-ui`
does.

## What registration does

Both installers call the same tested Rust path
(`flowlens-svc install --engine auto`):

1. registers **FlowLensSvc** (auto-start, restart policy5s/10s/60s);
2. registers the **flowlens-wfp** kernel driver beside the exe
   (auto-start so the WFP device exists again after every reboot) and
   tries to start it once — an unsigned image does *not* fail the
   install, see [Troubleshooting](troubleshooting.md).

`install` is idempotent: a repair or upgrade stops, deletes and
re-creates the service so the stored launch arguments always match the
installed build. MSI transactions roll the registration back
(`SvcInstallRollback`) if a later step fails; NSIS rolls the extracted
files back manually on a registration failure.

## Building installers yourself

```powershell
cargo build --release --workspace
cargo build --release   # in kernel\flowlens-driver (WDK env)
.\scripts\m8-build-installers.ps1            # needs makensis + candle/light
.\scripts\m8-sign.ps1 -Files ... -Thumbprint # or -CreateTestCert for tests
```
