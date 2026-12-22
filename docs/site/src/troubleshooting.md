# Troubleshooting

## `auto` fell back to WinDivert (log line says why)

```
auto: WFP backend unavailable (DeviceNotFound ...); falling back to WinDivert
```

The kernel self-check could not open `\\.\flowlens-wfp`. In order:

1. **Is the driver service registered?** `sc query flowlens-wfp` —
   reinstall the installer (it registers the driver beside the exe).
2. **Does it load?** `sc start flowlens-wfp` — an unsigned image fails
   with **error 577** (signature) or **577/1275** on a
   testsigning-off host. See the load gate:
   `scripts/m8-g0-load.ps1` (self-sign → `bcdedit /set testsigning on`
   → reboot → load). Production installs ship an attestation-signed
   driver (plan R3).
3. **Access?** The device ACL expects an elevated opener; run the
   service (LocalSystem) or an elevated console.

Explicit `--engine wfp` never falls back — it reports the real error.

## flowlens-ui does not start (WebView2)

The desktop shell is Tauri/WebView2. Install the **Evergreen WebView2
Runtime** from Microsoft. The MSI refuses to install without it (pass
`FLOWLENS_SKIP_WEBVIEW2=1` only when the runtime is provided out of
band); the NSIS channel warns instead. The service and CLI do not need
it.

## Driver Verifier report (M8 W3 gate)

```powershell
.\scripts\m8-verifier.ps1 configure    # standard set 0x209BB + low-resource0x4, then reboot
# ... exercise the driver ...
.\scripts\m8-verifier.ps1 violations   # statistics + bugcheck/verifier event scan
.\scripts\m8-verifier.ps1 reset
```

`configure` sets `/bootmode resetonbootfail` first, so a verifier hit
that takes the boot down clears itself on the next start.

## Long-running soak (M8 W3 gate)

```powershell
.\scripts\m8-soak.ps1 -Hours 72        # elevated; writes m8-soak.log + report
```

Any bugcheck, driver disappearance or unexpected reboot fails the run
(P0 per plan §8.4: fall back to WinDivert the same day).

## Service recovery

FlowLensSvc restarts itself after crashes (5s → 10s → 60s, counter
resets after a clean day). `flowlens-svc query` shows the current state;
`flowlens-svc install` is idempotent and re-syncs the stored launch
arguments on repair/upgrade.
