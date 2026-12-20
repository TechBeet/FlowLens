# `flowlens-driver` — WFP callout driver (M8 W0 skeleton)

The own WFP callout driver of `DEVELOPMENT_PLAN.md` §5.3. This milestone's
deliverable is the **hello-callout**: a WDM driver that registers one no-op
classify function with the filter engine in `DriverEntry` and unregisters it
on unload — the R2 spike that proves the **wdk-rs toolchain** (bindgen over
real WDK headers, static CRT, `/DRIVER` image) before any interception logic
lands in W1/W2.

## Layout

| Path | Role |
|---|---|
| `src/lib.rs` | `hello-callout`: `DriverEntry` → `FwpsCalloutRegister0` → unload → `FwpsCalloutUnregisterById0`; the WFP surface (`FWPS_CALLOUT0`, `FWPS_CLASSIFY_OUT0`) is declared from the public `fwpsk.h`/`fwpstypes.h` headers because wdk-sys's `ApiSubset::Base` has no networking subset |
| `build.rs` | `wdk_build::configure_wdk_binary_build()` + `fwpkclnt.lib` |
| `.cargo/config.toml` | `+crt-static` (kernel images may not import a CRT DLL) |
| `Cargo.toml` | `[package.metadata.wdk.driver-model] driver-type = "WDM"`, standalone `[workspace]` |

Future modules (unchanged from the original plan): `callouts` (ALE
AUTH_CONNECT redirect, ALE_FLOW_ESTABLISHED PID/SID attribution, STREAM),
`flows`, `ring` (dual shared memory with `flowlens-ring`), `rules`,
`inject`.

## Building

The package is **not** a member of workspace B: `wdk-sys` runs bindgen
against real WDK headers on every build, which the ABI crates must never
require. Build it from inside the package so cargo picks up
`.cargo/config.toml` and the package-level wdk metadata:

```powershell
cd kernel/flowlens-driver
# Either a machine-wide WDK (registry KitsRoot10), or a WDK content root:
#   $env:WDKContentRoot = "<wdk>\c"     # Microsoft.Windows.WDK.x64 NuGet layout
#   $env:Version_Number = "10.0.28000.0"
cargo build        # links the /DRIVER image (flowlens_driver.dll)
cargo clippy --all-targets -- -D warnings
```

CI (`.github/workflows/ci.yml`, kernel job) installs the matching
SDK + WDK pair with winget first and then runs the same two commands plus a
PE machine check on the produced image. There is intentionally **no
`cargo test`** for this package: its WDK import libraries cannot load in a
user-mode test process — the runtime half of the spike (test-signing load,
Verifier, `FwpsCalloutRegister0` against a live filter engine) is the
external-resource gate in `docs/M8_PLAN.md` §5/§8 (G0).

## Non-negotiables (from the plan)

* **Spec-only inheritance.** The reverse-engineered driver contract
  (`docs/reverse-engineering/13-netfilter2-driver.md`) is an interoperability
  spec. No translated pseudocode, no copied structures beyond the public
  behavioral contract. This file's hand-declared WFP types come from the
  public Microsoft headers only.
* **Blue screen = project P0.** Driver Verifier (all features) + 72 h soak
  before the driver may become the default backend.
* **Fail-open.** Any internal failure degrades to passthrough, never to a
  dropped/blocked user connection.
* **WinDivert stays.** The driver replaces the default backend; WinDivert
  remains a selectable fallback forever.
