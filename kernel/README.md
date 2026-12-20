# Workspace B — kernel (Windows-only, `no_std`)

Separate cargo workspace with its own toolchain (WDK). No `std`, no `tokio`,
no async: everything here must be callable from PASSIVE_LEVEL..DISPATCH_LEVEL
kernel code.

| Crate | Status | Purpose |
|---|---|---|
| `flowlens-ring` | **M0** | Ring cursor arithmetic over the shared ABI (`crates/flowlens-abi`) — proves one ABI source, no drift between workspaces |
| `flowlens-driver` | **M8 W0** (skeleton landed 2026-12-20) | Own WFP callout driver: hello-callout (`DriverEntry` → `FwpsCalloutRegister0` → unload unregister), see `flowlens-driver/README.md` |

## Why a separate workspace

* Different toolchain: WDK + `cargo build --target x86_64-pc-windows-msvc`
  with `no_std`, panic strategy `abort`, and driver-specific link settings.
* Blast radius: a kernel build failure must never block the user-mode CI.
* Ownership: the driver is the only component that can bluescreen a machine
  (DEVELOPMENT_PLAN.md §8.4); it gets its own gates.

## ABI single-sourcing (the M0 proof)

`flowlens-ring` depends on `crates/flowlens-abi` by path. The same
`RingHeader`/`EventRecordHeader` definitions and the same compile-time size
assertions therefore run in **both** workspaces and on **both** bitnesses
(i686 / x86_64) — D2 (32/64-bit interop) is mechanical, not a review
discipline.

## Building today

```powershell
cd kernel
cargo test -p flowlens-ring      # host target, no WDK required
```

`flowlens-driver` is deliberately **not** a member of this workspace: its
`wdk-sys` dependency runs bindgen against real WDK headers on every build,
which the ABI crates above must never require. It carries its own
`[workspace]` and is built from inside its directory (CI does the same in
the kernel job after installing a version-matched WDK with winget):

```powershell
cd kernel/flowlens-driver
cargo build        # needs a WDK: registry KitsRoot10, or WDKContentRoot + Version_Number
cargo clippy --all-targets -- -D warnings
```

**R2 decision (M8 W0, 2026-12-20): wdk-rs is the primary route.** The
hello-callout compiles and links as a `/DRIVER` image (PE subsystem
NATIVE) both locally — via the WDK NuGet content root, no admin rights —
and in CI, so the spike's compile criterion is met; C/WDK stays as the
documented fallback (risk R2 in DEVELOPMENT_PLAN.md §15). Static Driver
Verifier only analyses C sources, so for the Rust route its role is
covered by `clippy -D warnings` plus the runtime gates (Driver Verifier,
72 h soak) in `docs/M8_PLAN.md` G0/G3.

## Clean-room checklist (M8 W0.5, plan §1.4)

Allowed inputs when writing anything under `flowlens-driver/`:

* Public Microsoft documentation and headers — `fwpsk.h`, `fwpstypes.h`,
  `fwptypes.h`, `wdm.h` and their learn.microsoft.com pages.
* The reverse-engineered material **as a behavioral contract only**:
  `docs/reverse-engineering/13-netfilter2-driver.md` (event ordering,
  ring/cursor semantics, fail-open behaviour) is an interoperability
  spec, nothing more.

Never an input:

* netfilter2.sys pseudocode, decompiled code, or any translated listing.
* Structure layouts or constant tables copied from the reference driver
  beyond what the public behavioral contract describes.

Per-PR checks:

- [ ] Every hand-declared kernel struct / FFI block in `src/` names the
      public header it mirrors (doc comment with file + member list).
- [ ] No GUID, constant or byte pattern traceable to the RE dump —
      callout keys are self-chosen.
- [ ] Every new kernel API call links its learn.microsoft.com page.
- [ ] `flowlens-driver/README.md` non-negotiables still hold (BSOD = P0,
      fail-open, WinDivert stays as the fallback backend).
