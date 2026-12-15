# Workspace B — kernel (Windows-only, `no_std`)

Separate cargo workspace with its own toolchain (WDK). No `std`, no `tokio`,
no async: everything here must be callable from PASSIVE_LEVEL..DISPATCH_LEVEL
kernel code.

| Crate | Status | Purpose |
|---|---|---|
| `flowlens-ring` | **M0** | Ring cursor arithmetic over the shared ABI (`crates/flowlens-abi`) — proves one ABI source, no drift between workspaces |
| `flowlens-driver` | M8 | Own WFP callout driver (`#[no_std]` + `wdk`), see `flowlens-driver/README.md` |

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

The driver crate joins this workspace only after the wdk-rs spike passes the
M4 decision gate (DEVELOPMENT_PLAN.md §13, risk R2). Until then the fallback
path is a thin C/WDK driver core with the same ABI.
