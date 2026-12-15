# `flowlens-driver` (M8 placeholder)

The own WFP callout driver lands here in M8 (DEVELOPMENT_PLAN.md §5.3). It is
**not** a workspace member yet: the `wdk-rs` toolchain spike runs in parallel
with M1–M4 and the M4 decision gate decides Rust-in-kernel vs. a thin C/WDK
core with a Rust user-mode service (risk R2).

## What this crate will contain

| Module | Responsibility |
|---|---|
| `callouts` | WFP registration: ALE_AUTH_CONNECT (V4/V6) redirect, ALE_FLOW_ESTABLISHED (PID/SID attribution), STREAM data callout |
| `flows` | Stream/connection context table (lookaside pool + refcount audit, modeled on the reverse-engineered lifecycle but written clean-room) |
| `ring` | Dual shared-memory data plane (`flowlens-ring` + `flowlens-abi`), MDL double mapping, cursor-notify IRP |
| `rules` | Kernel-side rule matching pushed down from the service (protocol/port/PID/path/SID) |
| `inject` | Injection handles (STREAM/TRANSPORT/NETWORK) and packet construction |

## Non-negotiables (from the plan)

* **Spec-only inheritance.** The reverse-engineered driver contract
  (`docs/reverse-engineering/13-netfilter2-driver.md`) is an interoperability
  spec. No translated pseudocode, no copied structures beyond the public
  behavioral contract.
* **Blue screen = project P0.** Driver Verifier (all features) + 72 h soak
  before the driver may become the default backend.
* **Fail-open.** Any internal failure degrades to passthrough, never to a
  dropped/blocked user connection.
* **WinDivert stays.** The driver replaces the default backend; WinDivert
  remains a selectable fallback forever.
