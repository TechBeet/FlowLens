# ADR 0011: Platform Matrix and Kernel Strategy (Windows-First, WinDivert to Own WFP Driver)

**Status:** Accepted
**Date:** 2026-12-15
**Deciders:** FlowLens maintainers (user-confirmed decisions D1/D2/D3)
**Supersedes (scope):** PROJECT_PLAN.md v1.0 §7 (no-kernel-driver / cross-platform-first scope)
**Related:** ADR 0001 (Tauri), 0004 (CA/TLS), 0005 (settings, partially revised), 0010 (engine/event model, partially superseded)

## Context

The v1.0 project plan scoped FlowLens as a cross-platform, proxy-based tool with no kernel driver in the first version. Two inputs changed this:

1. **Reverse engineering is complete.** The full behavioral contract of the reference product's architecture is available: kernel driver (netfilter2.sys, stock third-party — unusable but fully documented as a spec), SYSTEM service (HTTPDebuggerSvc.exe), UI process, shared-memory IPC, and driver deployment lifecycle.
2. **New product requirements (2026-12-15):** quality first; support 32-bit and 64-bit Windows machines (all Windows PCs); Rust implementation with **kernel and UI separated**.

The stock NetFilter SDK driver cannot be reused (closed-source third party; legal exposure). The kernel-layer choice is therefore a fork with large quality/schedule consequences.

## Decision

Three confirmed decisions (see DEVELOPMENT_PLAN.md §1.2):

1. **D1 — Kernel strategy: WinDivert first, own WFP driver later.**
   - M1–M7: WinDivert 2.2.x (officially signed x86/x64/ARM64 driver) behind the `Engine` trait, shipping the kernel/Svc/UI three-layer separation early.
   - M8: a self-written Rust WFP callout driver (`kernel/` workspace) becomes the default kernel, with WinDivert kept as a fallback backend. The reverse-engineered behavioral contract (dual shared-memory rings, 16-byte event header, cursor notification, fail-open semantics) is used as an **interoperability spec only**; code is written clean-room from public WFP documentation.
2. **D2 — Full 32-bit Windows OS support.** The product installs and runs on 32-bit Windows 10 (x86 service + driver + UI), and on 64-bit Windows fully attributes 32-bit (WOW64) and 64-bit processes. x86 is Tier 2 (OS is EOL; installers warn). All shared-memory/IPC structures are `#[repr(C)]` fixed-width with compile-time size assertions on both i686 and x86_64.
3. **D3 — Windows-first, cross-platform-ready.** Kernel layer is Windows-only. Pure-logic crates (`types/reassembly/parse/tls/core/store/mcp`) are platform-agnostic, leaving future macOS (Network Extension) / Linux (eBPF) extension points. macOS/Linux remain explicit non-goals for v1.0.

Process model: kernel driver + SYSTEM service (`flowlens-svc`) + per-user UI (Tauri), mirroring the reference product's proven topology; UI requires no admin rights; MCP is hosted in the service (headless-capable) with a stdio bridge executable.

## Consequences

### Positive

- Early working product (M1) without kernel development risk; the riskiest component (own driver) sits at the end of the critical path with an always-available fallback.
- Own WFP driver at GA unlocks exact process attribution (ALE flow context, >95% hard target) and kernel-side rule push, surpassing WinDivert's capabilities.
- 32/64-bit interop is enforced mechanically (fixed-width ABI + dual-target compile asserts), not by review vigilance.
- Service/UI separation gives session continuity across UI restarts, SYSTEM-only CA private key custody, and multi-client (UI/CLI/MCP) access.

### Negative

- Two kernel backends to maintain (WinDivert + own driver) across three architectures; the `Engine` trait and test matrix must cover both indefinitely.
- Rust kernel development (wdk-rs) is a maturity risk; spike gates and a C/WDK fallback decision point at end of M4.
- Code-signing lead times (Authenticode + driver attestation) must start early (M4).
- 32-bit address space constrains the in-memory session ring; lower RingStore caps and earlier blob offload are required on x86.

## Alternatives considered

| Alternative | Rejected because |
|---|---|
| Own WFP driver from day one | Highest risk first; months before any usable product; driver signing gate blocks everything |
| WinDivert only, forever | LGPL driver dependency permanent; WFP flow-context process attribution unavailable; kernel rule push impossible |
| Reuse netfilter2.sys | Closed-source third party; licensing and supply-chain exposure; single-vendor risk |
| Proxy-based cross-platform core (v1.0 plan) | Contradicts new requirements; loses the differentiator (no-proxy transparent decryption) that the RE asset enables |
