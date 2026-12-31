# Roadmap

FlowLens is a from-scratch reimplementation of HTTP Debugger Pro in Rust.
This page is the site-facing digest of the living plan in
[`docs/ROADMAP.md`](https://github.com/TechBeet/FlowLens/blob/main/docs/ROADMAP.md)
and the milestone reports under `docs/`; the source files stay
authoritative.

## Where the project stands

| Track | State |
|---|---|
| Capture pipeline | netfilter2 kernel driver (shared with a local HTTP Debugger Pro install) + local MITM decryption, same topology as the reference tool |
| UI | Light theme, the full 14-column request table, context menus, detail panes, structure tree |
| Control plane | Named-pipe JSON-RPC (status, capture control, sessions, rules, replay, MCP) |
| Installers | x64 / x86 / ARM64 MSI + NSIS, e2e-verified on real machines |
| Docs | This mdbook, built in CI on every push |

## Plan sequence (condensed)

- **P1 — WFP packet-source callout**: closes a plan gap in process
  attribution for the transparent path.
- **P2 — post-G0 verification week**: unlocks the external gates (driver
  load, Driver Verifier, long soak) once their prerequisites exist.
- **P3 — architecture channels**: finish the remaining plumbing between
  capture, store and UI.
- **P4 — performance re-measurement** on a controlled network (loopback
  already measured; external-network numbers need the controlled bed).
- **P5 — GA-after enhancements** (see below).
- **P6 — UI parity with the reference tool's core experience**.

## P5 enhancements

- **Per-user pipe SID hardening** — the installer records the installing
  user's SID; the control-pipe DACL's third ACE now grants that SID
  instead of falling back to `BUILTIN\Users`. See
  [Security](security.md).
- **`flowlens-cli doctor`** — one-shot sanitized diagnostic export to
  `Downloads/flowlens-doctor-<epoch>.json`: versions/ABI, engine and
  proxy status, CA directory listing, service/driver states and recent
  errors, with a three-layer redaction pipeline that masks header lines,
  quoted JSON keys, inline `key=value` secrets and `Bearer` tokens.
  Request/response data never enters the report.
- **This docs-site expansion** — roadmap and security pages, wired into
  the navigation and built by the CI `docs` job.

## Cross-platform lanes

- **Windows** remains the primary target: the kernel driver, transparent
  redirect and full UI run here.
- **Linux / macOS** are compile-and-test lanes (`cargo test` plus the
  Go data-plane build in CI). The TUN data plane (gVisor user-space
  stack) is the runtime story for non-Windows hosts: a Go process owns
  the TUN device and talks to the Rust service over a framed local
  socket, feeding the same traffic pipeline.
- Gate rule: anything Windows-only behind `#[cfg(windows)]` must still
  leave every crate compiling on `x86_64-unknown-linux-gnu`.

## External prerequisites

The following need resources outside the repository; each already has a
one-shot script ready:

| Item | One-shot entry | Blocked on |
|---|---|---|
| Four-platform VM matrix | `scripts/m7-*-vm-e2e.ps1` + installer e2e | VM images (and an ARM64 host for the ARM64 leg) |
| Controlled-network throughput numbers | `scripts/m8-perf-net.ps1 -Url <testbed> -Assert` | A controlled gigabit testbed |
| Linux TUN end-to-end in CI | the `linux` lane's TUN job | none (runs on every push) |

**Code signing is not a prerequisite by design**: no signing account
will ever be available, so every release artifact is planned around the
unsigned path — the kernel dependencies ship with the third-party
vendor's own signature, and the executables present the normal
SmartScreen "unknown publisher" prompt that the user allows once.
