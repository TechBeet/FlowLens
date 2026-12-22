# Changelog

All notable changes to FlowLens are documented here. Format follows
[Conventional Commits](https://www.conventionalcommits.org/); every entry
maps to commits on `main` / `release/*`.

## [1.0.0-rc1] — 2026-12-22

Release candidate assembled on `release/1.0.0-rc1`. CI gate: 8/8 jobs
green (usermode x3, kernel, deny, fuzz, installer, docs).

### Added — product (M0–M7)

- Capture engine abstraction with `Mock`, `WinDivert` (observe-only) and
  own WFP backends behind one `Engine` trait (ADR 0010 §4).
- Deterministic replay E2E, control plane over the named pipe
  (`\\.\pipe\flowlens`,3-SID DACL) with JSON-RPC methods and the
  `traffic-event` subscription stream.
- HTTP/TLS inspection: SNI/policy interception, CA three-state machine,
  MITM decrypt with handshake-latency gate (P95 delta30ms ≤50ms).
- TCP reassembly + session/transaction store (SQLite/WAL persistence,
  blob offload, restart continuity) and MCP conformance surface
  (119/119 scored checks, pipe + HTTP transports, bridge E2E).
- x86 (WOW64) and ARM64 build/run verification smokes; UI virtualized
  table (50k rows at P5=156fps).

### Added — M8 own kernel & GA scaffolding

- wdk-rs WFP callout driver (`kernel/flowlens-driver`): dual-ring shared
  section data plane, IRP dispatch (CREATE/READ/WRITE/IOCTL/CLEANUP) with
  cancel-safe pending reads, cursor notification both ends, PE NATIVE
  gate in CI.
- Wire ABI single-sourced in `flowlens-abi`: section/ring headers,
  packet/flow-attribution/rule codecs with round-trip and torn-record
  tests (x86_64/i686/aarch64 compile-time checks).
- ALE attribution three-tier chain (seeded → flow context → ETW →
  owner-PID table) with a pure `attribute_pid` and fixed chain order.
- Rule push-down: shared `RuleSpec::matches` predicate compiled by both
  ends, kernel `RuleStore`, `WfpEngine::push_rule` over the real command
  ring, cross-side verdict-consistency matrix (G2 CI half).
- User-mode WFP registration path (`FwpmCalloutAdd0` → `FwpmFilterAdd0`,
  inspection-only callout) + RE §1.3 competitor list avoidance policy.
- **Auto backend selector (W4)**: `EngineKind::Auto` default everywhere,
  WFP-device probe first, WinDivert fallback with explicit log lines,
  one-shot start-time fallback reporting `fallback: true`.
- **Installers (W4)**: MSI (WiX v3) + NSIS channels with one shared SCM
  contract (`flowlens-svc install --engine auto`: service + failure
  recovery + `flowlens-wfp` driver registration, idempotent), WebView2
  detection on both channels, test-signing pipeline
  (`scripts/m8-sign.ps1`), install→verify→uninstall→no-residue E2E per
  channel in CI.
- **Verification (W3)**: cargo-fuzz targets for the dual-ring decoders
  (~17M executions locally, CI job with adaptive ASan runtime),
  `scripts/m8-verifier.ps1` (standard set `0x209BB` + low-resource
  `0x4`, self-healing boot mode) and `scripts/m8-soak.ps1` (72h watch).
- **Docs site** (`docs/site`, mdbook): install / architecture / MCP
  protocol / troubleshooting, built in CI.
- **W5 GA harnesses**: memory gate `memory_at_100k_hot_sessions_within_budget`
  (183MB @100k vs1.5GB budget), `scripts/m8-lifecycle.ps1`
  (install → soak → uninstall → archive), SBOM via `cargo cyclonedx`
  (CI `sbom` job).

### Fixed

- Dual-ring hardening found ahead of fuzzing: `from_mapped` containment
  validation (foreign descriptor could derive out-of-bounds ring views),
  zero-capacity modulo, torn-cursor rejection, `pop` allocation bound,
  cursor-wrap underflow in `push`, wrap-safe `free_bytes`.
- `fwpuclnt.dll` returns Win32 error codes, not NTSTATUS — Wdk bindings
  read `ACCESS_DENIED(5)` as success (wfp registration module).
- winsvc recreate held the old service handle across `CreateServiceW`
  (`ERROR_SERVICE_MARKED_FOR_DELETE`) — handle now closes first with a
  bounded retry and the raw win32 code surfaced.

### Security

- CA private key at rest: DPAPI machine-scope wrapped PKCS#8, never
  plaintext (§7.2).
- Pipe ACL: SYSTEM/Administrators full, Users read/write, locale-proof
  SID strings, Windows-validated descriptor + live round-trip test.
- Redaction rules fully tested; repo-wide scan for sensitive values in
  logs:0 hits.
- SBOM (CycloneDX JSON) generated per CI run.

### Performance (§8.3 re-run, see docs/M8_W5_REPORT.md)

- Handshake P95 delta30ms ≤50ms · event write gate ≥15k/s (live
  19.2–19.6k/s) · UI50k rows P5=156fps ≥50fps · RSS @100k sessions
  183MB ≤1.5GB · idle CPU0.000% ≤1% · crash recovery5.85s (5s policy).
- Passthrough Gbps and decrypt-Mbps numbers require a controlled network
  (external); live capture path verified via `m2-real`.

### Known external gates before final v1.0.0

- Driver load (testsigning decision, G0), Verifier +72h soak live runs
  (G3), attestation signing account (R3), four-platform VM matrix (§5),
  x86 kernel channel (wdk-build does not support x86).
