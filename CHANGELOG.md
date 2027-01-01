# Changelog

All notable changes to FlowLens are documented here. Format follows
[Conventional Commits](https://www.conventionalcommits.org/); every entry
maps to commits on `main` / `release/*`.

## [1.0.0] — 2027-01-01

Final GA release. Verification: local gates (fmt/clippy/test/vitest/
mdbook/deny) green; CI 9/9 green on the tag (Windows x64/x86/arm64
usermode + installer MSI/NSIS, ubuntu incl. TUN e2e `ALL PASS`,
macos, cargo deny, sbom, docs).

### Added — gVisor data plane (M9-2, spec complete-optional-scope)

- **`datapath/`** (Go, linux+darwin): wireguard-go TUN + gVisor
  netstack with `tcp.Forwarder` terminating arbitrary-port TCP,
  first-data flow split (TLS → tunnel to Rust MITM, plaintext →
  SO_MARK direct dial), FLDP IPC, route takeover with table-100
  fwmark bypass (DNS never blackholes) and signal/IPC restore.
- **`crates/flowlens-core/src/tun.rs`**: Rust FLDP client wired into
  the service (HELLO handshake, per-flow frames, CA trust install).
- **CI lanes**: ubuntu (fmt/clippy/test + go vet/build/test + TUN
  end-to-end: plaintext via TUN + `--cacert`-less HTTPS decryption +
  bounded event count) and macos (cargo test + go build).
- Cross-platform compile gating: five crates cfg-gated, linux check
  lane.

### Added — P5 GA hardening

- **Per-user SID pipe ACL**: installer records the installing user's
  SID as a third ACE on the event pipe DACL (§16.3) + permission
  matrix tests.
- **`flowlens-cli doctor`**: one-shot diagnostics bundle export (§8.5).
- **Docs site**: roadmap + security pages.

### Added — strict client TLS compatibility (P3)

- Verified 4/4 against FlowLens CA only: OpenSSL s_client,
  Schannel/curl, Go crypto/x509, Java JSSE — `[leaf, ca]` chain form
  accepted everywhere; no code change required.

### Added — UI parity with HTTP Debugger Pro (P6)

- 14-column traffic table (offset/latency/method/version/URL/status/
  type/size/speed/app/domain/IP/user) with column sorting, structure
  tree panel, five-facet filter bar (app/domain/type/status/method),
  side-by-side request|response detail with header/content/raw/query
  tabs; fps gate held (P5=156 fps ≥50).

### Added — the WFP backend can actually capture (roadmap P1, L1)

- **Packet-source callouts**: `INBOUND/OUTBOUND_IPPACKET_V4` classify
  walks the engine's `NET_BUFFER_LIST` and pushes every frame as
  `EVT_PACKET` through the shared event view (zero timestamp, stamped by
  the core loop; any copy surprise drops that frame, never truncates it).
  NBL/NB layouts are transcribed from the public WDK headers and
  ground-truthed with `offsetof` probes compiled against them, pinned by
  const assertions; the copy core takes its address resolver as a
  parameter so tests never link `ntoskrnl` calls into the test binary.
- **Full stack registration**: `wfp_regs::ensure_registered` holds one
  dynamic BFE session with the attribution callout + both packet
  callouts + their inspection filters for the process lifetime (dies
  with the service, re-registers on start, idempotent, retries
  transient BFE errors with same-session rebuilds). The service calls
  it whenever the backend resolves to `wfp` and logs loudly instead of
  failing when registration is refused.

### Added — all three installer channels

- **arm64 channel** (`-Arch arm64`): no WinDivert payload (upstream
  ships none), PE `0xAA64` assertions on every staged image, MSI
  administrative-extraction content validation; CI builds the arm64
  driver artifact and the full aarch64 workspace (proven green on
  run #142).
- **x86 channel** (`-Arch x86`): i686 payload (PE `0x014C`), no own
  driver (`-dNoDriver`, `-dWin64=no` for ICE80), the32-bit WinDivert
  payload, `(x86)` install dir per §14.4/R5; local MSI+NSIS E2E both
  PASS under WoW64, CI runs them for real. `nasm` joined the toolchain
  list (aws-lc-sys assembles i686 release crypto on the spot).
- WiX directory guards use three positive self-contained branches —
  WiX v3's preprocessor does not take an `<?else?>` whose tags straddle
  the `endif` (found with candle; single-branch compiles).

### Added — performance harness (plan §8.3 item1)

- `scripts/m8-perf-net.ps1`: real service + armed capture + bulk
  download while sampling single-core CPU and curl's measured speed,
  report-only by default (`-Assert` binds the budget on a testbed).
  Loopback measurement: **1.91 Gbps ≥1 Gbps,17.1% single core ≤60%**,
  WinDivert captured the loopback flow (2793 packets/116MB).

### Fixed

- **MITM self-loop**: upstream dials bind source ports 18100–18199
  (excluded by the redirect filter) — IPv4 HTTPS was timing out with
  ~160 handshake events/s before this; V6 needs the same bound segment.
- **Process attribution (M9-3)**: dual-stack `[::]:18080` accepts report
  IPv4 peers as V4-mapped IPv6; client/listen sides now normalize both
  directions, so transparent events carry application/user again.
- **IPv6 capture**: outbound 60/443 redirect + V6 upstream binding
  enabled (真机 e2e PASS, curl -6 decrypted with attribution).
- **CA store split**: service and GUI both fixed to
  `%ProgramData%\FlowLens\ca` — mismatched paths silently passed every
  TLS flow through undecrypted.
- **GUI close semantics**: closing the window minimizes to tray instead
  of stopping the capture service (no more silent traffic loss).
- **Compressed bodies**: full-path gunzip/deflate in the TLS bridge
  (gzip responses were garbled).
- **Plain-HTTP attribution**: proxy accept forces a resolver refresh +
  Toolhelp snapshot fallback so short-lived connections still get an
  application/user column.
- WFP registration test races on CI: the callout keys are
  process-global, so parallel same-key tests collided with
  `FWP_E_ALREADY_EXISTS (0x80320009)`; tolerating that let a filter
  reference a foreign dynamic session's callout →
  `FWP_E_WRONG_SESSION (0x8032000C)` (async teardown). Now: a
  process-wide test lock plus `register_all_with_retry` — transient
  errors back off and rebuild inside our own session, shared by
  `ensure_registered` and both registration tests.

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
