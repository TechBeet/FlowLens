# Security model

FlowLens decrypts HTTPS locally, which means it holds a private key that
can mint certificates its users' browsers trust. This page states the
trust model, the controls that protect the key and the control plane,
and the audit evidence behind each claim. The authoritative audit is
[`docs/M8_W5_REPORT.md`](https://github.com/TechBeet/FlowLens/blob/main/docs/M8_W5_REPORT.md)
§3 (five-item security closeout).

## Trust model

- FlowLens installs **its own root CA** into the user's trust store on
  request (`ca_install`). Only then can the local MITM present
  certificates the machine trusts.
- The MITM listens on `127.0.0.1:18080` by default; upstream dials bind
  a dedicated source-port segment (`18100-18199`) so the service's own
  connections can never be redirected back into itself (capture
  self-loop).
- Kernel interception relies on **third-party drivers with their own
  vendor signatures** (WinDivert ships signed; the netfilter2.sys path
  reuses the driver already installed by HTTP Debugger Pro). FlowLens
  does not build or ship an unsigned driver of its own.

## CA private key protection

| Control | Evidence |
|---|---|
| PKCS#8 private key is wrapped with **DPAPI machine-scope** (`CRYPTPROTECT_LOCAL_MACHINE \| CRYPTPROTECT_UI_FORBIDDEN`) before it touches disk | `crates/flowlens-tls/src/key_store.rs` — `protect_key` refuses empty material, `ca.key` is always a ciphertext blob |
| CA material lives in one fixed directory, `%ProgramData%\FlowLens\ca`, shared by service and GUI so the signing cert and the trusted cert can never diverge | service + GUI both resolve `key_store::default_ca_dir` |
| Documented trade-off: machine-scope DPAPI means a local administrator can unwrap the key | W5 report §3 item 1 |

## Control-plane IPC ACL

The named pipe (`flowlens-ipc/pipe_acl.rs`) carries a three-ACE DACL:

1. `SYSTEM` + `Administrators` — `GENERIC_ALL`
2. The installing user's **SID recorded at install time**
   (`%ProgramData%\FlowLens\installer.sid`, P5 hardening) —
   `GENERIC_READ | GENERIC_WRITE`; when the file is missing the ACE
   falls back to `BUILTIN\Users` (the pre-hardening behavior)
3. All SIDs are written in **string form**, immune to localized group
   names

Validation is not just declarative: `IsValidSecurityDescriptor` /
`IsValidAcl` run on the built descriptor, and a non-elevated client
performs a real loopback round-trip against the ACL. The DACL's third
ACE is covered by unit tests asserting exactly three ACEs, no
`Everyone`, and no `BUILTIN\Users` when an installer SID exists.

## Data redaction

- **MCP surface** (`crates/flowlens-mcp/redact.rs`): five dedicated unit
  tests plus the conformance suite score sensitive-field masking.
- **`flowlens-cli doctor`**: request/response data never enters the
  report by construction; every free-form string passes a three-layer
  redactor — sensitive header lines (`Cookie`, `Authorization`, …),
  JSON-quoted header names, and inline `key=value` / `Bearer <token>`
  spans (positions located via an ASCII-lowercased same-length copy,
  back-to-front replacement, overlap merge). `PROXY_STATUS` drops the
  `ca_pem` field entirely.
- **Log hygiene**: a full-repo scan of `tracing!` / `println!` /
  `eprintln!` against `authorization|cookie|password|api_key|bearer`
  returned **0 hits** (W5 report §3 item 4); CI runs with
  `--nocapture` and stays clean.

## Supply chain

- `cargo deny` gates licenses/advisories on every CI run (advisory
  database, license allowlist including the transitive `bzip2-1.0.6`).
- **SBOM**: `cargo cyclonedx` produces a CycloneDX JSON per crate; the
  CI `sbom` job regenerates and uploads them as artifacts each run
  (snapshots are gitignored so artifacts are always fresh).

## What this model does not claim

- It does not protect against a local administrator (machine-scope
  DPAPI, kernel drivers).
- It does not hide traffic from the captured processes themselves —
  they see the MITM's certificate like any other proxy.
- The four-platform VM matrix, Driver Verifier runs and controlled
  network throughput numbers remain external gates with scripts ready
  (`docs/M8_W5_REPORT.md` §4).
