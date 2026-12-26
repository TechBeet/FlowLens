//! Control-plane IPC: newline-delimited JSON-RPC 2.0 over a Windows named
//! pipe (DEVELOPMENT_PLAN.md §9.1).
//!
//! * The service owns the pipe `\\.\pipe\flowlens` and serves any number of
//!   clients (UI, CLI, MCP bridge), one connection each.
//! * Framing: one JSON message per line, hard cap
//!   [`MAX_FRAME_BYTES`] to reject a runaway client instead of OOM-ing the
//!   service.
//! * Connections are bidirectional: after a successful `subscribe`, the
//!   service pushes JSON-RPC notifications (e.g. `traffic-event`) alongside
//!   request/response traffic.
//! * Non-Windows builds compile (cross-platform-ready crates, D3) with
//!   named-pipe transports returning `Unsupported`.

pub mod client;
pub mod error;
pub mod frame;
#[cfg(windows)]
pub mod pipe_acl;
pub mod server;

pub use client::{connect, Client};
pub use error::IpcError;

/// Well-known service pipe name.
pub const PIPE_NAME: &str = r"\\.\pipe\flowlens";

/// Resolve the service pipe name: `FLOWLENS_PIPE` overrides the default
/// `\\.\pipe\flowlens` so a test instance can run beside an installed service.
pub fn pipe_name() -> String {
    std::env::var("FLOWLENS_PIPE")
        .ok()
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| PIPE_NAME.to_string())
}

/// Hard cap on a single framed message (1 MiB). Bodies never travel the
/// control plane anyway (they are `BlobRef`s through the ring, §9.2).
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;
