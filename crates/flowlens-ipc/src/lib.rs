//! Control-plane IPC: newline-delimited JSON-RPC 2.0 over a platform
//! local socket (DEVELOPMENT_PLAN.md §9.1, D3 cross-platform).
//!
//! * Windows: the service owns the named pipe `\\.\pipe\flowlens`; other
//!   hosts use a unix domain socket (default `/tmp/flowlens`). Either
//!   way the service serves any number of clients (UI, CLI, MCP bridge),
//!   one connection each.
//! * Framing: one JSON message per line, hard cap
//!   [`MAX_FRAME_BYTES`] to reject a runaway client instead of OOM-ing the
//!   service.
//! * Connections are bidirectional: after a successful `subscribe`, the
//!   service pushes JSON-RPC notifications (e.g. `traffic-event`) alongside
//!   request/response traffic.

pub mod client;
pub mod error;
pub mod frame;
#[cfg(windows)]
pub mod pipe_acl;
pub mod server;

pub use client::{connect, Client};
pub use error::IpcError;

/// Well-known service pipe name (Windows) / socket name (unix).
#[cfg(windows)]
pub const PIPE_NAME: &str = r"\\.\pipe\flowlens";
#[cfg(not(windows))]
pub const PIPE_NAME: &str = "flowlens";

/// Resolve the service pipe name: `FLOWLENS_PIPE` overrides the default
/// so a test instance can run beside an installed service.
pub fn pipe_name() -> String {
    std::env::var("FLOWLENS_PIPE")
        .ok()
        .filter(|name| !name.is_empty())
        .unwrap_or_else(|| PIPE_NAME.to_string())
}

/// Resolve a pipe name to the transport path. Windows passes the named
/// pipe name through unchanged; unix anchors relative names under `/tmp`
/// so a service and a client started from different working directories
/// meet at the same socket. Both sides of a connection MUST resolve
/// through this function.
pub fn socket_path(name: &str) -> String {
    #[cfg(windows)]
    {
        name.to_string()
    }
    #[cfg(not(windows))]
    {
        let path = std::path::Path::new(name);
        if path.is_absolute() {
            name.to_string()
        } else {
            std::path::Path::new("/tmp")
                .join(path)
                .to_string_lossy()
                .into_owned()
        }
    }
}

/// Hard cap on a single framed message (1 MiB). Bodies never travel the
/// control plane anyway (they are `BlobRef`s through the ring, §9.2).
pub const MAX_FRAME_BYTES: usize = 1024 * 1024;
