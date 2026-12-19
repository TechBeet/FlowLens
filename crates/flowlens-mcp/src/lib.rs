//! MCP server for FlowLens (plan §9.3): the8 product tools, default
//! header redaction, and the reference tools the official conformance
//! suite calls. Hosted in two transports over the same tool core:
//!
//! * **HTTP (streamable)** — `rust-mcp-axum` inside the service, the
//!   conformance target (`scripts/m6-conformance.ps1`);
//! * **named pipe** — the `flowlens-mcp-bridge` relays stdio ↔ the
//!   service's control pipe and the service answers the MCP methods
//!   here, so the original's topology (tools in the service, bridge as
//!   a pure byte relay) holds.

pub mod catalog;
pub mod fixtures;
pub mod handler;
pub mod http;
pub mod mrtr;
pub mod pipe;
pub mod redact;
pub mod tools;

pub use handler::FlowMcpHandler;
pub use tools::{Mcp, ToolOutput};

/// Serializes the tests that flip `FLOWLENS_MCP_CONFORMANCE`.
///
/// The flag is process-global: without this lock concurrent tests would
/// observe each other's state and fail for reasons unrelated to the
/// code under test.
#[cfg(test)]
pub(crate) fn flag_guard() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
    LOCK.lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}
