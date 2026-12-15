//! Serde DTOs shared by every FlowLens client (UI / CLI / MCP bridge) and the
//! service. Wire formats are JSON on the named-pipe control plane; the data
//! plane ring records are framed by [`flowlens_abi`] and re-exported here so a
//! client only ever links one types crate.

pub mod error;
pub mod rpc;
pub mod status;

pub use flowlens_abi as abi;

/// Well-known control-plane method names (JSON-RPC 2.0, DEVELOPMENT_PLAN.md
/// §9.1). Kept as constants so service and clients cannot drift apart.
pub mod methods {
    /// Liveness probe: `{} -> {"pong": true, "now_micros": i64}`.
    pub const PING: &str = "ping";
    /// Service/engine status: `{} -> ServiceStatus`.
    pub const GET_STATUS: &str = "get_status";
    /// Clean shutdown request: `{} -> {"accepted": true}`. M0-only escape
    /// hatch for the console-run service; the SCM path arrives in M1.
    pub const SHUTDOWN: &str = "shutdown";
}
