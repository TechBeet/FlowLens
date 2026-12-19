//! Serde DTOs shared by every FlowLens client (UI / CLI / MCP bridge) and the
//! service. Wire formats are JSON on the named-pipe control plane; the data
//! plane ring records are framed by [`flowlens_abi`] and re-exported here so a
//! client only ever links one types crate.

pub mod error;
pub mod events;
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

    /// Start capture: `{mode?, device?, filter?, script?} -> {engine}`.
    pub const CAPTURE_START: &str = "capture_start";
    /// Stop capture: `{} -> {stopped: bool}`.
    pub const CAPTURE_STOP: &str = "capture_stop";
    /// Capture counters: `{} -> CaptureStats`.
    pub const GET_STATS: &str = "get_stats";
    /// Subscribe to the live event stream: `{} -> {"subscribed": true}`.
    /// Events then arrive as notifications with method [`EVENT_NOTIFICATION`].
    pub const SUBSCRIBE: &str = "subscribe";
    /// Server → client notification method carrying a `TrafficEvent`.
    pub const EVENT_NOTIFICATION: &str = "traffic-event";
    /// List correlated sessions: `{offset?, limit?, host?, method?, status?}`
    /// `-> SessionPage` (newest session first, M2 in-memory implementation).
    pub const LIST_SESSIONS: &str = "list_sessions";
    /// Page one slice of an offloaded body (M4 BlobRef): `{store_id,
    /// offset, len, page_offset?, page_len?}` -> `{data_hex, page_offset,
    /// page_len, total_len}`.
    pub const BLOB_READ: &str = "blob_read";
}
