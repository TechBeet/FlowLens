//! Engine trait, configuration and packet type.

use serde::{Deserialize, Serialize};
use std::time::Duration;

/// Capture mode (ADR 0010 §4.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CaptureMode {
    /// Only HTTP(S)-looking flows (ports 80/443 by default).
    HttpOnly,
    /// Everything IP.
    AllIp,
}

/// Packet direction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    Both,
    Inbound,
    Outbound,
}

/// Engine configuration; passed to `start` so one instance can switch modes
/// without tearing down driver handles (ADR 0010 §4.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EngineConfig {
    pub mode: CaptureMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device: Option<String>,
    /// User-supplied filter expression; wins over mode-derived filters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub filter: Option<String>,
    pub batch_size: usize,
    pub direction: Direction,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            mode: CaptureMode::HttpOnly,
            device: None,
            filter: None,
            batch_size: 256,
            direction: Direction::Both,
        }
    }
}

/// One captured packet as delivered to the reassembler.
///
/// M0 keeps the payload as raw bytes plus the arrival timestamp; parsing
/// metadata (IP/TCP headers) is added in M1 with the WinDivert backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RawPacket {
    /// Arrival time, microseconds since Unix epoch.
    pub timestamp_micros: i64,
    pub direction: Direction,
    pub data: Vec<u8>,
}

/// Typed engine error — never a `String` across the trait boundary
/// (ADR 0010 §4.1).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EngineError {
    #[error("capture engine is not running")]
    NotRunning,
    #[error("capture engine is already running")]
    AlreadyRunning,
    #[error("administrator rights are required: {0}")]
    NeedsElevation(String),
    #[error("capture device not found: {0}")]
    DeviceNotFound(String),
    #[error("capture backend is not implemented yet: {0}")]
    Unsupported(String),
    #[error("driver call failed: {0}")]
    Driver(String),
    #[error("backpressure: {0}")]
    Backpressure(String),
    #[error("invalid engine configuration: {0}")]
    InvalidConfig(String),
}

/// A capture backend (WinDivert, own WFP driver, or Mock).
pub trait Engine: Send {
    /// Stable backend name for logs/status.
    fn name(&self) -> &'static str;

    /// Start capture with `cfg`. Must be idempotent-safe: starting twice is
    /// `EngineError::AlreadyRunning`.
    fn start(&mut self, cfg: &EngineConfig) -> Result<(), EngineError>;

    fn stop(&mut self) -> Result<(), EngineError>;

    fn is_running(&self) -> bool;

    /// Flow-attribution records drained since the last call (M8 W2:
    /// `EVT_FLOW_ATTR` written by the kernel's ALE callout over the
    /// shared ring). Default: none — only the WFP backend produces
    /// them; the core loop feeds the result into the pipeline's tier-1
    /// attribution source (`ProcResolver::push_flow_attr`).
    fn drain_flow_attrs(&mut self) -> Vec<flowlens_abi::FlowAttrRecord> {
        Vec::new()
    }

    /// Whether the engine has run out of input and will never produce
    /// another packet (replay engines). Live engines never exhaust.
    ///
    /// The controller treats an empty batch + exhaustion as "capture
    /// finished" and ends the loop without waiting for `stop()`.
    fn is_exhausted(&self) -> bool {
        false
    }

    /// Block up to `timeout` for one packet. `Ok(None)` on timeout.
    fn recv_packet(&mut self, timeout: Duration) -> Result<Option<RawPacket>, EngineError>;

    /// Block up to the driver timeout and return up to `max` packets. An empty
    /// vector means "timed out", never an error (ADR 0010 §4.1).
    fn recv_batch(&mut self, max: usize) -> Result<Vec<RawPacket>, EngineError>;

    /// Inject bytes (NAT/injection for MITM and replay). `&self` because the
    /// underlying handle is shared with concurrent MITM tasks.
    fn send_packet(&self, bytes: &[u8]) -> Result<usize, EngineError>;

    /// Downcast hook for the mock engine so the controller can install a
    /// replay script without knowing the concrete type. Real engines return
    /// `None`.
    fn as_mock_mut(&mut self) -> Option<&mut crate::mock::MockEngine> {
        None
    }
}
