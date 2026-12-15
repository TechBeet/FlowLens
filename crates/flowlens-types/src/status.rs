//! Service and engine status DTOs.

use serde::{Deserialize, Serialize};

/// Which capture backend the service is currently using
/// (D1: WinDivert first, own WFP driver from M8, Mock for tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineKind {
    Mock,
    WinDivert,
    Wfp,
}

impl EngineKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EngineKind::Mock => "mock",
            EngineKind::WinDivert => "windivert",
            EngineKind::Wfp => "wfp",
        }
    }
}

/// Snapshot of the service, returned by the `get_status` method.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceStatus {
    /// Crate version of the running service binary.
    pub version: String,
    /// Shared-memory ABI version the service speaks (see `flowlens-abi`).
    pub abi_version: u16,
    /// Backend currently configured.
    pub engine: EngineKind,
    /// Whether the capture engine is running.
    pub running: bool,
    /// `unix_epoch_micros` of service start.
    pub started_at_micros: i64,
}
