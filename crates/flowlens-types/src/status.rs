//! Service and engine status DTOs.

use serde::{Deserialize, Serialize};

/// Which capture backend the service is currently using
/// (D1: WinDivert first, own WFP driver from M8, Mock for tests, and
/// `Auto` since M8 W4 — probe the WFP device first, fall back to
/// WinDivert, see `flowlens_capture::select_backend`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineKind {
    Mock,
    WinDivert,
    Wfp,
    /// Preference only: resolve through the backend selector before
    /// constructing an engine (never reaches `create_engine`).
    Auto,
}

impl EngineKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EngineKind::Mock => "mock",
            EngineKind::WinDivert => "windivert",
            EngineKind::Wfp => "wfp",
            EngineKind::Auto => "auto",
        }
    }

    /// Parse a wire/CLI/registry name (the inverse of [`Self::as_str`]).
    ///
    /// Named `from_name` rather than `from_str`: this is a total lookup
    /// (`Option`), not `std::str::FromStr`'s fallible parse.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "mock" => Some(Self::Mock),
            "windivert" => Some(Self::WinDivert),
            "wfp" => Some(Self::Wfp),
            "auto" => Some(Self::Auto),
            _ => None,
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_kinds_map_to_their_wire_names() {
        // Wire names are part of the CLI/UI contract: never drift.
        assert_eq!(EngineKind::Mock.as_str(), "mock");
        assert_eq!(EngineKind::WinDivert.as_str(), "windivert");
        assert_eq!(EngineKind::Wfp.as_str(), "wfp");
        assert_eq!(EngineKind::Auto.as_str(), "auto");
        for kind in [
            EngineKind::Mock,
            EngineKind::WinDivert,
            EngineKind::Wfp,
            EngineKind::Auto,
        ] {
            let value = serde_json::to_value(kind).expect("serialize");
            let back: EngineKind = serde_json::from_value(value).expect("deserialize");
            assert_eq!(back, kind);
            assert_eq!(EngineKind::from_name(kind.as_str()), Some(kind));
        }
        assert_eq!(EngineKind::from_name("nope"), None);
    }

    #[test]
    fn service_status_round_trips() {
        let status = ServiceStatus {
            version: "0.1.0".into(),
            abi_version: 1,
            engine: EngineKind::Mock,
            running: false,
            started_at_micros: 42,
        };
        let value = serde_json::to_value(&status).expect("serialize");
        assert_eq!(value["engine"], "mock");
        assert_eq!(value["running"], false);
        let back: ServiceStatus = serde_json::from_value(value).expect("deserialize");
        assert_eq!(back, status);
    }
}
