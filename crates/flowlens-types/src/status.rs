//! Engine selection: which capture backend the service should run.
//!
//! The engine is a user selection, resolved at startup:
//! - `auto` (the default) — the service picks the available backend,
//!   netfilter (the HDP netfilter2.sys kernel driver).
//! - `netfilter` — the netfilter kernel driver.
//! - `mock` — deterministic in-process script; tests, demos, E2E.

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineKind {
    /// Backend chosen by the service (platform default).
    Auto,
    /// WinDivert signed third-party driver (Windows capture backend).
    WinDivert,
    /// TUN virtual NIC + gVisor user-space stack (Linux/macOS backend).
    Tun,
    /// Deterministic in-process script.
    Mock,
}

impl EngineKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            EngineKind::Auto => "auto",
            EngineKind::WinDivert => "windivert",
            EngineKind::Tun => "tun",
            EngineKind::Mock => "mock",
        }
    }

    /// Parse a CLI / RPC engine name (case-insensitive).
    ///
    /// `wfp` (legacy name for the own driver stack) maps to `Auto` so old
    /// configs keep working.
    pub fn from_name(name: &str) -> Option<Self> {
        match name.to_lowercase().as_str() {
            "auto" => Some(EngineKind::Auto),
            "wfp" => Some(EngineKind::Auto),
            "windivert" => Some(EngineKind::WinDivert),
            "tun" => Some(EngineKind::Tun),
            "mock" => Some(EngineKind::Mock),
            _ => None,
        }
    }
}

/// Snapshot of the service, returned by the `get_status` method.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceStatus {
    /// Crate version of the running service binary.
    pub version: String,
    /// Control-plane ABI version the service speaks (see
    /// `flowlens_types::ABI_VERSION`).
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
    fn as_str_is_stable() {
        // Contract with the IPC layer and CLI parsing.
        assert_eq!(EngineKind::Auto.as_str(), "auto");
        assert_eq!(EngineKind::WinDivert.as_str(), "windivert");
        assert_eq!(EngineKind::Tun.as_str(), "tun");
        assert_eq!(EngineKind::Mock.as_str(), "mock");
    }

    #[test]
    fn from_name_accepts_case_insensitive_names() {
        assert_eq!(EngineKind::from_name("Auto"), Some(EngineKind::Auto));
        assert_eq!(EngineKind::from_name("mock"), Some(EngineKind::Mock));
        assert_eq!(EngineKind::from_name("tun"), Some(EngineKind::Tun));
        assert_eq!(
            EngineKind::from_name("windivert"),
            Some(EngineKind::WinDivert)
        );
        assert_eq!(EngineKind::from_name("netfilter"), None);
        assert_eq!(EngineKind::from_name("proxy"), None);
        assert_eq!(EngineKind::from_name("bogus"), None);
    }

    #[test]
    fn from_name_maps_wfp_to_auto() {
        // Historical name for the own driver stack — the selection is
        // still `auto`, the service resolves it.
        assert_eq!(EngineKind::from_name("wfp"), Some(EngineKind::Auto));
        assert_eq!(EngineKind::from_name("WFP"), Some(EngineKind::Auto));
    }

    #[test]
    fn as_str_roundtrips_through_from_name() {
        for kind in [
            EngineKind::Auto,
            EngineKind::WinDivert,
            EngineKind::Tun,
            EngineKind::Mock,
        ] {
            assert_eq!(EngineKind::from_name(kind.as_str()), Some(kind));
            let value = serde_json::to_value(kind).expect("serialize");
            let back: EngineKind = serde_json::from_value(value).expect("deserialize");
            assert_eq!(back, kind);
        }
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
