//! Service and engine status DTOs.

use serde::{Deserialize, Serialize};

/// Which capture backend the service is currently using.
///
/// Revised 2026-12-25: the self-written WFP kernel driver was removed
/// (pure-WinDivert architecture). `Auto` now resolves to WinDivert; the
/// WFP variant is gone from the wire contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EngineKind {
    Mock,
    WinDivert,
    /// Local MITM proxy capture: works without administrator rights and
    /// decrypts HTTPS through the local CA (clients opt in via proxy).
    Proxy,
    /// Kernel stream interception through the `netfilter2.sys` WFP driver
    /// (shared-memory rings + user-mode injection): captures every TCP flow
    /// without a system proxy and decrypts HTTPS in-process.
    Netfilter,
    /// Preference only: resolve through the backend selector before
    /// constructing an engine (never reaches `create_engine`).
    Auto,
}

impl EngineKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EngineKind::Mock => "mock",
            EngineKind::WinDivert => "windivert",
            EngineKind::Proxy => "proxy",
            EngineKind::Netfilter => "netfilter",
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
            "proxy" => Some(Self::Proxy),
            "netfilter" => Some(Self::Netfilter),
            "auto" => Some(Self::Auto),
            "wfp" => Some(Self::Auto),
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
    fn engine_kinds_map_to_their_wire_names() {
        // Wire names are part of the CLI/UI contract: never drift.
        assert_eq!(EngineKind::Mock.as_str(), "mock");
        assert_eq!(EngineKind::WinDivert.as_str(), "windivert");
        assert_eq!(EngineKind::Proxy.as_str(), "proxy");
        assert_eq!(EngineKind::Netfilter.as_str(), "netfilter");
        assert_eq!(EngineKind::Auto.as_str(), "auto");
        for kind in [
            EngineKind::Mock,
            EngineKind::WinDivert,
            EngineKind::Proxy,
            EngineKind::Netfilter,
            EngineKind::Auto,
        ] {
            let value = serde_json::to_value(kind).expect("serialize");
            let back: EngineKind = serde_json::from_value(value).expect("deserialize");
            assert_eq!(back, kind);
            assert_eq!(EngineKind::from_name(kind.as_str()), Some(kind));
        }
        // Legacy "wfp" name still parses (CLI/registry back-compat) but
        // collapses to `Auto` (pure-WinDivert era).
        assert_eq!(EngineKind::from_name("wfp"), Some(EngineKind::Auto));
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
