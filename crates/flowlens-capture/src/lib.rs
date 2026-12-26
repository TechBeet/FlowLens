//! Capture backends: `WinDivert` (the production engine, a signed
//! third-party kernel bypass) and `Mock` (in-process script for tests
//! and probes). The own WFP driver was removed on 2026-12-25 — see
//! docs/ROADMAP.md §7 for the architecture note.

mod backend;
mod clock;
mod engine;
pub mod exempt;
mod mock;
mod redirect;
mod windivert;

pub use backend::{
    probe_backends, probe_windivert, select_backend, BackendProbe, BackendSelection,
};
pub use clock::{Clock, ManualClock, SystemClock};
pub use engine::{CaptureMode, Direction, Engine, EngineConfig, EngineError, RawPacket};
pub use exempt::ProxyExemption;
pub use mock::{MockEngine, Script, ScriptStep};
pub use redirect::{
    routable_local_ip, routable_local_ipv6, rewrite_packet, FlowEntry, FlowTable, RedirectEngine,
    UPSTREAM_SOURCE_PORTS,
};
pub use windivert::{filter_for, WinDivertEngine};

use flowlens_types::status::EngineKind;

/// Create an engine of the requested kind.
///
/// WinDivert is the only production backend (post WFP-removal);
/// `Mock` stays for tests and deterministic replay.
pub fn create_engine(
    kind: EngineKind,
    _device: Option<&str>,
) -> Result<Box<dyn Engine>, EngineError> {
    match kind {
        EngineKind::Mock => Ok(Box::new(MockEngine::default())),
        // A preference, not an engine: resolve it with `select_backend`
        // first — constructing something here would guess.
        EngineKind::Auto => Err(EngineError::Unsupported(
            "engine 'auto' must be resolved by select_backend() before construction".into(),
        )),
        // The proxy is driven by the core controller, not a packet engine.
        EngineKind::Proxy => Err(EngineError::Unsupported(
            "engine 'proxy' is started through CaptureController::start_proxy".into(),
        )),
        // Kernel stream interception is driven by the core controller too.
        EngineKind::Netfilter => Err(EngineError::Unsupported(
            "engine 'netfilter' is started through CaptureController::start_netfilter".into(),
        )),
        EngineKind::WinDivert => {
            #[cfg(windows)]
            {
                Ok(Box::new(WinDivertEngine::new()))
            }
            #[cfg(not(windows))]
            {
                Err(EngineError::Unsupported(
                    "windivert is Windows-only (D3: Windows-first)".into(),
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_names_are_stable() {
        let mock = MockEngine::new(Script::default());
        assert_eq!(mock.name(), "mock");
        // WinDivert engine's wire name ("windivert") is asserted via the
        // trait `Engine::name` — constructing a live engine needs the
        // driver present, so this test covers only the mock leg.
        assert_eq!(EngineKind::WinDivert.as_str(), "windivert");
    }

    #[test]
    fn default_config_is_http_only() {
        let cfg = EngineConfig::default();
        assert_eq!(cfg.mode, CaptureMode::HttpOnly);
    }
}
