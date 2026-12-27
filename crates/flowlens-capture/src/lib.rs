//! Capture engine API: `Mock` (in-process script for tests and probes).
//! The production capture path lives in the `flowlens-netfilter` crate
//! (HDP `netfilter2.sys` kernel driver) driven by `flowlens-core`.
//! The WinDivert/WFP/local-proxy engines were removed on 2026-12-27 — see
//! docs/ROADMAP.md §7 for the architecture note.

mod clock;
mod engine;
mod mock;

pub use clock::{Clock, ManualClock, SystemClock};
pub use engine::{CaptureMode, Direction, Engine, EngineConfig, EngineError, RawPacket};
pub use mock::{MockEngine, Script, ScriptStep};

use flowlens_types::status::EngineKind;

/// Create an engine of the requested kind.
///
/// `Mock` is the only constructible engine (tests and probes); the
/// production netfilter path is started through
/// `CaptureController::start_netfilter`.
pub fn create_engine(
    kind: EngineKind,
    _device: Option<&str>,
) -> Result<Box<dyn Engine>, EngineError> {
    match kind {
        EngineKind::Mock => Ok(Box::new(MockEngine::default())),
        // A preference, not an engine: the controller resolves `auto` to
        // the single netfilter path before construction.
        EngineKind::Auto => Err(EngineError::Unsupported(
            "engine 'auto' is resolved by the controller, not constructed directly".into(),
        )),
        // Kernel stream interception is driven by the core controller too.
        EngineKind::Netfilter => Err(EngineError::Unsupported(
            "engine 'netfilter' is started through CaptureController::start_netfilter".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_names_are_stable() {
        let mock = MockEngine::new(Script::default());
        assert_eq!(mock.name(), "mock");
        assert_eq!(EngineKind::Netfilter.as_str(), "netfilter");
    }

    #[test]
    fn default_config_is_http_only() {
        let cfg = EngineConfig::default();
        assert_eq!(cfg.mode, CaptureMode::HttpOnly);
    }
}
