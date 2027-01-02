//! Capture engine API: `Mock` (in-process script for tests and probes) and
//! `WinDivert` (Windows capture backend, signed third-party driver). The
//! netfilter / TUN backends are driven by `flowlens-core`, not constructed here.

mod backend;
mod clock;
mod engine;
pub mod exempt;
mod mock;
#[cfg(windows)]
mod redirect;
#[cfg(not(windows))]
mod redirect_stub;
#[cfg(windows)]
mod windivert;

pub use backend::{
    probe_backends, probe_windivert, select_backend, BackendProbe, BackendSelection,
};
pub use clock::{Clock, ManualClock, SystemClock};
pub use engine::{CaptureMode, Direction, Engine, EngineConfig, EngineError, RawPacket};
pub use exempt::{ProxyExemption, EXEMPT_NAMES};
pub use mock::{MockEngine, Script, ScriptStep};
#[cfg(windows)]
pub use redirect::{
    build_filter, rewrite_packet, routable_local_ip, routable_local_ipv6, FlowEntry, FlowTable,
    PacketAction, RedirectEngine, RedirectOptions, UPSTREAM_SOURCE_PORTS,
};
#[cfg(not(windows))]
pub use redirect_stub::{RedirectEngine, RedirectOptions};
#[cfg(windows)]
pub use windivert::{filter_for, WinDivertEngine};

use flowlens_types::status::EngineKind;

/// Create an engine of the requested kind.
///
/// `Mock` and `WinDivert` are constructible here; the netfilter/TUN paths are
/// driven by the core controller, and `auto` must be resolved by
/// [`select_backend`] before construction.
pub fn create_engine(
    kind: EngineKind,
    _device: Option<&str>,
) -> Result<Box<dyn Engine>, EngineError> {
    match kind {
        EngineKind::Mock => Ok(Box::new(MockEngine::default())),
        EngineKind::WinDivert => {
            #[cfg(windows)]
            {
                Ok(Box::new(WinDivertEngine::new()))
            }
            #[cfg(not(windows))]
            {
                Err(EngineError::Unsupported(
                    "engine 'windivert' is Windows-only".into(),
                ))
            }
        }
        // A preference, not an engine: the controller resolves `auto` to
        // the platform backend before construction.
        EngineKind::Auto => Err(EngineError::Unsupported(
            "engine 'auto' is resolved by the controller, not constructed directly".into(),
        )),
        // TUN + gVisor user-space interception (Linux/macOS) is also driven by
        // the core controller.
        EngineKind::Tun => Err(EngineError::Unsupported(
            "engine 'tun' is started through CaptureController::start_tun".into(),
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
        assert_eq!(EngineKind::WinDivert.as_str(), "windivert");
    }

    #[test]
    fn default_config_is_http_only() {
        let cfg = EngineConfig::default();
        assert_eq!(cfg.mode, CaptureMode::HttpOnly);
    }
}
