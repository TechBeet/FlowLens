//! Capture engine abstraction (ADR 0010 §4, kept in DEVELOPMENT_PLAN.md §5).
//!
//! M0 ships the trait, the deterministic `MockEngine`, and the factory. The
//! WinDivert backend arrives in M1 and the own WFP driver in M8; both plug in
//! behind the same trait so the pipeline above never changes.

mod backend;
mod clock;
mod device;
mod engine;
mod mock;
mod ring;
mod wfp;
/// User-mode WFP registration (`FwpmCalloutAdd0` path) + competitor
/// callout avoidance (M8 W2).
pub mod wfp_regs;
#[cfg(windows)]
mod windivert;

pub use backend::{
    fallback_after_start_failure, probe_backends, probe_wfp, probe_windivert, select_backend,
    BackendProbe, BackendSelection,
};
pub use clock::{Clock, ManualClock, SystemClock};
pub use device::WfpDevice;
pub use engine::{CaptureMode, Direction, Engine, EngineConfig, EngineError, RawPacket};
pub use mock::{MockEngine, Script, ScriptStep};
pub use ring::SharedSection;
pub use wfp::WfpEngine;
#[cfg(windows)]
pub use windivert::{filter_for, WinDivertEngine};

use flowlens_types::status::EngineKind;

/// Create an engine of the requested kind.
///
/// WinDivert is implemented (M1, observe-only). The WFP backend ships its
/// user-mode half (M8 skeleton: dual-ring section over the `Engine`
/// trait); it reports `DeviceNotFound` on `start` until the W1 driver
/// binds the real device mapping.
pub fn create_engine(
    kind: EngineKind,
    _device: Option<&str>,
) -> Result<Box<dyn Engine>, EngineError> {
    match kind {
        EngineKind::Mock => Ok(Box::new(MockEngine::default())),
        // A preference, not an engine: resolve it with `select_backend`
        // first (M8 W4) — constructing something here would guess.
        EngineKind::Auto => Err(EngineError::Unsupported(
            "engine 'auto' must be resolved by select_backend() before construction".into(),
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
        EngineKind::Wfp => Ok(Box::new(WfpEngine::new())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn factory_builds_mock_windivert_and_wfp() {
        assert!(create_engine(EngineKind::Mock, None).is_ok());
        assert!(create_engine(EngineKind::WinDivert, None).is_ok());

        // The WFP engine constructs, but without a bound section it must
        // say so honestly instead of pretending to capture (M8 W1 binds
        // the real device mapping).
        let mut wfp = create_engine(EngineKind::Wfp, None).expect("wfp constructs");
        assert_eq!(wfp.name(), "wfp");
        assert!(!wfp.is_running());
        match wfp.start(&EngineConfig::default()) {
            Err(EngineError::DeviceNotFound(_)) => {}
            other => panic!("expected DeviceNotFound, got {other:?}"),
        }
    }
}
