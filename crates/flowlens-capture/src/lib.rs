//! Capture engine abstraction (ADR 0010 §4, kept in DEVELOPMENT_PLAN.md §5).
//!
//! M0 ships the trait, the deterministic `MockEngine`, and the factory. The
//! WinDivert backend arrives in M1 and the own WFP driver in M8; both plug in
//! behind the same trait so the pipeline above never changes.

mod clock;
mod engine;
mod mock;
#[cfg(windows)]
mod windivert;

pub use clock::{Clock, ManualClock, SystemClock};
pub use engine::{CaptureMode, Direction, Engine, EngineConfig, EngineError, RawPacket};
pub use mock::{MockEngine, Script, ScriptStep};
#[cfg(windows)]
pub use windivert::{filter_for, WinDivertEngine};

use flowlens_types::status::EngineKind;

/// Create an engine of the requested kind.
///
/// WinDivert is implemented (M1, observe-only); WFP arrives in M8 and fails
/// loudly with a milestone hint until then.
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
                    "windivert is Windows-only (D3: Windows-first)".into(),
                ))
            }
        }
        EngineKind::Wfp => Err(EngineError::Unsupported(
            "wfp backend lands in M8 (DEVELOPMENT_PLAN.md §13)".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn factory_builds_mock_and_windivert_but_not_wfp() {
        assert!(create_engine(EngineKind::Mock, None).is_ok());
        assert!(create_engine(EngineKind::WinDivert, None).is_ok());
        match create_engine(EngineKind::Wfp, None) {
            Err(EngineError::Unsupported(_)) => {}
            Err(other) => panic!("expected Unsupported, got {other}"),
            Ok(_) => panic!("expected Unsupported, got a working engine"),
        }
    }
}
