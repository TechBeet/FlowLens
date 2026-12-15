//! Capture engine abstraction (ADR 0010 §4, kept in DEVELOPMENT_PLAN.md §5).
//!
//! M0 ships the trait, the deterministic `MockEngine`, and the factory. The
//! WinDivert backend arrives in M1 and the own WFP driver in M8; both plug in
//! behind the same trait so the pipeline above never changes.

mod clock;
mod engine;
mod mock;

pub use clock::{Clock, ManualClock, SystemClock};
pub use engine::{CaptureMode, Direction, Engine, EngineConfig, EngineError, RawPacket};
pub use mock::{MockEngine, Script, ScriptStep};

use flowlens_types::status::EngineKind;

/// Create an engine of the requested kind.
///
/// Only `Mock` is implemented at M0; the Windows backends return
/// `EngineError::Unsupported` with a milestone hint until M1/M8 so callers
/// fail loudly instead of silently capturing nothing.
pub fn create_engine(
    kind: EngineKind,
    _device: Option<&str>,
) -> Result<Box<dyn Engine>, EngineError> {
    match kind {
        EngineKind::Mock => Ok(Box::new(MockEngine::default())),
        EngineKind::WinDivert => Err(EngineError::Unsupported(
            "windivert backend lands in M1 (DEVELOPMENT_PLAN.md §13)".into(),
        )),
        EngineKind::Wfp => Err(EngineError::Unsupported(
            "wfp backend lands in M8 (DEVELOPMENT_PLAN.md §13)".into(),
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn factory_reports_unimplemented_backends() {
        match create_engine(EngineKind::WinDivert, None) {
            Err(EngineError::Unsupported(_)) => {}
            Err(other) => panic!("expected Unsupported, got {other}"),
            Ok(_) => panic!("expected Unsupported, got a working engine"),
        }
        assert!(create_engine(EngineKind::Mock, None).is_ok());
    }
}
