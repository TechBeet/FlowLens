//! Non-Windows stand-in for the WinDivert transparent redirector.
//!
//! [`RedirectEngine`] keeps the same name so `flowlens-core`'s
//! `RunningCapture` field type compiles unchanged; there is nothing to
//! start on this platform (transparent capture is a Windows path — Linux
//! uses the TUN engine), so only the stop hook used by the controller
//! exists here.

/// Placeholder redirector that never starts (see module docs).
pub struct RedirectEngine;

impl RedirectEngine {
    /// No-op: nothing was ever started.
    pub fn stop(&self) {}
}
