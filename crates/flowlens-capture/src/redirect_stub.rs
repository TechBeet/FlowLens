//! Non-Windows stand-in for the WinDivert transparent redirector.
//!
//! [`RedirectEngine`] keeps the same name so `flowlens-core`'s
//! `RunningCapture` field type compiles unchanged; there is nothing to
//! start on this platform (transparent capture is a Windows path — Linux
//! uses the TUN engine), so only the stop hook used by the controller
//! exists here. [`RedirectOptions`] keeps the same shape as the Windows
//! module so cross-platform call sites compile.

use std::sync::atomic::AtomicU64;
use std::sync::Arc;

/// Non-Windows stand-in matching the Windows [`RedirectOptions`] shape.
///
/// [`RedirectOptions`]: crate::redirect::RedirectOptions
#[derive(Clone)]
pub struct RedirectOptions {
    pub capture_all_ports: bool,
    pub capture_loopback: bool,
    pub block_quic: bool,
    pub quic_blocked: Arc<AtomicU64>,
    pub quic_skipped: Arc<AtomicU64>,
}

impl Default for RedirectOptions {
    fn default() -> Self {
        Self {
            capture_all_ports: true,
            capture_loopback: true,
            block_quic: true,
            quic_blocked: Arc::new(AtomicU64::new(0)),
            quic_skipped: Arc::new(AtomicU64::new(0)),
        }
    }
}

/// Placeholder redirector that never starts (see module docs).
pub struct RedirectEngine;

impl RedirectEngine {
    /// No-op: nothing was ever started.
    pub fn stop(&self) {}
}
