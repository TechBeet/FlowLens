//! Non-Windows trust-store stub: the same public surface as
//! [`crate::cert_store`] so shared call sites compile, with honest
//! not-installed/unsupported answers. Task 6 replaces this with real
//! Linux (system trust store) and macOS (`security add-trusted-cert`)
//! implementations.

use crate::error::TlsError;

/// The three states of `check_ca_status` (plan §7.2 / M3 DoD).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaStatus {
    /// The CA is in neither store.
    NotInstalled,
    /// Installed into the per-user trust store.
    InstalledUser,
    /// Installed into the system-wide trust store (wins over the user one).
    InstalledMachine,
}

/// Where a CA install/uninstall operates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreScope {
    CurrentUser,
    LocalMachine,
}

/// No system store is consulted yet — always `NotInstalled` until the
/// platform implementation lands.
pub fn check_ca_status(_cert_der: &[u8]) -> CaStatus {
    CaStatus::NotInstalled
}

/// Unsupported on this platform for now (Task 6).
pub fn install_ca(_cert_der: &[u8], _scope: StoreScope) -> Result<CaStatus, TlsError> {
    Err(TlsError::Store(
        "CA trust-store install is not supported on this platform yet".into(),
    ))
}

/// Unsupported on this platform for now (Task 6).
pub fn uninstall_ca(_cert_der: &[u8], _scope: StoreScope) -> Result<bool, TlsError> {
    Err(TlsError::Store(
        "CA trust-store uninstall is not supported on this platform yet".into(),
    ))
}
