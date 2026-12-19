//! The CA three-state machine of the M3 DoD (plan §7.2:
//! `check_ca_status` 未安装/用户/机器), against the *real* Windows stores.
//!
//! Elevation-agnostic: the machine-store branch succeeds in an
//! administrator shell and fails cleanly (state unchanged) otherwise, so
//! the same test runs as a gate in both contexts.

use flowlens_tls::{
    check_ca_status, install_ca, uninstall_ca, CaKeyAlgorithm, CaStatus, CertificateAuthority,
    StoreScope, TlsError,
};

/// Removes this exact certificate from both stores on any exit path —
/// every generated CA has a unique thumbprint, so tests cannot collide.
struct StoreGuard {
    der: Vec<u8>,
}

impl Drop for StoreGuard {
    fn drop(&mut self) {
        let _ = uninstall_ca(&self.der, StoreScope::CurrentUser);
        let _ = uninstall_ca(&self.der, StoreScope::LocalMachine);
    }
}

#[test]
fn ca_three_state_machine() -> Result<(), TlsError> {
    // EC key: fast generation; the algorithm is orthogonal to the states.
    let ca =
        CertificateAuthority::generate("flowlens test ca three-state", CaKeyAlgorithm::EcdsaP256)?;
    let der = ca.der().to_vec();
    let _guard = StoreGuard { der: der.clone() };
    // Start from a known state (unique thumbprint makes this a formality).
    let _ = uninstall_ca(&der, StoreScope::CurrentUser);
    let _ = uninstall_ca(&der, StoreScope::LocalMachine);

    // State1: 未安装.
    assert_eq!(check_ca_status(&der), CaStatus::NotInstalled);

    // Transition: install for the current user.
    assert_eq!(
        install_ca(&der, StoreScope::CurrentUser)?,
        CaStatus::InstalledUser
    );
    assert_eq!(check_ca_status(&der), CaStatus::InstalledUser);

    // Idempotent re-install keeps the user state (CERT_STORE_ADD_ALWAYS).
    install_ca(&der, StoreScope::CurrentUser)?;
    assert_eq!(check_ca_status(&der), CaStatus::InstalledUser);

    // Machine-store attempt: an administrator lands in 机器; a standard
    // token gets a clean error with *no partial machine state*.
    match install_ca(&der, StoreScope::LocalMachine) {
        Ok(status) => {
            assert_eq!(status, CaStatus::InstalledMachine);
            assert_eq!(check_ca_status(&der), CaStatus::InstalledMachine);
            // Machine outranks user while both exist...
            assert!(uninstall_ca(&der, StoreScope::LocalMachine)?);
            // ...and dropping it falls back to the user install.
            assert_eq!(check_ca_status(&der), CaStatus::InstalledUser);
        }
        Err(e) => {
            assert!(
                e.to_lowercase_contains_access_denied(),
                "denied machine install must be an access failure: {e}"
            );
            assert_eq!(
                check_ca_status(&der),
                CaStatus::InstalledUser,
                "a denied machine install leaves no partial state"
            );
        }
    }

    // Back to 未安装 via the user store; a second removal is a no-op.
    assert!(uninstall_ca(&der, StoreScope::CurrentUser)?);
    assert_eq!(check_ca_status(&der), CaStatus::NotInstalled);
    assert!(!uninstall_ca(&der, StoreScope::CurrentUser)?);

    Ok(())
}

/// Access-denied detection without pulling in winerror constants.
trait AccessDenied {
    fn to_lowercase_contains_access_denied(&self) -> bool;
}

impl AccessDenied for TlsError {
    fn to_lowercase_contains_access_denied(&self) -> bool {
        let text = self.to_string().to_ascii_lowercase();
        text.contains("5") || text.contains("denied") || text.contains("access")
    }
}

#[test]
fn unrelated_certificates_are_not_reported_installed() -> Result<(), TlsError> {
    let ca =
        CertificateAuthority::generate("flowlens test ca negative", CaKeyAlgorithm::EcdsaP256)?;
    let der = ca.der().to_vec();
    let _guard = StoreGuard { der: der.clone() };
    let _ = uninstall_ca(&der, StoreScope::CurrentUser);

    // A *different* CA we never install must not be found by our thumbprint.
    let other = CertificateAuthority::generate("flowlens other ca", CaKeyAlgorithm::EcdsaP256)?;
    assert_ne!(ca.der(), other.der());
    assert_eq!(check_ca_status(&der), CaStatus::NotInstalled);

    let _ = uninstall_ca(&der, StoreScope::CurrentUser);
    Ok(())
}

#[test]
fn ca_persists_and_reloads_from_pkcs8_and_pem() -> Result<(), TlsError> {
    let alg = CaKeyAlgorithm::EcdsaP256;
    let ca = CertificateAuthority::generate("flowlens test ca persist", alg)?;
    let key = ca.key_pkcs8();
    let pem = ca.pem().to_string();

    let reloaded = CertificateAuthority::from_parts(&key, &pem, alg)?;
    assert_eq!(reloaded.der(), ca.der(), "same certificate bytes");
    assert_eq!(reloaded.pem(), pem, "same pem");
    assert_eq!(reloaded.key_pkcs8(), key, "same key material");

    // The reloaded CA still issues leaves.
    let leaf = reloaded.issue_leaf("reload.test")?;
    assert!(!leaf.cert_der().is_empty());
    assert!(!leaf.key_pkcs8().is_empty());

    // Corrupt input fails loudly instead of producing a broken CA.
    assert!(CertificateAuthority::from_parts(&key, "not a pem", alg).is_err());
    Ok(())
}
