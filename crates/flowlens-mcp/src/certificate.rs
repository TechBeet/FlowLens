//! Certificate path and installation status (§4.3 of the reverse doc).
//!
//! The UI binary does not touch the certificate store directly (§4.1:
//! `CertOpenStore`/`PFXImportCertStore` are all absent). The actual
//! certificate generation and installation happen in the Engine/driver
//! side; the UI only reports `sslCertificateInstalled` (§4.3,
//! `0x4944a2`/`0x4944b5`).
//!
//! Certificate artifacts live under `\Cert\SSL\` (§4.3, `0x46fcfe`) with
//! `.pem` files (§4.3, `0x4888f4`). This module models the on-disk layout
//! so diagnose_capture and the Engine can locate the CA material.

use std::path::{Path, PathBuf};

/// Certificate directory relative to the application data root (§4.3).
pub const CERT_SUBDIR: &str = r"Cert\SSL";
/// Certificate file extension (§4.3).
pub const CERT_EXTENSION: &str = "pem";

/// Resolve the certificate directory under an application data root.
///
/// `root` is typically the HTTP Debugger Pro settings directory; the
/// certificate material lives in `root\Cert\SSL\` (§4.3).
pub fn cert_dir(root: &Path) -> PathBuf {
    root.join(CERT_SUBDIR)
}

/// The CA certificate file name used for HTTPS decryption.
pub const CA_CERT_FILE: &str = "ca.pem";
/// The CA private key file name.
pub const CA_KEY_FILE: &str = "ca-key.pem";

/// Full path to the CA certificate under `root`.
pub fn ca_cert_path(root: &Path) -> PathBuf {
    cert_dir(root).join(CA_CERT_FILE)
}

/// Full path to the CA private key under `root`.
pub fn ca_key_path(root: &Path) -> PathBuf {
    cert_dir(root).join(CA_KEY_FILE)
}

/// Whether the HTTPS CA certificate is installed (both cert and key
/// present on disk). Mirrors the `sslCertificateInstalled` status the UI
/// reports (§4.3).
pub fn is_certificate_installed(root: &Path) -> bool {
    ca_cert_path(root).is_file() && ca_key_path(root).is_file()
}

/// Certificate material locations discovered from the reverse binary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateLayout {
    /// Root directory containing `Cert\SSL\`.
    pub root: PathBuf,
    /// `root\Cert\SSL\` directory.
    pub dir: PathBuf,
    /// `root\Cert\SSL\ca.pem`.
    pub ca_cert: PathBuf,
    /// `root\Cert\SSL\ca-key.pem`.
    pub ca_key: PathBuf,
}

impl CertificateLayout {
    /// Build the layout for a given application data root.
    pub fn new(root: impl AsRef<Path>) -> Self {
        let root = root.as_ref().to_path_buf();
        Self {
            dir: cert_dir(&root),
            ca_cert: ca_cert_path(&root),
            ca_key: ca_key_path(&root),
            root,
        }
    }

    /// True if both CA cert and key exist.
    pub fn installed(&self) -> bool {
        self.ca_cert.is_file() && self.ca_key.is_file()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cert_dir_path() {
        let root = Path::new(r"C:\ProgramData\HttpDebuggerPro");
        let dir = cert_dir(root);
        assert!(dir.ends_with(r"Cert\SSL"));
    }

    #[test]
    fn test_layout_paths() {
        let layout = CertificateLayout::new(r"C:\data");
        assert!(layout.ca_cert.ends_with("ca.pem"));
        assert!(layout.ca_key.ends_with("ca-key.pem"));
        assert!(layout.dir.ends_with(r"Cert\SSL"));
    }

    #[test]
    fn test_not_installed_when_missing() {
        let layout = CertificateLayout::new(r"C:\nonexistent-flowlens-test-root");
        assert!(!layout.installed());
    }
}
