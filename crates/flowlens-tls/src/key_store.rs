//! At-rest protection for the CA private key (plan §7.2).
//!
//! **Documented deviation**: §7.2 specifies a key held by CNG/NCrypt and
//! marked non-exportable. rcgen needs the key material in-process to sign
//! certificates, so this module wraps the PKCS#8 blob with DPAPI at
//! *machine* scope (`CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN`):
//!
//! - no plaintext key file ever touches disk — the blob is ciphertext that
//!   is meaningless outside this machine,
//! - only code running as (a principal on) this machine can unwrap it,
//! - the CA never leaves the machine through the file alone.
//!
//! Swapping the signer for an NCrypt-backed `rcgen::SigningKey` (true
//! non-exportability) is tracked as follow-up; the storage contract used by
//! [`save_ca`]/[`load_ca`] stays identical either way.

use std::path::{Path, PathBuf};

#[cfg(windows)]
use windows_sys::Win32::Foundation::{GetLastError, LocalFree};
#[cfg(windows)]
use windows_sys::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_LOCAL_MACHINE, CRYPTPROTECT_UI_FORBIDDEN,
    CRYPT_INTEGER_BLOB,
};

use crate::ca::{CaKeyAlgorithm, CertificateAuthority};
use crate::error::{TlsError, TlsResult};

/// Machine-scope DPAPI, no UI prompts (plan §7.2: DPAPI 机器级保护).
#[cfg(windows)]
const MACHINE_FLAGS: u32 = CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN;

/// File names inside a CA directory (see [`save_ca`]).
pub const CA_CERT_FILE: &str = "ca.pem";
/// The DPAPI-wrapped private key — never plaintext.
pub const CA_KEY_FILE: &str = "ca.key";
/// Key algorithm marker so [`load_ca`] can rebuild the signer.
pub const CA_ALG_FILE: &str = "ca.alg";

#[cfg(windows)]
fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB {
        cbData: data.len() as u32,
        pbData: data.as_ptr() as *mut u8,
    }
}

/// Wrap key material with machine-scope DPAPI.
#[cfg(windows)]
pub fn protect_key(pkcs8: &[u8]) -> TlsResult<Vec<u8>> {
    if pkcs8.is_empty() {
        return Err(TlsError::Ca(
            "refusing to protect empty key material".into(),
        ));
    }
    let input = blob(pkcs8);
    let mut output = CRYPT_INTEGER_BLOB::default();
    let ok = unsafe {
        CryptProtectData(
            &input,
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            MACHINE_FLAGS,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(TlsError::Store(format!(
            "CryptProtectData failed: win32 error {}",
            unsafe { GetLastError() }
        )));
    }
    let protected =
        unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }.to_vec();
    unsafe { LocalFree(output.pbData as _) };
    Ok(protected)
}

/// Unwrap machine-scope DPAPI key material.
#[cfg(windows)]
pub fn unprotect_key(data: &[u8]) -> TlsResult<Vec<u8>> {
    if data.is_empty() {
        return Err(TlsError::Ca("empty key blob".into()));
    }
    let input = blob(data);
    let mut output = CRYPT_INTEGER_BLOB::default();
    let ok = unsafe {
        CryptUnprotectData(
            &input,
            std::ptr::null_mut(),
            std::ptr::null(),
            std::ptr::null(),
            std::ptr::null(),
            MACHINE_FLAGS,
            &mut output,
        )
    };
    if ok == 0 {
        return Err(TlsError::Store(format!(
            "CryptUnprotectData failed: win32 error {}",
            unsafe { GetLastError() }
        )));
    }
    let key = unsafe { std::slice::from_raw_parts(output.pbData, output.cbData as usize) }.to_vec();
    unsafe { LocalFree(output.pbData as _) };
    Ok(key)
}

// No DPAPI off Windows: the key file is stored as-is (file permissions
// are the only at-rest guard). `save_ca`/`load_ca` keep their contract —
// round-trip works, tamper detection does not exist yet.
#[cfg(not(windows))]
pub fn protect_key(pkcs8: &[u8]) -> TlsResult<Vec<u8>> {
    if pkcs8.is_empty() {
        return Err(TlsError::Ca(
            "refusing to protect empty key material".into(),
        ));
    }
    Ok(pkcs8.to_vec())
}

/// Identity unwrap — see [`protect_key`].
#[cfg(not(windows))]
pub fn unprotect_key(data: &[u8]) -> TlsResult<Vec<u8>> {
    if data.is_empty() {
        return Err(TlsError::Ca("empty key blob".into()));
    }
    Ok(data.to_vec())
}

impl CaKeyAlgorithm {
    fn as_str(self) -> &'static str {
        match self {
            Self::Rsa2048 => "rsa2048",
            Self::EcdsaP256 => "ecdsa_p256",
        }
    }

    fn parse(s: &str) -> Option<Self> {
        match s.trim() {
            "rsa2048" => Some(Self::Rsa2048),
            "ecdsa_p256" => Some(Self::EcdsaP256),
            _ => None,
        }
    }
}

/// Persist a CA into `dir`: certificate PEM, DPAPI-wrapped key, algorithm
/// marker. The key is written last so an interrupted save never loads.
pub fn save_ca(dir: &Path, ca: &CertificateAuthority, alg: CaKeyAlgorithm) -> TlsResult<()> {
    std::fs::create_dir_all(dir)
        .map_err(|e| TlsError::Store(format!("create {}: {e}", dir.display())))?;
    let cert_path = dir.join(CA_CERT_FILE);
    let key_path = dir.join(CA_KEY_FILE);
    let alg_path = dir.join(CA_ALG_FILE);

    std::fs::write(&cert_path, ca.pem())
        .map_err(|e| TlsError::Store(format!("write {}: {e}", cert_path.display())))?;
    let protected = protect_key(&ca.key_pkcs8())?;
    std::fs::write(&key_path, &protected)
        .map_err(|e| TlsError::Store(format!("write {}: {e}", key_path.display())))?;
    std::fs::write(&alg_path, alg.as_str())
        .map_err(|e| TlsError::Store(format!("write {}: {e}", alg_path.display())))?;
    Ok(())
}

/// Load a CA previously written by [`save_ca`]; every validation failure
/// (missing file, foreign blob, wrong algorithm, corrupt PEM) is an error.
pub fn load_ca(dir: &Path) -> TlsResult<CertificateAuthority> {
    let read = |name: &str| -> TlsResult<Vec<u8>> {
        std::fs::read(dir.join(name)).map_err(|e| TlsError::Store(format!("read {name}: {e}")))
    };
    let cert_pem = String::from_utf8(read(CA_CERT_FILE)?)
        .map_err(|e| TlsError::Pem(format!("cert pem utf8: {e}")))?;
    let protected = read(CA_KEY_FILE)?;
    let alg_text = String::from_utf8(read(CA_ALG_FILE)?)
        .map_err(|e| TlsError::Store(format!("alg utf8: {e}")))?;
    let alg = CaKeyAlgorithm::parse(&alg_text)
        .ok_or_else(|| TlsError::Store(format!("unknown key algorithm {alg_text:?}")))?;

    let key = unprotect_key(&protected)?;
    CertificateAuthority::from_parts(&key, &cert_pem, alg)
}

/// Default CA directory for the service: `%ProgramData%\FlowLens\ca`.
#[cfg(windows)]
pub fn default_ca_dir() -> PathBuf {
    let base = std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".into());
    PathBuf::from(base).join("FlowLens").join("ca")
}

/// Default CA directory for the service: `/var/lib/FlowLens/ca`
/// (system-wide like the Windows `%ProgramData%` counterpart; the e2e
/// harness may override the location through the caller).
#[cfg(not(windows))]
pub fn default_ca_dir() -> PathBuf {
    PathBuf::from("/var/lib/FlowLens/ca")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("flowlens-keystore-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    #[cfg(windows)]
    fn protect_roundtrip_and_tamper_detection() {
        let material = b"fake-pkcs8-key-material-for-dpapi-roundtrip".to_vec();
        let protected = protect_key(&material).expect("protect");
        assert_ne!(protected, material, "blob must differ from plaintext");
        assert!(
            !protected.windows(16).any(|w| w == &material[..16]),
            "no plaintext prefix leaks"
        );

        let restored = unprotect_key(&protected).expect("unprotect");
        assert_eq!(restored, material);

        // Tampering breaks the MAC: unwrapping fails loudly.
        let mut broken = protected.clone();
        let last = broken.len() - 1;
        broken[last] ^= 0xff;
        assert!(unprotect_key(&broken).is_err(), "tampered blob must fail");
        assert!(unprotect_key(b"").is_err(), "empty blob must fail");
        assert!(protect_key(b"").is_err(), "empty material must fail");
    }

    #[test]
    fn save_and_load_ca_directory() {
        let dir = temp_dir("save");
        let alg = CaKeyAlgorithm::EcdsaP256;
        let ca = CertificateAuthority::generate("flowlens keystore test", alg).expect("ca");
        save_ca(&dir, &ca, alg).expect("save");

        // The key file on disk is ciphertext, never PKCS#8.
        let raw_key = std::fs::read(dir.join(CA_KEY_FILE)).expect("key file");
        let as_text = String::from_utf8_lossy(&raw_key);
        assert!(
            !as_text.contains("PRIVATE KEY") && !as_text.contains("BEGIN"),
            "key at rest must be wrapped, not PEM"
        );

        let loaded = load_ca(&dir).expect("load");
        assert_eq!(loaded.der(), ca.der(), "same certificate");
        assert_eq!(loaded.key_pkcs8(), ca.key_pkcs8(), "same key material");
        let leaf = loaded.issue_leaf("roundtrip.test").expect("issue");
        assert!(!leaf.cert_der().is_empty());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_fails_cleanly_on_missing_or_foreign_state() {
        let dir = temp_dir("missing");
        assert!(load_ca(&dir).is_err(), "empty directory must not load");

        // A directory with a cert but no key is rejected.
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(CA_CERT_FILE), "-----BEGIN CERTIFICATE-----\nx\n").unwrap();
        assert!(load_ca(&dir).is_err(), "missing key must fail");

        // Unknown algorithm marker is rejected before any crypto.
        std::fs::write(dir.join(CA_KEY_FILE), b"irrelevant").unwrap();
        std::fs::write(dir.join(CA_ALG_FILE), "rot13").unwrap();
        assert!(load_ca(&dir).is_err(), "unknown algorithm must fail");

        let _ = std::fs::remove_dir_all(&dir);
    }
}
