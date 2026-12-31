//! NSS import path and the PEM/QR manual-install exports (plan §7.2).

use std::path::{Path, PathBuf};

use flowlens_tls::{
    find_certutil, firefox_profiles, nss_install, nss_status, nss_uninstall, with_nss,
    CaKeyAlgorithm, CertificateAuthority,
};

fn temp_pem_path(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("flowlens-nss-{tag}-{}.pem", std::process::id()))
}

/// Removes the test CA from Firefox on any exit path.
struct NssGuard {
    profile: PathBuf,
    certutil: PathBuf,
}

impl Drop for NssGuard {
    fn drop(&mut self) {
        let _ = nss_uninstall(&self.profile, &self.certutil);
    }
}

#[test]
fn nss_discovery_and_operations_report_honestly() -> Result<(), Box<dyn std::error::Error>> {
    let profiles = firefox_profiles();
    for profile in &profiles {
        assert!(
            profile.is_absolute(),
            "profiles.ini paths resolve to absolute: {}",
            profile.display()
        );
    }

    match (find_certutil(), profiles.into_iter().next()) {
        (Some(certutil), Some(profile)) => {
            // Full roundtrip against the real Firefox database; the guard
            // restores the original state even if an assertion panics.
            let _guard = NssGuard {
                profile: profile.clone(),
                certutil: certutil.clone(),
            };
            let ca =
                CertificateAuthority::generate("flowlens nss test", CaKeyAlgorithm::EcdsaP256)?;
            let pem = temp_pem_path("roundtrip");
            ca.export_pem(&pem)?;

            let _ = nss_uninstall(&profile, &certutil)?;
            assert!(!nss_status(&profile, &certutil)?, "clean slate");

            nss_install(&pem, &profile, &certutil)?;
            assert!(nss_status(&profile, &certutil)?, "installed");
            nss_install(&pem, &profile, &certutil)?;
            assert!(nss_status(&profile, &certutil)?, "install is idempotent");

            assert!(nss_uninstall(&profile, &certutil)?, "removed");
            assert!(!nss_status(&profile, &certutil)?, "gone");
            assert!(!nss_uninstall(&profile, &certutil)?, "second remove no-op");

            let _ = std::fs::remove_file(&pem);
        }
        (Some(_), None) => {
            // certutil without any Firefox profile: typed failure, no skip.
            assert!(with_nss(|_, _| Ok(())).is_err());
        }
        (None, _) => {
            // No certutil anywhere: every entry point fails with a typed
            // error instead of silently doing nothing (plan §7.2).
            assert!(with_nss(|_, _| Ok(())).is_err());
            let bogus = PathBuf::from(r"C:\definitely\missing\certutil.exe");
            assert!(nss_status(&std::env::temp_dir(), &bogus).is_err());
            assert!(nss_install(&bogus, &std::env::temp_dir(), &bogus).is_err());
        }
    }
    Ok(())
}

#[test]
fn with_nss_error_names_the_missing_piece() {
    // The typed error must say which prerequisite is missing; on a machine
    // with both present the closure simply runs.
    let result = with_nss(|profile, certutil| {
        assert!(certutil.is_file());
        assert!(profile.is_absolute());
        Ok(42)
    });
    match result {
        Ok(value) => assert_eq!(value, 42),
        Err(e) => {
            let text = e.to_string();
            assert!(
                text.contains("certutil") || text.contains("profile"),
                "error names the missing prerequisite: {text}"
            );
        }
    }
}

#[test]
fn pem_and_qr_export_for_manual_install() -> Result<(), Box<dyn std::error::Error>> {
    let ca = CertificateAuthority::generate("flowlens export test", CaKeyAlgorithm::EcdsaP256)?;

    // PEM: byte-identical to the in-memory certificate.
    let pem_path = temp_pem_path("export");
    ca.export_pem(&pem_path)?;
    let written = std::fs::read_to_string(&pem_path)?;
    assert_eq!(written, ca.pem());
    assert!(written.contains("BEGIN CERTIFICATE"));
    let _ = std::fs::remove_file(&pem_path);

    // A missing directory fails loudly instead of silently. The parent
    // segment is a non-existent directory name (a literal "C:\..." path
    // is a valid relative filename on unix and would write successfully).
    let bad = temp_pem_path("missing-dir").join("nope.pem");
    assert!(ca.export_pem(&bad).is_err());

    // QR: a dense block grid big enough to carry the certificate.
    let qr = ca.export_qr()?;
    let lines: Vec<&str> = qr.lines().collect();
    assert!(lines.len() > 10, "qr has height, got {} rows", lines.len());
    let width = lines[0].chars().count();
    assert!(width > 10, "qr has width");
    assert!(
        lines.iter().all(|l| l.chars().count() == width),
        "qr rows are aligned"
    );
    assert!(qr.contains('█'), "qr renders modules");
    assert!(
        qr.len() > ca.pem().len() / 4,
        "qr is large enough to encode the pem"
    );
    Ok(())
}

#[test]
fn profile_resolution_is_absolute_or_broken() {
    // Pure-logic property of the parser: whatever profiles.ini says, the
    // result is an absolute path (or the profile list is empty).
    for profile in firefox_profiles() {
        assert!(Path::new(&profile).is_absolute());
    }
}
