//! Firefox NSS trust import (plan §7.2: `certutil -A -t "TCu"`, SQL
//! profiles via `-d sql:`; uninstall path cleans NSS alongside the
//! Windows stores).
//!
//! Firefox does not always ship `certutil.exe`, so discovery is explicit:
//! [`find_certutil`] looks at `PATH` and the standard install directories,
//! and every operation reports a typed error instead of silently doing
//! nothing.

use std::path::{Path, PathBuf};
use std::process::Command;

use crate::error::{TlsError, TlsResult};

/// Nickname FlowLens uses in the NSS database.
pub const CA_NICKNAME: &str = "FlowLens Local CA";
/// NSS trust flags from plan §7.2.
pub const CA_TRUST_FLAGS: &str = "TCu";

/// Where Firefox keeps its profiles (`%APPDATA%\Mozilla\Firefox`).
fn firefox_root() -> Option<PathBuf> {
    let appdata = std::env::var("APPDATA").ok()?;
    let root = PathBuf::from(appdata).join("Mozilla").join("Firefox");
    root.join("profiles.ini").is_file().then_some(root)
}

/// All Firefox profiles declared in `profiles.ini` (absolute paths).
///
/// Parses `Path=`/`IsRelative=` pairs inside `[ProfileN]` sections; other
/// sections (`[Install...]`) carry no `Path=` and are skipped naturally.
pub fn firefox_profiles() -> Vec<PathBuf> {
    let Some(root) = firefox_root() else {
        return Vec::new();
    };
    let Ok(ini) = std::fs::read_to_string(root.join("profiles.ini")) else {
        return Vec::new();
    };

    let mut profiles = Vec::new();
    let mut in_profile_section = false;
    let mut relative = true;
    let mut pending: Option<String> = None;
    for line in ini.lines() {
        let line = line.trim();
        if let Some(section) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            // Flush the previous section before switching.
            if in_profile_section {
                if let Some(path) = pending.take() {
                    profiles.push(resolve_profile(&root, &path, relative));
                }
            }
            in_profile_section = section.starts_with("Profile");
            relative = true;
            continue;
        }
        if !in_profile_section {
            continue;
        }
        if let Some(value) = line.strip_prefix("Path=") {
            pending = Some(value.to_string());
        } else if let Some(value) = line.strip_prefix("IsRelative=") {
            relative = value.trim() == "1";
        }
    }
    if in_profile_section {
        if let Some(path) = pending.take() {
            profiles.push(resolve_profile(&root, &path, relative));
        }
    }
    profiles
}

fn resolve_profile(root: &Path, path: &str, relative: bool) -> PathBuf {
    if relative {
        // profiles.ini uses forward slashes even on Windows.
        root.join(path.replace('/', std::path::MAIN_SEPARATOR_STR))
    } else {
        PathBuf::from(path)
    }
}

/// Locate `certutil.exe`: `PATH` first, then the standard Firefox dirs.
pub fn find_certutil() -> Option<PathBuf> {
    if let Some(paths) = std::env::var_os("PATH") {
        for dir in std::env::split_paths(&paths) {
            let candidate = dir.join("certutil.exe");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    for base in ["ProgramFiles", "ProgramFiles(x86)"] {
        if let Ok(root) = std::env::var(base) {
            for firefox in ["Mozilla Firefox", "Firefox Developer Edition"] {
                let candidate = PathBuf::from(&root).join(firefox).join("certutil.exe");
                if candidate.is_file() {
                    return Some(candidate);
                }
            }
        }
    }
    None
}

/// Is the FlowLens CA present in `profile`'s NSS database?
pub fn nss_status(profile: &Path, certutil: &Path) -> TlsResult<bool> {
    let out = Command::new(certutil)
        .args(["-L", "-n", CA_NICKNAME])
        .arg("-d")
        .arg(nss_db_arg(profile))
        .output()
        .map_err(|e| TlsError::Store(format!("certutil -L failed: {e}")))?;
    Ok(out.status.success())
}

/// Import the CA PEM into `profile` (idempotent: already-present is Ok).
pub fn nss_install(pem_path: &Path, profile: &Path, certutil: &Path) -> TlsResult<()> {
    if nss_status(profile, certutil)? {
        return Ok(());
    }
    let out = Command::new(certutil)
        .args(["-A", "-n", CA_NICKNAME, "-t", CA_TRUST_FLAGS, "-i"])
        .arg(pem_path)
        .arg("-d")
        .arg(nss_db_arg(profile))
        .output()
        .map_err(|e| TlsError::Store(format!("certutil -A failed: {e}")))?;
    if !out.status.success() {
        return Err(TlsError::Store(format!(
            "certutil -A rejected: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(())
}

/// Remove the FlowLens CA from `profile`; `false` when it was not there.
pub fn nss_uninstall(profile: &Path, certutil: &Path) -> TlsResult<bool> {
    if !nss_status(profile, certutil)? {
        return Ok(false);
    }
    let out = Command::new(certutil)
        .args(["-D", "-n", CA_NICKNAME])
        .arg("-d")
        .arg(nss_db_arg(profile))
        .output()
        .map_err(|e| TlsError::Store(format!("certutil -D failed: {e}")))?;
    if !out.status.success() {
        return Err(TlsError::Store(format!(
            "certutil -D rejected: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(true)
}

/// `-d sql:<dir>` for modern Firefox profiles (plan §7.2 SQL branch).
fn nss_db_arg(profile: &Path) -> String {
    format!("sql:{}", profile.display())
}

/// Convenience: locate both prerequisites and run `f`. Every discovery
/// failure is a typed error, never a silent skip.
pub fn with_nss<F, T>(f: F) -> TlsResult<T>
where
    F: FnOnce(&Path, &Path) -> TlsResult<T>,
{
    let certutil = find_certutil().ok_or_else(|| {
        TlsError::Store("certutil.exe not found (install NSS tools or add Firefox to PATH)".into())
    })?;
    let profile = firefox_profiles()
        .into_iter()
        .next()
        .ok_or_else(|| TlsError::Store("no Firefox profile found in profiles.ini".into()))?;
    f(&profile, &certutil)
}
