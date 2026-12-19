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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    /// `APPDATA` / `PATH` are process-global: every test that touches
    /// them takes this lock and restores the original value on drop,
    /// even when the test panics.
    fn env_lock() -> std::sync::MutexGuard<'static, ()> {
        static LOCK: Mutex<()> = Mutex::new(());
        LOCK.lock().unwrap_or_else(|e| e.into_inner())
    }

    struct EnvVar {
        name: &'static str,
        original: Option<std::ffi::OsString>,
    }

    impl EnvVar {
        fn set(name: &'static str, value: &str) -> Self {
            let original = std::env::var_os(name);
            std::env::set_var(name, value);
            Self { name, original }
        }
    }

    impl Drop for EnvVar {
        fn drop(&mut self) {
            match &self.original {
                Some(value) => std::env::set_var(self.name, value),
                None => std::env::remove_var(self.name),
            }
        }
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("flowlens-nss-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    #[test]
    fn resolve_profile_joins_relative_and_keeps_absolute() {
        let root = Path::new(r"C:\Firefox");
        // profiles.ini uses forward slashes even on Windows.
        assert_eq!(
            resolve_profile(root, "Profiles/abcd.default", true),
            root.join("Profiles").join("abcd.default")
        );
        assert_eq!(
            resolve_profile(root, r"C:\Elsewhere\p2", false),
            PathBuf::from(r"C:\Elsewhere\p2")
        );
    }

    #[test]
    fn nss_db_arg_uses_the_sql_prefix() {
        assert_eq!(
            nss_db_arg(Path::new(r"C:\profiles\p1")),
            r"sql:C:\profiles\p1"
        );
    }

    #[test]
    fn firefox_profiles_parses_relative_and_absolute_sections() {
        let _lock = env_lock();
        let base = temp_dir("profiles");
        let firefox = base.join("Mozilla").join("Firefox");
        std::fs::create_dir_all(&firefox).expect("mkdir");
        std::fs::write(
            firefox.join("profiles.ini"),
            "[Profile0]\nName=default\nIsRelative=1\nPath=Profiles/abcd.default\n\
             \n[Profile1]\nName=portable\nIsRelative=0\nPath=C:\\Elsewhere\\p2\n\
             \n[InstallABC]\nDefault=Profiles/abcd.default\n",
        )
        .expect("write profiles.ini");
        let _appdata = EnvVar::set("APPDATA", &base.to_string_lossy());

        let profiles = firefox_profiles();
        assert_eq!(
            profiles.len(),
            2,
            "both profiles, no Install section: {profiles:?}"
        );
        assert_eq!(profiles[0], firefox.join("Profiles").join("abcd.default"));
        assert_eq!(profiles[1], PathBuf::from(r"C:\Elsewhere\p2"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn firefox_profiles_is_empty_without_a_profiles_ini() {
        let _lock = env_lock();
        let base = temp_dir("noini");
        let _appdata = EnvVar::set("APPDATA", &base.to_string_lossy());
        assert!(firefox_profiles().is_empty(), "no ini means no profiles");
        assert!(firefox_root().is_none());
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn find_certutil_prefers_path() {
        let _lock = env_lock();
        let base = temp_dir("certutil");
        let fake = base.join("certutil.exe");
        std::fs::write(&fake, b"MZ").expect("fake certutil");
        let _path = EnvVar::set("PATH", &base.to_string_lossy());
        let _pf = EnvVar::set("ProgramFiles", r"C:\definitely\missing");
        let _pf86 = EnvVar::set("ProgramFiles(x86)", r"C:\definitely\missing");

        assert_eq!(find_certutil().as_deref(), Some(fake.as_path()));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn with_nss_reports_missing_prerequisites_as_typed_errors() {
        let _lock = env_lock();
        let missing = r"C:\definitely\missing";
        let _path = EnvVar::set("PATH", missing);
        let _pf = EnvVar::set("ProgramFiles", missing);
        let _pf86 = EnvVar::set("ProgramFiles(x86)", missing);
        let empty = temp_dir("noprofile");
        let _appdata = EnvVar::set("APPDATA", &empty.to_string_lossy());

        // No certutil at all.
        let err = with_nss(|_, _| Ok(())).expect_err("certutil is missing");
        assert!(
            err.to_string().contains("certutil.exe not found"),
            "typed error, got: {err}"
        );

        // certutil present but no Firefox profile: the second prerequisite
        // must fail with its own message, not a silent skip.
        let bin = temp_dir("bin");
        std::fs::write(bin.join("certutil.exe"), b"MZ").expect("fake certutil");
        let _path = EnvVar::set("PATH", &bin.to_string_lossy());
        let err = with_nss(|_, _| Ok(())).expect_err("profile is missing");
        assert!(
            err.to_string().contains("no Firefox profile"),
            "typed error, got: {err}"
        );

        let _ = std::fs::remove_dir_all(&empty);
        let _ = std::fs::remove_dir_all(&bin);
    }
}
