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

        /// Unset a variable, restoring its original presence on drop.
        fn remove(name: &'static str) -> Self {
            let original = std::env::var_os(name);
            std::env::remove_var(name);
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

    /// Write a fake `certutil` batch script. Rust runs `.cmd` files through
    /// `cmd.exe`, so exit codes and stderr behave like the real tool —
    /// enough to drive every branch of the NSS operations without Firefox.
    #[cfg(windows)]
    fn fake_certutil(dir: &Path, tag: &str, body: &str) -> PathBuf {
        let path = dir.join(format!("certutil-{tag}.cmd"));
        std::fs::write(&path, format!("@echo off\r\n{body}\r\n")).expect("fake certutil");
        path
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

    #[test]
    fn firefox_profiles_flushes_a_trailing_profile_section() {
        let _lock = env_lock();
        let base = temp_dir("profiles-trailing");
        let firefox = base.join("Mozilla").join("Firefox");
        std::fs::create_dir_all(&firefox).expect("mkdir");
        let _appdata = EnvVar::set("APPDATA", &base.to_string_lossy());

        // The file ends inside a [ProfileN] section: it must still flush.
        std::fs::write(
            firefox.join("profiles.ini"),
            "[Profile0]\nIsRelative=1\nPath=Profiles/last.default",
        )
        .expect("write profiles.ini");
        let profiles = firefox_profiles();
        assert_eq!(profiles.len(), 1, "trailing section flushed: {profiles:?}");
        assert_eq!(profiles[0], firefox.join("Profiles").join("last.default"));

        // A trailing section without `Path=` adds nothing.
        std::fs::write(firefox.join("profiles.ini"), "[Profile0]\nName=broken\n")
            .expect("rewrite profiles.ini");
        assert!(firefox_profiles().is_empty(), "no Path means no profile");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn firefox_profiles_rejects_a_non_utf8_profiles_ini() {
        let _lock = env_lock();
        let base = temp_dir("profiles-binary");
        let firefox = base.join("Mozilla").join("Firefox");
        std::fs::create_dir_all(&firefox).expect("mkdir");
        std::fs::write(firefox.join("profiles.ini"), b"[Profile0]\nPath=\xff\xfe\n")
            .expect("write profiles.ini");
        let _appdata = EnvVar::set("APPDATA", &base.to_string_lossy());

        // read_to_string fails on invalid UTF-8: empty list, no panic.
        assert!(
            firefox_profiles().is_empty(),
            "unreadable profiles.ini means no profiles"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn find_certutil_falls_back_to_the_program_files_directories() {
        let _lock = env_lock();
        let base = temp_dir("program-files");
        let mk = |root: &Path, firefox: &str| {
            let dir = root.join(firefox);
            std::fs::create_dir_all(&dir).expect("mkdir");
            std::fs::write(dir.join("certutil.exe"), b"MZ").expect("fake certutil");
            dir.join("certutil.exe")
        };
        let std_hit = mk(&base.join("standard"), "Mozilla Firefox");
        let dev_hit = mk(&base.join("developer"), "Firefox Developer Edition");
        let empty = base.join("empty");
        std::fs::create_dir_all(&empty).expect("mkdir");

        // PATH is searched first and has no certutil: fall through.
        let _path = EnvVar::set("PATH", &empty.to_string_lossy());

        // Standard install in ProgramFiles.
        {
            let _pf = EnvVar::set("ProgramFiles", &base.join("standard").to_string_lossy());
            let _pf86 = EnvVar::set("ProgramFiles(x86)", &empty.to_string_lossy());
            assert_eq!(find_certutil().as_deref(), Some(std_hit.as_path()));
        }
        // Developer Edition in ProgramFiles(x86) when ProgramFiles has none.
        {
            let _pf = EnvVar::set("ProgramFiles", &empty.to_string_lossy());
            let _pf86 = EnvVar::set(
                "ProgramFiles(x86)",
                &base.join("developer").to_string_lossy(),
            );
            assert_eq!(find_certutil().as_deref(), Some(dev_hit.as_path()));
        }
        // Neither: both loops run to completion and discovery fails loudly.
        {
            let _pf = EnvVar::set("ProgramFiles", &empty.to_string_lossy());
            let _pf86 = EnvVar::set("ProgramFiles(x86)", &empty.to_string_lossy());
            assert!(find_certutil().is_none(), "no certutil anywhere");
        }
        // An absent ProgramFiles variable is skipped, not an error.
        {
            let _pf = EnvVar::remove("ProgramFiles");
            let _pf86 = EnvVar::set(
                "ProgramFiles(x86)",
                &base.join("developer").to_string_lossy(),
            );
            assert_eq!(find_certutil().as_deref(), Some(dev_hit.as_path()));
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    // The fake-certutil helper writes a .cmd batch script (Rust spawns it
    // through cmd.exe), so these three branch-coverage tests are Windows
    // only; unix runners would get EACCES executing the batch file.
    #[test]
    #[cfg(windows)]
    fn nss_status_reports_presence_and_spawn_failure() {
        let base = temp_dir("status");
        let profile = base.join("profile");

        // Spawn failure (missing .exe): typed error, never a silent false.
        let missing = base.join("certutil-missing.exe");
        let err = nss_status(&profile, &missing).expect_err("spawn must fail");
        assert!(err.to_string().contains("certutil -L failed"), "got: {err}");

        // Fake certutil exits 0 -> the CA is listed.
        let present = fake_certutil(&base, "present", "exit /b 0");
        assert!(nss_status(&profile, &present).expect("status"));

        // Exits 1 -> not listed.
        let absent = fake_certutil(&base, "absent", "exit /b 1");
        assert!(!nss_status(&profile, &absent).expect("status"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    #[cfg(windows)]
    fn nss_install_is_idempotent_and_surfaces_rejections() {
        let base = temp_dir("install");
        let profile = base.join("profile");
        let pem = base.join("ca.pem");
        std::fs::write(&pem, b"-----BEGIN CERTIFICATE-----\n").expect("pem");

        // Spawn failure on the status probe propagates as a typed error.
        let missing = base.join("certutil-missing.exe");
        let err = nss_install(&pem, &profile, &missing).expect_err("spawn must fail");
        assert!(err.to_string().contains("certutil -L failed"), "got: {err}");

        // Already present -> Ok without running -A.
        let present = fake_certutil(&base, "present", "exit /b 0");
        nss_install(&pem, &profile, &present).expect("already present");

        // Absent, then -A succeeds -> Ok.
        let add_ok = fake_certutil(&base, "add-ok", "if \"%~1\"==\"-L\" exit /b 1\r\nexit /b 0");
        nss_install(&pem, &profile, &add_ok).expect("imported");

        // Absent, -A rejected -> typed error carrying certutil's stderr.
        let reject = fake_certutil(
            &base,
            "reject",
            "if \"%~1\"==\"-L\" exit /b 1\r\necho certutil: no such certificate 1>&2\r\nexit /b 1",
        );
        let err = nss_install(&pem, &profile, &reject).expect_err("rejected");
        assert!(
            err.to_string().contains("no such certificate"),
            "got: {err}"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    #[cfg(windows)]
    fn nss_uninstall_reports_absent_removed_and_rejected() {
        let base = temp_dir("uninstall");
        let profile = base.join("profile");

        // Spawn failure on the status probe propagates as a typed error.
        let missing = base.join("certutil-missing.exe");
        let err = nss_uninstall(&profile, &missing).expect_err("spawn must fail");
        assert!(err.to_string().contains("certutil -L failed"), "got: {err}");

        // Not there -> Ok(false), no -D run.
        let absent = fake_certutil(&base, "absent", "exit /b 1");
        assert!(!nss_uninstall(&profile, &absent).expect("absent"));

        // There and deleted -> Ok(true).
        let present = fake_certutil(&base, "present", "exit /b 0");
        assert!(nss_uninstall(&profile, &present).expect("removed"));

        // There but -D rejected -> typed error with certutil's stderr.
        let reject = fake_certutil(
            &base,
            "reject",
            "if \"%~1\"==\"-L\" exit /b 0\r\necho certutil: cannot delete 1>&2\r\nexit /b 1",
        );
        let err = nss_uninstall(&profile, &reject).expect_err("rejected");
        assert!(err.to_string().contains("cannot delete"), "got: {err}");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn with_nss_runs_the_closure_when_both_prerequisites_exist() {
        let _lock = env_lock();
        let base = temp_dir("withnss-ok");
        let bin = base.join("bin");
        std::fs::create_dir_all(&bin).expect("mkdir");
        std::fs::write(bin.join("certutil.exe"), b"MZ").expect("fake certutil");
        let appdata = base.join("appdata");
        let firefox = appdata.join("Mozilla").join("Firefox");
        std::fs::create_dir_all(&firefox).expect("mkdir");
        std::fs::write(
            firefox.join("profiles.ini"),
            "[Profile0]\nIsRelative=1\nPath=Profiles/p0.default\n",
        )
        .expect("write profiles.ini");
        let _path = EnvVar::set("PATH", &bin.to_string_lossy());
        let _appdata = EnvVar::set("APPDATA", &appdata.to_string_lossy());

        let got = with_nss(|profile, certutil| {
            assert_eq!(certutil, bin.join("certutil.exe").as_path());
            assert_eq!(
                profile,
                firefox.join("Profiles").join("p0.default").as_path()
            );
            Ok(7)
        })
        .expect("both prerequisites present");
        assert_eq!(got, 7);

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn env_guard_restores_a_previously_unset_variable() {
        let _lock = env_lock();
        let name = "FLOWLENS_NSS_TEST_UNSET";
        std::env::remove_var(name);
        {
            let _guard = EnvVar::set(name, "1");
            assert_eq!(std::env::var(name).expect("set"), "1");
        }
        assert!(
            std::env::var_os(name).is_none(),
            "the guard restores absence, not just the old value"
        );
    }
}
