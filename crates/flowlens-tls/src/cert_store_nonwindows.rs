//! Non-Windows trust-store install/uninstall/status for the local CA.
//!
//! Same public surface as [`crate::cert_store`] so shared call sites
//! compile unchanged:
//!
//! * **Linux** — writes the PEM into the distribution trust directory
//!   (`/usr/local/share/ca-certificates` + `update-ca-certificates`, or
//!   `/etc/pki/ca-trust/source/anchors` + `update-ca-trust`) and falls
//!   back to the per-user directory with an actionable hint when the
//!   system location is not writable.
//! * **macOS** — `security add-trusted-cert` into the System keychain
//!   (machine) or the login keychain (user), same fallback shape.
//! * **other unix** — honest "not supported" answers (the original stub).
//!
//! The decision tables and PEM comparison are platform-independent pure
//! functions with unit tests; the shell-outs go through an injectable
//! [`CmdRunner`] so argument construction is testable without running
//! `security`/`update-ca-certificates` for real.

use crate::error::TlsError;
use base64::Engine as _;
use std::io;
use std::path::{Path, PathBuf};
use std::process::Output;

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

/// Runs one external command; tests substitute a fake to assert the
/// exact argument sequences without touching the real trust tooling.
pub type CmdRunner = fn(&str, &[&str]) -> io::Result<Output>;

/// The production runner: capture stdout/stderr, keep the exit status.
pub fn real_runner(program: &str, args: &[&str]) -> io::Result<Output> {
    std::process::Command::new(program).args(args).output()
}

// ---------------- shared PEM helpers (pure, unit-tested) ----------------

/// Encode a DER certificate as a standard PEM block (64-column body).
pub(crate) fn der_to_pem(der: &[u8]) -> String {
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let mut body = String::with_capacity(b64.len() + b64.len() / 64 + 16);
    for (i, ch) in b64.chars().enumerate() {
        if i > 0 && i % 64 == 0 {
            body.push('\n');
        }
        body.push(ch);
    }
    format!("-----BEGIN CERTIFICATE-----\n{body}\n-----END CERTIFICATE-----\n")
}

/// Strip all whitespace and uppercase a base64 run for comparison.
fn normalize_b64(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_whitespace())
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// Extract every PEM certificate body (whitespace-normalized, uppercase)
/// from a trust-store dump or concatenated PEM file.
pub(crate) fn extract_pem_bodies(text: &str) -> Vec<String> {
    let mut bodies = Vec::new();
    let mut rest = text;
    while let Some(begin) = rest.find("-----BEGIN CERTIFICATE-----") {
        let after = begin + "-----BEGIN CERTIFICATE-----".len();
        let Some(end_rel) = rest[after..].find("-----END CERTIFICATE-----") else {
            break;
        };
        let body = normalize_b64(&rest[after..after + end_rel]);
        if !body.is_empty() {
            bodies.push(body);
        }
        rest = &rest[after + end_rel + "-----END CERTIFICATE-----".len()..];
    }
    bodies
}

/// Does a trust-store text dump contain this exact certificate?
pub(crate) fn dump_contains(dump: &str, der: &[u8]) -> bool {
    let target = normalize_b64(&base64::engine::general_purpose::STANDARD.encode(der));
    extract_pem_bodies(dump).contains(&target)
}

/// Resolve the three-state status from raw store dumps (machine first —
/// it outranks a user install, mirroring the Windows implementation).
pub(crate) fn status_from_dumps(machine: &[String], user: &[String], der: &[u8]) -> CaStatus {
    if machine.iter().any(|d| dump_contains(d, der)) {
        return CaStatus::InstalledMachine;
    }
    if user.iter().any(|d| dump_contains(d, der)) {
        return CaStatus::InstalledUser;
    }
    CaStatus::NotInstalled
}

fn store_err(msg: impl Into<String>) -> TlsError {
    TlsError::Store(msg.into())
}

// ---------------- Linux ----------------

#[cfg(target_os = "linux")]
mod platform {
    use super::*;

    /// One candidate trust location: where the file goes and which
    /// refresh command makes the store pick it up.
    pub(crate) struct TrustTarget {
        pub dir: PathBuf,
        pub refresh: Vec<String>,
        pub scope: CaStatus,
        /// Operator-facing guidance; asserted by the target-table unit
        /// tests (the non-test build never prints it).
        #[allow(dead_code)]
        pub hint: &'static str,
    }

    /// Candidate locations for `scope`, most specific first. `home` is
    /// injected so the decision table is unit-testable.
    pub(crate) fn targets(home: &Path, scope: StoreScope) -> Vec<TrustTarget> {
        match scope {
            StoreScope::LocalMachine => vec![
                TrustTarget {
                    dir: PathBuf::from("/usr/local/share/ca-certificates"),
                    refresh: vec!["update-ca-certificates".into()],
                    scope: CaStatus::InstalledMachine,
                    hint: "re-run with sudo, or install as your user",
                },
                TrustTarget {
                    dir: PathBuf::from("/etc/pki/ca-trust/source/anchors"),
                    refresh: vec!["update-ca-trust".into()],
                    scope: CaStatus::InstalledMachine,
                    hint: "re-run with sudo, or install as your user",
                },
            ],
            StoreScope::CurrentUser => vec![TrustTarget {
                dir: home.join(".local/share/ca-certificates"),
                refresh: vec!["update-ca-certificates".into(), "--user".into()],
                scope: CaStatus::InstalledUser,
                hint: "the per-user CA directory could not be refreshed",
            }],
        }
    }

    const FILE_NAME: &str = "flowlens-ca.crt";

    /// Run a target's refresh command (`refresh[0]` is the program,
    /// the rest are its arguments).
    fn run_refresh(runner: CmdRunner, target: &TrustTarget) -> io::Result<Output> {
        let (prog, rest) = target.refresh.split_first().expect("refresh non-empty");
        let args: Vec<&str> = rest.iter().map(String::as_str).collect();
        runner(prog, &args)
    }

    /// Write the PEM into the first candidate whose directory exists (or
    /// whose parent we can create) and run its refresh command. Every
    /// failure carries an actionable hint instead of a bare IO error.
    pub(crate) fn install(
        cert_der: &[u8],
        scope: StoreScope,
        runner: CmdRunner,
        home: &Path,
    ) -> Result<CaStatus, TlsError> {
        let pem = der_to_pem(cert_der);
        let mut failures: Vec<String> = Vec::new();
        for target in targets(home, scope) {
            if let Err(e) = std::fs::create_dir_all(&target.dir) {
                failures.push(format!("{}: {e}", target.dir.display()));
                continue;
            }
            let file = target.dir.join(FILE_NAME);
            if let Err(e) = std::fs::write(&file, &pem) {
                failures.push(format!("{}: {e}", file.display()));
                continue;
            }
            match run_refresh(runner, &target) {
                Ok(out) if out.status.success() => return Ok(target.scope),
                Ok(out) => {
                    let _ = std::fs::remove_file(&file);
                    failures.push(format!(
                        "{} failed ({}): {}",
                        target.refresh.join(" "),
                        out.status,
                        String::from_utf8_lossy(&out.stderr).trim()
                    ));
                }
                Err(e) => {
                    let _ = std::fs::remove_file(&file);
                    failures.push(format!("{}: {e}", target.refresh.join(" ")));
                }
            }
        }
        Err(store_err(format!(
            "CA install failed on Linux ({}). Hint: {}",
            failures.join("; "),
            scope_hint(scope)
        )))
    }

    /// Remove the PEM from every candidate location; `true` when a file
    /// was actually deleted.
    pub(crate) fn uninstall(
        cert_der: &[u8],
        scope: StoreScope,
        runner: CmdRunner,
        home: &Path,
    ) -> Result<bool, TlsError> {
        let pem = der_to_pem(cert_der);
        let mut removed = false;
        for target in targets(home, scope) {
            let file = target.dir.join(FILE_NAME);
            let matches = std::fs::read_to_string(&file)
                .map(|s| s.contains(&pem) || dump_contains(&s, cert_der))
                .unwrap_or(false);
            if !matches {
                continue;
            }
            std::fs::remove_file(&file)
                .map_err(|e| store_err(format!("{}: {e}", file.display())))?;
            removed = true;
            let _ = run_refresh(runner, &target); // best-effort refresh
        }
        Ok(removed)
    }

    /// Status from the candidate locations' file contents. The runner is
    /// accepted (and ignored) so every platform's `check` shares the
    /// three-argument shape `check_ca_status` dispatches to.
    pub(crate) fn check(cert_der: &[u8], _runner: CmdRunner, home: &Path) -> CaStatus {
        let read = |dir: &Path| -> Vec<String> {
            let file = dir.join(FILE_NAME);
            std::fs::read_to_string(file).into_iter().collect()
        };
        let machine_dirs = [
            PathBuf::from("/usr/local/share/ca-certificates"),
            PathBuf::from("/etc/pki/ca-trust/source/anchors"),
        ];
        let machine: Vec<String> = machine_dirs.iter().flat_map(|d| read(d)).collect();
        let user = read(&home.join(".local/share/ca-certificates"));
        status_from_dumps(&machine, &user, cert_der)
    }

    fn scope_hint(scope: StoreScope) -> &'static str {
        match scope {
            StoreScope::LocalMachine => "sudo flowlens-cli ca-install --scope machine",
            StoreScope::CurrentUser => "check that $HOME is writable",
        }
    }
}

// ---------------- macOS ----------------

#[cfg(target_os = "macos")]
mod platform {
    use super::*;

    const SYSTEM_KEYCHAIN: &str = "/Library/Keychains/System.keychain";

    fn login_keychain(home: &Path) -> PathBuf {
        home.join("Library/Keychains/login.keychain-db")
    }

    /// Argument vector for `security add-trusted-cert` (pure, tested).
    pub(crate) fn add_args(scope: StoreScope, pem_path: &Path, home: &Path) -> Vec<String> {
        match scope {
            StoreScope::LocalMachine => vec![
                "add-trusted-cert".into(),
                "-d".into(),
                "-r".into(),
                "trustRoot".into(),
                "-k".into(),
                SYSTEM_KEYCHAIN.into(),
                pem_path.display().to_string(),
            ],
            StoreScope::CurrentUser => vec![
                "add-trusted-cert".into(),
                "-r".into(),
                "trustRoot".into(),
                "-k".into(),
                login_keychain(home).display().to_string(),
                pem_path.display().to_string(),
            ],
        }
    }

    fn write_tmp_pem(cert_der: &[u8]) -> Result<PathBuf, TlsError> {
        let path = std::env::temp_dir().join(format!("flowlens-ca-{}.pem", std::process::id()));
        std::fs::write(&path, der_to_pem(cert_der))
            .map_err(|e| store_err(format!("write {}: {e}", path.display())))?;
        Ok(path)
    }

    pub(crate) fn install(
        cert_der: &[u8],
        scope: StoreScope,
        runner: CmdRunner,
        home: &Path,
    ) -> Result<CaStatus, TlsError> {
        let pem_path = write_tmp_pem(cert_der)?;
        let args = add_args(scope, &pem_path, home);
        let strs: Vec<&str> = args.iter().map(String::as_str).collect();
        let result = runner("security", &strs);
        let _ = std::fs::remove_file(&pem_path);
        match result {
            Ok(out) if out.status.success() => Ok(match scope {
                StoreScope::LocalMachine => CaStatus::InstalledMachine,
                StoreScope::CurrentUser => CaStatus::InstalledUser,
            }),
            Ok(out) => {
                // Machine install denied (no admin) — fall back to the
                // user keychain so the CA still becomes trusted, then
                // report the user scope honestly.
                if scope == StoreScope::LocalMachine {
                    let fallback = add_args(StoreScope::CurrentUser, &pem_path, home);
                    let fb: Vec<&str> = fallback.iter().map(String::as_str).collect();
                    let _ = std::fs::write(&pem_path, der_to_pem(cert_der));
                    let fb_result = runner("security", &fb);
                    let _ = std::fs::remove_file(&pem_path);
                    if let Ok(out2) = fb_result {
                        if out2.status.success() {
                            return Ok(CaStatus::InstalledUser);
                        }
                    }
                }
                Err(store_err(format!(
                    "security add-trusted-cert failed ({}): {}. Hint: grant \
                     Keychain access or re-run with administrator rights",
                    out.status,
                    String::from_utf8_lossy(&out.stderr).trim()
                )))
            }
            Err(e) => Err(store_err(format!("spawn security: {e}"))),
        }
    }

    /// Dump every keychain we might have written to, then delete the
    /// matching certificate by its SHA-1 label (`security find-certificate
    /// -a -Z -p` prints the hash right before each PEM block).
    pub(crate) fn uninstall(
        cert_der: &[u8],
        _scope: StoreScope,
        runner: CmdRunner,
        home: &Path,
    ) -> Result<bool, TlsError> {
        let mut removed = false;
        for keychain in [
            SYSTEM_KEYCHAIN.to_string(),
            login_keychain(home).display().to_string(),
        ] {
            let find = ["find-certificate", "-a", "-Z", "-p", &keychain];
            let Ok(out) = runner("security", &find) else {
                continue;
            };
            if !out.status.success() {
                continue;
            }
            let text = String::from_utf8_lossy(&out.stdout);
            let Some(hash) = find_sha1_for(&text, cert_der) else {
                continue;
            };
            let del = ["delete-certificate", "-Z", &hash, &keychain];
            if let Ok(out2) = runner("security", &del) {
                removed |= out2.status.success();
            }
        }
        Ok(removed)
    }

    pub(crate) fn check(cert_der: &[u8], runner: CmdRunner, home: &Path) -> CaStatus {
        let mut machine = Vec::new();
        let mut user = Vec::new();
        for (keychain, bucket) in [
            (SYSTEM_KEYCHAIN.to_string(), &mut machine),
            (login_keychain(home).display().to_string(), &mut user),
        ] {
            let args = ["find-certificate", "-a", "-p", &keychain];
            if let Ok(out) = runner("security", &args) {
                if out.status.success() {
                    bucket.push(String::from_utf8_lossy(&out.stdout).into_owned());
                }
            }
        }
        status_from_dumps(&machine, &user, cert_der)
    }

    /// Locate the `SHA-1 hash:` line preceding the PEM block that equals
    /// `cert_der` in a `find-certificate -a -Z -p` dump.
    pub(crate) fn find_sha1_for(dump: &str, cert_der: &[u8]) -> Option<String> {
        let target = normalize_b64(&base64::engine::general_purpose::STANDARD.encode(cert_der));
        let mut nearest: Option<String> = None;
        let mut rest = dump;
        while let Some(begin) = rest.find("-----BEGIN CERTIFICATE-----") {
            let head = &rest[..begin];
            nearest = head
                .lines()
                .rev()
                .find_map(|l| l.trim().strip_prefix("SHA-1 hash:"))
                .map(|s| s.trim().to_string())
                .or(nearest);
            let after = begin + "-----BEGIN CERTIFICATE-----".len();
            let Some(end_rel) = rest[after..].find("-----END CERTIFICATE-----") else {
                break;
            };
            let body = normalize_b64(&rest[after..after + end_rel]);
            if body == target {
                return nearest;
            }
            rest = &rest[after + end_rel + "-----END CERTIFICATE-----".len()..];
        }
        None
    }
}

// ---------------- other unix (honest stub) ----------------

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod platform {
    use super::*;

    pub(crate) fn install(
        _cert_der: &[u8],
        _scope: StoreScope,
        _runner: CmdRunner,
        _home: &Path,
    ) -> Result<CaStatus, TlsError> {
        Err(store_err(
            "CA trust-store install is not supported on this platform",
        ))
    }

    pub(crate) fn uninstall(
        _cert_der: &[u8],
        _scope: StoreScope,
        _runner: CmdRunner,
        _home: &Path,
    ) -> Result<bool, TlsError> {
        Err(store_err(
            "CA trust-store uninstall is not supported on this platform",
        ))
    }

    pub(crate) fn check(_cert_der: &[u8], _runner: CmdRunner, _home: &Path) -> CaStatus {
        CaStatus::NotInstalled
    }
}

// ---------------- public API (identical to the Windows module) ----------------

fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
}

/// Report where (if anywhere) `cert_der` is trusted on this platform.
pub fn check_ca_status(cert_der: &[u8]) -> CaStatus {
    platform::check(cert_der, real_runner, &home_dir())
}

/// Add the CA to the trust store of `scope` (see module docs for the
/// per-platform locations and fallbacks).
pub fn install_ca(cert_der: &[u8], scope: StoreScope) -> Result<CaStatus, TlsError> {
    platform::install(cert_der, scope, real_runner, &home_dir())
}

/// Remove the CA from the trust store of `scope`; `true` when something
/// was actually removed.
pub fn uninstall_ca(cert_der: &[u8], scope: StoreScope) -> Result<bool, TlsError> {
    platform::uninstall(cert_der, scope, real_runner, &home_dir())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A tiny self-signed-looking DER blob (contents do not matter for
    /// PEM round-trips).
    fn sample_der(tag: u8) -> Vec<u8> {
        vec![
            0x30, 0x82, 0x01, tag, 0x06, 0x03, 0x55, 0x04, 0x03, tag, 0x00,
        ]
    }

    #[test]
    fn der_to_pem_round_trips_through_extract() {
        let der = sample_der(7);
        let pem = der_to_pem(&der);
        assert!(pem.starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(pem.ends_with("-----END CERTIFICATE-----\n"));
        let bodies = extract_pem_bodies(&pem);
        assert_eq!(bodies.len(), 1);
        let expect = normalize_b64(&base64::engine::general_purpose::STANDARD.encode(&der));
        assert_eq!(bodies[0], expect);
    }

    #[test]
    fn dump_contains_ignores_whitespace_and_finds_among_several() {
        let target = sample_der(9);
        let other = sample_der(10);
        let dump = format!(
            "{}\n{}",
            der_to_pem(&other),
            // Re-wrap the target body with different line breaks.
            der_to_pem(&target).replace('\n', "\r\n")
        );
        assert!(dump_contains(&dump, &target));
        assert!(!dump_contains(&dump, &sample_der(11)));
    }

    #[test]
    fn status_prefers_machine_over_user() {
        let der = sample_der(3);
        let machine = vec![der_to_pem(&der)];
        let user = vec![der_to_pem(&der)];
        assert_eq!(
            status_from_dumps(&machine, &user, &der),
            CaStatus::InstalledMachine
        );
        assert_eq!(status_from_dumps(&[], &user, &der), CaStatus::InstalledUser);
        assert_eq!(status_from_dumps(&[], &[], &der), CaStatus::NotInstalled);
    }

    #[test]
    fn pem_bodies_extract_from_multi_cert_dump() {
        let a = der_to_pem(&sample_der(1));
        let b = der_to_pem(&sample_der(2));
        assert_eq!(extract_pem_bodies(&format!("{a}{b}")).len(), 2);
        // Unterminated tail is ignored, not panicked on.
        assert_eq!(
            extract_pem_bodies("-----BEGIN CERTIFICATE-----\nAAAA").len(),
            0
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_machine_targets_come_before_user_hint() {
        let home = Path::new("/home/alice");
        let machine = platform::targets(home, StoreScope::LocalMachine);
        assert_eq!(machine.len(), 2);
        assert!(machine[0].dir.starts_with("/usr/local/share"));
        assert!(machine[1].dir.starts_with("/etc/pki"));
        for t in &machine {
            assert_eq!(t.scope, CaStatus::InstalledMachine);
            assert!(t.hint.contains("sudo"));
        }
        let user = platform::targets(home, StoreScope::CurrentUser);
        assert_eq!(user.len(), 1);
        assert_eq!(user[0].dir, home.join(".local/share/ca-certificates"));
        assert_eq!(user[0].scope, CaStatus::InstalledUser);
        assert!(user[0].refresh.contains(&"--user".to_string()));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_add_args_shape_per_scope() {
        let home = Path::new("/Users/alice");
        let pem = Path::new("/tmp/ca.pem");
        let machine = platform::add_args(StoreScope::LocalMachine, pem, home);
        assert_eq!(machine[0], "add-trusted-cert");
        assert!(machine.contains(&"-d".to_string()));
        assert!(machine.contains(&"/Library/Keychains/System.keychain".to_string()));
        let user = platform::add_args(StoreScope::CurrentUser, pem, home);
        assert!(!user.contains(&"-d".to_string()));
        assert!(user.iter().any(|a| a.contains("login.keychain-db")));
        assert_eq!(user.last().unwrap(), &pem.display().to_string());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn macos_find_sha1_pairs_hash_with_matching_pem() {
        let target = sample_der(42);
        let other = sample_der(43);
        let dump = format!(
            "  SHA-1 hash: AAAA1111\n{}\n  SHA-1 hash: BBBB2222\n{}",
            der_to_pem(&other),
            der_to_pem(&target)
        );
        assert_eq!(
            platform::find_sha1_for(&dump, &target).as_deref(),
            Some("BBBB2222")
        );
        assert_eq!(platform::find_sha1_for(&dump, &sample_der(44)), None);
    }
}
