//! Security descriptor for the control-plane named pipe (Windows).
//!
//! A service running as LocalSystem creates named pipes whose default DACL
//! only grants SYSTEM and Administrators — an unelevated UI/CLI gets
//! `ERROR_ACCESS_DENIED (os error 5)`. We pass an explicit DACL to
//! `CreateNamedPipeW` (via tokio's `create_with_security_attributes_raw`)
//! instead:
//!
//! | Trustee | Access |
//! |---|---|
//! | `S-1-5-18` (SYSTEM) | full control — the service owner |
//! | `S-1-5-32-544` (Administrators) | full control |
//! | installer SID (`%ProgramData%\FlowLens\installer.sid`) | generic read + write — the installing account |
//!
//! P5-1 (spec complete-optional-scope): the third ACE names the *installer*
//! instead of the whole `BUILTIN\Users` group, so other local accounts
//! cannot connect to the control pipe. The SID is recorded by the GUI's
//! first run (the installer's own user context — the service runs as
//! SYSTEM and cannot know who installed the product); when the file is
//! missing or unreadable the DACL falls back to `BUILTIN\Users`, i.e. the
//! pre-P5-1 behavior, because a locked-out pipe is worse than a loose one.
//!
//! This keeps the elevation boundary where it belongs: loading the capture
//! driver requires admin, talking to the running service does not.
//!
//! SIDs are addressed by their string form so the code is locale-independent
//! (localized group names would break on non-English Windows).

use std::ffi::c_void;
use std::io;
use std::path::{Path, PathBuf};

/// GENERIC_READ | GENERIC_WRITE (the mask an unelevated client requests).
const CLIENT_ACCESS: u32 = 0x8000_0000 | 0x4000_0000;
/// GENERIC_ALL for the service owners.
const OWNER_ACCESS: u32 = 0x1000_0000;
/// SYSTEM.
const SID_SYSTEM: &str = "S-1-5-18";
/// BUILTIN\Administrators.
const SID_ADMINS: &str = "S-1-5-32-544";
/// BUILTIN\Users — the pre-P5-1 third ACE and the fallback when no
/// installer SID has been recorded.
const SID_USERS: &str = "S-1-5-32-545";

/// 3 ACEs: header (~4B) + SID (max 68B in practice) + access mask each.
/// 256 bytes is comfortably above the worst case for these three SIDs.
const ACL_BUFFER: usize = 256;

/// The ACL header is DWORD-aligned on Windows; a plain `[u8; N]` can sit at
/// any address, so an aligned wrapper is required (an unaligned ACL makes
/// CreateNamedPipeW fail with ERROR_UNKNOWN_REVISION).
#[repr(C, align(4))]
struct AclStorage([u8; ACL_BUFFER]);

/// Self-contained `SECURITY_ATTRIBUTES` for the control-plane pipe.
///
/// Heap-allocated on purpose: the descriptor chains three internal pointers
/// (`attributes -> descriptor -> acl`), so the buffers must live at a stable
/// address — a moved stack struct would leave every pointer dangling and
/// `CreateNamedPipeW` reading dead stack (observed as
/// `ERROR_UNKNOWN_REVISION`). The kernel copies the descriptor into each new
/// pipe instance, so one allocation serves the whole listener lifetime.
pub struct PipeSecurity {
    inner: Box<PipeSecurityInner>,
}

struct PipeSecurityInner {
    attributes: windows_sys::Win32::Security::SECURITY_ATTRIBUTES,
    descriptor: windows_sys::Win32::Security::SECURITY_DESCRIPTOR,
    acl: AclStorage,
    sids: [windows_sys::Win32::Security::PSID; 3],
}

impl PipeSecurity {
    /// Build the DACL described in the module docs (installer SID when
    /// recorded, `BUILTIN\Users` fallback otherwise). Fails loudly: if the
    /// descriptor cannot be built we would silently create a SYSTEM-only
    /// pipe, which is exactly the bug this exists to fix.
    pub fn new() -> io::Result<Self> {
        Self::build(read_installer_sid())
    }

    /// Descriptor construction with an explicit installer SID (`None` =
    /// Users fallback) so tests do not depend on the host's real
    /// `installer.sid` state.
    fn build(installer_sid: Option<String>) -> io::Result<Self> {
        use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
        use windows_sys::Win32::Security::{
            AddAccessAllowedAce, InitializeAcl, InitializeSecurityDescriptor,
            SetSecurityDescriptorDacl, ACL, ACL_REVISION, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR,
        };

        // SECURITY_DESCRIPTOR_REVISION (= 1); the windows-sys constant lives
        // behind a feature we do not need for anything else.
        const SD_REVISION: u32 = 1;

        // Construct on the heap first, then wire the internal pointers: the
        // box never moves afterwards, unlike a stack value being returned.
        let mut inner = Box::new(PipeSecurityInner {
            attributes: SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: std::ptr::null_mut(),
                bInheritHandle: 0,
            },
            descriptor: unsafe { std::mem::zeroed::<SECURITY_DESCRIPTOR>() },
            acl: AclStorage([0; ACL_BUFFER]),
            sids: [std::ptr::null_mut(); 3],
        });

        unsafe {
            let fail = |what: &str| io::Error::other(format!("pipe DACL: {what}"));
            if ConvertStringSidToSidW(to_wide(SID_SYSTEM).as_ptr(), &mut inner.sids[0]) == 0 {
                return Err(fail("convert SYSTEM SID"));
            }
            if ConvertStringSidToSidW(to_wide(SID_ADMINS).as_ptr(), &mut inner.sids[1]) == 0 {
                return Err(fail("convert Administrators SID"));
            }
            // Third ACE: the recorded installer; a garbage file falls back
            // to Users rather than failing pipe creation outright.
            let third = installer_sid.unwrap_or_else(|| SID_USERS.to_string());
            if ConvertStringSidToSidW(to_wide(&third).as_ptr(), &mut inner.sids[2]) == 0
                && ConvertStringSidToSidW(to_wide(SID_USERS).as_ptr(), &mut inner.sids[2]) == 0
            {
                return Err(fail("convert installer SID"));
            }

            let acl = inner.acl.0.as_mut_ptr() as *mut ACL;
            if InitializeAcl(acl, inner.acl.0.len() as u32, ACL_REVISION) == 0 {
                return Err(fail("InitializeAcl"));
            }
            // Order matters only for audits; access is additive (no deny ACEs).
            if AddAccessAllowedAce(acl, ACL_REVISION, OWNER_ACCESS, inner.sids[0]) == 0 {
                return Err(fail("SYSTEM ACE"));
            }
            if AddAccessAllowedAce(acl, ACL_REVISION, OWNER_ACCESS, inner.sids[1]) == 0 {
                return Err(fail("Administrators ACE"));
            }
            if AddAccessAllowedAce(acl, ACL_REVISION, CLIENT_ACCESS, inner.sids[2]) == 0 {
                return Err(fail("Users ACE"));
            }

            let descriptor = (&mut inner.descriptor as *mut SECURITY_DESCRIPTOR).cast();
            if InitializeSecurityDescriptor(descriptor, SD_REVISION) == 0 {
                return Err(fail("InitializeSecurityDescriptor"));
            }
            if SetSecurityDescriptorDacl(descriptor, 1, acl, 0) == 0 {
                return Err(fail("SetSecurityDescriptorDacl"));
            }
            inner.attributes.lpSecurityDescriptor = descriptor;
        }

        Ok(Self { inner })
    }

    /// Raw pointer for `create_with_security_attributes_raw`.
    ///
    /// # Safety
    /// The pointer stays valid as long as `self` is alive and must be passed
    /// to the pipe creation call unchanged.
    pub fn attributes_ptr(&mut self) -> *mut c_void {
        (&mut self.inner.attributes as *mut windows_sys::Win32::Security::SECURITY_ATTRIBUTES)
            .cast()
    }
}

impl Default for PipeSecurity {
    fn default() -> Self {
        Self::new().expect("building the pipe security descriptor cannot fail on Windows")
    }
}

/// Leak-free conversion: a NUL-terminated wide string owned by the caller.
fn to_wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

/// `%ProgramData%\FlowLens\installer.sid` — one line holding the account
/// that installed / first ran FlowLens (P5-1).
pub fn installer_sid_path() -> PathBuf {
    let base = std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".into());
    PathBuf::from(base).join("FlowLens").join("installer.sid")
}

/// Record the current process's user SID as the installer, once.
///
/// The GUI calls this on startup — it runs in the installer's own user
/// context, while the service is SYSTEM and cannot know who installed the
/// product. An existing recording is never overwritten (the first
/// installer wins). `Ok(false)` means "already recorded"; `Err` means the
/// SID could not be resolved or written, which callers treat as "keep the
/// Users fallback", never as fatal.
pub fn record_installer_sid() -> io::Result<bool> {
    record_installer_sid_to(&installer_sid_path())
}

/// [`record_installer_sid`] with an injectable target path (tests write to
/// a temp dir instead of the real ProgramData location).
fn record_installer_sid_to(path: &Path) -> io::Result<bool> {
    if path.exists() {
        return Ok(false);
    }
    let sid = current_user_sid()
        .ok_or_else(|| io::Error::other("pipe DACL: cannot resolve current user SID"))?;
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    std::fs::write(path, format!("{sid}\n"))?;
    Ok(true)
}

/// The recorded installer SID, shape-validated; `None` when the file is
/// missing or does not look like an SID.
fn read_installer_sid() -> Option<String> {
    let raw = std::fs::read_to_string(installer_sid_path()).ok()?;
    let sid = raw.trim().to_string();
    // Every Windows SID string starts with "S-1-"; anything else is a
    // hand-edited/corrupt file and must not reach ConvertStringSidToSidW
    // as-is (build() still falls back, this just avoids the syscall).
    (sid.starts_with("S-1-")).then_some(sid)
}

/// The calling process token's user SID as a `S-…` string.
fn current_user_sid() -> Option<String> {
    use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, HANDLE};
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return None;
        }
        let mut needed: u32 = 0;
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
        if needed == 0 {
            CloseHandle(token);
            return None;
        }
        let mut buf = vec![0u8; needed as usize];
        if GetTokenInformation(
            token,
            TokenUser,
            buf.as_mut_ptr() as *mut _,
            needed,
            &mut needed,
        ) == 0
        {
            CloseHandle(token);
            return None;
        }
        CloseHandle(token);

        let user = &*(buf.as_ptr() as *const TOKEN_USER);
        let mut out: windows_sys::core::PWSTR = std::ptr::null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut out) == 0 || out.is_null() {
            return None;
        }
        let mut len = 0usize;
        while *out.add(len) != 0 {
            len += 1;
        }
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(out, len));
        LocalFree(out as _);
        Some(sid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn descriptor_is_valid_according_to_windows() {
        use windows_sys::Win32::Security::{
            GetSecurityDescriptorControl, IsValidAcl, IsValidSecurityDescriptor,
        };
        let mut ps = PipeSecurity::new().expect("descriptor builds");
        // Round-trip through attributes_ptr exactly like the real call site.
        let sa = ps.attributes_ptr() as *mut windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
        let sd = unsafe { (*sa).lpSecurityDescriptor };
        let valid_sd = unsafe { IsValidSecurityDescriptor(sd) };
        let acl_ptr = ps.inner.acl.0.as_ptr() as *mut windows_sys::Win32::Security::ACL;
        let valid_acl = unsafe { IsValidAcl(acl_ptr) };
        let mut control: u16 = 0;
        let mut revision: u32 = 0;
        let ok = unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut revision) };
        assert_eq!(valid_sd, 1, "Windows rejects the security descriptor");
        assert_eq!(valid_acl, 1, "Windows rejects the DACL");
        assert_eq!(ok, 1);
        assert_eq!(revision, 1);
        // SE_DACL_PRESENT.
        assert_ne!(control & 0x0004, 0);
    }

    /// The DACL's ACE SIDs in order, as `S-…` strings.
    #[cfg(windows)]
    fn dacl_sids(ps: &mut PipeSecurity) -> Vec<String> {
        use windows_sys::core::PWSTR;
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
        use windows_sys::Win32::Security::{
            GetAce, GetSecurityDescriptorDacl, ACCESS_ALLOWED_ACE, ACL, PSID,
        };

        let sa = ps.attributes_ptr() as *mut windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
        unsafe {
            let sd = (*sa).lpSecurityDescriptor;
            let mut present = 0;
            let mut dacl: *mut ACL = std::ptr::null_mut();
            let mut defaulted = 0;
            assert_eq!(
                GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted),
                1,
                "GetSecurityDescriptorDacl"
            );
            assert_eq!(present, 1, "DACL present");
            let mut sids = Vec::new();
            for index in 0.. {
                let mut ace: *mut std::ffi::c_void = std::ptr::null_mut();
                if GetAce(dacl, index, &mut ace) == 0 {
                    break;
                }
                // Every ACE this descriptor writes is ACCESS_ALLOWED, so
                // reading SidStart off that layout is sound here.
                let sid =
                    std::ptr::addr_of!((*(ace as *const ACCESS_ALLOWED_ACE)).SidStart) as PSID;
                let mut out: PWSTR = std::ptr::null_mut();
                if ConvertSidToStringSidW(sid, &mut out) == 0 || out.is_null() {
                    continue;
                }
                let mut len = 0usize;
                while *out.add(len) != 0 {
                    len += 1;
                }
                sids.push(String::from_utf16_lossy(std::slice::from_raw_parts(
                    out, len,
                )));
                LocalFree(out as _);
            }
            sids
        }
    }

    /// P5-1: the third ACE names the installer and the Users group (plus
    /// Everyone) is gone — that exclusion is exactly what denies other
    /// local accounts, which no single-user CI runner could demonstrate
    /// with a second real account.
    #[cfg(windows)]
    #[test]
    fn installer_sid_replaces_the_users_ace() {
        let me = current_user_sid().expect("token user SID");
        let mut ps = PipeSecurity::build(Some(me.clone())).expect("descriptor builds");
        let sids = dacl_sids(&mut ps);
        assert_eq!(sids.len(), 3, "exactly three ACEs, got {sids:?}");
        assert_eq!(sids[0], SID_SYSTEM);
        assert_eq!(sids[1], SID_ADMINS);
        assert_eq!(sids[2], me, "third ACE must be the installer");
        assert!(
            !sids.iter().any(|s| s == SID_USERS),
            "BUILTIN\\Users must not appear: {sids:?}"
        );
        assert!(
            !sids.iter().any(|s| s == "S-1-1-0"),
            "Everyone/World must not appear: {sids:?}"
        );
    }

    /// No recording (fresh machine, file unreadable) keeps the pre-P5-1
    /// Users fallback so the pipe never locks every client out.
    #[cfg(windows)]
    #[test]
    fn missing_installer_sid_falls_back_to_users() {
        let mut ps = PipeSecurity::build(None).expect("descriptor builds");
        let sids = dacl_sids(&mut ps);
        assert_eq!(sids.len(), 3);
        assert_eq!(sids[2], SID_USERS, "fallback third ACE");
    }

    /// First run records the calling user; later runs never overwrite —
    /// the first installer wins even if another account opens the GUI.
    #[cfg(windows)]
    #[test]
    fn record_writes_current_user_once() {
        let dir = std::env::temp_dir().join(format!("flowlens-sid-test-{}", std::process::id()));
        let path = dir.join("installer.sid");
        let _ = std::fs::remove_file(&path);

        assert!(
            record_installer_sid_to(&path).expect("first record writes"),
            "first call must write"
        );
        let recorded = std::fs::read_to_string(&path).expect("file readable");
        assert_eq!(recorded.trim(), current_user_sid().expect("token user SID"));

        // Plant a different SID; a second record must leave it alone.
        std::fs::write(&path, "S-1-5-999\n").unwrap();
        assert!(
            !record_installer_sid_to(&path).expect("second record"),
            "second call must not overwrite"
        );
        let after = std::fs::read_to_string(&path).expect("file readable");
        assert_eq!(after.trim(), "S-1-5-999");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[tokio::test]
    async fn pipe_with_explicit_dacl_accepts_a_client() {
        use crate::client::Client;
        use crate::server::{serve_connection, EchoHandler};
        use tokio::net::windows::named_pipe::{ClientOptions, ServerOptions};

        // A pipe name unique to this test run.
        let pipe_name = format!(r"\\.\pipe\flowlens-acl-test-{}", std::process::id());

        // Installer path: the third ACE is THIS test's user (the role the
        // GUI records), independent of any real installer.sid on the host —
        // the client below is the same user, i.e. "the installer connects".
        let installer = current_user_sid().expect("token user SID");
        let mut security = PipeSecurity::build(Some(installer)).expect("descriptor builds");
        let server = unsafe {
            ServerOptions::new()
                .first_pipe_instance(true)
                .create_with_security_attributes_raw(&pipe_name, security.attributes_ptr())
        }
        .expect("pipe instance with explicit DACL created");

        let handler = EchoHandler;
        let srv = tokio::spawn(async move {
            // Same order as `serve_named_pipe`: wait for the client to attach
            // on this instance before serving it.
            let server = server;
            server.connect().await.expect("client attaches to the pipe");
            serve_connection(server, &handler, None).await
        });

        // Everything must finish quickly; a hang is a failure, not a timeout.
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            // An ordinary (unelevated) client must be able to connect and
            // round-trip through the ACL-protected pipe.
            let stream = ClientOptions::new()
                .open(&pipe_name)
                .expect("client connects");
            let mut client = Client::new(stream);
            let value = client.call("ping", None).await.expect("round-trip");
            assert_eq!(value["pong"], serde_json::json!(true));

            drop(client);
            srv.await.unwrap().unwrap();
        })
        .await
        .expect("named pipe round-trip timed out");
    }
}
