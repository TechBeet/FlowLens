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
//! | `S-1-5-32-545` (Users) | generic read + write — the unelevated client |
//!
//! This keeps the elevation boundary where it belongs: loading the capture
//! driver requires admin, talking to the running service does not. The
//! hardened ACL audit (per-user SIDs, restricted tokens) is on the GA
//! security checklist (DEVELOPMENT_PLAN.md §16.3).
//!
//! SIDs are addressed by their string form so the code is locale-independent
//! (localized group names would break on non-English Windows).

use std::ffi::c_void;
use std::io;

/// GENERIC_READ | GENERIC_WRITE (the mask an unelevated client requests).
const CLIENT_ACCESS: u32 = 0x8000_0000 | 0x4000_0000;
/// GENERIC_ALL for the service owners.
const OWNER_ACCESS: u32 = 0x1000_0000;
/// SYSTEM.
const SID_SYSTEM: &str = "S-1-5-18";
/// BUILTIN\Administrators.
const SID_ADMINS: &str = "S-1-5-32-544";
/// BUILTIN\Users — interactive unelevated accounts.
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
    /// Build the DACL described in the module docs. Fails loudly: if the
    /// descriptor cannot be built we would silently create a SYSTEM-only
    /// pipe, which is exactly the bug this exists to fix.
    pub fn new() -> io::Result<Self> {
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
            if ConvertStringSidToSidW(to_wide(SID_USERS).as_ptr(), &mut inner.sids[2]) == 0 {
                return Err(fail("convert Users SID"));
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

    #[cfg(windows)]
    #[tokio::test]
    async fn pipe_with_explicit_dacl_accepts_a_client() {
        use crate::client::Client;
        use crate::server::{serve_connection, EchoHandler};
        use tokio::net::windows::named_pipe::{ClientOptions, ServerOptions};

        // A pipe name unique to this test run.
        let pipe_name = format!(r"\\.\pipe\flowlens-acl-test-{}", std::process::id());

        let mut security = PipeSecurity::new().expect("descriptor builds");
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
