//! Windows single-instance mutex via `windows-sys`.

#[cfg(windows)]
use std::io;
#[cfg(windows)]
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
#[cfg(windows)]
use windows_sys::Win32::System::Threading::CreateMutexW;

#[cfg(windows)]
/// Guard that holds the single-instance mutex for the process lifetime.
pub struct SingleInstanceGuard {
    handle: HANDLE,
}

// HANDLE is a raw pointer but safe to send between threads as we only
// close it from the owning thread (via Drop).
#[cfg(windows)]
unsafe impl Send for SingleInstanceGuard {}

#[cfg(windows)]
impl SingleInstanceGuard {
    /// Try to acquire `Local\HttpDebuggerSingleInstance`.
    /// Returns `Ok(None)` if another instance already holds it.
    pub fn acquire() -> io::Result<Option<Self>> {
        let name: Vec<u16> = super::SINGLE_INSTANCE_MUTEX
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            let handle = CreateMutexW(std::ptr::null(), 1, name.as_ptr());
            if handle.is_null() {
                return Err(io::Error::last_os_error());
            }
            if GetLastError() == 183 {
                // ERROR_ALREADY_EXISTS
                CloseHandle(handle);
                return Ok(None);
            }
            Ok(Some(Self { handle }))
        }
    }
}

#[cfg(windows)]
impl Drop for SingleInstanceGuard {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.handle) };
    }
}

#[cfg(not(windows))]
pub struct SingleInstanceGuard;

#[cfg(not(windows))]
impl SingleInstanceGuard {
    pub fn acquire() -> io::Result<Option<Self>> {
        Ok(Some(Self))
    }
}
