//! Real device binding for the WFP engine (M8 W1): open the driver,
//! map its dual-ring section, and wait for cursor notifications.
//!
//! The behavior follows the interop contract (RE §4/§5, plan §1.4 —
//! behavior only, no shared code):
//!
//! * one handle, `FILE_FLAG_OVERLAPPED` (the READ must be pendable);
//! * `IOCTL_GET_SECTION` maps the section into *this* process and returns
//!   its address + size ([`SectionInfo`]);
//! * one completed `ReadFile` (8 bytes out) = one new event was
//!   serialized into the ring; the buffer carries the new write cursor;
//! * WRITE is a doorbell: the command bytes already live in the command
//!   ring, the write only carries their total length (first `u32`).
//!
//! Without a loaded driver every entry point fails loudly
//! ([`EngineError::DeviceNotFound`]) — CI exercises exactly that path.

use std::ffi::c_void;
use std::time::Duration;

use flowlens_abi::{SectionInfo, DEVICE_WIN32_PATH, IOCTL_GET_SECTION};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
    WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING,
};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
use windows_sys::Win32::System::IO::{
    CancelIoEx, DeviceIoControl, GetOverlappedResult, OVERLAPPED,
};

use crate::engine::EngineError;

/// `ERROR_IO_PENDING`: the overlapped operation was queued (winerror.h).
const ERROR_IO_PENDING: u32 = 997;

/// Size of a cursor notification: one `u64` write cursor (RE §4.2).
const CURSOR_BYTES: u32 = 8;

/// An open handle to the FlowLens WFP device.
pub struct WfpDevice {
    handle: HANDLE,
}

// SAFETY: the handle is a process-wide kernel object; `WfpEngine` only
// ever touches it through `&mut self`, so there is no concurrent use.
unsafe impl Send for WfpDevice {}

impl WfpDevice {
    /// Open `\\.\flowlens-wfp`. A machine without the loaded driver gets
    /// [`EngineError::DeviceNotFound`] (the CI path); a refusal to open
    /// an existing device maps to [`EngineError::NeedsElevation`].
    pub fn open() -> Result<Self, EngineError> {
        let name: Vec<u16> = DEVICE_WIN32_PATH
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            let err = unsafe { GetLastError() };
            return Err(match err {
                2 => EngineError::DeviceNotFound(format!(
                    "flowlens-wfp device is not present (win32 {err}); load the M8 W1 driver"
                )),
                5 => EngineError::NeedsElevation(format!(
                    "opening the flowlens-wfp device (win32 {err})"
                )),
                other => EngineError::Driver(format!(
                    "CreateFileW on the flowlens-wfp device failed with Windows error {other}"
                )),
            });
        }
        Ok(Self { handle })
    }

    /// Ask the driver to map the dual-ring section into this process
    /// (`IOCTL_GET_SECTION`, RE §5.1).
    pub fn map_section(&self) -> Result<SectionInfo, EngineError> {
        let mut info = SectionInfo {
            section_va: 0,
            section_size: 0,
        };
        let mut returned: u32 = 0;
        let bytes = std::mem::size_of::<SectionInfo>() as u32;
        let ok = self.overlapped_io(Duration::from_secs(5), |overlapped| {
            let done = unsafe {
                DeviceIoControl(
                    self.handle,
                    IOCTL_GET_SECTION,
                    std::ptr::null(),
                    0,
                    &mut info as *mut SectionInfo as *mut c_void,
                    bytes,
                    &mut returned,
                    overlapped,
                ) != 0
            };
            let err = if done { 0 } else { unsafe { GetLastError() } };
            (done, err)
        })?;
        let Some(_) = ok else {
            return Err(EngineError::Driver(
                "IOCTL_GET_SECTION timed out waiting for the driver".into(),
            ));
        };
        if returned < bytes || info.section_size == 0 {
            return Err(EngineError::Driver(format!(
                "IOCTL_GET_SECTION returned {returned} of {bytes} bytes"
            )));
        }
        Ok(info)
    }

    /// Doorbell: tell the driver that `total_len` bytes of commands were
    /// appended to the command ring (the bytes themselves are already in
    /// the ring, RE §4.3: the write's first `u32` is the total length).
    pub fn notify_commands(&self, total_len: u32) -> Result<(), EngineError> {
        let mut buf = [0u8; 8]; // contract requires a write of >=8 bytes
        buf[0..4].copy_from_slice(&total_len.to_le_bytes());
        let written = self.overlapped_io(Duration::from_secs(5), |overlapped| unsafe {
            let done = WriteFile(
                self.handle,
                buf.as_ptr().cast(),
                buf.len() as u32,
                std::ptr::null_mut(),
                overlapped,
            ) != 0;
            let err = if done { 0 } else { GetLastError() };
            (done, err)
        })?;
        match written {
            Some(n) if n >= 4 => Ok(()),
            Some(n) => Err(EngineError::Driver(format!(
                "command doorbell wrote only {n} bytes"
            ))),
            None => Err(EngineError::Driver(
                "command doorbell timed out waiting for the driver".into(),
            )),
        }
    }

    /// Block until the next event cursor notification, up to `timeout`.
    /// `Ok(None)` on timeout; `Ok(Some(new_cursor))` when one completed
    /// read advanced the event ring's write cursor (RE §4.2).
    pub fn read_cursor(&self, timeout: Duration) -> Result<Option<u64>, EngineError> {
        let mut buf = [0u8; CURSOR_BYTES as usize];
        let got = self.overlapped_io(timeout, |overlapped| unsafe {
            let done = ReadFile(
                self.handle,
                buf.as_mut_ptr().cast(),
                CURSOR_BYTES,
                std::ptr::null_mut(),
                overlapped,
            ) != 0;
            let err = if done { 0 } else { GetLastError() };
            (done, err)
        })?;
        match got {
            Some(n) if n as usize == buf.len() => Ok(Some(u64::from_le_bytes(buf))),
            Some(n) => Err(EngineError::Driver(format!(
                "cursor notification carried {n} of {} bytes",
                buf.len()
            ))),
            None => Ok(None),
        }
    }

    /// Issue one overlapped operation and wait for it: `Ok(Some(bytes))`
    /// on completion, `Ok(None)` on timeout (the operation is cancelled
    /// and reaped first, so the buffer and `OVERLAPPED` may die safely).
    ///
    /// `op` returns "completed synchronously" plus the `GetLastError`
    /// code when it did not (`ERROR_IO_PENDING` means: keep waiting).
    fn overlapped_io(
        &self,
        timeout: Duration,
        op: impl FnOnce(*mut OVERLAPPED) -> (bool, u32),
    ) -> Result<Option<u32>, EngineError> {
        let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if event.is_null() {
            return Err(EngineError::Driver(format!(
                "CreateEventW failed with Windows error {}",
                unsafe { GetLastError() }
            )));
        }
        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
        overlapped.hEvent = event;

        let (done, err) = op(&mut overlapped);
        if done {
            let mut transferred: u32 = 0;
            let ok =
                unsafe { GetOverlappedResult(self.handle, &overlapped, &mut transferred, 0) != 0 };
            unsafe { CloseHandle(event) };
            if !ok {
                return Err(EngineError::Driver(format!(
                    "GetOverlappedResult failed with Windows error {}",
                    unsafe { GetLastError() }
                )));
            }
            return Ok(Some(transferred));
        }
        if err != ERROR_IO_PENDING {
            unsafe { CloseHandle(event) };
            return Err(EngineError::Driver(format!(
                "device IO failed with Windows error {err}"
            )));
        }

        let ms = timeout.as_millis().min(u32::MAX as u128) as u32;
        let wait = unsafe { WaitForSingleObject(event, ms) };
        if wait == WAIT_OBJECT_0 {
            let mut transferred: u32 = 0;
            let ok =
                unsafe { GetOverlappedResult(self.handle, &overlapped, &mut transferred, 0) != 0 };
            unsafe { CloseHandle(event) };
            if !ok {
                return Err(EngineError::Driver(format!(
                    "GetOverlappedResult failed with Windows error {}",
                    unsafe { GetLastError() }
                )));
            }
            return Ok(Some(transferred));
        }

        // Timeout (or a failed wait): cancel the pended IRP and reap it
        // so this frame's buffer can go out of scope safely.
        unsafe {
            CancelIoEx(self.handle, &overlapped);
            let mut transferred: u32 = 0;
            let _ = GetOverlappedResult(self.handle, &overlapped, &mut transferred, 1);
            CloseHandle(event);
        }
        if wait == WAIT_TIMEOUT {
            Ok(None)
        } else {
            Err(EngineError::Driver(format!(
                "waiting for the device failed with wait status {wait}"
            )))
        }
    }
}

impl Drop for WfpDevice {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.handle);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// On a machine without the loaded driver the open fails honestly —
    /// that is the CI path. If a driver *is* loaded (a dev box after the
    /// G0 load script), opening succeeds and nothing is asserted about
    /// the machine state beyond that.
    #[test]
    fn open_reports_the_missing_device_or_succeeds() {
        match WfpDevice::open() {
            Err(EngineError::DeviceNotFound(msg)) => {
                assert!(msg.contains("flowlens-wfp"), "identifies the device: {msg}");
            }
            Err(other) => panic!("expected DeviceNotFound, got {other:?}"),
            Ok(_device) => {
                // The M8 W1 driver is loaded: the handle opened and will
                // close on drop. Nothing more to assert without poking a
                // live kernel object in a unit test.
            }
        }
    }
}
