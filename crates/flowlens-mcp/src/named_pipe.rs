//! Named-pipe transport for the MCP server (Windows).
//!
//! HTTPDebuggerPro uses `\\.\pipe\HttpDebuggerMcp` for MCP communication
//! (reverse-engineering §1.1). This module provides a thin wrapper around
//! the Windows named-pipe API. On non-Windows platforms it is a stub that
//! reports the pipe name but cannot listen.

/// Default pipe name used by the HTTPDebuggerPro contract.
pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\HttpDebuggerMcp";

/// Named-pipe server descriptor.
#[derive(Debug, Clone)]
pub struct NamedPipeServer {
    pipe_name: String,
}

impl NamedPipeServer {
    /// Create a new named-pipe server descriptor with the given pipe name.
    pub fn new(pipe_name: &str) -> Self {
        Self { pipe_name: pipe_name.to_string() }
    }

    /// Create with the default HTTPDebuggerPro pipe name.
    pub fn with_default_name() -> Self {
        Self::new(DEFAULT_PIPE_NAME)
    }

    /// The pipe name this server listens on.
    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }
}

#[cfg(windows)]
pub mod imp {
    //! Windows named-pipe implementation using `windows-sys`.

    use std::io;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Pipes::{ConnectNamedPipe, CreateNamedPipeW};
    use windows_sys::Win32::System::Threading::CreateMutexW;

    /// Create a named pipe instance and wait for a client connection.
    /// Returns the pipe handle on success.
    pub fn create_and_wait(pipe_name: &str) -> io::Result<HANDLE> {
        let wide: Vec<u16> = pipe_name.encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            let handle = CreateNamedPipeW(
                wide.as_ptr(),
                3,       // PIPE_ACCESS_DUPLEX
                0,       // PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT
                1,       // max instances
                65536,   // out buffer
                65536,   // in buffer
                0,       // default timeout
                std::ptr::null(),
            );
            if handle == INVALID_HANDLE_VALUE {
                return Err(io::Error::last_os_error());
            }
            // Wait for client
            if ConnectNamedPipe(handle, std::ptr::null_mut()) == 0 {
                let err = io::Error::last_os_error();
                // ERROR_PIPE_CONNECTED means client already connected
                if err.raw_os_error() != Some(535) {
                    CloseHandle(handle);
                    return Err(err);
                }
            }
            Ok(handle)
        }
    }

    /// Create the single-instance mutex `Local\HttpDebuggerSingleInstance`.
    pub fn create_single_instance_mutex() -> io::Result<HANDLE> {
        let name: Vec<u16> = "Local\\HttpDebuggerSingleInstance".encode_utf16().chain(std::iter::once(0)).collect();
        unsafe {
            let handle = CreateMutexW(std::ptr::null(), 1, name.as_ptr());
            if handle == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(handle)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_pipe_name() {
        let s = NamedPipeServer::with_default_name();
        assert_eq!(s.pipe_name(), DEFAULT_PIPE_NAME);
        assert!(s.pipe_name().starts_with(r"\\.\pipe\"));
    }

    #[test]
    fn test_custom_pipe_name() {
        let s = NamedPipeServer::new(r"\\.\pipe\Test");
        assert_eq!(s.pipe_name(), r"\\.\pipe\Test");
    }
}