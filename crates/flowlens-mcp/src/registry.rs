//! Windows registry settings for the MCP server toggle.
//!
//! HTTPDebuggerPro stores its MCP enable flag under
//! `Software\MadeForNet\HTTPDebuggerPro\Settings` with the value name
//! `McpServerEnabled` (reverse-engineering §11). The bridge reads this
//! key to decide whether to start the named-pipe server.
//!
//! On non-Windows platforms this module is a no-op stub.

/// Registry path holding the MCP enable flag.
pub const SETTINGS_KEY: &str = r"Software\MadeForNet\HTTPDebuggerPro\Settings";
/// Value name of the enable flag (REG_DWORD: 1 = enabled).
pub const MCP_SERVER_ENABLED_VALUE: &str = "McpServerEnabled";

/// Read/write access to the HTTPDebuggerPro MCP registry flag.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum McpSetting {
    /// MCP server is enabled (McpServerEnabled = 1).
    Enabled,
    /// MCP server is disabled (McpServerEnabled = 0).
    Disabled,
    /// The value is missing (treated as disabled).
    Missing,
}

impl McpSetting {
    fn as_dword(&self) -> u32 {
        match self {
            McpSetting::Enabled => 1,
            _ => 0,
        }
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use std::io;
    use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY, HKEY_CURRENT_USER,
        KEY_READ, KEY_WRITE, REG_DWORD,
    };

    fn open_settings_key(access: u32) -> io::Result<HKEY> {
        let subkey: Vec<u16> = SETTINGS_KEY
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut key: HKEY = 0;
        let rc = unsafe { RegOpenKeyExW(HKEY_CURRENT_USER, subkey.as_ptr(), 0, access, &mut key) };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        Ok(key)
    }

    /// Read the current `McpServerEnabled` flag.
    pub fn read() -> io::Result<McpSetting> {
        let key = open_settings_key(KEY_READ)?;
        let value: Vec<u16> = MCP_SERVER_ENABLED_VALUE
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut data: u32 = 0;
        let mut size = std::mem::size_of::<u32>() as u32;
        let mut kind: u32 = 0;
        let rc = unsafe {
            RegQueryValueExW(
                key,
                value.as_ptr(),
                std::ptr::null(),
                &mut kind,
                &mut data as *mut u32 as *mut u8,
                &mut size,
            )
        };
        unsafe { RegCloseKey(key) };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(McpSetting::Missing);
        }
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        Ok(if data == 1 {
            McpSetting::Enabled
        } else {
            McpSetting::Disabled
        })
    }

    /// Write the `McpServerEnabled` flag.
    pub fn write(setting: McpSetting) -> io::Result<()> {
        let key = open_settings_key(KEY_WRITE)?;
        let value: Vec<u16> = MCP_SERVER_ENABLED_VALUE
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let data = setting.as_dword();
        let rc = unsafe {
            RegSetValueExW(
                key,
                value.as_ptr(),
                0,
                REG_DWORD,
                &data as *const u32 as *const u8,
                std::mem::size_of::<u32>() as u32,
            )
        };
        unsafe { RegCloseKey(key) };
        if rc != 0 {
            return Err(io::Error::from_raw_os_error(rc as i32));
        }
        Ok(())
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    use std::io;

    pub fn read() -> io::Result<McpSetting> {
        Ok(McpSetting::Missing)
    }

    pub fn write(_setting: McpSetting) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "registry access is only available on Windows",
        ))
    }
}

/// Read the current `McpServerEnabled` flag.
pub fn read() -> std::io::Result<McpSetting> {
    imp::read()
}

/// Write the `McpServerEnabled` flag.
pub fn write(setting: McpSetting) -> std::io::Result<()> {
    imp::write(setting)
}

/// True if the MCP server should run (Enabled, or Missing defaults to disabled).
pub fn is_enabled() -> bool {
    matches!(read().unwrap_or(McpSetting::Missing), McpSetting::Enabled)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_setting_dword_mapping() {
        assert_eq!(McpSetting::Enabled.as_dword(), 1);
        assert_eq!(McpSetting::Disabled.as_dword(), 0);
        assert_eq!(McpSetting::Missing.as_dword(), 0);
    }

    #[test]
    fn test_constants() {
        assert!(SETTINGS_KEY.contains("MadeForNet"));
        assert_eq!(MCP_SERVER_ENABLED_VALUE, "McpServerEnabled");
    }
}
