//! UI ↔ Engine IPC architecture (§3 of the reverse-engineering doc).
//!
//! The UI process never touches the driver, certificate store, or service
//! control manager directly (§4.1). It communicates with a separate
//! `HttpEngine` process over five global named pipes (§3.1):
//!
//! | Name | Purpose |
//! |------|---------|
//! | `Global\HttpDebuggerUiStarted` | single-instance mutex |
//! | `\\.\pipe\HttpDebuggerIpcSettings` | settings sync |
//! | `\\.\pipe\HttpDebuggerIpcEngineCommand` | Engine commands (start/stop/clear) |
//! | `\\.\pipe\HttpDebuggerIpcHttpNotification` | new-transaction / status notifications |
//! | `\\.\pipe\HttpDebuggerIpcConnectionInfo` | connection info |
//! | `\\.\pipe\HttpDebuggerIpcHttpTransaction` | bulk transaction body transfer |
//!
//! Large payloads (body > threshold) go through shared memory
//! (`CreateFileMapping` + `MapViewOfFile`, §3.3); small ones go through
//! the pipes.

/// Single-instance mutex name (§3.1, `0x4167f0`).
pub const UI_STARTED_MUTEX: &str = r"Global\HttpDebuggerUiStarted";
/// Settings-sync pipe (§3.1, `0x416812`).
pub const IPC_SETTINGS: &str = r"\\.\pipe\HttpDebuggerIpcSettings";
/// Engine-command pipe: start/stop/clear (§3.1, `0x41685d`).
pub const IPC_ENGINE_COMMAND: &str = r"\\.\pipe\HttpDebuggerIpcEngineCommand";
/// HTTP notification pipe: new transaction / status change (§3.1, `0x4168ad`).
pub const IPC_HTTP_NOTIFICATION: &str = r"\\.\pipe\HttpDebuggerIpcHttpNotification";
/// Connection-info pipe (§3.1, `0x4168f8`).
pub const IPC_CONNECTION_INFO: &str = r"\\.\pipe\HttpDebuggerIpcConnectionInfo";
/// Bulk transaction-body transfer pipe (core traffic pipe, §3.1).
pub const IPC_HTTP_TRANSACTION: &str = r"\\.\pipe\HttpDebuggerIpcHttpTransaction";

/// All five IPC pipe names, in the order created by `sub_4167A0` (§3.1).
pub const ALL_IPC_PIPES: &[&str] = &[
    IPC_SETTINGS,
    IPC_ENGINE_COMMAND,
    IPC_HTTP_NOTIFICATION,
    IPC_CONNECTION_INFO,
    IPC_HTTP_TRANSACTION,
];

/// Engine process name clue (§3.2 / §4.2, `0x46a44a` / `0x470e85`).
pub const ENGINE_PROCESS_NAME: &str = "HttpEngine";

/// Threshold above which a transaction body is sent via shared memory
/// rather than the named pipe (§3.3). The exact byte value is not in the
/// UI binary; this is the conventional 64 KiB boundary.
pub const SHARED_MEMORY_THRESHOLD: usize = 64 * 1024;

/// Engine command variants carried over `IPC_ENGINE_COMMAND` (§3.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EngineCommand {
    /// Start capturing.
    Start,
    /// Stop capturing.
    Stop,
    /// Clear the session.
    Clear,
}

impl EngineCommand {
    /// Wire tag for the command (single-byte discriminator).
    pub fn tag(&self) -> u8 {
        match self {
            EngineCommand::Start => 1,
            EngineCommand::Stop => 2,
            EngineCommand::Clear => 3,
        }
    }

    /// Parse a command from its wire tag.
    pub fn from_tag(tag: u8) -> Option<Self> {
        match tag {
            1 => Some(EngineCommand::Start),
            2 => Some(EngineCommand::Stop),
            3 => Some(EngineCommand::Clear),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pipe_names() {
        assert_eq!(UI_STARTED_MUTEX, r"Global\HttpDebuggerUiStarted");
        assert!(IPC_SETTINGS.starts_with(r"\\.\pipe\HttpDebuggerIpc"));
        assert_eq!(ALL_IPC_PIPES.len(), 5);
    }

    #[test]
    fn test_engine_command_roundtrip() {
        for cmd in [
            EngineCommand::Start,
            EngineCommand::Stop,
            EngineCommand::Clear,
        ] {
            assert_eq!(EngineCommand::from_tag(cmd.tag()), Some(cmd));
        }
        assert_eq!(EngineCommand::from_tag(99), None);
    }

    #[test]
    fn test_shared_memory_threshold() {
        assert_eq!(SHARED_MEMORY_THRESHOLD, 65_536);
    }
}
