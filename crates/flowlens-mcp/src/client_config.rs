//! MCP client configuration templates and bridge lifecycle codes
//! (reverse-engineering §11.1 / §11.3).
//!
//! When the user enables the MCP server in the UI, FlowLens can emit the
//! configuration snippet that registers the bridge (`HTTPDebuggerMcp.exe`
//! equivalent) with an MCP client. The exact templates were recovered from
//! `0xae5ed8`/`0xae5f7c` (§11.1):
//!
//! - Claude Code: `claude mcp add -s user %s -- "%s"`
//! - Codex:       `%s\r\n[mcp_servers.%s]\r\ncommand = "%s"\r\nargs = []`
//!
//! The UI display name is `"HTTP Debugger " + " MCP " + "Windows "`
//! (`0xad3a04`/`0xad37bc`/`0xad37d1`).
//!
//! §11.3 lists the bridge-lifecycle diagnostic codes surfaced in the UI.

/// Claude Code registration template (`0xae5ed8`, §11.1).
/// `%s` (first) = server name, `%s` (second) = bridge executable path.
pub const CLAUDE_CODE_TEMPLATE: &str = "claude mcp add -s user %s -- \"%s\"";
/// Codex registration template (`0xae5f7c`, §11.1).
/// `%s` x3 = section name, server name, bridge executable path.
pub const CODEX_TEMPLATE: &str = "%s\r\n[mcp_servers.%s]\r\ncommand = \"%s\"\r\nargs = []";

/// UI display-name fragments (§11.1): `"HTTP Debugger " + " MCP " + "Windows "`.
pub const DISPLAY_NAME_PREFIX: &str = "HTTP Debugger ";
/// UI display-name middle fragment (§11.1).
pub const DISPLAY_NAME_MIDDLE: &str = " MCP ";
/// UI display-name suffix fragment (§11.1).
pub const DISPLAY_NAME_SUFFIX: &str = "Windows ";

/// Compose the full UI display name (§11.1).
pub fn display_name() -> String {
    format!(
        "{}{}{}",
        DISPLAY_NAME_PREFIX, DISPLAY_NAME_MIDDLE, DISPLAY_NAME_SUFFIX
    )
}

/// Render the Claude Code registration command (§11.1).
pub fn claude_code_command(server_name: &str, bridge_path: &str) -> String {
    CLAUDE_CODE_TEMPLATE
        .replacen("%s", server_name, 1)
        .replacen("%s", bridge_path, 1)
}

/// Render the Codex config snippet (§11.1).
pub fn codex_config(section: &str, server_name: &str, bridge_path: &str) -> String {
    CODEX_TEMPLATE
        .replacen("%s", section, 1)
        .replacen("%s", server_name, 1)
        .replacen("%s", bridge_path, 1)
}

// ─── §11.3 Bridge lifecycle diagnostic codes ────────────────────────────

/// `forced_termination` (`0xae2e1c`): the bridge had to be killed.
pub const LIFECYCLE_FORCED_TERMINATION: &str = "forced_termination";
/// `cleanup_timeout` (`0xae2ec4`): cleanup did not finish in time.
pub const LIFECYCLE_CLEANUP_TIMEOUT: &str = "cleanup_timeout";
/// `cleanup_failed` (`0xae2f04`): cleanup reported a failure.
pub const LIFECYCLE_CLEANUP_FAILED: &str = "cleanup_failed";
/// `launch_failed` (`0xae2f6c`): the bridge process failed to start.
pub const LIFECYCLE_LAUNCH_FAILED: &str = "launch_failed";
/// `launch` (`0xae2f7c`): the bridge process was launched.
pub const LIFECYCLE_LAUNCH: &str = "launch";
/// `bridge_missing` (`0xae2fbc`): the bridge executable was not found.
pub const LIFECYCLE_BRIDGE_MISSING: &str = "bridge_missing";
/// `negotiation` (`0xae3044`): MCP protocol negotiation stage.
pub const LIFECYCLE_NEGOTIATION: &str = "negotiation";
/// `tool_discovery` (`0xae31b4`): tools/list discovery stage.
pub const LIFECYCLE_TOOL_DISCOVERY: &str = "tool_discovery";

/// All §11.3 bridge lifecycle codes.
pub const ALL_LIFECYCLE_CODES: &[&str] = &[
    LIFECYCLE_FORCED_TERMINATION,
    LIFECYCLE_CLEANUP_TIMEOUT,
    LIFECYCLE_CLEANUP_FAILED,
    LIFECYCLE_LAUNCH_FAILED,
    LIFECYCLE_LAUNCH,
    LIFECYCLE_BRIDGE_MISSING,
    LIFECYCLE_NEGOTIATION,
    LIFECYCLE_TOOL_DISCOVERY,
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_display_name() {
        assert_eq!(display_name(), "HTTP Debugger  MCP Windows ");
    }

    #[test]
    fn test_claude_code_command() {
        let cmd = claude_code_command("flowlens", r"C:\bin\flowlens-mcp-bridge.exe");
        assert_eq!(
            cmd,
            "claude mcp add -s user flowlens -- \"C:\\bin\\flowlens-mcp-bridge.exe\""
        );
    }

    #[test]
    fn test_codex_config() {
        let cfg = codex_config("mcp_servers.flowlens", "flowlens", r"C:\bin\bridge.exe");
        assert!(cfg.contains("[mcp_servers.flowlens]"));
        assert!(cfg.contains("command = \"C:\\bin\\bridge.exe\""));
        assert!(cfg.starts_with("mcp_servers.flowlens\r\n"));
    }

    #[test]
    fn test_lifecycle_codes() {
        assert_eq!(ALL_LIFECYCLE_CODES.len(), 8);
        assert!(ALL_LIFECYCLE_CODES.contains(&LIFECYCLE_BRIDGE_MISSING));
        assert!(ALL_LIFECYCLE_CODES.contains(&LIFECYCLE_TOOL_DISCOVERY));
    }
}
