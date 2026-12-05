//! `TmMcpUse` telemetry reporting (reverse-engineering §11.2,
//! `sub_4B2350` / `sub_4B2580`).
//!
//! The UI reports MCP usage events to the MadeForNet telemetry endpoint.
//! The exact wire format is not fully recovered (the telemetry sink is in
//! the UI binary, not the MCP server), so this module models the event
//! *names* and the reporting hook. Events are emitted when the MCP server
//! is enabled, a client connects, or a tool is invoked.

use std::sync::atomic::{AtomicU64, Ordering};

/// Telemetry event name for MCP server usage (`TmMcpUse`, §11.2).
pub const EVENT_MCP_USE: &str = "TmMcpUse";

/// Telemetry event: MCP server enabled/disabled (§11.2).
pub const EVENT_MCP_ENABLED: &str = "TmMcpEnabled";
/// Telemetry event: MCP client connected (§11.2).
pub const EVENT_MCP_CLIENT_CONNECT: &str = "TmMcpClientConnect";
/// Telemetry event: MCP tool invoked (§11.2).
pub const EVENT_MCP_TOOL_CALL: &str = "TmMcpToolCall";

/// All telemetry event names.
pub const ALL_EVENTS: &[&str] = &[
    EVENT_MCP_USE,
    EVENT_MCP_ENABLED,
    EVENT_MCP_CLIENT_CONNECT,
    EVENT_MCP_TOOL_CALL,
];

/// A single telemetry event to be reported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TelemetryEvent {
    /// Event name (one of the `EVENT_*` constants).
    pub name: &'static str,
    /// Optional tool name for `TmMcpToolCall`.
    pub tool: Option<String>,
    /// Optional client name for `TmMcpClientConnect`.
    pub client: Option<String>,
}

impl TelemetryEvent {
    /// Create an MCP-use event.
    pub fn mcp_use() -> Self {
        Self {
            name: EVENT_MCP_USE,
            tool: None,
            client: None,
        }
    }
    /// Create a tool-call event.
    pub fn tool_call(tool: impl Into<String>) -> Self {
        Self {
            name: EVENT_MCP_TOOL_CALL,
            tool: Some(tool.into()),
            client: None,
        }
    }
    /// Create a client-connect event.
    pub fn client_connect(client: impl Into<String>) -> Self {
        Self {
            name: EVENT_MCP_CLIENT_CONNECT,
            tool: None,
            client: Some(client.into()),
        }
    }
}

/// In-process telemetry sink: counts events and optionally forwards them to
/// a real endpoint. The reference binary posts to a MadeForNet endpoint;
/// FlowLens keeps this pluggable so the UI can wire it to its own sink.
#[derive(Default)]
pub struct TelemetrySink {
    mcp_use_count: AtomicU64,
    tool_call_count: AtomicU64,
    client_connect_count: AtomicU64,
}

impl TelemetrySink {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record an event and bump the relevant counter.
    pub fn record(&self, event: &TelemetryEvent) {
        match event.name {
            EVENT_MCP_USE => self.mcp_use_count.fetch_add(1, Ordering::Relaxed),
            EVENT_MCP_TOOL_CALL => self.tool_call_count.fetch_add(1, Ordering::Relaxed),
            EVENT_MCP_CLIENT_CONNECT => self.client_connect_count.fetch_add(1, Ordering::Relaxed),
            _ => 0,
        };
    }

    pub fn mcp_use_count(&self) -> u64 {
        self.mcp_use_count.load(Ordering::Relaxed)
    }
    pub fn tool_call_count(&self) -> u64 {
        self.tool_call_count.load(Ordering::Relaxed)
    }
    pub fn client_connect_count(&self) -> u64 {
        self.client_connect_count.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_event_names() {
        assert_eq!(EVENT_MCP_USE, "TmMcpUse");
        assert_eq!(ALL_EVENTS.len(), 4);
    }

    #[test]
    fn test_sink_counts() {
        let sink = TelemetrySink::new();
        sink.record(&TelemetryEvent::mcp_use());
        sink.record(&TelemetryEvent::tool_call("get_capture_status"));
        sink.record(&TelemetryEvent::tool_call("diagnose_capture"));
        sink.record(&TelemetryEvent::client_connect("claude-code"));
        assert_eq!(sink.mcp_use_count(), 1);
        assert_eq!(sink.tool_call_count(), 2);
        assert_eq!(sink.client_connect_count(), 1);
    }
}
