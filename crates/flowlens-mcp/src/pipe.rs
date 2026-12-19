//! MCP method envelope for the service's named pipe (plan §9.3).
//!
//! `flowlens-mcp-bridge` is a pure stdio ↔ pipe byte relay (the
//! original's topology, `mcp-bridge.md` §5), so the protocol itself
//! lives here: the service's control-plane handler routes the four MCP
//! methods to these functions and everything else keeps flowing through
//! the ordinary JSON-RPC path.
//!
//! The envelope is deliberately lenient about negotiation (it answers
//! `initialize` for any of the three protocol versions the original
//! supported) because pipe clients are stateful chat hosts, while the
//! strict, conformance-scored wire is the SDK's HTTP server.

use serde_json::{json, Value};

/// Protocol versions we answer on the pipe (original set, RE §1.2).
pub const SUPPORTED_VERSIONS: &[&str] = &["2026-07-28", "2025-11-25", "2025-06-18"];
/// Version used when the client does not name one.
pub const DEFAULT_VERSION: &str = "2025-11-25";

pub const INITIALIZE: &str = "initialize";
pub const INITIALIZED: &str = "notifications/initialized";
pub const TOOLS_LIST: &str = "tools/list";
pub const TOOLS_CALL: &str = "tools/call";

/// `serverInfo` shared by every transport.
pub fn server_info() -> Value {
    json!({
        "name": "flowlens",
        "version": env!("CARGO_PKG_VERSION"),
        "title": "FlowLens MCP Server",
    })
}

/// Answer `initialize`: echo a version we support (the client drops the
/// connection when it cannot speak the one we pick — RE §1.2 semantics).
pub fn initialize(params: Option<&Value>) -> Value {
    let requested = params
        .and_then(|p| p.get("protocolVersion"))
        .and_then(|v| v.as_str());
    let version = match requested {
        Some(v) if SUPPORTED_VERSIONS.contains(&v) => v,
        Some(_) | None => DEFAULT_VERSION,
    };
    json!({
        "protocolVersion": version,
        "capabilities": { "tools": { "listChanged": false } },
        "serverInfo": server_info(),
    })
}

/// `tools/list` result: the advertised tools (conformance fixtures are
/// included only while `FLOWLENS_MCP_CONFORMANCE` is set).
pub fn tools_list(mcp: &crate::tools::Mcp) -> Value {
    json!({ "tools": mcp.tool_defs() })
}

/// `tools/call` result. Tool-level failures are `isError: true`
/// results; only malformed requests and unknown names are JSON-RPC
/// errors (`-32602`, matching the original's wording).
pub async fn tools_call(
    mcp: &crate::tools::Mcp,
    params: Option<&Value>,
) -> Result<Value, (i64, String)> {
    let params = params.unwrap_or(&serde_json::Value::Null);
    let name = params
        .get("name")
        .and_then(|v| v.as_str())
        .ok_or((-32602, "tools/call requires a tool name".to_string()))?;
    let args = params.get("arguments").cloned().unwrap_or(json!({}));
    if !args.is_object() {
        return Err((-32602, "tools/call arguments must be an object".to_string()));
    }
    match mcp.call(name, args).await {
        Some(out) => Ok(json!({
            "content": out.content,
            "structuredContent": out.structured,
            "isError": out.is_error,
        })),
        None => Err((-32602, format!("Unknown tool: {name}"))),
    }
}
