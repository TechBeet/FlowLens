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

#[cfg(test)]
mod tests {
    use super::*;
    use flowlens_core::CaptureController;
    use flowlens_types::status::EngineKind;

    /// A tool core over an idle mock capture (same construction the
    /// handler tests use).
    fn mcp() -> crate::tools::Mcp {
        let controller = CaptureController::new(EngineKind::Mock);
        crate::tools::Mcp::new(controller.clone(), controller.rules(), EngineKind::Mock)
    }

    #[test]
    fn server_info_names_this_build() {
        let info = server_info();
        assert_eq!(info["name"], "flowlens");
        assert_eq!(info["version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(info["title"], "FlowLens MCP Server");
    }

    /// The pipe answers `initialize` for every version the original
    /// supported and negotiates anything else down to the default
    /// (RE §1.2 semantics: a wrong pick drops the chat host's connection,
    /// so we always answer with one we can speak).
    #[test]
    fn initialize_echoes_supported_versions_and_negotiates_down() {
        for version in SUPPORTED_VERSIONS {
            let answer = initialize(Some(&json!({ "protocolVersion": version })));
            assert_eq!(
                answer["protocolVersion"], *version,
                "an supported version is echoed back"
            );
        }
        let unknown = initialize(Some(&json!({ "protocolVersion": "1999-01-01" })));
        assert_eq!(unknown["protocolVersion"], DEFAULT_VERSION);
        assert_eq!(initialize(None)["protocolVersion"], DEFAULT_VERSION);

        // Every answer carries the tools capability and our identity.
        let answer = initialize(None);
        assert_eq!(answer["capabilities"]["tools"]["listChanged"], false);
        assert_eq!(answer["serverInfo"]["name"], "flowlens");
    }

    /// `tools/list` is the tool core's catalog behind the same
    /// conformance gate as every other entry point.
    #[test]
    fn tools_list_advertises_the_product_catalog() {
        let _flag = crate::flag_guard();
        std::env::remove_var("FLOWLENS_MCP_CONFORMANCE");
        let list = tools_list(&mcp());
        let tools = list["tools"].as_array().expect("a tool array");
        assert_eq!(tools.len(), 8, "the production catalog stays at 8");
        assert!(
            tools.iter().any(|t| t["name"] == "get_capture_status"),
            "the product tools are advertised"
        );
    }

    /// Malformed `tools/call` requests are JSON-RPC errors (`-32602`,
    /// the original's wording), never panics or tool-level failures.
    #[tokio::test]
    async fn tools_call_guards_name_and_arguments() {
        let mcp = mcp();

        let missing = tools_call(&mcp, None)
            .await
            .expect_err("a name is required");
        assert_eq!(missing.0, -32602);
        assert!(missing.1.contains("requires a tool name"));

        let no_name = tools_call(&mcp, Some(&json!({ "arguments": {} })))
            .await
            .expect_err("name is mandatory");
        assert_eq!(no_name.0, -32602);

        let bad_args = tools_call(
            &mcp,
            Some(&json!({ "name": "get_capture_status", "arguments": 7 })),
        )
        .await
        .expect_err("arguments must be an object");
        assert_eq!(bad_args.0, -32602);
        assert!(bad_args.1.contains("must be an object"));

        let unknown = tools_call(&mcp, Some(&json!({ "name": "no_such_tool" })))
            .await
            .expect_err("no such tool");
        assert_eq!(unknown.0, -32602);
        assert!(unknown.1.contains("Unknown tool"));
    }

    /// A product tool answers with the envelope every transport returns:
    /// content + structuredContent + `isError: false`.
    #[tokio::test]
    async fn tools_call_dispatches_a_product_tool() {
        let out = tools_call(&mcp(), Some(&json!({ "name": "get_capture_status" })))
            .await
            .expect("the tool answers");
        assert_eq!(out["isError"], false);
        assert!(out["content"].is_array());
        assert!(out["structuredContent"]["capturing"].is_boolean());
    }
}
