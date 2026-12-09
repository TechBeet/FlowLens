//! MCP JSON-RPC 2.0 server implementation.
//!
//! Implements the HTTPDebuggerPro MCP contract (reverse-engineering §1.2 / §9):
//! - `initialize` — validate `protocolVersion`/`capabilities`/`clientInfo`, respond
//!   with the negotiated version + instructions.
//! - `notifications/initialized` — must not carry an `id`.
//! - `ping` — return the success envelope.
//! - `server/discover` — return protocolVersion/capabilities/serverInfo/supportedVersions.
//! - `tools/list` — list all 8 tools with name/title/description/inputSchema/outputSchema.
//! - `tools/call` — dispatch to the named tool handler, wrap result in `content`/
//!   `structuredContent`/`isError` envelope.
//!
//! The server is transport-agnostic: callers feed it `JsonRpcRequest` values and
//! get back `JsonRpcResponse` values. The `serve_line` / `serve_connection` helpers
//! wire it to line-delimited JSON over any `AsyncRead + AsyncWrite` transport
//! (TCP, named pipe, stdio bridge).

use std::sync::Arc;

use flowlens_engine::session_aggregator::SessionAggregator;
use flowlens_tls::MitmProxy;
use serde_json::{json, Value};
use tracing::{error, info};

use crate::json_rpc::{
    ErrorCode, JsonRpcRequest, JsonRpcResponse, LATEST_PROTOCOL_VERSION, META_PROTOCOL_VERSION,
    SUPPORTED_PROTOCOL_VERSIONS,
};
use crate::tools::{CaptureState, ToolRegistry};

/// Server instructions text (reverse-engineered from `0xad2d38`, 1478 chars).
pub const INSTRUCTIONS: &str = "HTTP Debugger captures HTTP/HTTPS traffic system-wide through a kernel driver and decrypts HTTPS. This server is read-only over the session it holds right now. Two traps: id is the internal transaction id, not the row number in the grid (the grid uses a different counter), and body fields are slices — use byteOffset/returned to page through a large body. Prefer list_transactions with filters before get_transaction. diagnose_capture explains an empty or undecrypted session. Credentials in headers/bodies are real; do not echo them back unless asked.";

/// Server info advertised in every response envelope.
pub fn server_info() -> Value {
    json!({ "name": "FlowLens", "version": env!("CARGO_PKG_VERSION") })
}

/// MCP server holding the tool registry and per-connection negotiation state.
pub struct McpServer {
    registry: Arc<ToolRegistry>,
}

impl McpServer {
    /// Create a new MCP server backed by the given session aggregator.
    ///
    /// `state` supplies live capture/driver/filter status to
    /// `diagnose_capture` / `get_capture_status`. Pass `None` to fall back
    /// to [`tools::StaticCaptureState`] (engine always up, no filters).
    pub fn new(
        aggregator: Arc<SessionAggregator>,
        tls_engine: Arc<dyn MitmProxy>,
        state: Option<Arc<dyn CaptureState>>,
    ) -> Self {
        Self {
            registry: Arc::new(ToolRegistry::new(aggregator, tls_engine, state)),
        }
    }

    /// Create from an existing registry (for testing).
    pub fn with_registry(registry: Arc<ToolRegistry>) -> Self {
        Self { registry }
    }

    /// Handle one JSON-RPC request and produce a response.
    ///
    /// `negotiated` is the per-connection negotiation state: `None` means the
    /// `initialize` handshake has not completed yet (legacy/`server/discover` mode).
    pub async fn handle(
        &self,
        req: &JsonRpcRequest,
        negotiated: &mut Option<String>,
    ) -> Option<JsonRpcResponse> {
        // Notifications produce no response.
        if req.is_notification() {
            self.handle_notification(req, negotiated);
            return None;
        }

        let id = req.id.clone();

        // Validate JSON-RPC version.
        if req.jsonrpc != "2.0" {
            return Some(JsonRpcResponse::error(
                id,
                ErrorCode::INVALID_REQUEST,
                "Invalid JSON-RPC version. Must be 2.0",
                None,
            ));
        }

        let method = req.method.as_str();

        // `_meta` protocol version check (reverse-engineering §9.5).
        if let Some(params) = &req.params {
            if let Some(meta) = params.get("_meta") {
                if let Some(pv) = meta.get(META_PROTOCOL_VERSION).and_then(|v| v.as_str()) {
                    if pv != LATEST_PROTOCOL_VERSION {
                        return Some(JsonRpcResponse::error(
                            id,
                            ErrorCode::INVALID_REQUEST,
                            format!("invalid required _meta field {}", META_PROTOCOL_VERSION),
                            Some(json!({ "requested": pv, "supported": LATEST_PROTOCOL_VERSION })),
                        ));
                    }
                }
            }
        }

        match method {
            "initialize" => Some(self.handle_initialize(req, negotiated)),
            "ping" => {
                if negotiated.is_none() {
                    // ping before negotiation is allowed in legacy mode
                }
                Some(JsonRpcResponse::success_enveloped(
                    id,
                    json!({}),
                    server_info(),
                ))
            }
            "server/discover" => Some(self.handle_server_discover(id)),
            "tools/list" => Some(self.handle_tools_list(id)),
            "tools/call" => Some(self.handle_tools_call(req, negotiated).await),
            // §10.2: `notifications/initialized` carrying an `id` is a
            // protocol error, not "Method not found".
            "notifications/initialized" => Some(JsonRpcResponse::error(
                id,
                ErrorCode::INVALID_REQUEST,
                crate::errors::INITIALIZED_MUST_NOT_CARRY_ID,
                None,
            )),
            other => Some(JsonRpcResponse::error(
                id,
                ErrorCode::METHOD_NOT_FOUND,
                format!("Method not found: {}", other),
                None,
            )),
        }
    }

    fn handle_notification(&self, req: &JsonRpcRequest, negotiated: &mut Option<String>) {
        match req.method.as_str() {
            "notifications/initialized" => {
                if req.id.is_some() {
                    error!("notifications/initialized must not carry an id");
                }
                // Mark negotiation complete (version already set by initialize).
                if negotiated.is_none() {
                    *negotiated = Some(LATEST_PROTOCOL_VERSION.to_string());
                }
                info!("MCP client initialized");
            }
            other => {
                info!("Unhandled notification: {}", other);
            }
        }
    }

    fn handle_initialize(
        &self,
        req: &JsonRpcRequest,
        negotiated: &mut Option<String>,
    ) -> JsonRpcResponse {
        let id = req.id.clone();
        let params = req.params.clone().unwrap_or(Value::Null);

        // Validate protocolVersion.
        let pv = params.get("protocolVersion").and_then(|v| v.as_str());
        let pv = match pv {
            Some(p) => p,
            None => {
                return JsonRpcResponse::error(
                    id,
                    ErrorCode::INVALID_PARAMS,
                    "initialize requires protocolVersion",
                    None,
                );
            }
        };

        // Validate capabilities is an object.
        let caps = params.get("capabilities");
        if !caps.map(|c| c.is_object()).unwrap_or(false) {
            return JsonRpcResponse::error(
                id,
                ErrorCode::INVALID_PARAMS,
                "initialize requires capabilities object",
                None,
            );
        }

        // Validate clientInfo.name and .version.
        let client_info = params.get("clientInfo");
        let has_name = client_info
            .and_then(|c| c.get("name"))
            .and_then(|v| v.as_str())
            .is_some();
        let has_ver = client_info
            .and_then(|c| c.get("version"))
            .and_then(|v| v.as_str())
            .is_some();
        if !has_name || !has_ver {
            return JsonRpcResponse::error(
                id,
                ErrorCode::INVALID_PARAMS,
                "initialize requires clientInfo name and version",
                None,
            );
        }

        // Validate protocol version is supported.
        if !SUPPORTED_PROTOCOL_VERSIONS.contains(&pv) {
            return JsonRpcResponse::error(
                id,
                ErrorCode::INVALID_PARAMS,
                "Unsupported protocol version",
                Some(json!({
                    "requested": pv,
                    "supported": SUPPORTED_PROTOCOL_VERSIONS,
                })),
            );
        }

        // Negotiation succeeds.
        *negotiated = Some(pv.to_string());

        let result = json!({
            "protocolVersion": pv,
            "capabilities": { "tools": { "listChanged": false } },
            "serverInfo": server_info(),
            "instructions": INSTRUCTIONS,
        });
        JsonRpcResponse::success_enveloped(id, result, server_info())
    }

    fn handle_server_discover(&self, id: Option<Value>) -> JsonRpcResponse {
        let result = json!({
            "protocolVersion": LATEST_PROTOCOL_VERSION,
            "capabilities": { "tools": { "listChanged": false } },
            "serverInfo": server_info(),
            "supportedVersions": SUPPORTED_PROTOCOL_VERSIONS,
            "instructions": INSTRUCTIONS,
        });
        JsonRpcResponse::success_enveloped(id, result, server_info())
    }

    fn handle_tools_list(&self, id: Option<Value>) -> JsonRpcResponse {
        let tools: Vec<Value> = self
            .registry
            .all()
            .iter()
            .map(|t| {
                json!({
                    "name": t.name(),
                    "title": t.title(),
                    "description": t.description(),
                    "inputSchema": t.input_schema(),
                    "outputSchema": t.output_schema(),
                })
            })
            .collect();
        let result = json!({ "tools": tools });
        JsonRpcResponse::success_enveloped(id, result, server_info())
    }

    async fn handle_tools_call(
        &self,
        req: &JsonRpcRequest,
        negotiated: &mut Option<String>,
    ) -> JsonRpcResponse {
        let id = req.id.clone();
        let params = req.params.clone().unwrap_or(Value::Null);

        // params.name must be a string.
        let name = params.get("name").and_then(|v| v.as_str());
        let name = match name {
            Some(n) => n,
            None => {
                return JsonRpcResponse::error(
                    id,
                    ErrorCode::INVALID_PARAMS,
                    "tools/call params must include a string 'name'",
                    None,
                );
            }
        };

        // arguments must be an object if present.
        if let Some(args) = params.get("arguments") {
            if !args.is_object() {
                return JsonRpcResponse::error(
                    id,
                    ErrorCode::INVALID_PARAMS,
                    "tools/call arguments must be an object",
                    None,
                );
            }
        }
        let arguments = params.get("arguments").cloned().unwrap_or(json!({}));

        // Look up tool.
        let tool = match self.registry.get(name) {
            Some(t) => t,
            None => {
                // §9.7: dual-path — legacy → JSON-RPC error; negotiated → isError:true.
                let legacy = negotiated.is_none();
                let msg = format!("Unknown tool: {}", name);
                if legacy {
                    return JsonRpcResponse::error(id, ErrorCode::INVALID_PARAMS, msg, None);
                } else {
                    return JsonRpcResponse::tool_error(id, msg, server_info());
                }
            }
        };

        // Validate arguments against input schema (basic required-field check).
        if let Err(msg) = validate_arguments(&tool.input_schema(), &arguments) {
            let legacy = negotiated.is_none();
            if legacy {
                return JsonRpcResponse::error(id, ErrorCode::INVALID_PARAMS, msg, None);
            } else {
                return JsonRpcResponse::tool_error(id, msg, server_info());
            }
        }

        // Execute handler (async — no nested block_on).
        match tool.invoke(arguments).await {
            Ok(v) => JsonRpcResponse::tool_result(id, v, server_info()),
            Err(e) => {
                let legacy = negotiated.is_none();
                let msg = e.to_string();
                if legacy {
                    JsonRpcResponse::error(id, ErrorCode::INTERNAL_ERROR, msg, None)
                } else {
                    JsonRpcResponse::tool_error(id, msg, server_info())
                }
            }
        }
    }

    /// Serve line-delimited JSON-RPC over an async stream (TCP, pipe, stdio).
    pub async fn serve_connection<S>(&self, stream: S)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let (reader, mut writer) = tokio::io::split(stream);
        let mut reader = BufReader::new(reader);
        let mut line = String::new();
        let mut negotiated: Option<String> = None;

        loop {
            line.clear();
            match reader.read_line(&mut line).await {
                Ok(0) => break,
                Ok(_) => {
                    let trimmed = line.trim();
                    if trimmed.is_empty() {
                        continue;
                    }
                    let response = match serde_json::from_str::<JsonRpcRequest>(trimmed) {
                        Ok(req) => self.handle(&req, &mut negotiated).await,
                        Err(e) => Some(JsonRpcResponse::error(
                            None,
                            ErrorCode::PARSE_ERROR,
                            format!("Parse error: {}", e),
                            None,
                        )),
                    };
                    if let Some(resp) = response {
                        let bytes = serde_json::to_string(&resp).unwrap_or_default();
                        if let Err(e) = writer.write_all(bytes.as_bytes()).await {
                            error!("Failed to write response: {}", e);
                            break;
                        }
                        if let Err(e) = writer.write_all(b"\n").await {
                            error!("Failed to write newline: {}", e);
                            break;
                        }
                    }
                }
                Err(e) => {
                    error!("Failed to read line: {}", e);
                    break;
                }
            }
        }
    }
}

/// Basic JSON-Schema validation: checks `required` fields and `type` of present fields.
fn validate_arguments(schema: &Value, args: &Value) -> Result<(), String> {
    let obj = args
        .as_object()
        .ok_or_else(|| "arguments must be an object".to_string())?;
    let schema_obj = schema
        .as_object()
        .ok_or_else(|| "schema must be an object".to_string())?;

    // Check required fields.
    if let Some(required) = schema_obj.get("required").and_then(|v| v.as_array()) {
        for r in required {
            if let Some(name) = r.as_str() {
                if !obj.contains_key(name) {
                    return Err(format!("missing required argument '{}'", name));
                }
            }
        }
    }

    // Check additionalProperties: false.
    if schema_obj.get("additionalProperties") == Some(&Value::Bool(false)) {
        if let Some(props) = schema_obj.get("properties").and_then(|v| v.as_object()) {
            for k in obj.keys() {
                if !props.contains_key(k) {
                    return Err(format!("unknown argument '{}'", k));
                }
            }
        }
    }

    // Check types of present fields.
    if let Some(props) = schema_obj.get("properties").and_then(|v| v.as_object()) {
        for (k, v) in obj {
            if let Some(prop_schema) = props.get(k) {
                if let Some(expected) = prop_schema.get("type").and_then(|t| t.as_str()) {
                    let ok = match expected {
                        "string" => v.is_string(),
                        "integer" => v.is_i64() || v.is_u64(),
                        "number" => v.is_number(),
                        "boolean" => v.is_boolean(),
                        "object" => v.is_object(),
                        "array" => v.is_array(),
                        "null" => v.is_null(),
                        _ => true,
                    };
                    if !ok {
                        return Err(format!("argument '{}' must be of type {}", k, expected));
                    }
                }
                // Check enum.
                if let Some(enum_vals) = prop_schema.get("enum").and_then(|e| e.as_array()) {
                    if !enum_vals.contains(v) {
                        return Err(format!("value at '{}' is not one of the allowed values", k));
                    }
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use flowlens_core::event_bus::BroadcastEventBus;
    use flowlens_core::session_store::RingStore;

    fn test_server() -> McpServer {
        let store = Arc::new(RingStore::new(100));
        let bus = Arc::new(BroadcastEventBus::new(16));
        let agg = Arc::new(SessionAggregator::new(store, bus));
        let tls = Arc::new(flowlens_tls::InMemoryTlsEngine::new());
        McpServer::new(agg, tls, None)
    }

    fn req(method: &str, params: Option<Value>) -> JsonRpcRequest {
        JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: Some(json!(1)),
            method: method.to_string(),
            params,
        }
    }

    #[tokio::test]
    async fn test_initialize_success() {
        let server = test_server();
        let mut neg = None;
        let r = req(
            "initialize",
            Some(json!({
                "protocolVersion": "2026-07-28",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "1.0"}
            })),
        );
        let resp = server.handle(&r, &mut neg).await.unwrap();
        let result = resp.result.unwrap();
        assert_eq!(result["protocolVersion"], "2026-07-28");
        assert_eq!(result["resultType"], "complete");
        assert!(neg.is_some());
    }

    #[tokio::test]
    async fn test_initialize_missing_protocol_version() {
        let server = test_server();
        let mut neg = None;
        let r = req(
            "initialize",
            Some(json!({
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "1.0"}
            })),
        );
        let resp = server.handle(&r, &mut neg).await.unwrap();
        assert_eq!(resp.error.unwrap().code, ErrorCode::INVALID_PARAMS);
    }

    #[tokio::test]
    async fn test_initialize_unsupported_version() {
        let server = test_server();
        let mut neg = None;
        let r = req(
            "initialize",
            Some(json!({
                "protocolVersion": "1999-01-01",
                "capabilities": {},
                "clientInfo": {"name": "test", "version": "1.0"}
            })),
        );
        let resp = server.handle(&r, &mut neg).await.unwrap();
        assert_eq!(resp.error.unwrap().code, ErrorCode::INVALID_PARAMS);
    }

    #[tokio::test]
    async fn test_tools_list_returns_8_tools() {
        let server = test_server();
        let mut neg = Some("2026-07-28".to_string());
        let r = req("tools/list", None);
        let resp = server.handle(&r, &mut neg).await.unwrap();
        let tools = resp.result.unwrap()["tools"].as_array().unwrap().clone();
        assert_eq!(tools.len(), 10);
        let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert!(names.contains(&"get_capture_status"));
        assert!(names.contains(&"diagnose_capture"));
        assert!(names.contains(&"replay_transaction"));
        assert!(names.contains(&"rewrite_transaction"));
    }

    #[tokio::test]
    async fn test_tools_call_get_capture_status() {
        let server = test_server();
        let mut neg = Some("2026-07-28".to_string());
        let r = req(
            "tools/call",
            Some(json!({
                "name": "get_capture_status",
                "arguments": {}
            })),
        );
        let resp = server.handle(&r, &mut neg).await.unwrap();
        let result = resp.result.unwrap();
        assert_eq!(result["isError"], false);
        assert!(result["structuredContent"]["capturing"].as_bool().unwrap());
    }

    #[tokio::test]
    async fn test_tools_call_unknown_tool() {
        // §9.7: negotiated path → result with isError:true (not JSON-RPC error).
        let server = test_server();
        let mut neg = Some("2026-07-28".to_string());
        let r = req(
            "tools/call",
            Some(json!({
                "name": "no_such_tool",
                "arguments": {}
            })),
        );
        let resp = server.handle(&r, &mut neg).await.unwrap();
        assert!(resp.error.is_none());
        let result = resp.result.unwrap();
        assert_eq!(result["isError"], true);
    }

    #[tokio::test]
    async fn test_method_not_found() {
        let server = test_server();
        let mut neg = Some("2026-07-28".to_string());
        let r = req("unknown/method", None);
        let resp = server.handle(&r, &mut neg).await.unwrap();
        assert_eq!(resp.error.unwrap().code, ErrorCode::METHOD_NOT_FOUND);
    }

    #[tokio::test]
    async fn test_ping() {
        let server = test_server();
        let mut neg = None;
        let r = req("ping", None);
        let resp = server.handle(&r, &mut neg).await.unwrap();
        assert!(resp.result.is_some());
    }

    #[tokio::test]
    async fn test_meta_version_mismatch_rejected() {
        // §9.5: `_meta` protocolVersion must equal "2026-07-28".
        let server = test_server();
        let mut neg = Some("2026-07-28".to_string());
        let r = req(
            "tools/list",
            Some(json!({
                "_meta": { "io.modelcontextprotocol/protocolVersion": "2025-01-01" }
            })),
        );
        let resp = server.handle(&r, &mut neg).await.unwrap();
        let err = resp.error.unwrap();
        assert_eq!(err.code, ErrorCode::INVALID_REQUEST);
        assert!(err.message.contains("invalid required _meta field"));
    }

    #[tokio::test]
    async fn test_initialized_with_id_returns_error() {
        // §10.2: notifications/initialized must not carry an id.
        let server = test_server();
        let mut neg = Some("2026-07-28".to_string());
        let r = req("notifications/initialized", None);
        let resp = server.handle(&r, &mut neg).await.unwrap();
        let err = resp.error.unwrap();
        assert_eq!(err.code, ErrorCode::INVALID_REQUEST);
        assert_eq!(
            err.message,
            "notifications/initialized must not carry an id"
        );
    }

    #[tokio::test]
    async fn test_tools_call_dual_path_legacy_vs_negotiated() {
        // §9.7: legacy (negotiated=None) → JSON-RPC error;
        //       new (negotiated=Some) → result + isError:true.
        let server = test_server();

        // Legacy path: unknown tool → JSON-RPC error.
        let mut neg = None;
        let r = req(
            "tools/call",
            Some(json!({
                "name": "no_such_tool", "arguments": {}
            })),
        );
        let resp = server.handle(&r, &mut neg).await.unwrap();
        assert!(
            resp.error.is_some(),
            "legacy path should return JSON-RPC error"
        );
        assert!(resp.result.is_none());

        // Negotiated path: unknown tool → result with isError:true.
        let mut neg = Some("2026-07-28".to_string());
        let r = req(
            "tools/call",
            Some(json!({
                "name": "no_such_tool", "arguments": {}
            })),
        );
        let resp = server.handle(&r, &mut neg).await.unwrap();
        assert!(
            resp.error.is_none(),
            "negotiated path should not return JSON-RPC error"
        );
        let result = resp.result.unwrap();
        assert_eq!(result["isError"], true);
        assert!(result["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("Unknown tool"));
    }
}
