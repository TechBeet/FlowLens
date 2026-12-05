//! JSON-RPC 2.0 message types and envelopes for the MCP protocol.
//!
//! Mirrors the HTTPDebuggerPro contract documented in
//! `docs/reverse-engineering/http-debugger-pro-mcp.md` §9.7:
//! - Success envelope: `{jsonrpc:"2.0", id, result:{ ..., _meta:{...}, resultType:"complete"}}`
//! - Error envelope: `{jsonrpc:"2.0", id, error:{code, message}}`
//! - tools/call business errors use `result + isError:true` (new protocol) or
//!   JSON-RPC error (legacy protocol flag).

use serde::{Deserialize, Serialize};

/// JSON-RPC request message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    /// Must be "2.0".
    pub jsonrpc: String,
    /// Request ID for correlation (absent for notifications).
    pub id: Option<serde_json::Value>,
    /// Method name.
    pub method: String,
    /// Optional parameters.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub params: Option<serde_json::Value>,
}

/// JSON-RPC error object.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i32,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<serde_json::Value>,
}

/// JSON-RPC response message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

/// Standard JSON-RPC 2.0 error codes used by the MCP contract.
#[allow(non_snake_case)]
pub mod ErrorCode {
    /// Invalid JSON was received by the server.
    pub const PARSE_ERROR: i32 = -32700;
    /// The JSON sent is not a valid Request object.
    pub const INVALID_REQUEST: i32 = -32600;
    /// The method does not exist / is not available.
    pub const METHOD_NOT_FOUND: i32 = -32601;
    /// Invalid method parameter(s).
    pub const INVALID_PARAMS: i32 = -32602;
    /// Internal JSON-RPC error.
    pub const INTERNAL_ERROR: i32 = -32603;
}

/// `_meta` key used for protocol version negotiation (reverse-engineered).
pub const META_PROTOCOL_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
/// `_meta` key used for client info.
pub const META_CLIENT_INFO: &str = "io.modelcontextprotocol/clientInfo";
/// `_meta` key used for client capabilities.
pub const META_CLIENT_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
/// `_meta` key used for server info in responses.
pub const META_SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";

/// Protocol versions supported by the server (from `sub_4984D0`).
pub const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &["2026-07-28", "2025-11-25", "2025-06-18"];

/// Latest protocol version (used for `server/discover` and `_meta` checks).
pub const LATEST_PROTOCOL_VERSION: &str = "2026-07-28";

/// `resultType` value for completed results.
pub const RESULT_TYPE_COMPLETE: &str = "complete";

impl JsonRpcResponse {
    /// Create a bare success response (no envelope).
    pub fn success(id: Option<serde_json::Value>, result: serde_json::Value) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: Some(result),
            error: None,
        }
    }

    /// Create a bare error response.
    pub fn error(
        id: Option<serde_json::Value>,
        code: i32,
        message: impl Into<String>,
        data: Option<serde_json::Value>,
    ) -> Self {
        Self {
            jsonrpc: "2.0".to_string(),
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data,
            }),
        }
    }

    /// Wrap `result` in the MCP success envelope:
    /// `{ ..., result: { <result fields>, _meta: { serverInfo }, resultType: "complete" } }`.
    ///
    /// If `result` is already an object its fields are merged; otherwise it is
    /// placed under `result` as-is (callers should pass objects).
    pub fn success_enveloped(
        id: Option<serde_json::Value>,
        result: serde_json::Value,
        server_info: serde_json::Value,
    ) -> Self {
        let mut obj = match result {
            serde_json::Value::Object(map) => map,
            other => {
                let mut m = serde_json::Map::new();
                m.insert("result".to_string(), other);
                m
            }
        };
        let meta = serde_json::json!({ META_SERVER_INFO: server_info });
        obj.insert("_meta".to_string(), meta);
        obj.insert(
            "resultType".to_string(),
            serde_json::Value::String(RESULT_TYPE_COMPLETE.to_string()),
        );
        Self::success(id, serde_json::Value::Object(obj))
    }

    /// Wrap a `tools/call` result in the MCP tool-result shape:
    /// `{content:[{type:"text",text:<json>}], structuredContent:<obj>, isError:false}`.
    pub fn tool_result(
        id: Option<serde_json::Value>,
        structured: serde_json::Value,
        server_info: serde_json::Value,
    ) -> Self {
        let text = serde_json::to_string(&structured).unwrap_or_else(|_| "null".to_string());
        let result = serde_json::json!({
            "content": [{ "type": "text", "text": text }],
            "structuredContent": structured,
            "isError": false,
        });
        Self::success_enveloped(id, result, server_info)
    }

    /// Wrap a `tools/call` business error in the MCP tool-result shape:
    /// `{content:[{type:"text",text:<msg>}], isError:true}` (new protocol path).
    pub fn tool_error(
        id: Option<serde_json::Value>,
        message: impl Into<String>,
        server_info: serde_json::Value,
    ) -> Self {
        let message = message.into();
        let result = serde_json::json!({
            "content": [{ "type": "text", "text": message }],
            "isError": true,
        });
        Self::success_enveloped(id, result, server_info)
    }
}

/// A parsed MCP notification (no `id`, no response expected).
#[derive(Debug, Clone)]
pub struct Notification {
    pub method: String,
    pub params: Option<serde_json::Value>,
}

impl JsonRpcRequest {
    /// Returns true if this request is a notification (no `id` field).
    pub fn is_notification(&self) -> bool {
        self.id.is_none()
    }

    /// Try to interpret this request as a notification.
    pub fn as_notification(&self) -> Option<Notification> {
        if self.is_notification() {
            Some(Notification {
                method: self.method.clone(),
                params: self.params.clone(),
            })
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_success_envelope() {
        let resp = JsonRpcResponse::success_enveloped(
            Some(serde_json::json!(1)),
            serde_json::json!({"ok": true}),
            serde_json::json!({"name": "flowlens", "version": "0.1.0"}),
        );
        let r = resp.result.unwrap();
        assert_eq!(r["ok"], true);
        assert_eq!(r["resultType"], "complete");
        assert_eq!(r["_meta"][META_SERVER_INFO]["name"], "flowlens");
    }

    #[test]
    fn test_tool_result_shape() {
        let resp = JsonRpcResponse::tool_result(
            Some(serde_json::json!(2)),
            serde_json::json!({"capturing": true}),
            serde_json::json!({"name": "flowlens"}),
        );
        let r = resp.result.unwrap();
        assert_eq!(r["isError"], false);
        assert!(r["content"].is_array());
        assert!(r["structuredContent"]["capturing"].as_bool().unwrap());
        assert_eq!(r["resultType"], "complete");
    }

    #[test]
    fn test_tool_error_shape() {
        let resp = JsonRpcResponse::tool_error(
            Some(serde_json::json!(3)),
            "boom",
            serde_json::json!({"name": "flowlens"}),
        );
        let r = resp.result.unwrap();
        assert_eq!(r["isError"], true);
        assert_eq!(r["content"][0]["text"], "boom");
    }

    #[test]
    fn test_notification_detection() {
        let req = JsonRpcRequest {
            jsonrpc: "2.0".to_string(),
            id: None,
            method: "notifications/initialized".to_string(),
            params: None,
        };
        assert!(req.is_notification());
        assert!(req.as_notification().is_some());
    }
}
