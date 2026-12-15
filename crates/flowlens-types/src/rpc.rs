//! JSON-RPC 2.0 envelope types for the named-pipe control plane.
//!
//! Framing is newline-delimited JSON (one message per line); see
//! `flowlens-ipc`. These types are the shared grammar between service and
//! every client.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Standard JSON-RPC 2.0 error codes plus our application range (>= -32000).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RpcErrorCode(pub i32);

impl RpcErrorCode {
    pub const PARSE_ERROR: Self = Self(-32700);
    pub const INVALID_REQUEST: Self = Self(-32600);
    pub const METHOD_NOT_FOUND: Self = Self(-32601);
    pub const INVALID_PARAMS: Self = Self(-32602);
    pub const INTERNAL_ERROR: Self = Self(-32603);
    pub const APP_ERROR: Self = Self(-32000);
}

/// JSON-RPC request. A request without an `id` is a notification: the service
/// processes it but MUST NOT answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcRequest {
    pub jsonrpc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    pub method: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

impl RpcRequest {
    pub fn call(id: u64, method: &str, params: Option<Value>) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            id: Some(id),
            method: method.into(),
            params,
        }
    }

    pub fn notification(method: &str, params: Option<Value>) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            id: None,
            method: method.into(),
            params,
        }
    }

    /// True when the sender expects no response.
    pub fn is_notification(&self) -> bool {
        self.id.is_none()
    }
}

/// JSON-RPC error body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcErrorBody {
    pub code: RpcErrorCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

impl RpcErrorBody {
    pub fn new(code: RpcErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
        }
    }

    pub fn method_not_found(method: &str) -> Self {
        Self::new(
            RpcErrorCode::METHOD_NOT_FOUND,
            format!("method not found: {method}"),
        )
    }
}

/// JSON-RPC response: exactly one of result/error, and the echoed request id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RpcResponse {
    pub jsonrpc: String,
    pub id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<RpcErrorBody>,
}

impl RpcResponse {
    pub fn ok(id: u64, result: Value) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            id: Some(id),
            result: Some(result),
            error: None,
        }
    }

    pub fn err(id: Option<u64>, error: RpcErrorBody) -> Self {
        Self {
            jsonrpc: "2.0".into(),
            id,
            result: None,
            error: Some(error),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notification_roundtrip_has_no_id() {
        let req = RpcRequest::notification("shutdown", None);
        let json = serde_json::to_string(&req).unwrap();
        assert!(!json.contains("\"id\""));
        let back: RpcRequest = serde_json::from_str(&json).unwrap();
        assert!(back.is_notification());
    }

    #[test]
    fn response_result_and_error_are_exclusive() {
        let ok = RpcResponse::ok(1, serde_json::json!({}));
        let json = serde_json::to_string(&ok).unwrap();
        assert!(!json.contains("\"error\""));
        let err = RpcResponse::err(Some(2), RpcErrorBody::method_not_found("nope"));
        let json = serde_json::to_string(&err).unwrap();
        assert!(!json.contains("\"result\""));
    }

    proptest::proptest! {
        #[test]
        fn request_roundtrips_arbitrary_ids(id in 0u64..=1_000) {
            let req = RpcRequest::call(id, "ping", Some(serde_json::json!({"x": 1})));
            let json = serde_json::to_string(&req).unwrap();
            let back: RpcRequest = serde_json::from_str(&json).unwrap();
            assert_eq!(back, req);
        }
    }
}
