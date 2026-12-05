//! Client-side result validator (reverse-engineering §9.8, `sub_48D4B0` /
//! `sub_48D840`).
//!
//! When FlowLens acts as an MCP *client* (the UI role in §11.1), it validates
//! every tool result envelope before trusting it:
//!
//! - `resultType` must be `"complete"`.
//! - `_meta` must be present.
//! - `serverInfo.name` must be a string.
//! - `ttlMs` and `cacheScope` fields are **rejected** (the reference server
//!   never emits them; their presence indicates a non-conformant peer).
//!
//! On failure the client surfaces
//! `"<tool> returned a result that does not match its output schema."`
//! (`0xae3270`) — used verbatim for `diagnose_capture`.

use serde_json::Value;

use crate::errors::{REJECTED_CACHE_SCOPE_FIELD, REJECTED_TTL_FIELD, SCHEMA_MISMATCH_PREFIX};
use crate::json_rpc::{META_SERVER_INFO, RESULT_TYPE_COMPLETE};

/// Why a result envelope failed client-side validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationError {
    /// `resultType` missing or not `"complete"`.
    BadResultType,
    /// `_meta` missing.
    MissingMeta,
    /// `_meta.serverInfo.name` missing or not a string.
    BadServerInfoName,
    /// `ttlMs` field present (rejected, §9.8).
    RejectedTtlMs,
    /// `cacheScope` field present (rejected, §9.8).
    RejectedCacheScope,
}

impl std::fmt::Display for ValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ValidationError::BadResultType => write!(f, "resultType is not \"complete\""),
            ValidationError::MissingMeta => write!(f, "_meta is missing"),
            ValidationError::BadServerInfoName => write!(f, "serverInfo.name is not a string"),
            ValidationError::RejectedTtlMs => write!(f, "ttlMs is not allowed"),
            ValidationError::RejectedCacheScope => write!(f, "cacheScope is not allowed"),
        }
    }
}

/// Validate a `tools/call` result envelope per §9.8.
///
/// `result` is the `result` object of the JSON-RPC response (the one that
/// carries `_meta`, `resultType`, `content`, `structuredContent`, `isError`).
/// `tool_name` is used only to build the §9.8 mismatch message.
pub fn validate_tool_result(result: &Value, tool_name: &str) -> Result<(), String> {
    // Reject ttlMs / cacheScope first (§9.8: client refuses these fields).
    if result.get(REJECTED_TTL_FIELD).is_some() {
        return Err(schema_mismatch(tool_name));
    }
    if result.get(REJECTED_CACHE_SCOPE_FIELD).is_some() {
        return Err(schema_mismatch(tool_name));
    }

    // resultType must be "complete".
    let rt = result.get("resultType").and_then(|v| v.as_str());
    if rt != Some(RESULT_TYPE_COMPLETE) {
        return Err(schema_mismatch(tool_name));
    }

    // _meta must be present with serverInfo.name as a string.
    let meta = result.get("_meta");
    let name_ok = meta
        .and_then(|m| m.get(META_SERVER_INFO))
        .and_then(|s| s.get("name"))
        .and_then(|v| v.as_str())
        .is_some();
    if meta.is_none() || !name_ok {
        return Err(schema_mismatch(tool_name));
    }

    Ok(())
}

/// Build the §9.8 schema-mismatch message: `"<tool> returned a result that
/// does not match its output schema."`
pub fn schema_mismatch(tool_name: &str) -> String {
    format!("{}{}", tool_name, SCHEMA_MISMATCH_PREFIX)
}

/// Structured-content shape check for `tools/call` (§9.8 / `sub_49A1A0`):
/// requires `content[0].type == "text"`, `structuredContent` object, and
/// `isError == false`.
pub fn validate_content_envelope(result: &Value) -> Result<(), ValidationError> {
    let content = result.get("content").and_then(|c| c.as_array());
    let first_ok = content
        .and_then(|c| c.first())
        .and_then(|item| item.get("type"))
        .and_then(|t| t.as_str())
        == Some("text");
    if !first_ok {
        return Err(ValidationError::BadResultType);
    }
    if !result
        .get("structuredContent")
        .map(|s| s.is_object())
        .unwrap_or(false)
    {
        return Err(ValidationError::BadResultType);
    }
    if result.get("isError").and_then(|v| v.as_bool()) != Some(false) {
        return Err(ValidationError::BadResultType);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn good_result() -> Value {
        json!({
            "content": [{"type": "text", "text": "{}"}],
            "structuredContent": {"capturing": true},
            "isError": false,
            "resultType": "complete",
            "_meta": {"io.modelcontextprotocol/serverInfo": {"name": "HTTP Debugger", "version": "1.0"}}
        })
    }

    #[test]
    fn test_valid_result_passes() {
        assert!(validate_tool_result(&good_result(), "diagnose_capture").is_ok());
    }

    #[test]
    fn test_ttl_ms_rejected() {
        let mut r = good_result();
        r["ttlMs"] = json!(5000);
        let err = validate_tool_result(&r, "diagnose_capture").unwrap_err();
        assert_eq!(
            err,
            "diagnose_capture returned a result that does not match its output schema."
        );
    }

    #[test]
    fn test_cache_scope_rejected() {
        let mut r = good_result();
        r["cacheScope"] = json!("session");
        assert!(validate_tool_result(&r, "get_capture_status").is_err());
    }

    #[test]
    fn test_bad_result_type_rejected() {
        let mut r = good_result();
        r["resultType"] = json!("partial");
        assert!(validate_tool_result(&r, "diagnose_capture").is_err());
    }

    #[test]
    fn test_missing_meta_rejected() {
        let mut r = good_result();
        r.as_object_mut().unwrap().remove("_meta");
        assert!(validate_tool_result(&r, "diagnose_capture").is_err());
    }

    #[test]
    fn test_content_envelope() {
        assert!(validate_content_envelope(&good_result()).is_ok());
        let mut bad = good_result();
        bad["isError"] = json!(true);
        assert!(validate_content_envelope(&bad).is_err());
    }
}
