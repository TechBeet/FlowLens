//! Client-side `_meta` construction (reverse-engineering §9.6, `sub_48C8E0`).
//!
//! When FlowLens acts as an MCP *client* (UI role, §11.1), it builds the
//! `_meta` block that advertises its protocol version, client info, and
//! client capabilities:
//!
//! ```json
//! { "_meta": {
//!     "io.modelcontextprotocol/protocolVersion": "2026-07-28",
//!     "io.modelcontextprotocol/clientInfo":       { "name": "...", "version": "..." },
//!     "io.modelcontextprotocol/clientCapabilities": {...}
//! } }
//! ```
//!
//! Key addresses (§9.6): clientCapabilities `0xad2b20`, clientInfo
//! `0xad2b4c`/`0xad3364`, clientCapabilities `0xad3388`.

use serde_json::{json, Value};

use crate::json_rpc::{
    LATEST_PROTOCOL_VERSION, META_CLIENT_CAPABILITIES, META_CLIENT_INFO, META_PROTOCOL_VERSION,
};

/// Build the client `_meta` block (§9.6).
///
/// `client_name` / `client_version` populate `clientInfo`;
/// `capabilities` is the client's capability object (may be empty).
pub fn build_client_meta(
    client_name: &str,
    client_version: &str,
    capabilities: Value,
) -> Value {
    json!({
        META_PROTOCOL_VERSION: LATEST_PROTOCOL_VERSION,
        META_CLIENT_INFO: { "name": client_name, "version": client_version },
        META_CLIENT_CAPABILITIES: capabilities,
    })
}

/// Wrap `params` in a full request `_meta` envelope (§9.6): the returned
/// object is `{ "_meta": <client meta> }` merged with the caller's params.
pub fn with_client_meta(params: Value, client_meta: Value) -> Value {
    let mut obj = match params {
        Value::Object(m) => m,
        _ => serde_json::Map::new(),
    };
    obj.insert("_meta".to_string(), client_meta);
    Value::Object(obj)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_client_meta_shape() {
        let meta = build_client_meta("flowlens-ui", "0.1.0", json!({}));
        assert_eq!(meta[META_PROTOCOL_VERSION], LATEST_PROTOCOL_VERSION);
        assert_eq!(meta[META_CLIENT_INFO]["name"], "flowlens-ui");
        assert_eq!(meta[META_CLIENT_INFO]["version"], "0.1.0");
        assert!(meta.get(META_CLIENT_CAPABILITIES).is_some());
    }

    #[test]
    fn test_with_client_meta_merges() {
        let params = json!({ "protocolVersion": "2026-07-28" });
        let meta = build_client_meta("ui", "1.0", json!({ "roots": {} }));
        let merged = with_client_meta(params, meta);
        assert_eq!(merged["protocolVersion"], "2026-07-28");
        assert_eq!(merged["_meta"][META_CLIENT_INFO]["name"], "ui");
    }
}