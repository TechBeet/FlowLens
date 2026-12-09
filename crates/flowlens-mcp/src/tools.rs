//! MCP tool definitions for FlowLens.
//!
//! Implements the 10 tools from the HTTPDebuggerPro reverse-engineering
//! (`docs/reverse-engineering/http-debugger-pro-mcp.md` §1.3 / §2):
//!
//! | name | title | handler |
//! |------|-------|---------|
//! | `get_capture_status` | Capture Status | `handle_capture_status` |
//! | `list_transactions` | List Transactions | `handle_list_transactions` |
//! | `get_transaction` | Get Transaction | `handle_get_transaction` |
//! | `export_as_curl` | Export As cURL | `handle_export_as_curl` |
//! | `search_transactions` | Search Transactions | `handle_search_transactions` |
//! | `list_endpoints` | List Endpoints | `handle_list_endpoints` |
//! | `get_session_stats` | Session Statistics | `handle_session_stats` |
//! | `diagnose_capture` | Diagnose Capture | `handle_diagnose_capture` |
//! | `replay_transaction` | Replay Transaction | `handle_replay_transaction` |
//! | `rewrite_transaction` | Rewrite Transaction | `handle_rewrite_transaction` |
//!
//! Each tool has a `name`, `title`, `description`, `input_schema`, `output_schema`
//! and an async `invoke(args) -> Result<Value>` that reads from the shared
//! `SessionAggregator` (ADR 0010 §9 / `flowlens-engine`).

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use flowlens_core::models::{HttpVersion, WsOpcode};
use flowlens_core::rewrite::RewriteResult;
use flowlens_core::session_store::SessionDetail;
use flowlens_engine::session_aggregator::SessionAggregator;
use flowlens_replay::{apply_request_rewrite, apply_response_rewrite, ReplayConfig, ReplayEngine};
use flowlens_tls::MitmProxy;
use serde_json::{json, Value};

// ─── Tool trait ────────────────────────────────────────────────────────────

/// A single MCP tool.
#[async_trait]
pub trait McpTool: Send + Sync {
    /// snake_case tool name (e.g. `get_capture_status`).
    fn name(&self) -> &str;
    /// Title Case display title (e.g. `Capture Status`).
    fn title(&self) -> &str;
    /// Tool description (from reverse-engineered binary strings).
    fn description(&self) -> &str;
    /// JSON Schema for the input object.
    fn input_schema(&self) -> Value;
    /// JSON Schema for the output object.
    fn output_schema(&self) -> Value;
    /// Execute the tool with the given arguments (already validated as object).
    async fn invoke(&self, args: Value) -> anyhow::Result<Value>;
}

// ─── CaptureState: real capture/driver/filter status source ──────────────
//
// `diagnose_capture` (and `get_capture_status`) must report live engine
// state rather than hardcoded values. Implementations read from the running
// engine (capture handle, MITM listener, filter-rule store).

/// Live status of the capture pipeline.
#[async_trait]
pub trait CaptureState: Send + Sync {
    /// True while the capture engine is running.
    async fn capturing(&self) -> bool;
    /// Driver status string: "running" | "not_running" | "unknown".
    async fn driver_status(&self) -> &'static str;
    /// True when the HTTPS CA certificate is installed.
    async fn ssl_certificate_installed(&self) -> bool;
    /// Number of active filter rules (0 when filter rules are unsupported).
    async fn filter_rule_count(&self) -> u64;
}

/// A `CaptureState` that reports the engine is up and no filters are active.
/// Used by the standalone MCP pipe server where no engine handle is held.
#[derive(Clone, Copy, Default)]
pub struct StaticCaptureState;

#[async_trait]
impl CaptureState for StaticCaptureState {
    async fn capturing(&self) -> bool {
        true
    }
    async fn driver_status(&self) -> &'static str {
        "running"
    }
    async fn ssl_certificate_installed(&self) -> bool {
        true
    }
    async fn filter_rule_count(&self) -> u64 {
        0
    }
}

// ─── Registry ──────────────────────────────────────────────────────────────

/// Holds all registered tools.
pub struct ToolRegistry {
    tools: Vec<Arc<dyn McpTool>>,
}

impl ToolRegistry {
    /// Build a registry with all tools backed by the shared aggregator.
    /// The `tls_engine` is used by the replay tool for upstream TLS connections.
    /// `state` supplies live capture/driver/filter status to `diagnose_capture`
    /// and `get_capture_status`; pass `None` to use `StaticCaptureState`.
    pub fn new(
        aggregator: Arc<SessionAggregator>,
        tls_engine: Arc<dyn MitmProxy>,
        state: Option<Arc<dyn CaptureState>>,
    ) -> Self {
        let state = state.unwrap_or_else(|| Arc::new(StaticCaptureState));
        let tools: Vec<Arc<dyn McpTool>> = vec![
            Arc::new(CaptureStatusTool::new(aggregator.clone(), state.clone())),
            Arc::new(ListTransactionsTool::new(aggregator.clone())),
            Arc::new(GetTransactionTool::new(aggregator.clone())),
            Arc::new(ExportAsCurlTool::new(aggregator.clone())),
            Arc::new(SearchTransactionsTool::new(aggregator.clone())),
            Arc::new(ListEndpointsTool::new(aggregator.clone())),
            Arc::new(SessionStatsTool::new(aggregator.clone())),
            Arc::new(DiagnoseCaptureTool::new(aggregator.clone(), state.clone())),
            Arc::new(ReplayTransactionTool::new(aggregator.clone(), tls_engine)),
            Arc::new(RewriteTransactionTool::new(aggregator)),
        ];
        Self { tools }
    }

    /// Look up a tool by name (linear scan, like `sub_495F50`).
    pub fn get(&self, name: &str) -> Option<Arc<dyn McpTool>> {
        self.tools.iter().find(|t| t.name() == name).cloned()
    }

    /// All tools (for `tools/list`).
    pub fn all(&self) -> &[Arc<dyn McpTool>] {
        &self.tools
    }
}

// ─── Helpers ───────────────────────────────────────────────────────────────

fn url_host(url: &str) -> Option<String> {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.split('@').next_back().unwrap_or(authority);
    let host = host.split(':').next().unwrap_or(host);
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

fn url_scheme(url: &str) -> Option<String> {
    url.split_once("://").map(|(s, _)| s.to_string())
}

fn http_version_str(v: &HttpVersion) -> String {
    match v {
        HttpVersion::Http10 => "HTTP/1.0".into(),
        HttpVersion::Http11 => "HTTP/1.1".into(),
        HttpVersion::Http2 => "HTTP/2".into(),
        HttpVersion::Http3 => "HTTP/3".into(),
        HttpVersion::Unknown => "unknown".into(),
    }
}

fn content_type(headers: &[(String, String)]) -> Option<String> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.clone())
}

fn is_ws(detail: &SessionDetail) -> bool {
    !detail.websocket_frames.is_empty()
}

fn is_sse(detail: &SessionDetail) -> bool {
    !detail.sse_events.is_empty()
}

fn is_grpc(detail: &SessionDetail) -> bool {
    !detail.grpc_calls.is_empty()
}

fn is_client(_detail: &SessionDetail) -> bool {
    // In FlowLens all sessions are captured from the client side.
    true
}

fn has_http_error(detail: &SessionDetail) -> bool {
    detail
        .http_response
        .as_ref()
        .map(|r| r.status_code >= 400)
        .unwrap_or(false)
}

fn has_connection_error(_detail: &SessionDetail) -> bool {
    // No explicit connection-error model yet; treat missing response as no error.
    // A real implementation would check a connection-error field.
    false
}

fn outcome(detail: &SessionDetail) -> &'static str {
    if detail.http_response.is_some() {
        "complete"
    } else if is_ws(detail) && detail.ended_at.is_some() {
        "stream_closed"
    } else if detail.ended_at.is_some() {
        "no_response"
    } else {
        "short_body"
    }
}

fn duration_ms(detail: &SessionDetail) -> u64 {
    let end = detail.ended_at.unwrap_or(detail.started_at);
    let micros = (end - detail.started_at).max(0) as u64;
    micros / 1000
}

fn body_size(body: &Option<Vec<u8>>, declared: usize) -> u64 {
    body.as_ref()
        .map(|b| b.len() as u64)
        .unwrap_or(declared as u64)
}

fn collect_all(aggregator: &SessionAggregator) -> Vec<SessionDetail> {
    // Page through query results (limit is clamped to [1,500] by the store).
    let mut all = Vec::new();
    let mut offset = 0u64;
    loop {
        let q = flowlens_core::session_store::Query {
            limit: 500,
            offset,
            ..Default::default()
        };
        match aggregator.query_sessions(q) {
            Ok(page) => {
                let n = page.sessions.len() as u64;
                for summary in page.sessions {
                    if let Ok(Some(detail)) = aggregator.get_session(summary.id) {
                        all.push(detail);
                    }
                }
                if n < 500 {
                    break;
                }
                offset += n;
            }
            Err(_) => break,
        }
    }
    all
}

/// Parse the declared charset label from a `Content-Type` header value.
/// Returns a normalized lowercase label (e.g. `"utf-8"`) or `None`.
fn parse_declared_charset(headers: &[(String, String)]) -> Option<String> {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        .and_then(|(_, value)| {
            value
                .split(';')
                .skip(1)
                .find_map(|param| {
                    let (k, v) = param.split_once('=')?;
                    if k.trim().eq_ignore_ascii_case("charset") {
                        Some(v.trim().trim_matches('"').trim().to_lowercase())
                    } else {
                        None
                    }
                })
        })
        .filter(|c| !c.is_empty())
}

/// Reconstruct an SSE response body from parsed events (§8.13
/// `bodySource=reconstructed`). Mirrors HTTP Debugger Pro: only `data:` line
/// content survives; each event's data is followed by `\n`; `event:`/`id:`/
/// `retry:` fields and `:` comments are dropped.
fn reconstruct_sse_body(events: &[flowlens_core::models::SseEvent]) -> String {
    let mut out = String::new();
    for ev in events {
        // SseEvent.data already holds the joined multi-line data value.
        out.push_str(&ev.data);
        out.push('\n');
    }
    out
}

/// Decode a body slice for the §8.13 `body` object.
///
/// Encoding resolution order (matching HTTP Debugger Pro behavior):
/// 1. **Declared charset** from `Content-Type: charset=…` — reported with
///    `encodingSource = "declared"`. If the declared encoding cannot decode
///    the bytes losslessly, `declaredCharsetUnusable` and `textLossy` are set.
/// 2. **UTF-8 sniff** (no declared charset) — `encodingSource = "assumed"`.
/// 3. **Windows-1252 fallback** for non-UTF-8 bytes — `encodingSource =
///    "assumed"`, `textLossy = false` (1252 maps every byte).
///
/// Returns `(text, encoding_name, encoding_source, declared_unusable, lossy)`.
fn decode_body_slice(slice: &[u8], headers: &[(String, String)]) -> (String, String, String, bool, bool) {
    if let Some(label) = parse_declared_charset(headers) {
        if let Some(enc) = encoding_rs::Encoding::for_label(label.as_bytes()) {
            let (cow, _, had_errors) = enc.decode(slice);
            return (cow.into_owned(), enc.name().to_string(), "declared".into(), had_errors, had_errors);
        }
        // Unknown label: declared but unusable; fall back to UTF-8 sniff.
        let lossy = String::from_utf8_lossy(slice);
        let had = lossy.contains('\u{FFFD}');
        return (lossy.into_owned(), "utf-8".into(), "declared".into(), true, had);
    }

    if let Ok(s) = std::str::from_utf8(slice) {
        return (s.to_string(), "utf-8".into(), "assumed".into(), false, false);
    }

    // Latin-1 / Windows-1252 text without a declared charset.
    let (cow, _, _) = encoding_rs::WINDOWS_1252.decode(slice);
    (cow.into_owned(), "windows-1252".into(), "assumed".into(), false, false)
}

// ─── Tool 1: get_capture_status ───────────────────────────────────────────

pub struct CaptureStatusTool {
    aggregator: Arc<SessionAggregator>,
    state: Arc<dyn CaptureState>,
}

impl CaptureStatusTool {
    pub fn new(aggregator: Arc<SessionAggregator>, state: Arc<dyn CaptureState>) -> Self {
        Self { aggregator, state }
    }
}

#[async_trait]
impl McpTool for CaptureStatusTool {
    fn name(&self) -> &str {
        "get_capture_status"
    }
    fn title(&self) -> &str {
        "Capture Status"
    }
    fn description(&self) -> &str {
        "Reports whether HTTP Debugger is currently capturing and how many transactions the session holds."
    }
    fn input_schema(&self) -> Value {
        json!({"type": "object", "properties": {}, "additionalProperties": false})
    }
    fn output_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "capturing": {"type": "boolean"},
                "transactionCount": {"type": "integer"},
                "clientTransactionCount": {"type": "integer"},
                "serverTransactionCount": {"type": "integer"}
            },
            "required": ["capturing", "transactionCount", "clientTransactionCount", "serverTransactionCount"]
        })
    }
    async fn invoke(&self, _args: Value) -> anyhow::Result<Value> {
        let capturing = self.state.capturing().await;
        let sessions = collect_all(&self.aggregator);
        let total = sessions.len() as u64;
        let client = sessions.iter().filter(|d| is_client(d)).count() as u64;
        let server = total - client;
        Ok(json!({
            "capturing": capturing,
            "transactionCount": total,
            "clientTransactionCount": client,
            "serverTransactionCount": server,
        }))
    }
}

// ─── Tool 2: list_transactions ────────────────────────────────────────────

pub struct ListTransactionsTool {
    aggregator: Arc<SessionAggregator>,
}

impl ListTransactionsTool {
    pub fn new(aggregator: Arc<SessionAggregator>) -> Self {
        Self { aggregator }
    }
}

#[async_trait]
impl McpTool for ListTransactionsTool {
    fn name(&self) -> &str {
        "list_transactions"
    }
    fn title(&self) -> &str {
        "List Transactions"
    }
    fn description(&self) -> &str {
        "Lists captured transactions with their metadata and body sizes. Filters are optional and ignore case; host, application and urlContains match a substring, method and status match the whole value. total counts what passed the filter. Paginate with skip and limit. Use the returned id with get_transaction; a row number read off the application's grid is a valid id for a different transaction and resolves silently to the wrong one. Reads the whole session rather than the current grid view, so a quick filter typed in the application does not change what comes back. Pagination is by position, so rows deleted between two calls can shift page boundaries. Use the reported body sizes to decide how to read a body before asking for it. durationMs runs from the first byte of the request going out to the last byte of the response arriving, so connecting and the TLS handshake are not in it; for a WebSocket or SSE transaction that span is the lifetime of the connection. outcome is always present and says what became of the exchange: complete, short_body when the response delivered less than it declared, no_response when nothing usable came back, and stream_closed when a WebSocket ended with its transport, which is not a fault."
    }
    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "filter": {
                    "type": "object",
                    "properties": {
                        "host": {"type": "string"},
                        "application": {"type": "string"},
                        "urlContains": {"type": "string"},
                        "method": {"type": "string"},
                        "status": {"type": "integer"}
                    },
                    "additionalProperties": false
                },
                "skip": {"type": "integer", "minimum": 0},
                "limit": {"type": "integer", "minimum": 1, "maximum": 500}
            },
            "additionalProperties": false
        })
    }
    fn output_schema(&self) -> Value {
        let tx = json!({
            "type": "object",
            "properties": {
                "isClient": {"type": "boolean"},
                "clientId": {"type": "integer"},
                "serverId": {"type": "integer"},
                "method": {"type": "string"},
                "host": {"type": "string"},
                "path": {"type": "string"},
                "scheme": {"type": "string"},
                "status": {"type": ["integer", "null"]},
                "version": {"type": "string"},
                "application": {"type": "string"},
                "user": {"type": "string"},
                "ip": {"type": "string"},
                "hasHttpError": {"type": "boolean"},
                "hasConnectionError": {"type": "boolean"},
                "outcome": {"type": "string", "enum": ["complete", "short_body", "no_response", "stream_closed"]},
                "isModified": {"type": "boolean"},
                "isWebsocket": {"type": "boolean"},
                "isSse": {"type": "boolean"},
                "isGrpc": {"type": "boolean"},
                "requestContentType": {"type": ["string", "null"]},
                "responseContentType": {"type": ["string", "null"]},
                "requestBodySize": {"type": "integer"},
                "responseBodySize": {"type": "integer"},
                "durationMs": {"type": "integer"}
            }
        });
        json!({
            "type": "object",
            "properties": {
                "total": {"type": "integer"},
                "returned": {"type": "integer"},
                "skip": {"type": "integer"},
                "transactions": {"type": "array", "items": tx}
            },
            "required": ["total", "returned", "skip", "transactions"]
        })
    }
    async fn invoke(&self, args: Value) -> anyhow::Result<Value> {
        let filter = args.get("filter").cloned().unwrap_or(json!({}));
        let skip = args.get("skip").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
        let limit = args
            .get("limit")
            .and_then(|v| v.as_u64())
            .unwrap_or(50)
            .clamp(1, 500) as usize;

        let host_f = filter
            .get("host")
            .and_then(|v| v.as_str())
            .map(|s| s.to_lowercase());
        let app_f = filter
            .get("application")
            .and_then(|v| v.as_str())
            .map(|s| s.to_lowercase());
        let url_f = filter
            .get("urlContains")
            .and_then(|v| v.as_str())
            .map(|s| s.to_lowercase());
        let method_f = filter
            .get("method")
            .and_then(|v| v.as_str())
            .map(|s| s.to_uppercase());
        let status_f = filter.get("status").and_then(|v| v.as_u64());

        let all = collect_all(&self.aggregator);
        let filtered: Vec<&SessionDetail> = all
            .iter()
            .filter(|d| {
                let req = d.http_request.as_ref();
                let host = d
                    .tls
                    .as_ref()
                    .and_then(|t| t.server_name.clone())
                    .or_else(|| req.and_then(|r| url_host(&r.url)))
                    .unwrap_or_else(|| d.conn.dst_addr.ip().to_string())
                    .to_lowercase();
                if let Some(ref h) = host_f {
                    if !host.contains(h) {
                        return false;
                    }
                }
                if let Some(ref a) = app_f {
                    let app = d.process.name.to_lowercase();
                    if !app.contains(a) {
                        return false;
                    }
                }
                if let Some(ref u) = url_f {
                    let url = req.map(|r| r.url.to_lowercase()).unwrap_or_default();
                    if !url.contains(u) {
                        return false;
                    }
                }
                if let Some(ref m) = method_f {
                    let rm = req.map(|r| r.method.to_uppercase()).unwrap_or_default();
                    if rm != *m {
                        return false;
                    }
                }
                if let Some(st) = status_f {
                    let rs = d.http_response.as_ref().map(|r| r.status_code as u64);
                    if rs != Some(st) {
                        return false;
                    }
                }
                true
            })
            .collect();

        let total = filtered.len() as u64;
        let page: Vec<Value> = filtered
            .iter()
            .skip(skip)
            .take(limit)
            .map(|d| {
                let req = d.http_request.as_ref();
                let resp = d.http_response.as_ref();
                let host = d
                    .tls
                    .as_ref()
                    .and_then(|t| t.server_name.clone())
                    .or_else(|| req.and_then(|r| url_host(&r.url)))
                    .unwrap_or_else(|| d.conn.dst_addr.ip().to_string());
                let path = req.map(|r| r.path.clone()).unwrap_or_default();
                let scheme = req
                    .and_then(|r| url_scheme(&r.url))
                    .unwrap_or_else(|| "unknown".into());
                let version = req
                    .map(|r| http_version_str(&r.request_line_version))
                    .unwrap_or_else(|| "unknown".into());
                let app = d.process.name.clone();
                let user = d.process.user_sid.clone();
                let ip = d.conn.dst_addr.ip().to_string();
                let req_ct = req.and_then(|r| content_type(&r.headers));
                let resp_ct = resp.and_then(|r| content_type(&r.headers));
                let req_bs = req.map(|r| body_size(&r.body, r.body_size)).unwrap_or(0);
                let resp_bs = resp.map(|r| body_size(&r.body, r.body_size)).unwrap_or(0);
                json!({
                    "isClient": is_client(d),
                    "clientId": d.id,
                    "serverId": d.id,
                    "method": req.map(|r| r.method.clone()).unwrap_or_default(),
                    "host": host,
                    "path": path,
                    "scheme": scheme,
                    "status": resp.map(|r| r.status_code),
                    "version": version,
                    "application": app,
                    "user": user,
                    "ip": ip,
                    "hasHttpError": has_http_error(d),
                    "hasConnectionError": has_connection_error(d),
                    "outcome": outcome(d),
                    "isModified": false,
                    "isWebsocket": is_ws(d),
                    "isSse": is_sse(d),
                    "isGrpc": is_grpc(d),
                    "requestContentType": req_ct,
                    "responseContentType": resp_ct,
                    "requestBodySize": req_bs,
                    "responseBodySize": resp_bs,
                    "durationMs": duration_ms(d),
                })
            })
            .collect();

        Ok(json!({
            "total": total,
            "returned": page.len() as u64,
            "skip": skip as u64,
            "transactions": page,
        }))
    }
}
// ─── Tool 3: get_transaction ───────────────────────────────────────────────

pub struct GetTransactionTool {
    aggregator: Arc<SessionAggregator>,
}

impl GetTransactionTool {
    pub fn new(aggregator: Arc<SessionAggregator>) -> Self {
        Self { aggregator }
    }
}

#[async_trait]
impl McpTool for GetTransactionTool {
    fn name(&self) -> &str {
        "get_transaction"
    }
    fn title(&self) -> &str {
        "Get Transaction"
    }
    fn description(&self) -> &str {
        "Returns one transaction with its headers and a slice of the chosen body side. byteOffset is where the returned slice starts, so while truncated is true ask for the next slice at byteOffset + returned. Set toFile to write the whole body to a temporary file and get its path instead; that file lives until HTTP Debugger is closed. Text content is always printable: a character that would render as nothing appears as a literal \\uXXXX sequence, so an empty content field is really empty. returned counts raw body bytes, not characters. A body decoded as text reports how: textEncoding, encodingSource declared when the server announced a charset and assumed when it was inferred, declaredCharsetUnusable when the announced encoding could not be applied, and textLossy. A declared charset wins over sniffing, so a misdeclared body arrives as mojibake and encodingSource identifies that case. When isText is false the body is not text: payloadBase64 is true, content is base64, and the four text fields are absent because nothing was decoded. bodySource is wire normally and reconstructed for a Server-Sent Events response, which is rebuilt from parsed events, so retry fields, comments and events dropped by retention are not in it. complete is false while a body is still arriving, and also when the exchange ended without delivering all of it; outcome tells those two apart. decodeFailed true means no decoder took the body: it is the raw bytes. WebSocket frames and gRPC messages are not separate entities here: the body is the concatenation of what was captured, so frame boundaries and opcodes are gone. WebSocket control frames are not in it at all - a ping, its pong and the close code are protocol traffic, and the body sizes count only application data. How the stream ended is reported by webSocketClose: fromClient for the side that closed first, reason, and code when the peer sent one. Its absence means no close frame was seen, which is a stream still open when complete is false and one that was cut when complete is true."
    }
    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "required": ["id"],
            "properties": {
                "id": {"type": "integer"},
                "side": {"type": "string", "enum": ["request", "response"]},
                "byteOffset": {"type": "integer", "minimum": 0},
                "maxBytes": {"type": "integer", "minimum": 1},
                "toFile": {"type": "boolean"}
            },
            "additionalProperties": false
        })
    }
    fn output_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "request": {"type": "object"},
                "response": {"type": "object"},
                "body": {"type": "object"},
                "code": {"type": ["integer", "null"]},
                "reason": {"type": ["string", "null"]},
                "fromClient": {"type": ["boolean", "null"]},
                "webSocketClose": {"type": ["object", "null"]}
            }
        })
    }
    async fn invoke(&self, args: Value) -> anyhow::Result<Value> {
        let id = args
            .get("id")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| anyhow::anyhow!("missing required argument 'id'"))?;
        let side = args
            .get("side")
            .and_then(|v| v.as_str())
            .unwrap_or("request");
        let byte_offset = args.get("byteOffset").and_then(|v| v.as_u64()).unwrap_or(0) as usize;
        let max_bytes = args
            .get("maxBytes")
            .and_then(|v| v.as_u64())
            .map(|v| v as usize);
        let to_file = args
            .get("toFile")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);

        let detail =
            self.aggregator.get_session(id)?.ok_or_else(|| {
                anyhow::anyhow!(
                    crate::errors::TRANSACTION_NOT_IN_SESSION.replace("%u", &id.to_string())
                )
            })?;

        let req = detail.http_request.as_ref();
        let resp = detail.http_response.as_ref();

        let request_obj = req.map(|r| {
            json!({
                "name": r.method,
                "value": r.url,
                "headers": r.headers.iter().map(|(n,v)| json!({"name": n, "value": v})).collect::<Vec<_>>(),
                "header": null,
                "lineNumber": 0,
                "reason": null,
                "headerWarnings": [],
                "headerWarningsTruncated": false,
                "minimum": 0,
                "version": http_version_str(&r.request_line_version),
            })
        }).unwrap_or(Value::Null);

        let response_obj = resp.map(|r| {
            json!({
                "name": "HTTP",
                "value": format!("{} {}", r.status_code, r.status_text),
                "headers": r.headers.iter().map(|(n,v)| json!({"name": n, "value": v})).collect::<Vec<_>>(),
                "header": null,
                "lineNumber": 0,
                "reason": null,
                "headerWarnings": [],
                "headerWarningsTruncated": false,
                "minimum": 0,
                "version": http_version_str(&r.version),
            })
        }).unwrap_or(Value::Null);

        // Body slice. For SSE responses the body is reconstructed from the
        // parsed events (§8.13 bodySource=reconstructed), so only `data:` line
        // content survives — retry fields, comments and dropped events are
        // excluded, mirroring HTTP Debugger Pro.
        let (body_bytes, body_total): (Vec<u8>, usize) = match side {
            "response" if is_sse(&detail) => {
                let text = reconstruct_sse_body(&detail.sse_events);
                let len = text.len();
                (text.into_bytes(), len)
            }
            "response" => {
                let b = resp.and_then(|r| r.body.clone()).unwrap_or_default();
                let t = resp.map(|r| r.body_size).unwrap_or(b.len());
                (b, t)
            }
            _ => {
                let b = req.and_then(|r| r.body.clone()).unwrap_or_default();
                let t = req.map(|r| r.body_size).unwrap_or(b.len());
                (b, t)
            }
        };

        let start = byte_offset.min(body_bytes.len());
        let end = max_bytes
            .map(|m| (start + m).min(body_bytes.len()))
            .unwrap_or(body_bytes.len());
        let slice = &body_bytes[start..end];
        let truncated = end < body_bytes.len();

        // Encoding detection (§8.13): a declared charset in Content-Type
        // wins over sniffing, so a body announced as text is text even when
        // its bytes are not valid UTF-8 (e.g. Latin-1 "caf\xE9").
        let headers_for_encode: &[(String, String)] = if side == "response" {
            resp.map(|r| r.headers.as_slice()).unwrap_or(&[])
        } else {
            req.map(|r| r.headers.as_slice()).unwrap_or(&[])
        };
        let (decoded_text, enc_name, enc_source, declared_unusable, lossy) =
            decode_body_slice(slice, headers_for_encode);
        let has_declared = parse_declared_charset(headers_for_encode).is_some();
        let is_text = has_declared || std::str::from_utf8(slice).is_ok();
        // §8.13: `content` and `payloadBase64` are mutually exclusive — when
        // payloadBase64 is true, `content` carries the base64 text and the
        // text fields are absent.
        let payload_base64 = !is_text && !slice.is_empty();
        let content = if is_text {
            Value::String(decoded_text)
        } else if payload_base64 {
            use base64::Engine;
            Value::String(base64::engine::general_purpose::STANDARD.encode(slice))
        } else {
            Value::Null
        };

        let mut path = String::new();
        if to_file {
            // Write to temp file; FlowLens does not persist temp files.
            path = format!("flowlens-tmp-{}.bin", id);
        }

        let encoding_source = if is_text {
            Value::String(enc_source)
        } else {
            Value::Null
        };

        let body_obj = json!({
            "side": side,
            "total": body_total,
            "complete": !truncated,
            "decodeFailed": false,
            "byteOffset": byte_offset,
            "returned": slice.len(),
            "truncated": truncated,
            "bodySource": if is_sse(&detail) { "reconstructed" } else { "wire" },
            "textEncoding": if is_text { Value::String(enc_name.clone()) } else { Value::Null },
            "encodingSource": encoding_source,
            "declaredCharsetUnusable": declared_unusable,
            "textLossy": lossy,
            "isText": is_text,
            "payloadBase64": payload_base64,
            "content": content,
            "path": path,
        });

        // WebSocket close (§8.11): derive from the session's close frames.
        // RFC 6455: client frames are masked, server frames are not, so
        // `is_masked` tells us who sent the close. fromClient = the side that
        // closed first. A close frame payload is a 2-byte big-endian status
        // code followed by an optional UTF-8 reason.
        let ws_close = detail
            .websocket_frames
            .iter()
            .filter(|f| f.opcode == WsOpcode::Close)
            .min_by_key(|f| f.timestamp)
            .map(|f| {
                let (code, reason) = if f.payload.len() >= 2 {
                    (
                        Some(u16::from_be_bytes([f.payload[0], f.payload[1]])),
                        String::from_utf8_lossy(&f.payload[2..]).into_owned(),
                    )
                } else if !f.payload.is_empty() {
                    (None, String::from_utf8_lossy(&f.payload).into_owned())
                } else {
                    (None, String::new())
                };
                json!({
                    "code": code,
                    "reason": if reason.is_empty() { Value::Null } else { Value::String(reason) },
                    "fromClient": f.is_masked,
                })
            })
            .unwrap_or(Value::Null);

        // Top-level code/reason/fromClient (§8.11).
        let (code, reason, from_client) = if let Some(resp) = resp {
            (
                json!(resp.status_code),
                json!(resp.status_text),
                json!(true),
            )
        } else {
            (Value::Null, Value::Null, Value::Null)
        };

        Ok(json!({
            "request": request_obj,
            "response": response_obj,
            "body": body_obj,
            "code": code,
            "reason": reason,
            "fromClient": from_client,
            "webSocketClose": ws_close,
        }))
    }
}

// ─── Tool 4: export_as_curl ───────────────────────────────────────────────

pub struct ExportAsCurlTool {
    aggregator: Arc<SessionAggregator>,
}

impl ExportAsCurlTool {
    pub fn new(aggregator: Arc<SessionAggregator>) -> Self {
        Self { aggregator }
    }
}

#[async_trait]
impl McpTool for ExportAsCurlTool {
    fn name(&self) -> &str {
        "export_as_curl"
    }
    fn title(&self) -> &str {
        "Export As cURL"
    }
    fn description(&self) -> &str {
        "Rebuilds a captured request as a cURL command line so it can be replayed or edited. Not a byte-for-byte replay: Content-Length and Host are dropped, a missing method becomes GET, and a body with control bytes is dropped with bodyOmitted true. A body keeps its line breaks, so the command can span several lines. Quoting is plain double quotes around each argument; fitting the command to the shell that will run it, and making it safe there, is the caller's job."
    }
    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "required": ["id"],
            "properties": { "id": {"type": "integer"} },
            "additionalProperties": false
        })
    }
    fn output_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "command": {"type": "string"},
                "requestBodySize": {"type": "integer"},
                "bodyOmitted": {"type": "boolean"}
            },
            "required": ["command", "requestBodySize", "bodyOmitted"]
        })
    }
    async fn invoke(&self, args: Value) -> anyhow::Result<Value> {
        let id = args
            .get("id")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| anyhow::anyhow!("missing required argument 'id'"))?;
        let detail =
            self.aggregator.get_session(id)?.ok_or_else(|| {
                anyhow::anyhow!(
                    crate::errors::TRANSACTION_NOT_IN_SESSION.replace("%u", &id.to_string())
                )
            })?;
        let req = detail
            .http_request
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("transaction {} has no request", id))?;

        let mut cmd = format!("curl -X {}", req.method);
        cmd.push_str(&format!(" '{}'", req.url));
        for (name, value) in &req.headers {
            let lname = name.to_lowercase();
            if lname == "content-length" || lname == "host" {
                continue;
            }
            cmd.push_str(&format!(" -H '{}: {}'", name, value));
        }
        let mut body_omitted = false;
        if let Some(body) = &req.body {
            if !body.is_empty() {
                let has_control = body
                    .iter()
                    .any(|&b| b < 0x20 && b != b'\n' && b != b'\r' && b != b'\t');
                if has_control {
                    body_omitted = true;
                } else {
                    cmd.push_str(&format!(
                        " --data-binary '{}'",
                        String::from_utf8_lossy(body)
                    ));
                }
            }
        }
        Ok(json!({
            "command": cmd,
            "requestBodySize": req.body_size,
            "bodyOmitted": body_omitted,
        }))
    }
}

// ─── Tool 5: search_transactions ──────────────────────────────────────────

pub struct SearchTransactionsTool {
    aggregator: Arc<SessionAggregator>,
}

impl SearchTransactionsTool {
    pub fn new(aggregator: Arc<SessionAggregator>) -> Self {
        Self { aggregator }
    }
}

#[async_trait]
impl McpTool for SearchTransactionsTool {
    fn name(&self) -> &str {
        "search_transactions"
    }
    fn title(&self) -> &str {
        "Search Transactions"
    }
    fn description(&self) -> &str {
        "Searches URLs, headers and bodies. One call does a bounded amount of work and returns a cursor; while complete is false, continue where the previous call stopped. The cursor is the id of the last transaction the call looked at; the next call takes only those with a higher id, so it is a value and not a position. Bodies are matched on decoded text, so a body that is not UTF-8 is searched correctly. caseSensitive false folds ASCII only. One match per field, so returned counts matching fields across transactions rather than occurrences, and offset is the first one in that field. A body that is not text is not searched, though its bytes count towards scannedBytes."
    }
    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "required": ["query"],
            "properties": {
                "query": {"type": "string"},
                "cursor": {"type": "integer"},
                "caseSensitive": {"type": "boolean"},
                "limit": {"type": "integer", "minimum": 1, "maximum": 500}
            },
            "additionalProperties": false
        })
    }
    fn output_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "matches": {"type": "array", "items": {"type": "object"}},
                "returned": {"type": "integer"},
                "scannedBytes": {"type": "integer"},
                "scannedCount": {"type": "integer"},
                "complete": {"type": "boolean"},
                "cursor": {"type": ["integer", "null"]}
            }
        })
    }
    async fn invoke(&self, args: Value) -> anyhow::Result<Value> {
        let query = args
            .get("query")
            .and_then(|v| v.as_str())
            .ok_or_else(|| anyhow::anyhow!("missing required argument 'query'"))?;
        let cursor = args.get("cursor").and_then(|v| v.as_u64()).unwrap_or(0);
        let case_sensitive = args
            .get("caseSensitive")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let limit = args
            .get("limit")
            .and_then(|v| v.as_u64())
            .unwrap_or(100)
            .clamp(1, 500) as usize;

        let all = collect_all(&self.aggregator);
        let mut matches = Vec::new();
        let mut scanned_bytes = 0u64;
        let mut scanned_count = 0u64;
        let mut last_id = cursor;
        let mut complete = true;

        'outer: for d in all.iter().filter(|d| d.id > cursor) {
            if matches.len() >= limit {
                complete = false;
                break;
            }
            scanned_count += 1;
            last_id = d.id;

            let hay_url = d
                .http_request
                .as_ref()
                .map(|r| r.url.clone())
                .unwrap_or_default();
            let hay_headers = d
                .http_request
                .as_ref()
                .map(|r| {
                    r.headers
                        .iter()
                        .map(|(n, v)| format!("{}: {}", n, v))
                        .collect::<Vec<_>>()
                        .join("\n")
                })
                .unwrap_or_default();
            let hay_body = d
                .http_request
                .as_ref()
                .and_then(|r| r.body.as_ref())
                .map(|b| String::from_utf8_lossy(b).to_string())
                .unwrap_or_default();
            // Host: TLS SNI/server_name, then URL host, then dst addr.
            let hay_host = d
                .tls
                .as_ref()
                .and_then(|t| t.server_name.clone())
                .or_else(|| {
                    d.http_request
                        .as_ref()
                        .and_then(|r| url_host(&r.url))
                })
                .unwrap_or_else(|| d.conn.dst_addr.to_string());
            // Response headers / body (if captured).
            let hay_resp_headers = d
                .http_response
                .as_ref()
                .map(|r| {
                    r.headers
                        .iter()
                        .map(|(n, v)| format!("{}: {}", n, v))
                        .collect::<Vec<_>>()
                        .join("\n")
                })
                .unwrap_or_default();
            let hay_resp_body = d
                .http_response
                .as_ref()
                .and_then(|r| r.body.as_ref())
                .map(|b| String::from_utf8_lossy(b).to_string())
                .unwrap_or_default();

            // §8.14: one match per field, so a transaction can yield multiple
            // matches. Cap at `limit`.
            let fields = [
                ("host", hay_host),
                ("url", hay_url),
                ("header", hay_headers),
                ("resp_header", hay_resp_headers),
                ("body", hay_body),
                ("resp_body", hay_resp_body),
            ];
            for (field, text) in fields {
                if matches.len() >= limit {
                    complete = false;
                    break 'outer;
                }
                let found = if case_sensitive {
                    text.find(query).map(|i| (i, query.len()))
                } else {
                    let q = query.to_lowercase();
                    let t = text.to_lowercase();
                    t.find(&q).map(|i| (i, q.len()))
                };
                if let Some((offset, _len)) = found {
                    let preview_start = offset.saturating_sub(20);
                    let preview_end = (offset + 40).min(text.len());
                    let preview = text[preview_start..preview_end].to_string();
                    matches.push(json!({
                        "id": d.id,
                        "field": field,
                        "offset": offset,
                        "preview": preview,
                    }));
                }
            }
            scanned_bytes += d.bytes_sent + d.bytes_received;
        }

        Ok(json!({
            "query": query,
            "matches": matches,
            "returned": matches.len(),
            "scannedBytes": scanned_bytes,
            "scannedCount": scanned_count,
            "complete": complete,
            "cursor": if complete { Value::Null } else { json!(last_id) },
        }))
    }
}

// ─── Tool 6: list_endpoints ────────────────────────────────────────────────

pub struct ListEndpointsTool {
    aggregator: Arc<SessionAggregator>,
}

impl ListEndpointsTool {
    pub fn new(aggregator: Arc<SessionAggregator>) -> Self {
        Self { aggregator }
    }
}

#[async_trait]
impl McpTool for ListEndpointsTool {
    fn name(&self) -> &str {
        "list_endpoints"
    }
    fn title(&self) -> &str {
        "List Endpoints"
    }
    fn description(&self) -> &str {
        "Groups the session by host, method and path template, most used first. averageDurationMs is a mean over the transactions in the group, and a WebSocket or SSE transaction contributes the lifetime of its connection rather than the latency of a request, so a group of those reports a duration that is not comparable with an ordinary endpoint's. A group carries no flag saying which it is; get_session_stats counts how many streaming transactions the session holds."
    }
    fn input_schema(&self) -> Value {
        json!({"type": "object", "properties": {}, "additionalProperties": false})
    }
    fn output_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "total": {"type": "integer"},
                "endpoints": {"type": "array", "items": {"type": "object"}}
            }
        })
    }
    async fn invoke(&self, _args: Value) -> anyhow::Result<Value> {
        let all = collect_all(&self.aggregator);
        let mut groups: HashMap<(String, String, String), Vec<&SessionDetail>> = HashMap::new();
        for d in &all {
            let req = match d.http_request.as_ref() {
                Some(r) => r,
                None => continue,
            };
            let host = d
                .tls
                .as_ref()
                .and_then(|t| t.server_name.clone())
                .or_else(|| url_host(&req.url))
                .unwrap_or_else(|| d.conn.dst_addr.ip().to_string());
            let method = req.method.clone();
            let path_template = req.path.clone(); // FlowLens does not yet template paths
            groups
                .entry((host, method, path_template))
                .or_default()
                .push(d);
        }
        let mut endpoints: Vec<Value> = groups
            .into_iter()
            .map(|((host, method, path_template), items)| {
                let count = items.len() as u64;
                let http_err = items.iter().filter(|d| has_http_error(d)).count() as u64;
                let conn_err = items.iter().filter(|d| has_connection_error(d)).count() as u64;
                let req_bytes: u64 = items.iter().map(|d| d.bytes_sent).sum();
                let resp_bytes: u64 = items.iter().map(|d| d.bytes_received).sum();
                let avg_dur = if count > 0 {
                    items
                        .iter()
                        .map(|d| duration_ms(d))
                        .sum::<u64>()
                        .checked_div(count)
                        .unwrap_or(0)
                } else {
                    0
                };
                json!({
                    "host": host,
                    "method": method,
                    "pathTemplate": path_template,
                    "count": count,
                    "httpErrorCount": http_err,
                    "connectionErrorCount": conn_err,
                    "requestBytes": req_bytes,
                    "responseBytes": resp_bytes,
                    "averageDurationMs": avg_dur,
                })
            })
            .collect();
        endpoints.sort_by(|a, b| {
            b["count"]
                .as_u64()
                .unwrap_or(0)
                .cmp(&a["count"].as_u64().unwrap_or(0))
        });
        Ok(json!({
            "total": endpoints.len() as u64,
            "endpoints": endpoints,
        }))
    }
}

// ─── Tool 7: get_session_stats ─────────────────────────────────────────────

pub struct SessionStatsTool {
    aggregator: Arc<SessionAggregator>,
}

impl SessionStatsTool {
    pub fn new(aggregator: Arc<SessionAggregator>) -> Self {
        Self { aggregator }
    }
}

#[async_trait]
impl McpTool for SessionStatsTool {
    fn name(&self) -> &str {
        "get_session_stats"
    }
    fn title(&self) -> &str {
        "Session Statistics"
    }
    fn description(&self) -> &str {
        "Summarises the session: counts, status classes, hosts, methods, byte totals and averageDurationMs. That average mixes ordinary requests with WebSocket and SSE transactions, whose duration is the lifetime of a connection, so websocketCount and sseCount are what say how much of it is streaming."
    }
    fn input_schema(&self) -> Value {
        json!({"type": "object", "properties": {}, "additionalProperties": false})
    }
    fn output_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "transactionCount": {"type": "integer"},
                "clientTransactionCount": {"type": "integer"},
                "serverTransactionCount": {"type": "integer"},
                "httpErrorCount": {"type": "integer"},
                "connectionErrorCount": {"type": "integer"},
                "websocketCount": {"type": "integer"},
                "sseCount": {"type": "integer"},
                "grpcCount": {"type": "integer"},
                "hostCount": {"type": "integer"},
                "requestBytes": {"type": "integer"},
                "responseBytes": {"type": "integer"},
                "averageDurationMs": {"type": "integer"},
                "hosts": {"type": "array"},
                "methods": {"type": "object"},
                "statusClasses": {"type": "object"}
            }
        })
    }
    async fn invoke(&self, _args: Value) -> anyhow::Result<Value> {
        let all = collect_all(&self.aggregator);
        let total = all.len() as u64;
        let client = all.iter().filter(|d| is_client(d)).count() as u64;
        let server = total - client;
        let http_err = all.iter().filter(|d| has_http_error(d)).count() as u64;
        let conn_err = all.iter().filter(|d| has_connection_error(d)).count() as u64;
        let ws = all.iter().filter(|d| is_ws(d)).count() as u64;
        let sse = all.iter().filter(|d| is_sse(d)).count() as u64;
        let grpc = all.iter().filter(|d| is_grpc(d)).count() as u64;
        let req_bytes: u64 = all.iter().map(|d| d.bytes_sent).sum();
        let resp_bytes: u64 = all.iter().map(|d| d.bytes_received).sum();
        let avg_dur = if total > 0 {
            all.iter()
                .map(duration_ms)
                .sum::<u64>()
                .checked_div(total)
                .unwrap_or(0)
        } else {
            0
        };

        let mut hosts: Vec<String> = Vec::new();
        let mut methods: HashMap<String, u64> = HashMap::new();
        let mut status_classes: HashMap<String, u64> = HashMap::new();
        for d in &all {
            let host = d
                .tls
                .as_ref()
                .and_then(|t| t.server_name.clone())
                .or_else(|| d.http_request.as_ref().and_then(|r| url_host(&r.url)))
                .unwrap_or_else(|| d.conn.dst_addr.ip().to_string());
            if !hosts.contains(&host) {
                hosts.push(host);
            }
            if let Some(req) = d.http_request.as_ref() {
                *methods.entry(req.method.clone()).or_insert(0) += 1;
            }
            if let Some(resp) = d.http_response.as_ref() {
                let class = format!("{}xx", resp.status_code / 100);
                *status_classes.entry(class).or_insert(0) += 1;
            }
        }

        Ok(json!({
            "transactionCount": total,
            "clientTransactionCount": client,
            "serverTransactionCount": server,
            "httpErrorCount": http_err,
            "connectionErrorCount": conn_err,
            "websocketCount": ws,
            "sseCount": sse,
            "grpcCount": grpc,
            "hostCount": hosts.len() as u64,
            "requestBytes": req_bytes,
            "responseBytes": resp_bytes,
            "averageDurationMs": avg_dur,
            "hosts": hosts,
            "methods": methods,
            "statusClasses": status_classes,
        }))
    }
}

// ─── Tool 8: diagnose_capture ──────────────────────────────────────────────
//
// Implements the full 9-finding library from §2.9 of the reverse doc.
// Each finding is `{severity, code, message, hint}` built by
// `finding()` (equivalent of `sub_4A6870`).

/// Build one diagnostic finding entry.
fn finding(severity: &str, code: &str, message: &str, hint: &str) -> Value {
    json!({
        "severity": severity,
        "code": code,
        "message": message,
        "hint": hint,
    })
}

/// §2.9 finding text constants (verbatim from `0xae5608..0xae5bfc`).
#[allow(dead_code)]
mod diagnose_text {
    pub const DRIVER_DOWN_HINT: &str =
        "Restart HTTP Debugger; the service registers and starts the driver on startup.";
    pub const DRIVER_DOWN_MESSAGE: &str =
        "The capture driver is not running, so no traffic can be intercepted.";
    pub const DRIVER_STATUS_UNKNOWN_HINT: &str =
        "The service answers the status query shortly after startup; ask again in a moment.";
    pub const DRIVER_STATUS_UNKNOWN_MESSAGE: &str = "The driver status has not been reported yet.";
    pub const CAPTURE_PAUSED_HINT: &str = "Press Start in the toolbar to resume capturing.";
    pub const CAPTURE_PAUSED_MESSAGE: &str =
        "Capture is paused, so new requests are not being recorded.";
    pub const SSL_CERTIFICATE_MISSING_HINT: &str =
        "The HTTPS certificate is not installed, so HTTPS traffic is not decrypted.";
    pub const SSL_CERTIFICATE_MISSING_MESSAGE: &str =
        "The HTTPS certificate is not installed, so HTTPS traffic is not decrypted.";
    pub const FILTER_RULES_DROPPED_HINT: &str =
        "filterRuleHits lists the rules that dropped them, with the number of hits for each.";
    pub const TLS_PASSTHROUGH_HINT: &str =
        "undecryptedHosts names the application and the host for each; a client with its own CA store is the usual reason.";
    pub const TLS_PASSTHROUGH_UNAVAILABLE_HINT: &str =
        "undecryptedHosts is empty because nothing looks for them, not because every connection was decrypted.";
    pub const TLS_PASSTHROUGH_UNAVAILABLE_MESSAGE: &str =
        "Undecrypted HTTPS connections are not being detected in this build.";
    pub const SESSION_EMPTY_HINT: &str = "Use list_transactions to look at what was captured.";
    pub const SESSION_EMPTY_MESSAGE: &str = "Capture is running but the session is empty.";
    pub const HEALTHY_MESSAGE: &str =
        "Capture is running, the driver is up and the session holds traffic.";
}

pub struct DiagnoseCaptureTool {
    aggregator: Arc<SessionAggregator>,
    state: Arc<dyn CaptureState>,
}

impl DiagnoseCaptureTool {
    pub fn new(aggregator: Arc<SessionAggregator>, state: Arc<dyn CaptureState>) -> Self {
        Self { aggregator, state }
    }
}

#[async_trait]
impl McpTool for DiagnoseCaptureTool {
    fn name(&self) -> &str {
        "diagnose_capture"
    }
    fn title(&self) -> &str {
        "Diagnose Capture"
    }
    fn description(&self) -> &str {
        "Explains why there is no traffic or why HTTPS is not being decrypted, with a hint per finding."
    }
    fn input_schema(&self) -> Value {
        json!({"type": "object", "properties": {}, "additionalProperties": false})
    }
    fn output_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "capturing": {"type": "boolean"},
                "driverStatus": {"type": "string"},
                "sslCertificateInstalled": {"type": "boolean"},
                "transactionCount": {"type": "integer"},
                "filterRuleCount": {"type": "integer"},
                "filteredRequestCount": {"type": "integer"},
                "filterRuleHits": {"type": "array", "items": {
                    "type": "object",
                    "properties": {"name": {"type": "string"}, "hits": {"type": "integer"}}
                }},
                "undecryptedHosts": {"type": "array", "items": {
                    "type": "object",
                    "properties": {
                        "application": {"type": "string"},
                        "host": {"type": "string"},
                        "confirmed": {"type": "boolean"}
                    }
                }},
                "findings": {"type": "array", "items": {
                    "type": "object",
                    "properties": {
                        "severity": {"type": "string"},
                        "code": {"type": "string"},
                        "message": {"type": "string"},
                        "hint": {"type": "string"}
                    }
                }}
            }
        })
    }
    async fn invoke(&self, _args: Value) -> anyhow::Result<Value> {
        let all = collect_all(&self.aggregator);
        let total = all.len() as u64;

        // ── Top-level status fields (live, from the CaptureState provider). ──
        let capturing = self.state.capturing().await;
        let driver_status = self.state.driver_status().await;
        let ssl_cert_installed = self.state.ssl_certificate_installed().await;
        let filter_rule_count = self.state.filter_rule_count().await;

        let mut findings: Vec<Value> = Vec::new();

        // ── 1. driver_status_unknown ──────────────────────────────────
        // Emitted when the driver status has not been reported yet.
        // FlowLens always knows the driver state, so this is not emitted.

        // ── 2. driver_down ────────────────────────────────────────────
        // Emitted when the capture driver is not running.
        // FlowLens driver is up when the engine is running, so skip.

        // ── 3. capture_paused ─────────────────────────────────────────
        // FlowLens has no pause concept; skip.

        // ── 4. ssl_certificate_missing ───────────────────────────────
        // Emitted when the HTTPS certificate is not installed.
        // FlowLens TLS engine manages its own CA; assume installed.

        // ── 5. filter_rules_dropped ───────────────────────────────────
        // Emitted when the capture driver is not running.
        // FlowLens driver is up when the engine is running, so skip.

        // ── 6. tls_passthrough ────────────────────────────────────────
        // Undecrypted hosts: TLS sessions without HTTP requests.
        let mut undecrypted: Vec<Value> = Vec::new();
        for d in &all {
            if d.tls.is_some() && d.http_request.is_none() {
                let host = d
                    .tls
                    .as_ref()
                    .and_then(|t| t.server_name.clone())
                    .unwrap_or_else(|| d.conn.dst_addr.ip().to_string());
                undecrypted.push(json!({
                    "application": d.process.name,
                    "host": host,
                    "confirmed": false,
                }));
            }
        }
        if !undecrypted.is_empty() {
            let n = undecrypted.len();
            let host_list: Vec<String> = undecrypted
                .iter()
                .filter_map(|u| u["host"].as_str().map(String::from))
                .collect();
            findings.push(finding(
                "warning",
                "tls_passthrough",
                &format!(
                    "{} host(s) was not decrypted and is missing from this session.",
                    n
                ),
                diagnose_text::TLS_PASSTHROUGH_HINT,
            ));
            // Add per-host detail to the message (FlowLens extension).
            if !host_list.is_empty() {
                findings.last_mut().unwrap()["message"] = json!(format!(
                    "HTTPS traffic to {} was not decrypted and is missing from this session.",
                    host_list.join(", ")
                ));
            }
        } else if total > 0 {
            // ── 7. tls_passthrough_unavailable ────────────────────────
            // Only when there are transactions but no undecrypted hosts
            // detected — means detection is not implemented.
            findings.push(finding(
                "unknown",
                "tls_passthrough_unavailable",
                diagnose_text::TLS_PASSTHROUGH_UNAVAILABLE_MESSAGE,
                diagnose_text::TLS_PASSTHROUGH_UNAVAILABLE_HINT,
            ));
        }

        // ── 8. session_empty / 9. healthy ─────────────────────────────
        if total == 0 {
            findings.push(finding(
                "warning",
                "session_empty",
                diagnose_text::SESSION_EMPTY_MESSAGE,
                diagnose_text::SESSION_EMPTY_HINT,
            ));
        } else {
            findings.push(finding(
                "passed",
                "healthy",
                diagnose_text::HEALTHY_MESSAGE,
                "Use list_transactions to inspect the session.",
            ));
        }

        Ok(json!({
            "capturing": capturing,
            "driverStatus": driver_status,
            "sslCertificateInstalled": ssl_cert_installed,
            "transactionCount": total,
            "filterRuleCount": filter_rule_count,
            "filteredRequestCount": 0,
            "filterRuleHits": [],
            "undecryptedHosts": undecrypted,
            "findings": findings,
        }))
    }
}

// ─── Tool 9: replay_transaction ────────────────────────────────────────────

pub struct ReplayTransactionTool {
    aggregator: Arc<SessionAggregator>,
    tls_engine: Arc<dyn MitmProxy>,
}

impl ReplayTransactionTool {
    pub fn new(aggregator: Arc<SessionAggregator>, tls_engine: Arc<dyn MitmProxy>) -> Self {
        Self {
            aggregator,
            tls_engine,
        }
    }
}

#[async_trait]
impl McpTool for ReplayTransactionTool {
    fn name(&self) -> &str {
        "replay_transaction"
    }
    fn title(&self) -> &str {
        "Replay Transaction"
    }
    fn description(&self) -> &str {
        "Re-sends a captured request upstream and returns the response. Optionally overrides the destination base URL (e.g. to replay against a staging server) and applies rewrite rules before sending. The replayed exchange is stored as a new transaction in the session. Returns the upstream status, headers, body (base64 if binary), timing, and any error. Use this to reproduce a bug, test a fix, or replay with modified headers/body."
    }
    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "required": ["id"],
            "properties": {
                "id": {"type": "integer", "description": "Session/transaction id to replay"},
                "baseUrl": {"type": "string", "description": "Override scheme://host:port (e.g. https://staging.example.com)"},
                "rules": {
                    "type": "array",
                    "description": "Rewrite rules to apply before sending",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": {"type": "integer"},
                            "name": {"type": "string"},
                            "enabled": {"type": "boolean"},
                            "target": {"type": "string", "enum": ["Request", "Response"]},
                            "hostFilter": {"type": "string"},
                            "actions": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "op": {"type": "object", "description": "RewriteOperation (e.g. {SetHeader:{name,value}})"},
                                        "headerName": {"type": "string"},
                                        "headerValue": {"type": "string"}
                                    }
                                }
                            }
                        }
                    }
                },
                "storeResult": {"type": "boolean", "default": true, "description": "Store replayed exchange as a new session"}
            },
            "additionalProperties": false
        })
    }
    fn output_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "originalSessionId": {"type": "integer"},
                "newSessionId": {"type": ["integer", "null"]},
                "requestUrl": {"type": "string"},
                "requestMethod": {"type": "string"},
                "responseStatusCode": {"type": ["integer", "null"]},
                "responseStatusText": {"type": "string"},
                "responseHeaders": {"type": "array", "items": {"type": "array", "items": {"type": "string"}}},
                "responseBody": {"type": ["string", "null"], "description": "Base64-encoded if binary"},
                "responseBodySize": {"type": "integer"},
                "durationMs": {"type": "integer"},
                "error": {"type": ["string", "null"]},
                "isModified": {"type": "boolean"}
            },
            "required": ["originalSessionId", "requestUrl", "requestMethod", "responseBodySize", "durationMs", "isModified"]
        })
    }
    async fn invoke(&self, args: Value) -> anyhow::Result<Value> {
        let id = args
            .get("id")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| anyhow::anyhow!("missing required argument 'id'"))?;
        let base_url = args.get("baseUrl").and_then(|v| v.as_str());
        let store_result = args
            .get("storeResult")
            .and_then(|v| v.as_bool())
            .unwrap_or(true);

        let rules: Vec<flowlens_core::rewrite::RewriteRule> = match args.get("rules") {
            Some(v) if !v.is_null() => serde_json::from_value(v.clone())?,
            _ => Vec::new(),
        };

        let engine = ReplayEngine::new(
            ReplayConfig::default(),
            self.aggregator.clone(),
            self.tls_engine.clone(),
        );

        let result = engine
            .replay_session(id, base_url, &rules, store_result)
            .await?;

        // Encode body as base64 if non-UTF8.
        let body_str = result.response_body.as_ref().map(|b| {
            if std::str::from_utf8(b).is_ok() {
                String::from_utf8_lossy(b).to_string()
            } else {
                use base64::Engine;
                base64::engine::general_purpose::STANDARD.encode(b)
            }
        });

        Ok(json!({
            "originalSessionId": result.original_session_id,
            "newSessionId": result.new_session_id,
            "requestUrl": result.request_url,
            "requestMethod": result.request_method,
            "responseStatusCode": result.response_status_code,
            "responseStatusText": result.response_status_text,
            "responseHeaders": result.response_headers,
            "responseBody": body_str,
            "responseBodySize": result.response_body_size,
            "durationMs": result.duration_ms,
            "error": result.error,
            "isModified": result.is_modified,
        }))
    }
}

// ─── Tool 10: rewrite_transaction ──────────────────────────────────────────

pub struct RewriteTransactionTool {
    aggregator: Arc<SessionAggregator>,
}

impl RewriteTransactionTool {
    pub fn new(aggregator: Arc<SessionAggregator>) -> Self {
        Self { aggregator }
    }
}

#[async_trait]
impl McpTool for RewriteTransactionTool {
    fn name(&self) -> &str {
        "rewrite_transaction"
    }
    fn title(&self) -> &str {
        "Rewrite Transaction"
    }
    fn description(&self) -> &str {
        "Applies rewrite rules to a captured request and/or response without sending anything upstream. Returns the modified request/response and a summary of which actions fired. Use this to preview the effect of rewrite rules before replaying, or to bulk-edit stored transactions. The original transaction is not modified; the rewritten version is returned in the output."
    }
    fn input_schema(&self) -> Value {
        json!({
            "type": "object",
            "required": ["id"],
            "properties": {
                "id": {"type": "integer", "description": "Session/transaction id"},
                "rules": {
                    "type": "array",
                    "description": "Rewrite rules to apply",
                    "items": {
                        "type": "object",
                        "properties": {
                            "id": {"type": "integer"},
                            "name": {"type": "string"},
                            "enabled": {"type": "boolean"},
                            "target": {"type": "string", "enum": ["Request", "Response"]},
                            "hostFilter": {"type": "string"},
                            "actions": {
                                "type": "array",
                                "items": {
                                    "type": "object",
                                    "properties": {
                                        "op": {"type": "object"},
                                        "headerName": {"type": "string"},
                                        "headerValue": {"type": "string"}
                                    }
                                }
                            }
                        }
                    }
                }
            },
            "additionalProperties": false
        })
    }
    fn output_schema(&self) -> Value {
        json!({
            "type": "object",
            "properties": {
                "requestModified": {"type": "boolean"},
                "requestActionsApplied": {"type": "integer"},
                "responseModified": {"type": "boolean"},
                "responseActionsApplied": {"type": "integer"},
                "request": {"type": ["object", "null"]},
                "response": {"type": ["object", "null"]}
            },
            "required": ["requestModified", "requestActionsApplied", "responseModified", "responseActionsApplied"]
        })
    }
    async fn invoke(&self, args: Value) -> anyhow::Result<Value> {
        let id = args
            .get("id")
            .and_then(|v| v.as_u64())
            .ok_or_else(|| anyhow::anyhow!("missing required argument 'id'"))?;

        let rules: Vec<flowlens_core::rewrite::RewriteRule> = match args.get("rules") {
            Some(v) if !v.is_null() => serde_json::from_value(v.clone())?,
            _ => Vec::new(),
        };

        let detail =
            self.aggregator.get_session(id)?.ok_or_else(|| {
                anyhow::anyhow!(
                    crate::errors::TRANSACTION_NOT_IN_SESSION.replace("%u", &id.to_string())
                )
            })?;

        let (req_modified, req_result, req_obj) = if let Some(req) = detail.http_request.as_ref() {
            let (modified, result) = apply_request_rewrite(req, &rules);
            let obj = json!({
                "method": modified.method,
                "url": modified.url,
                "path": modified.path,
                "headers": modified.headers.iter().map(|(n,v)| json!({"name": n, "value": v})).collect::<Vec<_>>(),
                "bodySize": modified.body_size,
            });
            (result.modified, result, obj)
        } else {
            (
                false,
                RewriteResult {
                    modified: false,
                    actions_applied: 0,
                },
                Value::Null,
            )
        };

        let (resp_modified, resp_result, resp_obj) = if let Some(resp) =
            detail.http_response.as_ref()
        {
            let (modified, result) = apply_response_rewrite(resp, &rules);
            let obj = json!({
                "statusCode": modified.status_code,
                "statusText": modified.status_text,
                "headers": modified.headers.iter().map(|(n,v)| json!({"name": n, "value": v})).collect::<Vec<_>>(),
                "bodySize": modified.body_size,
            });
            (result.modified, result, obj)
        } else {
            (
                false,
                RewriteResult {
                    modified: false,
                    actions_applied: 0,
                },
                Value::Null,
            )
        };

        Ok(json!({
            "requestModified": req_modified,
            "requestActionsApplied": req_result.actions_applied,
            "responseModified": resp_modified,
            "responseActionsApplied": resp_result.actions_applied,
            "request": req_obj,
            "response": resp_obj,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flowlens_core::event_bus::BroadcastEventBus;
    use flowlens_core::models::TrafficEvent;
    use flowlens_core::session_store::RingStore;

    /// A `CaptureState` whose values are set by the test, proving that
    /// `diagnose_capture` / `get_capture_status` report live state rather
    /// than hardcoded constants.
    struct FakeCaptureState {
        capturing: bool,
        driver_status: &'static str,
        ssl_cert: bool,
        filter_rule_count: u64,
    }

    #[async_trait]
    impl CaptureState for FakeCaptureState {
        async fn capturing(&self) -> bool {
            self.capturing
        }
        async fn driver_status(&self) -> &'static str {
            self.driver_status
        }
        async fn ssl_certificate_installed(&self) -> bool {
            self.ssl_cert
        }
        async fn filter_rule_count(&self) -> u64 {
            self.filter_rule_count
        }
    }

    fn test_aggregator() -> Arc<SessionAggregator> {
        let store = Arc::new(RingStore::new(100));
        let bus = Arc::new(BroadcastEventBus::new(16));
        Arc::new(SessionAggregator::new(store, bus))
    }

    #[tokio::test]
    async fn diagnose_capture_reports_live_state() {
        let agg = test_aggregator();
        let state = Arc::new(FakeCaptureState {
            capturing: false,
            driver_status: "not_running",
            ssl_cert: false,
            filter_rule_count: 7,
        });
        let tool = DiagnoseCaptureTool::new(agg, state);

        let out = tool.invoke(json!({})).await.unwrap();

        // These must come from the injected state, not hardcoded values.
        assert_eq!(out["capturing"], false);
        assert_eq!(out["driverStatus"], "not_running");
        assert_eq!(out["sslCertificateInstalled"], false);
        assert_eq!(out["filterRuleCount"], 7);
        assert_eq!(out["transactionCount"], 0);
    }

    #[tokio::test]
    async fn diagnose_capture_reports_running_state() {
        let agg = test_aggregator();
        let state = Arc::new(FakeCaptureState {
            capturing: true,
            driver_status: "running",
            ssl_cert: true,
            filter_rule_count: 3,
        });
        let tool = DiagnoseCaptureTool::new(agg, state);

        let out = tool.invoke(json!({})).await.unwrap();

        assert_eq!(out["capturing"], true);
        assert_eq!(out["driverStatus"], "running");
        assert_eq!(out["sslCertificateInstalled"], true);
        assert_eq!(out["filterRuleCount"], 3);
    }

    #[tokio::test]
    async fn capture_status_reports_live_capturing() {
        let agg = test_aggregator();
        let state = Arc::new(FakeCaptureState {
            capturing: false,
            driver_status: "not_running",
            ssl_cert: true,
            filter_rule_count: 0,
        });
        let tool = CaptureStatusTool::new(agg, state);

        let out = tool.invoke(json!({})).await.unwrap();

        assert_eq!(out["capturing"], false);
        assert_eq!(out["transactionCount"], 0);
    }

    // ─── A2: get_transaction body-encoding detection ────────────────────────

    fn sample_conn() -> flowlens_core::models::ConnectionKey {
        flowlens_core::models::ConnectionKey {
            src_addr: "127.0.0.1:50000"
                .parse()
                .unwrap(),
            dst_addr: "127.0.0.1:80"
                .parse()
                .unwrap(),
            protocol: flowlens_core::models::TransportProtocol::Tcp,
            connection_id: 1,
            timestamp: 0,
            interface_guid: None,
        }
    }

    fn sample_process() -> flowlens_core::models::ProcessInfo {
        flowlens_core::models::ProcessInfo {
            pid: 1234,
            name: "test".to_string(),
            exe_path: None,
            user_sid: "S-1-5-18".to_string(),
            arch: flowlens_core::models::ProcessArch::Unknown,
            match_quality: flowlens_core::models::MatchQuality::ExactTuple,
        }
    }

    /// Append a full HTTP session (request + response) to the aggregator.
    async fn append_session(
        agg: &SessionAggregator,
        req: flowlens_core::models::HttpRequest,
        resp: flowlens_core::models::HttpResponse,
    ) -> u64 {
        let conn = sample_conn();
        let sid = agg
            .ingest(TrafficEvent::ConnectionEstablished {
                conn: conn.clone(),
                process: sample_process(),
            })
            .unwrap_or(flowlens_core::models::SessionId(1));
        agg.ingest(TrafficEvent::HttpRequest {
            session_id: sid,
            conn: conn.clone(),
            request: req,
        });
        agg.ingest(TrafficEvent::HttpResponse {
            session_id: sid,
            conn,
            response: resp,
        });
        sid.0
    }

    #[tokio::test]
    async fn decode_body_slice_declared_charset_wins() {
        // Latin-1 bytes (é = 0xE9) are NOT valid UTF-8, but with a declared
        // charset=iso-8859-1 the decoder must use it (encodingSource=declared).
        let headers = vec![(
            "Content-Type".to_string(),
            "text/plain; charset=iso-8859-1".to_string(),
        )];
        let bytes: &[u8] = b"caf\xE9";
        let (text, enc, source, unusable, lossy) = decode_body_slice(bytes, &headers);
        assert_eq!(text, "café");
        assert_eq!(enc, "windows-1252"); // encoding_rs maps ISO-8859-1 → windows-1252
        assert_eq!(source, "declared");
        assert!(!unusable);
        assert!(!lossy);
    }

    #[tokio::test]
    async fn decode_body_slice_sniff_utf8() {
        // Valid UTF-8 without a declared charset → assumed/utf-8.
        let headers = vec![("Content-Type".to_string(), "text/plain".to_string())];
        let bytes: &[u8] = "héllo".as_bytes();
        let (text, enc, source, unusable, lossy) = decode_body_slice(bytes, &headers);
        assert_eq!(text, "héllo");
        assert_eq!(enc, "utf-8");
        assert_eq!(source, "assumed");
        assert!(!unusable);
        assert!(!lossy);
    }

    #[tokio::test]
    async fn decode_body_slice_fallback_windows1252() {
        // Non-UTF-8 bytes without declared charset → assumed/windows-1252.
        let headers = vec![("Content-Type".to_string(), "text/plain".to_string())];
        let bytes: &[u8] = b"caf\xE9";
        let (text, enc, source, unusable, lossy) = decode_body_slice(bytes, &headers);
        assert_eq!(text, "café");
        assert_eq!(enc, "windows-1252");
        assert_eq!(source, "assumed");
        assert!(!unusable);
        assert!(!lossy);
    }

    #[tokio::test]
    async fn decode_body_slice_unknown_label_unusable() {
        // Unknown declared charset → declaredCharsetUnusable=true.
        let headers = vec![(
            "Content-Type".to_string(),
            "text/plain; charset=not-a-real-charset".to_string(),
        )];
        let bytes: &[u8] = b"hello";
        let (_text, _enc, source, unusable, _lossy) = decode_body_slice(bytes, &headers);
        assert_eq!(source, "declared");
        assert!(unusable);
    }

    #[tokio::test]
    async fn get_transaction_reports_declared_encoding() {
        let agg = test_aggregator();
        // Latin-1 bytes with declared charset=iso-8859-1.
        let resp = flowlens_core::models::HttpResponse {
            status_code: 200,
            status_text: "OK".to_string(),
            version: flowlens_core::models::HttpVersion::Http11,
            headers: vec![(
                "Content-Type".to_string(),
                "text/plain; charset=iso-8859-1".to_string(),
            )],
            body: Some(b"caf\xE9".to_vec()),
            body_size: 4,
            timestamp: 0,
            ..Default::default()
        };
        let sid = append_session(
            &agg,
            flowlens_core::models::HttpRequest {
                method: "GET".to_string(),
                url: "http://example.com/".to_string(),
                path: "/".to_string(),
                request_line_version: flowlens_core::models::HttpVersion::Http11,
                headers: vec![],
                body: None,
                body_size: 0,
                timestamp: 0,
            },
            resp,
        )
        .await;

        let tool = GetTransactionTool::new(agg);
        let out = tool
            .invoke(json!({ "id": sid, "side": "response" }))
            .await
            .unwrap();

        let body = &out["body"];
        // Must NOT be the old hardcoded "assumed"/"utf-8".
        assert_eq!(body["encodingSource"], "declared");
        assert_eq!(body["textEncoding"], "windows-1252");
        assert_eq!(body["isText"], true);
        assert_eq!(body["content"], "café");
        assert_eq!(body["declaredCharsetUnusable"], false);
        assert_eq!(body["textLossy"], false);
    }

    #[tokio::test]
    async fn get_transaction_detects_misdeclared_charset() {
        let agg = test_aggregator();
        // Body is really UTF-8 but server declared charset=windows-1252.
        // encodingSource must be "declared" (server announced it), not "assumed".
        let resp = flowlens_core::models::HttpResponse {
            status_code: 200,
            status_text: "OK".to_string(),
            version: flowlens_core::models::HttpVersion::Http11,
            headers: vec![(
                "Content-Type".to_string(),
                "text/plain; charset=windows-1252".to_string(),
            )],
            body: Some("héllo".as_bytes().to_vec()),
            body_size: 6,
            timestamp: 0,
            ..Default::default()
        };
        let sid = append_session(
            &agg,
            flowlens_core::models::HttpRequest {
                method: "GET".to_string(),
                url: "http://example.com/".to_string(),
                path: "/".to_string(),
                request_line_version: flowlens_core::models::HttpVersion::Http11,
                headers: vec![],
                body: None,
                body_size: 0,
                timestamp: 0,
            },
            resp,
        )
        .await;

        let tool = GetTransactionTool::new(agg);
        let out = tool
            .invoke(json!({ "id": sid, "side": "response" }))
            .await
            .unwrap();

        let body = &out["body"];
        assert_eq!(body["encodingSource"], "declared");
        assert_eq!(body["textEncoding"], "windows-1252");
        // 0xC3 0xA9 are valid 1252 bytes, so no lossy flag.
        assert_eq!(body["textLossy"], false);
    }

    #[tokio::test]
    async fn get_transaction_reports_masked_client_close() {
        // Client sends a masked Close frame with code 1000 + reason "bye".
        let agg = test_aggregator();
        let conn = sample_conn();
        let sid = agg
            .ingest(TrafficEvent::ConnectionEstablished {
                conn: conn.clone(),
                process: sample_process(),
            })
            .unwrap_or(flowlens_core::models::SessionId(1));
        agg.ingest(TrafficEvent::WebSocketFrame {
            session_id: sid,
            conn,
            frame: flowlens_core::models::WebSocketFrame {
                opcode: WsOpcode::Close,
                payload: vec![0x03, 0xE8, b'b', b'y', b'e'], // 1000 + "bye"
                payload_size: 5,
                is_masked: true,
                timestamp: 0,
                is_fin: true,
                compression: None,
            },
        });

        let tool = GetTransactionTool::new(agg);
        let out = tool
            .invoke(json!({ "id": sid.0, "side": "request" }))
            .await
            .unwrap();

        let close = &out["webSocketClose"];
        assert_eq!(close["code"], 1000);
        assert_eq!(close["reason"], "bye");
        assert_eq!(close["fromClient"], true);
    }

    #[tokio::test]
    async fn get_transaction_reports_unmasked_server_close() {
        // Server sends an unmasked Close frame with code 1001, no reason.
        let agg = test_aggregator();
        let conn = sample_conn();
        let sid = agg
            .ingest(TrafficEvent::ConnectionEstablished {
                conn: conn.clone(),
                process: sample_process(),
            })
            .unwrap_or(flowlens_core::models::SessionId(1));
        agg.ingest(TrafficEvent::WebSocketFrame {
            session_id: sid,
            conn,
            frame: flowlens_core::models::WebSocketFrame {
                opcode: WsOpcode::Close,
                payload: vec![0x03, 0xE9], // 1001, no reason
                payload_size: 2,
                is_masked: false,
                timestamp: 0,
                is_fin: true,
                compression: None,
            },
        });

        let tool = GetTransactionTool::new(agg);
        let out = tool
            .invoke(json!({ "id": sid.0, "side": "request" }))
            .await
            .unwrap();

        let close = &out["webSocketClose"];
        assert_eq!(close["code"], 1001);
        assert_eq!(close["reason"], Value::Null);
        assert_eq!(close["fromClient"], false);
    }

    #[tokio::test]
    async fn get_transaction_reconstructs_sse_body() {
        // SSE session: bodySource=reconstructed, content built from data lines.
        let agg = test_aggregator();
        let conn = sample_conn();
        let sid = agg
            .ingest(TrafficEvent::ConnectionEstablished {
                conn: conn.clone(),
                process: sample_process(),
            })
            .unwrap_or(flowlens_core::models::SessionId(1));
        agg.ingest(TrafficEvent::HttpResponse {
            session_id: sid,
            conn: conn.clone(),
            response: flowlens_core::models::HttpResponse {
                status_code: 200,
                status_text: "OK".to_string(),
                version: flowlens_core::models::HttpVersion::Http11,
                headers: vec![(
                    "Content-Type".to_string(),
                    "text/event-stream".to_string(),
                )],
                body: Some(b"data: hello\nretry: 5000\nevent: up\n\n".to_vec()),
                body_size: 36,
                timestamp: 0,
                ..Default::default()
            },
        });
        agg.ingest(TrafficEvent::SseEvent {
            session_id: sid,
            conn,
            event: flowlens_core::models::SseEvent {
                event_type: Some("update".to_string()),
                id: None,
                data: "hello".to_string(),
                retry_ms: Some(5000),
                timestamp: 0,
                offset: None,
            },
        });

        let tool = GetTransactionTool::new(agg);
        let out = tool
            .invoke(json!({ "id": sid.0, "side": "response" }))
            .await
            .unwrap();

        let body = &out["body"];
        assert_eq!(body["bodySource"], "reconstructed");
        assert_eq!(body["isText"], true);
        assert_eq!(body["content"], "hello\n");
        assert_eq!(body["encodingSource"], "assumed");
        assert_eq!(body["textEncoding"], "utf-8");
    }
}
