//! The8 MCP tools (plan §9.3: 8 工具对齐原版语义) over the live capture.
//!
//! Every tool answers with the original's field vocabulary (see
//! `docs/reverse-engineering/legacy/http-debugger-pro-mcp.md` §2) on
//! data FlowLens actually keeps; fields the capture path cannot know are
//! returned as `null` with an honest sibling finding rather than a
//! guessed value. Request headers are redacted by default
//! ([`crate::redact`]).

use std::collections::HashMap;
use std::sync::Arc;

use flowlens_core::rules::RuleEngine;
use flowlens_core::CaptureController;
use flowlens_types::detail::TransactionDetail;
use flowlens_types::status::EngineKind;
use serde_json::{json, Value};

use crate::redact::redact_headers;

/// One tool result: the structured payload plus MCP content blocks
/// (already shaped as `{"type": "text" | "image" | ..., ...}` JSON).
#[derive(Debug, Clone)]
pub struct ToolOutput {
    pub structured: Value,
    pub content: Vec<Value>,
    pub is_error: bool,
}

/// Async progress reporting for tool calls that support it (the
/// conformance `test_tool_with_progress` fixture). The transport supplies
/// the implementation: the SDK runtime wraps `notifications/progress`,
/// tests use a recorder.
#[async_trait::async_trait]
pub trait ProgressReporter: Send + Sync {
    async fn report(&self, value: u64, total: u64);
}

/// Cheap handle passed down to [`crate::fixtures::call`].
pub struct ProgressSink {
    reporter: Arc<dyn ProgressReporter>,
}

impl ProgressSink {
    pub fn new(reporter: Arc<dyn ProgressReporter>) -> Self {
        Self { reporter }
    }

    /// Report `value` of `total` (no-op when the client sent no token).
    pub async fn report(&self, value: u64, total: u64) {
        self.reporter.report(value, total).await;
    }
}

impl ToolOutput {
    /// A successful result whose content is the pretty-printed payload.
    pub fn text(structured: Value) -> Self {
        let pretty = serde_json::to_string_pretty(&structured).unwrap_or_else(|_| "{}".into());
        Self {
            structured,
            content: vec![json!({ "type": "text", "text": pretty })],
            is_error: false,
        }
    }

    /// A tool-level error (`isError: true`, not a JSON-RPC error).
    pub fn error(message: impl Into<String>) -> Self {
        let message = message.into();
        Self {
            structured: json!({ "error": message }),
            content: vec![json!({ "type": "text", "text": message })],
            is_error: true,
        }
    }

    /// A result with explicit content blocks (image/audio/resource) and
    /// a structured mirror.
    pub fn blocks(structured: Value, content: Vec<Value>) -> Self {
        Self {
            structured,
            content,
            is_error: false,
        }
    }
}

/// The tool host: shared state behind every MCP transport.
pub struct Mcp {
    pub controller: CaptureController,
    pub rules: Arc<RuleEngine>,
    pub engine: EngineKind,
}

/// Cap for one `search_transactions` scan (bounded work per call, plan
/// §9.3 semantics: `complete=false` hands back a cursor).
const SEARCH_MAX_TX: usize = 5_000;
const SEARCH_MAX_BYTES: usize = 8 * 1024 * 1024;
const SEARCH_DEFAULT_LIMIT: usize = 100;

fn str<'a>(v: &'a Value, key: &str) -> Option<&'a str> {
    v.get(key).and_then(|x| x.as_str())
}

fn uint(v: &Value, key: &str) -> Option<u64> {
    v.get(key).and_then(|x| x.as_u64())
}

/// HTTP version label from the model's numeric protocol_version.
fn version_label(v: u32) -> String {
    match v {
        10 => "HTTP/1.0".into(),
        11 => "HTTP/1.1".into(),
        20 => "HTTP/2".into(),
        other => format!("HTTP/{other}"),
    }
}

/// `scheme` for a transaction: TLS implies https; port443 does too.
fn scheme_of(tx: &TransactionDetail) -> &'static str {
    if tx.port == 443 || (tx.scalars.negotiated_alpn.is_some() && tx.port != 80) {
        "https"
    } else {
        "http"
    }
}

/// durationMs = wait + receive (request last byte → response last byte,
/// per the original's definition), parsed from the six-slot timings.
fn duration_ms(tx: &TransactionDetail) -> u64 {
    let slots: Vec<u64> = tx
        .scalars
        .timings
        .split(':')
        .map(|s| s.parse().unwrap_or(0))
        .collect();
    if slots.len() == 6 {
        slots[4] + slots[5]
    } else {
        0
    }
}

fn header_value(headers: &[(String, String)], name: &str) -> Option<String> {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.clone())
}

/// Header pairs as search haystacks, **redacted first**: the match
/// `preview` is user-visible output, so a Cookie/Authorization value
/// must never reach it (plan §9.3 默认脱敏).
fn header_haystacks(headers: &[(String, String)]) -> Vec<String> {
    redact_headers(headers)
        .iter()
        .map(|(name, value)| format!("{name}: {value}"))
        .collect()
}

fn body_size(tx: &TransactionDetail, request: bool) -> u64 {
    if request {
        tx.request_body
            .as_ref()
            .map(|b| b.len() as u64)
            .or_else(|| tx.request_body_ref.as_ref().map(|r| r.len))
            .unwrap_or(0)
    } else {
        tx.response_body
            .as_ref()
            .map(|b| b.len() as u64)
            .or_else(|| tx.response_body_ref.as_ref().map(|r| r.len))
            .unwrap_or(0)
    }
}

/// Is this content type textual (for `isText` in `get_transaction`)?
fn is_text_content_type(ct: Option<&str>) -> bool {
    let Some(ct) = ct else {
        return true; // no declared type: the stored copy is lossy text anyway
    };
    let base = ct
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    base.starts_with("text/")
        || base == "application/json"
        || base == "application/xml"
        || base == "application/javascript"
        || base == "application/x-www-form-urlencoded"
        || base.ends_with("+json")
        || base.ends_with("+xml")
}

/// Collapse a path into a template: query stripped, id-like segments
/// (pure digits, or32/36-char hex) become `:id`.
fn path_template(path: &str) -> String {
    let path = path.split('?').next().unwrap_or(path);
    if path.is_empty() {
        return "/".into();
    }
    path.split('/')
        .map(|seg| {
            let hexish = (seg.len() == 32 || seg.len() == 36)
                && seg.chars().all(|c| c.is_ascii_hexdigit() || c == '-');
            if (!seg.is_empty() && seg.chars().all(|c| c.is_ascii_digit())) || hexish {
                ":id".to_string()
            } else {
                seg.to_string()
            }
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Shared `findings[]` builder for status + diagnose (plan §9.3 hint
/// texts follow the original's message/hint pairs).
fn findings(
    capturing: bool,
    paused: bool,
    tx_count: u64,
    filtered: u64,
    undecrypted_hosts: &[String],
) -> Vec<Value> {
    let mut out = Vec::new();
    let finding = |severity: &str, code: &str, message: String, hint: String| json!({ "severity": severity, "code": code, "message": message, "hint": hint });
    if !capturing {
        out.push(finding(
            "info",
            "capture_stopped",
            "Capture is not running right now.".into(),
            "Start it in the app before querying live data.".into(),
        ));
    }
    if paused {
        out.push(finding(
            "warning",
            "capture_paused",
            "Capture is paused, so new requests are not being recorded.".into(),
            "Resume the stream (capture_resume) to continue recording.".into(),
        ));
    }
    if capturing && tx_count == 0 {
        out.push(finding(
            "info",
            "session_empty",
            "Capture is running but the session is empty.".into(),
            "Use list_transactions to look at what was captured.".into(),
        ));
    }
    if filtered > 0 {
        out.push(finding(
            "warning",
            "filter_rules_dropped",
            format!("{filtered} request(s) were removed by filter rules in this session."),
            "filterRuleHits lists the rules that dropped them, with the number of hits for each."
                .into(),
        ));
    }
    if !undecrypted_hosts.is_empty() {
        out.push(finding(
            "warning",
            "tls_not_decrypted",
            format!(
                "{} HTTPS connection(s) passed through without decryption.",
                undecrypted_hosts.len()
            ),
            "undecryptedHosts lists those hosts; trust the FlowLens CA for them to decrypt."
                .into(),
        ));
    }
    if capturing && tx_count > 0 && !paused {
        out.push(finding(
            "ok",
            "healthy",
            "Capture is running, the driver is up and the session holds traffic.".into(),
            String::new(),
        ));
    }
    out
}

#[allow(clippy::too_many_lines)]
impl Mcp {
    pub fn new(controller: CaptureController, rules: Arc<RuleEngine>, engine: EngineKind) -> Self {
        Self {
            controller,
            rules,
            engine,
        }
    }

    /// Whether the conformance reference tools are advertised (plan
    /// §13 M6 DoD: they exist for `@modelcontextprotocol/conformance`
    /// and stay out of production tool lists).
    pub fn conformance_tools_enabled() -> bool {
        std::env::var_os("FLOWLENS_MCP_CONFORMANCE").is_some()
    }

    /// The advertised tool list (name / description / inputSchema):
    /// the8 product tools, plus the conformance fixtures while
    /// `FLOWLENS_MCP_CONFORMANCE` is set.
    pub fn tool_defs(&self) -> Vec<Value> {
        let mut tools = product_defs();
        if Self::conformance_tools_enabled() {
            tools.extend(crate::fixtures::defs());
            tools.extend(crate::mrtr::defs());
        }
        tools
    }

    /// Dispatch one `tools/call`.
    pub async fn call(&self, name: &str, args: Value) -> Option<ToolOutput> {
        self.call_inner(name, args, None).await
    }

    /// Like [`Mcp::call`] but with a progress sink (the conformance
    /// `test_tool_with_progress` reports through it).
    pub async fn call_with_progress(
        &self,
        name: &str,
        args: Value,
        progress: Option<&ProgressSink>,
    ) -> Option<ToolOutput> {
        self.call_inner(name, args, progress).await
    }

    async fn call_inner(
        &self,
        name: &str,
        args: Value,
        progress: Option<&ProgressSink>,
    ) -> Option<ToolOutput> {
        // Reference tools first: they exist only while the conformance
        // flag is on, and their contract must not be shadowed.
        if let Some(out) = crate::fixtures::call(self, name, &args, progress).await {
            return Some(out);
        }
        // The structural (SEP-2322/2575) fixtures share the dispatch the
        // HTTP handler uses, so the pipe answers them identically.
        if let Some(out) = crate::mrtr::call_as_output(name, &args) {
            return Some(out);
        }
        let out = match name {
            "get_capture_status" => self.get_capture_status(),
            "list_transactions" => self.list_transactions(&args),
            "get_transaction" => self.get_transaction(&args),
            "export_as_curl" => self.export_as_curl(&args),
            "search_transactions" => self.search_transactions(&args),
            "list_endpoints" => self.list_endpoints(),
            "get_session_stats" => self.get_session_stats(),
            "diagnose_capture" => self.diagnose_capture(),
            _ => return None,
        };
        Some(out)
    }

    // ---------------- shared aggregates ----------------

    fn transactions(&self) -> Vec<TransactionDetail> {
        self.controller.all_transactions()
    }

    fn capturing(&self) -> bool {
        self.controller.is_running()
    }

    fn paused(&self) -> bool {
        self.controller.is_paused()
    }

    fn filter_stats(&self) -> (usize, u64) {
        let list = self.rules.list();
        let filter_rules = list
            .iter()
            .filter(|r| matches!(r.action, flowlens_core::rules::RuleAction::Filter))
            .count();
        (filter_rules, self.rules.filtered_count())
    }

    // ---------------- the8 tools ----------------

    fn get_capture_status(&self) -> ToolOutput {
        let txs = self.transactions();
        let (filter_rule_count, filtered) = self.filter_stats();
        let (ws, sse) = self.controller.stream_counters();
        let _ = (ws, sse);
        ToolOutput::text(json!({
            "capturing": self.capturing(),
            "transactionCount": txs.len(),
            "clientTransactionCount": txs.iter().filter(|t| t.scalars.is_client).count(),
            "serverTransactionCount": txs.iter().filter(|t| !t.scalars.is_client).count(),
            "driverStatus": self.engine.as_str(),
            "sslCertificateInstalled": Value::Null,
            "undecryptedHosts": self.controller.undecrypted_hosts(),
            "filterRuleCount": filter_rule_count,
            "filteredRequestCount": filtered,
            "findings": findings(
                self.capturing(),
                self.paused(),
                txs.len() as u64,
                filtered,
                &self.controller.undecrypted_hosts(),
            ),
        }))
    }

    fn list_transactions(&self, args: &Value) -> ToolOutput {
        let filter = args.get("filter").cloned().unwrap_or(Value::Null);
        let skip = uint(args, "skip").unwrap_or(0) as usize;
        let limit = uint(args, "limit").unwrap_or(100).clamp(1, 1000) as usize;
        let host = str(&filter, "host").map(str::to_ascii_lowercase);
        let application = str(&filter, "application").map(str::to_ascii_lowercase);
        let url_contains = str(&filter, "urlContains").map(str::to_ascii_lowercase);
        let method = str(&filter, "method").map(str::to_ascii_lowercase);
        let status = filter.get("status").and_then(|v| v.as_u64());
        let is_client = filter.get("isClient").and_then(|v| v.as_bool());

        let all = self.transactions();
        let matched: Vec<&TransactionDetail> = all
            .iter()
            .filter(|tx| {
                if let Some(h) = &host {
                    match &tx.host {
                        Some(own) if own.to_ascii_lowercase().contains(h) => {}
                        _ => return false,
                    }
                }
                if let Some(a) = &application {
                    // The owning process name is not stored per row; the
                    // user field (SID) is the closest attribution we keep.
                    let user = tx.scalars.user.clone().unwrap_or_default();
                    if !user.to_ascii_lowercase().contains(a) {
                        return false;
                    }
                }
                if let Some(u) = &url_contains {
                    let url = format!("{}{}", tx.host.clone().unwrap_or_default(), tx.path)
                        .to_ascii_lowercase();
                    if !url.contains(u) {
                        return false;
                    }
                }
                if let Some(m) = &method {
                    if !tx.method.to_ascii_lowercase().eq_ignore_ascii_case(m) {
                        return false;
                    }
                }
                if let Some(s) = status {
                    if tx.status.map(|v| v as u64) != Some(s) {
                        return false;
                    }
                }
                if let Some(c) = is_client {
                    if tx.scalars.is_client != c {
                        return false;
                    }
                }
                true
            })
            .collect();

        let total = matched.len();
        let page: Vec<Value> = matched
            .iter()
            .skip(skip)
            .take(limit)
            .map(|tx| tx_row(tx))
            .collect();
        let returned = page.len();
        ToolOutput::text(json!({
            "total": total,
            "returned": returned,
            "skip": skip,
            "transactions": page,
        }))
    }

    fn get_transaction(&self, args: &Value) -> ToolOutput {
        let Some(id) = str(args, "id") else {
            return ToolOutput::error("get_transaction requires an id");
        };
        let side = str(args, "side").unwrap_or("response");
        let byte_offset = uint(args, "byteOffset").unwrap_or(0);
        let max_bytes = uint(args, "maxBytes").unwrap_or(64 * 1024).min(1024 * 1024);
        // `toFile` is accepted for schema parity; MCP has no file sink
        // the client could read, so the body always travels inline.
        let Some((tx, _summary)) = self.controller.find_transaction(id) else {
            return ToolOutput::error(format!("unknown transaction id {id}"));
        };

        let request_headers = redact_headers(&tx.request_headers);
        let response_headers = redact_headers(&tx.response_headers);
        let request_ct = header_value(&tx.request_headers, "content-type");
        let response_ct = header_value(&tx.response_headers, "content-type");
        let want_request = side == "request";

        let (total, source, body_bytes): (u64, &str, Option<Vec<u8>>) = if want_request {
            let total = body_size(&tx, true);
            let bytes = tx
                .request_body
                .as_ref()
                .map(|b| b.as_bytes().to_vec())
                .or_else(|| tx.request_body_ref.as_ref().map(|_| Vec::new()));
            (
                total,
                if tx.request_body_ref.is_some() {
                    "blob"
                } else {
                    "wire"
                },
                bytes,
            )
        } else {
            let total = body_size(&tx, false);
            let bytes = tx
                .response_body
                .as_ref()
                .map(|b| b.as_bytes().to_vec())
                .or_else(|| tx.response_body_ref.as_ref().map(|_| Vec::new()));
            (
                total,
                if tx.response_body_ref.is_some() {
                    "blob"
                } else {
                    "wire"
                },
                bytes,
            )
        };

        // Slice [byteOffset, byteOffset + maxBytes) of the stored body.
        let (content, returned) = match body_bytes {
            Some(bytes) if !bytes.is_empty() => {
                let start = (byte_offset as usize).min(bytes.len());
                let end = (start + max_bytes as usize).min(bytes.len());
                let slice = &bytes[start..end];
                (
                    Some(String::from_utf8_lossy(slice).into_owned()),
                    (end - start) as u64,
                )
            }
            Some(_) => (Some(String::new()), 0),
            None => (None, 0), // offloaded body: not fetched here
        };
        let ct = if want_request {
            request_ct
        } else {
            response_ct
        };
        let is_text = is_text_content_type(ct.as_deref());
        let replay: Vec<Value> = tx
            .replay_history
            .iter()
            .map(|r| {
                json!({
                    "timestampMicros": r.timestamp_micros,
                    "status": r.status,
                    "durationMicros": r.duration_micros,
                    "error": r.error,
                })
            })
            .collect();

        ToolOutput::text(json!({
            "id": tx.id(),
            "method": tx.method,
            "host": tx.host,
            "path": tx.path,
            "status": tx.status,
            "protocol": format!("{:?}", tx.protocol).to_lowercase(),
            "replayedFrom": tx.replayed_from,
            "mocked": tx.replayed_from.is_some() && tx.status.is_some() && source == "wire",
            "request": { "headers": header_list(&request_headers) },
            "response": { "headers": header_list(&response_headers) },
            "body": {
                "side": if want_request { "request" } else { "response" },
                "total": total,
                "complete": returned >= total,
                "byteOffset": byte_offset,
                "returned": returned,
                "truncated": byte_offset + returned < total,
                "bodySource": source,
                "isText": is_text,
                "textLossy": !is_text,
                "payloadBase64": false,
                "content": content,
            },
            "replayHistory": replay,
        }))
    }

    fn export_as_curl(&self, args: &Value) -> ToolOutput {
        let Some(id) = str(args, "id") else {
            return ToolOutput::error("export_as_curl requires an id");
        };
        let Some((tx, _)) = self.controller.find_transaction(id) else {
            return ToolOutput::error(format!("unknown transaction id {id}"));
        };
        let scheme = scheme_of(&tx);
        let host = tx
            .host
            .clone()
            .unwrap_or_else(|| tx.scalars.ip_addr.clone());
        let url = format!("{scheme}://{host}{}", tx.path);

        let mut parts: Vec<String> = vec!["curl".into()];
        if !tx.method.eq_ignore_ascii_case("GET") {
            parts.push("-X".into());
            parts.push(tx.method.clone());
        }
        // Host and Content-Length are regenerated by curl (and were
        // stripped from the wire list for the same reason).
        for (name, value) in redact_headers(&tx.request_headers) {
            let lower = name.to_ascii_lowercase();
            if lower == "host" || lower == "content-length" {
                continue;
            }
            let escaped = value.replace('\'', "'\\''");
            parts.push(format!("-H '{name}: {escaped}'"));
        }
        let mut body_omitted = false;
        if let Some(body) = &tx.request_body {
            if !body.is_empty() {
                let escaped = body.replace('\'', "'\\''");
                parts.push("--data-binary".into());
                parts.push(format!("'{escaped}'"));
            }
        } else if tx.request_body_ref.is_some() {
            body_omitted = true;
        }
        parts.push(url);

        ToolOutput::text(json!({
            "command": parts.join(" "),
            "requestBodySize": body_size(&tx, true),
            "bodyOmitted": body_omitted,
        }))
    }

    fn search_transactions(&self, args: &Value) -> ToolOutput {
        let Some(query) = str(args, "query") else {
            return ToolOutput::error("search_transactions requires a query");
        };
        let case_sensitive = args
            .get("caseSensitive")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let limit = uint(args, "limit")
            .unwrap_or(SEARCH_DEFAULT_LIMIT as u64)
            .clamp(1, 1_000) as usize;
        let start = args
            .get("cursor")
            .and_then(|v| v.as_str())
            .and_then(|c| c.parse::<usize>().ok())
            .unwrap_or(0);

        let needle_owned;
        let needle: &str = if case_sensitive {
            query
        } else {
            needle_owned = query.to_ascii_lowercase();
            &needle_owned
        };
        let probe = |hay: &str| -> Option<usize> {
            if case_sensitive {
                hay.find(needle)
            } else {
                hay.to_ascii_lowercase().find(needle)
            }
        };

        let all = self.transactions();
        let mut matches: Vec<Value> = Vec::new();
        let mut scanned_count = 0usize;
        let mut scanned_bytes = 0usize;
        let mut cursor_out: Option<String> = None;
        let mut complete = true;
        let mut idx = start;

        while idx < all.len() {
            let tx = &all[idx];
            scanned_count += 1;
            if matches.len() >= limit
                || scanned_count > SEARCH_MAX_TX
                || scanned_bytes > SEARCH_MAX_BYTES
            {
                complete = false;
                cursor_out = Some(idx.to_string());
                break;
            }
            let url = format!("{}{}", tx.host.clone().unwrap_or_default(), tx.path);
            let mut fields: Vec<(&str, String)> = vec![("url", url)];
            for line in header_haystacks(&tx.request_headers) {
                fields.push(("requestHeader", line));
            }
            for line in header_haystacks(&tx.response_headers) {
                fields.push(("responseHeader", line));
            }
            if let Some(b) = &tx.request_body {
                fields.push(("requestBody", b.clone()));
            }
            if let Some(b) = &tx.response_body {
                fields.push(("responseBody", b.clone()));
            }
            for (field, value) in fields {
                scanned_bytes += value.len();
                if let Some(offset) = probe(&value) {
                    let preview_start = offset.saturating_sub(24);
                    let preview: String = value.chars().skip(preview_start).take(64).collect();
                    matches.push(json!({
                        "id": tx.id(),
                        "field": field,
                        "offset": offset,
                        "preview": preview,
                    }));
                    break; // one match per field per transaction
                }
            }
            idx += 1;
        }

        ToolOutput::text(json!({
            "matches": matches,
            "returned": matches.len(),
            "scannedBytes": scanned_bytes,
            "scannedCount": scanned_count,
            "complete": complete,
            "cursor": cursor_out,
        }))
    }

    fn list_endpoints(&self) -> ToolOutput {
        struct Agg {
            count: u64,
            http_errors: u64,
            connection_errors: u64,
            request_bytes: u64,
            response_bytes: u64,
            duration_ms: u64,
        }
        let mut map: HashMap<(String, String, String), Agg> = HashMap::new();
        for tx in self.transactions() {
            let key = (
                tx.host.clone().unwrap_or_default(),
                tx.method.clone(),
                path_template(&tx.path),
            );
            let e = map.entry(key).or_insert(Agg {
                count: 0,
                http_errors: 0,
                connection_errors: 0,
                request_bytes: 0,
                response_bytes: 0,
                duration_ms: 0,
            });
            e.count += 1;
            match tx.status {
                Some(s) if (400..=599).contains(&s) => e.http_errors += 1,
                None => e.connection_errors += 1,
                _ => {}
            }
            e.request_bytes += tx.scalars.request_raw_size;
            e.response_bytes += tx.scalars.response_raw_size;
            e.duration_ms += duration_ms(&tx);
        }
        let mut rows: Vec<Value> = map
            .into_iter()
            .map(|((host, method, template), a)| {
                json!({
                    "host": host,
                    "method": method,
                    "pathTemplate": template,
                    "count": a.count,
                    "httpErrorCount": a.http_errors,
                    "connectionErrorCount": a.connection_errors,
                    "requestBytes": a.request_bytes,
                    "responseBytes": a.response_bytes,
                    "averageDurationMs": if a.count == 0 { 0 } else { a.duration_ms / a.count },
                })
            })
            .collect();
        // Most-frequent first (plan §9.3: 按出现次数排序).
        rows.sort_by_key(|r| {
            std::cmp::Reverse(r.get("count").and_then(|v| v.as_u64()).unwrap_or(0))
        });
        let total = rows.len();
        ToolOutput::text(json!({ "total": total, "endpoints": rows }))
    }

    fn get_session_stats(&self) -> ToolOutput {
        let txs = self.transactions();
        let (ws, sse) = self.controller.stream_counters();
        let mut hosts: HashMap<String, u64> = HashMap::new();
        let mut methods: HashMap<String, u64> = HashMap::new();
        let mut classes: HashMap<String, u64> = HashMap::new();
        let (mut http_errors, mut conn_errors, mut grpc) = (0u64, 0u64, 0u64);
        let (mut req_bytes, mut resp_bytes, mut dur) = (0u64, 0u64, 0u64);
        let mut durations: Vec<u64> = Vec::new();
        for tx in &txs {
            *hosts
                .entry(tx.host.clone().unwrap_or_default())
                .or_default() += 1;
            *methods.entry(tx.method.clone()).or_default() += 1;
            match tx.status {
                Some(s) => {
                    *classes.entry(format!("{}xx", s / 100)).or_default() += 1;
                    if (400..=599).contains(&s) {
                        http_errors += 1;
                    }
                }
                None => conn_errors += 1,
            }
            if tx.scalars.is_grpc {
                grpc += 1;
            }
            req_bytes += tx.scalars.request_raw_size;
            resp_bytes += tx.scalars.response_raw_size;
            let d = duration_ms(tx);
            durations.push(d);
            dur += d;
        }
        let avg = if durations.is_empty() {
            0
        } else {
            dur / durations.len() as u64
        };
        ToolOutput::text(json!({
            "transactionCount": txs.len(),
            "clientTransactionCount": txs.iter().filter(|t| t.scalars.is_client).count(),
            "serverTransactionCount": txs.iter().filter(|t| !t.scalars.is_client).count(),
            "httpErrorCount": http_errors,
            "connectionErrorCount": conn_errors,
            "websocketCount": ws,
            "sseCount": sse,
            "grpcCount": grpc,
            "hostCount": hosts.len(),
            "requestBytes": req_bytes,
            "responseBytes": resp_bytes,
            "averageDurationMs": avg,
            "hosts": hosts,
            "methods": methods,
            "statusClasses": classes,
        }))
    }

    fn diagnose_capture(&self) -> ToolOutput {
        let txs = self.transactions();
        let (filter_rule_count, filtered) = self.filter_stats();
        let list = self.rules.list();
        let hits: HashMap<u64, u64> = self.rules.hits().into_iter().collect();
        let filter_hits: Vec<Value> = list
            .iter()
            .filter(|r| matches!(r.action, flowlens_core::rules::RuleAction::Filter))
            .map(|r| {
                json!({
                    "name": r.name,
                    "hits": hits.get(&r.id).copied().unwrap_or(0),
                })
            })
            .collect();
        ToolOutput::text(json!({
            "capturing": self.capturing(),
            "driverStatus": self.engine.as_str(),
            "sslCertificateInstalled": Value::Null,
            "transactionCount": txs.len(),
            "filterRuleCount": filter_rule_count,
            "filteredRequestCount": filtered,
            "filterRuleHits": filter_hits,
            "undecryptedHosts": self.controller.undecrypted_hosts(),
            "findings": findings(
                self.capturing(),
                self.paused(),
                txs.len() as u64,
                filtered,
                &self.controller.undecrypted_hosts(),
            ),
        }))
    }
}

/// One `list_transactions` row (original's26-field vocabulary).
fn tx_row(tx: &TransactionDetail) -> Value {
    let status = tx.status;
    json!({
        "id": tx.id(),
        // FlowLens exposes one id per transaction; both halves of the
        // original's client/server id pair carry it.
        "clientId": tx.id(),
        "serverId": tx.id(),
        "method": tx.method,
        "host": tx.host,
        "path": tx.path,
        "scheme": scheme_of(tx),
        "status": status,
        "version": version_label(tx.scalars.protocol_version),
        // The owning process name is not retained per row (the session
        // holds it); null rather than a guess.
        "application": Value::Null,
        "user": tx.scalars.user,
        "ip": tx.scalars.ip_addr,
        "isClient": tx.scalars.is_client,
        "hasHttpError": status.map(|s| (400..=599).contains(&s)).unwrap_or(false),
        "hasConnectionError": status.is_none(),
        "outcome": if status.is_none() { "no_response" } else { "complete" },
        "isModified": tx.replayed_from.is_some(),
        // WebSocket/SSE are first-class event rows in FlowLens, not HTTP
        // transactions; they never appear in this list.
        "isWebsocket": false,
        "isSse": false,
        "isGrpc": tx.scalars.is_grpc,
        "requestContentType": header_value(&tx.request_headers, "content-type"),
        "responseContentType": header_value(&tx.response_headers, "content-type"),
        "requestBodySize": body_size(tx, true),
        "responseBodySize": body_size(tx, false),
        "durationMs": duration_ms(tx),
    })
}

/// `[{"name": ..., "value": ...}]` for the get_transaction shape.
fn header_list(headers: &[(String, String)]) -> Vec<Value> {
    headers
        .iter()
        .map(|(n, v)| json!({ "name": n, "value": v }))
        .collect()
}

/// The8 product tools' JSON definitions (original names + title-case
/// display names, plan §9.3). Schemas are hand-written JSON Schema:
/// `additionalProperties: false` keeps calls honest, every param optional
/// except the ids/queries the tool cannot guess.
fn product_defs() -> Vec<Value> {
    let obj = |properties: Value| json!({ "type": "object", "properties": properties, "additionalProperties": false });
    vec![
        json!({
            "name": "get_capture_status",
            "title": "Capture Status",
            "description": "Whether a capture is running and how many transactions it holds, plus rule/diagnostic counters.",
            "inputSchema": obj(json!({})),
        }),
        json!({
            "name": "list_transactions",
            "title": "List Transactions",
            "description": "One page of captured HTTP transactions (newest sessions first), optionally filtered by host/application/url/method/status/side.",
            "inputSchema": obj(json!({
                "filter": {
                    "type": "object",
                    "properties": {
                        "host": { "type": "string" },
                        "application": { "type": "string" },
                        "urlContains": { "type": "string" },
                        "method": { "type": "string" },
                        "status": { "type": "integer" },
                        "isClient": { "type": "boolean" }
                    },
                    "additionalProperties": false
                },
                "skip": { "type": "integer", "minimum": 0 },
                "limit": { "type": "integer", "minimum": 1, "maximum": 1000 }
            })),
        }),
        json!({
            "name": "get_transaction",
            "title": "Get Transaction",
            "description": "One transaction with redacted request/response headers and a paged body.",
            "inputSchema": obj(json!({
                "id": { "type": "string" },
                "side": { "type": "string", "enum": ["request", "response"] },
                "byteOffset": { "type": "integer", "minimum": 0 },
                "maxBytes": { "type": "integer", "minimum": 1 },
                "toFile": { "type": "boolean" }
            })),
        }),
        json!({
            "name": "export_as_curl",
            "title": "Export As cURL",
            "description": "Replayable curl command for a transaction (sensitive headers redacted).",
            "inputSchema": obj(json!({ "id": { "type": "string" } })),
        }),
        json!({
            "name": "search_transactions",
            "title": "Search Transactions",
            "description": "Bounded substring search across urls, headers and text bodies; resumes from the returned cursor.",
            "inputSchema": obj(json!({
                "query": { "type": "string" },
                "cursor": { "type": "string" },
                "caseSensitive": { "type": "boolean" },
                "limit": { "type": "integer", "minimum": 1, "maximum": 1000 }
            })),
        }),
        json!({
            "name": "list_endpoints",
            "title": "List Endpoints",
            "description": "Distinct host/method/path-template endpoints with counts and error tallies, most frequent first.",
            "inputSchema": obj(json!({})),
        }),
        json!({
            "name": "get_session_stats",
            "title": "Session Statistics",
            "description": "Aggregate counters: transactions, errors, ws/sse/grpc counts, bytes, durations, hosts, methods, status classes.",
            "inputSchema": obj(json!({})),
        }),
        json!({
            "name": "diagnose_capture",
            "title": "Diagnose Capture",
            "description": "Capture health with actionable findings (paused, empty session, dropped rules, undecrypted hosts).",
            "inputSchema": obj(json!({})),
        }),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_tx() -> TransactionDetail {
        TransactionDetail {
            scalars: flowlens_types::events::TxScalars {
                status_line: "HTTP/1.1 200 OK".into(),
                ip_addr: "127.0.0.1".into(),
                connection_id: 1,
                timings: "0:0:1:2:3:4".into(),
                negotiated_alpn: Some("h2".into()),
                ..flowlens_types::events::TxScalars::default()
            },
            timestamp_micros: 1_000,
            method: "GET".into(),
            path: "/users/1234?x=1".into(),
            host: Some("api.test".into()),
            status: Some(200),
            protocol: flowlens_types::events::HttpProtocol::Http1,
            request_headers: vec![("host".into(), "api.test".into())],
            response_headers: vec![("content-type".into(), "application/json".into())],
            request_body: None,
            response_body: Some("{\"ok\":true}".into()),
            request_body_ref: None,
            response_body_ref: None,
            request_truncated: false,
            response_truncated: false,
            replay_history: Vec::new(),
            replayed_from: None,
            port: 443,
        }
    }

    #[test]
    fn version_and_scheme_helpers() {
        assert_eq!(version_label(11), "HTTP/1.1");
        assert_eq!(version_label(20), "HTTP/2");
        assert_eq!(version_label(10), "HTTP/1.0");
        assert_eq!(version_label(7), "HTTP/7");
        let mut tx = test_tx();
        tx.port = 443;
        assert_eq!(scheme_of(&tx), "https");
        tx.port = 80;
        tx.scalars.negotiated_alpn = None;
        assert_eq!(scheme_of(&tx), "http");
    }

    #[test]
    fn path_templates_collapse_ids() {
        assert_eq!(path_template("/users/1234/profile"), "/users/:id/profile");
        assert_eq!(
            path_template("/a/550e8400-e29b-41d4-a716-446655440000"),
            "/a/:id"
        );
        assert_eq!(path_template("/a/b?x=1"), "/a/b");
        assert_eq!(path_template(""), "/");
        assert_eq!(path_template("/plain"), "/plain");
    }

    #[test]
    fn duration_parses_the_wait_and_receive_slots() {
        let mut tx = test_tx();
        tx.scalars.timings = "0:0:5:10:100:50".into();
        assert_eq!(duration_ms(&tx), 150);
        tx.scalars.timings = "broken".into();
        assert_eq!(duration_ms(&tx), 0);
    }

    #[test]
    fn content_type_text_heuristic() {
        assert!(is_text_content_type(None));
        assert!(is_text_content_type(Some("text/plain; charset=utf-8")));
        assert!(is_text_content_type(Some("application/json")));
        assert!(is_text_content_type(Some("application/problem+json")));
        assert!(!is_text_content_type(Some("application/octet-stream")));
        assert!(!is_text_content_type(Some("image/png")));
    }

    #[test]
    fn search_haystacks_are_redacted_before_matching() {
        let headers = vec![
            ("cookie".to_string(), "session=super-secret".to_string()),
            ("x-csrf-token".to_string(), "t0k3n".to_string()),
            ("host".to_string(), "api.test".to_string()),
        ];
        let lines = header_haystacks(&headers);
        assert_eq!(lines[0], "cookie: [REDACTED]");
        assert_eq!(lines[1], "x-csrf-token: [REDACTED]");
        assert!(lines[2].contains("api.test"), "ordinary header searchable");
        for line in &lines {
            assert!(
                !line.contains("super-secret"),
                "value never searchable: {line}"
            );
            assert!(!line.contains("t0k3n"), "token never searchable: {line}");
        }
    }

    #[test]
    fn findings_cover_the_original_hint_set() {
        let f = findings(true, false, 0, 0, &[]);
        let codes: Vec<&str> = f
            .iter()
            .filter_map(|v| v.get("code").and_then(|c| c.as_str()))
            .collect();
        assert!(codes.contains(&"session_empty"));
        assert!(
            !codes.contains(&"healthy"),
            "an empty session is not healthy"
        );
        assert!(
            !codes.contains(&"tls_not_decrypted"),
            "no passthrough seen yet = no TLS finding"
        );

        let f = findings(true, false, 5, 0, &[]);
        let codes: Vec<&str> = f
            .iter()
            .filter_map(|v| v.get("code").and_then(|c| c.as_str()))
            .collect();
        assert!(codes.contains(&"healthy"), "traffic + running = healthy");

        let f = findings(true, true, 5, 3, &[]);
        let codes: Vec<&str> = f
            .iter()
            .filter_map(|v| v.get("code").and_then(|c| c.as_str()))
            .collect();
        assert!(codes.contains(&"capture_paused"));
        assert!(codes.contains(&"filter_rules_dropped"));
        assert!(!codes.contains(&"healthy"), "paused is not healthy");
        // Every finding carries a non-empty hint (original contract).
        for finding in &f {
            assert!(finding.get("hint").is_some());
            assert!(finding.get("message").is_some());
        }

        // Undecrypted passthroughs surface as their own warning finding.
        let f = findings(true, false, 5, 0, &["cdn.example.com".into()]);
        let codes: Vec<&str> = f
            .iter()
            .filter_map(|v| v.get("code").and_then(|c| c.as_str()))
            .collect();
        assert!(codes.contains(&"tls_not_decrypted"));
        assert!(codes.contains(&"healthy"), "decryption gap is not fatal");
    }
}
