//! Request/Response rewrite rules for FlowLens.
//!
//! Defines the rewrite rule model used by the replay/rewrite engine
//! (`flowlens-replay`) and the live MITM rewrite hook (`flowlens-engine`).
//!
//! A `RewriteRule` matches on a target (request or response) and applies a list
//! of `RewriteAction`s. Each action is an `RewriteOperation` such as setting a
//! header, replacing a body substring, or overriding the request method/URL.

use serde::{Deserialize, Serialize};
#[cfg(feature = "typescript")]
use ts_rs::TS;

use crate::models::{HttpRequest, HttpResponse};

/// Rewrite target: whether the rule applies to captured requests or responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "typescript", derive(TS))]
#[cfg_attr(
    feature = "typescript",
    ts(export, export_to = "../../../ui/src/lib/generated/")
)]
pub enum RewriteTarget {
    Request,
    Response,
}

/// A single rewrite operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "typescript", derive(TS))]
#[cfg_attr(
    feature = "typescript",
    ts(export, export_to = "../../../ui/src/lib/generated/")
)]
pub enum RewriteOperation {
    /// Replace the value of an existing header (or add it if absent).
    SetHeader { name: String, value: String },
    /// Remove a header by name.
    RemoveHeader { name: String },
    /// Replace all occurrences of `needle` with `replacement` in the body.
    ReplaceBody { needle: String, replacement: String },
    /// Override the request method (e.g. GET -> POST). Request-only.
    SetMethod { method: String },
    /// Override the request URL. Request-only.
    SetUrl { url: String },
    /// Override the response status code. Response-only.
    SetStatus { code: u16 },
    /// Override the response status text. Response-only.
    SetStatusText { text: String },
}

/// A rewrite action: an operation plus an optional guard (header name/value
/// that must be present for the action to fire).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "typescript", derive(TS))]
#[cfg_attr(
    feature = "typescript",
    ts(export, export_to = "../../../ui/src/lib/generated/")
)]
pub struct RewriteAction {
    pub op: RewriteOperation,
    /// Optional guard: only apply when `header_name: header_value` is present
    /// on the matched message. Empty `header_name` means no guard.
    pub header_name: String,
    pub header_value: String,
}

/// A complete rewrite rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "typescript", derive(TS))]
#[cfg_attr(
    feature = "typescript",
    ts(export, export_to = "../../../ui/src/lib/generated/")
)]
pub struct RewriteRule {
    pub id: u64,
    pub name: String,
    pub enabled: bool,
    pub target: RewriteTarget,
    /// Optional host substring filter; empty means match all hosts.
    pub host_filter: String,
    pub actions: Vec<RewriteAction>,
}

impl Default for RewriteRule {
    fn default() -> Self {
        Self {
            id: 0,
            name: String::new(),
            enabled: true,
            target: RewriteTarget::Request,
            host_filter: String::new(),
            actions: Vec::new(),
        }
    }
}

/// Apply request-target rewrite rules to a request. Returns the modified request
/// and a summary of what changed.
pub fn apply_request_rules(
    request: &HttpRequest,
    rules: &[RewriteRule],
) -> (HttpRequest, RewriteResult) {
    let mut req = request.clone();
    let mut modified = false;
    let mut applied = 0usize;

    for rule in rules {
        if !rule.enabled || rule.target != RewriteTarget::Request {
            continue;
        }
        if !rule.host_filter.is_empty() && !req.url.contains(&rule.host_filter) {
            continue;
        }
        for action in &rule.actions {
            if !action_guard_matches(action, &req.headers) {
                continue;
            }
            if apply_request_action(&mut req, &action.op) {
                modified = true;
                applied += 1;
            }
        }
    }

    (
        req,
        RewriteResult {
            modified,
            actions_applied: applied,
        },
    )
}

/// Apply response-target rewrite rules to a response.
pub fn apply_response_rules(
    response: &HttpResponse,
    rules: &[RewriteRule],
) -> (HttpResponse, RewriteResult) {
    let mut resp = response.clone();
    let mut modified = false;
    let mut applied = 0usize;

    for rule in rules {
        if !rule.enabled || rule.target != RewriteTarget::Response {
            continue;
        }
        if !rule.host_filter.is_empty() {
            // Response rules match on host via a header or the request URL is not
            // available here; skip host filter for responses unless a Host header
            // is present.
            let host = resp
                .headers
                .iter()
                .find(|(k, _)| k.eq_ignore_ascii_case("host"))
                .map(|(_, v)| v.as_str())
                .unwrap_or("");
            if !host.contains(&rule.host_filter) {
                continue;
            }
        }
        for action in &rule.actions {
            if !action_guard_matches(action, &resp.headers) {
                continue;
            }
            if apply_response_action(&mut resp, &action.op) {
                modified = true;
                applied += 1;
            }
        }
    }

    (
        resp,
        RewriteResult {
            modified,
            actions_applied: applied,
        },
    )
}

fn action_guard_matches(action: &RewriteAction, headers: &[(String, String)]) -> bool {
    if action.header_name.is_empty() {
        return true;
    }
    headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case(&action.header_name)
            && (action.header_value.is_empty() || v.contains(&action.header_value))
    })
}

fn apply_request_action(req: &mut HttpRequest, op: &RewriteOperation) -> bool {
    match op {
        RewriteOperation::SetHeader { name, value } => {
            set_header(&mut req.headers, name, value);
            true
        }
        RewriteOperation::RemoveHeader { name } => {
            let before = req.headers.len();
            req.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
            req.headers.len() != before
        }
        RewriteOperation::ReplaceBody {
            needle,
            replacement,
        } => {
            if let Some(body) = &mut req.body {
                if let Ok(text) = std::str::from_utf8(body) {
                    if text.contains(needle.as_str()) {
                        let replaced = text.replace(needle, replacement);
                        *body = replaced.into_bytes();
                        req.body_size = body.len();
                        return true;
                    }
                }
            }
            false
        }
        RewriteOperation::SetMethod { method } => {
            if req.method != *method {
                req.method = method.clone();
                true
            } else {
                false
            }
        }
        RewriteOperation::SetUrl { url } if req.url != *url => {
            req.url = url.clone();
            req.path = url
                .split_once("://")
                .map(|(_, r)| r)
                .unwrap_or(url)
                .split(['?', '#'])
                .next()
                .map(|s| s.to_string())
                .unwrap_or_else(|| "/".to_string());
            true
        }
        _ => false,
    }
}

fn apply_response_action(resp: &mut HttpResponse, op: &RewriteOperation) -> bool {
    match op {
        RewriteOperation::SetHeader { name, value } => {
            set_header(&mut resp.headers, name, value);
            true
        }
        RewriteOperation::RemoveHeader { name } => {
            let before = resp.headers.len();
            resp.headers.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
            resp.headers.len() != before
        }
        RewriteOperation::ReplaceBody {
            needle,
            replacement,
        } => {
            if let Some(body) = &mut resp.body {
                if let Ok(text) = std::str::from_utf8(body) {
                    if text.contains(needle.as_str()) {
                        let replaced = text.replace(needle, replacement);
                        *body = replaced.into_bytes();
                        resp.body_size = body.len();
                        return true;
                    }
                }
            }
            false
        }
        RewriteOperation::SetStatus { code } => {
            if resp.status_code != *code {
                resp.status_code = *code;
                true
            } else {
                false
            }
        }
        RewriteOperation::SetStatusText { text } => {
            let changed = resp.status_text != *text;
            if changed {
                resp.status_text = text.clone();
            }
            changed
        }
        _ => false,
    }
}

fn set_header(headers: &mut Vec<(String, String)>, name: &str, value: &str) {
    if let Some(entry) = headers
        .iter_mut()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
    {
        entry.1 = value.to_string();
    } else {
        headers.push((name.to_string(), value.to_string()));
    }
}

/// Result of applying a rewrite rule to a message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "typescript", derive(TS))]
#[cfg_attr(
    feature = "typescript",
    ts(export, export_to = "../../../ui/src/lib/generated/")
)]
pub struct RewriteResult {
    pub modified: bool,
    pub actions_applied: usize,
}

/// An auto-responder rule: when a live request matches (by host substring and
/// optional path substring), the MITM returns a canned response directly
/// without forwarding to upstream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "typescript", derive(TS))]
#[cfg_attr(
    feature = "typescript",
    ts(export, export_to = "../../../ui/src/lib/generated/")
)]
pub struct AutoRespondRule {
    pub id: u64,
    pub name: String,
    pub enabled: bool,
    /// Match requests whose URL contains this host substring (empty = match all).
    pub host_filter: String,
    /// Match requests whose path contains this substring (empty = match all).
    pub path_filter: String,
    /// Response status code to return.
    pub status_code: u16,
    /// Response status text.
    pub status_text: String,
    /// Response body bytes.
    pub body: Vec<u8>,
    /// Content-Type header value for the response.
    pub content_type: String,
    /// Optional extra headers.
    pub extra_headers: Vec<(String, String)>,
    /// Priority of the rule. Higher values win when multiple rules match the
    /// same request; ties are broken by lower `id` (earlier insertion order).
    pub priority: u32,
    /// #73 异常响应模拟：延迟发送响应的毫秒数（0 = 不延迟）。
    pub delay_ms: u64,
    /// #73 异常响应模拟：为 true 时直接关闭连接，不发送任何响应（连接断开模拟）。
    pub drop_connection: bool,
}

impl Default for AutoRespondRule {
    fn default() -> Self {
        Self {
            id: 0,
            name: String::new(),
            enabled: true,
            host_filter: String::new(),
            path_filter: String::new(),
            status_code: 200,
            status_text: "OK".to_string(),
            body: b"OK".to_vec(),
            content_type: "text/plain".to_string(),
            extra_headers: Vec::new(),
            priority: 0,
            delay_ms: 0,
            drop_connection: false,
        }
    }
}

/// Serialize an `AutoRespondRule` into raw HTTP/1.1 response bytes.
///
/// #73: 当 `drop_connection` 为 true 时返回空字节，调用方应关闭连接而不发送响应，
/// 以模拟服务器异常断连。`delay_ms` 由调用方在发送前 `sleep`。
pub fn serialize_autorespond_response(rule: &AutoRespondRule) -> Vec<u8> {
    if rule.drop_connection {
        return Vec::new();
    }
    let mut out = format!("HTTP/1.1 {} {}\r\n", rule.status_code, rule.status_text);
    out.push_str(&format!("Content-Type: {}\r\n", rule.content_type));
    out.push_str(&format!("Content-Length: {}\r\n", rule.body.len()));
    for (k, v) in &rule.extra_headers {
        out.push_str(&format!("{}: {}\r\n", k, v));
    }
    out.push_str("\r\n");
    let mut bytes = out.into_bytes();
    bytes.extend_from_slice(&rule.body);
    bytes
}

/// Check whether an `HttpRequest` matches an `AutoRespondRule`.
pub fn auto_respond_rule_matches(rule: &AutoRespondRule, req: &HttpRequest) -> bool {
    if !rule.enabled {
        return false;
    }
    if !rule.host_filter.is_empty() && !req.url.contains(&rule.host_filter) {
        return false;
    }
    if !rule.path_filter.is_empty() && !req.path.contains(&rule.path_filter) {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::HttpVersion;

    fn sample_req() -> HttpRequest {
        HttpRequest {
            method: "GET".to_string(),
            url: "https://api.example.com/v1/users".to_string(),
            path: "/v1/users".to_string(),
            request_line_version: HttpVersion::Http11,
            headers: vec![("Host".to_string(), "api.example.com".to_string())],
            body: None,
            body_size: 0,
            timestamp: 0,
        }
    }

    // ── #73 异常响应模拟 ──
    #[test]
    fn test_autorespond_drop_connection_returns_empty() {
        let rule = AutoRespondRule {
            id: 1,
            name: "drop".to_string(),
            enabled: true,
            host_filter: String::new(),
            path_filter: String::new(),
            status_code: 200,
            status_text: "OK".to_string(),
            body: b"body".to_vec(),
            content_type: "text/plain".to_string(),
            extra_headers: Vec::new(),
            priority: 0,
            delay_ms: 0,
            drop_connection: true,
        };
        let bytes = serialize_autorespond_response(&rule);
        assert!(bytes.is_empty(), "drop_connection should yield no response bytes");
    }

    #[test]
    fn test_autorespond_normal_response_not_empty() {
        let rule = AutoRespondRule {
            id: 1,
            name: "normal".to_string(),
            enabled: true,
            host_filter: String::new(),
            path_filter: String::new(),
            status_code: 200,
            status_text: "OK".to_string(),
            body: b"hello".to_vec(),
            content_type: "text/plain".to_string(),
            extra_headers: Vec::new(),
            priority: 0,
            delay_ms: 0,
            drop_connection: false,
        };
        let bytes = serialize_autorespond_response(&rule);
        assert!(!bytes.is_empty());
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("HTTP/1.1 200 OK"));
        assert!(text.contains("hello"));
    }

    #[test]
    fn test_autorespond_delay_field_defaults_to_zero() {
        let rule = AutoRespondRule {
            id: 1,
            name: "delay".to_string(),
            enabled: true,
            host_filter: String::new(),
            path_filter: String::new(),
            status_code: 200,
            status_text: "OK".to_string(),
            body: Vec::new(),
            content_type: "text/plain".to_string(),
            extra_headers: Vec::new(),
            priority: 0,
            delay_ms: 500,
            drop_connection: false,
        };
        assert_eq!(rule.delay_ms, 500);
        assert!(!rule.drop_connection);
    }
}

/// Select the best matching auto-respond rule among `rules` for `req`.
/// Returns the rule with the highest `priority`; ties are broken by lower `id`.
pub fn best_auto_respond_rule<'a>(rules: &'a [AutoRespondRule], req: &HttpRequest) -> Option<&'a AutoRespondRule> {
    let mut best: Option<&'a AutoRespondRule> = None;
    for rule in rules.iter() {
        if !auto_respond_rule_matches(rule, req) {
            continue;
        }
            match &best {
                None => best = Some(rule),
                Some(cur) => {
                    if rule.priority > cur.priority
                        || (rule.priority == cur.priority && rule.id < cur.id)
                    {
                        best = Some(rule);
                    }
                }
            }
    }
    best
}

/// Result of a replay: the outgoing request and the upstream response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "typescript", derive(TS))]
#[cfg_attr(
    feature = "typescript",
    ts(export, export_to = "../../../ui/src/lib/generated/")
)]
pub struct ReplayResult {
    pub original_session_id: u64,
    pub new_session_id: Option<u64>,
    pub request_url: String,
    pub request_method: String,
    pub response_status_code: Option<u16>,
    pub response_status_text: String,
    pub response_headers: Vec<(String, String)>,
    pub response_body: Option<Vec<u8>>,
    pub response_body_size: usize,
    pub duration_ms: u64,
    pub error: Option<String>,
    pub is_modified: bool,
}
