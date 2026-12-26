//! HAR1.2 export/import (plan §13 M4: "HAR 1.2 导入导出").
//!
//! The currency is [`HttpEvent`] — export maps the detail payload
//! (headers + inline bodies) into HAR entries, import rebuilds events the
//! UI can ingest directly. Round-trip preserves everything HAR can carry
//! (method, url, status, headers, bodies, timestamps); wire-only fields
//! such as byte counters have no HAR counterpart and are derived from the
//! bodies on import.

use flowlens_types::events::{EventDirection, EventMeta, HttpDetail, HttpEvent};
use flowlens_types::status::EngineKind;
use serde::{Deserialize, Serialize};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

use crate::error::StoreResult;

/// HAR document (`{"log": ...}`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HarDoc {
    pub log: HarLog,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HarLog {
    pub version: String,
    pub creator: HarCreator,
    pub entries: Vec<HarEntry>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HarCreator {
    pub name: String,
    pub version: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HarEntry {
    pub started_date_time: String,
    /// Total time in milliseconds.
    pub time: f64,
    pub request: HarRequest,
    pub response: HarResponse,
    #[serde(default)]
    pub cache: serde_json::Value,
    pub timings: HarTimings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_ip_address: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connection: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HarRequest {
    pub method: String,
    pub url: String,
    pub http_version: String,
    pub headers: Vec<HarNameValue>,
    #[serde(default)]
    pub query_string: Vec<HarNameValue>,
    #[serde(default)]
    pub cookies: Vec<HarNameValue>,
    pub body_size: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub post_data: Option<HarPostData>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HarPostData {
    pub mime_type: String,
    #[serde(default)]
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HarResponse {
    pub status: u16,
    pub status_text: String,
    pub http_version: String,
    pub headers: Vec<HarNameValue>,
    #[serde(default)]
    pub cookies: Vec<HarNameValue>,
    pub content: HarContent,
    #[serde(default)]
    pub redirect_url: String,
    pub headers_size: i64,
    pub body_size: i64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HarContent {
    pub size: i64,
    pub mime_type: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HarTimings {
    /// `-1` means "not applicable/unknown" per the HAR spec.
    pub blocked: f64,
    pub dns: f64,
    pub connect: f64,
    pub send: f64,
    pub receive: f64,
    pub wait: f64,
    pub ssl: f64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HarNameValue {
    pub name: String,
    pub value: String,
}

fn unknown_timing() -> f64 {
    -1.0
}

fn rfc3339(micros: i64) -> String {
    OffsetDateTime::from_unix_timestamp_nanos(micros as i128 * 1000)
        .map(|dt| dt.format(&Rfc3339).unwrap_or_default())
        .unwrap_or_default()
}

fn header_pairs(pairs: &[(String, String)]) -> Vec<HarNameValue> {
    pairs
        .iter()
        .map(|(n, v)| HarNameValue {
            name: n.clone(),
            value: v.clone(),
        })
        .collect()
}

fn split_url(url: &str) -> (Option<String>, String) {
    // Absolute URL → host + path; anything else is already a path.
    let rest = ["http://", "https://"]
        .iter()
        .find_map(|scheme| url.strip_prefix(scheme))
        .unwrap_or(url);
    if rest == url {
        return (None, url.to_string());
    }
    match rest.split_once('/') {
        Some((host, path)) => (Some(host.to_string()), format!("/{path}")),
        None => (Some(rest.to_string()), "/".to_string()),
    }
}

fn query_pairs(path: &str) -> Vec<HarNameValue> {
    let Some((_, query)) = path.split_once('?') else {
        return Vec::new();
    };
    query
        .split('&')
        .filter(|p| !p.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((k, v)) => HarNameValue {
                name: k.to_string(),
                value: v.to_string(),
            },
            None => HarNameValue {
                name: pair.to_string(),
                value: String::new(),
            },
        })
        .collect()
}

/// Build a HAR1.2 document from HTTP transactions (non-HTTP events are
/// ignored).
pub fn export_har_doc(events: &[HttpEvent]) -> StoreResult<HarDoc> {
    let entries = events.iter().map(entry_from_event).collect();
    Ok(HarDoc {
        log: HarLog {
            version: "1.2".into(),
            creator: HarCreator {
                name: "FlowLens".into(),
                version: env!("CARGO_PKG_VERSION").into(),
            },
            entries,
        },
    })
}

/// Serialize events to a HAR1.2 JSON document.
pub fn export_har(events: &[HttpEvent]) -> StoreResult<String> {
    Ok(serde_json::to_string_pretty(&export_har_doc(events)?)?)
}

fn entry_from_event(e: &HttpEvent) -> HarEntry {
    let detail = e.detail.as_ref();
    let duration_ms = e.duration_micros.map(|d| d as f64 / 1000.0).unwrap_or(0.0);
    let content_type = e.content_type.clone().unwrap_or_default();
    let request_body = detail.and_then(|d| d.request_body.clone());
    let response_body = detail.and_then(|d| d.response_body.clone());

    let url = match &e.host {
        Some(host) => format!("http://{host}{}", e.path),
        None => e.path.clone(),
    };

    HarEntry {
        started_date_time: rfc3339(e.meta.timestamp_micros),
        time: duration_ms,
        request: HarRequest {
            method: e.method.clone(),
            url,
            http_version: "HTTP/1.1".into(),
            headers: detail
                .map(|d| header_pairs(&d.request_headers))
                .unwrap_or_default(),
            query_string: query_pairs(&e.path),
            cookies: Vec::new(),
            body_size: request_body.as_ref().map(|b| b.len() as i64).unwrap_or(-1),
            post_data: request_body.map(|text| HarPostData {
                mime_type: content_type.clone(),
                text,
            }),
        },
        response: HarResponse {
            status: e.status.unwrap_or(0),
            status_text: String::new(),
            http_version: "HTTP/1.1".into(),
            headers: detail
                .map(|d| header_pairs(&d.response_headers))
                .unwrap_or_default(),
            cookies: Vec::new(),
            content: HarContent {
                size: response_body
                    .as_ref()
                    .map(|b| b.len() as i64)
                    .unwrap_or(e.response_bytes as i64),
                mime_type: content_type.clone(),
                text: response_body,
            },
            redirect_url: String::new(),
            headers_size: -1,
            body_size: detail
                .and_then(|d| d.response_body.as_ref())
                .map(|b| b.len() as i64)
                .unwrap_or(-1),
        },
        cache: serde_json::Value::Null,
        timings: HarTimings {
            blocked: unknown_timing(),
            dns: unknown_timing(),
            connect: unknown_timing(),
            send: unknown_timing(),
            receive: duration_ms,
            wait: unknown_timing(),
            ssl: unknown_timing(),
        },
        server_ip_address: None,
        connection: None,
    }
}

/// Parse a HAR1.2 document back into events the UI can ingest.
pub fn import_har(json: &str) -> StoreResult<Vec<HttpEvent>> {
    let doc: HarDoc = serde_json::from_str(json)?;
    Ok(doc.log.entries.iter().map(event_from_entry).collect())
}

fn event_from_entry(entry: &HarEntry) -> HttpEvent {
    let micros = OffsetDateTime::parse(&entry.started_date_time, &Rfc3339)
        .map(|dt| dt.unix_timestamp_nanos() / 1000)
        .unwrap_or(0) as i64;
    let (host, path) = split_url(&entry.request.url);
    let request_body = entry.request.post_data.as_ref().map(|p| p.text.clone());
    let response_body = entry.response.content.text.clone();
    let content_type = if entry.response.content.mime_type.is_empty() {
        None
    } else {
        Some(entry.response.content.mime_type.clone())
    };
    let duration = if entry.time > 0.0 {
        Some((entry.time * 1000.0).round() as i64)
    } else {
        None
    };
    // HAR carries the HTTP version; map it onto our protocol enum. The
    // 23-field scalar block is FlowLens-native and has no HAR mapping.
    let protocol = if entry.request.http_version.contains("2") {
        flowlens_types::events::HttpProtocol::Http2
    } else {
        flowlens_types::events::HttpProtocol::Http1
    };

    HttpEvent {
        meta: EventMeta::new(None, micros, EventDirection::Outbound),
        host,
        method: entry.request.method.clone(),
        path,
        status: Some(entry.response.status),
        content_type,
        request_bytes: request_body.as_ref().map(|b| b.len() as u64).unwrap_or(0),
        response_bytes: response_body.as_ref().map(|b| b.len() as u64).unwrap_or(0),
        duration_micros: duration,
        detail: Some(HttpDetail {
            request_headers: entry
                .request
                .headers
                .iter()
                .map(|h| (h.name.clone(), h.value.clone()))
                .collect(),
            response_headers: entry
                .response
                .headers
                .iter()
                .map(|h| (h.name.clone(), h.value.clone()))
                .collect(),
            request_body,
            response_body,
            request_body_ref: None,
            response_body_ref: None,
            request_truncated: false,
            response_truncated: false,
            hdp: None,
        }),
        protocol,
        stream_id: None,
        tx: None,
        replayed_from: None,
        mocked: false,
        engine: EngineKind::Mock,
    }
}
