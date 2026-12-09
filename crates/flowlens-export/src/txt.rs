//! TXT export for FlowLens traffic sessions.
//!
//! Exports captured sessions as human-readable plain text, similar to the
//! "Save Content" / "Export to TXT" feature in HTTP Debugger Pro.
//! Each session is written as:
//!
//!   ====================================================================
//!   Session #1 - GET https://example.com/api/users
//!   ====================================================================
//!   Process: chrome.exe (PID 1234)
//!   Protocol: HTTP/2
//!   Started: 2026-12-07 10:00:00
//!   Duration: 5 ms
//!   TLS: TLSv1.3 (h2)
//!   --------------------------------------------------------------------
//!   REQUEST
//!   --------------------------------------------------------------------
//!   Host: example.com
//!   ...
//!   --------------------------------------------------------------------
//!   RESPONSE
//!   --------------------------------------------------------------------
//!   HTTP/1.1 200 OK
//!   Content-Type: application/json
//!   ...
//!   --------------------------------------------------------------------
//!   BODY (13 bytes)
//!   --------------------------------------------------------------------
//!   {"ok":true}
//!   ====================================================================

use flowlens_core::models::TrafficSession;
use std::path::Path;

/// TXT export trait.
pub trait TxtExporter: Send + Sync {
    /// Serialize sessions to a plain-text string.
    fn export(&self, sessions: &[TrafficSession]) -> anyhow::Result<String>;
    /// Serialize sessions to a TXT file.
    fn export_to_file(&self, sessions: &[TrafficSession], path: &Path) -> anyhow::Result<()>;
}

/// Default TXT exporter implementation.
pub struct TxtExporterImpl;

impl TxtExporterImpl {
    pub fn new() -> Self {
        Self
    }
}

impl Default for TxtExporterImpl {
    fn default() -> Self {
        Self::new()
    }
}

impl TxtExporter for TxtExporterImpl {
    fn export(&self, sessions: &[TrafficSession]) -> anyhow::Result<String> {
        let mut out = String::new();
        for (i, s) in sessions.iter().enumerate() {
            let id = i + 1;
            let method = s
                .http_request
                .as_ref()
                .map(|r| r.method.as_str())
                .unwrap_or("-");
            let url = s
                .http_request
                .as_ref()
                .map(|r| r.url.as_str())
                .unwrap_or("-");
            let protocol = match s.protocol {
                flowlens_core::models::ProtocolKind::Http1 => "HTTP/1.x",
                flowlens_core::models::ProtocolKind::Http2 => "HTTP/2",
                flowlens_core::models::ProtocolKind::WebSocket => "WebSocket",
                flowlens_core::models::ProtocolKind::Sse => "SSE",
                flowlens_core::models::ProtocolKind::Grpc => "gRPC",
                flowlens_core::models::ProtocolKind::Unknown => "Unknown",
            };
            let started = format_ts(s.started_at);
            let duration = s
                .ended_at
                .map(|e| e - s.started_at)
                .unwrap_or(0);
            let tls_info = s
                .tls
                .as_ref()
                .map(|t| {
                    let ver = match t.tls_version {
                        flowlens_core::models::TlsVersion::Tls10 => "TLSv1.0",
                        flowlens_core::models::TlsVersion::Tls11 => "TLSv1.1",
                        flowlens_core::models::TlsVersion::Tls12 => "TLSv1.2",
                        flowlens_core::models::TlsVersion::Tls13 => "TLSv1.3",
                    };
                    format!("{} ({})", ver, t.alpn.as_deref().unwrap_or("-"))
                })
                .unwrap_or_else(|| "None".to_string());

            out.push_str(&format!(
                "====================================================================\n\
                 Session #{id} - {method} {url}\n\
                 ====================================================================\n\
                 Process: {}\n\
                 Protocol: {protocol}\n\
                 Started: {started}\n\
                 Duration: {duration} µs\n\
                 TLS: {tls_info}\n\
                 --------------------------------------------------------------------\n\
                 REQUEST\n\
                 --------------------------------------------------------------------\n\
                 {}\n\
                 --------------------------------------------------------------------\n\
                 RESPONSE\n\
                 --------------------------------------------------------------------\n\
                 {}\n\
                 --------------------------------------------------------------------\n\
                 BODY ({} bytes)\n\
                 --------------------------------------------------------------------\n\
                 {}\n",
                s.process.name,
                headers_to_txt_req(&s.http_request),
                headers_to_txt_resp(&s.http_response),
                s.bytes_sent + s.bytes_received,
                body_to_txt(&s.http_request, &s.http_response),
            ));
        }
        Ok(out)
    }

    fn export_to_file(&self, sessions: &[TrafficSession], path: &Path) -> anyhow::Result<()> {
        std::fs::write(path, self.export(sessions)?)?;
        Ok(())
    }
}

fn format_ts(micros: i64) -> String {
    let secs = micros / 1_000_000;
    let sub = (micros % 1_000_000) / 1_000;
    let dt = jiff::Timestamp::from_second(secs)
        .map(|ts| ts.to_string())
        .unwrap_or_else(|_| "invalid".to_string());
    format!("{dt}.{sub:03} Z")
}

fn headers_to_txt_req(req: &Option<flowlens_core::models::HttpRequest>) -> String {
    match req {
        Some(r) => {
            let mut lines = Vec::new();
            lines.push(format!("{} {} {}", r.method, r.path, version_str(r.request_line_version)));
            for (k, v) in &r.headers {
                lines.push(format!("{k}: {v}"));
            }
            lines.join("\n")
        }
        None => "-".to_string(),
    }
}

fn headers_to_txt_resp(resp: &Option<flowlens_core::models::HttpResponse>) -> String {
    match resp {
        Some(r) => {
            let mut lines = Vec::new();
            lines.push(format!(
                "HTTP/1.1 {} {}",
                r.status_code, r.status_text
            ));
            for (k, v) in &r.headers {
                lines.push(format!("{k}: {v}"));
            }
            lines.join("\n")
        }
        None => "-".to_string(),
    }
}

fn version_str(v: flowlens_core::models::HttpVersion) -> &'static str {
    match v {
        flowlens_core::models::HttpVersion::Http10 => "HTTP/1.0",
        flowlens_core::models::HttpVersion::Http11 => "HTTP/1.1",
        flowlens_core::models::HttpVersion::Http2 => "HTTP/2",
        flowlens_core::models::HttpVersion::Http3 => "HTTP/3",
        flowlens_core::models::HttpVersion::Unknown => "Unknown",
    }
}

fn body_to_txt(req: &Option<flowlens_core::models::HttpRequest>, resp: &Option<flowlens_core::models::HttpResponse>) -> String {
    match (req, resp) {
        (Some(r), Some(s)) => {
            let rb = r.body.as_deref().unwrap_or(&[]);
            let sb = s.body.as_deref().unwrap_or(&[]);
            if rb.is_empty() && sb.is_empty() {
                "(empty)".to_string()
            } else {
                format!(
                    "Request body ({} bytes):\n{}\nResponse body ({} bytes):\n{}",
                    rb.len(),
                    String::from_utf8_lossy(rb),
                    sb.len(),
                    String::from_utf8_lossy(sb),
                )
            }
        }
        _ => "(no body)".to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flowlens_core::models::{
        ConnectionKey, HttpRequest, HttpResponse, HttpVersion, ProcessInfo, ProcessArch,
        ProtocolKind, SessionId, TlsSession, TlsVersion, TransportProtocol,
    };
    use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

    fn sample_session() -> TrafficSession {
        TrafficSession {
            session_id: SessionId(1),
            conn: ConnectionKey {
                src_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 12345)),
                dst_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, 34), 443)),
                protocol: TransportProtocol::Tcp,
                connection_id: 1,
                timestamp: 0,
                interface_guid: None,
            },
            process: ProcessInfo {
                pid: 1234,
                name: "chrome.exe".to_string(),
                exe_path: None,
                user_sid: "S-1-5-18".to_string(),
                arch: ProcessArch::X64,
                match_quality: flowlens_core::models::MatchQuality::ExactTuple,
            },
            tls: Some(TlsSession {
                tls_version: TlsVersion::Tls13,
                cipher_suite: "TLS_AES_128_GCM_SHA256".to_string(),
                server_name: Some("example.com".to_string()),
                alpn: Some("h2".to_string()),
                client_hello: None,
                server_hello: None,
                master_secret: None,
            }),
            protocol: ProtocolKind::Http2,
            http_request: Some(HttpRequest {
                method: "GET".to_string(),
                url: "https://example.com/api/users".to_string(),
                path: "/api/users".to_string(),
                request_line_version: HttpVersion::Http2,
                headers: vec![("Host".to_string(), "example.com".to_string())],
                body: None,
                body_size: 0,
                timestamp: 1000000,
            }),
            http_response: Some(HttpResponse {
                status_code: 200,
                status_text: "OK".to_string(),
                version: HttpVersion::Http2,
                headers: vec![("Content-Type".to_string(), "application/json".to_string())],
                body: Some(b"{\"ok\":true}".to_vec()),
                body_size: 13,
                timestamp: 1005000,
                ..Default::default()
            }),
            websocket_frames: Vec::new(),
            sse_events: Vec::new(),
            grpc_call: None,
            started_at: 1000000,
            ended_at: Some(1005000),
            bytes_sent: 0,
            bytes_received: 13,
        }
    }

    #[test]
    fn test_txt_export_has_session_header() {
        let exporter = TxtExporterImpl::new();
        let txt = exporter.export(&[sample_session()]).unwrap();
        assert!(txt.contains("Session #1 - GET https://example.com/api/users"));
        assert!(txt.contains("chrome.exe"));
        assert!(txt.contains("HTTP/2"));
        assert!(txt.contains("TLSv1.3"));
        assert!(txt.contains("REQUEST"));
        assert!(txt.contains("RESPONSE"));
        assert!(txt.contains("200 OK"));
        assert!(txt.contains("BODY (13 bytes)"));
        assert!(txt.contains("{\"ok\":true}"));
    }

    #[test]
    fn test_txt_export_empty() {
        let exporter = TxtExporterImpl::new();
        let txt = exporter.export(&[]).unwrap();
        assert!(txt.is_empty());
    }
}
