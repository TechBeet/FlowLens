//! CSV export for FlowLens traffic sessions.
//!
//! Exports a flattened table of captured HTTP/WebSocket/SSE/gRPC sessions
//! in RFC 4180-compatible CSV, matching the grid view used by HTTP
//! debugging tools (Method, URL, Status, Size, Speed, Application, ...).

use flowlens_core::models::TrafficSession;
use std::path::Path;

/// CSV export trait.
pub trait CsvExporter: Send + Sync {
    /// Serialize sessions to a CSV string.
    fn export(&self, sessions: &[TrafficSession]) -> anyhow::Result<String>;
    /// Serialize sessions to a CSV file.
    fn export_to_file(&self, sessions: &[TrafficSession], path: &Path) -> anyhow::Result<()>;
}

/// Default CSV exporter implementation.
pub struct CsvExporterImpl;

impl CsvExporterImpl {
    pub fn new() -> Self {
        Self
    }
}

impl Default for CsvExporterImpl {
    fn default() -> Self {
        Self::new()
    }
}

impl CsvExporter for CsvExporterImpl {
    fn export(&self, sessions: &[TrafficSession]) -> anyhow::Result<String> {
        let mut out = String::new();
        out.push_str("Id,Method,URL,Status,Size,Speed,Application,Protocol,Process,PID,Start,End,BytesSent,BytesReceived\n");
        for s in sessions {
            let method = s
                .http_request
                .as_ref()
                .map(|r| r.method.as_str())
                .unwrap_or("");
            let url = s
                .http_request
                .as_ref()
                .map(|r| r.url.as_str())
                .unwrap_or("");
            let status = s
                .http_response
                .as_ref()
                .map(|r| r.status_code.to_string())
                .unwrap_or_else(|| "-".to_string());
            let size = s
                .http_response
                .as_ref()
                .map(|r| r.body_size.to_string())
                .unwrap_or_else(|| s.bytes_sent.to_string());
            let speed = s
                .http_request
                .as_ref()
                .zip(s.http_response.as_ref())
                .map(|(req, resp)| {
                    let elapsed = (resp.timestamp - req.timestamp).max(0) as f64 / 1_000_000.0;
                    if elapsed > 0.0 {
                        let bytes = s.bytes_received as f64;
                        format!("{:.2} KB/s", bytes / elapsed / 1024.0)
                    } else {
                        "0.00 KB/s".to_string()
                    }
                })
                .unwrap_or_else(|| "0.00 KB/s".to_string());
            let app = s.process.name.clone();
            let protocol = match s.protocol {
                flowlens_core::models::ProtocolKind::Http1 => "HTTP/1.x",
                flowlens_core::models::ProtocolKind::Http2 => "HTTP/2",
                flowlens_core::models::ProtocolKind::WebSocket => "WebSocket",
                flowlens_core::models::ProtocolKind::Sse => "SSE",
                flowlens_core::models::ProtocolKind::Grpc => "gRPC",
                flowlens_core::models::ProtocolKind::Unknown => "Unknown",
            };
            let pid = s.process.pid.to_string();
            let start = s.started_at.to_string();
            let end = s
                .ended_at
                .map(|t| t.to_string())
                .unwrap_or_else(|| "-".to_string());
            let bytes_sent = s.bytes_sent.to_string();
            let bytes_received = s.bytes_received.to_string();

            out.push_str(&format!(
                "{},{},{},{},{},{},{},{},{},{},{},{},{},{}\n",
                csv_escape(&s.session_id.0.to_string()),
                csv_escape(method),
                csv_escape(url),
                csv_escape(&status),
                csv_escape(&size),
                csv_escape(&speed),
                csv_escape(&app),
                csv_escape(protocol),
                csv_escape(&app),
                csv_escape(&pid),
                csv_escape(&start),
                csv_escape(&end),
                csv_escape(&bytes_sent),
                csv_escape(&bytes_received),
            ));
        }
        Ok(out)
    }

    fn export_to_file(&self, sessions: &[TrafficSession], path: &Path) -> anyhow::Result<()> {
        std::fs::write(path, self.export(sessions)?)?;
        Ok(())
    }
}

/// Escape a value for CSV (RFC 4180): wrap in double quotes if it contains
/// comma, double quote, or newline; double any embedded double quotes.
fn csv_escape(value: &str) -> String {
    let needs_quotes = value.contains(',') || value.contains('"') || value.contains('\n') || value.contains('\r');
    if needs_quotes {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flowlens_core::models::{
        ConnectionKey, GrpcCall, HttpRequest, HttpResponse, HttpVersion, ProcessInfo,
        ProcessArch, ProtocolKind, SessionId, TlsSession, TlsVersion, TransportProtocol,
    };
    use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};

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
    fn test_csv_export_has_header_and_row() {
        let exporter = CsvExporterImpl::new();
        let csv = exporter.export(&[sample_session()]).unwrap();
        assert!(csv.contains("Id,Method,URL,Status,Size,Speed,Application,Protocol,Process,PID,Start,End,BytesSent,BytesReceived"));
        assert!(csv.contains("GET"));
        assert!(csv.contains("https://example.com/api/users"));
        assert!(csv.contains("200"));
        assert!(csv.contains("chrome.exe"));
    }

    #[test]
    fn test_csv_export_empty() {
        let exporter = CsvExporterImpl::new();
        let csv = exporter.export(&[]).unwrap();
        assert!(csv.contains("Id,Method,URL,Status,Size,Speed,Application,Protocol,Process,PID,Start,End,BytesSent,BytesReceived"));
        // Header followed by trailing newline only
        assert_eq!(csv.lines().count(), 1);
    }

    #[test]
    fn test_csv_escape_quotes_and_commas() {
        let exporter = CsvExporterImpl::new();
        let csv = exporter.export(&[TrafficSession {
            session_id: SessionId(2),
            conn: ConnectionKey {
                src_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 12345)),
                dst_addr: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, 34), 443)),
                protocol: TransportProtocol::Tcp,
                connection_id: 2,
                timestamp: 0,
                interface_guid: None,
            },
            process: ProcessInfo {
                pid: 999,
                name: "app,\"quoted\".exe".to_string(),
                exe_path: None,
                user_sid: "S-1-5-18".to_string(),
                arch: ProcessArch::X64,
                match_quality: flowlens_core::models::MatchQuality::ExactTuple,
            },
            tls: None,
            protocol: ProtocolKind::Http1,
            http_request: Some(HttpRequest {
                method: "GET".to_string(),
                url: "https://example.com/a,b".to_string(),
                path: "/a,b".to_string(),
                request_line_version: HttpVersion::Http11,
                headers: Vec::new(),
                body: None,
                body_size: 0,
                timestamp: 0,
            }),
            http_response: None,
            websocket_frames: Vec::new(),
            sse_events: Vec::new(),
            grpc_call: None,
            started_at: 0,
            ended_at: None,
            bytes_sent: 0,
            bytes_received: 0,
        }]).unwrap();
        assert!(csv.contains("\"app,\"\"quoted\"\".exe\""));
        assert!(csv.contains("\"https://example.com/a,b\""));
    }
}
