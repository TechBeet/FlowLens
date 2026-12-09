use anyhow::{Context, Result};
use flowlens_core::models::{
    ConnectionKey, HttpRequest, HttpResponse, HttpVersion, MatchQuality, ProcessArch, ProcessInfo,
    ProtocolKind, SessionId, TrafficSession, TransportProtocol, TlsSession, TlsVersion,
};
use serde_xml_rs::from_str as xml_from_str;
use std::path::Path;
use std::str::FromStr;

/// HTTP Debugger Pro XML session importer.
pub struct HttpDebuggerImporter;

impl HttpDebuggerImporter {
    pub fn new() -> Self {
        Self
    }

    /// Import HTTP Debugger Pro XML session file.
    pub fn import(&self, path: &Path) -> Result<Vec<TrafficSession>> {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read XML file: {}", path.display()))?;

        let session: HttpDebuggerSession = xml_from_str(&content)
            .with_context(|| "failed to parse HTTP Debugger Pro XML")?;

        let mut sessions = Vec::new();
        for http in session.http {
            let session = self.convert_http_to_traffic_session(http)?;
            sessions.push(session);
        }

        Ok(sessions)
    }

    fn convert_http_to_traffic_session(&self, http: HttpDebuggerHttp) -> Result<TrafficSession> {
        // Parse connection addresses from IP address string (contains port)
        let (src_addr, dst_addr) = self.parse_ip_addr(&http.IpAddr)?;

        // Parse user and SID
        let (_user, sid) = self.parse_user_and_sid(&http.User)?;

        // Parse process architecture
        let arch = if http.Is64bit == 1 {
            ProcessArch::X64
        } else {
            ProcessArch::X86
        };

        // Build connection key
        let conn = ConnectionKey {
            src_addr,
            dst_addr,
            protocol: TransportProtocol::Tcp,
            connection_id: http.ConnectionId as u64,
            timestamp: http.Timings.conStart as i64,
            interface_guid: None,
        };

        // Build process info
        let process = ProcessInfo {
            pid: http.ProcessId as u32,
            name: self.url_decode(&http.App)?,
            exe_path: None,
            user_sid: sid,
            arch,
            match_quality: MatchQuality::Unspecified,
        };

        // Build HTTP request
        let request = self.parse_http_request(&http.Request)?;

        // Build HTTP response
        let response = self.parse_http_response(&http.Response)?;

        // Build TLS session (if HTTPS)
        let tls = if http.ProtocolVersion == 12 || http.Url.starts_with("https://") {
            Some(TlsSession {
                tls_version: TlsVersion::Tls13, // Default assumption, can be refined
                cipher_suite: String::new(),
                server_name: Some(self.extract_hostname(&http.Url)?),
                alpn: Some("h2".to_string()),
                client_hello: None,
                server_hello: None,
                master_secret: None,
            })
        } else {
            None
        };

        Ok(TrafficSession {
            session_id: SessionId(http.Id as u64),
            conn,
            process,
            tls,
            // Protocol detection per HTTP Debugger Pro: `ProtocolVersion` encodes
            // the negotiated HTTP version (11 = HTTP/1.1, 12 = HTTP/2).
            protocol: match http.ProtocolVersion {
                12 => ProtocolKind::Http2,
                _ => ProtocolKind::Http1,
            },
            http_request: Some(request),
            http_response: Some(response),
            websocket_frames: vec![],
            sse_events: vec![],
            grpc_call: None,
            started_at: http.Timings.conStart as i64,
            ended_at: Some(http.Timings.conEnd as i64),
            bytes_sent: http.Request.ContentSizeRaw as u64,
            bytes_received: http.Response.ContentSizeRaw as u64,
        })
    }

    fn parse_ip_addr(&self, ip_addr: &str) -> Result<(std::net::SocketAddr, std::net::SocketAddr)> {
        // HTTP Debugger Pro stores local address in IpAddr field
        let addr = std::net::SocketAddr::from_str(ip_addr)
            .with_context(|| format!("failed to parse IP address: {}", ip_addr))?;

        // Dummy remote address - in reality this would come from packet data
        let remote_addr = std::net::SocketAddr::from_str("0.0.0.0:0")?;

        Ok((addr, remote_addr))
    }

    fn parse_user_and_sid(&self, user: &str) -> Result<(String, String)> {
        // HTTP Debugger Pro uses user names like "SYSTEM", "NT AUTHORITY\\SYSTEM", etc.
        let sid = match user {
            "SYSTEM" => "S-1-5-18".to_string(),
            "LOCAL SERVICE" => "S-1-5-19".to_string(),
            "NETWORK SERVICE" => "S-1-5-20".to_string(),
            _ => format!("S-1-5-21-0-0-0-{}", user.chars().next().unwrap_or('A') as u32),
        };

        Ok((user.to_string(), sid))
    }

    fn url_decode(&self, s: &str) -> Result<String> {
        // URL decode the app name (e.g., "endpointService.exe%20x86" -> "endpointService.exe x86")
        let decoded = percent_encoding::percent_decode_str(s)
            .decode_utf8()
            .with_context(|| format!("failed to URL decode app name: {}", s))?;
        Ok(decoded.to_string())
    }

    fn extract_hostname(&self, url: &str) -> Result<String> {
        let url = url.strip_prefix("https://").or(url.strip_prefix("http://")).unwrap_or(url);
        let host = url.split('/').next().unwrap_or(url);
        let host = host.split(':').next().unwrap_or(host);
        Ok(host.to_string())
    }

    fn parse_http_request(&self, request: &HttpDebuggerRequest) -> Result<HttpRequest> {
        let mut headers = Vec::new();
        let mut method = String::new();
        let mut url = String::new();
        let mut version = HttpVersion::Http11;

        // Parse request line and headers from CDATA
        let raw = &request.Header;
        let mut lines = raw.split("\r\n");
        if let Some(first_line) = lines.next() {
            let parts: Vec<&str> = first_line.split(' ').collect();
            if parts.len() >= 3 {
                method = parts[0].to_string();
                url = parts[1].to_string();
                version = match parts[2] {
                    "HTTP/1.0" => HttpVersion::Http10,
                    "HTTP/1.1" => HttpVersion::Http11,
                    "HTTP/2" => HttpVersion::Http2,
                    _ => HttpVersion::Unknown,
                };
            }
        }

        for line in lines {
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_string(), v.trim().to_string()));
            }
        }

        let body = if let Some(content) = &request.Content {
            if content.Block.IsText == 1 {
                None // Block element text content is not captured by serde-xml-rs 0.6
            } else {
                None
            }
        } else {
            None
        };

        Ok(HttpRequest {
            method,
            url: url.clone(),
            path: url.split('?').next().unwrap_or("").to_string(),
            request_line_version: version,
            headers,
            body,
            body_size: request.ContentSizeRaw as usize,
            timestamp: 0, // Timing info stored in TrafficSession.started_at / ended_at
        })
    }

    fn parse_http_response(&self, response: &HttpDebuggerResponse) -> Result<HttpResponse> {
        let mut headers = Vec::new();
        let mut status_code = response.StatusCode;
        let mut version = HttpVersion::Http11;
        let mut status_text = String::new();

        // Parse status line and headers from CDATA
        let raw = &response.Header;
        let mut lines = raw.split("\r\n");
        if let Some(first_line) = lines.next() {
            let parts: Vec<&str> = first_line.split(' ').collect();
            if parts.len() >= 3 {
                version = match parts[1] {
                    "HTTP/1.0" => HttpVersion::Http10,
                    "HTTP/1.1" => HttpVersion::Http11,
                    "HTTP/2" => HttpVersion::Http2,
                    _ => HttpVersion::Unknown,
                };
                status_code = parts[1].parse().unwrap_or(200);
                status_text = parts[2..].join(" ");
            }
        }

        for line in lines {
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                headers.push((k.trim().to_string(), v.trim().to_string()));
            }
        }

        let body = if let Some(content) = &response.Content {
            if content.Block.IsText == 1 {
                None // Block element text content is not captured by serde-xml-rs 0.6
            } else {
                None
            }
        } else {
            None
        };

        Ok(HttpResponse {
            status_code,
            status_text,
            version,
            headers,
            body,
            body_size: response.ContentSizeRaw as usize,
            timestamp: 0, // Timing info stored in TrafficSession.started_at / ended_at
            ..Default::default()
        })
    }
}

impl Default for HttpDebuggerImporter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn temp_path(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("flowlens_test_{}.xml", name))
    }

    #[test]
    fn test_import_httpdebugger_xml() {
        let path = temp_path("sample");
        let xml_content = r#"<HttpDebuggerSession Version="3"><Http Id="2" ClientId="1" ServerId="0" ConnectionId="2" StreamId="0" ProtocolVersion="11" ProcessId="8664" User="SYSTEM" App="endpointService.exe%20x86" Is64bit="0" IsClient="1" IpAddr="[fe80::73b6:2c2f:ce3f:9f06]:8000" Url="https://desktop-gklqmkc:8000/machines/machine-info" IsError="0" IsModified="0" IsWebsocket="0" IsBookmarked="0"><Timings conStart="11312287" conEnd="11312288" sendStart="11312327" sendEnd="11312327" recvStart="11312328" recvEnd="11312328"/><Request ContentSizeRaw="89" ContentSizeUnzip="89" WebSocketBytesOnWire="0"><Header><![CDATA[POST /machines/machine-info HTTP/1.1
Host: desktop-gklqmkc:8000
User-Agent: Go-http-client/1.1
Content-Type: application/json
Accept-Encoding: gzip
Content-Length: 89

]]></Header><Content><Block IsText="1" PacketId="0" IsWebSocket="0" Timing="11312327"><![CDATA[{"id":"57dd7c01-a2e4-11f1-b293-bcfce71f2f2b","name":"DESKTOP-GKLQMKC","ip":"192.168.1.5"}]]></Block></Content></Request><Response StatusCode="201" ContentSizeRaw="0" ContentSizeUnzip="0" WebSocketBytesOnWire="0"><Header><![CDATA[HTTP/1.1 201 Created
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
Content-Length: 0

]]></Header><Content><Block IsText="1" PacketId="0" IsWebSocket="0" Timing="11312328"><![CDATA[]]></Block></Content></Response></Http></HttpDebuggerSession>"#;

        std::fs::write(&path, xml_content).unwrap();

        let sessions = HttpDebuggerImporter::new().import(&path).unwrap();
        assert_eq!(sessions.len(), 1);

        let session = &sessions[0];
        assert_eq!(session.session_id.0, 2);
        assert_eq!(session.process.pid, 8664);
        assert_eq!(session.process.name, "endpointService.exe x86");
        assert_eq!(session.process.user_sid, "S-1-5-18");
        assert_eq!(session.process.arch, ProcessArch::X86);
        assert_eq!(session.conn.connection_id, 2);
        assert_eq!(session.http_request.as_ref().unwrap().method, "POST");
        assert_eq!(session.http_request.as_ref().unwrap().path, "/machines/machine-info");
        assert_eq!(session.http_response.as_ref().unwrap().status_code, 201);
        assert_eq!(session.bytes_sent, 89);
        assert_eq!(session.bytes_received, 0);

        // Verify timing fields from TrafficSession
        assert_eq!(session.started_at, 11312287);
        assert_eq!(session.ended_at, Some(11312288));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_import_httpdebugger_http2_session() {
        // Verify HTTP/2 session with StreamId and ProtocolVersion=12 imports correctly
        let path = temp_path("http2");
        let xml_content = r#"<HttpDebuggerSession Version="3"><Http Id="3" ClientId="1" ServerId="0" ConnectionId="5" StreamId="7" ProtocolVersion="12" ProcessId="1234" User="SYSTEM" App="browser.exe" Is64bit="1" IsClient="1" IpAddr="127.0.0.1:443" Url="https://example.com/api" IsError="0" IsModified="0" IsWebsocket="0" IsBookmarked="0"><Timings conStart="200" conEnd="205" sendStart="201" sendEnd="202" recvStart="203" recvEnd="204"/><Request ContentSizeRaw="0" ContentSizeUnzip="0" WebSocketBytesOnWire="0"><Header><![CDATA[GET /api HTTP/1.1
Host: example.com

]]></Header><Content><Block IsText="1" PacketId="0" IsWebSocket="0" Timing="201"><![CDATA[]]></Block></Content></Request><Response StatusCode="200" ContentSizeRaw="0" ContentSizeUnzip="0" WebSocketBytesOnWire="0"><Header><![CDATA[HTTP/1.1 200 OK
Content-Length: 0

]]></Header><Content><Block IsText="1" PacketId="0" IsWebSocket="0" Timing="203"><![CDATA[]]></Block></Content></Response></Http></HttpDebuggerSession>"#;

        std::fs::write(&path, xml_content).unwrap();

        let sessions = HttpDebuggerImporter::new().import(&path).unwrap();
        assert_eq!(sessions.len(), 1);

        let session = &sessions[0];
        assert_eq!(session.session_id.0, 3);
        assert_eq!(session.process.pid, 1234);
        assert_eq!(session.process.arch, ProcessArch::X64);
        assert_eq!(session.conn.connection_id, 5);
        assert_eq!(session.started_at, 200);
        assert_eq!(session.ended_at, Some(205));
        assert_eq!(session.http_request.as_ref().unwrap().method, "GET");
        assert_eq!(session.http_response.as_ref().unwrap().status_code, 200);
        assert!(session.tls.is_some(), "HTTPS session should have TLS info");
        assert_eq!(session.tls.as_ref().unwrap().server_name.as_deref(), Some("example.com"));

        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn test_import_httpdebugger_invalid_xml_returns_error() {
        let path = temp_path("invalid");
        std::fs::write(&path, "<not-valid-xml").unwrap();

        let result = HttpDebuggerImporter::new().import(&path);
        assert!(result.is_err(), "invalid XML should return an error");

        let _ = std::fs::remove_file(&path);
    }
}

#[derive(Debug, Clone, serde::Deserialize)]
#[allow(non_snake_case)]
struct HttpDebuggerSession {
    #[serde(rename = "Http")]
    http: Vec<HttpDebuggerHttp>,
}

#[derive(Debug, Clone, serde::Deserialize)]
#[allow(non_snake_case)]
struct HttpDebuggerHttp {
    Id: u32,
    ClientId: u32,
    ServerId: u32,
    ConnectionId: u32,
    StreamId: u32,
    ProtocolVersion: u32,
    ProcessId: u32,
    User: String,
    App: String,
    Is64bit: u32,
    IsClient: u32,
    IpAddr: String,
    Url: String,
    IsError: u32,
    IsModified: u32,
    IsWebsocket: u32,
    IsBookmarked: u32,
    Timings: HttpDebuggerTimings,
    Request: HttpDebuggerRequest,
    Response: HttpDebuggerResponse,
}

#[derive(Debug, Clone, serde::Deserialize)]
#[allow(non_snake_case)]
struct HttpDebuggerTimings {
    conStart: i64,
    conEnd: i64,
    sendStart: i64,
    sendEnd: i64,
    recvStart: i64,
    recvEnd: i64,
}

#[derive(Debug, Clone, serde::Deserialize)]
#[allow(non_snake_case)]
struct HttpDebuggerRequest {
    ContentSizeRaw: u32,
    ContentSizeUnzip: u32,
    WebSocketBytesOnWire: u32,
    Header: String,
    Content: Option<HttpDebuggerContent>,
}

#[derive(Debug, Clone, serde::Deserialize)]
#[allow(non_snake_case)]
struct HttpDebuggerResponse {
    StatusCode: u16,
    ContentSizeRaw: u32,
    ContentSizeUnzip: u32,
    WebSocketBytesOnWire: u32,
    Header: String,
    Content: Option<HttpDebuggerContent>,
}

#[derive(Debug, Clone, serde::Deserialize)]
#[allow(non_snake_case)]
struct HttpDebuggerContent {
    #[serde(rename = "Block")]
    Block: HttpDebuggerBlock,
}

#[derive(Debug, Clone, serde::Deserialize)]
#[allow(non_snake_case)]
struct HttpDebuggerBlock {
    IsText: u32,
    PacketId: u32,
    IsWebSocket: u32,
    Timing: i64,
}
