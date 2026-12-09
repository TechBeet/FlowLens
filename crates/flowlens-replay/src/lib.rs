//! ReplayEngine: sends a captured (possibly modified) HTTP request upstream and
//! returns the response. Optionally stores the replayed request/response as a new
//! session in the aggregator.
//!
//! Supports both plaintext HTTP and TLS (https) upstream. For TLS upstream, it
//! uses the same rustls client configuration as the MITM engine (with cert
//! verification disabled for captured hosts, since we are replaying to the same
//! origin the client originally reached).

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{anyhow, Context, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{debug, warn};

use flowlens_core::models::{
    now_micros, ConnectionKey, HttpRequest, HttpResponse, HttpVersion, ProcessInfo, SessionId,
    TrafficEvent,
};
use flowlens_core::rewrite::{ReplayResult, RewriteResult, RewriteRule};
use flowlens_engine::session_aggregator::SessionAggregator;
use flowlens_tls::MitmProxy;

/// Configuration for the replay engine.
#[derive(Debug, Clone)]
pub struct ReplayConfig {
    /// Upstream connect + IO timeout.
    pub timeout: Duration,
    /// Maximum response body size to read (bytes). 0 = unlimited.
    pub max_response_bytes: usize,
}

impl Default for ReplayConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(15),
            max_response_bytes: 16 * 1024 * 1024, // 16 MiB
        }
    }
}

/// Engine that replays captured requests and applies rewrite rules.
pub struct ReplayEngine {
    config: ReplayConfig,
    aggregator: Arc<SessionAggregator>,
    tls_engine: Arc<dyn MitmProxy>,
}

impl ReplayEngine {
    pub fn new(
        config: ReplayConfig,
        aggregator: Arc<SessionAggregator>,
        tls_engine: Arc<dyn MitmProxy>,
    ) -> Self {
        Self {
            config,
            aggregator,
            tls_engine,
        }
    }

    /// Replay a stored session's request, optionally applying rewrite rules and
    /// overriding the destination base URL.
    ///
    /// Returns a `ReplayResult` describing the upstream response (or error).
    /// If `store_result` is true, the replayed request/response is ingested into
    /// the aggregator as a new session.
    pub async fn replay_session(
        &self,
        session_id: u64,
        base_url_override: Option<&str>,
        rules: &[RewriteRule],
        store_result: bool,
    ) -> Result<ReplayResult> {
        let detail = self
            .aggregator
            .get_session(session_id)
            .map_err(|e| anyhow!("store error: {e}"))?
            .ok_or_else(|| anyhow!("session {session_id} not found"))?;

        let request = detail
            .http_request
            .clone()
            .ok_or_else(|| anyhow!("session {session_id} has no HTTP request"))?;

        self.replay_request(detail.id, &request, base_url_override, rules, store_result)
            .await
    }

    /// Replay an arbitrary request (not necessarily from a stored session).
    pub async fn replay_request(
        &self,
        original_session_id: u64,
        request: &HttpRequest,
        base_url_override: Option<&str>,
        rules: &[RewriteRule],
        store_result: bool,
    ) -> Result<ReplayResult> {
        // Apply request rewrite rules.
        let (mut req, rewrite_result) = flowlens_core::rewrite::apply_request_rules(request, rules);

        // Determine destination.
        let url = base_url_override
            .map(|s| s.to_string())
            .unwrap_or_else(|| req.url.clone());
        let (scheme, host, port, path) =
            parse_url(&url).ok_or_else(|| anyhow!("invalid replay URL: {url}"))?;

        // Update the request URL/path to reflect the override.
        req.url = url.clone();
        req.path = path.clone();

        let is_tls = scheme.eq_ignore_ascii_case("https");
        let start = Instant::now();

        // Connect upstream.
        let tcp = tokio::time::timeout(
            self.config.timeout,
            TcpStream::connect((host.as_str(), port)),
        )
        .await
        .map_err(|_| anyhow!("upstream connect timeout to {host}:{port}"))?
        .with_context(|| format!("upstream connect failed to {host}:{port}"))?;
        let _ = tcp.set_nodelay(true);

        // Establish TLS if needed.
        let mut stream: Box<dyn AsyncReadWrite> = if is_tls {
            let client_cfg = self
                .tls_engine
                .build_client_config()
                .map_err(|e| anyhow!("tls client config error: {e}"))?;
            let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));
            let server_name = rustls::pki_types::ServerName::try_from(host.clone())
                .map_err(|_| anyhow!("invalid server name {host}"))?;
            let tls =
                tokio::time::timeout(self.config.timeout, connector.connect(server_name, tcp))
                    .await
                    .map_err(|_| anyhow!("upstream TLS handshake timeout to {host}"))?
                    .with_context(|| format!("upstream TLS handshake failed to {host}"))?;
            Box::new(TlsStreamWrapper(tls))
        } else {
            Box::new(TcpStreamWrapper(tcp))
        };

        // Serialize request to bytes.
        let req_bytes = serialize_request(&req)?;
        debug!(%host, %path, bytes = req_bytes.len(), "replaying request");

        // Send request.
        stream
            .write_all(&req_bytes)
            .await
            .context("failed to write request upstream")?;
        stream.flush().await.ok();

        // Read response (with timeout + size cap).
        let mut resp_buf = Vec::new();
        let mut chunk = vec![0u8; 16 * 1024];
        let read_result = tokio::time::timeout(self.config.timeout, async {
            loop {
                match stream.read(&mut chunk).await {
                    Ok(0) => break,
                    Ok(n) => {
                        resp_buf.extend_from_slice(&chunk[..n]);
                        if self.config.max_response_bytes > 0
                            && resp_buf.len() >= self.config.max_response_bytes
                        {
                            warn!(
                                read = resp_buf.len(),
                                "response truncated at max_response_bytes"
                            );
                            break;
                        }
                        // Heuristic: if we have headers + full body, stop.
                        if response_is_complete(&resp_buf) {
                            break;
                        }
                    }
                    Err(e) => return Err(anyhow!("read error: {e}")),
                }
            }
            Ok::<(), anyhow::Error>(())
        })
        .await;

        let duration_ms = start.elapsed().as_millis() as u64;

        let (response, error) = match read_result {
            Err(_) => (None, Some("response read timeout".to_string())),
            Ok(Err(e)) => (None, Some(e.to_string())),
            Ok(Ok(())) => match parse_response(&resp_buf) {
                Some(resp) => (Some(resp), None),
                None if resp_buf.is_empty() => {
                    (None, Some("empty response from upstream".to_string()))
                }
                None => (None, Some("failed to parse upstream response".to_string())),
            },
        };

        // Store result as a new session if requested.
        let new_session_id = if store_result {
            self.store_replay_session(original_session_id, &req, response.as_ref())
                .ok()
                .flatten()
        } else {
            None
        };

        let (status_code, status_text, resp_headers, resp_body, resp_body_size) = match &response {
            Some(r) => (
                Some(r.status_code),
                r.status_text.clone(),
                r.headers.clone(),
                r.body.clone(),
                r.body_size,
            ),
            None => (None, String::new(), Vec::new(), None, 0),
        };

        Ok(ReplayResult {
            original_session_id,
            new_session_id,
            request_url: req.url.clone(),
            request_method: req.method.clone(),
            response_status_code: status_code,
            response_status_text: status_text,
            response_headers: resp_headers,
            response_body: resp_body,
            response_body_size: resp_body_size,
            duration_ms,
            error,
            is_modified: rewrite_result.modified,
        })
    }

    fn store_replay_session(
        &self,
        original_id: u64,
        request: &HttpRequest,
        response: Option<&HttpResponse>,
    ) -> Result<Option<u64>> {
        // Ingest a synthetic connection + request + response so the aggregator
        // creates a new session entry.
        let conn = ConnectionKey {
            src_addr: "127.0.0.1:0".parse().unwrap(),
            dst_addr: "replay:0"
                .parse()
                .unwrap_or_else(|_| "0.0.0.0:0".parse().unwrap()),
            protocol: flowlens_core::models::TransportProtocol::Tcp,
            connection_id: original_id,
            timestamp: now_micros(),
            interface_guid: None,
        };
        let process = ProcessInfo {
            pid: 0,
            name: "replay".to_string(),
            exe_path: None,
            user_sid: String::new(),
            arch: flowlens_core::models::ProcessArch::Unknown,
            match_quality: flowlens_core::models::MatchQuality::Unspecified,
        };

        let new_id = self.aggregator.ingest(TrafficEvent::ConnectionEstablished {
            conn: conn.clone(),
            process,
        });
        self.aggregator.ingest(TrafficEvent::HttpRequest {
            session_id: SessionId(0),
            conn: conn.clone(),
            request: request.clone(),
        });
        if let Some(resp) = response {
            self.aggregator.ingest(TrafficEvent::HttpResponse {
                session_id: SessionId(0),
                conn: conn.clone(),
                response: resp.clone(),
            });
        }
        self.aggregator
            .ingest(TrafficEvent::ConnectionClosed { conn });

        // Return the id of the newly created replay session (if any).
        Ok(new_id.map(|id| id.0))
    }
}

// ── Rewrite application ────────────────────────────────────────────────────
// The actual rewrite logic lives in `flowlens_core::rewrite` so it can be
// shared with the live MITM hook and the MCP tools. The functions below are
// thin wrappers kept for backward compatibility within this crate.

/// Apply request-target rewrite rules to a request. Returns the modified request
/// and a summary of what changed.
pub fn apply_request_rewrite(
    request: &HttpRequest,
    rules: &[RewriteRule],
) -> (HttpRequest, RewriteResult) {
    flowlens_core::rewrite::apply_request_rules(request, rules)
}

/// Apply response-target rewrite rules to a response.
pub fn apply_response_rewrite(
    response: &HttpResponse,
    rules: &[RewriteRule],
) -> (HttpResponse, RewriteResult) {
    flowlens_core::rewrite::apply_response_rules(response, rules)
}

// ── URL / serialization / parsing helpers ──────────────────────────────────

/// Parse a URL into (scheme, host, port, path).
fn parse_url(url: &str) -> Option<(String, String, u16, String)> {
    let (scheme, rest) = url.split_once("://")?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let authority = authority.split('@').next_back().unwrap_or(authority);
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) => (h.to_string(), p.parse().unwrap_or(443)),
        None => {
            let default_port = if scheme.eq_ignore_ascii_case("https") {
                443
            } else {
                80
            };
            (authority.to_string(), default_port)
        }
    };
    Some((scheme.to_string(), host, port, path.to_string()))
}

/// Serialize an `HttpRequest` into raw HTTP/1.1 bytes.
///
/// Header framing is normalized here so a replayed (possibly rewritten)
/// request stays well-formed:
/// - #65: `Content-Length` is recomputed from the actual body length (a stale
///   value from the captured request would otherwise desync the upstream read).
/// - #66: when the request carries `Transfer-Encoding: chunked`, the body is
///   emitted as a single chunked segment (terminated by the zero-size chunk)
///   instead of as a raw byte run, and `Content-Length` is dropped.
fn serialize_request(req: &HttpRequest) -> Result<Vec<u8>> {
    let version = match req.request_line_version {
        HttpVersion::Http10 => "HTTP/1.0",
        _ => "HTTP/1.1",
    };
    let mut out = format!("{} {} {}\r\n", req.method, req.path, version);

    let body: &[u8] = req.body.as_deref().unwrap_or(&[]);
    let body_len = body.len();

    // Detect framing requested by the captured request headers.
    let wants_chunked = req
        .headers
        .iter()
        .any(|(k, v)| {
            k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")
        });

    let mut has_host = false;
    let mut wrote_framing = false;
    for (k, v) in &req.headers {
        if k.eq_ignore_ascii_case("host") {
            has_host = true;
        }
        // #65/#66: drop stale framing headers; they are re-emitted below.
        if k.eq_ignore_ascii_case("content-length")
            || k.eq_ignore_ascii_case("transfer-encoding")
        {
            continue;
        }
        out.push_str(&format!("{}: {}\r\n", k, v));
    }
    if !has_host {
        if let Some(host) = req
            .url
            .split_once("://")
            .map(|(_, r)| r)
            .and_then(|r| r.split('/').next())
        {
            out.push_str(&format!("Host: {}\r\n", host));
        }
    }

    // Emit exactly one framing header consistent with the body we will send.
    if wants_chunked {
        // #66: chunked framing (no Content-Length).
        out.push_str("Transfer-Encoding: chunked\r\n");
        wrote_framing = true;
    } else if body_len > 0 || req.body.is_some() {
        // #65: recomputed Content-Length (covers empty-but-present body too).
        out.push_str(&format!("Content-Length: {}\r\n", body_len));
        wrote_framing = true;
    }
    let _ = wrote_framing;

    out.push_str("\r\n");
    let mut bytes = out.into_bytes();

    if wants_chunked {
        // #66: one chunk + terminator.
        if body_len > 0 {
            bytes.extend_from_slice(format!("{:x}\r\n", body_len).as_bytes());
            bytes.extend_from_slice(body);
            bytes.extend_from_slice(b"\r\n");
        }
        bytes.extend_from_slice(b"0\r\n\r\n");
    } else {
        bytes.extend_from_slice(body);
    }
    Ok(bytes)
}

/// Parse raw HTTP/1.1 response bytes into an `HttpResponse`.
fn parse_response(data: &[u8]) -> Option<HttpResponse> {
    let header_end = find_header_end(data)?;
    let head = std::str::from_utf8(&data[..header_end]).ok()?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next()?;
    let mut parts = status_line.splitn(3, ' ');
    let _version = parts.next()?;
    let code: u16 = parts.next()?.parse().ok()?;
    let text = parts.next().unwrap_or("").to_string();

    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }

    let body_data = &data[header_end..];
    let body = if body_data.is_empty() {
        None
    } else {
        Some(body_data.to_vec())
    };

    Some(HttpResponse {
        status_code: code,
        status_text: text,
        version: HttpVersion::Http11,
        headers,
        body_size: body.as_ref().map(|b| b.len()).unwrap_or(0),
        body,
        timestamp: now_micros(),
        ..Default::default()
    })
}

fn find_header_end(data: &[u8]) -> Option<usize> {
    for i in 0..data.len().saturating_sub(3) {
        if data[i] == b'\r' && data[i + 1] == b'\n' && data[i + 2] == b'\r' && data[i + 3] == b'\n'
        {
            return Some(i + 4);
        }
    }
    None
}

/// Heuristic: check if we have a complete HTTP response in the buffer.
fn response_is_complete(data: &[u8]) -> bool {
    let header_end = match find_header_end(data) {
        Some(e) => e,
        None => return false,
    };
    let head = match std::str::from_utf8(&data[..header_end]) {
        Ok(s) => s,
        Err(_) => return false,
    };
    // Check for Content-Length.
    for line in head.split("\r\n") {
        if let Some((k, v)) = line.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                if let Ok(len) = v.trim().parse::<usize>() {
                    return data.len() >= header_end + len;
                }
            }
        }
    }
    // Chunked or connection-close: assume complete if we have headers.
    head.contains("transfer-encoding: chunked") || head.to_lowercase().contains("connection: close")
}

// ── AsyncRead/Write abstraction for TLS vs TCP ─────────────────────────────

trait AsyncReadWrite: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncReadWrite for T {}

struct TcpStreamWrapper(TcpStream);
impl AsyncRead for TcpStreamWrapper {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
    }
}
impl AsyncWrite for TcpStreamWrapper {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::pin::Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

struct TlsStreamWrapper(tokio_rustls::client::TlsStream<TcpStream>);
impl AsyncRead for TlsStreamWrapper {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.0).poll_read(cx, buf)
    }
}
impl AsyncWrite for TlsStreamWrapper {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<Result<usize, std::io::Error>> {
        std::pin::Pin::new(&mut self.0).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::pin::Pin::new(&mut self.0).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), std::io::Error>> {
        std::pin::Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flowlens_core::models::HttpVersion;
    use flowlens_core::rewrite::{
        apply_request_rules, RewriteAction, RewriteOperation, RewriteRule, RewriteTarget,
    };

    fn sample_request() -> HttpRequest {
        HttpRequest {
            method: "GET".to_string(),
            url: "https://api.example.com/v1/users?limit=10".to_string(),
            path: "/v1/users?limit=10".to_string(),
            request_line_version: HttpVersion::Http11,
            headers: vec![
                ("Host".to_string(), "api.example.com".to_string()),
                ("Authorization".to_string(), "Bearer old_token".to_string()),
            ],
            body: None,
            body_size: 0,
            timestamp: 0,
        }
    }

    #[test]
    fn test_apply_set_header() {
        let req = sample_request();
        let rules = vec![RewriteRule {
            id: 1,
            name: "auth".to_string(),
            enabled: true,
            target: RewriteTarget::Request,
            host_filter: String::new(),
            actions: vec![RewriteAction {
                op: RewriteOperation::SetHeader {
                    name: "Authorization".to_string(),
                    value: "Bearer new_token".to_string(),
                },
                header_name: String::new(),
                header_value: String::new(),
            }],
        }];
        let (modified, result) = apply_request_rules(&req, &rules);
        assert!(result.modified);
        assert_eq!(result.actions_applied, 1);
        let auth = modified
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("authorization"))
            .unwrap();
        assert_eq!(auth.1, "Bearer new_token");
    }

    #[test]
    fn test_apply_set_method() {
        let req = sample_request();
        let rules = vec![RewriteRule {
            id: 1,
            name: "method".to_string(),
            enabled: true,
            target: RewriteTarget::Request,
            host_filter: String::new(),
            actions: vec![RewriteAction {
                op: RewriteOperation::SetMethod {
                    method: "POST".to_string(),
                },
                header_name: String::new(),
                header_value: String::new(),
            }],
        }];
        let (modified, result) = apply_request_rules(&req, &rules);
        assert!(result.modified);
        assert_eq!(modified.method, "POST");
    }

    #[test]
    fn test_host_filter() {
        let req = sample_request();
        let rules = vec![RewriteRule {
            id: 1,
            name: "other-host".to_string(),
            enabled: true,
            target: RewriteTarget::Request,
            host_filter: "other.com".to_string(),
            actions: vec![RewriteAction {
                op: RewriteOperation::SetMethod {
                    method: "POST".to_string(),
                },
                header_name: String::new(),
                header_value: String::new(),
            }],
        }];
        let (modified, result) = apply_request_rules(&req, &rules);
        assert!(!result.modified);
        assert_eq!(modified.method, "GET");
    }

    #[test]
    fn test_serialize_request() {
        let req = sample_request();
        let bytes = serialize_request(&req).unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.starts_with("GET /v1/users?limit=10 HTTP/1.1\r\n"));
        assert!(text.contains("Host: api.example.com\r\n"));
    }

    #[test]
    fn test_parse_response() {
        let data = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        let resp = parse_response(data).unwrap();
        assert_eq!(resp.status_code, 200);
        assert_eq!(resp.status_text, "OK");
        assert_eq!(resp.body.as_deref(), Some(b"hello".as_slice()));
    }

    #[test]
    fn test_parse_url() {
        let (scheme, host, port, path) = parse_url("https://api.example.com/v1/users").unwrap();
        assert_eq!(scheme, "https");
        assert_eq!(host, "api.example.com");
        assert_eq!(port, 443);
        assert_eq!(path, "/v1/users");
    }

    // ── #65 Content-Length 重算 ──
    #[test]
    fn test_serialize_recomputes_content_length() {
        let mut req = sample_request();
        req.method = "POST".to_string();
        req.body = Some(b"hello world".to_vec());
        req.body_size = 11;
        // 带一个错误的 Content-Length，应被重算为实际长度 11
        req.headers.push(("Content-Length".to_string(), "999".to_string()));

        let bytes = serialize_request(&req).unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("Content-Length: 11\r\n"));
        assert!(!text.contains("Content-Length: 999"));
        assert!(text.ends_with("hello world"));
    }

    #[test]
    fn test_serialize_adds_content_length_when_missing() {
        let mut req = sample_request();
        req.method = "POST".to_string();
        req.body = Some(b"abc".to_vec());
        req.body_size = 3;

        let bytes = serialize_request(&req).unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("Content-Length: 3\r\n"));
        assert!(text.ends_with("abc"));
    }

    // ── #66 Transfer-Encoding: chunked ──
    #[test]
    fn test_serialize_chunked_encoding() {
        let mut req = sample_request();
        req.method = "POST".to_string();
        req.body = Some(b"chunked-body".to_vec());
        req.body_size = 12;
        req.headers.push((
            "Transfer-Encoding".to_string(),
            "chunked".to_string(),
        ));

        let bytes = serialize_request(&req).unwrap();
        let text = String::from_utf8_lossy(&bytes);
        // 不应包含 Content-Length
        assert!(!text.contains("Content-Length"));
        // 应包含 Transfer-Encoding: chunked
        assert!(text.contains("Transfer-Encoding: chunked"));
        // 分块格式：长度(十六进制) + CRLF + body + CRLF + 0 块终结
        // 12 = 0xc，期望出现 "c\r\nchunked-body"
        assert!(text.contains("c\r\nchunked-body"));
        assert!(text.contains("chunked-body"));
        assert!(text.ends_with("0\r\n\r\n"));
    }

    #[test]
    fn test_serialize_chunked_empty_body() {
        let mut req = sample_request();
        req.method = "POST".to_string();
        req.body = Some(Vec::new());
        req.body_size = 0;
        req.headers.push((
            "Transfer-Encoding".to_string(),
            "chunked".to_string(),
        ));

        let bytes = serialize_request(&req).unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("Transfer-Encoding: chunked"));
        // 空 body：直接 0 块终结
        assert!(text.ends_with("0\r\n\r\n"));
    }

    // ── C2 端到端闭环：存会话 → 重放 → 校验响应 → AutoRespond 命中 ──

    fn sample_conn() -> ConnectionKey {
        ConnectionKey {
            src_addr: "127.0.0.1:51000".parse().unwrap(),
            dst_addr: "127.0.0.1:18081".parse().unwrap(),
            protocol: flowlens_core::models::TransportProtocol::Tcp,
            connection_id: 9001,
            timestamp: 0,
            interface_guid: None,
        }
    }

    fn sample_process() -> ProcessInfo {
        ProcessInfo {
            pid: 1234,
            name: "test.exe".to_string(),
            exe_path: None,
            user_sid: "S-1-5-18".to_string(),
            arch: flowlens_core::models::ProcessArch::X64,
            match_quality: flowlens_core::models::MatchQuality::ExactTuple,
        }
    }

    /// Start a minimal HTTP/1.1 server on 127.0.0.1 returning a fixed body.
    async fn spawn_mock_server(port: u16) {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", port))
            .await
            .unwrap();
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    use tokio::io::AsyncWriteExt;
                    let mut buf = vec![0u8; 4096];
                    let _ = socket.read(&mut buf).await;
                    let body = b"hello";
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nContent-Type: text/plain\r\n\r\n",
                        body.len()
                    );
                    let mut out = resp.into_bytes();
                    out.extend_from_slice(body);
                    let _ = socket.write_all(&out).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
    }

    /// Build a store+aggregator with one captured session, return its id.
    fn build_store_with_session() -> (Arc<SessionAggregator>, u64) {
        let store: Arc<dyn flowlens_core::session_store::SessionStore> =
            Arc::new(flowlens_core::session_store::RingStore::new(100));
        let bus = Arc::new(flowlens_core::event_bus::BroadcastEventBus::new(16));
        let agg = Arc::new(SessionAggregator::new(store, bus));
        let id = agg
            .ingest(TrafficEvent::ConnectionEstablished {
                conn: sample_conn(),
                process: sample_process(),
            })
            .unwrap();
        agg.ingest(TrafficEvent::HttpRequest {
            session_id: id,
            conn: sample_conn(),
            request: HttpRequest {
                method: "GET".to_string(),
                url: "http://127.0.0.1:18081/api/users".to_string(),
                path: "/api/users".to_string(),
                request_line_version: HttpVersion::Http11,
                headers: vec![],
                body: None,
                body_size: 0,
                timestamp: 0,
            },
        });
        agg.ingest(TrafficEvent::ConnectionClosed { conn: sample_conn() });
        (agg, id.0)
    }

    #[tokio::test]
    async fn test_end_to_end_replay_closure() {
        // Mock upstream on 127.0.0.1:18081
        spawn_mock_server(18081).await;

        let (agg, session_id) = build_store_with_session();
        let tls = Arc::new(flowlens_tls::InMemoryTlsEngine::new());
        let engine = ReplayEngine::new(
            ReplayConfig::default(),
            agg,
            tls,
        );

        // 1. Replay the stored session; must reach the mock and get 200/hello.
        let result = engine
            .replay_session(session_id, None, &[], true)
            .await
            .expect("replay should succeed");
        assert_eq!(result.original_session_id, session_id);
        assert_eq!(result.response_status_code, Some(200));
        assert_eq!(result.response_status_text, "OK");
        assert_eq!(result.response_body.as_deref(), Some(b"hello".as_slice()));
        assert_eq!(result.response_body_size, 5);
        assert!(result.error.is_none());
        assert!(!result.is_modified);

        // 2. The replayed request/response was stored as a new session.
        assert!(result.new_session_id.is_some());

        // 3. Rewrite rule fires: rewrite response status via replay path.
        let rules = vec![RewriteRule {
            id: 1,
            name: "status".to_string(),
            enabled: true,
            target: RewriteTarget::Response,
            host_filter: String::new(),
            actions: vec![RewriteAction {
                op: RewriteOperation::SetStatus { code: 201 },
                header_name: String::new(),
                header_value: String::new(),
            }],
        }];
        // apply_response_rules is in flowlens_core::rewrite; verify it directly.
        let (resp, rr) = flowlens_core::rewrite::apply_response_rules(
            &HttpResponse {
                status_code: 200,
                status_text: "OK".to_string(),
                version: HttpVersion::Http11,
                headers: vec![],
                body: Some(b"hello".to_vec()),
                body_size: 5,
                timestamp: 0,
                ..Default::default()
            },
            &rules,
        );
        assert!(rr.modified);
        assert_eq!(resp.status_code, 201);

        // 4. AutoRespond rule matches this request and serializes a canned response.
        let ar_rule = flowlens_core::rewrite::AutoRespondRule {
            id: 1,
            name: "mock".to_string(),
            enabled: true,
            host_filter: "127.0.0.1".to_string(),
            path_filter: "/api/users".to_string(),
            status_code: 200,
            status_text: "OK".to_string(),
            body: b"mocked".to_vec(),
            content_type: "text/plain".to_string(),
            extra_headers: vec![],
            priority: 10,
            delay_ms: 0,
            drop_connection: false,
        };
        let req = HttpRequest {
            method: "GET".to_string(),
            url: "http://127.0.0.1:18081/api/users".to_string(),
            path: "/api/users".to_string(),
            request_line_version: HttpVersion::Http11,
            headers: vec![],
            body: None,
            body_size: 0,
            timestamp: 0,
        };
        assert!(flowlens_core::rewrite::auto_respond_rule_matches(&ar_rule, &req));
        let rules = [ar_rule.clone()];
        let best = flowlens_core::rewrite::best_auto_respond_rule(&rules, &req);
        assert_eq!(best.unwrap().id, 1);
        let bytes = flowlens_core::rewrite::serialize_autorespond_response(&ar_rule);
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.starts_with("HTTP/1.1 200 OK"));
        assert!(text.contains("mocked"));
    }
}
