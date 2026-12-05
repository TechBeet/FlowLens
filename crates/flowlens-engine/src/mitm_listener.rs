//! MITM listener: binds a local TCP port, terminates TLS with per-host leaf
//! certificates, forwards plaintext upstream, and emits parsed traffic events.
//!
//! Flow:
//! 1. Accept TCP connection on `bind_addr`.
//! 2. Peek ClientHello, extract SNI.
//! 3. Consult `DomainPolicy`; if passthrough, relay raw bytes to upstream.
//! 4. If intercept: issue leaf cert for SNI, terminate TLS (server side).
//! 5. Connect to `sni:443` upstream, establish TLS (client side).
//! 6. Pipe bytes both directions while parsing HTTP/1.x from client→server.
//! 7. Emit `ConnectionEstablished`, `TlsHandshake`, `HttpRequest`, `HttpResponse`,
//!    `ConnectionClosed` events to the `SessionAggregator`.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tracing::{debug, info, warn};

use flowlens_attribution::AttributionEngine;
use flowlens_core::models::{
    ConnectionKey, HttpVersion, MatchQuality, ProcessArch, ProcessInfo, TlsSession, TlsVersion,
    TrafficEvent, TransportProtocol,
};
use flowlens_core::rewrite::{
    apply_request_rules, apply_response_rules, auto_respond_rule_matches,
    serialize_autorespond_response, AutoRespondRule, RewriteRule,
};
use flowlens_tls::{DomainPolicyAccess, MitmProxy};

use crate::session_aggregator::SessionAggregator;

/// Configuration for the MITM listener.
#[derive(Debug, Clone)]
pub struct MitmConfig {
    /// Local address to bind (usually `127.0.0.1:18080`).
    pub bind_addr: SocketAddr,
    /// Upstream TCP connect timeout.
    pub upstream_timeout: Duration,
    /// Whether to attempt HTTP/2 ALPN negotiation (currently HTTP/1.x parsing only).
    pub enable_h2: bool,
    /// Rewrite rules to apply to live traffic (requests before upstream,
    /// responses before client). Empty = no rewriting.
    pub rewrite_rules: Arc<Vec<RewriteRule>>,
    /// Auto-respond rules to apply to live traffic (responses without upstream).
    /// Empty = no auto-response.
    pub auto_respond_rules: Arc<Vec<AutoRespondRule>>,
}

impl Default for MitmConfig {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:18080".parse().unwrap(),
            upstream_timeout: Duration::from_secs(10),
            enable_h2: false,
            rewrite_rules: Arc::new(Vec::new()),
            auto_respond_rules: Arc::new(Vec::new()),
        }
    }
}

/// A running MITM listener.
pub struct MitmListener {
    config: MitmConfig,
    engine: Arc<dyn MitmProxy>,
    policy: Arc<dyn DomainPolicyAccess>,
    aggregator: Arc<SessionAggregator>,
    attribution: Arc<dyn AttributionEngine>,
    running: Arc<AtomicBool>,
    conn_counter: Arc<AtomicU64>,
}

impl MitmListener {
    pub fn new(
        config: MitmConfig,
        engine: Arc<dyn MitmProxy>,
        policy: Arc<dyn DomainPolicyAccess>,
        aggregator: Arc<SessionAggregator>,
        attribution: Arc<dyn AttributionEngine>,
    ) -> Self {
        Self {
            config,
            engine,
            policy,
            aggregator,
            attribution,
            running: Arc::new(AtomicBool::new(false)),
            conn_counter: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Bind and start accepting connections. Returns the local address and a
    /// shutdown handle.
    pub async fn run(self) -> anyhow::Result<MitmHandle> {
        let listener = TcpListener::bind(self.config.bind_addr).await?;
        let local_addr = listener.local_addr()?;
        info!("MITM listener bound on {local_addr}");
        self.running.store(true, Ordering::SeqCst);

        let running = self.running.clone();
        let config = self.config.clone();
        let engine = self.engine.clone();
        let policy = self.policy.clone();
        let aggregator = self.aggregator.clone();
        let attribution = self.attribution.clone();
        let conn_counter = self.conn_counter.clone();

        tokio::spawn(async move {
            loop {
                if !running.load(Ordering::SeqCst) {
                    break;
                }
                match tokio::time::timeout(Duration::from_millis(200), listener.accept()).await {
                    Ok(Ok((stream, peer))) => {
                        let id = conn_counter.fetch_add(1, Ordering::SeqCst);
                        let engine = engine.clone();
                        let policy = policy.clone();
                        let aggregator = aggregator.clone();
                        let attribution = attribution.clone();
                        let config = config.clone();
                        tokio::spawn(async move {
                            if let Err(e) = handle_connection(
                                stream,
                                peer,
                                id,
                                engine,
                                policy,
                                aggregator,
                                attribution,
                                config,
                            )
                            .await
                            {
                                debug!(%peer, err = ?e, "MITM connection ended");
                            }
                        });
                    }
                    Ok(Err(e)) => {
                        warn!(err = ?e, "MITM accept error");
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
                    Err(_) => continue, // timeout, check running flag
                }
            }
            info!("MITM listener loop exited");
        });

        Ok(MitmHandle {
            local_addr,
            running: self.running,
        })
    }
}

/// Handle returned by [`MitmListener::run`] to control the listener.
pub struct MitmHandle {
    pub local_addr: SocketAddr,
    running: Arc<AtomicBool>,
}

impl MitmHandle {
    pub fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
    }

    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }
}

/// Handle a single accepted TCP connection.
#[allow(clippy::too_many_arguments)]
async fn handle_connection(
    mut client: TcpStream,
    peer: SocketAddr,
    conn_id: u64,
    engine: Arc<dyn MitmProxy>,
    policy: Arc<dyn DomainPolicyAccess>,
    aggregator: Arc<SessionAggregator>,
    attribution: Arc<dyn AttributionEngine>,
    config: MitmConfig,
) -> anyhow::Result<()> {
    // Peek the ClientHello to extract SNI.
    let mut peek_buf = [0u8; 16 * 1024];
    let n = client.peek(&mut peek_buf).await?;
    if n == 0 {
        return Ok(());
    }

    let sni = engine.extract_sni_from_client_hello(&peek_buf[..n]);
    let is_tls = peek_buf[0] == 0x16;

    // Non-TLS or no SNI → passthrough relay (best-effort to port 80).
    let host = match &sni {
        Some(h) => h.clone(),
        None => {
            if is_tls {
                // TLS without SNI: can't pick a cert; drop.
                debug!(%peer, "TLS without SNI, closing");
                return Ok(());
            }
            // Plaintext HTTP: parse Host header from the peeked bytes.
            match extract_http_host(&peek_buf[..n]) {
                Some(h) => h,
                None => {
                    debug!(%peer, "no SNI/Host, closing");
                    return Ok(());
                }
            }
        }
    };

    let conn = ConnectionKey {
        src_addr: peer,
        dst_addr: format!("{host}:443")
            .parse()
            .unwrap_or_else(|_| "0.0.0.0:443".parse().unwrap()),
        protocol: TransportProtocol::Tcp,
        connection_id: conn_id,
        timestamp: flowlens_core::models::now_micros(),
        interface_guid: None,
    };

    let process = attribution
        .lookup_connection(&conn)
        .unwrap_or_else(|| ProcessInfo {
            pid: 0,
            name: "mitm".to_string(),
            exe_path: None,
            user_sid: String::new(),
            arch: ProcessArch::Unknown,
            match_quality: MatchQuality::Unspecified,
        });

    aggregator.ingest(TrafficEvent::ConnectionEstablished {
        conn: conn.clone(),
        process,
    });

    // Decide whether to intercept (decrypt) or pass through.
    let decrypt = policy.decrypt_enabled(&host);

    if is_tls && decrypt {
        // Intercept: terminate TLS with a per-host cert, then upstream TLS.
        let server_cfg = engine.server_config_for_sni(&host)?;
        let client_cfg = engine.build_client_config()?;

        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));
        let connector = tokio_rustls::TlsConnector::from(Arc::new(client_cfg));

        // Establish upstream TCP first (so failures surface early).
        let upstream_tcp = match tokio::time::timeout(
            config.upstream_timeout,
            TcpStream::connect(format!("{host}:443")),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                warn!(%host, err = ?e, "upstream connect failed");
                aggregator.ingest(TrafficEvent::ConnectionClosed { conn });
                return Ok(());
            }
            Err(_) => {
                warn!(%host, "upstream connect timeout");
                aggregator.ingest(TrafficEvent::ConnectionClosed { conn });
                return Ok(());
            }
        };
        let _ = upstream_tcp.set_nodelay(true);

        // Terminate client TLS.
        let client_tls = match acceptor.accept(client).await {
            Ok(s) => s,
            Err(e) => {
                warn!(%host, err = ?e, "client TLS accept failed");
                aggregator.ingest(TrafficEvent::ConnectionClosed { conn });
                return Ok(());
            }
        };

        // Connect upstream TLS.
        let server_name = rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|_| anyhow::anyhow!("invalid server name {host}"))?;
        let upstream_tls = match connector.connect(server_name, upstream_tcp).await {
            Ok(s) => s,
            Err(e) => {
                warn!(%host, err = ?e, "upstream TLS connect failed");
                aggregator.ingest(TrafficEvent::ConnectionClosed { conn });
                return Ok(());
            }
        };

        // Record the TLS handshake event.
        aggregator.ingest(TrafficEvent::TlsHandshake {
            conn: conn.clone(),
            session: TlsSession {
                tls_version: TlsVersion::Tls12,
                cipher_suite: "TLS_AES_256_GCM_SHA384".to_string(),
                server_name: Some(host.clone()),
                alpn: Some("http/1.1".to_string()),
                client_hello: None,
                server_hello: None,
                master_secret: None,
            },
        });

        info!(%host, %peer, "MITM intercepting TLS");

        // Pipe with HTTP parsing on the client→server direction.
        pipe_with_http_parsing(client_tls, upstream_tls, conn, aggregator, config).await;
    } else {
        // Passthrough: relay raw bytes to upstream (port 80 for plaintext).
        let upstream_port = if is_tls { 443 } else { 80 };
        let mut upstream = match tokio::time::timeout(
            config.upstream_timeout,
            TcpStream::connect(format!("{host}:{upstream_port}")),
        )
        .await
        {
            Ok(Ok(s)) => s,
            Ok(Err(e)) => {
                warn!(%host, err = ?e, "passthrough upstream connect failed");
                aggregator.ingest(TrafficEvent::ConnectionClosed { conn });
                return Ok(());
            }
            Err(_) => {
                aggregator.ingest(TrafficEvent::ConnectionClosed { conn });
                return Ok(());
            }
        };
        let _ = upstream.set_nodelay(true);

        if is_tls {
            debug!(%host, %peer, "MITM passthrough (decrypt disabled)");
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        } else {
            // Plaintext HTTP: parse request/response inline.
            pipe_plaintext_http(client, upstream, conn.clone(), aggregator.clone()).await;
        }
        aggregator.ingest(TrafficEvent::ConnectionClosed { conn });
    }

    Ok(())
}

/// Pipe TLS-decrypted streams, parsing HTTP/1.x requests and responses.
/// When `rewrite_rules` is non-empty, request rules are applied before sending
/// upstream and response rules before sending to the client.
/// When `auto_respond_rules` is non-empty, matching requests are answered
/// directly without forwarding upstream.
async fn pipe_with_http_parsing<C, U>(
    client_tls: C,
    upstream_tls: U,
    conn: ConnectionKey,
    aggregator: Arc<SessionAggregator>,
    config: MitmConfig,
) where
    C: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    U: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut cr, cw) = tokio::io::split(client_tls);
    let (mut ur, mut uw) = tokio::io::split(upstream_tls);
    // Wrap client writer so both tasks can write (auto-respond + normal responses).
    let cw = Arc::new(tokio::sync::Mutex::new(cw));

    let parser = flowlens_protocol::Http1Parser::new();
    let conn_req = conn.clone();
    let agg_req = aggregator.clone();
    let parser_req = parser;
    let rules_req = config.rewrite_rules.clone();
    let auto_rules = config.auto_respond_rules.clone();
    let conn_ar = conn.clone();
    let agg_ar = aggregator.clone();
    // Shared flag: set when auto-respond fires, so the response task skips.
    let auto_responded = Arc::new(AtomicBool::new(false));
    let ar_flag_req = auto_responded.clone();
    let ar_flag_resp = auto_responded.clone();
    let cw_req = cw.clone();
    let cw_resp = cw.clone();

    // client → upstream: parse requests.
    let req_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 32 * 1024];
        let mut pending = Vec::new();
        loop {
            match cr.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    pending.extend_from_slice(&buf[..n]);
                    // Try to parse a complete request from `pending`.
                    if let Some(req) = parser_req.parse_http1_request(&pending) {
                        let mut full = req;
                        if !full.url.starts_with("http") {
                            full.url = format!("https://{}{}", conn_req.dst_addr.ip(), full.path);
                        }
                        full.timestamp = flowlens_core::models::now_micros();

                        // Apply live rewrite rules before forwarding upstream.
                        let (rewritten, rw_result) = apply_request_rules(&full, &rules_req);
                        if rw_result.modified {
                            debug!(
                                actions = rw_result.actions_applied,
                                "live rewrite applied to request"
                            );
                        }

                        // Check auto-respond rules: if any match, respond directly.
                        let mut responded = false;
                        for ar in auto_rules.iter() {
                            if auto_respond_rule_matches(ar, &rewritten) {
                                let resp_bytes = serialize_autorespond_response(ar);
                                if cw_req.lock().await.write_all(&resp_bytes).await.is_err() {
                                    break;
                                }
                                agg_ar.ingest(TrafficEvent::HttpResponse {
                                    session_id: flowlens_core::models::SessionId(0),
                                    conn: conn_ar.clone(),
                                    response: flowlens_core::models::HttpResponse {
                                        status_code: ar.status_code,
                                        status_text: ar.status_text.clone(),
                                        version: flowlens_core::models::HttpVersion::Http11,
                                        headers: {
                                            let mut h = vec![(
                                                "Content-Type".to_string(),
                                                ar.content_type.clone(),
                                            )];
                                            h.extend(ar.extra_headers.clone());
                                            h
                                        },
                                        body: Some(ar.body.clone()),
                                        body_size: ar.body.len(),
                                        timestamp: flowlens_core::models::now_micros(),
                                    },
                                });
                                ar_flag_req.store(true, Ordering::SeqCst);
                                responded = true;
                                debug!(rule = %ar.name, "auto-respond fired");
                                break;
                            }
                        }

                        if responded {
                            // Don't forward upstream; clear pending and continue.
                            pending.clear();
                            continue;
                        }

                        // Serialize the (possibly rewritten) request and send it.
                        let out_bytes = serialize_http_request(&rewritten);
                        if uw.write_all(&out_bytes).await.is_err() {
                            break;
                        }
                        agg_req.ingest(TrafficEvent::HttpRequest {
                            session_id: flowlens_core::models::SessionId(0),
                            conn: conn_req.clone(),
                            request: rewritten,
                        });
                        pending.clear();
                    } else if pending.len() > 256 * 1024 {
                        pending.clear(); // avoid unbounded growth
                    } else {
                        // Forward partial data as-is (streaming request bodies).
                        if uw.write_all(&pending).await.is_err() {
                            break;
                        }
                        pending.clear();
                    }
                }
                Err(_) => break,
            }
        }
        let _ = uw.shutdown().await;
    });

    // upstream → client: parse responses.
    let conn_resp = conn.clone();
    let agg_resp = aggregator.clone();
    let rules_resp = config.rewrite_rules.clone();
    let resp_task = tokio::spawn(async move {
        let mut buf = vec![0u8; 32 * 1024];
        let mut pending = Vec::new();
        let parser = flowlens_protocol::Http1Parser::new();
        loop {
            // If auto-respond already fired, skip reading upstream.
            if ar_flag_resp.load(Ordering::SeqCst) {
                break;
            }
            match ur.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    pending.extend_from_slice(&buf[..n]);
                    if let Some(resp) = parser.parse_http1_response(&pending) {
                        let mut full = resp;
                        full.timestamp = flowlens_core::models::now_micros();

                        // Apply live rewrite rules before forwarding to client.
                        let (rewritten, rw_result) = apply_response_rules(&full, &rules_resp);
                        if rw_result.modified {
                            debug!(
                                actions = rw_result.actions_applied,
                                "live rewrite applied to response"
                            );
                        }

                        // Serialize the (possibly rewritten) response and send it.
                        let out_bytes = serialize_http_response(&rewritten);
                        if cw_resp.lock().await.write_all(&out_bytes).await.is_err() {
                            break;
                        }
                        agg_resp.ingest(TrafficEvent::HttpResponse {
                            session_id: flowlens_core::models::SessionId(0),
                            conn: conn_resp.clone(),
                            response: rewritten,
                        });
                        pending.clear();
                    } else if pending.len() > 256 * 1024 {
                        pending.clear();
                    } else {
                        // Forward partial data as-is (streaming response bodies).
                        if cw.lock().await.write_all(&pending).await.is_err() {
                            break;
                        }
                        pending.clear();
                    }
                }
                Err(_) => break,
            }
        }
        let _ = cw_resp.lock().await.shutdown().await;
    });

    let _ = tokio::join!(req_task, resp_task);
    aggregator.ingest(TrafficEvent::ConnectionClosed { conn });
}

/// Pipe plaintext HTTP client↔upstream, parsing request and response messages.
async fn pipe_plaintext_http(
    mut client: TcpStream,
    mut upstream: TcpStream,
    conn: ConnectionKey,
    aggregator: Arc<SessionAggregator>,
) {
    let parser = flowlens_protocol::Http1Parser::new();
    let mut buf = vec![0u8; 32 * 1024];

    // Read one request from client, forward, then read one response from upstream.
    let n = match client.read(&mut buf).await {
        Ok(n) if n > 0 => n,
        _ => {
            aggregator.ingest(TrafficEvent::ConnectionClosed { conn });
            return;
        }
    };
    let data = &buf[..n];
    if let Some(req) = parser.parse_http1_request(data) {
        let mut full = req;
        if !full.url.starts_with("http") {
            full.url = format!("http://{}{}", conn.dst_addr.ip(), full.path);
        }
        full.timestamp = flowlens_core::models::now_micros();
        aggregator.ingest(TrafficEvent::HttpRequest {
            session_id: flowlens_core::models::SessionId(0),
            conn: conn.clone(),
            request: full,
        });
    }
    if upstream.write_all(data).await.is_err() {
        aggregator.ingest(TrafficEvent::ConnectionClosed { conn });
        return;
    }

    let m = match upstream.read(&mut buf).await {
        Ok(m) if m > 0 => m,
        _ => {
            aggregator.ingest(TrafficEvent::ConnectionClosed { conn });
            return;
        }
    };
    let resp_data = &buf[..m];
    if let Some(resp) = parser.parse_http1_response(resp_data) {
        let mut full = resp;
        full.timestamp = flowlens_core::models::now_micros();
        aggregator.ingest(TrafficEvent::HttpResponse {
            session_id: flowlens_core::models::SessionId(0),
            conn: conn.clone(),
            response: full,
        });
    }
    let _ = client.write_all(resp_data).await;
    aggregator.ingest(TrafficEvent::ConnectionClosed { conn });
}

/// Extract the Host header from a plaintext HTTP request buffer.
fn extract_http_host(data: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(data).ok()?;
    for line in text.lines() {
        if line.is_empty() {
            break;
        }
        if let Some(rest) = line.strip_prefix("Host:") {
            return Some(rest.trim().to_string());
        }
        if let Some(rest) = line.strip_prefix("host:") {
            return Some(rest.trim().to_string());
        }
    }
    None
}

/// Build a default `HttpVersion` helper for plain HTTP.
#[allow(dead_code)]
fn default_http_version() -> HttpVersion {
    HttpVersion::Http11
}

/// Serialize an `HttpRequest` into raw HTTP/1.1 bytes for live forwarding.
fn serialize_http_request(req: &flowlens_core::models::HttpRequest) -> Vec<u8> {
    let version = match req.request_line_version {
        flowlens_core::models::HttpVersion::Http10 => "HTTP/1.0",
        _ => "HTTP/1.1",
    };
    let mut out = format!("{} {} {}\r\n", req.method, req.path, version);
    let mut has_host = false;
    for (k, v) in &req.headers {
        if k.eq_ignore_ascii_case("host") {
            has_host = true;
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
    if let Some(body) = &req.body {
        if !req
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        {
            out.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
    }
    out.push_str("\r\n");
    let mut bytes = out.into_bytes();
    if let Some(body) = &req.body {
        bytes.extend_from_slice(body);
    }
    bytes
}

/// Serialize an `HttpResponse` into raw HTTP/1.1 bytes for live forwarding.
fn serialize_http_response(resp: &flowlens_core::models::HttpResponse) -> Vec<u8> {
    let mut out = format!("HTTP/1.1 {} {}\r\n", resp.status_code, resp.status_text);
    for (k, v) in &resp.headers {
        out.push_str(&format!("{}: {}\r\n", k, v));
    }
    if let Some(body) = &resp.body {
        if !resp
            .headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("content-length"))
        {
            out.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
    }
    out.push_str("\r\n");
    let mut bytes = out.into_bytes();
    if let Some(body) = &resp.body {
        bytes.extend_from_slice(body);
    }
    bytes
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_http_host() {
        let req = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        assert_eq!(extract_http_host(req), Some("example.com".to_string()));
    }

    #[test]
    fn test_extract_http_host_missing() {
        let req = b"GET / HTTP/1.1\r\nAccept: */*\r\n\r\n";
        assert_eq!(extract_http_host(req), None);
    }
}
