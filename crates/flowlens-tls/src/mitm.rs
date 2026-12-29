//! The local MITM proxy (ADR 0004): CONNECT termination, SNI peek,
//! policy classification, then either the rustls bridge or the
//! byte-transparent relay.
//!
//! Hard promise (plan §7.1): this proxy never touches system proxy
//! settings — clients opt in explicitly (`curl -x`, browser proxy UI).

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rustls::RootCertStore;

use crate::bridge::{self, HttpTransaction};
use crate::ca::CertificateAuthority;
use crate::cache::ServerConfigCache;
use crate::error::{TlsError, TlsResult};
use crate::policy::{DomainPolicy, SniDecision};
use crate::relay::{relay_peeked, Prefixed};
use crate::sni::{peek_client_hello, HelloPeek};
use crate::ws_rewrite::WsRewrite;

/// Events the proxy reports to its owner (test harness, svc bus, ...).
/// `Http` carries the full 23-field transaction, dwarfing the small
/// error variants — the enum is a tagged report, never held long-term.
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MitmEvent {
    /// A client socket was just accepted (before any CONNECT/SNI read).
    /// Owners resolve process attribution here while the socket definitely
    /// still exists in the OS table.
    ClientAccepted { client: SocketAddr },
    /// A connection was classified right after the SNI peek.
    Connection {
        client: SocketAddr,
        /// CONNECT authority as the client asked for it.
        target: String,
        sni: Option<String>,
        decision: SniDecision,
        decrypted: bool,
        /// 是否 TLS 连接。明文 HTTP 代理请求（`serve_plain_http`）为
        /// false——它没有 TLS 可解密，不得计入 undecryptedHosts 警告。
        tls: bool,
    },
    /// A decrypted HTTP transaction (intercept path only): the plaintext
    /// evidence of `curl https:// ...` (M3 DoD).
    Http(HttpTransaction),
    /// Upstream TLS verification failed. Reported for visibility; the client
    /// has not been answered yet and the connection falls back to a raw
    /// passthrough relay (never plaintext).
    /// **not** silently downgraded to passthrough (plan §7.3).
    VerifyError {
        client: SocketAddr,
        sni: Option<String>,
        error: String,
    },
    /// Proxy-level failure (malformed CONNECT, IO error, ...).
    Error { client: SocketAddr, error: String },
}

/// Everything one proxy instance needs.
#[derive(Clone)]
pub struct MitmSettings {
    /// Bind address; port `0` picks an ephemeral port (see
    /// [`MitmProxy::local_addr`]).
    pub listen: SocketAddr,
    pub policy: DomainPolicy,
    pub ca: Arc<CertificateAuthority>,
    /// Trust anchors for the *upstream* connection.
    pub roots: Arc<RootCertStore>,
    /// Per-SNI server config LRU (plan §7.2), shared by all connections.
    pub cache: Arc<Mutex<ServerConfigCache>>,
    pub events: Sender<MitmEvent>,
    /// WebSocket frame rewrite rules (P-ws): matched against the
    /// upgrade request at `101` time; the first match rewrites text
    /// frames on that connection.
    pub ws_rules: Vec<WsRewrite>,
    /// Origin port assumed for transparent TLS (no CONNECT line); always
    /// 443 in production, overridable in tests.
    pub transparent_upstream_port: u16,
}

/// Running proxy handle.
pub struct MitmProxy {
    local_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: JoinHandle<()>,
}

impl MitmProxy {
    /// Bind and start serving on a background thread.
    pub fn bind(settings: MitmSettings) -> TlsResult<Self> {
        let listener = dual_stack_listener(settings.listen)?;
        let local_addr = listener.local_addr()?;
        listener.set_nonblocking(true)?;
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);

        let handle = thread::spawn(move || {
            loop {
                if thread_stop.load(Ordering::Relaxed) {
                    break;
                }
                match listener.accept() {
                    Ok((stream, addr)) => {
                        let settings = settings.clone();
                        thread::spawn(move || handle_connection(settings, stream, addr));
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(25));
                    }
                    // Transient accept errors (e.g. an aborted pre-accept
                    // connection) must not kill the listener; back off and
                    // keep serving.
                    Err(_) => thread::sleep(Duration::from_millis(25)),
                }
            }
        });

        Ok(Self {
            local_addr,
            stop,
            handle,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Stop accepting and wait for the accept loop (connection threads
    /// are detached and finish on their own).
    pub fn stop(self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.handle.join();
    }
}

/// Bind a TCP listener. When the requested address is the IPv6 unspecified
/// address (`::`), clear `IPV6_V6ONLY` so the same socket also accepts
/// IPv4-mapped connections — required for dual-stack transparent capture.
fn dual_stack_listener(addr: SocketAddr) -> TlsResult<TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let domain = if addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    // Only relevant for IPv6 unspecified; harmless on IPv4.
    if addr.is_ipv6() {
        let _ = socket.set_only_v6(false);
    }
    socket.set_reuse_address(true)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    Ok(TcpListener::from(socket))
}

const MAX_CONNECT_HEAD: usize = 8 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

fn handle_connection(settings: MitmSettings, mut client: TcpStream, client_addr: SocketAddr) {
    let _ = settings.events.send(MitmEvent::ClientAccepted {
        client: client_addr,
    });
    if let Err(e) = serve_one(&settings, &mut client, client_addr) {
        // Upstream verification failures already emitted their own
        // `VerifyError` (with SNI) from `serve_one`; everything else is a
        // proxy-level error.
        let _ = settings.events.send(MitmEvent::Error {
            client: client_addr,
            error: e.to_string(),
        });
    }
}

fn serve_one(
    settings: &MitmSettings,
    client: &mut TcpStream,
    client_addr: SocketAddr,
) -> TlsResult<()> {
    // On Windows an accepted socket inherits the listener's non-blocking
    // flag; the CONNECT dialogue below wants blocking reads.
    client.set_nonblocking(false)?;
    client.set_read_timeout(Some(CONNECT_TIMEOUT))?;
    client.set_write_timeout(Some(CONNECT_TIMEOUT))?;

    // Transparent capture path: the client believes it is talking
    // directly to the origin, so an HTTPS connection starts with a TLS
    // handshake record (0x16) instead of a CONNECT request.
    let mut first = [0u8; 1];
    if client.peek(&mut first)? == 1 && first[0] == 0x16 {
        return serve_transparent_tls(settings, client, client_addr);
    }

    // --- read the CONNECT head without swallowing what follows it.
    let (head, tail) = read_connect_head(client)?;
    let Some(authority) = parse_connect(&head) else {
        // Plain HTTP proxy request (absolute-form GET http://host/...):
        // forward one exchange and report it like a decrypted transaction.
        return serve_plain_http(settings, client, client_addr, &head, tail);
    };
    client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;

    // --- peek the first flight: SNI decides everything.
    let mut peek_buf = tail;
    let hello = loop {
        match peek_client_hello(&peek_buf) {
            HelloPeek::Found(info) => break info,
            HelloPeek::NotTls => break Default::default(),
            HelloPeek::NeedMore => {
                if peek_buf.len() >= crate::sni::PEEK_LIMIT {
                    break Default::default();
                }
                let mut chunk = [0u8; 4096];
                let n = client.read(&mut chunk)?;
                if n == 0 {
                    break Default::default();
                }
                peek_buf.extend_from_slice(&chunk[..n]);
            }
        }
    };
    let sni = hello.sni.clone();
    let client_alpn = hello.alpn.clone();
    let decision = settings.policy.classify(sni.as_deref());

    // --- connect to the origin named in the CONNECT line.
    let upstream = connect_authority(&authority)?;
    finish_tls(
        settings,
        client,
        client_addr,
        authority,
        sni,
        client_alpn,
        decision,
        peek_buf,
        upstream,
    )
}

/// Transparent HTTPS: no CONNECT preamble; the SNI in the ClientHello is the
/// only origin hint, so the upstream authority is `sni:443`.
fn serve_transparent_tls(
    settings: &MitmSettings,
    client: &mut TcpStream,
    client_addr: SocketAddr,
) -> TlsResult<()> {
    let mut peek_buf = Vec::new();
    let hello = loop {
        match peek_client_hello(&peek_buf) {
            HelloPeek::Found(info) => break info,
            HelloPeek::NotTls => return Ok(()),
            HelloPeek::NeedMore => {
                if peek_buf.len() >= crate::sni::PEEK_LIMIT {
                    return Ok(());
                }
                let mut chunk = [0u8; 4096];
                let n = client.read(&mut chunk)?;
                if n == 0 {
                    return Ok(());
                }
                peek_buf.extend_from_slice(&chunk[..n]);
            }
        }
    };
    let Some(sni_name) = hello.sni.clone().filter(|s| !s.is_empty()) else {
        // Without SNI there is no host to connect to or mint a cert for.
        return Ok(());
    };
    let authority = format!("{sni_name}:{}", settings.transparent_upstream_port);
    let client_alpn = hello.alpn.clone();
    let decision = settings.policy.classify(Some(&sni_name));
    let upstream = connect_authority(&authority)?;
    finish_tls(
        settings,
        client,
        client_addr,
        authority,
        Some(sni_name),
        client_alpn,
        decision,
        peek_buf,
        upstream,
    )
}

#[allow(clippy::too_many_arguments)]
fn finish_tls(
    settings: &MitmSettings,
    client: &mut TcpStream,
    client_addr: SocketAddr,
    authority: String,
    sni: Option<String>,
    client_alpn: Vec<Vec<u8>>,
    decision: SniDecision,
    peek_buf: Vec<u8>,
    upstream: TcpStream,
) -> TlsResult<()> {
    match decision {
        SniDecision::Passthrough => {
            let _ = settings.events.send(MitmEvent::Connection {
                client: client_addr,
                target: authority,
                sni,
                decision,
                decrypted: false,
                tls: true,
            });
            // Transparent: replay the peeked bytes, then relay raw.
            relay_peeked(peek_buf, client.try_clone()?, upstream)?;
            Ok(())
        }
        SniDecision::Intercept => {
            let sni_name = sni.clone().unwrap_or_default();
            if sni_name.is_empty() {
                // 无 SNI（裸 IP 直连，如 ClassIn 课程服务器 https://1.92.155.155）：
                // 从 authority 解析目标 IP，用 IP SAN 签发叶子证书进 MITM，
                // 而不是直通。这样这类连接的明文 HTTP 也能被解密记录。
                // authority 形如 "1.92.155.155:443"。
                let target_ip: Option<std::net::IpAddr> =
                    authority.rsplit_once(':').and_then(|(host, _port)| {
                        host.trim_start_matches('[')
                            .trim_end_matches(']')
                            .parse()
                            .ok()
                    });

                if let Some(ip) = target_ip {
                    let mut cache = settings
                        .cache
                        .lock()
                        .map_err(|_| TlsError::Proxy("server config cache poisoned".into()))?;
                    let server_config_h1 =
                        cache.server_config_for_ip(&settings.ca, &ip, &[b"http/1.1"])?;
                    let server_config_h2 =
                        cache.server_config_for_ip(&settings.ca, &ip, &[b"h2", b"http/1.1"])?;
                    drop(cache);

                    let host_name = ip.to_string();
                    let _ = settings.events.send(MitmEvent::Connection {
                        client: client_addr,
                        target: authority.clone(),
                        sni: Some(host_name.clone()),
                        decision,
                        decrypted: true,
                        tls: true,
                    });

                    let client_stream = client.try_clone()?;
                    let upstream_peer = upstream.peer_addr().ok();
                    let upstream_alpn = if client_alpn.is_empty() {
                        vec![b"http/1.1".to_vec()]
                    } else {
                        client_alpn
                    };
                    let passthrough_buf = peek_buf.clone();
                    let outcome = match bridge::intercept(
                        &host_name,
                        Prefixed::new(peek_buf, client_stream),
                        upstream,
                        server_config_h1,
                        Some(server_config_h2),
                        Arc::clone(&settings.roots),
                        upstream_alpn,
                        &settings.ws_rules,
                    ) {
                        Ok(outcome) => outcome,
                        Err(TlsError::Handshake(error)) => {
                            let _ = settings.events.send(MitmEvent::VerifyError {
                                client: client_addr,
                                sni: Some(host_name),
                                error: error.clone(),
                            });
                            if error.starts_with("upstream handshake:") {
                                if let Ok(fresh) = connect_authority(&authority) {
                                    relay_peeked(passthrough_buf, client.try_clone()?, fresh)?;
                                }
                            }
                            return Ok(());
                        }
                        Err(other) => return Err(other),
                    };
                    for mut tx in outcome.transactions {
                        tx.client = Some(client_addr);
                        tx.server = upstream_peer;
                        let _ = settings.events.send(MitmEvent::Http(tx));
                    }
                    return Ok(());
                }

                // authority 不是 IP（无法解析出 IP）：保持诚实直通。
                let _ = settings.events.send(MitmEvent::Connection {
                    client: client_addr,
                    target: authority,
                    sni,
                    decision: SniDecision::Passthrough,
                    decrypted: false,
                    tls: true,
                });
                relay_peeked(peek_buf, client.try_clone()?, upstream)?;
                return Ok(());
            }

            let mut cache = settings
                .cache
                .lock()
                .map_err(|_| TlsError::Proxy("server config cache poisoned".into()))?;
            let server_config_h1 = cache.server_config_for_sni(&settings.ca, &sni_name)?;
            let server_config_h2 =
                cache.server_config_for_sni_alpn(&settings.ca, &sni_name, &[b"h2", b"http/1.1"])?;
            drop(cache);
            let _ = settings.events.send(MitmEvent::Connection {
                client: client_addr,
                target: authority.clone(),
                sni: Some(sni_name.clone()),
                decision,
                decrypted: true,
                tls: true,
            });

            let client_stream = client.try_clone()?;
            let upstream_peer = upstream.peer_addr().ok();
            let upstream_alpn = if client_alpn.is_empty() {
                vec![b"http/1.1".to_vec()]
            } else {
                client_alpn
            };
            let passthrough_buf = peek_buf.clone();
            let outcome = match bridge::intercept(
                &sni_name,
                Prefixed::new(peek_buf, client_stream),
                upstream,
                server_config_h1,
                Some(server_config_h2),
                Arc::clone(&settings.roots),
                upstream_alpn,
                &settings.ws_rules,
            ) {
                Ok(outcome) => outcome,
                Err(TlsError::Handshake(error)) => {
                    let _ = settings.events.send(MitmEvent::VerifyError {
                        client: client_addr,
                        sni: Some(sni_name),
                        error: error.clone(),
                    });
                    // The upstream leg failed before the client received any
                    // byte from us: relay the original ClientHello to a fresh
                    // upstream socket so the connection behaves exactly as it
                    // would without interception (self-signed local services,
                    // pinned clients, ...). The client still verifies the real
                    // certificate itself.
                    if error.starts_with("upstream handshake:") {
                        if let Ok(fresh) = connect_authority(&authority) {
                            relay_peeked(passthrough_buf, client.try_clone()?, fresh)?;
                        }
                    }
                    return Ok(());
                }
                Err(other) => return Err(other),
            };
            for mut tx in outcome.transactions {
                tx.client = Some(client_addr);
                tx.server = upstream_peer;
                let _ = settings.events.send(MitmEvent::Http(tx));
            }
            Ok(())
        }
    }
}

/// Read until `\r\n\r\n`, returning the head and any bytes read past it
/// (those belong to the ClientHello and must not be lost).
fn read_connect_head(stream: &mut TcpStream) -> TlsResult<(String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(1024);
    let mut byte = [0u8; 1];
    while buf.len() < MAX_CONNECT_HEAD {
        let n = stream.read(&mut byte)?;
        if n == 0 {
            break;
        }
        buf.push(byte[0]);
        if buf.ends_with(b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf).into_owned();
            // Anything already buffered past the head: do a non-blocking
            // opportunistic pull so a coalesced ClientHello is not lost.
            let mut extra = Vec::new();
            stream.set_nonblocking(true)?;
            let mut chunk = [0u8; 4096];
            match stream.read(&mut chunk) {
                Ok(n) => extra.extend_from_slice(&chunk[..n]),
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Err(e.into()),
            }
            stream.set_nonblocking(false)?;
            return Ok((head, extra));
        }
    }
    Err(TlsError::Proxy("CONNECT head too large".into()))
}

/// `host:port` (or bare `host` ->443) from a CONNECT request line.
fn parse_connect(head: &str) -> Option<String> {
    let mut parts = head.split_whitespace();
    if !parts.next()?.eq_ignore_ascii_case("CONNECT") {
        return None;
    }
    let authority = parts.next()?.to_string();
    if authority.is_empty() {
        return None;
    }
    Some(if authority.contains(':') {
        authority
    } else {
        format!("{authority}:443")
    })
}

/// Plain HTTP proxy exchange (no CONNECT): read one request, forward it to
/// the origin with `Connection: close`, read the response, report the
/// transaction, and write the response back to the client.
fn serve_plain_http(
    settings: &MitmSettings,
    client: &mut TcpStream,
    client_addr: SocketAddr,
    head: &str,
    tail: Vec<u8>,
) -> TlsResult<()> {
    let started = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros() as i64)
        .unwrap_or(0);
    let (method, target, version, header_lines) = parse_request_head(head)?;
    let (host, port, path) = resolve_plain_target(&target, &header_lines)?;
    let authority = format!("{host}:{port}");
    // Report the connection before forwarding so the owner can attribute
    // the client process while the socket is still open.
    let _ = settings.events.send(MitmEvent::Connection {
        client: client_addr,
        target: authority.clone(),
        sni: None,
        decision: SniDecision::Passthrough,
        decrypted: false,
        // 明文 HTTP 代理请求：没有 TLS，不计入 undecrypted 警告。
        tls: false,
    });

    // Rewrite to origin-form and force Connection: close so one connection
    // carries exactly one transaction.
    let mut forwarded = format!("{method} {path} {version}\r\n");
    let mut saw_connection = false;
    for line in &header_lines {
        if line.is_empty() {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("proxy-connection:") {
            continue;
        }
        if lower.starts_with("connection:") {
            saw_connection = true;
            forwarded.push_str("Connection: close\r\n");
            continue;
        }
        forwarded.push_str(line);
        forwarded.push_str("\r\n");
    }
    if !saw_connection {
        forwarded.push_str("Connection: close\r\n");
    }
    forwarded.push_str("\r\n");
    let mut request_bytes = forwarded.into_bytes();

    // Request body (Content-Length framed).
    let content_length = header_value(&header_lines, "content-length")
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = tail;
    if body.len() > content_length {
        body.truncate(content_length);
    }
    while body.len() < content_length {
        let mut chunk = vec![0u8; (content_length - body.len()).min(16 * 1024)];
        let n = client.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    request_bytes.extend_from_slice(&body);

    let mut upstream = connect_authority(&authority)?;
    let upstream_peer = upstream.peer_addr().ok();
    upstream.set_read_timeout(Some(Duration::from_secs(30)))?;
    upstream.set_write_timeout(Some(Duration::from_secs(15)))?;
    upstream.write_all(&request_bytes)?;
    upstream.flush()?;
    let response_bytes = read_http_response(&mut upstream)?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros() as i64)
        .unwrap_or(started);

    let mut req_parser = flowlens_parse::HttpParser::new_request(flowlens_parse::Side::A);
    let parsed_req = req_parser
        .feed(&request_bytes)
        .unwrap_or_default()
        .into_iter()
        .find_map(|msg| match msg {
            flowlens_parse::HttpMessage::Request(r) => Some(r),
            _ => None,
        });
    let mut resp_parser = flowlens_parse::HttpParser::new_response(flowlens_parse::Side::B);
    let parsed_resp = resp_parser
        .feed(&response_bytes)
        .unwrap_or_default()
        .into_iter()
        .find_map(|msg| match msg {
            flowlens_parse::HttpMessage::Response(r) => Some(r),
            _ => None,
        });
    let (req_decoded, request_unzip_size) = bridge::decode_body(
        parsed_req
            .as_ref()
            .map(|r| r.body.as_slice())
            .unwrap_or_default(),
        parsed_req
            .as_ref()
            .and_then(|r| r.headers.get("content-encoding"))
            .map(String::as_str),
    );
    let (resp_decoded, response_unzip_size) = bridge::decode_body(
        parsed_resp
            .as_ref()
            .map(|r| r.body.as_slice())
            .unwrap_or_default(),
        parsed_resp
            .as_ref()
            .and_then(|r| r.headers.get("content-encoding"))
            .map(String::as_str),
    );
    let tx = HttpTransaction {
        sni: None,
        method: parsed_req
            .as_ref()
            .map(|r| r.method.clone())
            .unwrap_or(method),
        path: parsed_req.as_ref().map(|r| r.path.clone()).unwrap_or(path),
        host: parsed_req
            .as_ref()
            .and_then(|r| r.headers.get("host").cloned())
            .or(Some(host)),
        status: parsed_resp.as_ref().map(|r| r.status),
        request_headers: parsed_req
            .as_ref()
            .map(|r| bridge::header_pairs(&r.headers))
            .unwrap_or_default(),
        response_headers: parsed_resp
            .as_ref()
            .map(|r| bridge::header_pairs(&r.headers))
            .unwrap_or_default(),
        request_body: flowlens_parse::body_preview(&req_decoded),
        response_body: flowlens_parse::body_preview(&resp_decoded),
        client: Some(client_addr),
        server: upstream_peer,
        timestamp_micros: started,
        duration_micros: Some(now.saturating_sub(started)),
        request_bytes: request_bytes.len() as u64,
        response_bytes: response_bytes.len() as u64,
        request_unzip_size,
        response_unzip_size,
        extras: bridge::plain_extras(parsed_req.as_ref(), parsed_resp.as_ref(), started, now),
    };
    let _ = settings.events.send(MitmEvent::Http(tx));
    client.write_all(&response_bytes)?;
    client.flush()?;
    Ok(())
}

fn parse_request_head(head: &str) -> TlsResult<(String, String, String, Vec<String>)> {
    let mut lines = head.split("\r\n");
    let first = lines
        .next()
        .ok_or_else(|| TlsError::Proxy("empty HTTP request".into()))?;
    let mut parts = first.split_whitespace();
    let method = parts
        .next()
        .ok_or_else(|| TlsError::Proxy(format!("bad request line: {first:?}")))?
        .to_string();
    let target = parts
        .next()
        .ok_or_else(|| TlsError::Proxy(format!("bad request line: {first:?}")))?
        .to_string();
    let version = parts.next().unwrap_or("HTTP/1.1").to_string();
    let headers: Vec<String> = lines
        .filter(|line| !line.is_empty())
        .map(str::to_string)
        .collect();
    Ok((method, target, version, headers))
}

fn header_value(headers: &[String], name: &str) -> Option<String> {
    let prefix = format!("{}:", name.to_ascii_lowercase());
    headers.iter().find_map(|line| {
        let lower = line.to_ascii_lowercase();
        lower
            .strip_prefix(&prefix)
            .map(|_| line[prefix.len()..].trim().to_string())
    })
}

fn resolve_plain_target(target: &str, headers: &[String]) -> TlsResult<(String, u16, String)> {
    let (authority, path) = if let Some(rest) = target.strip_prefix("http://") {
        match rest.find('/') {
            Some(idx) => (rest[..idx].to_string(), rest[idx..].to_string()),
            None => (rest.to_string(), "/".to_string()),
        }
    } else if target.starts_with('/') {
        let host = header_value(headers, "host")
            .ok_or_else(|| TlsError::Proxy("plain HTTP request has no Host header".into()))?;
        (host, target.to_string())
    } else {
        return Err(TlsError::Proxy(format!(
            "unsupported proxy request target: {target:?}"
        )));
    };
    let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
        // IPv6 literal: [::1]:8080
        match rest.find(']') {
            Some(end) => {
                let host = rest[..end].to_string();
                let port = rest[end + 1..]
                    .strip_prefix(':')
                    .and_then(|p| p.parse::<u16>().ok())
                    .unwrap_or(80);
                (host, port)
            }
            None => (authority, 80),
        }
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => (host.to_string(), port.parse::<u16>().unwrap_or(80)),
            None => (authority, 80),
        }
    };
    Ok((host, port, path))
}

/// Read one HTTP/1.x response (Content-Length, chunked or EOF-framed).
fn read_http_response(stream: &mut TcpStream) -> TlsResult<Vec<u8>> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream.read(&mut chunk)?;
        if n == 0 {
            return Ok(buf);
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head_text = String::from_utf8_lossy(&buf[..header_end]).to_ascii_lowercase();
    let content_length = head_text.split("\r\n").find_map(|line| {
        line.strip_prefix("content-length:")
            .and_then(|v| v.trim().parse::<usize>().ok())
    });
    let chunked = head_text
        .split("\r\n")
        .any(|line| line.starts_with("transfer-encoding:") && line.contains("chunked"));
    if let Some(len) = content_length {
        while buf.len() < header_end + len {
            let n = stream.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
        buf.truncate((header_end + len).min(buf.len()));
    } else if chunked {
        while !chunked_complete(&buf[header_end..]) {
            let n = stream.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
    } else {
        loop {
            let n = stream.read(&mut chunk)?;
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&chunk[..n]);
        }
    }
    Ok(buf)
}

fn chunked_complete(body: &[u8]) -> bool {
    let mut pos = 0usize;
    loop {
        let Some(rel) = body[pos..].windows(2).position(|w| w == b"\r\n") else {
            return false;
        };
        let line_end = pos + rel;
        let size_text = String::from_utf8_lossy(&body[pos..line_end]);
        let size_text = size_text.split(';').next().unwrap_or("").trim();
        let Ok(size) = usize::from_str_radix(size_text, 16) else {
            return false;
        };
        pos = line_end + 2;
        if size == 0 {
            // Terminal chunk followed by an empty trailer line.
            return body.len() >= pos + 2 && &body[pos..pos + 2] == b"\r\n";
        }
        if body.len() < pos + size + 2 {
            return false;
        }
        pos += size + 2;
    }
}

fn connect_authority(authority: &str) -> TlsResult<TcpStream> {
    let mut addrs: Vec<std::net::SocketAddr> = authority
        .to_socket_addrs()
        .map_err(|e| TlsError::Proxy(format!("resolve {authority}: {e}")))?
        .collect();
    // Prefer IPv4: some environments black-hole IPv6 loopback connects
    // (observed: ~2s before failure here), while v4 answers instantly.
    addrs.sort_by_key(|a| if a.is_ipv4() { 0 } else { 1 });
    let mut last_err = None;
    for addr in addrs {
        // Bounded per attempt so one dead family cannot stall the proxy.
        // Source port binds into the excluded segment (18100-18199) so the
        // redirect engine never sends this dial back into our own listener.
        match crate::upstream::connect_upstream(addr, Duration::from_secs(10)) {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }
    Err(TlsError::Proxy(match last_err {
        Some(e) => format!("connect {authority}: {e}"),
        None => format!("connect {authority}: no address"),
    }))
}
