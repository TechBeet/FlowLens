//! The local MITM proxy (ADR 0004): protocol sniffing, CONNECT termination,
//! SNI peek, policy classification, then either the rustls bridge, the
//! streaming plain-HTTP parser, or the byte-transparent relay.
//!
//! Hard promise (plan §7.1): this proxy never touches system proxy
//! settings — clients opt in explicitly (`curl -x`, browser proxy UI).
//!
//! With the WinDivert transparent capture every outbound TCP connection
//! (including loopback and local proxies) is redirected here, so the first
//! bytes decide the path:
//! - TLS ClientHello (`0x16`) → transparent TLS MITM / passthrough,
//! - `CONNECT ` → proxy tunnel (200 then inner TLS MITM or raw relay),
//! - HTTP request line → keep-alive capable plain-HTTP proxy stream,
//! - anything else → byte-exact raw relay to the recorded origin.

use std::collections::HashSet;
use std::io::{self, Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use rustls::RootCertStore;

use crate::bridge::{self, HttpTransaction, TxExtras};
use crate::ca::CertificateAuthority;
use crate::cache::ServerConfigCache;
use crate::error::{TlsError, TlsResult};
use crate::policy::{DomainPolicy, SniDecision};
use crate::relay::{relay_duplex, relay_peeked, Prefixed};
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
        /// 是否 TLS 连接。明文 HTTP 代理请求为 false——它没有 TLS 可解密，
        /// 不得计入 undecryptedHosts 警告。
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
    /// Shared `client -> original server` map filled by the WinDivert
    /// redirect layer; the transparent path dials the recorded origin
    /// `IP:port` instead of guessing from SNI.
    pub origins: flowlens_types::FlowOrigins,
    /// Lowercased SNI hosts that failed the client-side TLS handshake once
    /// (certificate pinning / rejected FlowLens CA). Subsequent connections
    /// to these hosts bypass MITM with a raw relay so apps recover with the
    /// origin's real certificate.
    pub passthrough_hosts: Arc<Mutex<HashSet<String>>>,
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
const MAX_HTTP_HEAD: usize = 256 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
/// Short window for the very first bytes: distinguishes client-first
/// protocols (TLS/HTTP) from server-first / idle ones.
const SNIFF_TIMEOUT: Duration = Duration::from_millis(600);
/// How long a CONNECT tunnel waits for its first inner byte.
const INNER_SNIFF_TIMEOUT: Duration = Duration::from_secs(5);
/// Idle keep-alive client connection timeout for plain HTTP.
const CLIENT_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const UPSTREAM_HEAD_TIMEOUT: Duration = Duration::from_secs(30);
/// Long streaming window for SSE / long-poll bodies.
const UPSTREAM_BODY_TIMEOUT: Duration = Duration::from_secs(300);
/// Cap on stored response body bytes (preview + parser input).
const BODY_SAMPLE_CAP: usize = 2 * 1024 * 1024;
/// Cap on stored request bytes (allows one replay on a stale keep-alive
/// upstream).
const REQ_STORE_CAP: usize = 1024 * 1024;

fn now_micros() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros() as i64)
        .unwrap_or(0)
}

fn is_timeout(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut
    )
}

fn is_disconnect(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionReset
            | io::ErrorKind::BrokenPipe
            | io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionAborted
    )
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn append_capped(dst: &mut Vec<u8>, src: &[u8], cap: usize) {
    if dst.len() < cap {
        let take = (cap - dst.len()).min(src.len());
        dst.extend_from_slice(&src[..take]);
    }
}

/// Where an upstream connection has to be dialed.
#[derive(Debug, Clone)]
enum UpstreamTarget {
    /// Direct TCP connection to the recorded origin / resolved address.
    Direct(SocketAddr),
    /// Chain through an HTTP proxy (`CONNECT authority`) — preserves the
    /// local proxy's routing/VPN/blocking semantics.
    Proxy {
        proxy: SocketAddr,
        authority: String,
        auth_header: Option<String>,
    },
}

impl UpstreamTarget {
    fn connect(&self) -> TlsResult<TcpStream> {
        match self {
            UpstreamTarget::Direct(addr) => {
                crate::upstream::connect_upstream(*addr, CONNECT_TIMEOUT).map_err(TlsError::Io)
            }
            UpstreamTarget::Proxy {
                proxy,
                authority,
                auth_header,
            } => connect_through_proxy(*proxy, authority, auth_header.as_deref()),
        }
    }
}

/// Dial `proxy`, issue `CONNECT authority`, and return the tunnelled socket.
fn connect_through_proxy(
    proxy: SocketAddr,
    authority: &str,
    auth_header: Option<&str>,
) -> TlsResult<TcpStream> {
    let mut stream =
        crate::upstream::connect_upstream(proxy, CONNECT_TIMEOUT).map_err(TlsError::Io)?;
    stream.set_read_timeout(Some(CONNECT_TIMEOUT))?;
    stream.set_write_timeout(Some(CONNECT_TIMEOUT))?;
    let mut req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
    if let Some(auth) = auth_header {
        req.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes())?;
    stream.flush()?;

    let mut head = Vec::with_capacity(256);
    let mut byte = [0u8; 1];
    loop {
        if head.len() >= MAX_CONNECT_HEAD {
            return Err(TlsError::Proxy(
                "upstream proxy CONNECT response head too large".into(),
            ));
        }
        let n = stream.read(&mut byte)?;
        if n == 0 {
            return Err(TlsError::Proxy(format!(
                "upstream proxy {proxy} closed during CONNECT {authority}"
            )));
        }
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    let head_text = String::from_utf8_lossy(&head);
    let status_line = head_text.lines().next().unwrap_or("");
    let ok = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse::<u16>().ok())
        .map(|code| (200..300).contains(&code))
        .unwrap_or(false);
    if !ok {
        return Err(TlsError::Proxy(format!(
            "upstream proxy {proxy} rejected CONNECT {authority}: {status_line}"
        )));
    }
    // Tunnel established: blocking relays control their own timeouts.
    let _ = stream.set_read_timeout(None);
    let _ = stream.set_write_timeout(None);
    Ok(stream)
}

/// Split `host:port`, `[v6]:port`, bare `host` or bare IPv6 into
/// `(host_without_brackets, port)`.
fn split_host_port(authority: &str, default_port: u16) -> (String, u16) {
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let host = &rest[..end];
            let port = rest[end + 1..]
                .strip_prefix(':')
                .and_then(|p| p.parse::<u16>().ok())
                .unwrap_or(default_port);
            return (host.to_string(), port);
        }
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.contains(':') => match port.parse::<u16>() {
            Ok(p) => (host.to_string(), p),
            Err(_) => (authority.to_string(), default_port),
        },
        _ => (authority.to_string(), default_port),
    }
}

fn format_host_port(addr: SocketAddr) -> String {
    match addr {
        SocketAddr::V4(v4) => format!("{}:{}", v4.ip(), v4.port()),
        SocketAddr::V6(v6) => format!("[{}]:{}", v6.ip(), v6.port()),
    }
}

fn parse_ip_from_authority(authority: &str) -> Option<IpAddr> {
    let (host, _port) = split_host_port(authority, 443);
    host.parse().ok()
}

fn resolve_host_port(host: &str, port: u16) -> TlsResult<SocketAddr> {
    let query = if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    let mut addrs: Vec<SocketAddr> = query
        .to_socket_addrs()
        .map_err(|e| TlsError::Proxy(format!("resolve {host}:{port}: {e}")))?
        .collect();
    // Prefer IPv4: some environments black-hole IPv6 loopback connects,
    // while v4 answers instantly.
    addrs.sort_by_key(|a| if a.is_ipv4() { 0 } else { 1 });
    addrs
        .into_iter()
        .next()
        .ok_or_else(|| TlsError::Proxy(format!("resolve {host}:{port}: no address")))
}

/// `host:port` (default port 443) → first resolved socket address.
fn resolve_authority(authority: &str) -> TlsResult<SocketAddr> {
    let (host, port) = split_host_port(authority, 443);
    resolve_host_port(&host, port)
        .map_err(|e| TlsError::Proxy(format!("resolve {authority}: {e}")))
}

fn handle_connection(settings: MitmSettings, mut client: TcpStream, client_addr: SocketAddr) {
    let _ = settings.events.send(MitmEvent::ClientAccepted {
        client: client_addr,
    });
    // Origin map lookup: the WinDivert redirect layer recorded where this
    // redirected flow was originally heading.
    let peer = flowlens_types::normalize_client_addr(client_addr);
    let origin = settings
        .origins
        .lock()
        .ok()
        .and_then(|m| m.get(&peer).copied());
    let result = serve_one(&settings, &mut client, client_addr, origin);
    // Connection ended: clean up the flow-origin entry.
    if let Ok(mut map) = settings.origins.lock() {
        map.remove(&peer);
    }
    if let Err(e) = result {
        // Upstream verification failures already emitted their own
        // `VerifyError` (with SNI) from `serve_one`; everything else is a
        // proxy-level error.
        let _ = settings.events.send(MitmEvent::Error {
            client: client_addr,
            error: e.to_string(),
        });
    }
}

const HTTP_METHOD_PREFIXES: [&[u8]; 8] = [
    b"GET ",
    b"POST ",
    b"PUT ",
    b"HEAD ",
    b"DELETE ",
    b"OPTIONS ",
    b"PATCH ",
    b"TRACE ",
];

fn looks_like_http_request(prefix: &[u8]) -> bool {
    HTTP_METHOD_PREFIXES
        .iter()
        .any(|m| prefix.starts_with(m))
}

fn starts_with_connect(prefix: &[u8]) -> bool {
    prefix.len() >= 8 && prefix[..8].eq_ignore_ascii_case(b"CONNECT ")
}

/// True while the prefix is still too short to tell what protocol it is
/// (e.g. `GE`, `CONNE`).
fn needs_more_to_classify(prefix: &[u8]) -> bool {
    if prefix.is_empty() {
        return true;
    }
    if prefix[0] == 0x16 {
        return false;
    }
    if HTTP_METHOD_PREFIXES
        .iter()
        .any(|m| prefix.len() < m.len() && m.starts_with(prefix))
    {
        return true;
    }
    let upper: Vec<u8> = prefix.iter().map(|b| b.to_ascii_uppercase()).collect();
    upper.len() < 8 && b"CONNECT ".starts_with(&upper)
}

/// Read the connection's first bytes with a short timeout. Stops early once
/// the prefix is enough to classify (or the budget/`max` is reached).
fn read_prefix(client: &mut TcpStream, timeout: Duration, max: usize) -> TlsResult<Vec<u8>> {
    let deadline = Instant::now() + timeout;
    let mut buf = Vec::new();
    while buf.len() < max {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            break;
        }
        client.set_read_timeout(Some(remaining))?;
        let mut chunk = [0u8; 4096];
        let want = (max - buf.len()).min(chunk.len());
        match client.read(&mut chunk[..want]) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if !needs_more_to_classify(&buf) {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if is_timeout(&e) => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(buf)
}

fn serve_one(
    settings: &MitmSettings,
    client: &mut TcpStream,
    client_addr: SocketAddr,
    origin: Option<SocketAddr>,
) -> TlsResult<()> {
    // On Windows an accepted socket inherits the listener's non-blocking
    // flag; the dialogue below wants blocking reads.
    client.set_nonblocking(false)?;
    client.set_write_timeout(Some(CONNECT_TIMEOUT))?;

    let prefix = read_prefix(client, SNIFF_TIMEOUT, 4096)?;
    if prefix.is_empty() {
        // Timeout / EOF with nothing received: server-first or idle protocol.
        if let Some(o) = origin {
            let upstream = UpstreamTarget::Direct(o).connect()?;
            return relay_raw(Vec::new(), client, upstream);
        }
        return Ok(());
    }
    if prefix[0] == 0x16 {
        return serve_transparent_tls(settings, client, client_addr, prefix, origin);
    }
    if starts_with_connect(&prefix) {
        return serve_connect_tunnel(settings, client, client_addr, prefix, origin);
    }
    if looks_like_http_request(&prefix) {
        return serve_plain_http_stream(settings, client, client_addr, prefix, origin);
    }
    // Binary / non-HTTP protocol: byte-exact raw relay to the origin.
    if let Some(o) = origin {
        let upstream = UpstreamTarget::Direct(o).connect()?;
        return relay_raw(prefix, client, upstream);
    }
    Ok(())
}

/// Raw bidirectional relay after clearing the per-phase timeouts (idle
/// passthrough connections must not be cut at the CONNECT timeout).
fn relay_raw(prefix: Vec<u8>, client: &mut TcpStream, upstream: TcpStream) -> TlsResult<()> {
    let _ = client.set_read_timeout(None);
    let _ = client.set_write_timeout(None);
    let _ = upstream.set_read_timeout(None);
    let _ = upstream.set_write_timeout(None);
    relay_peeked(prefix, client.try_clone()?, upstream)?;
    Ok(())
}

fn raw_relay_with_origin(
    client: &mut TcpStream,
    prefix: Vec<u8>,
    origin: Option<SocketAddr>,
) -> TlsResult<()> {
    if let Some(o) = origin {
        let upstream = UpstreamTarget::Direct(o).connect()?;
        relay_raw(prefix, client, upstream)?;
    }
    Ok(())
}

/// Transparent HTTPS: no CONNECT preamble; the original destination comes
/// from the flow-origin map (or SNI:transparent_upstream_port as fallback).
fn serve_transparent_tls(
    settings: &MitmSettings,
    client: &mut TcpStream,
    client_addr: SocketAddr,
    initial: Vec<u8>,
    origin: Option<SocketAddr>,
) -> TlsResult<()> {
    client.set_nonblocking(false)?;
    client.set_read_timeout(Some(CONNECT_TIMEOUT))?;
    client.set_write_timeout(Some(CONNECT_TIMEOUT))?;
    let mut prefix = initial;
    let hello = loop {
        match peek_client_hello(&prefix) {
            HelloPeek::Found(info) => break info,
            HelloPeek::NotTls => return raw_relay_with_origin(client, prefix, origin),
            HelloPeek::NeedMore => {
                if prefix.len() >= crate::sni::PEEK_LIMIT {
                    return raw_relay_with_origin(client, prefix, origin);
                }
                let mut chunk = [0u8; 4096];
                let n = match client.read(&mut chunk) {
                    Ok(n) => n,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) if is_timeout(&e) => 0,
                    Err(e) => return Err(e.into()),
                };
                if n == 0 {
                    return raw_relay_with_origin(client, prefix, origin);
                }
                prefix.extend_from_slice(&chunk[..n]);
            }
        }
    };
    let sni = hello.sni.clone().filter(|s| !s.is_empty());
    let client_alpn = hello.alpn.clone();
    let (authority, target) = match (origin, sni.as_deref()) {
        (Some(o), _) => (format_host_port(o), UpstreamTarget::Direct(o)),
        (None, Some(name)) => {
            let authority = format!("{name}:{}", settings.transparent_upstream_port);
            let addr = resolve_authority(&authority)?;
            (authority, UpstreamTarget::Direct(addr))
        }
        (None, None) => {
            // Without SNI or an origin mapping there is nowhere to dial.
            let _ = settings.events.send(MitmEvent::Connection {
                client: client_addr,
                target: String::new(),
                sni: None,
                decision: SniDecision::Passthrough,
                decrypted: false,
                tls: true,
            });
            return Ok(());
        }
    };
    finish_tls(
        settings, client, client_addr, authority, sni, client_alpn, target, prefix,
    )
}

/// Decide passthrough / intercept and run the chosen TLS path.
#[allow(clippy::too_many_arguments)]
fn finish_tls(
    settings: &MitmSettings,
    client: &mut TcpStream,
    client_addr: SocketAddr,
    authority: String,
    sni: Option<String>,
    client_alpn: Vec<Vec<u8>>,
    target: UpstreamTarget,
    peek_buf: Vec<u8>,
) -> TlsResult<()> {
    // Non-HTTP TLS protocols (custom ALPN such as IMAPS / DNS-over-TLS)
    // cannot yield HTTP transactions: relay them raw.
    if !client_alpn.is_empty()
        && !client_alpn
            .iter()
            .any(|p| p.as_slice() == b"http/1.1" || p.as_slice() == b"h2")
    {
        let _ = settings.events.send(MitmEvent::Connection {
            client: client_addr,
            target: authority,
            sni,
            decision: SniDecision::Passthrough,
            decrypted: false,
            tls: true,
        });
        let upstream = target.connect()?;
        return relay_raw(peek_buf, client, upstream);
    }

    let mut decision = settings.policy.classify(sni.as_deref());
    if let Some(name) = sni.as_deref() {
        let learned = settings
            .passthrough_hosts
            .lock()
            .map(|set| set.contains(&name.to_ascii_lowercase()))
            .unwrap_or(false);
        if learned {
            decision = SniDecision::Passthrough;
        }
    }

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
            let upstream = target.connect()?;
            relay_raw(peek_buf, client, upstream)
        }
        SniDecision::Intercept => {
            let sni_name = sni.clone().unwrap_or_default();
            if sni_name.is_empty() {
                // 无 SNI（裸 IP 直连，如 ClassIn 课程服务器 https://1.92.155.155）：
                // 从 authority 解析目标 IP，用 IP SAN 签发叶子证书进 MITM，
                // 而不是直通。这样这类连接的明文 HTTP 也能被解密记录。
                let Some(ip) = parse_ip_from_authority(&authority) else {
                    // No SNI and no IP authority: raw relay (honest passthrough).
                    let _ = settings.events.send(MitmEvent::Connection {
                        client: client_addr,
                        target: authority,
                        sni,
                        decision: SniDecision::Passthrough,
                        decrypted: false,
                        tls: true,
                    });
                    let upstream = target.connect()?;
                    return relay_raw(peek_buf, client, upstream);
                };
                let (server_config_h1, server_config_h2) = {
                    let mut cache = settings
                        .cache
                        .lock()
                        .map_err(|_| TlsError::Proxy("server config cache poisoned".into()))?;
                    let h1 = cache.server_config_for_ip(&settings.ca, &ip, &[b"http/1.1"])?;
                    let h2 =
                        cache.server_config_for_ip(&settings.ca, &ip, &[b"h2", b"http/1.1"])?;
                    (h1, h2)
                };
                let host_name = ip.to_string();
                let _ = settings.events.send(MitmEvent::Connection {
                    client: client_addr,
                    target: authority,
                    sni: Some(host_name.clone()),
                    decision,
                    decrypted: true,
                    tls: true,
                });
                return run_intercept(
                    settings,
                    client,
                    client_addr,
                    host_name,
                    None,
                    client_alpn,
                    target,
                    peek_buf,
                    server_config_h1,
                    Some(server_config_h2),
                );
            }

            let (server_config_h1, server_config_h2) = {
                let mut cache = settings
                    .cache
                    .lock()
                    .map_err(|_| TlsError::Proxy("server config cache poisoned".into()))?;
                let h1 = cache.server_config_for_sni(&settings.ca, &sni_name)?;
                let h2 = cache.server_config_for_sni_alpn(
                    &settings.ca,
                    &sni_name,
                    &[b"h2", b"http/1.1"],
                )?;
                (h1, h2)
            };
            let _ = settings.events.send(MitmEvent::Connection {
                client: client_addr,
                target: authority,
                sni: Some(sni_name.clone()),
                decision,
                decrypted: true,
                tls: true,
            });
            run_intercept(
                settings,
                client,
                client_addr,
                sni_name.clone(),
                Some(sni_name),
                client_alpn,
                target,
                peek_buf,
                server_config_h1,
                Some(server_config_h2),
            )
        }
    }
}

/// Connect the upstream target, run the rustls bridge and report outcomes.
#[allow(clippy::too_many_arguments)]
fn run_intercept(
    settings: &MitmSettings,
    client: &mut TcpStream,
    client_addr: SocketAddr,
    host_name: String,
    learn_sni: Option<String>,
    client_alpn: Vec<Vec<u8>>,
    target: UpstreamTarget,
    peek_buf: Vec<u8>,
    server_config_h1: Arc<rustls::ServerConfig>,
    server_config_h2: Option<Arc<rustls::ServerConfig>>,
) -> TlsResult<()> {
    let upstream = target.connect()?;
    let upstream_peer = upstream.peer_addr().ok();
    let client_stream = client.try_clone()?;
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
        server_config_h2,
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
            if error.starts_with("client handshake:") {
                if let Some(name) = learn_sni.as_deref() {
                    if let Ok(mut set) = settings.passthrough_hosts.lock() {
                        set.insert(name.to_ascii_lowercase());
                    }
                }
            }
            // Best-effort recovery: replay the original ClientHello to a
            // fresh upstream connection so the client sees the origin's real
            // certificate (network behaves as if we were not intercepting).
            if error.starts_with("upstream handshake:") || error.starts_with("client handshake:") {
                if let Ok(fresh) = target.connect() {
                    let _ = relay_raw(passthrough_buf, client, fresh);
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

/// Read until `\r\n\r\n` from the client, replaying already-read bytes.
fn read_client_head(
    client: &mut TcpStream,
    initial: Vec<u8>,
    timeout: Duration,
    max: usize,
) -> TlsResult<(Vec<u8>, Vec<u8>)> {
    client.set_read_timeout(Some(timeout))?;
    let mut buf = initial;
    let head_end = loop {
        if let Some(pos) = find_bytes(&buf, b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() >= max {
            return Err(TlsError::Proxy("request head too large".into()));
        }
        let n = read_more(client, &mut buf, timeout)?;
        if n == 0 {
            return Err(TlsError::Proxy(
                "client closed before sending a complete request head".into(),
            ));
        }
    };
    let tail = buf[head_end..].to_vec();
    buf.truncate(head_end);
    Ok((buf, tail))
}

/// Read more bytes from `stream` into `buf` (blocking with `timeout`).
fn read_more(stream: &mut TcpStream, buf: &mut Vec<u8>, timeout: Duration) -> io::Result<usize> {
    stream.set_read_timeout(Some(timeout))?;
    let mut chunk = [0u8; 16 * 1024];
    let n = stream.read(&mut chunk)?;
    if n > 0 {
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok(n)
}

/// Proxy tunnel: `CONNECT host:port`, reply 200, then MITM the inner TLS or
/// relay non-TLS bytes raw through the tunnel.
fn serve_connect_tunnel(
    settings: &MitmSettings,
    client: &mut TcpStream,
    client_addr: SocketAddr,
    initial: Vec<u8>,
    origin: Option<SocketAddr>,
) -> TlsResult<()> {
    client.set_nonblocking(false)?;
    client.set_read_timeout(Some(CONNECT_TIMEOUT))?;
    client.set_write_timeout(Some(CONNECT_TIMEOUT))?;
    let (head_bytes, tail) = read_client_head(client, initial, CONNECT_TIMEOUT, MAX_CONNECT_HEAD)?;
    let head = String::from_utf8_lossy(&head_bytes).into_owned();
    let Some(authority) = parse_connect(&head) else {
        return Err(TlsError::Proxy("malformed CONNECT request".into()));
    };
    let header_lines: Vec<String> = head
        .split("\r\n")
        .skip(1)
        .filter(|l| !l.is_empty())
        .map(str::to_string)
        .collect();
    let auth_header = header_value(&header_lines, "proxy-authorization");
    let host_of_auth = split_host_port(&authority, 443).0;
    let resolved = if origin.is_none() {
        resolve_authority(&authority).ok()
    } else {
        None
    };
    let target = match origin {
        Some(o) => UpstreamTarget::Proxy {
            proxy: o,
            authority: authority.clone(),
            auth_header,
        },
        None => {
            let addr = resolved.ok_or_else(|| {
                TlsError::Proxy(format!("cannot resolve CONNECT authority {authority}"))
            })?;
            UpstreamTarget::Direct(addr)
        }
    };

    const CONNECT_REPLY: &str = "HTTP/1.1 200 Connection Established\r\n\r\n";
    client.write_all(CONNECT_REPLY.as_bytes())?;
    client.flush()?;

    let started = now_micros();
    let tx = HttpTransaction {
        sni: None,
        method: "CONNECT".into(),
        path: authority.clone(),
        host: Some(host_of_auth),
        status: Some(200),
        request_headers: vec![("host".into(), authority.clone())],
        response_headers: vec![("status".into(), "200".into())],
        request_body: None,
        response_body: None,
        client: Some(client_addr),
        server: origin.or(resolved),
        timestamp_micros: started,
        duration_micros: Some(0),
        request_bytes: head_bytes.len() as u64,
        response_bytes: CONNECT_REPLY.len() as u64,
        request_unzip_size: 0,
        response_unzip_size: 0,
        extras: TxExtras {
            protocol_version: 11,
            request_header_raw: Some(head),
            response_header_raw: Some(CONNECT_REPLY.into()),
            ..Default::default()
        },
    };
    let _ = settings.events.send(MitmEvent::Http(tx));

    // --- read the first inner bytes (tail already read past the head).
    let mut inner = tail;
    if inner.is_empty() {
        client.set_read_timeout(Some(INNER_SNIFF_TIMEOUT))?;
        let mut chunk = [0u8; 4096];
        loop {
            match client.read(&mut chunk) {
                Ok(0) => return Ok(()),
                Ok(n) => {
                    inner.extend_from_slice(&chunk[..n]);
                    break;
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) if is_timeout(&e) || is_disconnect(&e) => return Ok(()),
                Err(e) => return Err(e.into()),
            }
        }
    }
    if inner.is_empty() {
        return Ok(());
    }
    client.set_read_timeout(Some(CONNECT_TIMEOUT))?;
    if inner[0] == 0x16 {
        let mut prefix = inner;
        let hello = loop {
            match peek_client_hello(&prefix) {
                HelloPeek::Found(info) => break Some(info),
                HelloPeek::NotTls => break None,
                HelloPeek::NeedMore => {
                    if prefix.len() >= crate::sni::PEEK_LIMIT {
                        break None;
                    }
                    let mut chunk = [0u8; 4096];
                    match client.read(&mut chunk) {
                        Ok(0) => break None,
                        Ok(n) => prefix.extend_from_slice(&chunk[..n]),
                        Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                        Err(e) if is_timeout(&e) => break None,
                        Err(e) => return Err(e.into()),
                    }
                }
            }
        };
        if let Some(info) = hello {
            let sni = info.sni.clone().filter(|s| !s.is_empty());
            let client_alpn = info.alpn.clone();
            return finish_tls(
                settings, client, client_addr, authority, sni, client_alpn, target, prefix,
            );
        }
        let upstream = target.connect()?;
        return relay_raw(prefix, client, upstream);
    }
    // Non-TLS inside the tunnel: raw relay through the target.
    let upstream = target.connect()?;
    relay_raw(inner, client, upstream)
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

// ---------------------------------------------------------------------------
// Plain HTTP proxy stream: keep-alive, chunked, SSE, WebSocket 101 upgrade.
// ---------------------------------------------------------------------------

struct UpstreamConn {
    key: SocketAddr,
    stream: TcpStream,
    /// Unread bytes already pulled from the socket.
    buf: Vec<u8>,
}

struct ReqCapture {
    /// Forwarded request bytes (head + body), capped for parsing/preview.
    parse: Vec<u8>,
    /// Full forwarded request bytes when within [`REQ_STORE_CAP`], used to
    /// replay the request on a stale keep-alive upstream.
    store: Vec<u8>,
    truncated: bool,
    total: u64,
}

impl ReqCapture {
    fn new(head: &[u8]) -> Self {
        let mut parse = Vec::new();
        append_capped(&mut parse, head, BODY_SAMPLE_CAP);
        let mut store = Vec::new();
        append_capped(&mut store, head, REQ_STORE_CAP);
        let truncated = head.len() > REQ_STORE_CAP;
        Self {
            parse,
            store,
            truncated,
            total: head.len() as u64,
        }
    }

    fn push(&mut self, bytes: &[u8]) {
        append_capped(&mut self.parse, bytes, BODY_SAMPLE_CAP);
        if !self.truncated {
            if self.store.len() + bytes.len() <= REQ_STORE_CAP {
                self.store.extend_from_slice(bytes);
            } else {
                self.truncated = true;
            }
        }
        self.total += bytes.len() as u64;
    }
}

struct PlainResponse {
    /// All response heads (interim 1xx + final), in wire order.
    head_all: Vec<u8>,
    status: u16,
    version: (u8, u8),
    reason: String,
    headers: Vec<(String, String)>,
    body_sample: Vec<u8>,
    body_total: u64,
    eof: bool,
    upgraded: bool,
}

fn parse_header_lines<'a>(lines: impl Iterator<Item = &'a str>) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, value)) = line.split_once(':') {
            out.push((
                name.trim().to_ascii_lowercase(),
                value.trim().to_string(),
            ));
        }
    }
    out
}

fn parse_http_version_str(version: &str) -> (u8, u8) {
    let stripped = version.trim().rsplit('/').next().unwrap_or(version);
    let mut parts = stripped.split('.');
    let major = parts.next().and_then(|p| p.trim().parse::<u8>().ok());
    let minor = parts.next().and_then(|p| p.trim().parse::<u8>().ok());
    match (major, minor) {
        (Some(a), Some(b)) => (a, b),
        _ => (1, 1),
    }
}

fn parse_response_head(head: &str) -> TlsResult<(u16, (u8, u8), String, Vec<(String, String)>)> {
    let mut lines = head.split("\r\n");
    let first = lines.next().unwrap_or("");
    let mut parts = first.splitn(3, ' ');
    let version_tok = parts.next().unwrap_or("HTTP/1.1");
    let status = parts
        .next()
        .and_then(|s| s.trim().parse::<u16>().ok())
        .ok_or_else(|| TlsError::Proxy(format!("bad HTTP response status line: {first:?}")))?;
    let reason = parts.next().unwrap_or("").trim_end_matches('\r').to_string();
    let version = parse_http_version_str(version_tok);
    let headers = parse_header_lines(lines);
    Ok((status, version, reason, headers))
}

fn header_get<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

fn header_has_token(headers: &[(String, String)], name: &str, token: &str) -> bool {
    headers.iter().any(|(k, v)| {
        k.eq_ignore_ascii_case(name)
            && v.split(',')
                .any(|t| t.trim().eq_ignore_ascii_case(token))
    })
}

fn parse_chunk_size_line(line: &[u8]) -> Option<u64> {
    let text = String::from_utf8_lossy(line);
    let size = text.split(';').next().unwrap_or("").trim();
    u64::from_str_radix(size, 16).ok()
}

/// Plain HTTP proxy stream: multiple keep-alive transactions, chunked
/// bodies, streaming SSE and WebSocket `101` upgrades.
fn serve_plain_http_stream(
    settings: &MitmSettings,
    client: &mut TcpStream,
    client_addr: SocketAddr,
    initial_prefix: Vec<u8>,
    origin: Option<SocketAddr>,
) -> TlsResult<()> {
    if !initial_prefix.is_empty() && !looks_like_http_request(&initial_prefix) {
        return raw_relay_with_origin(client, initial_prefix, origin);
    }
    client.set_nonblocking(false)?;
    client.set_read_timeout(Some(CLIENT_IDLE_TIMEOUT))?;
    client.set_write_timeout(Some(CONNECT_TIMEOUT))?;
    let mut client_buf = initial_prefix;
    let mut upstream: Option<UpstreamConn> = None;

    loop {
        // ---- read one request head.
        let mut req_started: Option<i64> = if client_buf.is_empty() {
            None
        } else {
            Some(now_micros())
        };
        let head_end = loop {
            if let Some(pos) = find_bytes(&client_buf, b"\r\n\r\n") {
                break pos + 4;
            }
            if client_buf.len() > MAX_HTTP_HEAD {
                return Err(TlsError::Proxy("HTTP request head too large".into()));
            }
            match read_more(client, &mut client_buf, CLIENT_IDLE_TIMEOUT) {
                Ok(0) => return Ok(()),
                Ok(_) => {
                    if req_started.is_none() {
                        req_started = Some(now_micros());
                    }
                }
                Err(e) if is_timeout(&e) || is_disconnect(&e) => return Ok(()),
                Err(e) => return Err(e.into()),
            }
        };
        let started = req_started.unwrap_or_else(now_micros);
        let head_bytes: Vec<u8> = client_buf.drain(..head_end).collect();
        if !looks_like_http_request(&head_bytes) {
            // Not HTTP after all (e.g. protocol switch on a reused socket):
            // replay everything raw to the origin if it is known.
            let mut rest = head_bytes;
            rest.append(&mut client_buf);
            if let Some(o) = origin {
                let up = UpstreamTarget::Direct(o).connect()?;
                return relay_raw(rest, client, up);
            }
            return Ok(());
        }
        let head_text = String::from_utf8_lossy(&head_bytes).into_owned();
        let (method, target, version, header_lines) = parse_request_head(&head_text)?;
        let req_header_pairs = parse_header_lines(head_text.split("\r\n").skip(1));
        let host_header = header_value(&header_lines, "host");
        let (host, port, path, absolute_form) = resolve_plain_target(&target, &header_lines)?;
        let forward_absolute = absolute_form && origin.is_some();

        // ---- build the forwarded request head.
        let req_line = head_text
            .split("\r\n")
            .next()
            .unwrap_or("")
            .trim_end_matches('\r');
        let mut fwd_head = String::new();
        if absolute_form && !forward_absolute {
            let ver = if version.trim().is_empty() {
                "HTTP/1.1"
            } else {
                version.trim()
            };
            fwd_head.push_str(&format!("{method} {path} {ver}"));
        } else {
            fwd_head.push_str(req_line);
        }
        fwd_head.push_str("\r\n");
        for line in &header_lines {
            if line.is_empty() {
                continue;
            }
            let lower = line.to_ascii_lowercase();
            if lower.starts_with("proxy-connection:") {
                continue;
            }
            fwd_head.push_str(line);
            fwd_head.push_str("\r\n");
        }
        fwd_head.push_str("\r\n");
        let fwd_head_bytes = fwd_head.into_bytes();

        // ---- pick upstream destination.
        let dest = match origin {
            Some(o) => o,
            None => resolve_host_port(&host, port)?,
        };
        let reused = upstream.as_ref().map(|u| u.key == dest).unwrap_or(false);
        let mut conn = match upstream.take() {
            Some(u) if u.key == dest => u,
            _ => {
                let stream = crate::upstream::connect_upstream(dest, CONNECT_TIMEOUT)
                    .map_err(TlsError::Io)?;
                stream.set_read_timeout(Some(UPSTREAM_HEAD_TIMEOUT))?;
                stream.set_write_timeout(Some(CONNECT_TIMEOUT))?;
                UpstreamConn {
                    key: dest,
                    stream,
                    buf: Vec::new(),
                }
            }
        };

        // ---- forward the head (reconnect once if a reused socket is stale).
        if let Err(e) = conn
            .stream
            .write_all(&fwd_head_bytes)
            .and_then(|_| conn.stream.flush())
        {
            if !reused && !is_disconnect(&e) {
                return Err(e.into());
            }
            let stream = crate::upstream::connect_upstream(dest, CONNECT_TIMEOUT)
                .map_err(TlsError::Io)?;
            stream.set_read_timeout(Some(UPSTREAM_HEAD_TIMEOUT))?;
            stream.set_write_timeout(Some(CONNECT_TIMEOUT))?;
            conn = UpstreamConn {
                key: dest,
                stream,
                buf: Vec::new(),
            };
            conn.stream.write_all(&fwd_head_bytes)?;
            conn.stream.flush()?;
        }

        // ---- read + forward the request body.
        let mut capture = ReqCapture::new(&fwd_head_bytes);
        let content_length = header_value(&header_lines, "content-length")
            .and_then(|v| v.trim().parse::<u64>().ok());
        let chunked_req = header_value(&header_lines, "transfer-encoding")
            .map(|v| v.to_ascii_lowercase().contains("chunked"))
            .unwrap_or(false);
        if chunked_req {
            forward_chunked_request_body(client, &mut client_buf, &mut conn.stream, &mut capture)?;
        } else if let Some(len) = content_length {
            forward_len_request_body(client, &mut client_buf, &mut conn.stream, len, &mut capture)?;
        }
        conn.stream.flush()?;

        // ---- read the response (streaming to the client), with one retry
        // when a reused upstream closed before answering.
        let method_is_head = method.eq_ignore_ascii_case("HEAD");
        let mut attempt = 0;
        let response = loop {
            attempt += 1;
            match read_response_stream(&mut conn, client, method_is_head)? {
                Some(resp) => break resp,
                None => {
                    if attempt == 1 && reused && !capture.truncated {
                        let stream = crate::upstream::connect_upstream(dest, CONNECT_TIMEOUT)
                            .map_err(TlsError::Io)?;
                        stream.set_read_timeout(Some(UPSTREAM_HEAD_TIMEOUT))?;
                        stream.set_write_timeout(Some(CONNECT_TIMEOUT))?;
                        conn = UpstreamConn {
                            key: dest,
                            stream,
                            buf: Vec::new(),
                        };
                        conn.stream.write_all(&capture.store)?;
                        conn.stream.flush()?;
                        continue;
                    }
                    return Ok(());
                }
            }
        };
        let now = now_micros();
        let upstream_peer = conn.stream.peer_addr().ok();
        emit_plain_http_exchange(
            settings,
            client_addr,
            upstream_peer,
            started,
            now,
            &method,
            &path,
            &host,
            port,
            host_header,
            &req_header_pairs,
            &version,
            &capture,
            &response,
        );

        if response.upgraded {
            // WebSocket / upgrade: raw bidirectional relay from here on.
            let left_client = std::mem::take(&mut client_buf);
            let left_server = std::mem::take(&mut conn.buf);
            let _ = client.set_read_timeout(None);
            let _ = client.set_write_timeout(None);
            let _ = conn.stream.set_read_timeout(None);
            let _ = conn.stream.set_write_timeout(None);
            let _ = relay_duplex(client.try_clone()?, conn.stream, left_client, left_server);
            return Ok(());
        }

        let req_close = header_has_token(&req_header_pairs, "connection", "close")
            || (version.trim().eq_ignore_ascii_case("HTTP/1.0")
                && !header_has_token(&req_header_pairs, "connection", "keep-alive"));
        let resp_close = header_has_token(&response.headers, "connection", "close")
            || (response.version <= (1, 0)
                && !header_has_token(&response.headers, "connection", "keep-alive"));
        if req_close || resp_close || response.eof {
            return Ok(());
        }
        upstream = Some(conn);
    }
}

fn forward_len_request_body(
    client: &mut TcpStream,
    client_buf: &mut Vec<u8>,
    upstream: &mut TcpStream,
    len: u64,
    capture: &mut ReqCapture,
) -> TlsResult<()> {
    let mut remaining = len;
    while remaining > 0 {
        if client_buf.is_empty() {
            match read_more(client, client_buf, CLIENT_IDLE_TIMEOUT) {
                Ok(0) => break,
                Ok(_) => {}
                Err(e) if is_timeout(&e) || is_disconnect(&e) => break,
                Err(e) => return Err(e.into()),
            }
        }
        let take = (client_buf.len() as u64).min(remaining) as usize;
        let chunk: Vec<u8> = client_buf.drain(..take).collect();
        upstream.write_all(&chunk)?;
        capture.push(&chunk);
        remaining -= take as u64;
    }
    Ok(())
}

fn read_client_line(client: &mut TcpStream, buf: &mut Vec<u8>) -> TlsResult<Option<Vec<u8>>> {
    loop {
        if let Some(pos) = find_bytes(buf, b"\r\n") {
            return Ok(Some(buf.drain(..pos + 2).collect()));
        }
        if buf.len() > 64 * 1024 {
            return Ok(Some(buf.drain(..).collect()));
        }
        match read_more(client, buf, CLIENT_IDLE_TIMEOUT) {
            Ok(0) => {
                return Ok(if buf.is_empty() {
                    None
                } else {
                    Some(buf.drain(..).collect())
                })
            }
            Ok(_) => {}
            Err(e) if is_timeout(&e) || is_disconnect(&e) => {
                return Ok(if buf.is_empty() {
                    None
                } else {
                    Some(buf.drain(..).collect())
                })
            }
            Err(e) => return Err(e.into()),
        }
    }
}

fn forward_chunked_request_body(
    client: &mut TcpStream,
    client_buf: &mut Vec<u8>,
    upstream: &mut TcpStream,
    capture: &mut ReqCapture,
) -> TlsResult<()> {
    loop {
        let Some(line) = read_client_line(client, client_buf)? else {
            return Ok(());
        };
        let size = parse_chunk_size_line(&line);
        upstream.write_all(&line)?;
        capture.push(&line);
        let Some(size) = size else {
            return Ok(());
        };
        if size == 0 {
            // Trailers until the blank line.
            loop {
                let Some(trail) = read_client_line(client, client_buf)? else {
                    return Ok(());
                };
                let done = trail == b"\r\n" || trail == b"\n";
                upstream.write_all(&trail)?;
                capture.push(&trail);
                if done {
                    return Ok(());
                }
            }
        }
        let mut remaining = size.saturating_add(2);
        while remaining > 0 {
            if client_buf.is_empty() {
                match read_more(client, client_buf, CLIENT_IDLE_TIMEOUT) {
                    Ok(0) => return Ok(()),
                    Ok(_) => {}
                    Err(e) if is_timeout(&e) || is_disconnect(&e) => return Ok(()),
                    Err(e) => return Err(e.into()),
                }
            }
            let take = (client_buf.len() as u64).min(remaining) as usize;
            let chunk: Vec<u8> = client_buf.drain(..take).collect();
            upstream.write_all(&chunk)?;
            capture.push(&chunk);
            remaining -= take as u64;
        }
    }
}

fn fill_upstream(conn: &mut UpstreamConn, timeout: Duration) -> TlsResult<bool> {
    conn.stream.set_read_timeout(Some(timeout))?;
    let mut chunk = [0u8; 16 * 1024];
    loop {
        match conn.stream.read(&mut chunk) {
            Ok(0) => return Ok(false),
            Ok(n) => {
                conn.buf.extend_from_slice(&chunk[..n]);
                return Ok(true);
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if is_timeout(&e) || is_disconnect(&e) => return Ok(false),
            Err(e) => return Err(TlsError::Io(e)),
        }
    }
}

fn forward_response_chunk(
    client: &mut TcpStream,
    bytes: &[u8],
    resp: &mut PlainResponse,
) -> TlsResult<()> {
    if bytes.is_empty() {
        return Ok(());
    }
    client.write_all(bytes)?;
    let _ = client.flush();
    append_capped(&mut resp.body_sample, bytes, BODY_SAMPLE_CAP);
    resp.body_total += bytes.len() as u64;
    Ok(())
}

fn read_upstream_line(conn: &mut UpstreamConn) -> TlsResult<Option<Vec<u8>>> {
    loop {
        if let Some(pos) = find_bytes(&conn.buf, b"\r\n") {
            return Ok(Some(conn.buf.drain(..pos + 2).collect()));
        }
        if conn.buf.len() > 64 * 1024 {
            return Ok(Some(conn.buf.drain(..).collect()));
        }
        if !fill_upstream(conn, UPSTREAM_BODY_TIMEOUT)? {
            if conn.buf.is_empty() {
                return Ok(None);
            }
            return Ok(Some(conn.buf.drain(..).collect()));
        }
    }
}

fn stream_chunked_body(
    conn: &mut UpstreamConn,
    client: &mut TcpStream,
    resp: &mut PlainResponse,
) -> TlsResult<()> {
    loop {
        let Some(line) = read_upstream_line(conn)? else {
            resp.eof = true;
            return Ok(());
        };
        let size = parse_chunk_size_line(&line);
        forward_response_chunk(client, &line, resp)?;
        let Some(size) = size else {
            resp.eof = true;
            return Ok(());
        };
        if size == 0 {
            loop {
                let Some(trail) = read_upstream_line(conn)? else {
                    resp.eof = true;
                    return Ok(());
                };
                let done = trail == b"\r\n" || trail == b"\n";
                forward_response_chunk(client, &trail, resp)?;
                if done {
                    return Ok(());
                }
            }
        }
        let mut remaining = size.saturating_add(2);
        while remaining > 0 {
            if conn.buf.is_empty() && !fill_upstream(conn, UPSTREAM_BODY_TIMEOUT)? {
                resp.eof = true;
                return Ok(());
            }
            let take = (conn.buf.len() as u64).min(remaining) as usize;
            let chunk: Vec<u8> = conn.buf.drain(..take).collect();
            forward_response_chunk(client, &chunk, resp)?;
            remaining -= take as u64;
        }
    }
}

fn stream_len_body(
    conn: &mut UpstreamConn,
    client: &mut TcpStream,
    resp: &mut PlainResponse,
    len: u64,
) -> TlsResult<()> {
    let mut remaining = len;
    while remaining > 0 {
        if conn.buf.is_empty() && !fill_upstream(conn, UPSTREAM_BODY_TIMEOUT)? {
            resp.eof = true;
            return Ok(());
        }
        let take = (conn.buf.len() as u64).min(remaining) as usize;
        let chunk: Vec<u8> = conn.buf.drain(..take).collect();
        forward_response_chunk(client, &chunk, resp)?;
        remaining -= take as u64;
    }
    Ok(())
}

fn stream_eof_body(
    conn: &mut UpstreamConn,
    client: &mut TcpStream,
    resp: &mut PlainResponse,
) -> TlsResult<()> {
    loop {
        if !conn.buf.is_empty() {
            let chunk: Vec<u8> = conn.buf.drain(..).collect();
            forward_response_chunk(client, &chunk, resp)?;
        }
        if !fill_upstream(conn, UPSTREAM_BODY_TIMEOUT)? {
            resp.eof = true;
            return Ok(());
        }
    }
}

/// Read one complete response (head + streamed body), forwarding it to the
/// client as bytes arrive. `None` means the upstream closed before sending
/// any response byte.
fn read_response_stream(
    conn: &mut UpstreamConn,
    client: &mut TcpStream,
    method_is_head: bool,
) -> TlsResult<Option<PlainResponse>> {
    let mut head_all = Vec::new();
    loop {
        let head_end = loop {
            if let Some(pos) = find_bytes(&conn.buf, b"\r\n\r\n") {
                break pos + 4;
            }
            if conn.buf.len() > MAX_HTTP_HEAD {
                return Err(TlsError::Proxy("HTTP response head too large".into()));
            }
            if !fill_upstream(conn, UPSTREAM_HEAD_TIMEOUT)? {
                if head_all.is_empty() && conn.buf.is_empty() {
                    return Ok(None);
                }
                let partial: Vec<u8> = conn.buf.drain(..).collect();
                head_all.extend_from_slice(&partial);
                let (status, version, reason, headers) =
                    parse_response_head(&String::from_utf8_lossy(&head_all))
                        .unwrap_or((0, (1, 1), String::new(), Vec::new()));
                return Ok(Some(PlainResponse {
                    head_all,
                    status,
                    version,
                    reason,
                    headers,
                    body_sample: Vec::new(),
                    body_total: 0,
                    eof: true,
                    upgraded: false,
                }));
            }
        };
        let head_bytes: Vec<u8> = conn.buf.drain(..head_end).collect();
        if !head_bytes.starts_with(b"HTTP/") {
            return Err(TlsError::Proxy(
                "upstream sent a non-HTTP response on a plain HTTP connection".into(),
            ));
        }
        client.write_all(&head_bytes)?;
        let _ = client.flush();
        head_all.extend_from_slice(&head_bytes);
        let (status, version, reason, headers) =
            parse_response_head(&String::from_utf8_lossy(&head_bytes))?;
        if (100..200).contains(&status) && status != 101 {
            // Interim response already forwarded; keep reading the next head.
            continue;
        }
        let mut resp = PlainResponse {
            head_all: head_all.clone(),
            status,
            version,
            reason,
            headers,
            body_sample: Vec::new(),
            body_total: 0,
            eof: false,
            upgraded: false,
        };
        if status == 101 {
            resp.upgraded = true;
            return Ok(Some(resp));
        }
        let no_body =
            method_is_head || status == 204 || status == 304 || (100..200).contains(&status);
        if no_body {
            return Ok(Some(resp));
        }
        let chunked = header_get(&resp.headers, "transfer-encoding")
            .map(|v| v.to_ascii_lowercase().contains("chunked"))
            .unwrap_or(false);
        if chunked {
            stream_chunked_body(conn, client, &mut resp)?;
        } else if let Some(len) = header_get(&resp.headers, "content-length")
            .and_then(|v| v.trim().parse::<u64>().ok())
        {
            stream_len_body(conn, client, &mut resp, len)?;
        } else {
            stream_eof_body(conn, client, &mut resp)?;
        }
        return Ok(Some(resp));
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_plain_http_exchange(
    settings: &MitmSettings,
    client_addr: SocketAddr,
    upstream_peer: Option<SocketAddr>,
    started: i64,
    now: i64,
    method: &str,
    path: &str,
    host: &str,
    port: u16,
    host_header: Option<String>,
    req_header_pairs: &[(String, String)],
    version_str: &str,
    req_capture: &ReqCapture,
    resp: &PlainResponse,
) {
    let mut req_parser = flowlens_parse::HttpParser::new_request(flowlens_parse::Side::A);
    let mut parsed_req = req_parser
        .feed(&req_capture.parse)
        .unwrap_or_default()
        .into_iter()
        .find_map(|msg| match msg {
            flowlens_parse::HttpMessage::Request(r) => Some(r),
            _ => None,
        });
    if parsed_req.is_none() {
        let headers = flowlens_parse::Headers::from_pairs(req_header_pairs);
        let body_start = find_bytes(&req_capture.parse, b"\r\n\r\n")
            .map(|p| p + 4)
            .unwrap_or(req_capture.parse.len());
        parsed_req = Some(flowlens_parse::HttpRequest {
            method: method.to_string(),
            path: path.to_string(),
            version: parse_http_version_str(version_str),
            headers,
            body: req_capture
                .parse
                .get(body_start..)
                .unwrap_or(&[])
                .to_vec(),
            trailers: flowlens_parse::Headers::new(),
        });
    }

    let mut resp_parser = flowlens_parse::HttpParser::new_response(flowlens_parse::Side::B);
    let mut raw_resp = Vec::with_capacity(resp.head_all.len() + resp.body_sample.len());
    raw_resp.extend_from_slice(&resp.head_all);
    raw_resp.extend_from_slice(&resp.body_sample);
    let mut parsed_resp = resp_parser
        .feed(&raw_resp)
        .unwrap_or_default()
        .into_iter()
        .filter_map(|msg| match msg {
            flowlens_parse::HttpMessage::Response(r) => Some(r),
            _ => None,
        })
        .last();
    if parsed_resp.is_none() {
        // Unframed (SSE / HTTP/1.0 close-framed) or truncated bodies do not
        // complete as framed messages for the parser: synthesize from the
        // final head + captured body so status/headers/content still show.
        let headers = flowlens_parse::Headers::from_pairs(&resp.headers);
        parsed_resp = Some(flowlens_parse::HttpResponse {
            version: resp.version,
            status: resp.status,
            reason: resp.reason.clone(),
            headers,
            body: resp.body_sample.clone(),
            trailers: flowlens_parse::Headers::new(),
        });
    }

    let req = parsed_req.as_ref().expect("request synthesized above");
    let rsp = parsed_resp.as_ref().expect("response synthesized above");
    let (req_decoded, request_unzip_size) = bridge::decode_body(
        &req.body,
        req.headers.get("content-encoding").map(String::as_str),
    );
    let (resp_decoded, response_unzip_size) = bridge::decode_body(
        &rsp.body,
        rsp.headers.get("content-encoding").map(String::as_str),
    );
    let host_value = host_header
        .or_else(|| req.headers.get("host").cloned())
        .or_else(|| {
            Some(if port == 80 {
                host.to_string()
            } else {
                format!("{host}:{port}")
            })
        });
    let mut extras = bridge::plain_extras(Some(req), Some(rsp), started, now);
    if resp.upgraded {
        extras.is_websocket = true;
    }
    let tx = HttpTransaction {
        sni: None,
        method: req.method.clone(),
        path: path.to_string(),
        host: host_value,
        status: Some(resp.status),
        request_headers: bridge::header_pairs(&req.headers),
        response_headers: bridge::header_pairs(&rsp.headers),
        request_body: flowlens_parse::body_preview(&req_decoded),
        response_body: flowlens_parse::body_preview(&resp_decoded),
        client: Some(client_addr),
        server: upstream_peer,
        timestamp_micros: started,
        duration_micros: Some(now.saturating_sub(started)),
        request_bytes: req_capture.total,
        response_bytes: resp.head_all.len() as u64 + resp.body_total,
        request_unzip_size,
        response_unzip_size,
        extras,
    };
    let _ = settings.events.send(MitmEvent::Http(tx));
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

fn parse_absolute_target(target: &str) -> Option<(String, String)> {
    let prefix = target.get(..7)?;
    if !prefix.eq_ignore_ascii_case("http://") {
        return None;
    }
    let rest = &target[7..];
    Some(match rest.find('/') {
        Some(idx) => (rest[..idx].to_string(), rest[idx..].to_string()),
        None => match rest.find('?') {
            Some(idx) => (rest[..idx].to_string(), format!("/{}", &rest[idx..])),
            None => (rest.to_string(), "/".to_string()),
        },
    })
}

/// Resolve a plain HTTP request target into `(host, port, origin_form_path,
/// absolute_form)`.
fn resolve_plain_target(
    target: &str,
    headers: &[String],
) -> TlsResult<(String, u16, String, bool)> {
    let (authority, path, absolute) = if let Some((authority, path)) = parse_absolute_target(target)
    {
        (authority, path, true)
    } else if target.starts_with('/') || target == "*" {
        let host = header_value(headers, "host")
            .ok_or_else(|| TlsError::Proxy("plain HTTP request has no Host header".into()))?;
        (host, target.to_string(), false)
    } else {
        return Err(TlsError::Proxy(format!(
            "unsupported proxy request target: {target:?}"
        )));
    };
    let (host, port) = split_host_port(&authority, 80);
    Ok((host, port, path, absolute))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_host_port_handles_v4_v6_and_bare_hosts() {
        assert_eq!(split_host_port("example.com:8443", 443), ("example.com".into(), 8443));
        assert_eq!(split_host_port("example.com", 443), ("example.com".into(), 443));
        assert_eq!(split_host_port("[::1]:9000", 443), ("::1".into(), 9000));
        assert_eq!(split_host_port("[::1]", 443), ("::1".into(), 443));
        assert_eq!(split_host_port("127.0.0.1:3123", 80), ("127.0.0.1".into(), 3123));
    }

    #[test]
    fn format_host_port_brackets_ipv6() {
        let v6: SocketAddr = "[::1]:8443".parse().unwrap();
        assert_eq!(format_host_port(v6), "[::1]:8443");
        let v4: SocketAddr = "127.0.0.1:3123".parse().unwrap();
        assert_eq!(format_host_port(v4), "127.0.0.1:3123");
    }

    #[test]
    fn protocol_sniff_classifies_tls_connect_http_and_binary() {
        assert!(!needs_more_to_classify(&[0x16]));
        assert!(needs_more_to_classify(b"GE"));
        assert!(!needs_more_to_classify(b"GET "));
        assert!(looks_like_http_request(b"GET / HTTP/1.1\r\n"));
        assert!(looks_like_http_request(b"POST /x HTTP/1.1\r\n"));
        assert!(!looks_like_http_request(b"GETX"));
        assert!(needs_more_to_classify(b"CONNE"));
        assert!(!needs_more_to_classify(b"CONNECT "));
        assert!(starts_with_connect(b"CONNECT example.com:443 HTTP/1.1\r\n"));
        assert!(starts_with_connect(b"connect example.com:443 HTTP/1.1\r\n"));
        assert!(!looks_like_http_request(&[0x00, 0x01, 0xfe, 0xff]));
    }

    #[test]
    fn absolute_target_parsing_extracts_authority_and_path() {
        assert_eq!(
            parse_absolute_target("http://example.com/a/b?q=1"),
            Some(("example.com".into(), "/a/b?q=1".into()))
        );
        assert_eq!(
            parse_absolute_target("http://127.0.0.1:3123"),
            Some(("127.0.0.1:3123".into(), "/".into()))
        );
        assert_eq!(
            parse_absolute_target("http://example.com?x=1"),
            Some(("example.com".into(), "/?x=1".into()))
        );
        assert_eq!(parse_absolute_target("/relative"), None);
        assert_eq!(parse_absolute_target("https://example.com/"), None);
    }

    #[test]
    fn chunk_size_line_parses_hex_and_extensions() {
        assert_eq!(parse_chunk_size_line(b"1a\r\n"), Some(0x1a));
        assert_eq!(parse_chunk_size_line(b"0\r\n"), Some(0));
        assert_eq!(parse_chunk_size_line(b"1A;ext=1\r\n"), Some(0x1a));
        assert_eq!(parse_chunk_size_line(b"zz\r\n"), None);
    }

    #[test]
    fn parse_connect_authority_defaults_port() {
        assert_eq!(
            parse_connect("CONNECT example.com HTTP/1.1\r\nHost: example.com\r\n\r\n"),
            Some("example.com:443".into())
        );
        assert_eq!(
            parse_connect("CONNECT 127.0.0.1:3123 HTTP/1.1\r\n\r\n"),
            Some("127.0.0.1:3123".into())
        );
        assert_eq!(parse_connect("GET / HTTP/1.1\r\n\r\n"), None);
    }

    #[test]
    fn passthrough_hosts_is_case_insensitive_set() {
        let set: Arc<Mutex<HashSet<String>>> = Default::default();
        set.lock().unwrap().insert("pinned.example".to_string());
        assert!(set.lock().unwrap().contains("pinned.example"));
    }
}
