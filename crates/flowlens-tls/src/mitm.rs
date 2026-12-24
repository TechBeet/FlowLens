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
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MitmEvent {
    /// A connection was classified right after the SNI peek.
    Connection {
        client: SocketAddr,
        /// CONNECT authority as the client asked for it.
        target: String,
        sni: Option<String>,
        decision: SniDecision,
        decrypted: bool,
    },
    /// A decrypted HTTP transaction (intercept path only): the plaintext
    /// evidence of `curl https:// ...` (M3 DoD).
    Http(HttpTransaction),
    /// Upstream TLS verification failed; the connection was aborted and
    /// **not** silently downgraded to passthrough (plan §7.3).
    VerifyError { sni: Option<String>, error: String },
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
        let listener = TcpListener::bind(settings.listen)?;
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

const MAX_CONNECT_HEAD: usize = 8 * 1024;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);

fn handle_connection(settings: MitmSettings, mut client: TcpStream, client_addr: SocketAddr) {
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

    // --- read the CONNECT head without swallowing what follows it.
    let (head, tail) = read_connect_head(client)?;
    let authority = parse_connect(&head)
        .ok_or_else(|| TlsError::Proxy(format!("not a CONNECT request: {head:?}")))?;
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
    let decision = settings.policy.classify(sni.as_deref());

    // --- connect to the origin named in the CONNECT line.
    let upstream = connect_authority(&authority)?;

    match decision {
        SniDecision::Passthrough => {
            let _ = settings.events.send(MitmEvent::Connection {
                client: client_addr,
                target: authority,
                sni,
                decision,
                decrypted: false,
            });
            // Transparent: replay the peeked bytes, then relay raw.
            relay_peeked(peek_buf, client.try_clone()?, upstream)?;
            Ok(())
        }
        SniDecision::Intercept => {
            let sni_name = sni.clone().unwrap_or_default();
            if sni_name.is_empty() {
                // No SNI to mint a certificate for: honest passthrough.
                let _ = settings.events.send(MitmEvent::Connection {
                    client: client_addr,
                    target: authority,
                    sni,
                    decision: SniDecision::Passthrough,
                    decrypted: false,
                });
                relay_peeked(peek_buf, client.try_clone()?, upstream)?;
                return Ok(());
            }

            let mut cache = settings
                .cache
                .lock()
                .map_err(|_| TlsError::Proxy("server config cache poisoned".into()))?;
            let server_config = cache.server_config_for_sni(&settings.ca, &sni_name)?;
            drop(cache);
            let _ = settings.events.send(MitmEvent::Connection {
                client: client_addr,
                target: authority,
                sni: Some(sni_name.clone()),
                decision,
                decrypted: true,
            });

            let client_stream = client.try_clone()?;
            let outcome = match bridge::intercept(
                &sni_name,
                Prefixed::new(peek_buf, client_stream),
                upstream,
                server_config,
                Arc::clone(&settings.roots),
                hello.alpn,
                &settings.ws_rules,
            ) {
                Ok(outcome) => outcome,
                Err(TlsError::Handshake(error)) => {
                    let _ = settings.events.send(MitmEvent::VerifyError {
                        sni: Some(sni_name),
                        error,
                    });
                    return Ok(());
                }
                Err(other) => return Err(other),
            };
            for tx in outcome.transactions {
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
        match TcpStream::connect_timeout(&addr, Duration::from_secs(10)) {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }
    Err(TlsError::Proxy(match last_err {
        Some(e) => format!("connect {authority}: {e}"),
        None => format!("connect {authority}: no address"),
    }))
}
