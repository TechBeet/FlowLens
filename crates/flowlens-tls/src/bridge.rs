//! rustls double bridge: the Intercept path of plan §7.3.
//!
//! Terminates the client's TLS with a per-SNI leaf, opens a verified
//! upstream connection (ALPN mirrored from the client's real offer), and
//! pumps plaintext in both directions while parsing the decrypted HTTP
//! with `flowlens-parse`. Upstream verification failures surface as
//! [`TlsError::Handshake`] — never a silent downgrade to passthrough.

use std::collections::VecDeque;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::Arc;
use std::time::Duration;

use flowlens_parse::{body_preview, HttpMessage, HttpParser, Side};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConnection};

use crate::error::{TlsError, TlsResult};
use crate::relay::{Prefixed, TransferStats};
use crate::ws_rewrite::{WsRewrite, WsRewriter};

/// A decrypted HTTP transaction observed on the wire (plaintext evidence).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpTransaction {
    pub sni: Option<String>,
    pub method: String,
    pub path: String,
    pub host: Option<String>,
    pub status: Option<u16>,
    pub request_headers: Vec<(String, String)>,
    pub response_headers: Vec<(String, String)>,
    pub request_body: Option<String>,
    pub response_body: Option<String>,
}

/// Flush queued TLS records to the socket; returns whether anything
/// moved. `WouldBlock` (non-blocking pump) is not an error: the caller
/// retries on its next tick. A macro because `CommonState` is a struct,
/// not a trait, so the two connection types cannot share a bound.
macro_rules! flush_tls {
    ($conn:expr, $sock:expr) => {{
        let mut moved = false;
        while $conn.wants_write() {
            match $conn.write_tls($sock) {
                Ok(0) => break,
                Ok(_) => moved = true,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                Err(e) => return Err(e.into()),
            }
        }
        moved
    }};
}
/// What one intercepted connection produced.
#[derive(Debug, Default)]
pub struct BridgeOutcome {
    pub stats: TransferStats,
    pub transactions: Vec<HttpTransaction>,
}

/// Pending request half of a transaction (FIFO pairing like the M2 stage).
#[derive(Debug)]
struct PendingRequest {
    method: String,
    path: String,
    host: Option<String>,
    headers: Vec<(String, String)>,
    body: Option<String>,
}

/// Run one intercepted connection to completion.
///
/// * `client` — the accepted socket plus the already-peeked ClientHello
///   bytes (replayed into rustls, the peek never consumed them);
/// * `upstream` — a connected socket to the origin;
/// * `server_config` — the per-SNI server config from the LRU cache;
/// * `upstream_alpn` — the client's actual ALPN offer, mirrored.
#[allow(clippy::too_many_arguments)]
pub fn intercept(
    sni: &str,
    client: Prefixed<TcpStream>,
    upstream: TcpStream,
    server_config: Arc<rustls::ServerConfig>,
    roots: Arc<RootCertStore>,
    upstream_alpn: Vec<Vec<u8>>,
    ws_rules: &[WsRewrite],
) -> TlsResult<BridgeOutcome> {
    // --- upstream (client) half: verified against `roots`, SNI from peek.
    let server_name = ServerName::try_from(sni.to_string()).map_err(|_| TlsError::EmptySni)?;
    let mut up_cfg = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates((*roots).clone())
    .with_no_client_auth();
    up_cfg.alpn_protocols = upstream_alpn;
    let mut up_conn = ClientConnection::new(Arc::new(up_cfg), server_name)
        .map_err(|e| TlsError::Handshake(e.to_string()))?;
    let mut up_sock = upstream;

    // Upstream handshake FIRST: a VerifyError must abort the connection
    // before we answer the client (plan §7.3, explicit failure).
    up_conn
        .complete_io(&mut up_sock)
        .map_err(|e| TlsError::Handshake(format!("upstream handshake: {e}")))?;

    // --- client (server) half: our leaf, ClientHello from the peek buffer.
    let mut client_conn =
        ServerConnection::new(server_config).map_err(|e| TlsError::Handshake(e.to_string()))?;
    let mut client_sock = client;
    client_conn
        .complete_io(&mut client_sock)
        .map_err(|e| TlsError::Handshake(format!("client handshake: {e}")))?;

    // --- pump in non-blocking mode (single thread, no shared state).
    client_sock.set_nonblocking(true)?;
    up_sock.set_nonblocking(true)?;

    let sni_owned = sni.to_ascii_lowercase();
    let mut req_parser = HttpParser::new_request(Side::A);
    let mut resp_parser = HttpParser::new_response(Side::B);
    let mut pending: VecDeque<PendingRequest> = VecDeque::new();
    let mut transactions = Vec::new();

    // Set once the response side sees `101 Switching Protocols` and a
    // rule matches the upgrade request: every later plaintext chunk is
    // frame-inspected by the rewriter (P-ws). The101 chunk itself still
    // passes through untouched — it is HTTP, not frames.
    let mut ws: Option<WsRewriter> = None;

    let mut on_chunk = |is_request: bool, bytes: &[u8]| -> Option<Vec<u8>> {
        if let Some(rewriter) = ws.as_mut() {
            // Upgraded: this chunk is WebSocket frames (either way).
            return rewriter.feed(is_request, bytes);
        }
        if is_request {
            if let Ok(msgs) = req_parser.feed(bytes) {
                for msg in msgs {
                    if let HttpMessage::Request(r) = msg {
                        pending.push_back(PendingRequest {
                            method: r.method,
                            path: r.path,
                            host: r.headers.get("host").cloned(),
                            headers: header_pairs(&r.headers),
                            body: body_preview(&r.body),
                        });
                    }
                }
            }
        } else {
            let msgs = resp_parser.feed(bytes).unwrap_or_default();
            for msg in msgs {
                if let HttpMessage::Response(resp) = msg {
                    let req = pending.pop_front();
                    // Upgrade? Select the first rule whose condition
                    // matches this connection (path/host at101 time).
                    if resp.status == 101 && ws.is_none() {
                        if let Some(r) = &req {
                            ws = ws_rules
                                .iter()
                                .find(|spec| {
                                    WsRewriter::matches_upgrade(spec, &r.path, r.host.as_deref())
                                })
                                .cloned()
                                .map(WsRewriter::new);
                        }
                    }
                    transactions.push(HttpTransaction {
                        sni: Some(sni_owned.clone()),
                        method: req.as_ref().map(|r| r.method.clone()).unwrap_or_default(),
                        path: req.as_ref().map(|r| r.path.clone()).unwrap_or_default(),
                        host: req.as_ref().and_then(|r| r.host.clone()),
                        status: Some(resp.status),
                        request_headers: req
                            .as_ref()
                            .map(|r| r.headers.clone())
                            .unwrap_or_default(),
                        response_headers: header_pairs(&resp.headers),
                        request_body: req.and_then(|r| r.body),
                        response_body: body_preview(&resp.body),
                    });
                }
            }
        }
        None // HTTP parsing never rewrites (only the WS rewriter does)
    };

    let stats = pump(
        &mut client_conn,
        &mut client_sock,
        &mut up_conn,
        &mut up_sock,
        &mut on_chunk,
    )?;

    // Requests that never got a response are still plaintext evidence.
    for req in pending {
        transactions.push(HttpTransaction {
            sni: Some(sni_owned.clone()),
            method: req.method,
            path: req.path,
            host: req.host,
            status: None,
            request_headers: req.headers,
            response_headers: Vec::new(),
            request_body: req.body,
            response_body: None,
        });
    }

    Ok(BridgeOutcome {
        stats,
        transactions,
    })
}

fn header_pairs(headers: &flowlens_parse::Headers) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .collect()
}

/// What the chunk hook returns: replacement bytes to write instead of
/// the original chunk, or `None` to pass it through unchanged.
type ChunkHook<'a> = &'a mut dyn FnMut(bool, &[u8]) -> Option<Vec<u8>>;

/// Pump both directions until both sockets end. Single-threaded with
/// non-blocking sockets: `WouldBlock` just means "try the other side".
///
/// `on_chunk` sees every plaintext chunk and may return replacement
/// bytes (`Some`) to rewrite what goes on the wire — `None` passes the
/// original chunk through untouched (the WebSocket frame rewriter uses
/// this; HTTP parsing keeps returning `None`).
fn pump<C, U>(
    client_conn: &mut ServerConnection,
    client_sock: &mut C,
    up_conn: &mut ClientConnection,
    up_sock: &mut U,
    on_chunk: ChunkHook<'_>,
) -> TlsResult<TransferStats>
where
    C: Read + Write,
    U: Read + Write,
{
    let mut buf = vec![0u8; 16 * 1024];
    let (mut client_eof, mut up_eof) = (false, false);
    let mut client_close_sent = false;
    let mut up_close_sent = false;
    let mut stats = TransferStats::default();

    loop {
        let mut progress = false;

        // Client -> upstream (request direction).
        if !client_eof {
            loop {
                match client_conn.read_tls(client_sock) {
                    Ok(0) => {
                        client_eof = true;
                        break;
                    }
                    Ok(_) => {
                        progress = true;
                        client_conn
                            .process_new_packets()
                            .map_err(|e| TlsError::Handshake(e.to_string()))?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if is_disconnect(&e) => {
                        client_eof = true;
                        break;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            loop {
                match client_conn.reader().read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        progress = true;
                        stats.upstream_bytes += n as u64;
                        let out = on_chunk(true, &buf[..n]);
                        up_conn
                            .writer()
                            .write_all(out.as_deref().unwrap_or(&buf[..n]))?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    // Unclean peer close: no more plaintext this way.
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                        client_eof = true;
                        break;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            progress |= flush_tls!(up_conn, up_sock);

            // Origin is done: tell the client cleanly instead of waiting
            // for it to close first (it is waiting for *our* close_notify).
            if up_eof && !client_close_sent {
                client_conn.send_close_notify();
                let _ = flush_tls!(client_conn, client_sock);
                client_close_sent = true;
            }
        }

        // Upstream -> client (response direction).
        if !up_eof {
            loop {
                match up_conn.read_tls(up_sock) {
                    Ok(0) => {
                        up_eof = true;
                        break;
                    }
                    Ok(_) => {
                        progress = true;
                        up_conn
                            .process_new_packets()
                            .map_err(|e| TlsError::Handshake(e.to_string()))?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    Err(e) if is_disconnect(&e) => {
                        up_eof = true;
                        break;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            loop {
                match up_conn.reader().read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        progress = true;
                        stats.downstream_bytes += n as u64;
                        let out = on_chunk(false, &buf[..n]);
                        client_conn
                            .writer()
                            .write_all(out.as_deref().unwrap_or(&buf[..n]))?;
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                    // An origin that closes without close_notify still had
                    // its plaintext delivered; the rest is EOF.
                    Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => {
                        up_eof = true;
                        break;
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            progress |= flush_tls!(client_conn, client_sock);

            // Client is done: release the upstream leg the same way.
            if client_eof && !up_close_sent {
                up_conn.send_close_notify();
                let _ = flush_tls!(up_conn, up_sock);
                up_close_sent = true;
            }
        }

        if client_eof && up_eof && !client_conn.wants_write() && !up_conn.wants_write() {
            break;
        }
        if !progress {
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    // Clean shutdown: announce close_notify on any leg that has not heard
    // it yet instead of dropping sockets (rustls treats a bare EOF as
    // truncated data).
    if !client_close_sent {
        client_conn.send_close_notify();
        let _ = flush_tls!(client_conn, client_sock);
    }
    if !up_close_sent {
        up_conn.send_close_notify();
        let _ = flush_tls!(up_conn, up_sock);
    }
    Ok(stats)
}

fn is_disconnect(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::ConnectionReset | io::ErrorKind::ConnectionAborted
    )
}
