//! Transparent-capture protocol paths + origin map + local-proxy chaining.
//!
//! Covers the Tasks 3/4 behavior of the capture-completeness spec:
//! - origin map drives transparent TLS to an ephemeral-port HTTPS origin,
//! - binary (non-HTTP/TLS) protocols are relayed byte-exact to the origin,
//! - plain HTTP keep-alive + chunked responses produce one row per exchange,
//! - CONNECT tunnels chain through the local HTTP proxy and emit a CONNECT row,
//! - client handshake failure emits VerifyError and teaches passthrough_hosts.

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use flowlens_tls::{
    CaKeyAlgorithm, CertificateAuthority, DomainPolicy, DomainRule, MitmEvent, MitmProxy,
    MitmSettings, ServerConfigCache, SniDecision,
};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, StreamOwned};

const TLS_BODY: &str = "tls-origin-secret-body";

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

struct Harness {
    proxy: MitmProxy,
    rx: Receiver<MitmEvent>,
    origins: flowlens_types::FlowOrigins,
    passthrough_hosts: Arc<Mutex<HashSet<String>>>,
}

fn start_harness(policy: DomainPolicy, ca: CertificateAuthority) -> Harness {
    let (tx, rx) = std::sync::mpsc::channel();
    let origins = flowlens_types::empty_origins();
    let passthrough_hosts: Arc<Mutex<HashSet<String>>> = Default::default();
    let settings = MitmSettings {
        listen: "127.0.0.1:0".parse().unwrap(),
        policy,
        ca: Arc::new(ca),
        roots: Arc::new(RootCertStore::empty()),
        cache: Arc::new(Mutex::new(ServerConfigCache::default())),
        events: tx,
        ws_rules: Vec::new(),
        transparent_upstream_port: 443,
        origins: origins.clone(),
        passthrough_hosts: Arc::clone(&passthrough_hosts),
    };
    let proxy = MitmProxy::bind(settings).expect("proxy binds");
    Harness {
        proxy,
        rx,
        origins,
        passthrough_hosts,
    }
}

fn decrypt_localhost() -> DomainPolicy {
    DomainPolicy::new(vec![DomainRule::exact("localhost", true)])
}

fn client_config(roots: RootCertStore) -> Arc<ClientConfig> {
    Arc::new(
        ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .expect("protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth(),
    )
}

fn roots_with_cert(cert_der: &[u8]) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(cert_der.to_vec()))
        .expect("cert addable");
    roots
}

/// Bind a local port, note it, then connect to `proxy` — so the flow-origin
/// entry can be inserted before the proxy accepts and looks it up.
fn connect_known_local(proxy: SocketAddr) -> (TcpStream, SocketAddr) {
    let sock = socket2::Socket::new(
        socket2::Domain::IPV4,
        socket2::Type::STREAM,
        Some(socket2::Protocol::TCP),
    )
    .expect("socket");
    sock.bind(&"127.0.0.1:0".parse::<SocketAddr>().unwrap().into())
        .expect("bind local");
    let local = sock
        .local_addr()
        .expect("local addr")
        .as_socket()
        .expect("socket addr");
    sock.connect(&proxy.into()).expect("connect proxy");
    let stream: TcpStream = sock.into();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .expect("read timeout");
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .expect("write timeout");
    (stream, local)
}

fn wait_events<F: Fn(&[MitmEvent]) -> bool>(
    rx: &Receiver<MitmEvent>,
    timeout: Duration,
    pred: F,
) -> Vec<MitmEvent> {
    let deadline = Instant::now() + timeout;
    let mut out = Vec::new();
    while Instant::now() < deadline && !pred(&out) {
        let remaining = deadline.saturating_duration_since(Instant::now());
        match rx.recv_timeout(remaining.min(Duration::from_millis(100))) {
            Ok(MitmEvent::ClientAccepted { .. }) => {}
            Ok(ev) => out.push(ev),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(_) => break,
        }
    }
    out
}

fn wait_until<F: Fn() -> bool>(timeout: Duration, pred: F) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        thread::sleep(Duration::from_millis(20));
    }
    pred()
}

// ---------------------------------------------------------------------------
// TLS origin (self-signed localhost cert, ephemeral port)
// ---------------------------------------------------------------------------

struct TlsOrigin {
    addr: SocketAddr,
    cert_der: Vec<u8>,
    seen: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    handle: thread::JoinHandle<()>,
}

impl TlsOrigin {
    fn stop(self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.handle.join();
    }
}

fn start_tls_origin() -> TlsOrigin {
    let params = CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = params.self_signed(&key).unwrap();
    let cert_der = cert.der().to_vec();
    let server_cfg = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert_der.clone().into()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
    .unwrap();
    let server_cfg = Arc::new(server_cfg);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let seen: Arc<Mutex<Vec<String>>> = Default::default();
    let thread_seen = Arc::clone(&seen);

    let handle = thread::spawn(move || {
        while !thread_stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let cfg = Arc::clone(&server_cfg);
                    let seen = Arc::clone(&thread_seen);
                    thread::spawn(move || {
                        let _ = serve_tls_origin(stream, cfg, seen);
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    TlsOrigin {
        addr,
        cert_der,
        seen,
        stop,
        handle,
    }
}

fn serve_tls_origin(
    stream: TcpStream,
    cfg: Arc<ServerConfig>,
    seen: Arc<Mutex<Vec<String>>>,
) -> std::io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    let conn = rustls::ServerConnection::new(cfg)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let mut tls = StreamOwned::new(conn, stream);
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") && head.len() < 8192 {
        match tls.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => head.push(byte[0]),
            Err(_) => return Ok(()),
        }
    }
    if head.is_empty() {
        return Ok(());
    }
    let first_line = String::from_utf8_lossy(&head)
        .lines()
        .next()
        .unwrap_or("")
        .trim()
        .to_string();
    if let Ok(mut guard) = seen.lock() {
        guard.push(first_line);
    }
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{TLS_BODY}",
        TLS_BODY.len()
    );
    let _ = tls.write_all(response.as_bytes());
    let _ = tls.flush();
    tls.conn.send_close_notify();
    let _ = tls.flush();
    Ok(())
}

// ---------------------------------------------------------------------------
// 1. Origin map drives transparent TLS to an ephemeral-port HTTPS origin
// ---------------------------------------------------------------------------

#[test]
fn origin_map_drives_transparent_tls_to_ephemeral_port() {
    let origin = start_tls_origin();
    let ca = CertificateAuthority::generate("capture paths tls ca", CaKeyAlgorithm::EcdsaP256)
        .expect("ca");
    let trust_ders = ca.der().to_vec();
    let h = start_harness(decrypt_localhost(), ca);

    let (sock, local) = connect_known_local(h.proxy.local_addr());
    h.origins.lock().unwrap().insert(local, origin.addr);

    let conn = ClientConnection::new(
        client_config(roots_with_cert(&trust_ders)),
        ServerName::try_from("localhost".to_string()).unwrap(),
    )
    .unwrap();
    let mut tls = StreamOwned::new(conn, sock);
    tls.write_all(b"GET /from-origin-map HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut response = String::new();
    tls.read_to_string(&mut response).expect("read response");
    assert!(
        response.contains(TLS_BODY),
        "transparent TLS response missing body: {response:?}"
    );
    drop(tls);

    let events = wait_events(&h.rx, Duration::from_secs(5), |evs| {
        evs.iter().any(|e| matches!(e, MitmEvent::Http(tx) if tx.path == "/from-origin-map"))
    });
    let http = events
        .iter()
        .find_map(|e| match e {
            MitmEvent::Http(tx) if tx.path == "/from-origin-map" => Some(tx.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("decrypted Http event missing: {events:?}"));
    assert_eq!(http.status, Some(200));
    assert_eq!(http.method, "GET");
    assert!(http
        .response_body
        .as_deref()
        .unwrap_or_default()
        .contains(TLS_BODY));
    // Upstream dialed the origin's ephemeral port from the origin map.
    assert_eq!(http.server, Some(origin.addr));
    assert_eq!(
        origin.seen.lock().unwrap().as_slice(),
        &["GET /from-origin-map HTTP/1.1".to_string()],
        "origin server must have received the request on its real port"
    );
    // The origin map entry is cleaned up once the connection ends.
    assert!(
        wait_until(Duration::from_secs(5), || h.origins.lock().unwrap().is_empty()),
        "flow origin entry not cleaned up: {:?}",
        h.origins.lock().unwrap()
    );

    h.proxy.stop();
    origin.stop();
}

// ---------------------------------------------------------------------------
// 2. Binary non-HTTP protocol: byte-exact raw relay, no Http events
// ---------------------------------------------------------------------------

fn start_echo_server() -> (SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        let Ok((mut sock, _)) = listener.accept() else {
            return;
        };
        sock.set_nonblocking(false).unwrap();
        let _ = sock.set_read_timeout(Some(Duration::from_secs(5)));
        let mut buf = [0u8; 4096];
        loop {
            match sock.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if sock.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            }
        }
    });
    (addr, handle)
}

#[test]
fn binary_non_http_protocol_is_raw_relayed_to_origin() {
    let (echo_addr, echo_handle) = start_echo_server();
    let ca = CertificateAuthority::generate("capture paths bin ca", CaKeyAlgorithm::EcdsaP256)
        .expect("ca");
    let h = start_harness(decrypt_localhost(), ca);

    let (mut sock, local) = connect_known_local(h.proxy.local_addr());
    h.origins.lock().unwrap().insert(local, echo_addr);

    // Arbitrary binary bytes (not 0x16, not CONNECT, not an HTTP method).
    let payload: Vec<u8> = vec![0x00, 0x01, 0x02, 0xfe, 0xff, 0x7f, 0x10, 0x42];
    sock.write_all(&payload).unwrap();
    let mut echoed = vec![0u8; payload.len()];
    sock.read_exact(&mut echoed).expect("echo comes back");
    assert_eq!(echoed, payload, "raw relay must be byte-exact");
    drop(sock);

    let events = wait_events(&h.rx, Duration::from_millis(600), |_| false);
    assert!(
        !events.iter().any(|e| matches!(e, MitmEvent::Http(_))),
        "binary protocol must not produce Http rows: {events:?}"
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, MitmEvent::Connection { decrypted: true, .. })),
        "binary protocol must not be decrypted: {events:?}"
    );

    h.proxy.stop();
    // Closing the proxy listener doesn't close the relayed client; the echo
    // server thread exits when the 5s read timeout / stop flag fires.
    let _ = echo_handle.join();
}

// ---------------------------------------------------------------------------
// 3. Plain HTTP keep-alive + chunked response
// ---------------------------------------------------------------------------

fn start_plain_http_origin() -> (SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = thread::spawn(move || {
        // Serve one keep-alive connection with two exchanges.
        let Ok((mut sock, _)) = listener.accept() else {
            return;
        };
        sock.set_nonblocking(false).unwrap();
        sock.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        for _ in 0..2 {
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && head.len() < 8192 {
                match sock.read(&mut byte) {
                    Ok(0) | Err(_) => return,
                    Ok(_) => head.push(byte[0]),
                }
            }
            let text = String::from_utf8_lossy(&head);
            let path = text
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .unwrap_or("")
                .to_string();
            if path == "/one" {
                let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 5\r\nConnection: keep-alive\r\n\r\nfirst";
                if sock.write_all(resp.as_bytes()).is_err() {
                    return;
                }
            } else {
                let resp = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nc\r\nchunked-body\r\n0\r\n\r\n";
                let _ = sock.write_all(resp.as_bytes());
                let _ = sock.flush();
                return;
            }
        }
    });
    (addr, handle)
}

#[test]
fn plain_http_keep_alive_and_chunked_produce_two_rows() {
    let (origin_addr, origin_handle) = start_plain_http_origin();
    let ca = CertificateAuthority::generate("capture paths plain ca", CaKeyAlgorithm::EcdsaP256)
        .expect("ca");
    let h = start_harness(decrypt_localhost(), ca);

    let (mut sock, local) = connect_known_local(h.proxy.local_addr());
    h.origins.lock().unwrap().insert(local, origin_addr);

    // Request 1: keep-alive, Content-Length body.
    sock.write_all(b"GET /one HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let mut resp1 = Vec::new();
    let mut chunk = [0u8; 1024];
    while !resp1.ends_with(b"first") {
        let n = sock.read(&mut chunk).expect("response 1");
        assert!(n > 0, "connection closed before response 1 body: {resp1:?}");
        resp1.extend_from_slice(&chunk[..n]);
    }
    let resp1_text = String::from_utf8_lossy(&resp1);
    assert!(resp1_text.starts_with("HTTP/1.1 200 OK"), "{resp1_text}");
    assert!(resp1_text.contains("first"));

    // Request 2 on the same connection: chunked response.
    sock.write_all(b"GET /two HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .unwrap();
    let mut resp2 = String::new();
    sock.read_to_string(&mut resp2).expect("response 2");
    assert!(resp2.contains("chunked-body"), "chunked response: {resp2:?}");
    assert!(
        resp2.contains("Transfer-Encoding: chunked"),
        "chunk framing forwarded: {resp2:?}"
    );
    drop(sock);
    origin_handle.join().expect("plain origin thread");

    let events = wait_events(&h.rx, Duration::from_secs(5), |evs| {
        evs.iter()
            .filter(|e| matches!(e, MitmEvent::Http(_)))
            .count()
            >= 2
    });
    let http_rows: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            MitmEvent::Http(tx) => Some(tx.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        http_rows.len(),
        2,
        "keep-alive connection must produce one row per exchange: {events:?}"
    );
    assert_eq!(http_rows[0].path, "/one");
    assert_eq!(http_rows[0].status, Some(200));
    assert_eq!(http_rows[0].response_body.as_deref(), Some("first"));
    assert_eq!(http_rows[1].path, "/two");
    assert_eq!(http_rows[1].status, Some(200));
    assert_eq!(
        http_rows[1].response_body.as_deref(),
        Some("chunked-body"),
        "chunked body is decoded for the row"
    );
    // Plain HTTP must not emit tls=false Connection rows.
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, MitmEvent::Connection { tls: false, .. })),
        "plain HTTP should not emit Connection events: {events:?}"
    );

    h.proxy.stop();
}

// ---------------------------------------------------------------------------
// 4. CONNECT proxy chain through a local HTTP proxy
// ---------------------------------------------------------------------------

struct MockProxy {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    handle: thread::JoinHandle<()>,
}

impl MockProxy {
    fn stop(self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.handle.join();
    }
}

fn start_mock_proxy() -> MockProxy {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let addr = listener.local_addr().unwrap();
    let seen: Arc<Mutex<Vec<String>>> = Default::default();
    let thread_seen = Arc::clone(&seen);
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let handle = thread::spawn(move || {
        while !thread_stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut client, _)) => {
                    let seen = Arc::clone(&thread_seen);
                    thread::spawn(move || {
                        let _ = handle_mock_proxy_conn(&mut client, seen);
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });
    MockProxy {
        addr,
        seen,
        stop,
        handle,
    }
}

fn handle_mock_proxy_conn(
    client: &mut TcpStream,
    seen: Arc<Mutex<Vec<String>>>,
) -> std::io::Result<()> {
    client.set_nonblocking(false)?;
    client.set_read_timeout(Some(Duration::from_secs(10)))?;
    client.set_write_timeout(Some(Duration::from_secs(10)))?;
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") && head.len() < 8192 {
        let n = client.read(&mut byte)?;
        if n == 0 {
            return Ok(());
        }
        head.push(byte[0]);
    }
    let head_text = String::from_utf8_lossy(&head).into_owned();
    if let Ok(mut guard) = seen.lock() {
        guard.push(head_text.clone());
    }
    let authority = head_text
        .split_whitespace()
        .nth(1)
        .unwrap_or("")
        .to_string();
    let upstream = match TcpStream::connect(&authority) {
        Ok(s) => s,
        Err(_) => {
            let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
            return Ok(());
        }
    };
    client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    client.flush()?;
    let mut c_read = client.try_clone()?;
    let mut u_write = upstream.try_clone()?;
    let up = thread::spawn(move || {
        let _ = std::io::copy(&mut c_read, &mut u_write);
        let _ = u_write.shutdown(std::net::Shutdown::Write);
    });
    let mut u_read = upstream;
    let mut c_write = client.try_clone()?;
    let _ = std::io::copy(&mut u_read, &mut c_write);
    let _ = c_write.shutdown(std::net::Shutdown::Write);
    let _ = up.join();
    Ok(())
}

fn read_connect_reply(sock: &mut TcpStream) -> String {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        let n = sock.read(&mut byte).expect("CONNECT reply");
        assert!(n > 0, "closed before CONNECT reply");
        head.push(byte[0]);
    }
    String::from_utf8_lossy(&head).into_owned()
}

#[test]
fn connect_tunnel_chains_through_local_proxy_and_emits_connect_row() {
    // Plain HTTP origin behind the mock proxy.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let origin_addr = listener.local_addr().unwrap();
    let origin = thread::spawn(move || {
        let Ok((mut sock, _)) = listener.accept() else {
            return;
        };
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            match sock.read(&mut byte) {
                Ok(0) | Err(_) => return,
                Ok(_) => head.push(byte[0]),
            }
        }
        let body = "tunneled-through-proxy";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        let _ = sock.write_all(resp.as_bytes());
    });
    let mock = start_mock_proxy();
    let ca = CertificateAuthority::generate("capture paths connect ca", CaKeyAlgorithm::EcdsaP256)
        .expect("ca");
    let h = start_harness(decrypt_localhost(), ca);

    let (mut sock, local) = connect_known_local(h.proxy.local_addr());
    // The app was heading for the local proxy; WinDivert redirected it here.
    h.origins.lock().unwrap().insert(local, mock.addr);

    let authority = format!("localhost:{}", origin_addr.port());
    sock.write_all(
        format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes(),
    )
    .unwrap();
    let reply = read_connect_reply(&mut sock);
    assert!(reply.starts_with("HTTP/1.1 200"), "CONNECT reply: {reply:?}");

    // Inner plain HTTP through the tunnel.
    sock.write_all(b"GET /tunneled HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut response = String::new();
    sock.read_to_string(&mut response).expect("tunneled response");
    assert!(
        response.contains("tunneled-through-proxy"),
        "inner response: {response:?}"
    );

    // The mock local proxy must have received the chained CONNECT.
    let seen = mock.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "mock proxy CONNECTs: {seen:?}");
    assert!(
        seen[0].starts_with(&format!("CONNECT {authority} HTTP/1.1\r\n")),
        "mock proxy saw: {:?}",
        seen[0]
    );

    let events = wait_events(&h.rx, Duration::from_secs(5), |evs| {
        evs.iter().any(|e| matches!(e, MitmEvent::Http(tx) if tx.method == "CONNECT"))
    });
    let connect_row = events
        .iter()
        .find_map(|e| match e {
            MitmEvent::Http(tx) if tx.method == "CONNECT" => Some(tx.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("CONNECT row missing: {events:?}"));
    assert_eq!(connect_row.method, "CONNECT");
    assert_eq!(connect_row.path, authority);
    assert_eq!(connect_row.host.as_deref(), Some("localhost"));
    assert_eq!(connect_row.status, Some(200));
    assert_eq!(connect_row.sni, None);
    assert_eq!(connect_row.server, Some(mock.addr));
    assert_eq!(connect_row.client, Some(local));
    assert_eq!(connect_row.extras.protocol_version, 11);
    assert!(connect_row
        .extras
        .request_header_raw
        .as_deref()
        .unwrap_or("")
        .starts_with("CONNECT "));

    h.proxy.stop();
    mock.stop();
    origin.join().expect("plain origin thread");
}

#[test]
fn connect_tunnel_proxy_chain_decrypts_inner_tls() {
    let origin = start_tls_origin();
    let mock = start_mock_proxy();
    let ca = CertificateAuthority::generate("capture paths chain tls ca", CaKeyAlgorithm::EcdsaP256)
        .expect("ca");
    let trust_ders = ca.der().to_vec();
    let h = start_harness(decrypt_localhost(), ca);

    let (mut sock, local) = connect_known_local(h.proxy.local_addr());
    h.origins.lock().unwrap().insert(local, mock.addr);

    let authority = format!("localhost:{}", origin.addr.port());
    sock.write_all(
        format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes(),
    )
    .unwrap();
    let reply = read_connect_reply(&mut sock);
    assert!(reply.starts_with("HTTP/1.1 200"), "CONNECT reply: {reply:?}");

    let conn = ClientConnection::new(
        client_config(roots_with_cert(&trust_ders)),
        ServerName::try_from("localhost".to_string()).unwrap(),
    )
    .unwrap();
    let mut tls = StreamOwned::new(conn, sock);
    tls.write_all(b"GET /tls-through-proxy HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut response = String::new();
    tls.read_to_string(&mut response).expect("tls response");
    assert!(response.contains(TLS_BODY), "response: {response:?}");
    drop(tls);

    let seen = mock.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1, "mock proxy CONNECTs: {seen:?}");
    assert!(
        seen[0].starts_with(&format!("CONNECT {authority} HTTP/1.1\r\n")),
        "mock proxy saw: {:?}",
        seen[0]
    );

    let events = wait_events(&h.rx, Duration::from_secs(5), |evs| {
        evs.iter()
            .any(|e| matches!(e, MitmEvent::Http(tx) if tx.path == "/tls-through-proxy"))
    });
    assert!(
        events
            .iter()
            .any(|e| matches!(e, MitmEvent::Http(tx) if tx.method == "CONNECT" && tx.status == Some(200))),
        "CONNECT row missing: {events:?}"
    );
    let http = events
        .iter()
        .find_map(|e| match e {
            MitmEvent::Http(tx) if tx.path == "/tls-through-proxy" => Some(tx.clone()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("decrypted inner TLS transaction missing: {events:?}"));
    assert_eq!(http.status, Some(200));
    assert_eq!(http.method, "GET");
    // Server column points at the upstream hop (the local proxy), matching
    // HDP's IP=127.0.0.1 for proxied flows.
    assert_eq!(http.server, Some(mock.addr));
    assert_eq!(
        origin.seen.lock().unwrap().as_slice(),
        &["GET /tls-through-proxy HTTP/1.1".to_string()]
    );

    h.proxy.stop();
    origin.stop();
    mock.stop();
}

// ---------------------------------------------------------------------------
// 5. Client handshake failure: VerifyError + learned passthrough
// ---------------------------------------------------------------------------

#[test]
fn client_handshake_failure_learns_passthrough_for_host() {
    let origin = start_tls_origin();
    let ca = CertificateAuthority::generate("capture paths learn ca", CaKeyAlgorithm::EcdsaP256)
        .expect("ca");
    let h = start_harness(decrypt_localhost(), ca);

    // --- Client 1: trusts only the origin's cert (rejects FlowLens CA).
    let origin_roots = roots_with_cert(&origin.cert_der);
    let (mut sock1, local1) = connect_known_local(h.proxy.local_addr());
    h.origins.lock().unwrap().insert(local1, origin.addr);
    let mut conn1 = ClientConnection::new(
        client_config(origin_roots.clone()),
        ServerName::try_from("localhost".to_string()).unwrap(),
    )
    .unwrap();
    let handshake = conn1.complete_io(&mut sock1);
    assert!(
        handshake.is_err(),
        "client rejecting the FlowLens CA must fail the handshake"
    );
    let _ = sock1.shutdown(std::net::Shutdown::Both);
    drop(conn1);
    drop(sock1);

    // The failure is reported and teaches the passthrough set.
    assert!(
        wait_until(Duration::from_secs(5), || {
            h.passthrough_hosts
                .lock()
                .map(|s| s.contains("localhost"))
                .unwrap_or(false)
        }),
        "localhost was not learned into passthrough_hosts"
    );
    let events1 = wait_events(&h.rx, Duration::from_secs(3), |evs| {
        evs.iter().any(|e| matches!(e, MitmEvent::VerifyError { .. }))
    });
    assert!(
        events1.iter().any(
            |e| matches!(e, MitmEvent::VerifyError { sni: Some(s), .. } if s == "localhost")
        ),
        "VerifyError missing: {events1:?}"
    );
    assert!(wait_until(Duration::from_secs(5), || h
        .origins
        .lock()
        .unwrap()
        .is_empty()));

    // --- Client 2: same SNI, now a raw passthrough with the origin's cert.
    let (mut sock2, local2) = connect_known_local(h.proxy.local_addr());
    h.origins.lock().unwrap().insert(local2, origin.addr);
    let mut conn2 = ClientConnection::new(
        client_config(origin_roots),
        ServerName::try_from("localhost".to_string()).unwrap(),
    )
    .unwrap();
    conn2
        .complete_io(&mut sock2)
        .expect("second client must complete handshake against the real origin cert");
    let mut tls2 = StreamOwned::new(conn2, sock2);
    tls2.write_all(b"GET /learned HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    tls2.flush().unwrap();
    let mut response = String::new();
    tls2.read_to_string(&mut response).expect("passthrough response");
    assert!(response.contains(TLS_BODY), "response: {response:?}");
    drop(tls2);

    let events2 = wait_events(&h.rx, Duration::from_secs(5), |evs| {
        evs.iter().any(|e| {
            matches!(
                e,
                MitmEvent::Connection {
                    decrypted: false,
                    tls: true,
                    ..
                }
            )
        })
    });
    assert!(
        events2.iter().any(|e| matches!(
            e,
            MitmEvent::Connection {
                sni: Some(s),
                decision: SniDecision::Passthrough,
                decrypted: false,
                tls: true,
                ..
            } if s == "localhost"
        )),
        "second connection must be a passthrough Connection event: {events2:?}"
    );
    assert!(
        !events2.iter().any(|e| matches!(e, MitmEvent::VerifyError { .. })),
        "no second VerifyError on the learned passthrough path: {events2:?}"
    );
    assert!(
        !events2
            .iter()
            .any(|e| matches!(e, MitmEvent::Http(tx) if tx.sni.is_some())),
        "learned passthrough must not decrypt: {events2:?}"
    );

    h.proxy.stop();
    origin.stop();
}
