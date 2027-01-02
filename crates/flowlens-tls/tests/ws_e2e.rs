//! WebSocket frame rewrite end-to-end (P-ws 逐帧修改).
//!
//! Full data path: a client upgrades through the MITM proxy, sends a
//! masked text frame containing the rule's `find` string, and the
//! *origin* must receive the rewritten payload — proving the bridge
//! rewrites on the decrypted path, not just in unit tests. The reverse
//! direction (origin frame containing `find` -> rewritten client side)
//! is asserted in the same round trip.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Receiver;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use flowlens_tls::{
    CaKeyAlgorithm, CertificateAuthority, DomainPolicy, DomainRule, MitmEvent, MitmProxy,
    MitmSettings, ServerConfigCache, WsRewrite,
};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, StreamOwned};

const FIND: &str = "old";
const REPLACE: &str = "new";
const CLIENT_MSG: &str = "hello old world";
const CLIENT_MSG_EXPECTED: &str = "hello new world";
const ORIGIN_MSG: &str = "server says old";
const ORIGIN_MSG_EXPECTED: &str = "server says new";

const UPGRADE_REQ: &str = "GET /chat HTTP/1.1\r\n\
Host: localhost\r\n\
Upgrade: websocket\r\n\
Connection: Upgrade\r\n\
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
Sec-WebSocket-Version: 13\r\n\r\n";

/// TLS origin that performs one WebSocket upgrade, reads exactly one
/// client frame, records its (unmasked) payload, then answers with one
/// text frame containing `find` and closes.
struct WsOrigin {
    addr: SocketAddr,
    cert_der: Vec<u8>,
    seen_from_client: Arc<Mutex<String>>,
    stop: Arc<AtomicBool>,
}

fn start_ws_origin() -> Result<WsOrigin, Box<dyn std::error::Error>> {
    let params = CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()])?;
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
    let cert = params.self_signed(&key)?;
    let cert_der = cert.der().to_vec();

    let server_cfg = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(
        vec![cert_der.clone().into()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )?;
    let server_cfg = Arc::new(server_cfg);

    let listener = TcpListener::bind("127.0.0.1:0")?;
    listener.set_nonblocking(true)?;
    let addr = listener.local_addr()?;
    let seen = Arc::new(Mutex::new(String::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let thread_stop = Arc::clone(&stop);
    let thread_seen = Arc::clone(&seen);

    thread::spawn(move || {
        while !thread_stop.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let cfg = Arc::clone(&server_cfg);
                    let seen = Arc::clone(&thread_seen);
                    thread::spawn(move || {
                        let _ = serve_ws(stream, cfg, seen);
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    Ok(WsOrigin {
        addr,
        cert_der,
        seen_from_client: seen,
        stop,
    })
}

fn serve_ws(
    stream: TcpStream,
    cfg: Arc<ServerConfig>,
    seen: Arc<Mutex<String>>,
) -> std::io::Result<()> {
    stream.set_nonblocking(false)?; // accepted sockets inherit non-blocking
    let conn = rustls::ServerConnection::new(cfg)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    let mut tls = StreamOwned::new(conn, stream);

    // Read the request head.
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") && head.len() < 8192 {
        match tls.read(&mut byte) {
            Ok(0) => break,
            Ok(_) => head.push(byte[0]),
            Err(e) => return Err(e),
        }
    }
    let head_text = String::from_utf8_lossy(&head).to_ascii_lowercase();
    assert!(head_text.contains("upgrade: websocket"), "expected upgrade");
    assert!(head_text.contains("get /chat "), "expected /chat upgrade");

    //101 Switching Protocols (Sec-WebSocket-Accept is the RFC sample).
    tls.write_all(
        b"HTTP/1.1 101 Switching Protocols\r\n\
Upgrade: websocket\r\n\
Connection: Upgrade\r\n\
Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
    )?;
    tls.flush()?;

    // Read one client frame (RFC 6455 layout; client frames are masked).
    let (_, payload) = read_frame(&mut tls)?;
    *seen.lock().expect("seen") = String::from_utf8_lossy(&payload).into_owned();

    // Answer with one unmasked text frame that still contains `find`:
    // the reverse-direction rewrite must reach the client as `replace`.
    tls.write_all(&text_frame(ORIGIN_MSG.as_bytes(), None))?;
    tls.flush()?;
    tls.conn.send_close_notify();
    let _ = tls.flush();
    Ok(())
}

/// Read one full WS frame, returning (opcode, unmasked payload).
fn read_frame(
    stream: &mut StreamOwned<rustls::ServerConnection, TcpStream>,
) -> std::io::Result<(u8, Vec<u8>)> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head)?;
    let opcode = head[0] & 0x0f;
    let masked = head[1] & 0x80 != 0;
    let len7 = u64::from(head[1] & 0x7f);
    let payload_len = match len7 {
        126 => {
            let mut ext = [0u8; 2];
            stream.read_exact(&mut ext)?;
            u64::from(u16::from_be_bytes(ext)) as usize
        }
        127 => {
            let mut ext = [0u8; 8];
            stream.read_exact(&mut ext)?;
            u64::from_be_bytes(ext) as usize
        }
        n => n as usize,
    };
    let mut key = [0u8; 4];
    if masked {
        stream.read_exact(&mut key)?;
    }
    let mut payload = vec![0u8; payload_len];
    stream.read_exact(&mut payload)?;
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= key[i & 3];
        }
    }
    Ok((opcode, payload))
}

/// Build one WS frame; `key = Some` masks it (client frames must be).
fn text_frame(payload: &[u8], key: Option<[u8; 4]>) -> Vec<u8> {
    let mut f = vec![0x81u8]; // FIN + text
    let mask_bit = if key.is_some() { 0x80 } else { 0 };
    if payload.len() < 126 {
        f.push(mask_bit | payload.len() as u8);
    } else {
        f.push(mask_bit | 126);
        f.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    }
    if let Some(k) = key {
        f.extend_from_slice(&k);
        for (i, b) in payload.iter().enumerate() {
            f.push(b ^ k[i & 3]);
        }
    } else {
        f.extend_from_slice(payload);
    }
    f
}

fn origin_roots(cert_der: &[u8]) -> RootCertStore {
    let mut roots = RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(cert_der.to_vec()))
        .expect("origin cert is addable");
    roots
}

fn start_proxy(
    ca: CertificateAuthority,
    upstream_roots: RootCertStore,
    ws_rules: Vec<WsRewrite>,
) -> (MitmProxy, Receiver<MitmEvent>) {
    let (tx, rx) = std::sync::mpsc::channel();
    let settings = MitmSettings {
        listen: "127.0.0.1:0".parse().unwrap(),
        policy: DomainPolicy::new(vec![DomainRule::exact("localhost", true)]),
        ca: Arc::new(ca),
        roots: Arc::new(upstream_roots),
        cache: Arc::new(std::sync::Mutex::new(ServerConfigCache::default())),
        events: tx,
        ws_rules,
        transparent_upstream_port: 443,
        origins: flowlens_types::empty_origins(),
        passthrough_hosts: Default::default(),
    };
    let proxy = MitmProxy::bind(settings).expect("proxy binds");
    (proxy, rx)
}

/// CONNECT through the proxy, TLS, upgrade, send one masked frame,
/// read the server's answer frame. Returns (101 head, answer payload).
fn ws_client_roundtrip(
    proxy: SocketAddr,
    origin_port: u16,
    cfg: Arc<ClientConfig>,
) -> Result<(String, Vec<u8>), Box<dyn std::error::Error>> {
    let mut sock = TcpStream::connect(proxy)?;
    let authority = format!("localhost:{origin_port}");
    write!(
        sock,
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n"
    )?;
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if sock.read(&mut byte)? == 0 {
            return Err("proxy closed during CONNECT".into());
        }
        head.push(byte[0]);
    }
    let head = String::from_utf8_lossy(&head);
    if !head.starts_with("HTTP/1.1 200") {
        return Err(format!("unexpected CONNECT reply: {head}").into());
    }

    let conn = ClientConnection::new(cfg, ServerName::try_from("localhost".to_string())?)?;
    let mut tls = StreamOwned::new(conn, sock);
    tls.write_all(UPGRADE_REQ.as_bytes())?;
    tls.flush()?;

    // Read the101 head byte by byte (the frame may follow in the same
    // TLS record, so stop exactly at the header terminator).
    let mut resp_head = Vec::new();
    let mut b = [0u8; 1];
    while !resp_head.ends_with(b"\r\n\r\n") {
        if tls.read(&mut b)? == 0 {
            return Err("closed before101".into());
        }
        resp_head.push(b[0]);
    }
    let resp_head = String::from_utf8_lossy(&resp_head).into_owned();
    if !resp_head.starts_with("HTTP/1.1 101") {
        return Err(format!("expected101, got: {resp_head}").into());
    }

    // Client -> origin: masked frame containing `find`.
    tls.write_all(&text_frame(
        CLIENT_MSG.as_bytes(),
        Some([0x11, 0x22, 0x33, 0x44]),
    ))?;
    tls.flush()?;

    // Origin -> client: its frame still contains `find` (rewritten back).
    let (opcode, payload) = read_frame_client(&mut tls)?;
    Ok((resp_head, {
        assert_eq!(opcode, 0x1, "answer must be a text frame");
        payload
    }))
}

/// Client-side frame reader (same RFC layout, rustls client stream).
fn read_frame_client(
    stream: &mut StreamOwned<rustls::ClientConnection, TcpStream>,
) -> std::io::Result<(u8, Vec<u8>)> {
    let mut head = [0u8; 2];
    stream.read_exact(&mut head)?;
    let opcode = head[0] & 0x0f;
    let masked = head[1] & 0x80 != 0;
    let payload_len = match head[1] & 0x7f {
        126 => {
            let mut ext = [0u8; 2];
            stream.read_exact(&mut ext)?;
            u16::from_be_bytes(ext) as usize
        }
        127 => {
            let mut ext = [0u8; 8];
            stream.read_exact(&mut ext)?;
            u64::from_be_bytes(ext) as usize
        }
        n => n as usize,
    };
    let mut key = [0u8; 4];
    if masked {
        stream.read_exact(&mut key)?;
    }
    let mut payload = vec![0u8; payload_len];
    stream.read_exact(&mut payload)?;
    if masked {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= key[i & 3];
        }
    }
    Ok((opcode, payload))
}

#[test]
fn ws_frames_are_rewritten_in_both_directions() -> Result<(), Box<dyn std::error::Error>> {
    let origin = start_ws_origin()?;
    let ca = CertificateAuthority::generate("flowlens ws e2e ca", CaKeyAlgorithm::EcdsaP256)?;

    let mut trust_ca = RootCertStore::empty();
    trust_ca.add(rustls::pki_types::CertificateDer::from(ca.der().to_vec()))?;

    let ws_rules = vec![WsRewrite {
        path_contains: Some("/chat".into()),
        host: None,
        find: FIND.as_bytes().to_vec(),
        replace: REPLACE.as_bytes().to_vec(),
    }];
    let (proxy, rx) = start_proxy(
        ca,
        origin_roots(&origin.cert_der), // upstream verifies the origin
        ws_rules,
    );

    // The client trusts the MITM CA (same as the plain e2e).
    let client_cfg = Arc::new(
        ClientConfig::builder_with_provider(
            Arc::new(rustls::crypto::aws_lc_rs::default_provider()),
        )
        .with_safe_default_protocol_versions()?
        .with_root_certificates(trust_ca)
        .with_no_client_auth(),
    );

    let (resp_head, answer) =
        ws_client_roundtrip(proxy.local_addr(), origin.addr.port(), client_cfg)?;
    assert!(resp_head.contains("101 Switching Protocols"), "{resp_head}");

    // Reverse direction: origin's "server says old" arrived rewritten.
    assert_eq!(
        String::from_utf8_lossy(&answer),
        ORIGIN_MSG_EXPECTED,
        "origin -> client frame must be rewritten"
    );

    // Forward direction: the origin saw the rewritten client payload.
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    let seen = origin.seen_from_client.lock().expect("seen").clone();
    let seen = if seen.is_empty() {
        // The origin thread may still be finishing; poll briefly.
        loop {
            thread::sleep(Duration::from_millis(50));
            let v = origin.seen_from_client.lock().expect("seen").clone();
            if !v.is_empty() || std::time::Instant::now() > deadline {
                break v;
            }
        }
    } else {
        seen
    };
    assert_eq!(
        seen, CLIENT_MSG_EXPECTED,
        "client -> origin frame must be rewritten"
    );

    // The upgrade transaction itself is still reported as plaintext
    // HTTP: drain with a timeout because the bridge thread may still
    // be shutting down when the client returns.
    let mut saw101 = false;
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    while std::time::Instant::now() < deadline && !saw101 {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(MitmEvent::Http(tx)) => {
                if tx.path == "/chat" && tx.status == Some(101) {
                    saw101 = true;
                }
            }
            Ok(_) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    assert!(
        saw101,
        "the101 upgrade must appear as a decrypted transaction"
    );

    origin.stop.store(true, Ordering::Relaxed);
    proxy.stop();
    Ok(())
}
