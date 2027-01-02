//! HTTP/2 MITM parity: an h2 client through the proxy must produce an HTTP/2
//! transaction with stream id, metadataRaw, content blocks and timings.

use std::net::{SocketAddr, TcpListener};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use flowlens_tls::{
    CaKeyAlgorithm, CertificateAuthority, DomainPolicy, DomainRule, MitmEvent, MitmProxy,
    MitmSettings, ServerConfigCache,
};
use http::{Request, Response};
use rcgen::{CertificateParams, KeyPair, PKCS_ECDSA_P256_SHA256};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_rustls::{TlsAcceptor, TlsConnector};

const BODY: &str = "{\"ok\":true,\"h2\":true}";

fn origin_config(cert_der: &[u8], key_der: &[u8]) -> Arc<ServerConfig> {
    let mut cfg = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert_der.to_vec().into()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key_der.to_vec())),
    )
    .unwrap();
    cfg.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(cfg)
}

async fn serve_h2(stream: tokio::net::TcpStream, acceptor: TlsAcceptor) {
    let Ok(tls) = acceptor.accept(stream).await else {
        return;
    };
    let Ok(mut conn) = h2::server::handshake(tls).await else {
        return;
    };
    while let Some(Ok((request, mut respond))) = conn.accept().await {
        tokio::spawn(async move {
            let (parts, mut body) = request.into_parts();
            let _ = parts;
            while let Some(Ok(chunk)) = body.data().await {
                let _ = body.flow_control().release_capacity(chunk.len());
            }
            let response = Response::builder()
                .status(200)
                .header("content-type", "application/json")
                .body(())
                .unwrap();
            if let Ok(mut send) = respond.send_response(response, false) {
                let _ = send.send_data(Bytes::from_static(BODY.as_bytes()), true);
            }
        });
    }
}

#[test]
fn h2_transaction_is_captured_with_metadata_and_blocks() {
    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap();

    // --- origin: HTTP/2-only TLS server.
    let params = CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = params.self_signed(&key).unwrap();
    let cert_der = cert.der().to_vec();
    let key_der = key.serialize_der();
    let origin_cfg = origin_config(&cert_der, &key_der);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let origin_addr: SocketAddr = listener.local_addr().unwrap();
    let acceptor = TlsAcceptor::from(origin_cfg);
    rt.spawn(async move {
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(serve_h2(stream, acceptor));
        }
    });

    // --- MITM proxy with the origin cert as its trust root.
    let ca = CertificateAuthority::generate("flowlens h2 ca", CaKeyAlgorithm::EcdsaP256).unwrap();
    let mut trust_ca = RootCertStore::empty();
    trust_ca
        .add(rustls::pki_types::CertificateDer::from(ca.der().to_vec()))
        .unwrap();
    let mut roots = RootCertStore::empty();
    roots
        .add(rustls::pki_types::CertificateDer::from(cert_der.clone()))
        .unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    let settings = MitmSettings {
        listen: "127.0.0.1:0".parse().unwrap(),
        policy: DomainPolicy::new(vec![DomainRule::exact("localhost", true)]),
        ca: Arc::new(ca),
        roots: Arc::new(roots),
        cache: Arc::new(std::sync::Mutex::new(ServerConfigCache::default())),
        events: tx,
        ws_rules: Vec::new(),
        transparent_upstream_port: 443,
        origins: flowlens_types::empty_origins(),
        passthrough_hosts: Default::default(),
    };
    let proxy = MitmProxy::bind(settings).unwrap();
    let proxy_addr = proxy.local_addr();

    // --- h2 client through the CONNECT tunnel.
    let mut client_cfg = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(trust_ca)
    .with_no_client_auth();
    client_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let client_cfg = Arc::new(client_cfg);

    let body = rt.block_on(async move {
        let mut sock = tokio::net::TcpStream::connect(proxy_addr).await.unwrap();
        let authority = format!("localhost:{}", origin_addr.port());
        sock.write_all(
            format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            sock.read_exact(&mut byte).await.unwrap();
            head.push(byte[0]);
        }
        assert!(
            String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"),
            "CONNECT failed: {}",
            String::from_utf8_lossy(&head)
        );

        let tls = TlsConnector::from(client_cfg)
            .connect(ServerName::try_from("localhost".to_string()).unwrap(), sock)
            .await
            .unwrap();
        let (send_req, conn) = h2::client::handshake(tls).await.unwrap();
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let req = Request::builder()
            .method("GET")
            .uri("https://localhost/h2?x=1")
            .body(())
            .unwrap();
        let (resp_fut, _send_stream) = send_req
            .ready()
            .await
            .unwrap()
            .send_request(req, true)
            .unwrap();
        let resp = resp_fut.await.unwrap();
        assert_eq!(resp.status(), 200);
        let mut body_stream = resp.into_body();
        let mut out = Vec::new();
        while let Some(chunk) = body_stream.data().await {
            let chunk = chunk.unwrap();
            out.extend_from_slice(&chunk);
            let _ = body_stream.flow_control().release_capacity(chunk.len());
        }
        String::from_utf8(out).unwrap()
    });
    assert_eq!(body, BODY);

    // --- the proxy must report an HTTP/2 transaction with rich metadata.
    let mut found = None;
    let mut seen: Vec<String> = Vec::new();
    // Generous deadline: shared CI runners can stall the proxy's event
    // publication well past a few hundred ms.
    let deadline = std::time::Instant::now() + Duration::from_secs(10);
    while std::time::Instant::now() < deadline {
        match rx.recv_timeout(Duration::from_millis(200)) {
            Ok(MitmEvent::Http(tx)) if tx.method != "CONNECT" => {
                found = Some(tx);
                break;
            }
            Ok(ev) => seen.push(format!("{ev:?}")),
            Err(_) => {}
        }
    }
    let tx = found.unwrap_or_else(|| panic!("h2 transaction event; saw: {seen:?}"));
    assert_eq!(tx.method, "GET");
    assert_eq!(tx.path, "/h2?x=1");
    assert_eq!(tx.status, Some(200));
    assert_eq!(tx.extras.protocol_version, 20);
    assert_eq!(tx.extras.stream_id, 1);
    let req_meta = tx.extras.request_metadata_raw.as_deref().unwrap_or("");
    assert!(req_meta.contains(":method: GET"), "meta: {req_meta}");
    assert!(req_meta.contains(":path: /h2?x=1"), "meta: {req_meta}");
    assert!(
        req_meta.contains(":authority: localhost"),
        "meta: {req_meta}"
    );
    let resp_meta = tx.extras.response_metadata_raw.as_deref().unwrap_or("");
    assert!(resp_meta.contains(":status: 200"), "meta: {resp_meta}");
    assert!(tx
        .extras
        .request_header_raw
        .as_deref()
        .unwrap_or("")
        .starts_with("GET /h2?x=1 HTTP/2"));
    assert!(tx
        .extras
        .response_header_raw
        .as_deref()
        .unwrap_or("")
        .starts_with("HTTP/2 200"));
    assert_eq!(
        tx.extras.response_content_type.as_deref(),
        Some("application/json")
    );
    assert_eq!(tx.extras.response_content.len(), 1);
    assert_eq!(tx.extras.response_content[0].content, BODY);
    assert!(tx.extras.response_content[0].is_text);
    assert_eq!(tx.extras.response_content_raw_size, BODY.len() as u64);
    assert_eq!(tx.extras.response_content[0].packet_id, 0);
    assert!(tx.extras.timings.send_start > 0);
    assert!(tx.extras.timings.recv_end >= tx.extras.timings.recv_start);

    drop(proxy);
}
