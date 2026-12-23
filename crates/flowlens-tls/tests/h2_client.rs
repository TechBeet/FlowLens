//! h2 client tests (P-h2): a real h2c server loop-back plus the
//! "peer is not h2" signal replay relies on for its HTTP/1.1 fallback.

use std::time::Duration;

use flowlens_tls::{h2_exchange_blocking, H2Error};

const TIMEOUT: Duration = Duration::from_secs(10);

/// Minimal h2 (prior-knowledge) server: records the request it saw and
/// answers with a fixed response body built from what arrived.
async fn spawn_h2_server(
    status: u16,
    reply: &'static str,
) -> (
    std::net::SocketAddr,
    tokio::sync::oneshot::Receiver<(String, String, Vec<(String, String)>, Vec<u8>)>,
) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel();
    tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let mut conn = h2::server::handshake(tcp).await.unwrap();
        if let Some(Ok((req, mut respond))) = conn.accept().await {
            let (parts, mut body) = req.into_parts();
            let method = parts.method.as_str().to_string();
            let path = parts
                .uri
                .path_and_query()
                .map(|p| p.as_str().to_string())
                .unwrap_or_default();
            let headers: Vec<(String, String)> = parts
                .headers
                .iter()
                .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
                .collect();
            // Drain the request body (h2 RecvStream: poll_data only).
            let mut req_body = Vec::new();
            std::future::poll_fn(|cx| loop {
                match body.poll_data(cx) {
                    std::task::Poll::Ready(Some(Ok(chunk))) => req_body.extend_from_slice(&chunk),
                    std::task::Poll::Ready(Some(Err(_))) => return std::task::Poll::Ready(()),
                    std::task::Poll::Ready(None) => return std::task::Poll::Ready(()),
                    std::task::Poll::Pending => return std::task::Poll::Pending,
                }
            })
            .await;
            let _ = tx.send((method, path, headers, req_body));

            let resp = http::Response::builder()
                .status(status)
                .header("content-type", "text/plain")
                .body(())
                .unwrap();
            let mut stream = respond.send_response(resp, false).unwrap();
            stream
                .send_data(bytes::Bytes::from_static(reply.as_bytes()), true)
                .unwrap();
        }
        // The accept loop above keeps polling the connection driver (and
        // therefore flushing our response frames) until the client gone.
        while conn.accept().await.is_some() {}
    });
    (addr, rx)
}

#[test]
fn h2c_round_trip_carries_request_and_response() {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    // Server task and client future share one runtime (the blocking
    // wrapper would nest runtimes here, which tokio refuses).
    let (method, path, headers, req_body, resp) = rt.block_on(async {
        let (addr, seen) = spawn_h2_server(201, "h2-ok").await;
        let request_headers = vec![
            ("x-flowlens-replay".to_string(), "1".to_string()),
            ("content-type".to_string(), "application/json".to_string()),
            // h2 forbids this one; the client must drop it, not fail.
            ("connection".to_string(), "close".to_string()),
        ];
        let resp = flowlens_tls::h2_exchange(
            addr.ip(),
            addr.port(),
            "localhost",
            false, // plain h2c
            "POST",
            "/api/v1/echo?x=1",
            &request_headers,
            Some(br#"{"hello":"h2"}"#),
            TIMEOUT,
        )
        .await
        .expect("h2 exchange");
        let (method, path, headers, body) = seen.await.expect("server saw the request");
        (method, path, headers, body, resp)
    });

    // Request side reached the server intact (minus the forbidden header).
    assert_eq!(method, "POST");
    assert_eq!(path, "/api/v1/echo?x=1");
    let header = |name: &str| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.clone())
    };
    assert_eq!(header("x-flowlens-replay").as_deref(), Some("1"));
    assert_eq!(header("content-type").as_deref(), Some("application/json"));
    assert_eq!(header("connection"), None); // stripped for h2
    assert_eq!(req_body, br#"{"hello":"h2"}"#);

    // Response side decoded into the replay shape.
    assert_eq!(resp.status, 201);
    assert_eq!(resp.body, b"h2-ok");
    let resp_ct = resp
        .headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.clone());
    assert_eq!(resp_ct.as_deref(), Some("text/plain"));
}

#[test]
fn plain_h1_peer_reports_no_http2_for_fallback() {
    // A server that answers the h2 preface with HTTP/1.1 bytes: the
    // handshake must fail as NoHttp2 (replay then retries over h1).
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let mut buf = [0u8; 512];
        let _ = std::io::Read::read(&mut sock, &mut buf); // swallow preface
        let _ = std::io::Write::write_all(
            &mut sock,
            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n",
        );
    });

    let result = h2_exchange_blocking(
        addr.ip(),
        addr.port(),
        "localhost",
        false,
        "GET",
        "/",
        &[],
        None,
        TIMEOUT,
    );
    server.join().unwrap();
    assert!(
        matches!(result, Err(H2Error::NoHttp2)),
        "expected NoHttp2, got {result:?}"
    );
}

#[test]
fn closed_port_is_a_hard_error_not_a_fallback() {
    // Bind then drop to get a port nobody listens on.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    drop(listener);

    let result = h2_exchange_blocking(
        addr.ip(),
        addr.port(),
        "localhost",
        false,
        "GET",
        "/",
        &[],
        None,
        Duration::from_secs(3),
    );
    assert!(
        matches!(result, Err(H2Error::Other(_))),
        "expected Other (connect refused), got {result:?}"
    );
}
