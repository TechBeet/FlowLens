//! HTTP/2 client for replay (plan P-h2: "HTTP/2 修改/重放").
//!
//! One exchange over a fresh connection: ALPN `h2` on TLS (port 443) or
//! prior-knowledge h2c on plain TCP, then `HEADERS` + optional `DATA`
//! out and the full response (status, headers, body) back. Callers run
//! [`h2_exchange_blocking`] inside `spawn_blocking`; the blocking wrapper
//! owns a current-thread runtime so the async exchange never touches the
//! caller's executor.
//!
//! A server that refuses h2 (no ALPN match / bad preface) surfaces as
//! [`H2Error::NoHttp2`] so replay can fall back to its HTTP/1.1 path.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

/// Why an h2 exchange could not complete.
#[derive(Debug)]
pub enum H2Error {
    /// The peer does not speak HTTP/2 (caller falls back to h1).
    NoHttp2,
    /// Connect/handshake/transport failure (real error, no fallback).
    Other(String),
}

impl std::fmt::Display for H2Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            H2Error::NoHttp2 => write!(f, "peer does not speak http/2"),
            H2Error::Other(e) => write!(f, "{e}"),
        }
    }
}

/// One response as replay's `assemble()` wants it.
#[derive(Debug)]
pub struct H2Response {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

/// Either transport as a single type — tokio has no blanket `AsyncRead`
/// impl for `Box<dyn …>`, so the two socket kinds are matched manually
/// (the TLS stream is boxed to keep the enum small).
enum H2Stream {
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
    Plain(TcpStream),
}

impl AsyncRead for H2Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            H2Stream::Tls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            H2Stream::Plain(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for H2Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self.get_mut() {
            H2Stream::Tls(s) => Pin::new(s.as_mut()).poll_write(cx, buf),
            H2Stream::Plain(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            H2Stream::Tls(s) => Pin::new(s.as_mut()).poll_flush(cx),
            H2Stream::Plain(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self.get_mut() {
            H2Stream::Tls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            H2Stream::Plain(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// TLS connector advertising only `h2` (native roots, same trust set as
/// the MITM plane): a server without an h2 ALPN protocol fails the
/// handshake or completes it without a selection — both mean
/// [`H2Error::NoHttp2`].
fn tls_connector() -> Result<tokio_rustls::TlsConnector, H2Error> {
    let mut roots = rustls::RootCertStore::empty();
    let loaded = rustls_native_certs::load_native_certs();
    let (_added, _invalid) = roots.add_parsable_certificates(loaded.certs);
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| H2Error::Other(format!("protocol versions: {e}")))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(tokio_rustls::TlsConnector::from(Arc::new(config)))
}

/// The h2 exchange itself (async; see [`h2_exchange_blocking`] for the
/// blocking entry point replay uses).
#[allow(clippy::too_many_arguments)]
pub async fn h2_exchange(
    ip: std::net::IpAddr,
    port: u16,
    sni: &str,
    use_tls: bool,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    timeout: Duration,
) -> Result<H2Response, H2Error> {
    let addr = SocketAddr::new(ip, port);
    // Excluded source port (18100-18199): keep this dial out of the redirect
    // engine's reach so it cannot loop back into the MITM listener.
    let tcp = crate::upstream::connect_upstream_async(addr, timeout)
        .await
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::TimedOut {
                H2Error::Other(format!("connect to {addr} timed out"))
            } else {
                H2Error::Other(format!("connect to {addr}: {e}"))
            }
        })?;

    let stream = if use_tls {
        let connector = tls_connector()?;
        let host = sni.to_string();
        // Owned conversion: the connector requires ServerName<'static>.
        let server_name = rustls::pki_types::ServerName::try_from(host.clone())
            .map_err(|e| H2Error::Other(format!("sni {host:?}: {e}")))?;
        let tls = tokio::time::timeout(timeout, connector.connect(server_name, tcp))
            .await
            .map_err(|_| H2Error::Other("tls handshake timed out".into()))?
            .map_err(|e| {
                // rustls wraps its handshake errors into the io error.
                let refused = e
                    .get_ref()
                    .and_then(|inner| inner.downcast_ref::<rustls::Error>())
                    .is_some_and(|re| matches!(re, rustls::Error::NoApplicationProtocol));
                if refused {
                    H2Error::NoHttp2
                } else {
                    H2Error::Other(format!("tls handshake: {e}"))
                }
            })?;
        // An h1-only server completes the handshake without selecting an
        // ALPN protocol — that is also a "not h2" outcome for fallback.
        if tls.get_ref().1.alpn_protocol() != Some(b"h2") {
            return Err(H2Error::NoHttp2);
        }
        H2Stream::Tls(Box::new(tls))
    } else {
        H2Stream::Plain(tcp)
    };

    h2_on_stream(stream, method, path, headers, body, timeout).await
}

async fn h2_on_stream(
    stream: H2Stream,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    timeout: Duration,
) -> Result<H2Response, H2Error> {
    // A failed handshake means the peer rejected the h2 preface/frames:
    // treat it as "not h2" so replay retries over HTTP/1.1.
    let (mut send_req, conn) = h2::client::handshake(stream)
        .await
        .map_err(|_| H2Error::NoHttp2)?;
    let conn_task = tokio::spawn(async move {
        let _ = conn.await;
    });

    // h2 forbids connection-specific headers; everything else from the
    // (rule/edits-composed) list rides along, pseudo-headers come from
    // method/path via the request URI.
    let mut builder = http::Request::builder().method(method).uri(path);
    for (name, value) in headers {
        let lower = name.to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade"
        ) {
            continue;
        }
        builder = builder.header(name.as_str(), value.as_str());
    }
    let request = builder
        .body(())
        .map_err(|e| H2Error::Other(format!("build request: {e}")))?;

    let has_body = body.is_some_and(|b| !b.is_empty());
    let (resp_future, mut send_stream) = send_req
        .send_request(request, !has_body)
        .map_err(|e| H2Error::Other(format!("send_request: {e}")))?;
    if has_body {
        let bytes = Bytes::copy_from_slice(body.unwrap_or_default());
        send_stream
            .send_data(bytes, true)
            .map_err(|e| H2Error::Other(format!("send body: {e}")))?;
    }

    let response = tokio::time::timeout(timeout, async {
        let resp = match resp_future.await {
            Ok(r) => r,
            // Never got a response frame: the peer aborted the h2
            // exchange (often it was speaking HTTP/1.1 all along) —
            // that is exactly the fallback signal replay wants.
            Err(_) => return Err(H2Error::NoHttp2),
        };
        let status = resp.status().as_u16();
        let headers = resp
            .headers()
            .iter()
            .map(|(k, v)| {
                (
                    k.as_str().to_string(),
                    v.to_str().unwrap_or_default().to_string(),
                )
            })
            .collect();
        let body_bytes = collect_body(resp.into_body())
            .await
            .map_err(H2Error::Other)?;
        Ok::<H2Response, H2Error>(H2Response {
            status,
            headers,
            body: body_bytes,
        })
    })
    .await
    .map_err(|_| H2Error::Other("h2 response timed out".into()))?;

    conn_task.abort();
    response
}

/// Drain an h2 response body (trailers are ignored — replay stores the
/// entity body, and gRPC trailers arrive via HTTP/2 HEADERS already
/// surfaced in the response header set for HTTP flows).
async fn collect_body(mut stream: h2::RecvStream) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    std::future::poll_fn(|cx| loop {
        match stream.poll_data(cx) {
            Poll::Ready(Some(Ok(chunk))) => out.extend_from_slice(&chunk),
            Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(format!("response body: {e}"))),
            Poll::Ready(None) => return Poll::Ready(Ok(())),
            Poll::Pending => return Poll::Pending,
        }
    })
    .await?;
    Ok(out)
}

/// Blocking wrapper for `spawn_blocking` callers: builds a
/// current-thread runtime, runs [`h2_exchange`] on it, tears it down.
#[allow(clippy::too_many_arguments)]
pub fn h2_exchange_blocking(
    ip: std::net::IpAddr,
    port: u16,
    sni: &str,
    use_tls: bool,
    method: &str,
    path: &str,
    headers: &[(String, String)],
    body: Option<&[u8]>,
    timeout: Duration,
) -> Result<H2Response, H2Error> {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| H2Error::Other(format!("runtime: {e}")))?;
    rt.block_on(h2_exchange(
        ip, port, sni, use_tls, method, path, headers, body, timeout,
    ))
}
