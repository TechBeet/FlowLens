//! Byte-transparent passthrough relay (plan §7.3: `decrypted = false`).

use std::io::{self, Cursor, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::thread::{self, JoinHandle};

/// A stream whose first bytes come from a buffer — how already-peeked
/// ClientHello bytes are replayed after the SNI decision.
#[derive(Debug)]
pub struct Prefixed<S> {
    prefix: Cursor<Vec<u8>>,
    inner: S,
}

impl<S> Prefixed<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self {
            prefix: Cursor::new(prefix),
            inner,
        }
    }

    /// Split into the not-yet-consumed prefix and the underlying stream.
    pub fn into_parts(self) -> (Vec<u8>, S) {
        let remaining = self.prefix.into_inner();
        (remaining, self.inner)
    }

    pub fn into_inner(self) -> S {
        self.inner
    }
}

impl<S: Read> Read for Prefixed<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.prefix.read(buf)?;
        if n > 0 {
            return Ok(n);
        }
        self.inner.read(buf)
    }
}

impl<S: Write> Write for Prefixed<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl Prefixed<TcpStream> {
    /// Forwarded to the underlying socket (the bridge pumps non-blocking).
    pub fn set_nonblocking(&self, nonblocking: bool) -> io::Result<()> {
        self.inner.set_nonblocking(nonblocking)
    }
}

/// Bytes moved in each direction by a relay or bridge.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TransferStats {
    pub upstream_bytes: u64,
    pub downstream_bytes: u64,
}

/// Relay `client` <-> `server` byte-for-byte until both directions end.
///
/// Half-close is propagated: when one side sends EOF its peer's write
/// half is shut down, so `Connection: close` semantics survive.
pub fn relay(mut client: TcpStream, mut server: TcpStream) -> io::Result<TransferStats> {
    let mut client_down = client.try_clone()?; // server -> client read half
    let mut server_up = server.try_clone()?; // client -> server write half

    let up_handle: JoinHandle<io::Result<u64>> = thread::spawn(move || {
        let n = io::copy(&mut client, &mut server_up)?;
        let _ = server_up.shutdown(Shutdown::Write);
        Ok(n)
    });

    let down = io::copy(&mut server, &mut client_down)?;
    let _ = client_down.shutdown(Shutdown::Write);
    let up = up_handle.join().unwrap_or(Ok(0))?;
    Ok(TransferStats {
        upstream_bytes: up,
        downstream_bytes: down,
    })
}

/// Passthrough entry point: flush bytes already peeked from the client,
/// then relay the raw connection (plan §7.3: transparent, undecrypted).
pub fn relay_peeked(
    prefix: Vec<u8>,
    client: TcpStream,
    mut server: TcpStream,
) -> io::Result<TransferStats> {
    if !prefix.is_empty() {
        server.write_all(&prefix)?;
    }
    relay(client, server)
}

/// A verified TLS client stream for **replay** (M6 plan §10): connects
/// to `addr`, validates the chain against the machine's native roots
/// (the same set curl uses) with `sni` as the server name, and returns a
/// blocking `StreamOwned` ready for request bytes.
///
/// Upstream verification failures surface as [`TlsError::Handshake`] —
/// the same honest-failure contract as the MITM bridge (plan §7.3).
pub fn connect_tls(
    addr: std::net::SocketAddr,
    sni: &str,
    timeout: std::time::Duration,
) -> crate::error::TlsResult<rustls::StreamOwned<rustls::ClientConnection, TcpStream>> {
    use std::sync::Arc;

    let mut roots = rustls::RootCertStore::empty();
    let loaded = rustls_native_certs::load_native_certs();
    let _ = roots.add_parsable_certificates(loaded.certs);

    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_root_certificates(roots)
    .with_no_client_auth();

    let name = rustls::pki_types::ServerName::try_from(sni.to_string())
        .map_err(|_| crate::error::TlsError::EmptySni)?;
    let conn = rustls::ClientConnection::new(Arc::new(cfg), name)
        .map_err(|e| crate::error::TlsError::Handshake(e.to_string()))?;

    let sock = TcpStream::connect_timeout(&addr, timeout)?;
    sock.set_read_timeout(Some(timeout))?;
    sock.set_write_timeout(Some(timeout))?;
    let mut stream = rustls::StreamOwned::new(conn, sock);
    stream
        .conn
        .complete_io(&mut stream.sock)
        .map_err(|e| crate::error::TlsError::Handshake(format!("replay handshake: {e}")))?;
    Ok(stream)
}
