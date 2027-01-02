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
        let consumed = self.prefix.position() as usize;
        let mut remaining = self.prefix.into_inner();
        // `Cursor::into_inner` hands back the whole buffer; drop the bytes
        // already replayed so callers never see them twice.
        remaining.drain(..consumed.min(remaining.len()));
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

/// Duplex relay for an upgraded connection (e.g. WebSocket `101`): replay
/// the bytes already read from each side (client bytes go to the server and
/// vice versa), then relay both directions with half-close propagation.
pub fn relay_duplex(
    mut client: TcpStream,
    mut server: TcpStream,
    client_prefix: Vec<u8>,
    server_prefix: Vec<u8>,
) -> io::Result<TransferStats> {
    if !client_prefix.is_empty() {
        server.write_all(&client_prefix)?;
    }
    if !server_prefix.is_empty() {
        client.write_all(&server_prefix)?;
    }
    relay(client, server)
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

    // Excluded source port (18100-18199): a replay dial to :443 must not be
    // redirected back into the MITM listener by the WinDivert engine.
    let sock = crate::upstream::connect_upstream(addr, timeout)?;
    sock.set_read_timeout(Some(timeout))?;
    sock.set_write_timeout(Some(timeout))?;
    let mut stream = rustls::StreamOwned::new(conn, sock);
    stream
        .conn
        .complete_io(&mut stream.sock)
        .map_err(|e| crate::error::TlsError::Handshake(format!("replay handshake: {e}")))?;
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::TlsError;
    use std::net::TcpListener;
    use std::time::Duration;

    /// Two connected loopback sockets: `(relay_end, peer_end)`.
    fn tcp_pair() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let addr = listener.local_addr().expect("local addr");
        let peer = TcpStream::connect(addr).expect("connect loopback");
        let (relay_end, _) = listener.accept().expect("accept");
        (relay_end, peer)
    }

    /// Peers must never hang a test: every read is bounded.
    fn with_timeout(stream: &TcpStream) {
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .expect("read timeout");
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .expect("write timeout");
    }

    #[test]
    fn prefixed_drains_the_prefix_before_touching_the_inner_stream() {
        let mut p = Prefixed::new(b"abc".to_vec(), &b"defgh"[..]);
        let mut buf = [0u8; 2];
        assert_eq!(p.read(&mut buf).expect("read prefix"), 2);
        assert_eq!(&buf, b"ab");

        let mut rest = Vec::new();
        p.read_to_end(&mut rest).expect("read rest");
        // Remaining prefix first, then the inner stream.
        assert_eq!(rest, b"cdefgh");
    }

    #[test]
    fn prefixed_into_parts_returns_the_unread_prefix_and_inner() {
        let mut p = Prefixed::new(b"abc".to_vec(), &b"def"[..]);
        let mut buf = [0u8; 1];
        assert_eq!(p.read(&mut buf).expect("one byte"), 1);
        assert_eq!(&buf, b"a");

        let (remaining, inner) = p.into_parts();
        assert_eq!(remaining, b"bc".to_vec());
        assert_eq!(inner, &b"def"[..]);
    }

    #[test]
    fn prefixed_into_inner_drops_the_prefix() {
        let p = Prefixed::new(b"unread".to_vec(), &b"inner"[..]);
        assert_eq!(p.into_inner(), &b"inner"[..]);
    }

    #[test]
    fn prefixed_write_and_flush_forward_to_the_inner_stream() {
        let mut p = Prefixed::new(b"pfx".to_vec(), io::Cursor::new(Vec::new()));
        p.write_all(b"hello").expect("write");
        p.flush().expect("flush");

        // Writes bypass the prefix entirely; the prefix is still pending.
        let (prefix, inner) = p.into_parts();
        assert_eq!(prefix, b"pfx".to_vec());
        assert_eq!(inner.into_inner(), b"hello".to_vec());
    }

    #[test]
    fn prefixed_set_nonblocking_is_forwarded_to_the_socket() {
        let (relay_end, _peer) = tcp_pair();
        let mut p = Prefixed::new(Vec::new(), relay_end);
        p.set_nonblocking(true).expect("set nonblocking");

        // The flag reached the socket: an empty read reports WouldBlock
        // instead of parking the thread.
        let mut buf = [0u8; 1];
        let err = p.read(&mut buf).expect_err("no data is pending");
        assert_eq!(err.kind(), io::ErrorKind::WouldBlock);
    }

    #[test]
    fn relay_moves_bytes_both_directions_and_propagates_half_close() {
        let (relay_client, mut peer_c) = tcp_pair();
        let (relay_server, mut peer_s) = tcp_pair();
        with_timeout(&peer_c);
        with_timeout(&peer_s);

        let handle = thread::spawn(move || relay(relay_client, relay_server));

        peer_c.write_all(b"ping").expect("client write");
        let mut buf = [0u8; 4];
        peer_s.read_exact(&mut buf).expect("server read");
        assert_eq!(&buf, b"ping");

        peer_s.write_all(b"pong").expect("server write");
        peer_c.read_exact(&mut buf).expect("client read");
        assert_eq!(&buf, b"pong");

        // Client half-close must reach the server as EOF (Connection: close).
        peer_c.shutdown(Shutdown::Write).expect("half close");
        let mut rest = Vec::new();
        peer_s.read_to_end(&mut rest).expect("server sees eof");
        assert!(rest.is_empty(), "nothing after the half close");

        // Server close ends the downstream copy; the relay returns.
        peer_s.shutdown(Shutdown::Write).expect("server close");
        let stats = handle.join().expect("relay thread").expect("relay io");
        assert_eq!(stats.upstream_bytes, 4);
        assert_eq!(stats.downstream_bytes, 4);
    }

    #[test]
    fn relay_duplex_replays_each_prefix_to_the_opposite_side_then_relays() {
        let (relay_client, mut peer_c) = tcp_pair();
        let (relay_server, mut peer_s) = tcp_pair();
        with_timeout(&peer_c);
        with_timeout(&peer_s);

        let handle = thread::spawn(move || {
            relay_duplex(relay_client, relay_server, b"c->s".to_vec(), b"s->c".to_vec())
        });

        // Prefixes land on their opposite peers first.
        let mut buf = [0u8; 4];
        peer_s.read_exact(&mut buf).expect("client prefix");
        assert_eq!(&buf, b"c->s");
        let mut buf = [0u8; 4];
        peer_c.read_exact(&mut buf).expect("server prefix");
        assert_eq!(&buf, b"s->c");

        // Live traffic flows both ways afterwards.
        peer_c.write_all(b"ping").expect("client write");
        let mut live = [0u8; 4];
        peer_s.read_exact(&mut live).expect("server read");
        assert_eq!(&live, b"ping");
        peer_s.write_all(b"pong").expect("server write");
        peer_c.read_exact(&mut live).expect("client read");
        assert_eq!(&live, b"pong");

        peer_c.shutdown(Shutdown::Write).expect("client half close");
        peer_s.shutdown(Shutdown::Write).expect("server half close");
        let stats = handle.join().expect("relay thread").expect("relay io");
        assert_eq!(stats.upstream_bytes, 4);
        assert_eq!(stats.downstream_bytes, 4);
    }

    #[test]
    fn relay_peeked_flushes_the_prefix_before_relaying() {
        let (relay_client, mut peer_c) = tcp_pair();
        let (relay_server, mut peer_s) = tcp_pair();
        with_timeout(&peer_c);
        with_timeout(&peer_s);

        let handle =
            thread::spawn(move || relay_peeked(b"PREFIX".to_vec(), relay_client, relay_server));

        // The peeked bytes reach the server before any relayed byte.
        let mut buf = [0u8; 6];
        peer_s.read_exact(&mut buf).expect("prefix read");
        assert_eq!(&buf, b"PREFIX");

        peer_c.write_all(b"!").expect("client write");
        peer_s.read_exact(&mut buf[..1]).expect("relayed read");
        assert_eq!(&buf[..1], b"!");

        peer_c.shutdown(Shutdown::Write).expect("half close");
        let mut rest = Vec::new();
        peer_s.read_to_end(&mut rest).expect("server sees eof");
        assert!(rest.is_empty());
        peer_s.shutdown(Shutdown::Write).expect("server close");

        let stats = handle.join().expect("relay thread").expect("relay io");
        assert_eq!(stats.upstream_bytes, 1, "prefix bytes are not counted");
        assert_eq!(stats.downstream_bytes, 0);
    }

    #[test]
    fn relay_peeked_with_an_empty_prefix_relays_directly() {
        let (relay_client, mut peer_c) = tcp_pair();
        let (relay_server, mut peer_s) = tcp_pair();
        with_timeout(&peer_c);
        with_timeout(&peer_s);

        let handle = thread::spawn(move || relay_peeked(Vec::new(), relay_client, relay_server));

        peer_c.write_all(b"abc").expect("client write");
        peer_s.write_all(b"xyz").expect("server write");

        let mut buf = [0u8; 3];
        peer_s.read_exact(&mut buf).expect("server read");
        assert_eq!(&buf, b"abc");
        peer_c.read_exact(&mut buf).expect("client read");
        assert_eq!(&buf, b"xyz");

        peer_c.shutdown(Shutdown::Write).expect("half close");
        peer_s.shutdown(Shutdown::Write).expect("server close");
        let stats = handle.join().expect("relay thread").expect("relay io");
        assert_eq!(stats.upstream_bytes, 3);
        assert_eq!(stats.downstream_bytes, 3);
    }

    #[test]
    fn connect_tls_rejects_empty_sni_before_dialing() {
        // The listener is never dialed: the SNI check fails first.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let err = match connect_tls(addr, "", Duration::from_secs(1)) {
            Err(err) => err,
            Ok(_) => panic!("empty SNI must be rejected"),
        };
        assert!(matches!(err, TlsError::EmptySni), "got {err:?}");
    }

    #[test]
    fn connect_tls_surfaces_connection_failures_as_io_errors() {
        // Bind, note the address, close: dialing it must be refused.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("local addr");
        drop(listener);

        let err = match connect_tls(addr, "localhost", Duration::from_secs(2)) {
            Err(err) => err,
            Ok(_) => panic!("a refused connection cannot succeed"),
        };
        assert!(matches!(err, TlsError::Io(_)), "got {err:?}");
    }

    #[test]
    fn connect_tls_reports_handshake_failure_against_a_plain_server() {
        // A loopback server that accepts but never speaks TLS.
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("local addr");
        let server = thread::spawn(move || {
            let (mut sock, _) = listener.accept().expect("accept");
            let _ = sock.write_all(b"definitely not tls");
            // Hold the connection open until the client gives up. Dropping
            // immediately races FIN with the payload, and rustls can then
            // report UnexpectedEof (Io) instead of a Handshake error.
            let mut sink = [0u8; 1];
            let _ = std::io::Read::read(&mut sock, &mut sink);
        });

        let err = match connect_tls(addr, "localhost", Duration::from_secs(3)) {
            Err(err) => err,
            Ok(_) => panic!("a plain TCP peer cannot complete a TLS handshake"),
        };
        assert!(matches!(err, TlsError::Handshake(_)), "got {err:?}");
        server.join().expect("server thread");
    }
}
