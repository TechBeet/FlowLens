//! Upstream dial helper for the MITM data plane.
//!
//! The WinDivert redirect engine (`flowlens-capture::redirect`) rewrites
//! every outbound TCP packet to port 80/443 into the local MITM listener —
//! except packets whose *source* port lies in [`UPSTREAM_SOURCE_PORTS`].
//! Every dial the service makes on behalf of an intercepted flow must
//! therefore bind inside that segment: otherwise the service's own upstream
//! connections are redirected back into its own listener, and each hop
//! re-forwards the same ClientHello into a new accept — a capture
//! self-loop that stalls every intercepted connection.
//!
//! On Linux the TUN datapath (`flowlens-datapath`) takes over the default
//! route instead; its bypass key is the socket mark [`FLOWLENS_MARK`]
//! (mirrors `FlowLensMark` in `datapath/route.go`): the datapath installs
//! an `ip rule` sending marked lookups around the TUN. Every dial here
//! must therefore carry the mark, or the service's own upstream
//! connections re-enter the TUN and loop. SO_MARK needs CAP_NET_ADMIN —
//! which the TUN engine already requires (TUN device + route takeover),
//! so a marked dial cannot fail in any process able to run this engine;
//! unit tests run unprivileged and tolerate the failure.

use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicU16, Ordering};
use std::time::Duration;

use flowlens_types::UPSTREAM_SOURCE_PORTS;

/// fwmark for the Linux TUN bypass rule (see module docs). Keep in sync
/// with `FlowLensMark` in `datapath/route.go` — both sides of the
/// policy-rule contract.
#[cfg(target_os = "linux")]
pub const FLOWLENS_MARK: u32 = 0x464c_0001;

/// Apply [`FLOWLENS_MARK`] so the dial bypasses the TUN. Failure is
/// tolerated (unit tests lack CAP_NET_ADMIN); with the mark missing the
/// dial may loop through the TUN, but only an unprivileged process —
/// which can never have installed the TUN routes in the first place —
/// can hit that path.
#[cfg(target_os = "linux")]
fn apply_bypass_mark(sock: &socket2::Socket) {
    let _ = sock.set_mark(FLOWLENS_MARK);
}

/// Rotating start offset so concurrent dials spread across the segment
/// instead of all contending for the low end.
static PORT_CURSOR: AtomicU16 = AtomicU16::new(0);

/// Windows `WSAEADDRINUSE`: this (local port, remote 4-tuple) is already
/// taken (typically a TIME_WAIT predecessor) — try the next segment port.
const WSAEADDRINUSE: i32 = 10048;

fn next_base() -> u16 {
    let (start, end) = UPSTREAM_SOURCE_PORTS;
    let span = end - start + 1;
    PORT_CURSOR.fetch_add(1, Ordering::Relaxed) % span
}

/// Connect to `addr`, binding an excluded source port in
/// [`UPSTREAM_SOURCE_PORTS`] for **both** address families: the redirect
/// engine rewrites outbound 80/443 traffic in both families, and the
/// filter's `SrcPort` exclusion is family-agnostic — binding the segment
/// keeps the service's own dials out of the MITM loop regardless of how
/// quickly process attribution catches up.
pub fn connect_upstream(addr: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let (start, end) = UPSTREAM_SOURCE_PORTS;
    let span = end - start + 1;
    let base = next_base();
    let mut last_err = None;
    for i in 0..span {
        let port = start + ((base + i) % span);
        let sock =
            socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
        // Rebind segment ports still in TIME_WAIT; the range is
        // FlowLens-private, so sharing it across our own dials is safe.
        let _ = sock.set_reuse_address(true);
        let local = if addr.is_ipv4() {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))
        } else {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, port))
        };
        if let Err(e) = sock.bind(&socket2::SockAddr::from(local)) {
            last_err = Some(e);
            continue;
        }
        #[cfg(target_os = "linux")]
        apply_bypass_mark(&sock);
        match sock.connect_timeout(&addr.into(), timeout) {
            Ok(()) => return Ok(sock.into()),
            Err(e) if e.raw_os_error() == Some(WSAEADDRINUSE) => {
                last_err = Some(e);
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrInUse,
            "no free MITM upstream source port in 18100-18199",
        )
    }))
}

/// Async twin of [`connect_upstream`] for the tokio HTTP/2 client.
pub async fn connect_upstream_async(
    addr: SocketAddr,
    timeout: Duration,
) -> io::Result<tokio::net::TcpStream> {
    use tokio::net::TcpSocket;

    let (start, end) = UPSTREAM_SOURCE_PORTS;
    let span = end - start + 1;
    let base = next_base();
    let mut last_err = None;
    for i in 0..span {
        let port = start + ((base + i) % span);
        let socket = if addr.is_ipv4() {
            TcpSocket::new_v4()?
        } else {
            TcpSocket::new_v6()?
        };
        let _ = socket.set_reuseaddr(true);
        let local = if addr.is_ipv4() {
            SocketAddr::from((Ipv4Addr::UNSPECIFIED, port))
        } else {
            SocketAddr::from((Ipv6Addr::UNSPECIFIED, port))
        };
        if let Err(e) = socket.bind(local) {
            last_err = Some(e);
            continue;
        }
        #[cfg(target_os = "linux")]
        apply_bypass_mark(&socket2::SockRef::from(&socket));
        match tokio::time::timeout(timeout, socket.connect(addr)).await {
            Ok(Ok(stream)) => return Ok(stream),
            Ok(Err(e)) if e.raw_os_error() == Some(WSAEADDRINUSE) => {
                last_err = Some(e);
                continue;
            }
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "upstream connect timed out",
                ));
            }
        }
    }
    Err(last_err.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::AddrInUse,
            "no free MITM upstream source port in 18100-18199",
        )
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    #[test]
    fn connect_upstream_binds_excluded_segment_port_for_ipv6() {
        let listener = TcpListener::bind("[::1]:0").expect("v6 listener");
        let addr = listener.local_addr().expect("listener addr");
        let mut client = connect_upstream(addr, Duration::from_secs(5)).expect("v6 connect");
        let local = client.local_addr().expect("local addr");
        let (start, end) = UPSTREAM_SOURCE_PORTS;
        assert!(
            (start..=end).contains(&local.port()),
            "v6 upstream dial must bind the excluded source-port segment, got {}",
            local.port()
        );
        // End-to-end probe over the bound socket.
        let mut buf = [0u8; 1];
        client.write_all(&[0xAB]).expect("send");
        listener
            .accept()
            .and_then(|(mut s, _)| s.read(&mut buf))
            .expect("echo");
        assert_eq!(
            buf[0], 0xAB,
            "payload round-tripped over the bound v6 socket"
        );
    }

    #[test]
    fn connect_upstream_binds_excluded_segment_port() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let addr = listener.local_addr().expect("addr");
        let mut client = connect_upstream(addr, Duration::from_secs(5)).expect("connect");
        let local = client.local_addr().expect("local addr");
        let (start, end) = UPSTREAM_SOURCE_PORTS;
        assert!(
            (start..=end).contains(&local.port()),
            "source port {} outside excluded segment {start}-{end}",
            local.port()
        );

        let (mut server, _) = listener.accept().expect("accept");
        server.write_all(b"ping").expect("write");
        let mut buf = [0u8; 4];
        client.read_exact(&mut buf).expect("read");
        assert_eq!(&buf, b"ping");
    }

    #[test]
    fn connect_upstream_async_binds_excluded_segment_port() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
        let addr = listener.local_addr().expect("addr");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let mut client = rt
            .block_on(connect_upstream_async(addr, Duration::from_secs(5)))
            .expect("connect");
        let local = client.local_addr().expect("local addr");
        let (start, end) = UPSTREAM_SOURCE_PORTS;
        assert!(
            (start..=end).contains(&local.port()),
            "source port {} outside excluded segment {start}-{end}",
            local.port()
        );

        let (mut server, _) = listener.accept().expect("accept");
        server.write_all(b"ping").expect("write");
        let mut buf = [0u8; 4];
        rt.block_on(async {
            use tokio::io::AsyncReadExt;
            client.read_exact(&mut buf).await.expect("read");
        });
        assert_eq!(&buf, b"ping");
    }
}
