//! Bidirectional byte relay between a `smoltcp` TCP socket and an outbound OS socket.
//!
//! Once a [`TunStack`](crate::TunStack) listener accepts a connection, the
//! bytes flowing between the client and the real destination are relayed
//! through the user-space stack: the smoltcp socket is one end, a normal
//! [`std::net::TcpStream`] to the origin is the other.

use std::io::{self, Read, Write};
use std::net::TcpStream;

use smoltcp::socket::tcp::Socket as TcpSocket;

/// Counters for one relay pump round.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RelayCounters {
    /// Bytes moved smoltcp-socket → outbound.
    pub to_outbound: usize,
    /// Bytes moved outbound → smoltcp-socket.
    pub to_socket: usize,
    /// Either side reached EOF.
    pub closed: bool,
}

/// Pump one round of bidirectional traffic.
///
/// Call this from the same loop that drives [`crate::TunStack::poll`], so the
/// smoltcp socket has fresh receive capacity. `outbound` should be non-blocking
/// so a slow direction cannot stall the other. Returns an error only for fatal
/// outbound I/O failures; a `WouldBlock` on either side is not an error.
pub fn pump_once(
    sock: &mut TcpSocket<'_>,
    outbound: &mut TcpStream,
    up_buf: &mut [u8],
    down_buf: &mut [u8],
) -> io::Result<RelayCounters> {
    let mut c = RelayCounters::default();

    // smoltcp (client) -> outbound (origin).
    if sock.can_recv() {
        match sock.recv_slice(up_buf) {
            Ok(0) => c.closed = true,
            Ok(n) => {
                outbound.write_all(&up_buf[..n])?;
                c.to_outbound += n;
            }
            Err(_) => {
                // WouldBlock / no fresh data yet: handled on a later pump.
            }
        }
    }

    // outbound (origin) -> smoltcp (client).
    match outbound.read(down_buf) {
        Ok(0) => c.closed = true,
        Ok(n) => {
            let _ = sock.send_slice(&down_buf[..n]);
            c.to_socket += n;
        }
        Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
        Err(e) => return Err(e),
    }

    Ok(c)
}
