//! `smoltcp` interface wrapper: user-space TCP termination and an accept loop.
//!
//! A [`TunStack`] owns the [`TunPhy`] device, a [`smoltcp::iface::Interface`]
//! and a socket set. Callers create listening sockets, then repeatedly call
//! [`TunStack::poll`] to drive the stack; a listener that leaves `LISTEN` while
//! staying open has accepted a connection (smoltcp has no explicit backlog).

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
use smoltcp::socket::tcp::{Socket as TcpSocket, SocketBuffer};
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{HardwareAddress, IpCidr, Ipv4Address};

use crate::device::TunDevice;
use crate::stack::TunPhy;

/// User-space TCP stack wrapping a TUN device.
pub struct TunStack {
    phy: TunPhy,
    iface: Interface,
    sockets: SocketSet<'static>,
    now: Instant,
}

impl TunStack {
    /// Build a stack on `dev`, assigning `addr`/`prefix_len` to the interface.
    pub fn new(dev: TunDevice, addr: Ipv4Address, prefix_len: u8) -> Self {
        let mut phy = TunPhy::new(dev);
        let now = Instant::from_millis(0);
        let mut iface = Interface::new(Config::new(HardwareAddress::Ip), &mut phy, now);
        let cidr = IpCidr::new(addr.into(), prefix_len);
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(cidr);
        });
        Self {
            phy,
            iface,
            sockets: SocketSet::new(vec![]),
            now,
        }
    }

    /// Add a listening TCP socket on `port`. Returns its handle.
    pub fn listen(&mut self, port: u16) -> SocketHandle {
        let mut sock = TcpSocket::new(
            SocketBuffer::new(vec![0u8; 64 * 1024]),
            SocketBuffer::new(vec![0u8; 64 * 1024]),
        );
        let _ = sock.listen(port);
        self.sockets.add(sock)
    }

    /// Drive the stack once: pump ingress from the TUN device and flush egress.
    pub fn poll(&mut self) {
        self.now += Duration::from_millis(1);
        self.iface.poll(self.now, &mut self.phy, &mut self.sockets);
    }

    /// True once a listener has accepted a connection (left `LISTEN`, still open).
    pub fn is_accepted(&self, handle: SocketHandle) -> bool {
        let sock: &TcpSocket<'_> = self.sockets.get(handle);
        !sock.is_listening() && sock.is_open()
    }

    /// Borrow an accepted socket by handle.
    pub fn socket(&self, handle: SocketHandle) -> &TcpSocket<'_> {
        self.sockets.get(handle)
    }

    /// Mutable borrow of an accepted socket.
    pub fn socket_mut(&mut self, handle: SocketHandle) -> &mut TcpSocket<'static> {
        self.sockets.get_mut(handle)
    }
}
