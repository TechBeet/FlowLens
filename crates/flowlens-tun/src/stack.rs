//! `smoltcp` device adapter: exposes a [`TunDevice`] as a [`smoltcp::phy::Device`].
//!
//! `smoltcp` drives the stack through a token-based [`Device`] trait; this
//! module adapts the blocking `read`/`write` of the TUN device to that trait
//! so a [`smoltcp::iface::Interface`] can terminate TCP directly in user space.

use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::time::Instant;

use crate::device::TunDevice;

/// [`smoltcp::phy::Device`] backed by an L3 TUN device.
pub struct TunPhy {
    dev: TunDevice,
    rx_buf: Vec<u8>,
    tx_buf: Vec<u8>,
}

impl TunPhy {
    /// Wrap an opened TUN device. Buffers are sized to the device MTU.
    pub fn new(dev: TunDevice) -> Self {
        let mtu = dev.mtu().max(1500) as usize;
        Self {
            dev,
            rx_buf: vec![0u8; mtu],
            tx_buf: vec![0u8; mtu],
        }
    }

    /// Borrow the underlying TUN device (e.g. for interface name / metadata).
    pub fn device(&self) -> &TunDevice {
        &self.dev
    }
}

impl Device for TunPhy {
    type RxToken<'a>
        = TunRxToken<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = TunTxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let n = match self.dev.read(&mut self.rx_buf) {
            Ok(n) => n,
            Err(_) => return None,
        };
        let rx = TunRxToken {
            buf: &self.rx_buf[..n],
        };
        let tx = TunTxToken {
            dev: &mut self.dev,
            buf: &mut self.tx_buf,
        };
        Some((rx, tx))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(TunTxToken {
            dev: &mut self.dev,
            buf: &mut self.tx_buf,
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.rx_buf.len();
        caps.max_burst_size = Some(1);
        // TUN sits at L3 with no offload; let smoltcp compute/verify checksums.
        caps.checksum = ChecksumCapabilities::ignored();
        caps
    }
}

/// Receive token: hands out the bytes of one received IP packet.
pub struct TunRxToken<'a> {
    buf: &'a [u8],
}

impl RxToken for TunRxToken<'_> {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(self.buf)
    }
}

/// Transmit token: lets smoltcp fill a buffer, then writes it to the TUN device.
pub struct TunTxToken<'a> {
    dev: &'a mut TunDevice,
    buf: &'a mut [u8],
}

impl TxToken for TunTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let Self { dev, buf } = self;
        let r = f(&mut buf[..len]);
        let _ = dev.write(&buf[..len]);
        r
    }
}
