//! TUN virtual-NIC creation and raw IP packet I/O.
//!
//! The device operates at L3 (IP layer): reads return whole IP packets the
//! kernel routed into the interface, and writes inject whole IP packets back.
//! Platform backends come from the `tun` crate (`wintun` on Windows,
//! `/dev/net/tun` on Linux, `utun` on macOS).

use std::net::Ipv4Addr;
use thiserror::Error;
use tun::{Configuration, Layer};

/// Configuration for opening a TUN device.
#[derive(Debug, Clone)]
pub struct TunConfig {
    /// Optional interface name (`utunN` form on macOS).
    pub name: Option<String>,
    /// Address assigned to the interface. `None` leaves it unset.
    pub address: Option<Ipv4Addr>,
    /// Netmask for `address`.
    pub netmask: Option<Ipv4Addr>,
    /// IP-layer MTU. Defaults to the platform `tun` default.
    pub mtu: u16,
}

impl Default for TunConfig {
    fn default() -> Self {
        Self {
            name: None,
            address: Some(Ipv4Addr::new(10, 0, 0, 1)),
            netmask: Some(Ipv4Addr::new(255, 255, 255, 0)),
            mtu: tun::DEFAULT_MTU,
        }
    }
}

/// Errors from TUN device setup.
#[derive(Debug, Error)]
pub enum TunError {
    #[error("create tun device: {0}")]
    Create(#[from] tun::Error),
    #[error("tun device has no interface name")]
    Unnamed,
}

/// An opened L3 TUN device.
pub struct TunDevice {
    inner: tun::Device,
    mtu: u16,
}

impl TunDevice {
    /// Open and bring up a TUN device from `cfg`.
    pub fn open(cfg: &TunConfig) -> Result<Self, TunError> {
        let mut c = Configuration::default();
        c.layer(Layer::L3);
        c.mtu(cfg.mtu);
        if let Some(name) = &cfg.name {
            c.tun_name(name);
        }
        if let Some(addr) = cfg.address {
            c.address(addr.to_string());
        }
        if let Some(netmask) = cfg.netmask {
            c.netmask(netmask.to_string());
        }
        c.up();
        let inner = tun::create(&c)?;
        Ok(Self {
            inner,
            mtu: cfg.mtu,
        })
    }

    /// Interface name as reported by the OS.
    pub fn name(&self) -> Result<String, TunError> {
        use tun::AbstractDevice;
        self.inner.tun_name().map_err(TunError::Create)
    }

    /// IP-layer MTU this device was opened with.
    pub fn mtu(&self) -> u16 {
        self.mtu
    }

    /// Read one raw IP packet, blocking until one arrives.
    pub fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        std::io::Read::read(&mut self.inner, buf)
    }

    /// Write one raw IP packet into the device (towards the host).
    pub fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        std::io::Write::write(&mut self.inner, buf)
    }
}
