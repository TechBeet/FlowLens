//! TUN + `smoltcp` user-space capture data plane (ADR 0013).
//!
//! Replaces the retired `netfilter2.sys` reverse-engineered client and the
//! self-written WFP driver with a permissive, cross-platform, proxy-free
//! capture backend:
//!
//! * a TUN virtual NIC (`wintun` on Windows, `/dev/net/tun` on Linux, `utun` on
//!   macOS) captures every outbound IP packet without a system proxy;
//! * a `smoltcp` user-space TCP/IP stack terminates TCP and yields ordered
//!   byte streams carrying the original five-tuple metadata.
//!
//! The streams are handed to the MITM / parser layers unchanged. See
//! `docs/M9_TUN_SMOLTCP_MIGRATION.md` for the full integration plan.

pub mod device;
pub mod net;
pub mod relay;
pub mod route;
pub mod stack;

pub use device::{TunConfig, TunDevice, TunError};
pub use net::TunStack;
pub use relay::{pump_once, RelayCounters};
pub use route::{RouteConfig, RouteError, TunRoute};
pub use stack::TunPhy;
