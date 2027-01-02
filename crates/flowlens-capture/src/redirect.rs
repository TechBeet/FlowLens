//! Transparent TCP/UDP redirect for WinDivert (no-proxy interception).
//!
//! This module implements the packet-level NAT that lets FlowLens decrypt
//! traffic without a system proxy:
//!
//! 1. Outbound TCP SYN packets (all ports by default, or only 80/443 when
//!    `capture_all_ports` is off; loopback included unless
//!    `capture_loopback` is off) are rewritten so their destination becomes
//!    the local MITM listener (`<routable_local_ip>:<mitm_port>`). The
//!    original server address is remembered per client endpoint in both the
//!    local flow table and the shared [`FlowOrigins`] map consumed by the
//!    MITM listener.
//! 2. The MITM listener terminates TLS (or parses plain HTTP) and forwards
//!    the plaintext to the real upstream server using source ports in
//!    `18100..=18199`.
//! 3. Response packets from the MITM listener (source port == mitm_port) are
//!    rewritten so their source becomes the original server address, keeping
//!    the client's TCP state machine consistent.
//! 4. UDP 443 (QUIC) is optionally dropped for non-proxy processes so
//!    browsers/apps fall back to TCP 443 where they can be decrypted; proxy
//!    processes and unattributed datagrams are never dropped.
//!
//! Packets that do not match any rule are re-injected unchanged, so all
//! other traffic is unaffected. Only a TCP SYN without ACK can start a new
//! intercepted flow: mid-stream packets of a connection opened before the
//! capture handle (or on the other side of a loopback pair) pass through.

use std::collections::HashMap;
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use flowlens_types::{empty_origins, normalize_client_addr, FlowOrigins};

use crate::engine::EngineError;
use crate::windivert::{
    dll_search_dir, map_open_error, WinDivertAddress, WinDivertApi, ADDR_FLAG_CHECKSUMS,
    ADDR_FLAG_LOOPBACK, ADDR_FLAG_OUTBOUND, INVALID_HANDLE, LAYER_NETWORK, MTU_MAX,
    PARAM_QUEUE_LENGTH, PARAM_QUEUE_TIME, SHUTDOWN_BOTH,
};

extern "system" {
    fn GetLastError() -> u32;
}

/// Upstream source-port segment reserved for the MITM listener's own
/// connections to real servers. The WinDivert filter and the packet rewrite
/// both exclude it so the MITM never redirects its own upstream traffic.
/// Canonical definition lives in `flowlens-types` next to the dial-side
/// binding (`flowlens-tls::upstream`) so both ends share one value.
pub use flowlens_types::UPSTREAM_SOURCE_PORTS;

const IPV4_DST_OFFSET: usize = 16;
const IPV4_SRC_OFFSET: usize = 12;
const IPV4_PROTO_OFFSET: usize = 9;
const TCP_FLAGS_OFFSET_BASE: usize = 13;
const TCP_FIN: u8 = 0x01;
const TCP_SYN: u8 = 0x02;
const TCP_RST: u8 = 0x04;
const TCP_ACK: u8 = 0x10;
const IPPROTO_TCP: u8 = 6;
const IPPROTO_UDP: u8 = 17;
const QUIC_DST_PORT: u16 = 443;
/// Flow table idle TTL (60s): entries (and their origins) are swept lazily
/// when no traffic touches them for this long.
const FLOW_TTL: Duration = Duration::from_secs(60);
const ERROR_NO_DATA: u32 = 232;

// IPv6 header offsets (RFC 2460): no IHL field, fixed 40-byte header.
const IPV6_NEXT_HEADER_OFFSET: usize = 6;
const IPV6_SRC_OFFSET: usize = 8;
const IPV6_DST_OFFSET: usize = 24;
const IPV6_HEADER_LEN: usize = 40;

/// Runtime options of the redirect engine, derived from [`CaptureConfig`]
/// plus the shared QUIC counters that are surfaced through `CaptureStats`.
///
/// [`CaptureConfig`]: flowlens_types::CaptureConfig
#[derive(Clone)]
pub struct RedirectOptions {
    /// Capture every outbound TCP port (true) or only 80/443 (false).
    pub capture_all_ports: bool,
    /// Also redirect loopback (`127.0.0.1` / `::1`) traffic.
    pub capture_loopback: bool,
    /// Drop non-proxy UDP 443 (QUIC) to force a TCP fallback.
    pub block_quic: bool,
    /// Packets dropped by the QUIC policy.
    pub quic_blocked: Arc<AtomicU64>,
    /// UDP 443 packets left untouched by the QUIC policy.
    pub quic_skipped: Arc<AtomicU64>,
}

impl Default for RedirectOptions {
    fn default() -> Self {
        Self {
            capture_all_ports: true,
            capture_loopback: true,
            block_quic: true,
            quic_blocked: Arc::new(AtomicU64::new(0)),
            quic_skipped: Arc::new(AtomicU64::new(0)),
        }
    }
}

/// What the caller must do with a packet after [`rewrite_packet`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketAction {
    /// Re-inject the packet unchanged.
    Pass,
    /// The packet was modified in place: recompute checksums and re-inject.
    Rewrite,
    /// Drop the packet (do not re-inject).
    Drop,
}

/// Resolve the primary routable IPv4 address of this machine (the local NIC
/// IP, not 127.0.0.1). WinDivert-redirected packets arrive at the NIC IP, so
/// the MITM listener must bind 0.0.0.0 and redirect here rather than loopback.
pub fn routable_local_ip() -> Ipv4Addr {
    let probe = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 80);
    if let Ok(sock) = std::net::UdpSocket::bind("0.0.0.0:0") {
        if sock.connect(probe).is_ok() {
            if let Ok(local) = sock.local_addr() {
                if let IpAddr::V4(ip) = local.ip() {
                    if !ip.is_loopback() && !ip.is_unspecified() {
                        return ip;
                    }
                }
            }
        }
    }
    Ipv4Addr::LOCALHOST
}

/// Resolve a routable global IPv6 address (the NIC's non-link-local IPv6).
/// Used as the redirect target for IPv6 client→server SYN packets so the MITM
/// listener can receive them. Returns `None` when the host has no global IPv6.
pub fn routable_local_ipv6() -> Option<Ipv6Addr> {
    let probe = SocketAddr::new(
        IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0, 0, 0, 0, 0, 0x1111)),
        80,
    );
    let sock = std::net::UdpSocket::bind("[::]:0").ok()?;
    if sock.connect(probe).is_err() {
        return None;
    }
    let local = sock.local_addr().ok()?;
    if let IpAddr::V6(ip) = local.ip() {
        // Exclude loopback, link-local (fe80::/10) and unspecified.
        if !ip.is_loopback()
            && !ip.is_unspecified()
            && !ip.segments()[0].to_be_bytes()[0..2].eq(&[0xfe, 0x80])
        {
            return Some(ip);
        }
    }
    None
}

/// Build the WinDivert filter expression for the current redirect options.
///
/// Positive predicates only (`outbound and (...)`, no `not`): WinDivert
/// rejects `not` combined with a bare `tcp` predicate with
/// ERROR_INVALID_PARAMETER (87). WinDivert 2.2 presents loopback packets as
/// **outbound-only** copies, so the outbound clause also matches loopback
/// traffic; listener→client packets are matched by `tcp.SrcPort ==
/// mitm_port`; the MITM's own upstream dials (`18100..=18199`) are excluded.
/// UDP 443 is only included when the QUIC policy is enabled (disabled means
/// "never touch UDP").
pub fn build_filter(mitm_port: u16, options: &RedirectOptions) -> String {
    let lo = UPSTREAM_SOURCE_PORTS.0;
    let hi = UPSTREAM_SOURCE_PORTS.1;
    let outbound_clause = if options.capture_all_ports {
        format!("(tcp.SrcPort < {lo} or tcp.SrcPort > {hi})")
    } else {
        format!(
            "(tcp.DstPort == 80 or tcp.DstPort == 443) and (tcp.SrcPort < {lo} or tcp.SrcPort > {hi})"
        )
    };
    let mut filter =
        format!("(tcp and ((outbound and {outbound_clause}) or tcp.SrcPort == {mitm_port}))");
    if options.block_quic {
        filter.push_str(&format!(
            " or (udp and udp.DstPort == 443 and (udp.SrcPort < {lo} or udp.SrcPort > {hi}))"
        ));
    }
    filter
}

/// Compute the `WINDIVERT_ADDRESS.flags` word for a re-injected packet.
///
/// Stale checksum-valid bits are always cleared: otherwise
/// `WinDivertHelperCalcChecksums` keeps the pre-rewrite checksums (loopback
/// responses arrive with all three bits set). Listener→client responses
/// destined to a non-loopback client are converted from the outbound
/// listener send into an inbound packet from the original server. Responses
/// captured as loopback packets (the received `Loopback` flag is set) stay
/// outbound+loopback: WinDivert 2.2 loopback is outbound-only, so re-injecting
/// them as inbound would fail.
pub(crate) fn reinject_flags(flags: u32, from_listener: bool, was_loopback: bool) -> u32 {
    let mut out = flags & !ADDR_FLAG_CHECKSUMS;
    if from_listener && !was_loopback {
        out &= !(ADDR_FLAG_OUTBOUND | ADDR_FLAG_LOOPBACK);
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowEntry {
    /// Original server address (IPv4 or IPv6) that the client was connecting to.
    pub server: SocketAddr,
    /// Hijack decision taken once at the opening SYN: known proxy / own
    /// process / whitelist rejection entries stay `false` and never rewrite.
    pub intercept: bool,
    /// Original client endpoint (used to remove the shared origin on cleanup).
    client: SocketAddr,
    last_seen: Instant,
}

impl FlowEntry {
    fn new(server: SocketAddr, client: SocketAddr, intercept: bool) -> Self {
        Self {
            server,
            intercept,
            client,
            last_seen: Instant::now(),
        }
    }

    fn touch(&mut self) {
        self.last_seen = Instant::now();
    }
}

/// Per-flow redirect table: (client source address, client source port) -> entry.
/// Key is the raw 16-byte IPv6 address (IPv4 addresses are mapped into IPv4-mapped IPv6).
pub type FlowTable = HashMap<([u8; 16], u16), FlowEntry>;

#[inline]
fn in_upstream_range(port: u16) -> bool {
    port >= UPSTREAM_SOURCE_PORTS.0 && port <= UPSTREAM_SOURCE_PORTS.1
}

/// Normalize any source address (IPv4 or IPv6) into a 16-byte key.
fn ip_to_key(addr: IpAddr) -> [u8; 16] {
    match addr {
        IpAddr::V4(v4) => {
            let mut key = [0u8; 16];
            // IPv4-mapped IPv6: ::ffff:a.b.c.d
            key[10] = 0xff;
            key[11] = 0xff;
            key[12..16].copy_from_slice(&v4.octets());
            key
        }
        IpAddr::V6(v6) => v6.octets(),
    }
}

fn origin_insert(origins: &FlowOrigins, client: SocketAddr, server: SocketAddr) {
    if let Ok(mut map) = origins.lock() {
        map.insert(normalize_client_addr(client), server);
    }
}

fn origin_remove(origins: &FlowOrigins, client: SocketAddr) {
    if let Ok(mut map) = origins.lock() {
        map.remove(&normalize_client_addr(client));
    }
}

/// Lazily expire idle flows and drop their shared origin entries so the map
/// stays bounded alongside the flow table.
fn sweep_expired(flows: &mut FlowTable, origins: &FlowOrigins) {
    let now = Instant::now();
    let mut expired: Vec<SocketAddr> = Vec::new();
    flows.retain(|_, entry| {
        let keep = now.saturating_duration_since(entry.last_seen) < FLOW_TTL;
        if !keep {
            expired.push(normalize_client_addr(entry.client));
        }
        keep
    });
    if !expired.is_empty() {
        if let Ok(mut map) = origins.lock() {
            for client in expired {
                map.remove(&client);
            }
        }
    }
}

/// Rewrite a bare IPv4/IPv6 TCP or UDP packet in place according to the
/// redirect rules. Callers act on the returned [`PacketAction`].
#[allow(clippy::too_many_arguments)]
pub fn rewrite_packet(
    data: &mut [u8],
    mitm_port: u16,
    target_v4: Ipv4Addr,
    target_v6: Option<Ipv6Addr>,
    flows: &mut FlowTable,
    origins: &FlowOrigins,
    exempt: &mut crate::exempt::ProxyExemption,
    options: &RedirectOptions,
) -> PacketAction {
    if data.is_empty() {
        return PacketAction::Pass;
    }
    let version = data[0] >> 4;
    match version {
        4 => rewrite_ipv4(data, mitm_port, target_v4, flows, origins, exempt, options),
        6 => match target_v6 {
            Some(v6) => rewrite_ipv6(data, mitm_port, v6, flows, origins, exempt, options),
            None => PacketAction::Pass,
        },
        _ => PacketAction::Pass,
    }
}

#[allow(clippy::too_many_arguments)]
fn rewrite_ipv4(
    data: &mut [u8],
    mitm_port: u16,
    target_ip: Ipv4Addr,
    flows: &mut FlowTable,
    origins: &FlowOrigins,
    exempt: &mut crate::exempt::ProxyExemption,
    options: &RedirectOptions,
) -> PacketAction {
    if data.len() < 20 {
        return PacketAction::Pass;
    }
    let ihl = ((data[0] & 0x0f) as usize) * 4;
    if ihl < 20 || data.len() < ihl + 8 {
        return PacketAction::Pass;
    }
    let proto = data[IPV4_PROTO_OFFSET];
    if proto != IPPROTO_TCP && proto != IPPROTO_UDP {
        return PacketAction::Pass;
    }

    let src_ip = Ipv4Addr::new(data[12], data[13], data[14], data[15]);
    let dst_ip = Ipv4Addr::new(data[16], data[17], data[18], data[19]);
    let src_port = u16::from_be_bytes([data[ihl], data[ihl + 1]]);
    let dst_port = u16::from_be_bytes([data[ihl + 2], data[ihl + 3]]);

    if proto == IPPROTO_UDP {
        return handle_udp(
            IpAddr::V4(src_ip),
            IpAddr::V4(dst_ip),
            src_port,
            dst_port,
            exempt,
            options,
        );
    }
    if data.len() < ihl + 20 {
        return PacketAction::Pass;
    }
    let flags_offset = ihl + TCP_FLAGS_OFFSET_BASE;
    let flags = data.get(flags_offset).copied().unwrap_or(0);
    rewrite_tcp_v4(
        data,
        ihl,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        flags,
        mitm_port,
        target_ip,
        flows,
        origins,
        exempt,
        options,
    )
}

#[allow(clippy::too_many_arguments)]
fn rewrite_tcp_v4(
    data: &mut [u8],
    ihl: usize,
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    flags: u8,
    mitm_port: u16,
    target_ip: Ipv4Addr,
    flows: &mut FlowTable,
    origins: &FlowOrigins,
    exempt: &mut crate::exempt::ProxyExemption,
    options: &RedirectOptions,
) -> PacketAction {
    // MITM upstream connections: never redirect (no capture loop).
    if in_upstream_range(src_port) {
        return PacketAction::Pass;
    }
    let fin_rst = flags & (TCP_FIN | TCP_RST) != 0;
    let syn_without_ack = flags & TCP_SYN != 0 && flags & TCP_ACK == 0;

    let port_allowed = options.capture_all_ports || dst_port == 80 || dst_port == 443;
    let loopback_allowed =
        options.capture_loopback || (!src_ip.is_loopback() && !dst_ip.is_loopback());

    // Outbound client -> server: redirect to the MITM listener. Direct
    // connections to the listener port are passed through untouched.
    if port_allowed
        && loopback_allowed
        && dst_ip != target_ip
        && src_port != mitm_port
        && dst_port != mitm_port
    {
        let client = SocketAddr::new(IpAddr::V4(src_ip), src_port);
        let server = SocketAddr::new(IpAddr::V4(dst_ip), dst_port);
        let key = (ip_to_key(IpAddr::V4(src_ip)), src_port);

        let mut origin_dirty = false;
        let intercept = if let Some(entry) = flows.get_mut(&key) {
            entry.touch();
            if entry.server != server {
                entry.server = server;
                origin_dirty = true;
            }
            entry.intercept
        } else if !syn_without_ack {
            // A mid-stream packet with no flow entry belongs to a connection
            // that predates the capture (or to the other direction of a
            // loopback pair): never hijack it mid-connection.
            sweep_expired(flows, origins);
            return PacketAction::Pass;
        } else {
            // Whitelist hijack decision: known proxy tunnels (Clash/mihomo/…)
            // and FlowLens itself are always left untouched; a passive config
            // means "capture off". Resolved once per new flow.
            let intercept = exempt.should_intercept(client);
            flows.insert(key, FlowEntry::new(server, client, intercept));
            origin_dirty = true;
            intercept
        };
        if !intercept {
            if fin_rst {
                flows.remove(&key);
            }
            return PacketAction::Pass;
        }
        if origin_dirty {
            origin_insert(origins, client, server);
        }
        // Loopback flows must be redirected to the loopback listener address:
        // Windows drops loopback-source packets whose destination is a NIC IP
        // (e.g. 127.0.0.1 -> 192.168.x.x is a martian packet), while
        // 127.0.0.1 -> 127.0.0.1:mitm_port is delivered to the dual-stack
        // listener. Non-loopback flows keep using the routable local IP.
        let redirect_ip = if src_ip.is_loopback() || dst_ip.is_loopback() {
            Ipv4Addr::LOCALHOST
        } else {
            target_ip
        };
        data[IPV4_DST_OFFSET..IPV4_DST_OFFSET + 4].copy_from_slice(&redirect_ip.octets());
        data[ihl + 2..ihl + 4].copy_from_slice(&mitm_port.to_be_bytes());
        return PacketAction::Rewrite;
    }

    // MITM listener -> client: restore the original server address. Works for
    // loopback clients too (their listener responses arrive from 127.0.0.1).
    if src_port == mitm_port && (src_ip == target_ip || src_ip.is_loopback()) {
        let client = SocketAddr::new(IpAddr::V4(dst_ip), dst_port);
        let key = (ip_to_key(IpAddr::V4(dst_ip)), dst_port);
        if let Some(entry) = flows.get_mut(&key) {
            entry.touch();
            if !entry.intercept {
                return PacketAction::Pass;
            }
            let server = entry.server;
            let IpAddr::V4(srv) = server.ip() else {
                return PacketAction::Pass;
            };
            data[IPV4_SRC_OFFSET..IPV4_SRC_OFFSET + 4].copy_from_slice(&srv.octets());
            data[ihl..ihl + 2].copy_from_slice(&server.port().to_be_bytes());
            if fin_rst {
                flows.remove(&key);
                origin_remove(origins, client);
            }
            return PacketAction::Rewrite;
        }
        return PacketAction::Pass;
    }

    // TTL sweep keeps the table bounded without a background thread.
    sweep_expired(flows, origins);
    PacketAction::Pass
}

#[allow(clippy::too_many_arguments)]
fn rewrite_ipv6(
    data: &mut [u8],
    mitm_port: u16,
    target_ip: Ipv6Addr,
    flows: &mut FlowTable,
    origins: &FlowOrigins,
    exempt: &mut crate::exempt::ProxyExemption,
    options: &RedirectOptions,
) -> PacketAction {
    if data.len() < IPV6_HEADER_LEN + 8 {
        return PacketAction::Pass;
    }
    let proto = data[IPV6_NEXT_HEADER_OFFSET];
    if proto != IPPROTO_TCP && proto != IPPROTO_UDP {
        return PacketAction::Pass;
    }

    let mut src_bytes = [0u8; 16];
    src_bytes.copy_from_slice(&data[IPV6_SRC_OFFSET..IPV6_SRC_OFFSET + 16]);
    let mut dst_bytes = [0u8; 16];
    dst_bytes.copy_from_slice(&data[IPV6_DST_OFFSET..IPV6_DST_OFFSET + 16]);
    let src_ip = Ipv6Addr::from(src_bytes);
    let dst_ip = Ipv6Addr::from(dst_bytes);

    // TCP/UDP ports are right after the fixed 40-byte IPv6 header.
    let tcp_off = IPV6_HEADER_LEN;
    let src_port = u16::from_be_bytes([data[tcp_off], data[tcp_off + 1]]);
    let dst_port = u16::from_be_bytes([data[tcp_off + 2], data[tcp_off + 3]]);

    if proto == IPPROTO_UDP {
        return handle_udp(
            IpAddr::V6(src_ip),
            IpAddr::V6(dst_ip),
            src_port,
            dst_port,
            exempt,
            options,
        );
    }
    if data.len() < IPV6_HEADER_LEN + 20 {
        return PacketAction::Pass;
    }
    let flags_offset = tcp_off + TCP_FLAGS_OFFSET_BASE;
    let flags = data.get(flags_offset).copied().unwrap_or(0);
    rewrite_tcp_v6(
        data,
        tcp_off,
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        flags,
        mitm_port,
        target_ip,
        flows,
        origins,
        exempt,
        options,
    )
}

#[allow(clippy::too_many_arguments)]
fn rewrite_tcp_v6(
    data: &mut [u8],
    tcp_off: usize,
    src_ip: Ipv6Addr,
    dst_ip: Ipv6Addr,
    src_port: u16,
    dst_port: u16,
    flags: u8,
    mitm_port: u16,
    target_ip: Ipv6Addr,
    flows: &mut FlowTable,
    origins: &FlowOrigins,
    exempt: &mut crate::exempt::ProxyExemption,
    options: &RedirectOptions,
) -> PacketAction {
    // MITM upstream connections: never redirect.
    if in_upstream_range(src_port) {
        return PacketAction::Pass;
    }
    let fin_rst = flags & (TCP_FIN | TCP_RST) != 0;
    let syn_without_ack = flags & TCP_SYN != 0 && flags & TCP_ACK == 0;

    let port_allowed = options.capture_all_ports || dst_port == 80 || dst_port == 443;
    let loopback_allowed =
        options.capture_loopback || (!src_ip.is_loopback() && !dst_ip.is_loopback());

    // Outbound client -> server: redirect to the MITM listener. Direct
    // connections to the listener port are passed through untouched.
    if port_allowed
        && loopback_allowed
        && dst_ip != target_ip
        && src_port != mitm_port
        && dst_port != mitm_port
    {
        let client = SocketAddr::new(IpAddr::V6(src_ip), src_port);
        let server = SocketAddr::new(IpAddr::V6(dst_ip), dst_port);
        let key = (ip_to_key(IpAddr::V6(src_ip)), src_port);

        let mut origin_dirty = false;
        let intercept = if let Some(entry) = flows.get_mut(&key) {
            entry.touch();
            if entry.server != server {
                entry.server = server;
                origin_dirty = true;
            }
            entry.intercept
        } else if !syn_without_ack {
            sweep_expired(flows, origins);
            return PacketAction::Pass;
        } else {
            let intercept = exempt.should_intercept(client);
            flows.insert(key, FlowEntry::new(server, client, intercept));
            origin_dirty = true;
            intercept
        };
        if !intercept {
            if fin_rst {
                flows.remove(&key);
            }
            return PacketAction::Pass;
        }
        if origin_dirty {
            origin_insert(origins, client, server);
        }
        // Loopback flows go to the loopback listener (::1), never to the
        // routable NIC address (see rewrite_tcp_v4 for the rationale).
        let redirect_ip = if src_ip.is_loopback() || dst_ip.is_loopback() {
            Ipv6Addr::LOCALHOST
        } else {
            target_ip
        };
        data[IPV6_DST_OFFSET..IPV6_DST_OFFSET + 16].copy_from_slice(&redirect_ip.octets());
        data[tcp_off + 2..tcp_off + 4].copy_from_slice(&mitm_port.to_be_bytes());
        return PacketAction::Rewrite;
    }

    // MITM listener -> client: restore the original server address.
    if src_port == mitm_port && (src_ip == target_ip || src_ip.is_loopback()) {
        let client = SocketAddr::new(IpAddr::V6(dst_ip), dst_port);
        let key = (ip_to_key(IpAddr::V6(dst_ip)), dst_port);
        if let Some(entry) = flows.get_mut(&key) {
            entry.touch();
            if !entry.intercept {
                return PacketAction::Pass;
            }
            let server = entry.server;
            let IpAddr::V6(srv) = server.ip() else {
                return PacketAction::Pass;
            };
            data[IPV6_SRC_OFFSET..IPV6_SRC_OFFSET + 16].copy_from_slice(&srv.octets());
            data[tcp_off..tcp_off + 2].copy_from_slice(&server.port().to_be_bytes());
            if fin_rst {
                flows.remove(&key);
                origin_remove(origins, client);
            }
            return PacketAction::Rewrite;
        }
        return PacketAction::Pass;
    }

    sweep_expired(flows, origins);
    PacketAction::Pass
}

/// UDP 443 (QUIC) policy. Pure helper so every branch is unit-testable.
///
/// * `block_quic == false`: never touch UDP; every candidate packet counts
///   as `quic_skipped` (counted per packet, not per flow: no state is kept).
/// * `block_quic == true`: resolve the owning process of the client's local
///   endpoint. Exempt (proxy / FlowLens itself) → pass unchanged. Regular
///   process → drop and count `quic_blocked`. Unattributed → pass unchanged
///   and count `quic_skipped` (safety: never drop UDP we cannot attribute).
/// * Everything that is not UDP destination port 443 (or originates from the
///   MITM's upstream source-port range) is never touched or counted.
fn handle_udp(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: u16,
    dst_port: u16,
    exempt: &mut crate::exempt::ProxyExemption,
    options: &RedirectOptions,
) -> PacketAction {
    if dst_port != QUIC_DST_PORT || in_upstream_range(src_port) {
        return PacketAction::Pass;
    }
    if !options.capture_loopback && (src_ip.is_loopback() || dst_ip.is_loopback()) {
        return PacketAction::Pass;
    }
    if !options.block_quic {
        options.quic_skipped.fetch_add(1, Ordering::Relaxed);
        return PacketAction::Pass;
    }
    let client = normalize_client_addr(SocketAddr::new(src_ip, src_port));
    match exempt.udp_exemption(client) {
        Some(true) => PacketAction::Pass,
        Some(false) => {
            options.quic_blocked.fetch_add(1, Ordering::Relaxed);
            PacketAction::Drop
        }
        None => {
            options.quic_skipped.fetch_add(1, Ordering::Relaxed);
            PacketAction::Pass
        }
    }
}

/// A WinDivert packet redirector that funnels outbound HTTP/HTTPS (or all
/// TCP, by default) into the local MITM listener and rewrites responses back
/// to the original server.
pub struct RedirectEngine {
    api: Arc<WinDivertApi>,
    handle: AtomicIsize,
    stop: Arc<AtomicBool>,
    thread: Mutex<Option<JoinHandle<()>>>,
    target_v4: Ipv4Addr,
    target_v6: Option<Ipv6Addr>,
    mitm_port: u16,
    /// 共享的豁免/白名单策略，IPC handler 通过它热更新白名单。
    exempt: Arc<Mutex<crate::exempt::ProxyExemption>>,
    /// 共享的 原目标映射：客户端 SocketAddr → 原始服务器 SocketAddr。
    origins: FlowOrigins,
}

impl RedirectEngine {
    /// Open the WinDivert redirect handle and start the packet loop.
    ///
    /// Requires administrator rights (WinDivertOpen); without elevation this
    /// returns [`EngineError::NeedsElevation`] before touching the network.
    ///
    /// `exempt_policy` — optional shared exemption/whitelist handle. When
    /// provided, the engine borrows this Arc so the caller can hot-update
    /// the whitelist via [`ProxyExemption::set_whitelist`]. When `None`, a
    /// fresh policy is created internally.
    ///
    /// `options` — capture scope (all ports / loopback / QUIC policy) plus
    /// the shared QUIC counters.
    pub fn start(
        mitm_port: u16,
        target_v4: Ipv4Addr,
        target_v6: Option<Ipv6Addr>,
        exempt_policy: Option<Arc<Mutex<crate::exempt::ProxyExemption>>>,
        options: RedirectOptions,
    ) -> Result<Self, EngineError> {
        let dir = dll_search_dir(None);
        let api = Arc::new(unsafe { WinDivertApi::load(&dir)? });
        let filter = build_filter(mitm_port, &options);
        tracing::info!(
            dir = %dir.display(),
            %filter,
            %target_v4,
            ?target_v6,
            mitm_port,
            capture_all_ports = options.capture_all_ports,
            capture_loopback = options.capture_loopback,
            block_quic = options.block_quic,
            "opening WinDivert redirect handle"
        );
        let filter_c = std::ffi::CString::new(filter)
            .map_err(|e| EngineError::Driver(format!("filter contains a NUL byte: {e}")))?;
        let handle = unsafe {
            (api.open)(
                filter_c.as_ptr(),
                LAYER_NETWORK,
                0,
                0, // NOT sniffing: every received packet must be re-injected
            )
        };
        if handle == INVALID_HANDLE || handle == 0 {
            let err = unsafe { GetLastError() };
            return Err(map_open_error(err));
        }
        unsafe {
            (api.set_param)(handle, PARAM_QUEUE_LENGTH, 8192);
            (api.set_param)(handle, PARAM_QUEUE_TIME, 2000);
        }

        let stop = Arc::new(AtomicBool::new(false));
        let stop_thread = Arc::clone(&stop);
        let api_thread = Arc::clone(&api);
        let tv4 = target_v4;
        let tv6 = target_v6;

        // Shared exemption/whitelist policy. The thread closure below borrows
        // it via `exempt_clone`; external callers (IPC handler) hot-update it
        // through the Arc returned by [`RedirectEngine::exempt`].
        let exempt_shared = exempt_policy
            .unwrap_or_else(|| Arc::new(Mutex::new(crate::exempt::ProxyExemption::new())));
        let exempt_clone = exempt_shared.clone();

        let origins = empty_origins();
        let origins_thread = origins.clone();
        let options_thread = options;

        let thread = std::thread::Builder::new()
            .name("flowlens-redirect".into())
            .spawn(move || {
                let mut flows = FlowTable::new();
                let mut buf = vec![0u8; MTU_MAX];
                let mut send_failures: u64 = 0;
                while !stop_thread.load(Ordering::SeqCst) {
                    // Lock the shared exemption per-loop. ProxyExemption's
                    // `should_intercept` already locks its internal whitelist
                    // Mutex, so an outer lock here would cause double-panic.
                    // We instead re-lock on each iteration and release the
                    // guard before re-injecting.
                    let mut exempt = match exempt_clone.lock() {
                        Ok(g) => g,
                        Err(_) => continue, // poisoned: skip this iteration
                    };
                    let mut recv_len: u32 = 0;
                    let mut addr = WinDivertAddress {
                        timestamp: 0,
                        flags: 0,
                        reserved2: 0,
                        data: [0; 64],
                    };
                    let ok = unsafe {
                        (api_thread.recv)(
                            handle,
                            buf.as_mut_ptr() as *mut c_void,
                            buf.len() as u32,
                            &mut recv_len,
                            &mut addr,
                        )
                    };
                    if ok == 0 {
                        let err = unsafe { GetLastError() };
                        if err == ERROR_NO_DATA && stop_thread.load(Ordering::SeqCst) {
                            break;
                        }
                        if stop_thread.load(Ordering::SeqCst) {
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    let len = (recv_len as usize).min(buf.len());
                    // Detect listener->client responses for both IPv4 and IPv6.
                    // Must run before the rewrite (which restores the source
                    // address away from target:mitm_port).
                    let version = if len >= 1 { buf[0] >> 4 } else { 0 };
                    let from_listener = if version == 4 && len >= 40 {
                        let src = Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]);
                        buf[9] == IPPROTO_TCP
                            && (src == tv4 || src.is_loopback())
                            && u16::from_be_bytes([buf[20], buf[21]]) == mitm_port
                    } else if version == 6 && len >= 60 {
                        let mut raw = [0u8; 16];
                        raw.copy_from_slice(&buf[IPV6_SRC_OFFSET..IPV6_SRC_OFFSET + 16]);
                        let src = Ipv6Addr::from(raw);
                        buf[IPV6_NEXT_HEADER_OFFSET] == IPPROTO_TCP
                            && (Some(src) == tv6 || src.is_loopback())
                            && u16::from_be_bytes([buf[IPV6_HEADER_LEN], buf[IPV6_HEADER_LEN + 1]])
                                == mitm_port
                    } else {
                        false
                    };
                    let was_loopback = addr.flags & ADDR_FLAG_LOOPBACK != 0;
                    let action = rewrite_packet(
                        &mut buf[..len],
                        mitm_port,
                        tv4,
                        tv6,
                        &mut flows,
                        &origins_thread,
                        &mut exempt,
                        &options_thread,
                    );
                    // Drop the exemption guard now: `should_intercept` already
                    // locked the inner whitelist Mutex, so holding this outer
                    // lock across recv/send would block hot updates for no
                    // benefit.
                    drop(exempt);
                    match action {
                        PacketAction::Drop => continue,
                        PacketAction::Rewrite => {
                            addr.flags = reinject_flags(addr.flags, from_listener, was_loopback);
                            unsafe {
                                (api_thread.calc_checksums)(
                                    buf.as_mut_ptr() as *mut c_void,
                                    len as u32,
                                    &mut addr,
                                    0,
                                );
                            }
                        }
                        PacketAction::Pass => {}
                    }
                    let mut sent: u32 = 0;
                    let sent_ok = unsafe {
                        (api_thread.send)(
                            handle,
                            buf.as_ptr() as *const c_void,
                            len as u32,
                            &mut sent,
                            &addr,
                        )
                    };
                    if sent_ok == 0 {
                        send_failures += 1;
                        if send_failures <= 5 {
                            let err = unsafe { GetLastError() };
                            tracing::warn!(
                                len,
                                err,
                                flags = addr.flags,
                                "WinDivert redirect re-inject failed"
                            );
                        }
                    }
                }
            })
            .map_err(|e| EngineError::Driver(format!("spawn redirect thread: {e}")))?;

        Ok(Self {
            api,
            handle: AtomicIsize::new(handle),
            stop,
            thread: Mutex::new(Some(thread)),
            target_v4,
            target_v6,
            mitm_port,
            exempt: exempt_shared,
            origins,
        })
    }

    pub fn target_ipv4(&self) -> Ipv4Addr {
        self.target_v4
    }

    pub fn target_ipv6(&self) -> Option<Ipv6Addr> {
        self.target_v6
    }

    pub fn mitm_port(&self) -> u16 {
        self.mitm_port
    }

    /// 暴露豁免/白名单策略句柄，供 IPC handler 热更新（`set_whitelist`）。
    pub fn exempt(&self) -> Arc<Mutex<crate::exempt::ProxyExemption>> {
        self.exempt.clone()
    }

    /// 共享的原目标映射：客户端 SocketAddr → 原始服务器 SocketAddr。
    pub fn origins(&self) -> FlowOrigins {
        self.origins.clone()
    }

    /// Stop the loop, unblock WinDivertRecv, join the thread and close the
    /// handle. Idempotent.
    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let handle = self.handle.swap(0, Ordering::SeqCst);
        if handle != 0 {
            unsafe {
                (self.api.shutdown)(handle, SHUTDOWN_BOTH);
            }
        }
        let thread = self.thread.lock().ok().and_then(|mut t| t.take());
        if let Some(thread) = thread {
            let _ = thread.join();
        }
        if handle != 0 {
            unsafe {
                (self.api.close)(handle);
            }
        }
    }
}

impl Drop for RedirectEngine {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::windivert::ADDR_FLAG_IP_CHECKSUM;

    fn tcp_packet(src: Ipv4Addr, sport: u16, dst: Ipv4Addr, dport: u16, flags: u8) -> Vec<u8> {
        let mut p = vec![0u8; 40];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&40u16.to_be_bytes());
        p[8] = 64;
        p[9] = 6; // TCP
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[32] = 0x50; // data offset
        p[33] = flags;
        p
    }

    fn tcp6_packet(src: Ipv6Addr, sport: u16, dst: Ipv6Addr, dport: u16, flags: u8) -> Vec<u8> {
        let mut p = vec![0u8; 60];
        p[0] = 0x60; // version 6
        p[6] = 6; // next header TCP
        p[IPV6_SRC_OFFSET..IPV6_SRC_OFFSET + 16].copy_from_slice(&src.octets());
        p[IPV6_DST_OFFSET..IPV6_DST_OFFSET + 16].copy_from_slice(&dst.octets());
        let tcp_off = IPV6_HEADER_LEN;
        p[tcp_off..tcp_off + 2].copy_from_slice(&sport.to_be_bytes());
        p[tcp_off + 2..tcp_off + 4].copy_from_slice(&dport.to_be_bytes());
        p[tcp_off + 12] = 0x50; // data offset
        p[tcp_off + 13] = flags;
        p
    }

    fn udp_packet(src: Ipv4Addr, sport: u16, dst: Ipv4Addr, dport: u16) -> Vec<u8> {
        let mut p = vec![0u8; 28];
        p[0] = 0x45;
        p[2..4].copy_from_slice(&28u16.to_be_bytes());
        p[8] = 64;
        p[9] = 17; // UDP
        p[12..16].copy_from_slice(&src.octets());
        p[16..20].copy_from_slice(&dst.octets());
        p[20..22].copy_from_slice(&sport.to_be_bytes());
        p[22..24].copy_from_slice(&dport.to_be_bytes());
        p[24..26].copy_from_slice(&8u16.to_be_bytes());
        p
    }

    fn udp6_packet(src: Ipv6Addr, sport: u16, dst: Ipv6Addr, dport: u16) -> Vec<u8> {
        let mut p = vec![0u8; 48];
        p[0] = 0x60;
        p[6] = 17; // next header UDP
        p[IPV6_SRC_OFFSET..IPV6_SRC_OFFSET + 16].copy_from_slice(&src.octets());
        p[IPV6_DST_OFFSET..IPV6_DST_OFFSET + 16].copy_from_slice(&dst.octets());
        let off = IPV6_HEADER_LEN;
        p[off..off + 2].copy_from_slice(&sport.to_be_bytes());
        p[off + 2..off + 4].copy_from_slice(&dport.to_be_bytes());
        p[off + 4..off + 6].copy_from_slice(&8u16.to_be_bytes());
        p
    }

    /// Build a [`ProxyExemption`] with an "intercept everything" whitelist so
    /// the packet-rewrite decision points fire under test. The `""` entry is a
    /// substring that matches every image name (including the unattributed
    /// empty name returned when a fake test endpoint has no OS TCP row).
    fn whitelisted_exempt() -> crate::exempt::ProxyExemption {
        let exempt = crate::exempt::ProxyExemption::new();
        exempt.set_whitelist(flowlens_types::CaptureConfig {
            process_whitelist: vec!["".into()],
            ..Default::default()
        });
        exempt
    }

    fn default_opts() -> RedirectOptions {
        RedirectOptions::default()
    }

    #[allow(clippy::too_many_arguments)]
    fn rewrite(
        pkt: &mut [u8],
        mitm_port: u16,
        target: Ipv4Addr,
        target6: Option<Ipv6Addr>,
        flows: &mut FlowTable,
        origins: &FlowOrigins,
        exempt: &mut crate::exempt::ProxyExemption,
        options: &RedirectOptions,
    ) -> PacketAction {
        rewrite_packet(
            pkt, mitm_port, target, target6, flows, origins, exempt, options,
        )
    }

    #[test]
    fn filter_clauses_follow_options() {
        let opts = default_opts();
        let f = build_filter(18080, &opts);
        assert!(f.contains("outbound and (tcp.SrcPort < 18100 or tcp.SrcPort > 18199)"), "{f}");
        assert!(f.contains("tcp.SrcPort == 18080"), "{f}");
        assert!(f.contains("(udp and udp.DstPort == 443"), "{f}");
        assert!(!f.contains("not "), "positive predicates only: {f}");

        let mut legacy = default_opts();
        legacy.capture_all_ports = false;
        let f = build_filter(18080, &legacy);
        assert!(
            f.contains("(tcp.DstPort == 80 or tcp.DstPort == 443) and (tcp.SrcPort < 18100"),
            "{f}"
        );

        let mut no_quic = default_opts();
        no_quic.block_quic = false;
        let f = build_filter(18080, &no_quic);
        assert!(!f.contains("udp"), "QUIC policy off must not touch UDP: {f}");
    }

    #[test]
    fn reinject_flags_handles_loopback_and_non_loopback_responses() {
        assert_eq!(ADDR_FLAG_CHECKSUMS, 0x00E0_0000);
        let all = ADDR_FLAG_OUTBOUND
            | ADDR_FLAG_LOOPBACK
            | ADDR_FLAG_IP_CHECKSUM
            | super::super::windivert::ADDR_FLAG_TCP_CHECKSUM
            | super::super::windivert::ADDR_FLAG_UDP_CHECKSUM;
        // Loopback listener response: keep outbound+loopback, clear checksums.
        assert_eq!(
            reinject_flags(all, true, true),
            ADDR_FLAG_OUTBOUND | ADDR_FLAG_LOOPBACK
        );
        // Non-loopback listener response: becomes inbound from the server.
        assert_eq!(reinject_flags(all, true, false), 0);
        // Rewritten outbound client packet: direction bits untouched.
        assert_eq!(
            reinject_flags(all, false, false),
            ADDR_FLAG_OUTBOUND | ADDR_FLAG_LOOPBACK
        );
    }

    #[test]
    fn loopback_flows_redirect_to_loopback_listener_address() {
        // Windows drops 127.0.0.1 -> NIC-IP packets as martian; loopback
        // flows must be redirected to 127.0.0.1:mitm_port instead.
        let target = Ipv4Addr::new(192, 168, 1, 2);
        let mut flows = FlowTable::new();
        let origins = empty_origins();
        let mut exempt = whitelisted_exempt();
        let opts = default_opts();

        let mut lo_to_lo = tcp_packet(Ipv4Addr::LOCALHOST, 1000, Ipv4Addr::LOCALHOST, 3000, 0x02);
        assert_eq!(
            rewrite(
                &mut lo_to_lo, 18080, target, None, &mut flows, &origins, &mut exempt, &opts
            ),
            PacketAction::Rewrite
        );
        assert_eq!(&lo_to_lo[16..20], &Ipv4Addr::LOCALHOST.octets());

        // Loopback source to a local NIC-bound service is also a loopback
        // packet and must stay on the loopback listener address.
        let mut lo_to_nic = tcp_packet(Ipv4Addr::LOCALHOST, 1001, target, 8080, 0x02);
        assert_eq!(
            rewrite(
                &mut lo_to_nic, 18080, target, None, &mut flows, &origins, &mut exempt, &opts
            ),
            PacketAction::Pass,
            "destination equal to target_ip is left alone (self-loop guard)"
        );
    }

    #[test]
    fn outbound_https_is_redirected_and_response_restored() {
        let client = Ipv4Addr::new(192, 168, 1, 10);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let target = Ipv4Addr::new(192, 168, 1, 2);
        let mut flows = FlowTable::new();
        let origins = empty_origins();
        let mut exempt = whitelisted_exempt();
        let opts = default_opts();

        let mut out = tcp_packet(client, 51000, server, 443, 0x02);
        assert_eq!(
            rewrite(
                &mut out, 18080, target, None, &mut flows, &origins, &mut exempt, &opts
            ),
            PacketAction::Rewrite
        );
        assert_eq!(&out[16..20], &target.octets());
        assert_eq!(u16::from_be_bytes([out[22], out[23]]), 18080);
        let client_addr = SocketAddr::new(IpAddr::V4(client), 51000);
        let server_addr = SocketAddr::new(IpAddr::V4(server), 443);
        assert_eq!(
            origins.lock().unwrap().get(&client_addr),
            Some(&server_addr),
            "origin map records the original server"
        );

        let mut resp = tcp_packet(target, 18080, client, 51000, 0x18);
        assert_eq!(
            rewrite(
                &mut resp, 18080, target, None, &mut flows, &origins, &mut exempt, &opts
            ),
            PacketAction::Rewrite
        );
        assert_eq!(&resp[12..16], &server.octets());
        assert_eq!(u16::from_be_bytes([resp[20], resp[21]]), 443);
    }

    #[test]
    fn outbound_http_port_80_is_redirected_too() {
        let client = Ipv4Addr::new(192, 168, 1, 10);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let target = Ipv4Addr::new(192, 168, 1, 2);
        let mut flows = FlowTable::new();
        let origins = empty_origins();
        let mut exempt = whitelisted_exempt();
        let opts = default_opts();
        let mut out = tcp_packet(client, 51001, server, 80, 0x02);
        assert_eq!(
            rewrite(
                &mut out, 18080, target, None, &mut flows, &origins, &mut exempt, &opts
            ),
            PacketAction::Rewrite
        );
        assert_eq!(u16::from_be_bytes([out[22], out[23]]), 18080);
    }

    #[test]
    fn all_port_redirect_covers_nonstandard_ports() {
        let client = Ipv4Addr::new(192, 168, 1, 10);
        let target = Ipv4Addr::new(192, 168, 1, 2);
        let mut flows = FlowTable::new();
        let origins = empty_origins();
        let mut exempt = whitelisted_exempt();
        let opts = default_opts();

        for (idx, port) in [3000u16, 8080, 8443].into_iter().enumerate() {
            let sport = 51100 + idx as u16;
            let server = Ipv4Addr::new(93, 184, 216, 34);
            let mut syn = tcp_packet(client, sport, server, port, 0x02);
            assert_eq!(
                rewrite(
                    &mut syn, 18080, target, None, &mut flows, &origins, &mut exempt, &opts
                ),
                PacketAction::Rewrite,
                "port {port} must be redirected under capture_all_ports"
            );
            assert_eq!(&syn[16..20], &target.octets());
            assert_eq!(u16::from_be_bytes([syn[22], syn[23]]), 18080);
            let client_addr = SocketAddr::new(IpAddr::V4(client), sport);
            let server_addr = SocketAddr::new(IpAddr::V4(server), port);
            assert_eq!(origins.lock().unwrap().get(&client_addr), Some(&server_addr));

            let mut resp = tcp_packet(target, 18080, client, sport, 0x18);
            assert_eq!(
                rewrite(
                    &mut resp, 18080, target, None, &mut flows, &origins, &mut exempt, &opts
                ),
                PacketAction::Rewrite
            );
            assert_eq!(&resp[12..16], &server.octets());
            assert_eq!(u16::from_be_bytes([resp[20], resp[21]]), port);
        }
    }

    #[test]
    fn capture_all_ports_false_restricts_to_80_and_443() {
        let client = Ipv4Addr::new(192, 168, 1, 10);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let target = Ipv4Addr::new(192, 168, 1, 2);
        let mut flows = FlowTable::new();
        let origins = empty_origins();
        let mut exempt = whitelisted_exempt();
        let opts = RedirectOptions {
            capture_all_ports: false,
            ..default_opts()
        };

        let mut other = tcp_packet(client, 51010, server, 3000, 0x02);
        assert_eq!(
            rewrite(
                &mut other, 18080, target, None, &mut flows, &origins, &mut exempt, &opts
            ),
            PacketAction::Pass
        );
        assert!(flows.is_empty());
        assert!(origins.lock().unwrap().is_empty());

        let mut http = tcp_packet(client, 51011, server, 80, 0x02);
        assert_eq!(
            rewrite(
                &mut http, 18080, target, None, &mut flows, &origins, &mut exempt, &opts
            ),
            PacketAction::Rewrite
        );
    }

    #[test]
    fn loopback_client_is_redirected_and_response_restored() {
        let client = Ipv4Addr::LOCALHOST;
        let target = Ipv4Addr::new(192, 168, 1, 2);
        let mut flows = FlowTable::new();
        let origins = empty_origins();
        let mut exempt = whitelisted_exempt();
        let opts = default_opts();

        for (idx, port) in [3123u16, 3000, 7897].into_iter().enumerate() {
            let sport = 51200 + idx as u16;
            let mut syn = tcp_packet(client, sport, Ipv4Addr::LOCALHOST, port, 0x02);
            assert_eq!(
                rewrite(
                    &mut syn, 18080, target, None, &mut flows, &origins, &mut exempt, &opts
                ),
                PacketAction::Rewrite,
                "loopback port {port} must be redirected by default"
            );
            assert_eq!(&syn[16..20], &Ipv4Addr::LOCALHOST.octets());
            assert_eq!(u16::from_be_bytes([syn[22], syn[23]]), 18080);
            let client_addr = SocketAddr::new(IpAddr::V4(client), sport);
            let server_addr = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port);
            assert_eq!(origins.lock().unwrap().get(&client_addr), Some(&server_addr));

            // Listener response to the loopback client arrives from
            // 127.0.0.1:18080 and restores 127.0.0.1:port.
            let mut resp = tcp_packet(Ipv4Addr::LOCALHOST, 18080, client, sport, 0x18);
            assert_eq!(
                rewrite(
                    &mut resp, 18080, target, None, &mut flows, &origins, &mut exempt, &opts
                ),
                PacketAction::Rewrite
            );
            assert_eq!(&resp[12..16], &Ipv4Addr::LOCALHOST.octets());
            assert_eq!(u16::from_be_bytes([resp[20], resp[21]]), port);
        }
    }

    #[test]
    fn capture_loopback_false_skips_loopback_but_keeps_remote() {
        let target = Ipv4Addr::new(192, 168, 1, 2);
        let mut flows = FlowTable::new();
        let origins = empty_origins();
        let mut exempt = whitelisted_exempt();
        let opts = RedirectOptions {
            capture_loopback: false,
            ..default_opts()
        };

        let mut loopback = tcp_packet(Ipv4Addr::LOCALHOST, 51300, Ipv4Addr::LOCALHOST, 7897, 0x02);
        let before = loopback.clone();
        assert_eq!(
            rewrite(
                &mut loopback, 18080, target, None, &mut flows, &origins, &mut exempt, &opts
            ),
            PacketAction::Pass
        );
        assert_eq!(loopback, before);
        // Loopback source to a remote server is also skipped.
        let mut loop_src = tcp_packet(
            Ipv4Addr::LOCALHOST,
            51301,
            Ipv4Addr::new(93, 184, 216, 34),
            443,
            0x02,
        );
        assert_eq!(
            rewrite(
                &mut loop_src, 18080, target, None, &mut flows, &origins, &mut exempt, &opts
            ),
            PacketAction::Pass
        );
        assert!(flows.is_empty());
        assert!(origins.lock().unwrap().is_empty());

        // Remote traffic still redirects (80/443).
        let mut remote = tcp_packet(
            Ipv4Addr::new(192, 168, 1, 10),
            51302,
            Ipv4Addr::new(93, 184, 216, 34),
            443,
            0x02,
        );
        assert_eq!(
            rewrite(
                &mut remote, 18080, target, None, &mut flows, &origins, &mut exempt, &opts
            ),
            PacketAction::Rewrite
        );
    }

    #[test]
    fn non_syn_preexisting_connection_passes_through() {
        let client = Ipv4Addr::new(192, 168, 1, 10);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let target = Ipv4Addr::new(192, 168, 1, 2);
        let mut flows = FlowTable::new();
        let origins = empty_origins();
        let mut exempt = whitelisted_exempt();
        let opts = default_opts();

        // Mid-stream ACK with no prior SYN: never hijacked.
        for flags in [0x10u8, 0x18, 0x11, 0x14] {
            let mut mid = tcp_packet(client, 51400, server, 443, flags);
            let before = mid.clone();
            assert_eq!(
                rewrite(
                    &mut mid, 18080, target, None, &mut flows, &origins, &mut exempt, &opts
                ),
                PacketAction::Pass,
                "flags {flags:#x} must pass untouched"
            );
            assert_eq!(mid, before);
        }
        assert!(flows.is_empty());
        assert!(origins.lock().unwrap().is_empty());

        // A SYN+ACK (server side of a loopback pair) is not a new flow either.
        let mut syn_ack = tcp_packet(Ipv4Addr::LOCALHOST, 3000, Ipv4Addr::LOCALHOST, 51401, 0x12);
        let before = syn_ack.clone();
        assert_eq!(
            rewrite(
                &mut syn_ack, 18080, target, None, &mut flows, &origins, &mut exempt, &opts
            ),
            PacketAction::Pass
        );
        assert_eq!(syn_ack, before);
        assert!(flows.is_empty());
    }

    #[test]
    fn exempt_process_syn_is_not_redirected_and_creates_no_origin() {
        let client = Ipv4Addr::new(192, 168, 1, 10);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let target = Ipv4Addr::new(192, 168, 1, 2);
        let mut flows = FlowTable::new();
        let origins = empty_origins();
        let mut exempt = whitelisted_exempt();
        let opts = default_opts();

        // Whichever side the gate attributes to, own/process proxy rows are
        // exempt. Seeding the row with this test process' PID makes the
        // own-image rule fire on Windows.
        #[cfg(windows)]
        {
            let client_addr = SocketAddr::new(IpAddr::V4(client), 51410);
            let unspecified = SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0);
            exempt.seed_tcp_row(client_addr, unspecified, std::process::id());
        }
        let mut syn = tcp_packet(client, 51410, server, 443, 0x02);
        let before = syn.clone();
        assert_eq!(
            rewrite(
                &mut syn, 18080, target, None, &mut flows, &origins, &mut exempt, &opts
            ),
            PacketAction::Pass
        );
        assert_eq!(syn, before);
        assert!(origins.lock().unwrap().is_empty());
        assert!(
            flows.values().all(|entry| !entry.intercept),
            "the decision is cached as non-intercepting"
        );
    }

    #[test]
    fn whitelist_rejection_leaves_new_syn_untouched() {
        let client = Ipv4Addr::new(192, 168, 1, 10);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let target = Ipv4Addr::new(192, 168, 1, 2);
        let mut flows = FlowTable::new();
        let origins = empty_origins();
        let mut exempt = crate::exempt::ProxyExemption::new();
        exempt.set_whitelist(flowlens_types::CaptureConfig {
            capture_all: false,
            process_whitelist: vec!["nonexistent-app".into()],
            ..Default::default()
        });
        let opts = default_opts();
        let mut syn = tcp_packet(client, 51420, server, 443, 0x02);
        let before = syn.clone();
        // Unattributed test endpoint is not in the whitelist -> no hijack.
        assert_eq!(
            rewrite(
                &mut syn, 18080, target, None, &mut flows, &origins, &mut exempt, &opts
            ),
            PacketAction::Pass
        );
        assert_eq!(syn, before);
        assert!(origins.lock().unwrap().is_empty());
    }

    #[test]
    fn fin_and_rst_remove_flow_and_origin() {
        let client = Ipv4Addr::new(192, 168, 1, 10);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let target = Ipv4Addr::new(192, 168, 1, 2);
        let mut flows = FlowTable::new();
        let origins = empty_origins();
        let mut exempt = whitelisted_exempt();
        let opts = default_opts();
        let client_addr = SocketAddr::new(IpAddr::V4(client), 51500);

        // Client FIN keeps the entry (the response direction still needs the
        // origin); the listener FIN closes and cleans everything.
        let mut syn = tcp_packet(client, 51500, server, 443, 0x02);
        assert_eq!(
            rewrite(
                &mut syn, 18080, target, None, &mut flows, &origins, &mut exempt, &opts
            ),
            PacketAction::Rewrite
        );
        let mut cfin = tcp_packet(client, 51500, server, 443, TCP_FIN | TCP_ACK);
        assert_eq!(
            rewrite(
                &mut cfin, 18080, target, None, &mut flows, &origins, &mut exempt, &opts
            ),
            PacketAction::Rewrite
        );
        assert_eq!(flows.len(), 1);
        assert!(origins.lock().unwrap().contains_key(&client_addr));

        let mut sfin = tcp_packet(target, 18080, client, 51500, TCP_FIN | TCP_ACK);
        assert_eq!(
            rewrite(
                &mut sfin, 18080, target, None, &mut flows, &origins, &mut exempt, &opts
            ),
            PacketAction::Rewrite
        );
        assert_eq!(&sfin[12..16], &server.octets());
        assert!(flows.is_empty());
        assert!(
            origins.lock().unwrap().is_empty(),
            "listener FIN removes the shared origin"
        );

        // Listener RST also cleans both tables.
        let mut syn2 = tcp_packet(client, 51501, server, 443, 0x02);
        assert_eq!(
            rewrite(
                &mut syn2, 18080, target, None, &mut flows, &origins, &mut exempt, &opts
            ),
            PacketAction::Rewrite
        );
        let mut srst = tcp_packet(target, 18080, client, 51501, TCP_RST);
        assert_eq!(
            rewrite(
                &mut srst, 18080, target, None, &mut flows, &origins, &mut exempt, &opts
            ),
            PacketAction::Rewrite
        );
        assert!(flows.is_empty());
        assert!(origins.lock().unwrap().is_empty());
    }

    #[test]
    fn ttl_cleanup_removes_flow_and_origin() {
        let client = Ipv4Addr::new(192, 168, 1, 10);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let target = Ipv4Addr::new(192, 168, 1, 2);
        let mut flows = FlowTable::new();
        let origins = empty_origins();
        let mut exempt = whitelisted_exempt();
        let opts = default_opts();
        let client_addr = SocketAddr::new(IpAddr::V4(client), 51600);

        let mut syn = tcp_packet(client, 51600, server, 443, 0x02);
        assert_eq!(
            rewrite(
                &mut syn, 18080, target, None, &mut flows, &origins, &mut exempt, &opts
            ),
            PacketAction::Rewrite
        );
        assert!(origins.lock().unwrap().contains_key(&client_addr));

        // Age the entry beyond the idle TTL; the next pass-through packet
        // sweeps it and its origin.
        let key = (ip_to_key(IpAddr::V4(client)), 51600);
        flows.get_mut(&key).unwrap().last_seen =
            Instant::now() - FLOW_TTL - Duration::from_secs(1);
        let mut probe = tcp_packet(client, 51601, server, 443, 0x10);
        assert_eq!(
            rewrite(
                &mut probe, 18080, target, None, &mut flows, &origins, &mut exempt, &opts
            ),
            PacketAction::Pass
        );
        assert!(flows.is_empty());
        assert!(
            origins.lock().unwrap().is_empty(),
            "TTL sweep removes the shared origin"
        );
    }

    #[test]
    fn upstream_and_target_traffic_is_never_redirected() {
        let client = Ipv4Addr::new(192, 168, 1, 10);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let target = Ipv4Addr::new(192, 168, 1, 2);
        let mut flows = FlowTable::new();
        let origins = empty_origins();
        let mut exempt = whitelisted_exempt();
        let opts = default_opts();

        let mut upstream = tcp_packet(target, 18105, server, 443, 0x02);
        assert_eq!(
            rewrite(
                &mut upstream, 18080, target, None, &mut flows, &origins, &mut exempt, &opts
            ),
            PacketAction::Pass
        );

        let mut to_target = tcp_packet(client, 51003, target, 443, 0x02);
        assert_eq!(
            rewrite(
                &mut to_target, 18080, target, None, &mut flows, &origins, &mut exempt, &opts
            ),
            PacketAction::Pass
        );
        assert!(flows.is_empty());
        assert!(origins.lock().unwrap().is_empty());
    }

    #[test]
    fn external_packet_with_source_port_18080_is_not_treated_as_listener_response() {
        let client = Ipv4Addr::new(192, 168, 1, 10);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let other = Ipv4Addr::new(203, 0, 113, 9);
        let target = Ipv4Addr::new(192, 168, 1, 2);
        let mut flows = FlowTable::new();
        let origins = empty_origins();
        let mut exempt = whitelisted_exempt();
        let opts = default_opts();
        let mut syn = tcp_packet(client, 51005, server, 443, 0x02);
        assert_eq!(
            rewrite(
                &mut syn, 18080, target, None, &mut flows, &origins, &mut exempt, &opts
            ),
            PacketAction::Rewrite
        );

        // An unrelated internet RST that happens to use source port 18080 must
        // pass through untouched and must not delete the client's flow entry.
        let mut stray = tcp_packet(other, 18080, client, 51005, 0x04);
        let before = stray.clone();
        assert_eq!(
            rewrite(
                &mut stray, 18080, target, None, &mut flows, &origins, &mut exempt, &opts
            ),
            PacketAction::Pass
        );
        assert_eq!(stray, before);
        assert_eq!(flows.len(), 1);
        assert_eq!(origins.lock().unwrap().len(), 1);
    }

    #[test]
    fn client_fin_is_forwarded_to_mitm_and_cleaned_up_by_listener_fin() {
        let client = Ipv4Addr::new(192, 168, 1, 10);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let target = Ipv4Addr::new(192, 168, 1, 2);
        let mut flows = FlowTable::new();
        let origins = empty_origins();
        let mut exempt = whitelisted_exempt();
        let opts = default_opts();
        let mut syn = tcp_packet(client, 51004, server, 443, 0x02);
        assert_eq!(
            rewrite(
                &mut syn, 18080, target, None, &mut flows, &origins, &mut exempt, &opts
            ),
            PacketAction::Rewrite
        );
        assert_eq!(flows.len(), 1);

        // Client FIN must reach the MITM listener (rewritten) so the bridge
        // observes EOF; the flow stays alive for the response direction.
        let mut fin = tcp_packet(client, 51004, server, 443, TCP_FIN);
        assert_eq!(
            rewrite(
                &mut fin, 18080, target, None, &mut flows, &origins, &mut exempt, &opts
            ),
            PacketAction::Rewrite
        );
        assert_eq!(&fin[16..20], &target.octets());
        assert_eq!(u16::from_be_bytes([fin[22], fin[23]]), 18080);
        assert_eq!(flows.len(), 1);

        // The listener's FIN is rewritten back to the original server and
        // then removes the flow entry.
        let mut srv_fin = tcp_packet(target, 18080, client, 51004, TCP_FIN);
        assert_eq!(
            rewrite(
                &mut srv_fin, 18080, target, None, &mut flows, &origins, &mut exempt, &opts
            ),
            PacketAction::Rewrite
        );
        assert_eq!(&srv_fin[12..16], &server.octets());
        assert!(flows.is_empty());
    }

    #[test]
    fn outbound_ipv6_https_is_redirected_and_response_restored() {
        // IPv6 outbound is hijacked exactly like IPv4 since P1: the AF_INET6
        // owner table gives the exemption gate the attribution it needs.
        let client: Ipv6Addr = "2409:8a00:1aa0:b350:195e:2555:3c1a:73b5".parse().unwrap();
        let server: Ipv6Addr = "2606:4700:10::6814:1a88".parse().unwrap();
        let target: Ipv6Addr = "2409:8a00:1aa0:b350::2".parse().unwrap();
        let mut flows = FlowTable::new();
        let origins = empty_origins();
        let mut exempt = whitelisted_exempt();
        let opts = default_opts();

        let mut out = tcp6_packet(client, 52000, server, 443, 0x02);
        assert_eq!(
            rewrite(
                &mut out,
                18080,
                Ipv4Addr::UNSPECIFIED,
                Some(target),
                &mut flows,
                &origins,
                &mut exempt,
                &opts
            ),
            PacketAction::Rewrite
        );
        assert_eq!(
            &out[IPV6_DST_OFFSET..IPV6_DST_OFFSET + 16],
            &target.octets()
        );
        assert_eq!(
            u16::from_be_bytes([out[IPV6_HEADER_LEN + 2], out[IPV6_HEADER_LEN + 3]]),
            18080
        );
        assert!(!flows.is_empty(), "the v6 flow entry must be recorded");
        let client_addr = SocketAddr::new(IpAddr::V6(client), 52000);
        let server_addr = SocketAddr::new(IpAddr::V6(server), 443);
        assert_eq!(origins.lock().unwrap().get(&client_addr), Some(&server_addr));

        // listener -> client response: restore the original server address.
        let mut resp = tcp6_packet(target, 18080, client, 52000, 0x18);
        assert_eq!(
            rewrite(
                &mut resp,
                18080,
                Ipv4Addr::UNSPECIFIED,
                Some(target),
                &mut flows,
                &origins,
                &mut exempt,
                &opts
            ),
            PacketAction::Rewrite
        );
        assert_eq!(
            &resp[IPV6_SRC_OFFSET..IPV6_SRC_OFFSET + 16],
            &server.octets()
        );
        assert_eq!(
            u16::from_be_bytes([resp[IPV6_HEADER_LEN], resp[IPV6_HEADER_LEN + 1]]),
            443
        );
    }

    #[test]
    fn ipv6_all_ports_loopback_and_restore() {
        let target: Ipv6Addr = "2409:8a00:1aa0:b350::2".parse().unwrap();
        let mut flows = FlowTable::new();
        let origins = empty_origins();
        let mut exempt = whitelisted_exempt();
        let opts = default_opts();

        // Loopback ::1 -> ::1:3123 redirect, origin recorded.
        let mut syn = tcp6_packet(Ipv6Addr::LOCALHOST, 52100, Ipv6Addr::LOCALHOST, 3123, 0x02);
        assert_eq!(
            rewrite(
                &mut syn,
                18080,
                Ipv4Addr::UNSPECIFIED,
                Some(target),
                &mut flows,
                &origins,
                &mut exempt,
                &opts
            ),
            PacketAction::Rewrite
        );
        assert_eq!(
            &syn[IPV6_DST_OFFSET..IPV6_DST_OFFSET + 16],
            &Ipv6Addr::LOCALHOST.octets()
        );
        let client_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 52100);
        let server_addr = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 3123);
        assert_eq!(origins.lock().unwrap().get(&client_addr), Some(&server_addr));

        let mut resp = tcp6_packet(Ipv6Addr::LOCALHOST, 18080, Ipv6Addr::LOCALHOST, 52100, 0x18);
        assert_eq!(
            rewrite(
                &mut resp,
                18080,
                Ipv4Addr::UNSPECIFIED,
                Some(target),
                &mut flows,
                &origins,
                &mut exempt,
                &opts
            ),
            PacketAction::Rewrite
        );
        assert_eq!(
            &resp[IPV6_SRC_OFFSET..IPV6_SRC_OFFSET + 16],
            &Ipv6Addr::LOCALHOST.octets()
        );
        assert_eq!(
            u16::from_be_bytes([resp[IPV6_HEADER_LEN], resp[IPV6_HEADER_LEN + 1]]),
            3123
        );

        // Non-standard port over global IPv6.
        let server: Ipv6Addr = "2606:4700:10::6814:1a88".parse().unwrap();
        let mut syn2 = tcp6_packet(
            "2409:8a00:1aa0:b350:195e:2555:3c1a:73b5".parse().unwrap(),
            52101,
            server,
            8443,
            0x02,
        );
        assert_eq!(
            rewrite(
                &mut syn2,
                18080,
                Ipv4Addr::UNSPECIFIED,
                Some(target),
                &mut flows,
                &origins,
                &mut exempt,
                &opts
            ),
            PacketAction::Rewrite
        );
    }

    #[test]
    fn ipv6_capture_loopback_false_and_non_syn_passthrough() {
        let target: Ipv6Addr = "2409:8a00:1aa0:b350::2".parse().unwrap();
        let server: Ipv6Addr = "2606:4700:10::6814:1a88".parse().unwrap();
        let client: Ipv6Addr = "2409:8a00:1aa0:b350:195e:2555:3c1a:73b5".parse().unwrap();
        let mut flows = FlowTable::new();
        let origins = empty_origins();
        let mut exempt = whitelisted_exempt();
        let opts = RedirectOptions {
            capture_loopback: false,
            ..default_opts()
        };

        let mut loopback =
            tcp6_packet(Ipv6Addr::LOCALHOST, 52200, Ipv6Addr::LOCALHOST, 7897, 0x02);
        assert_eq!(
            rewrite(
                &mut loopback,
                18080,
                Ipv4Addr::UNSPECIFIED,
                Some(target),
                &mut flows,
                &origins,
                &mut exempt,
                &opts
            ),
            PacketAction::Pass
        );

        // Mid-stream v6 ACK without SYN.
        let mut mid = tcp6_packet(client, 52201, server, 443, 0x18);
        assert_eq!(
            rewrite(
                &mut mid,
                18080,
                Ipv4Addr::UNSPECIFIED,
                Some(target),
                &mut flows,
                &origins,
                &mut exempt,
                &opts
            ),
            PacketAction::Pass
        );
        assert!(origins.lock().unwrap().is_empty());

        // Global v6 port 8443 still redirects when all ports are on.
        let mut syn = tcp6_packet(client, 52202, server, 8443, 0x02);
        assert_eq!(
            rewrite(
                &mut syn,
                18080,
                Ipv4Addr::UNSPECIFIED,
                Some(target),
                &mut flows,
                &origins,
                &mut exempt,
                &opts
            ),
            PacketAction::Rewrite
        );
    }

    // --------------------------------------------------------------- UDP 443

    #[test]
    fn udp_443_with_policy_disabled_is_passed_and_counted_skipped() {
        let client = Ipv4Addr::new(192, 168, 1, 10);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let mut flows = FlowTable::new();
        let origins = empty_origins();
        let mut exempt = whitelisted_exempt();
        let opts = RedirectOptions {
            block_quic: false,
            ..default_opts()
        };
        let mut pkt = udp_packet(client, 53000, server, 443);
        let before = pkt.clone();
        assert_eq!(
            rewrite(
                &mut pkt, 18080, Ipv4Addr::new(192, 168, 1, 2), None,
                &mut flows, &origins, &mut exempt, &opts
            ),
            PacketAction::Pass
        );
        assert_eq!(pkt, before);
        assert_eq!(opts.quic_skipped.load(Ordering::Relaxed), 1);
        assert_eq!(opts.quic_blocked.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn udp_443_unattributed_is_passed_and_counted_skipped() {
        let client = Ipv4Addr::new(192, 0, 2, 50);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let mut flows = FlowTable::new();
        let origins = empty_origins();
        let mut exempt = whitelisted_exempt();
        let opts = default_opts();
        let mut pkt = udp_packet(client, 53001, server, 443);
        let before = pkt.clone();
        assert_eq!(
            rewrite(
                &mut pkt, 18080, Ipv4Addr::new(192, 168, 1, 2), None,
                &mut flows, &origins, &mut exempt, &opts
            ),
            PacketAction::Pass,
            "unattributed UDP must never be dropped"
        );
        assert_eq!(pkt, before);
        assert_eq!(opts.quic_blocked.load(Ordering::Relaxed), 0);
        assert_eq!(opts.quic_skipped.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn udp_other_ports_and_upstream_source_are_never_touched() {
        let client = Ipv4Addr::new(192, 0, 2, 51);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let mut flows = FlowTable::new();
        let origins = empty_origins();
        let mut exempt = whitelisted_exempt();
        let opts = default_opts();
        for mut pkt in [
            udp_packet(client, 53002, server, 53),
            udp_packet(client, 53003, server, 8443),
            udp_packet(Ipv4Addr::new(192, 168, 1, 2), 18150, server, 443),
        ] {
            let before = pkt.clone();
            assert_eq!(
                rewrite(
                    &mut pkt, 18080, Ipv4Addr::new(192, 168, 1, 2), None,
                    &mut flows, &origins, &mut exempt, &opts
                ),
                PacketAction::Pass
            );
            assert_eq!(pkt, before);
        }
        assert_eq!(opts.quic_blocked.load(Ordering::Relaxed), 0);
        assert_eq!(opts.quic_skipped.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn udp_443_respects_capture_loopback_false() {
        let mut flows = FlowTable::new();
        let origins = empty_origins();
        let mut exempt = whitelisted_exempt();
        let opts = RedirectOptions {
            capture_loopback: false,
            ..default_opts()
        };
        let mut pkt = udp_packet(Ipv4Addr::LOCALHOST, 53004, Ipv4Addr::LOCALHOST, 443);
        let before = pkt.clone();
        assert_eq!(
            rewrite(
                &mut pkt, 18080, Ipv4Addr::new(192, 168, 1, 2), None,
                &mut flows, &origins, &mut exempt, &opts
            ),
            PacketAction::Pass
        );
        assert_eq!(pkt, before);
        assert_eq!(opts.quic_blocked.load(Ordering::Relaxed), 0);
        assert_eq!(opts.quic_skipped.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn udp_443_ipv6_unattributed_is_skipped() {
        let client: Ipv6Addr = "2001:db8::50".parse().unwrap();
        let server: Ipv6Addr = "2606:4700:10::6814:1a88".parse().unwrap();
        let target: Ipv6Addr = "2409:8a00:1aa0:b350::2".parse().unwrap();
        let mut flows = FlowTable::new();
        let origins = empty_origins();
        let mut exempt = whitelisted_exempt();
        let opts = default_opts();
        let mut pkt = udp6_packet(client, 53005, server, 443);
        let before = pkt.clone();
        assert_eq!(
            rewrite(
                &mut pkt, 18080, Ipv4Addr::UNSPECIFIED, Some(target),
                &mut flows, &origins, &mut exempt, &opts
            ),
            PacketAction::Pass
        );
        assert_eq!(pkt, before);
        assert_eq!(opts.quic_blocked.load(Ordering::Relaxed), 0);
        assert_eq!(opts.quic_skipped.load(Ordering::Relaxed), 1);
    }

    #[test]
    #[cfg(windows)]
    fn udp_443_regular_process_is_dropped() {
        let client = Ipv4Addr::new(192, 0, 2, 52);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let mut flows = FlowTable::new();
        let origins = empty_origins();
        let mut exempt = whitelisted_exempt();
        // PID 4 (Windows System) is always present and is not a proxy/own
        // process, so the owner resolves as non-exempt.
        exempt.seed_udp_row(SocketAddr::new(IpAddr::V4(client), 53006), 4);
        let opts = default_opts();
        let mut pkt = udp_packet(client, 53006, server, 443);
        assert_eq!(
            rewrite(
                &mut pkt, 18080, Ipv4Addr::new(192, 168, 1, 2), None,
                &mut flows, &origins, &mut exempt, &opts
            ),
            PacketAction::Drop
        );
        assert_eq!(opts.quic_blocked.load(Ordering::Relaxed), 1);
        assert_eq!(opts.quic_skipped.load(Ordering::Relaxed), 0);
    }

    #[test]
    #[cfg(windows)]
    fn udp_443_exempt_process_is_passed_without_drop() {
        let client = Ipv4Addr::new(192, 0, 2, 53);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let mut flows = FlowTable::new();
        let origins = empty_origins();
        let mut exempt = whitelisted_exempt();
        // This process owns the socket: own-image exemption applies.
        exempt.seed_udp_row(
            SocketAddr::new(IpAddr::V4(client), 53007),
            std::process::id(),
        );
        let opts = default_opts();
        let mut pkt = udp_packet(client, 53007, server, 443);
        let before = pkt.clone();
        assert_eq!(
            rewrite(
                &mut pkt, 18080, Ipv4Addr::new(192, 168, 1, 2), None,
                &mut flows, &origins, &mut exempt, &opts
            ),
            PacketAction::Pass
        );
        assert_eq!(pkt, before);
        assert_eq!(opts.quic_blocked.load(Ordering::Relaxed), 0);
        assert_eq!(opts.quic_skipped.load(Ordering::Relaxed), 0);
    }
}
