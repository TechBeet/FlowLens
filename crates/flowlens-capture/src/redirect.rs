//! Transparent TCP redirect for WinDivert (no-proxy HTTPS interception).
//!
//! This module implements the packet-level NAT that lets FlowLens decrypt
//! HTTPS without a system proxy:
//!
//! 1. Outbound TCP packets to port 80/443 are rewritten so their destination
//!    becomes the local MITM listener (`<routable_local_ip>:<mitm_port>`).
//!    The original server address is remembered per client source port.
//! 2. The MITM listener terminates TLS (or parses plain HTTP) and forwards
//!    the plaintext to the real upstream server using source ports in
//!    `18100..=18199`.
//! 3. Response packets from the MITM listener (source port == mitm_port) are
//!    rewritten so their source becomes the original server address, keeping
//!    the client's TCP state machine consistent.
//!
//! Packets that do not match either rule are re-injected unchanged, so all
//! other traffic is unaffected.

use std::collections::HashMap;
use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use crate::engine::EngineError;
use crate::windivert::{
    dll_search_dir, map_open_error, WinDivertAddress, WinDivertApi, INVALID_HANDLE, LAYER_NETWORK,
    MTU_MAX, PARAM_QUEUE_LENGTH, PARAM_QUEUE_TIME, SHUTDOWN_BOTH,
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
const TCP_RST: u8 = 0x04;
/// Flow table entry TTL (60s).
const FLOW_TTL: Duration = Duration::from_secs(60);
const ERROR_NO_DATA: u32 = 232;

// IPv6 header offsets (RFC 2460): no IHL field, fixed 40-byte header.
const IPV6_NEXT_HEADER_OFFSET: usize = 6;
const IPV6_SRC_OFFSET: usize = 8;
const IPV6_DST_OFFSET: usize = 24;
const IPV6_HEADER_LEN: usize = 40;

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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowEntry {
    /// Original server address (IPv4 or IPv6) that the client was connecting to.
    pub server: SocketAddr,
    created: Instant,
    last_seen: Instant,
}

impl FlowEntry {
    fn new(server: SocketAddr) -> Self {
        let now = Instant::now();
        Self {
            server,
            created: now,
            last_seen: now,
        }
    }

    fn touch(&mut self) {
        self.last_seen = Instant::now();
    }
}

/// Per-flow redirect table: (client source address, client source port) -> entry.
/// Key is the raw 16-byte IPv6 address (IPv4 addresses are mapped into IPv4-mapped IPv6).
pub type FlowTable = HashMap<([u8; 16], u16), FlowEntry>;

/// Rewrite a bare IPv4/TCP or IPv6/TCP packet in place according to the redirect rules.
///
/// Returns `true` when the packet was modified. The caller must re-inject the
/// packet afterwards either way (and recompute checksums when modified).
pub fn rewrite_packet(
    data: &mut [u8],
    mitm_port: u16,
    target_v4: Ipv4Addr,
    target_v6: Option<Ipv6Addr>,
    flows: &mut FlowTable,
    exempt: &mut crate::exempt::ProxyExemption,
) -> bool {
    if data.len() < 40 {
        return false;
    }
    let version = data[0] >> 4;
    if version == 4 {
        rewrite_ipv4(data, mitm_port, target_v4, flows, exempt)
    } else if version == 6 {
        let v6 = match target_v6 {
            Some(v) => v,
            None => return false,
        };
        rewrite_ipv6(data, mitm_port, v6, flows, exempt)
    } else {
        false
    }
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

fn rewrite_ipv4(
    data: &mut [u8],
    mitm_port: u16,
    target_ip: Ipv4Addr,
    flows: &mut FlowTable,
    exempt: &mut crate::exempt::ProxyExemption,
) -> bool {
    if data.len() < 20 || data[IPV4_PROTO_OFFSET] != 6 {
        return false;
    }
    let ihl = ((data[0] & 0x0f) as usize) * 4;
    if ihl < 20 || data.len() < ihl + 20 {
        return false;
    }

    let src_ip = Ipv4Addr::new(data[12], data[13], data[14], data[15]);
    let dst_ip = Ipv4Addr::new(data[16], data[17], data[18], data[19]);
    let src_port = u16::from_be_bytes([data[ihl], data[ihl + 1]]);
    let dst_port = u16::from_be_bytes([data[ihl + 2], data[ihl + 3]]);
    let flags_offset = ihl + TCP_FLAGS_OFFSET_BASE;
    let fin_rst = data.len() > flags_offset && (data[flags_offset] & (TCP_FIN | TCP_RST)) != 0;

    // MITM upstream connections: never redirect (no capture loop).
    if src_port >= UPSTREAM_SOURCE_PORTS.0 && src_port <= UPSTREAM_SOURCE_PORTS.1 {
        return false;
    }

    // Outbound client -> server (HTTP/HTTPS): redirect to the MITM listener.
    if (dst_port == 80 || dst_port == 443)
        && !src_ip.is_loopback()
        && !dst_ip.is_loopback()
        && dst_ip != target_ip
        && src_port != mitm_port
    {
        // Whitelist hijack decision: known proxy tunnels (Clash/mihomo/…) are
        // always left untouched, and a passive (empty) whitelist means "capture
        // off" — everything here passes through unchanged. Only processes the
        // user explicitly whitelisted get redirected to the MITM listener.
        let client = SocketAddrV4::new(src_ip, src_port);
        if !exempt.should_intercept(client) {
            return false;
        }
        let key = (ip_to_key(IpAddr::V4(src_ip)), src_port);
        if fin_rst {
            if let Some(entry) = flows.get_mut(&key) {
                entry.touch();
                data[IPV4_DST_OFFSET..IPV4_DST_OFFSET + 4].copy_from_slice(&target_ip.octets());
                data[ihl + 2..ihl + 4].copy_from_slice(&mitm_port.to_be_bytes());
                return true;
            }
            return false;
        }
        let server = SocketAddr::new(IpAddr::V4(dst_ip), dst_port);
        match flows.get_mut(&key) {
            Some(entry) => {
                entry.server = server;
                entry.touch();
            }
            None => {
                flows.insert(key, FlowEntry::new(server));
            }
        }
        data[IPV4_DST_OFFSET..IPV4_DST_OFFSET + 4].copy_from_slice(&target_ip.octets());
        data[ihl + 2..ihl + 4].copy_from_slice(&mitm_port.to_be_bytes());
        return true;
    }

    // MITM listener -> client: restore the original server address.
    if src_ip == target_ip && src_port == mitm_port && !dst_ip.is_loopback() {
        let key = (ip_to_key(IpAddr::V4(dst_ip)), dst_port);
        match flows.get_mut(&key) {
            Some(entry) => {
                entry.touch();
                if let IpAddr::V4(srv) = entry.server.ip() {
                    data[IPV4_SRC_OFFSET..IPV4_SRC_OFFSET + 4].copy_from_slice(&srv.octets());
                    data[ihl..ihl + 2].copy_from_slice(&entry.server.port().to_be_bytes());
                }
                if fin_rst {
                    flows.remove(&key);
                }
                return true;
            }
            None => return false,
        }
    }

    // TTL sweep keeps the table bounded without a background thread.
    let now = Instant::now();
    flows.retain(|_, entry| now.duration_since(entry.created) < FLOW_TTL);
    false
}

fn rewrite_ipv6(
    data: &mut [u8],
    mitm_port: u16,
    target_ip: Ipv6Addr,
    flows: &mut FlowTable,
    exempt: &mut crate::exempt::ProxyExemption,
) -> bool {
    if data.len() < IPV6_HEADER_LEN + 20 {
        return false;
    }
    // Skip if next header is not TCP (6).
    if data[IPV6_NEXT_HEADER_OFFSET] != 6 {
        return false;
    }

    let mut src_bytes = [0u8; 16];
    src_bytes.copy_from_slice(&data[IPV6_SRC_OFFSET..IPV6_SRC_OFFSET + 16]);
    let mut dst_bytes = [0u8; 16];
    dst_bytes.copy_from_slice(&data[IPV6_DST_OFFSET..IPV6_DST_OFFSET + 16]);
    let src_ip = Ipv6Addr::from(src_bytes);
    let dst_ip = Ipv6Addr::from(dst_bytes);

    // TCP ports are right after the fixed 40-byte IPv6 header.
    let tcp_off = IPV6_HEADER_LEN;
    let src_port = u16::from_be_bytes([data[tcp_off], data[tcp_off + 1]]);
    let dst_port = u16::from_be_bytes([data[tcp_off + 2], data[tcp_off + 3]]);
    let flags_offset = tcp_off + TCP_FLAGS_OFFSET_BASE;
    let fin_rst = data.len() > flags_offset && (data[flags_offset] & (TCP_FIN | TCP_RST)) != 0;

    // MITM upstream connections: never redirect.
    if src_port >= UPSTREAM_SOURCE_PORTS.0 && src_port <= UPSTREAM_SOURCE_PORTS.1 {
        return false;
    }

    // Outbound client -> server (HTTP/HTTPS): redirect to the MITM listener.
    // Mirrors the IPv4 branch. Two guards keep the service's own dials out
    // of the loop: the filter's SrcPort 18100-18199 exclusion is
    // family-agnostic (`flowlens-tls::upstream` binds that segment for V6
    // too) and the process-exemption gate, which for V6 resolves through
    // the AF_INET6 owner table — the attribution gap this hijack waited on.
    if (dst_port == 80 || dst_port == 443)
        && !src_ip.is_loopback()
        && !dst_ip.is_loopback()
        && dst_ip != target_ip
        && src_port != mitm_port
    {
        let client = SocketAddr::V6(SocketAddrV6::new(src_ip, src_port, 0, 0));
        if !exempt.should_intercept(client) {
            return false;
        }
        let key = (ip_to_key(IpAddr::V6(src_ip)), src_port);
        if fin_rst {
            if let Some(entry) = flows.get_mut(&key) {
                entry.touch();
                data[IPV6_DST_OFFSET..IPV6_DST_OFFSET + 16].copy_from_slice(&target_ip.octets());
                data[tcp_off + 2..tcp_off + 4].copy_from_slice(&mitm_port.to_be_bytes());
                return true;
            }
            return false;
        }
        let server = SocketAddr::new(IpAddr::V6(dst_ip), dst_port);
        match flows.get_mut(&key) {
            Some(entry) => {
                entry.server = server;
                entry.touch();
            }
            None => {
                flows.insert(key, FlowEntry::new(server));
            }
        }
        data[IPV6_DST_OFFSET..IPV6_DST_OFFSET + 16].copy_from_slice(&target_ip.octets());
        data[tcp_off + 2..tcp_off + 4].copy_from_slice(&mitm_port.to_be_bytes());
        return true;
    }

    // MITM listener -> client: restore the original server address.
    if src_ip == target_ip && src_port == mitm_port && !dst_ip.is_loopback() {
        let key = (ip_to_key(IpAddr::V6(dst_ip)), dst_port);
        match flows.get_mut(&key) {
            Some(entry) => {
                entry.touch();
                if let IpAddr::V6(srv) = entry.server.ip() {
                    data[IPV6_SRC_OFFSET..IPV6_SRC_OFFSET + 16].copy_from_slice(&srv.octets());
                    data[tcp_off..tcp_off + 2].copy_from_slice(&entry.server.port().to_be_bytes());
                }
                if fin_rst {
                    flows.remove(&key);
                }
                return true;
            }
            None => return false,
        }
    }

    let now = Instant::now();
    flows.retain(|_, entry| now.duration_since(entry.created) < FLOW_TTL);
    false
}

/// A WinDivert packet redirector that funnels outbound HTTP/HTTPS into the
/// local MITM listener and rewrites responses back to the original server.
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
    /// fresh passive policy is created internally.
    pub fn start(
        mitm_port: u16,
        target_v4: Ipv4Addr,
        target_v6: Option<Ipv6Addr>,
        exempt_policy: Option<Arc<Mutex<crate::exempt::ProxyExemption>>>,
    ) -> Result<Self, EngineError> {
        let dir = dll_search_dir(None);
        let api = Arc::new(unsafe { WinDivertApi::load(&dir)? });
        // Avoid `not` and a bare `tcp` predicate: WinDivert rejects that
        // combination with ERROR_INVALID_PARAMETER (87). Pure port
        // comparisons are accepted by every WinDivert 2.x build.
        //
        // NOTE: We intentionally do NOT match UDP 443 here. Modern proxy
        // clients (Clash/mihomo, v2ray, sing-box) often use QUIC/Hysteria/
        // TUIC on UDP 443 as their *uplink to the proxy server*. Dropping
        // outbound UDP 443 would silently break those proxies and make
        // arbitrary websites unreachable. QUIC HTTP/3 from browsers is
        // tolerated (we simply don't decrypt it) — this is the same tradeoff
        // Fiddler makes when the user disables its "block QUIC" opt-in.
        let filter = format!(
            "(tcp.DstPort == 80 or tcp.DstPort == 443 or tcp.SrcPort == {mitm_port}) \
             and (tcp.SrcPort < {} or tcp.SrcPort > {})",
            UPSTREAM_SOURCE_PORTS.0, UPSTREAM_SOURCE_PORTS.1
        );
        tracing::info!(dir = %dir.display(), %filter, %target_v4, ?target_v6, mitm_port, "opening WinDivert redirect handle");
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
                    let version = if len >= 1 { buf[0] >> 4 } else { 0 };
                    let from_listener = if version == 4 && len >= 40 {
                        buf[9] == 6
                            && Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]) == tv4
                            && u16::from_be_bytes([buf[20], buf[21]]) == mitm_port
                    } else if version == 6 && len >= 60 {
                        buf[IPV6_NEXT_HEADER_OFFSET] == 6
                            && {
                                let mut src = [0u8; 16];
                                src.copy_from_slice(&buf[IPV6_SRC_OFFSET..IPV6_SRC_OFFSET + 16]);
                                Some(Ipv6Addr::from(src)) == tv6
                            }
                            && u16::from_be_bytes([buf[IPV6_HEADER_LEN], buf[IPV6_HEADER_LEN + 1]])
                                == mitm_port
                    } else {
                        false
                    };
                    let changed = rewrite_packet(
                        &mut buf[..len],
                        mitm_port,
                        tv4,
                        tv6,
                        &mut flows,
                        &mut exempt,
                    );
                    // Drop the exemption guard now: `should_intercept` already
                    // locked the inner whitelist Mutex, so holding this outer
                    // lock across recv/send would block hot updates for no
                    // benefit.
                    drop(exempt);
                    if changed {
                        if from_listener {
                            // Listener -> client packets were captured as loopback
                            // outbound copies. Re-inject them as inbound packets
                            // from the original server so the client accepts them.
                            addr.flags &= !(0x0002_0000 | 0x0004_0000);
                        }
                        // Clear the IP/TCP/UDP checksum-valid bits: otherwise
                        // WinDivertHelperCalcChecksums keeps the stale checksum
                        // of the pre-rewrite packet (loopback responses carry
                        // all three validity bits set).
                        addr.flags &= !0x00E0_0000;
                        unsafe {
                            (api_thread.calc_checksums)(
                                buf.as_mut_ptr() as *mut c_void,
                                len as u32,
                                &mut addr,
                                0,
                            );
                        }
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

    #[test]
    fn outbound_https_is_redirected_and_response_restored() {
        let client = Ipv4Addr::new(192, 168, 1, 10);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let target = Ipv4Addr::new(192, 168, 1, 2);
        let mut flows = FlowTable::new();
        let mut exempt = whitelisted_exempt();

        let mut out = tcp_packet(client, 51000, server, 443, 0x02);
        assert!(rewrite_packet(
            &mut out,
            18080,
            target,
            None,
            &mut flows,
            &mut exempt
        ));
        assert_eq!(&out[16..20], &target.octets());
        assert_eq!(u16::from_be_bytes([out[22], out[23]]), 18080);

        let mut resp = tcp_packet(target, 18080, client, 51000, 0x18);
        assert!(rewrite_packet(
            &mut resp,
            18080,
            target,
            None,
            &mut flows,
            &mut exempt
        ));
        assert_eq!(&resp[12..16], &server.octets());
        assert_eq!(u16::from_be_bytes([resp[20], resp[21]]), 443);
    }

    #[test]
    fn outbound_http_port_80_is_redirected_too() {
        let client = Ipv4Addr::new(192, 168, 1, 10);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let target = Ipv4Addr::new(192, 168, 1, 2);
        let mut flows = FlowTable::new();
        let mut exempt = whitelisted_exempt();
        let mut out = tcp_packet(client, 51001, server, 80, 0x02);
        assert!(rewrite_packet(
            &mut out,
            18080,
            target,
            None,
            &mut flows,
            &mut exempt
        ));
        assert_eq!(u16::from_be_bytes([out[22], out[23]]), 18080);
    }

    #[test]
    fn upstream_and_loopback_traffic_is_never_redirected() {
        let client = Ipv4Addr::new(192, 168, 1, 10);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let target = Ipv4Addr::new(192, 168, 1, 2);
        let mut flows = FlowTable::new();
        let mut exempt = whitelisted_exempt();

        let mut upstream = tcp_packet(target, 18105, server, 443, 0x02);
        assert!(!rewrite_packet(
            &mut upstream,
            18080,
            target,
            None,
            &mut flows,
            &mut exempt
        ));

        let mut loopback = tcp_packet(Ipv4Addr::LOCALHOST, 51002, server, 443, 0x02);
        assert!(!rewrite_packet(
            &mut loopback,
            18080,
            target,
            None,
            &mut flows,
            &mut exempt
        ));

        let mut to_target = tcp_packet(client, 51003, target, 443, 0x02);
        assert!(!rewrite_packet(
            &mut to_target,
            18080,
            target,
            None,
            &mut flows,
            &mut exempt
        ));
    }

    #[test]
    fn external_packet_with_source_port_18080_is_not_treated_as_listener_response() {
        let client = Ipv4Addr::new(192, 168, 1, 10);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let other = Ipv4Addr::new(203, 0, 113, 9);
        let target = Ipv4Addr::new(192, 168, 1, 2);
        let mut flows = FlowTable::new();
        let mut exempt = whitelisted_exempt();
        let mut syn = tcp_packet(client, 51005, server, 443, 0x02);
        assert!(rewrite_packet(
            &mut syn,
            18080,
            target,
            None,
            &mut flows,
            &mut exempt
        ));

        // An unrelated internet RST that happens to use source port 18080 must
        // pass through untouched and must not delete the client's flow entry.
        let mut stray = tcp_packet(other, 18080, client, 51005, 0x04);
        let before = stray.clone();
        assert!(!rewrite_packet(
            &mut stray,
            18080,
            target,
            None,
            &mut flows,
            &mut exempt
        ));
        assert_eq!(stray, before);
        assert_eq!(flows.len(), 1);
    }

    #[test]
    fn client_fin_is_forwarded_to_mitm_and_cleaned_up_by_listener_fin() {
        let client = Ipv4Addr::new(192, 168, 1, 10);
        let server = Ipv4Addr::new(93, 184, 216, 34);
        let target = Ipv4Addr::new(192, 168, 1, 2);
        let mut flows = FlowTable::new();
        let mut exempt = whitelisted_exempt();
        let mut syn = tcp_packet(client, 51004, server, 443, 0x02);
        assert!(rewrite_packet(
            &mut syn,
            18080,
            target,
            None,
            &mut flows,
            &mut exempt
        ));
        assert_eq!(flows.len(), 1);

        // Client FIN must reach the MITM listener (rewritten) so the bridge
        // observes EOF; the flow stays alive for the response direction.
        let mut fin = tcp_packet(client, 51004, server, 443, TCP_FIN);
        assert!(rewrite_packet(
            &mut fin,
            18080,
            target,
            None,
            &mut flows,
            &mut exempt
        ));
        assert_eq!(&fin[16..20], &target.octets());
        assert_eq!(u16::from_be_bytes([fin[22], fin[23]]), 18080);
        assert_eq!(flows.len(), 1);

        // The listener's FIN is rewritten back to the original server and
        // then removes the flow entry.
        let mut srv_fin = tcp_packet(target, 18080, client, 51004, TCP_FIN);
        assert!(rewrite_packet(
            &mut srv_fin,
            18080,
            target,
            None,
            &mut flows,
            &mut exempt
        ));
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
        let mut exempt = whitelisted_exempt();

        let mut out = tcp6_packet(client, 52000, server, 443, 0x02);
        assert!(rewrite_packet(
            &mut out,
            18080,
            Ipv4Addr::UNSPECIFIED,
            Some(target),
            &mut flows,
            &mut exempt
        ));
        assert_eq!(
            &out[IPV6_DST_OFFSET..IPV6_DST_OFFSET + 16],
            &target.octets()
        );
        assert_eq!(
            u16::from_be_bytes([out[IPV6_HEADER_LEN + 2], out[IPV6_HEADER_LEN + 3]]),
            18080
        );
        assert!(!flows.is_empty(), "the v6 flow entry must be recorded");

        // listener -> client response: restore the original server address.
        let mut resp = tcp6_packet(target, 18080, client, 52000, 0x18);
        assert!(rewrite_packet(
            &mut resp,
            18080,
            Ipv4Addr::UNSPECIFIED,
            Some(target),
            &mut flows,
            &mut exempt
        ));
        assert_eq!(
            &resp[IPV6_SRC_OFFSET..IPV6_SRC_OFFSET + 16],
            &server.octets()
        );
        assert_eq!(
            u16::from_be_bytes([resp[IPV6_HEADER_LEN], resp[IPV6_HEADER_LEN + 1]]),
            443
        );
    }
}
