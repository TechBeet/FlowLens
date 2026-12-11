//! Transparent TCP redirect for WinDivert (no-proxy HTTPS interception).
//!
//! This module implements the packet-level NAT that makes HTTPS decryption work
//! **without** configuring a system proxy:
//!
//! 1. Outbound TCP packets destined for port 443 are rewritten so their
//!    destination becomes the local MITM listener (`<routable_local_ip>:<mitm_port>`).
//!    The original destination is remembered per client source port.
//! 2. The MITM listener terminates TLS with a per-host leaf certificate and
//!    forwards the plaintext to the real upstream server.
//! 3. Response packets emitted by the MITM listener (source port == mitm_port)
//!    are rewritten so their source becomes the original server address, which
//!    keeps the client's TCP state machine consistent.
//!
//! Packets that do not match either rule are re-injected unchanged, so all other
//! traffic is unaffected.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use windivert::prelude::*;
use windivert_sys::ChecksumFlags;

/// Resolve the primary routable IPv4 address of this machine (the local NIC
/// IP, not 127.0.0.1). WinDivert-redirected packets arrive at the NIC IP, so
/// the MITM listener must bind 0.0.0.0 and be redirected here (not to
/// loopback) for transparent capture to work.
fn routable_local_ip() -> Ipv4Addr {
    // Preferred: ask the OS which source address it would use to reach a
    // public endpoint. A UDP "connect" sets the route without sending packets.
    let probe = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), 80);
    match std::net::UdpSocket::bind("0.0.0.0:0") {
        Ok(sock) => {
            if sock.connect(probe).is_ok() {
                if let Ok(local) = sock.local_addr() {
                    if let IpAddr::V4(ip) = local.ip() {
                        return ip;
                    }
                }
            }
        }
        Err(_) => {}
    }
    // Last resort: loopback (transparent redirect will not work, but explicit
    // proxy mode still will).
    Ipv4Addr::LOCALHOST
}

/// The redirect target IP (routable local NIC IP) used when rewriting outbound
/// 443 packets. This is resolved once at startup.
pub fn redirect_target_ip() -> Ipv4Addr {
    routable_local_ip()
}

/// Offset of the IPv4 destination address inside a bare IP packet.
const IPV4_DST_OFFSET: usize = 16;
/// Offset of the IPv4 source address inside a bare IP packet.
const IPV4_SRC_OFFSET: usize = 12;
/// Offset of the IPv4 protocol byte.
const IPV4_PROTO_OFFSET: usize = 9;
/// TCP flags offset within the TCP header (after the 20-byte IPv4 header and
/// 4-byte source/dest fields, i.e. at ihl + 13 for a standard 20-byte TCP
/// header with no options).
const TCP_FLAGS_OFFSET_BASE: usize = 13;
/// FIN flag (0x01) and RST flag (0x04).
const TCP_FIN: u8 = 0x01;
const TCP_RST: u8 = 0x04;
/// Flow table entry TTL (60s, matching spec task 4.2).
const FLOW_TTL: Duration = Duration::from_secs(60);

/// A tracked client flow: the original server address plus bookkeeping for
/// cleanup (creation time and last-seen time).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowEntry {
    pub server: SocketAddrV4,
    created: Instant,
    last_seen: Instant,
}

impl FlowEntry {
    pub fn new(server: SocketAddrV4) -> Self {
        Self {
            server,
            created: Instant::now(),
            last_seen: Instant::now(),
        }
    }

    fn touch(&mut self) {
        self.last_seen = Instant::now();
    }
}

/// Per-flow redirect table: (client source IP, client source port) -> flow entry.
pub type FlowTable = HashMap<(u32, u16), FlowEntry>;

/// Rewrite a bare IPv4/TCP packet in place according to the redirect rules.
///
/// This is the pure, handle-free core of the redirect engine so it can be unit
/// tested without opening a WinDivert driver handle.
///
/// Returns `true` when the packet was modified.
///
/// The redirect target is the routable local NIC IP (not loopback) so that
/// WinDivert-redirected packets — which arrive at the NIC IP — reach the MITM
/// listener bound to 0.0.0.0:<mitm_port>. The target IP is resolved once and
/// passed in so tests can inject a known value.
pub fn rewrite_packet(
    data: &mut [u8],
    mitm_port: u16,
    target_ip: Ipv4Addr,
    flows: &mut FlowTable,
) -> bool {
    if data.len() < 20 || (data[0] >> 4) != 4 || data[IPV4_PROTO_OFFSET] != 6 {
        return false;
    }
    let ihl = ((data[0] & 0x0f) as usize) * 4;
    if data.len() < ihl + 4 {
        return false;
    }

    let src_ip = Ipv4Addr::new(data[12], data[13], data[14], data[15]);
    let dst_ip = Ipv4Addr::new(data[16], data[17], data[18], data[19]);
    let src_port = u16::from_be_bytes([data[ihl], data[ihl + 1]]);
    let dst_port = u16::from_be_bytes([data[ihl + 2], data[ihl + 3]]);
    let flags_offset = ihl + TCP_FLAGS_OFFSET_BASE;
    let fin_rst = data.len() > flags_offset && (data[flags_offset] & (TCP_FIN | TCP_RST)) != 0;

    // ── MITM upstream connections (src port 18100..=18199): never redirect ──
    // These are the MITM listener's own connections to the real upstream
    // servers. Redirecting them would form a capture loop.
    if src_port >= 18100 && src_port <= 18199 {
        return false;
    }

    // ── Outbound client → server: redirect to the MITM listener ──────────
    if dst_port == 443 && src_ip != Ipv4Addr::LOCALHOST {
        let key = (u32::from(src_ip), src_port);
        // A client FIN/RST on an existing flow signals connection end; drop
        // the entry so the table does not grow unboundedly. Do not re-create
        // it for the FIN/RST packet itself.
        if fin_rst && flows.contains_key(&key) {
            flows.remove(&key);
            return true;
        }
        // Update or create the flow entry, refreshing last-seen.
        let server = SocketAddrV4::new(dst_ip, dst_port);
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

    // ── MITM listener → client: restore the original server address ──────
    if src_port == mitm_port && dst_ip != Ipv4Addr::LOCALHOST {
        let key = (u32::from(dst_ip), dst_port);
        match flows.get_mut(&key) {
            Some(entry) => {
                entry.touch();
                data[IPV4_SRC_OFFSET..IPV4_SRC_OFFSET + 4]
                    .copy_from_slice(&entry.server.ip().octets());
                data[ihl..ihl + 2].copy_from_slice(&entry.server.port().to_be_bytes());
                // A FIN/RST from the MITM (to the client) signals flow end;
                // remove the entry so the table does not grow unboundedly.
                if fin_rst {
                    flows.remove(&key);
                }
                return true;
            }
            None => return false,
        }
    }

    // ── Client → server FIN/RST on an existing flow: clean up ─────────────
    // When the client closes the connection, the flow is done; drop it.
    if fin_rst {
        let key = (u32::from(src_ip), src_port);
        if flows.contains_key(&key) {
            flows.remove(&key);
            return true;
        }
    }

    // ── TTL sweep: drop expired entries ──────────────────────────────────
    // This runs on every packet that reaches here (rare for non-matching
    // traffic); it keeps the table bounded without a background thread.
    let now = Instant::now();
    flows.retain(|_, entry| now.duration_since(entry.created) < FLOW_TTL);

    false
}

/// A transparent redirect engine that funnels outbound HTTPS into a local MITM
/// listener and rewrites the responses back to the original server address.
pub struct RedirectEngine {
    handle: WinDivert<NetworkLayer>,
    mitm_port: u16,
    target_ip: Ipv4Addr,
    flows: Arc<Mutex<FlowTable>>,
    running: Arc<AtomicBool>,
    shutdown_handle: windivert::ShutdownHandle,
}

impl RedirectEngine {
    /// Open a redirect engine that sends outbound port-443 traffic to
    /// `<routable_local_ip>:<mitm_port>` (the local NIC IP, not loopback, so
    /// WinDivert-redirected packets arriving at the NIC IP reach the MITM
    /// listener bound to 0.0.0.0).
    ///
    /// The WinDivert filter excludes the upstream source-port segment
    /// `18100..=18199` used by the MITM listener's upstream connections, so the
    /// MITM's own upstream traffic is never redirected back into itself (no
    /// capture loop).
    pub fn new(mitm_port: u16) -> anyhow::Result<Self> {
        Self::with_target(mitm_port, routable_local_ip())
    }

    /// Open a redirect engine with an explicit redirect target IP (used by
    /// tests and by callers that already know the desired target).
    pub fn with_target(mitm_port: u16, target_ip: Ipv4Addr) -> anyhow::Result<Self> {
        // Capture outbound HTTPS plus the MITM listener's own responses, but
        // exclude the MITM upstream source-port segment to avoid redirecting
        // our own upstream connections back into the listener.
        let filter = format!(
            "tcp and ((tcp.DstPort == 443 or tcp.SrcPort == {mitm_port}) \
             and not (tcp.SrcPort >= 18100 and tcp.SrcPort <= 18199))"
        );
        let handle = WinDivert::network(&filter, 0, WinDivertFlags::default())?;
        let shutdown_handle = handle.shutdown_handle();
        Ok(Self {
            handle,
            mitm_port,
            target_ip,
            flows: Arc::new(Mutex::new(HashMap::new())),
            running: Arc::new(AtomicBool::new(false)),
            shutdown_handle,
        })
    }

    /// The local port the MITM listener must bind to.
    pub fn mitm_port(&self) -> u16 {
        self.mitm_port
    }

    /// The IP packets are redirected to (the routable local NIC IP).
    pub fn target_ip(&self) -> Ipv4Addr {
        self.target_ip
    }

    /// Number of tracked client flows (diagnostics / tests).
    pub fn tracked_flows(&self) -> usize {
        self.flows.lock().map(|f| f.len()).unwrap_or(0)
    }

    /// Mark the engine as running.
    pub fn start(&self) -> anyhow::Result<()> {
        self.running.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// Stop the engine and shut down the WinDivert handle.
    pub fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
        let _ = self.shutdown_handle.shutdown();
    }

    /// Whether the engine is running.
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    /// Receive one packet with a timeout.
    pub fn recv_packet<'a>(
        &self,
        buffer: &'a mut [u8],
        timeout_ms: u32,
    ) -> anyhow::Result<Option<WinDivertPacket<'a, NetworkLayer>>> {
        Ok(self.handle.recv_wait(buffer, timeout_ms)?)
    }

    /// Re-inject a (possibly rewritten) packet.
    pub fn send_packet(&self, packet: &WinDivertPacket<NetworkLayer>) -> anyhow::Result<u32> {
        Ok(self.handle.send(packet)?)
    }

    /// Rewrite a packet in place according to the redirect rules.
    ///
    /// Returns `true` when the packet was modified. The caller must re-inject the
    /// packet afterwards either way.
    pub fn rewrite(&self, packet: &mut WinDivertPacket<NetworkLayer>) -> bool {
        let data = match packet.data {
            std::borrow::Cow::Owned(ref mut d) => d,
            std::borrow::Cow::Borrowed(_) => return false,
        };
        let mut flows = match self.flows.lock() {
            Ok(f) => f,
            Err(_) => return false,
        };
        let changed =
            rewrite_packet(data, self.mitm_port, self.target_ip, &mut flows);
        drop(flows);
        if changed {
            let _ = packet.recalculate_checksums(ChecksumFlags::default());
        }
        changed
    }
}

/// Spawn a background thread that redirects outbound HTTPS to the MITM listener.
///
/// Every received packet is rewritten (when applicable) and re-injected so the
/// network stack keeps working. The thread exits when the engine is stopped
/// (`recv_wait` polls with a short timeout, so clearing the `running` flag is
/// sufficient; dropping the engine afterwards closes the WinDivert handle).
/// Returns a lightweight handle so the caller can stop the loop later.
pub fn spawn_redirect(eng: RedirectEngine) -> anyhow::Result<RedirectHandle> {
    let running = eng.running.clone();
    let handle = RedirectHandle {
        running: running.clone(),
    };
    std::thread::spawn(move || {
        let mut buffer = [0u8; 65535];
        while running.load(Ordering::SeqCst) {
            match eng.recv_packet(&mut buffer, 100) {
                Ok(Some(packet)) => {
                    // `recv_wait` yields a borrowed packet; take ownership so the
                    // rewrite can mutate the bytes and recompute checksums.
                    let mut owned = packet.into_owned();
                    eng.rewrite(&mut owned);
                    if let Err(e) = eng.send_packet(&owned) {
                        tracing::warn!(err = ?e, "WinDivert redirect re-inject failed");
                    }
                }
                Ok(None) => continue,
                Err(e) => {
                    tracing::warn!(err = ?e, "WinDivert redirect recv error");
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            }
        }
        tracing::info!("WinDivert redirect loop exited");
    });
    Ok(handle)
}

/// Lightweight handle to stop a redirect loop started by [`spawn_redirect`].
#[derive(Debug, Clone)]
pub struct RedirectHandle {
    running: Arc<AtomicBool>,
}

impl RedirectHandle {
    /// Stop the redirect loop gracefully.
    pub fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
    }

    /// Check whether the loop is still running.
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal IPv4/TCP packet for rewrite tests.
    fn tcp_packet(src: Ipv4Addr, sport: u16, dst: Ipv4Addr, dport: u16) -> Vec<u8> {
        let mut p = vec![0x45, 0x00, 0x00, 0x28, 0, 1, 0, 0, 64, 6, 0, 0];
        p.extend_from_slice(&src.octets());
        p.extend_from_slice(&dst.octets());
        p.extend_from_slice(&sport.to_be_bytes());
        p.extend_from_slice(&dport.to_be_bytes());
        // seq(4) + ack(4) + data_offset/flags(2) + window(2) + checksum(2) + urgent(2)
        p.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 80, 0x50, 0, 0, 0, 0, 0, 0]);
        p
    }

    #[test]
    fn rewrite_redirects_outbound_https_to_mitm() {
        let mut flows = FlowTable::new();
        let target = Ipv4Addr::new(10, 0, 0, 5);
        let mut pkt = tcp_packet(
            Ipv4Addr::new(192, 168, 1, 10),
            50000,
            Ipv4Addr::new(93, 184, 216, 34),
            443,
        );
        assert!(rewrite_packet(&mut pkt, 18080, target, &mut flows));
        assert_eq!(&pkt[16..20], &target.octets());
        assert_eq!(u16::from_be_bytes([pkt[22], pkt[23]]), 18080);
        assert_eq!(flows.len(), 1);
        assert_eq!(
            flows.get(&(u32::from(Ipv4Addr::new(192, 168, 1, 10)), 50000))
                .map(|e| e.server),
            Some(SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, 34), 443))
        );
    }

    #[test]
    fn rewrite_restores_server_address_on_response() {
        let mut flows = FlowTable::new();
        let target = Ipv4Addr::new(10, 0, 0, 5);
        // Register the flow via an outbound packet.
        let mut out = tcp_packet(
            Ipv4Addr::new(192, 168, 1, 10),
            50000,
            Ipv4Addr::new(93, 184, 216, 34),
            443,
        );
        rewrite_packet(&mut out, 18080, target, &mut flows);

        // Response from the MITM listener back to the client.
        let mut resp = tcp_packet(target, 18080, Ipv4Addr::new(192, 168, 1, 10), 50000);
        assert!(rewrite_packet(&mut resp, 18080, target, &mut flows));
        assert_eq!(&resp[12..16], &[93, 184, 216, 34]);
        assert_eq!(u16::from_be_bytes([resp[20], resp[21]]), 443);
    }

    #[test]
    fn rewrite_ignores_non_https_traffic() {
        let mut flows = FlowTable::new();
        let target = Ipv4Addr::new(10, 0, 0, 5);
        let mut pkt = tcp_packet(
            Ipv4Addr::new(192, 168, 1, 10),
            50000,
            Ipv4Addr::new(93, 184, 216, 34),
            80,
        );
        assert!(!rewrite_packet(&mut pkt, 18080, target, &mut flows));
        assert!(flows.is_empty());
    }

    #[test]
    fn rewrite_ignores_non_ipv4_and_short_packets() {
        let mut flows = FlowTable::new();
        let target = Ipv4Addr::new(10, 0, 0, 5);
        let mut short = vec![0u8; 10];
        assert!(!rewrite_packet(&mut short, 18080, target, &mut flows));

        // IPv6 version nibble (6) must be rejected.
        let mut v6 = vec![0x60u8; 40];
        assert!(!rewrite_packet(&mut v6, 18080, target, &mut flows));
    }

    #[test]
    fn rewrite_ignores_udp() {
        let mut flows = FlowTable::new();
        let target = Ipv4Addr::new(10, 0, 0, 5);
        let mut pkt = tcp_packet(
            Ipv4Addr::new(192, 168, 1, 10),
            50000,
            Ipv4Addr::new(93, 184, 216, 34),
            443,
        );
        pkt[IPV4_PROTO_OFFSET] = 17; // UDP
        assert!(!rewrite_packet(&mut pkt, 18080, target, &mut flows));
    }

    #[test]
    fn rewrite_ignores_upstream_source_port_segment() {
        let mut flows = FlowTable::new();
        let target = Ipv4Addr::new(10, 0, 0, 5);
        // A packet whose source port is in the upstream segment must not be
        // redirected (prevents capture loop).
        let mut pkt = tcp_packet(
            Ipv4Addr::new(10, 0, 0, 1),
            18100,
            Ipv4Addr::new(93, 184, 216, 34),
            443,
        );
        assert!(!rewrite_packet(&mut pkt, 18080, target, &mut flows));
        assert!(flows.is_empty());

        let mut pkt2 = tcp_packet(
            Ipv4Addr::new(10, 0, 0, 1),
            18199,
            Ipv4Addr::new(93, 184, 216, 34),
            443,
        );
        assert!(!rewrite_packet(&mut pkt2, 18080, target, &mut flows));
        assert!(flows.is_empty());
    }

    #[test]
    fn redirect_target_is_routable_not_loopback() {
        // On any real machine the routable IP is a NIC address, not 127.0.0.1.
        // This is the key invariant for transparent redirect: WinDivert
        // delivers redirected packets to the NIC IP, so the MITM listener
        // (bound to 0.0.0.0) must be redirected there.
        let ip = routable_local_ip();
        assert_ne!(
            ip,
            Ipv4Addr::LOCALHOST,
            "routable_local_ip() must not return loopback on a networked machine"
        );
    }

    #[test]
    fn rewrite_cleans_up_flow_on_client_fin() {
        let mut flows = FlowTable::new();
        let target = Ipv4Addr::new(10, 0, 0, 5);
        // Register the flow via an outbound packet.
        let mut out = tcp_packet(
            Ipv4Addr::new(192, 168, 1, 10),
            50000,
            Ipv4Addr::new(93, 184, 216, 34),
            443,
        );
        rewrite_packet(&mut out, 18080, target, &mut flows);
        assert_eq!(flows.len(), 1);

        // Client sends FIN (flag 0x01) on the same flow; the entry must be
        // removed so the table does not grow unboundedly.
        let mut fin = tcp_packet(
            Ipv4Addr::new(192, 168, 1, 10),
            50000,
            Ipv4Addr::new(93, 184, 216, 34),
            443,
        );
        // Set the FIN flag (offset 13 within the TCP header, after 20-byte IP
        // header + 4-byte ports + 4-byte seq + 4-byte ack = byte 13).
        let ihl = 20;
        fin[ihl + 13] = TCP_FIN;
        assert!(rewrite_packet(&mut fin, 18080, target, &mut flows));
        assert!(flows.is_empty());
    }
}
