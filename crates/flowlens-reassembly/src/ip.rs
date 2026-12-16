//! IPv4/IPv6 → TCP segment extraction (transport demux for reassembly).
//!
//! Scope of M2/W1: plain unfragmented TCP over IPv4/IPv6. IP fragments are
//! reported as `None` (not silently corrupted); the capture layer very rarely
//! emits them for HTTP traffic, and full IP reassembly is deliberately out of
//! scope (DEVELOPMENT_PLAN §5/§6 — revisit only if real traffic proves a need).

use crate::flow::{Endpoint, TcpFlags, TcpSegment};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const IPPROTO_TCP: u8 = 6;
const TCP_FLAG_OFFSET_BYTE: usize = 13;
const TCP_SEQ_OFFSET: usize = 4;
const TCP_ACK_OFFSET: usize = 8;
const TCP_DATA_OFFSET_BYTE: usize = 12;
/// Minimum TCP header without options.
const TCP_MIN_LEN: usize = 20;

/// Extract a TCP segment from a raw IP packet (v4 or v6).
///
/// Returns `None` for: truncated packets, non-TCP packets, IP fragments,
/// and IPv6 packets with extension headers before TCP (M2 scope).
pub fn segment_from_ip(packet: &[u8], timestamp_micros: i64) -> Option<TcpSegment> {
    let version = *packet.first()? >> 4;
    let (src, dst, l4) = match version {
        4 => parse_v4(packet)?,
        6 => parse_v6(packet)?,
        _ => return None,
    };
    parse_tcp(packet, l4, src, dst, timestamp_micros)
}

fn parse_v4(packet: &[u8]) -> Option<(IpAddr, IpAddr, usize)> {
    if packet.len() < 20 {
        return None;
    }
    let ihl = (packet[0] & 0x0f) as usize * 4;
    if ihl < 20 || packet.len() < ihl {
        return None;
    }
    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if total_len < ihl || packet.len() < total_len {
        return None;
    }
    if packet[9] != IPPROTO_TCP {
        return None;
    }
    // Fragmented (MF set or non-zero offset): out of M2 scope, refuse loudly.
    let frag_field = u16::from_be_bytes([packet[6], packet[7]]);
    if frag_field & 0x3fff != 0 {
        return None;
    }
    let src = IpAddr::V4(Ipv4Addr::new(
        packet[12], packet[13], packet[14], packet[15],
    ));
    let dst = IpAddr::V4(Ipv4Addr::new(
        packet[16], packet[17], packet[18], packet[19],
    ));
    Some((src, dst, ihl))
}

fn parse_v6(packet: &[u8]) -> Option<(IpAddr, IpAddr, usize)> {
    if packet.len() < 40 {
        return None;
    }
    // Extension headers before TCP are out of M2 scope; only "next = TCP".
    if packet[6] != IPPROTO_TCP {
        return None;
    }
    let src = IpAddr::V6(Ipv6Addr::from(
        TryInto::<[u8; 16]>::try_into(&packet[8..24]).expect("checked length"),
    ));
    let dst = IpAddr::V6(Ipv6Addr::from(
        TryInto::<[u8; 16]>::try_into(&packet[24..40]).expect("checked length"),
    ));
    Some((src, dst, 40))
}

fn parse_tcp(
    packet: &[u8],
    l4: usize,
    src: IpAddr,
    dst: IpAddr,
    timestamp_micros: i64,
) -> Option<TcpSegment> {
    let end = packet.len();
    if l4 + TCP_MIN_LEN > end {
        return None;
    }
    let header_len = ((packet[l4 + TCP_DATA_OFFSET_BYTE] >> 4) as usize) * 4;
    if header_len < TCP_MIN_LEN || l4 + header_len > end {
        return None;
    }
    let src_port = u16::from_be_bytes([packet[l4], packet[l4 + 1]]);
    let dst_port = u16::from_be_bytes([packet[l4 + 2], packet[l4 + 3]]);
    let seq = u32::from_be_bytes([
        packet[l4 + TCP_SEQ_OFFSET],
        packet[l4 + TCP_SEQ_OFFSET + 1],
        packet[l4 + TCP_SEQ_OFFSET + 2],
        packet[l4 + TCP_SEQ_OFFSET + 3],
    ]);
    let ack = u32::from_be_bytes([
        packet[l4 + TCP_ACK_OFFSET],
        packet[l4 + TCP_ACK_OFFSET + 1],
        packet[l4 + TCP_ACK_OFFSET + 2],
        packet[l4 + TCP_ACK_OFFSET + 3],
    ]);
    let flags = TcpFlags(packet[l4 + TCP_FLAG_OFFSET_BYTE]);
    let payload = packet[l4 + header_len..end].to_vec();
    Some(TcpSegment {
        timestamp_micros,
        src: Endpoint::new(src, src_port),
        dst: Endpoint::new(dst, dst_port),
        seq,
        ack,
        flags,
        payload,
    })
}

/// Build a minimal IPv4+TCP packet (test helper, also used by the bench).
#[allow(clippy::too_many_arguments)]
pub fn ipv4_tcp_packet(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let tcp_len = TCP_MIN_LEN + payload.len();
    let total_len = 20 + tcp_len;
    let mut pkt = Vec::with_capacity(total_len);
    // IPv4 header.
    pkt.push(0x45);
    pkt.push(0);
    pkt.extend_from_slice(&(total_len as u16).to_be_bytes());
    pkt.extend_from_slice(&[0, 0, 0x40, 0]); // id, flags=DF, offset=0
    pkt.push(64); // ttl
    pkt.push(IPPROTO_TCP);
    pkt.push(0);
    pkt.push(0); // checksum (not verified)
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    // TCP header.
    pkt.extend_from_slice(&src_port.to_be_bytes());
    pkt.extend_from_slice(&dst_port.to_be_bytes());
    pkt.extend_from_slice(&seq.to_be_bytes());
    pkt.extend_from_slice(&ack.to_be_bytes());
    pkt.push(((TCP_MIN_LEN / 4) << 4) as u8); // data offset
    pkt.push(flags);
    // window, checksum, urgent pointer (6 bytes to reach the 20-byte header).
    pkt.extend_from_slice(&[0xff, 0xff, 0, 0, 0, 0]);
    pkt.extend_from_slice(payload);
    pkt
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::TcpFlags;

    #[test]
    fn roundtrips_a_syn_packet() {
        let pkt = ipv4_tcp_packet(
            "10.0.0.1".parse().unwrap(),
            "10.0.0.2".parse().unwrap(),
            12345,
            80,
            1000,
            0,
            TcpFlags::SYN | TcpFlags::ACK,
            b"hi",
        );
        let seg = segment_from_ip(&pkt, 42).expect("parses");
        assert_eq!(seg.src.port, 12345);
        assert_eq!(seg.dst.port, 80);
        assert_eq!(seg.seq, 1000);
        assert_eq!(seg.ack, 0);
        assert!(seg.flags.has(TcpFlags::SYN));
        assert!(!seg.flags.has(TcpFlags::RST));
        assert_eq!(seg.payload, b"hi");
        assert_eq!(seg.timestamp_micros, 42);
    }

    #[test]
    fn truncated_packets_are_rejected() {
        let pkt = ipv4_tcp_packet(
            "1.1.1.1".parse().unwrap(),
            "2.2.2.2".parse().unwrap(),
            1,
            2,
            0,
            0,
            TcpFlags::PSH | TcpFlags::ACK,
            b"payload",
        );
        for cut in [0usize, 4, 20, 27, 39, 40] {
            assert!(
                segment_from_ip(&pkt[..cut], 0).is_none(),
                "cut at {cut} must not parse"
            );
        }
        // Full packet still parses.
        assert!(segment_from_ip(&pkt, 0).is_some());
    }

    #[test]
    fn ip_fragments_are_refused_not_corrupted() {
        let mut pkt = ipv4_tcp_packet(
            "1.1.1.1".parse().unwrap(),
            "2.2.2.2".parse().unwrap(),
            1,
            2,
            0,
            0,
            TcpFlags::PSH | TcpFlags::ACK,
            b"payload",
        );
        // Set fragment offset (non-zero).
        pkt[6..8].copy_from_slice(&1u16.to_be_bytes());
        assert!(segment_from_ip(&pkt, 0).is_none());
        // More-fragments flag alone also refuses.
        pkt[6..8].copy_from_slice(&0x2000u16.to_be_bytes());
        assert!(segment_from_ip(&pkt, 0).is_none());
    }

    #[test]
    fn non_tcp_and_bad_version_are_rejected() {
        let mut udp = ipv4_tcp_packet(
            "1.1.1.1".parse().unwrap(),
            "2.2.2.2".parse().unwrap(),
            1,
            2,
            0,
            0,
            0,
            b"x",
        );
        udp[9] = 17; // UDP
        assert!(segment_from_ip(&udp, 0).is_none());
        let mut bad = udp.clone();
        bad[0] = 0x55; // version 5
        assert!(segment_from_ip(&bad, 0).is_none());
    }

    #[test]
    fn ipv6_tcp_parses() {
        let mut pkt = Vec::new();
        pkt.push(0x60); // version 6
        pkt.extend_from_slice(&[0, 0, 0, 0, 0, IPPROTO_TCP, 64]);
        pkt.extend_from_slice(&[0u8; 16]); // src
        pkt.extend_from_slice(&[1u8; 16]); // dst
                                           // TCP header.
        pkt.extend_from_slice(&10u16.to_be_bytes());
        pkt.extend_from_slice(&80u16.to_be_bytes());
        pkt.extend_from_slice(&5u32.to_be_bytes());
        pkt.extend_from_slice(&0u32.to_be_bytes());
        pkt.push(((TCP_MIN_LEN / 4) << 4) as u8);
        pkt.push(TcpFlags::PSH | TcpFlags::ACK);
        pkt.extend_from_slice(&[0xff, 0xff, 0, 0, 0, 0]);
        pkt.extend_from_slice(b"v6!");
        let seg = segment_from_ip(&pkt, 7).expect("parses");
        assert_eq!(seg.seq, 5);
        assert_eq!(seg.payload, b"v6!");
        assert_eq!(seg.src.ip, IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        assert_eq!(seg.dst.ip, IpAddr::V6(Ipv6Addr::from([1u8; 16])));
    }

    #[test]
    fn tcp_options_are_skipped() {
        // Data offset = 6 words (24 bytes) => 4 option bytes.
        let mut pkt = ipv4_tcp_packet(
            "1.1.1.1".parse().unwrap(),
            "2.2.2.2".parse().unwrap(),
            1,
            2,
            9,
            0,
            TcpFlags::PSH | TcpFlags::ACK,
            b"data",
        );
        // 20-byte base TCP header starts at 20; grow to 24 with NOPs.
        for _ in 0..4 {
            pkt.insert(40, 1); // NOP option, between header and payload
        }
        pkt[32] = 6 << 4; // data offset byte: 6 words = 24 bytes
        let total = pkt.len() as u16;
        pkt[2..4].copy_from_slice(&total.to_be_bytes());
        let seg = segment_from_ip(&pkt, 0).expect("parses");
        assert_eq!(seg.payload, b"data");
    }
}
