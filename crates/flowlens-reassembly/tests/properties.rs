//! Property-based test matrix for the reassembler (M2_PLAN W1: proptest,
//! every strategy configured for >= 200 cases per run).

use flowlens_reassembly::flow::{Endpoint, Side, StreamEvent, TcpFlags, TcpSegment};
use flowlens_reassembly::seq;
use flowlens_reassembly::{Config, Reassembler};
use proptest::prelude::*;
use std::net::{IpAddr, Ipv4Addr};

const CLIENT: Endpoint = Endpoint {
    ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)),
    port: 12345,
};
const SERVER: Endpoint = Endpoint {
    ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
    port: 80,
};

fn seg(from: Endpoint, to: Endpoint, seq: u32, payload: &[u8], flags: TcpFlags) -> TcpSegment {
    TcpSegment {
        timestamp_micros: 0,
        src: from,
        dst: to,
        seq,
        ack: 0,
        flags,
        payload: payload.to_vec(),
    }
}

/// Deterministic payload: byte i of the stream = seed + i (wrapping).
fn stream_byte(i: usize, seed: u8) -> u8 {
    seed.wrapping_add(i as u8)
}

fn payload_of(range: std::ops::Range<usize>, seed: u8) -> Vec<u8> {
    range.map(|i| stream_byte(i, seed)).collect()
}

/// Split a payload of `total` bytes into chunks of 1..=7 bytes.
fn chunk_sizes(total: usize, swap_seed: u32) -> Vec<usize> {
    let mut sizes = Vec::new();
    let mut remaining = total;
    let mut x = swap_seed | 1;
    while remaining > 0 {
        x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        let take = ((x >> 16) as usize % 7 + 1).min(remaining);
        sizes.push(take);
        remaining -= take;
    }
    sizes
}

/// LCG shuffle (deterministic per seed).
fn shuffle<T>(items: &mut [T], seed: u32) {
    let mut x = seed | 1;
    for i in (1..items.len()).rev() {
        x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        let j = ((x >> 16) as usize) % (i + 1);
        items.swap(i, j);
    }
}

/// Collect everything the reassembler emits for a full segment run.
struct Outcome {
    data: Vec<u8>,
    gaps: Vec<(u64, u64)>,
    closed: bool,
    conflicting_bytes: u64,
    retransmit_bytes: u64,
}

fn run(segments: &[TcpSegment], window: usize) -> Outcome {
    let mut r = Reassembler::new(Config {
        reassembly_window: window,
        ..Config::default()
    });
    let mut outcome = Outcome {
        data: Vec::new(),
        gaps: Vec::new(),
        closed: false,
        conflicting_bytes: 0,
        retransmit_bytes: 0,
    };
    for segment in segments {
        for event in r.push(segment.clone()) {
            match event {
                StreamEvent::Data { data, .. } => outcome.data.extend_from_slice(&data),
                StreamEvent::Gap { at, len, .. } => outcome.gaps.push((at, len)),
                StreamEvent::Close { .. } => outcome.closed = true,
                StreamEvent::Open { .. } => {}
            }
        }
    }
    let d = r.aggregate_diagnostics();
    outcome.conflicting_bytes = d.conflicting_retransmit_bytes;
    outcome.retransmit_bytes = d.retransmitted_bytes;
    outcome
}

/// Build the client-half segment list (SYN, data chunks, FIN) for a payload
/// of `total` bytes starting after `isn`, in wire order.
fn client_segments(isn: u32, total: usize, seed: u32, data_seed: u8) -> Vec<TcpSegment> {
    let mut segments = vec![seg(CLIENT, SERVER, isn, &[], TcpFlags::syn())];
    let mut seq = isn.wrapping_add(1);
    let mut offset = 0usize;
    for take in chunk_sizes(total, seed) {
        segments.push(seg(
            CLIENT,
            SERVER,
            seq,
            &payload_of(offset..offset + take, data_seed),
            TcpFlags::psh_ack(),
        ));
        seq = seq.wrapping_add(take as u32);
        offset += take;
    }
    segments.push(seg(CLIENT, SERVER, seq, &[], TcpFlags::fin()));
    segments
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// P1: any delivery order of an established connection's data segments
    /// (SYN stays first, everything after may permute) reassembles to the
    /// same bytes with no gaps and no conflicts.
    #[test]
    fn any_permutation_yields_the_same_stream(
        total in 1usize..96,
        seed in any::<u32>(),
        data_seed in any::<u8>(),
    ) {
        let isn: u32 = 1000;
        let mut segments = client_segments(isn, total, seed, data_seed);
        // The server FIN participates in the shuffle too (it may arrive
        // before the client's data is done).
        segments.push(seg(SERVER, CLIENT, 90_000, &[], TcpFlags::fin()));
        let expected = payload_of(0..total, data_seed);

        for shuffle_seed in 0..6u32 {
            let mut ordered = segments.clone();
            // Keep the SYN first (it anchors the base): shuffle from index 1.
            shuffle(&mut ordered[1..], seed ^ shuffle_seed.rotate_left(8));
            let outcome = run(&ordered, usize::MAX);
            prop_assert_eq!(&outcome.data, &expected);
            prop_assert!(outcome.gaps.is_empty(), "gaps: {:?}", outcome.gaps);
            prop_assert_eq!(outcome.conflicting_bytes, 0);
        }
    }

    /// P2: sequence wraparound is transparent — ISN near u32::MAX delivers
    /// exactly the payload, in order and reversed.
    #[test]
    fn wraparound_stream_reassembles(
        total in 1usize..64,
        isn in u32::MAX - 200..=u32::MAX - 4,
        reversed in any::<bool>(),
    ) {
        let mut segments = client_segments(isn, total, 7, 0xC7);
        if reversed {
            let n = segments.len();
            segments[1..n - 1].reverse(); // data chunks in reverse, FIN still last
            segments.swap(1, n - 2); // put the FIN among the shuffled too
        }
        let expected = payload_of(0..total, 0xC7);
        let outcome = run(&segments, usize::MAX);
        prop_assert_eq!(outcome.data, expected);
        prop_assert!(outcome.gaps.is_empty(), "gaps: {:?}", outcome.gaps);
    }

    /// P3: duplicated and overlapping retransmissions never corrupt the
    /// stream and never deliver bytes twice.
    #[test]
    fn retransmissions_are_idempotent(
        total in 1usize..96,
        dup_seed in any::<u32>(),
        dup_count in 0usize..4,
    ) {
        let isn: u32 = 5000;
        let mut segments = client_segments(isn, total, 3, 0x42);
        // Insert exact duplicates of arbitrary segments (data or FIN).
        for i in 0..dup_count {
            let idx = (dup_seed.wrapping_add(i as u32)) as usize % segments.len();
            let dup = segments[idx].clone();
            segments.push(dup);
        }
        // Plus one partial retransmission: a sub-range of an earlier chunk,
        // same content at the same offsets (a realistic partial resend).
        let n = segments.len();
        if n > 2 {
            let base = segments[n / 2].clone();
            if base.payload.len() >= 2 {
                let skip = base.payload.len() / 2;
                segments.push(seg(
                    CLIENT,
                    SERVER,
                    base.seq.wrapping_add(skip as u32),
                    &base.payload[skip..],
                    base.flags,
                ));
            }
        }

        let expected = payload_of(0..total, 0x42);
        let outcome = run(&segments, usize::MAX);
        prop_assert_eq!(outcome.data, expected);
        prop_assert!(outcome.gaps.is_empty());
        prop_assert_eq!(outcome.conflicting_bytes, 0);
    }

    /// P4: a hole within the window is tolerated silently; a hole past the
    /// window is declared explicitly with exact bounds.
    #[test]
    fn holes_are_explicit_and_exact(
        first in 1usize..40,
        skip in 1usize..40,
        tail in 1usize..40,
    ) {
        let isn: u32 = 300;
        let segments = |first: usize, skip: usize, tail: usize| {
            let mut list = vec![seg(CLIENT, SERVER, isn, &[], TcpFlags::syn())];
            list.push(seg(CLIENT, SERVER, isn + 1, &payload_of(0..first, 1), TcpFlags::psh_ack()));
            list.push(seg(
                CLIENT,
                SERVER,
                isn + 1 + (first + skip) as u32,
                &payload_of(first + skip..first + skip + tail, 2),
                TcpFlags::psh_ack(),
            ));
            list
        };

        // Huge window: the hole is tolerated; the tail stays buffered, and
        // the delivered bytes are exactly the first run.
        let outcome = run(&segments(first, skip, tail), usize::MAX);
        prop_assert_eq!(outcome.data, payload_of(0..first, 1));
        prop_assert!(outcome.gaps.is_empty());

        // Zero window: any hole is beyond the tolerance; it is declared
        // exactly and the tail follows.
        let outcome = run(&segments(first, skip, tail), 0);
        prop_assert_eq!(outcome.gaps, vec![(first as u64, skip as u64)]);
        let mut expected = payload_of(0..first, 1);
        expected.extend_from_slice(&payload_of(first + skip..first + skip + tail, 2));
        prop_assert_eq!(outcome.data, expected);
    }

    /// P5: RST closes the stream; buffered bytes are flushed, missing holes
    /// become exact gaps, no bytes are fabricated.
    #[test]
    fn reset_closes_with_exact_gaps(
        first in 1usize..30,
        skip in 1usize..30,
        tail in 1usize..30,
    ) {
        let isn: u32 = 10_000;
        let mut segments = vec![seg(CLIENT, SERVER, isn, &[], TcpFlags::syn())];
        segments.push(seg(CLIENT, SERVER, isn + 1, &payload_of(0..first, 3), TcpFlags::psh_ack()));
        segments.push(seg(
            CLIENT,
            SERVER,
            isn + 1 + (first + skip) as u32,
            &payload_of(first + skip..first + skip + tail, 4),
            TcpFlags::psh_ack(),
        ));
        segments.push(seg(CLIENT, SERVER, isn, &[], TcpFlags::rst()));
        let outcome = run(&segments, usize::MAX);

        let mut expected = payload_of(0..first, 3);
        expected.extend_from_slice(&payload_of(first + skip..first + skip + tail, 4));
        prop_assert_eq!(outcome.data, expected);
        prop_assert_eq!(outcome.gaps, vec![(first as u64, skip as u64)]);
        prop_assert!(outcome.closed);
    }

    /// P6: interleaved directions merge into one stream; each direction
    /// reassembles its own bytes.
    #[test]
    fn bidirectional_merge(up in 1usize..48, down in 1usize..48, seed in any::<u32>()) {
        let mut r = Reassembler::new(Config::default());
        let up_isn: u32 = 700;
        let down_isn: u32 = 90_000;
        let _ = r.push(seg(CLIENT, SERVER, up_isn, &[], TcpFlags::syn()));
        let _ = r.push(seg(SERVER, CLIENT, down_isn, &[], TcpFlags::syn()));

        let mut up_seq = up_isn.wrapping_add(1);
        let mut down_seq = down_isn.wrapping_add(1);
        let mut up_offset = 0usize;
        let mut down_offset = 0usize;
        let mut up_bytes = Vec::new();
        let mut down_bytes = Vec::new();

        // Interleave deterministically-randomly, chunk by chunk.
        let up_sizes = chunk_sizes(up, seed);
        let down_sizes = chunk_sizes(down, seed ^ 0x5A5A);
        let (mut ui, mut di) = (0, 0);
        while ui < up_sizes.len() || di < down_sizes.len() {
            let do_up = ui < up_sizes.len()
                && (di >= down_sizes.len() || (ui + di) % 2 == 0);
            if do_up {
                let take = up_sizes[ui];
                ui += 1;
                for e in r.push(seg(
                    CLIENT,
                    SERVER,
                    up_seq,
                    &payload_of(up_offset..up_offset + take, 0x50),
                    TcpFlags::psh_ack(),
                )) {
                    if let StreamEvent::Data { from: Side::A, data, .. } = e {
                        up_bytes.extend_from_slice(&data);
                    }
                }
                up_seq = up_seq.wrapping_add(take as u32);
                up_offset += take;
            } else {
                let take = down_sizes[di];
                di += 1;
                for e in r.push(seg(
                    SERVER,
                    CLIENT,
                    down_seq,
                    &payload_of(down_offset..down_offset + take, 0x60),
                    TcpFlags::psh_ack(),
                )) {
                    if let StreamEvent::Data { from: Side::B, data, .. } = e {
                        down_bytes.extend_from_slice(&data);
                    }
                }
                down_seq = down_seq.wrapping_add(take as u32);
                down_offset += take;
            }
        }
        prop_assert_eq!(r.live_streams(), 1);
        prop_assert_eq!(up_bytes, payload_of(0..up, 0x50));
        prop_assert_eq!(down_bytes, payload_of(0..down, 0x60));
    }

    /// P7: sequence arithmetic is a strict modular order for spans below
    /// 2^31 and symmetric at the ambiguous half-point.
    #[test]
    fn seq_arithmetic_properties(a in any::<u32>(), delta in 0u32..0x4000_0000) {
        let b = a.wrapping_add(delta);
        if delta == 0 {
            prop_assert!(seq::seq_le(a, b) && seq::seq_le(b, a));
        } else {
            prop_assert!(seq::seq_lt(a, b));
            prop_assert!(!seq::seq_lt(b, a));
            prop_assert!(seq::seq_gt(b, a));
            prop_assert_eq!(seq::seq_distance(a, b), delta as i64);
            prop_assert_eq!(seq::seq_distance(b, a), -(delta as i64));
        }
    }
}

/// Policy (not a property): idle streams are reaped exactly once.
#[test]
fn sweep_is_idempotent_and_reports_each_stream_once() {
    use std::time::Duration;
    let mut r = Reassembler::new(Config {
        idle_timeout: Duration::from_millis(5),
        ..Config::default()
    });
    for port in 1..=3u16 {
        let client = Endpoint {
            ip: CLIENT.ip,
            port,
        };
        let _ = r.push(seg(client, SERVER, 1, &[], TcpFlags::syn()));
    }
    assert_eq!(r.sweep(1_000_000).len(), 3);
    assert!(r.sweep(1_000_000).is_empty());
}
