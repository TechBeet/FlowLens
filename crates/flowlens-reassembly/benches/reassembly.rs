//! Reassembly throughput benchmarks (M2/W1: W4 uses these numbers to size the
//! ring store; run with `cargo bench -p flowlens-reassembly`).

use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use flowlens_reassembly::flow::{Endpoint, TcpFlags, TcpSegment};
use flowlens_reassembly::{Config, Reassembler};
use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr};

fn endpoint(port: u16) -> Endpoint {
    Endpoint::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), port)
}

fn segment(seq: u32, payload: &'static [u8]) -> TcpSegment {
    TcpSegment {
        timestamp_micros: 0,
        src: endpoint(12345),
        dst: endpoint(80),
        seq,
        ack: 0,
        flags: TcpFlags::psh_ack(),
        payload: payload.to_vec(),
    }
}

/// 1460-byte segments in order: the honest in-order case (bulk download).
fn bench_in_order(c: &mut Criterion) {
    let mut group = c.benchmark_group("reassembly");
    group.throughput(Throughput::Bytes(1460));
    group.bench_function("in_order_1460", |b: &mut criterion::Bencher| {
        let payload: &'static [u8] = Box::leak(vec![0xA5u8; 1460].into_boxed_slice());
        b.iter(|| {
            let mut r = Reassembler::new(Config::default());
            let mut seq = 1000u32;
            for _ in 0..16 {
                black_box(r.push(segment(seq, payload)));
                seq = seq.wrapping_add(payload.len() as u32);
            }
        });
    });
    group.finish();
}

/// Two-segment swap: every other pair arrives out of order, which exercises
/// the BTreeMap window insert + coalesce path.
fn bench_out_of_order(c: &mut Criterion) {
    let mut group = c.benchmark_group("reassembly");
    group.throughput(Throughput::Bytes(2920));
    group.bench_function("out_of_order_pairs", |b: &mut criterion::Bencher| {
        let payload: &'static [u8] = Box::leak(vec![0x5Au8; 1460].into_boxed_slice());
        b.iter(|| {
            let mut r = Reassembler::new(Config::default());
            let mut seq = 1000u32;
            for _ in 0..8 {
                // Second half first, then the first half.
                black_box(r.push(segment(seq.wrapping_add(1460), payload)));
                black_box(r.push(segment(seq, payload)));
                seq = seq.wrapping_add(2920);
            }
        });
    });
    group.finish();
}

criterion_group!(benches, bench_in_order, bench_out_of_order);
criterion_main!(benches);
