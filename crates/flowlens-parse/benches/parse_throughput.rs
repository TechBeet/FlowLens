//! Single-stream throughput baseline for the HTTP/1.1 parser (W3).
//!
//! Run with `cargo bench -p flowlens-parse`. The numbers are a regression
//! baseline, not a gate: the quality gates never depend on bench timings.

use criterion::{criterion_group, criterion_main, Criterion, Throughput};
use flowlens_parse::{HttpParser, Side};

fn build_request(target_body: usize) -> Vec<u8> {
    let mut raw = format!(
        "POST /api/v1/transactions/12345?verbose=true HTTP/1.1\r\n\
         Host: api.example.com:8443\r\n\
         User-Agent: curl/8.23.0\r\n\
         Accept: */*\r\n\
         Content-Type: application/json\r\n\
         Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.signature\r\n\
         X-Request-Id: 0f8a9b7c-6d5e-4f3a-2b1c-0d9e8f7a6b5c\r\n\
         Content-Length: {target_body}\r\n\
         Connection: keep-alive\r\n\r\n"
    );
    raw.push_str(&"x".repeat(target_body));
    raw.into_bytes()
}

fn build_chunked_response() -> Vec<u8> {
    let mut raw = String::from(
        "HTTP/1.1 200 OK\r\n\
         Content-Type: application/json\r\n\
         Transfer-Encoding: chunked\r\n\
         Connection: keep-alive\r\n\r\n",
    );
    for i in 0..16 {
        let chunk = format!("{:x};part={i}\r\n", 512);
        raw.push_str(&chunk);
        raw.push_str(&"y".repeat(512));
        raw.push_str("\r\n");
    }
    raw.push_str("0\r\nX-Checksum: deadbeef\r\n\r\n");
    raw.into_bytes()
}

fn bench_single_stream(c: &mut Criterion) {
    let mut group = c.benchmark_group("http1_parse");

    let request = build_request(1024);
    group.throughput(Throughput::Bytes(request.len() as u64));
    group.bench_function("post_request_1k_body", |b| {
        b.iter(|| {
            let mut p = HttpParser::new_request(Side::A);
            let msgs = p.feed(&request).expect("valid request parses");
            assert_eq!(msgs.len(), 1);
            std::hint::black_box(msgs);
        })
    });

    let response = build_chunked_response();
    group.throughput(Throughput::Bytes(response.len() as u64));
    group.bench_function("chunked_response_8k", |b| {
        b.iter(|| {
            let mut p = HttpParser::new_response(Side::B);
            let msgs = p.feed(&response).expect("valid response parses");
            assert_eq!(msgs.len(), 1);
            std::hint::black_box(msgs);
        })
    });

    // Pipelined keep-alive burst: many small messages on one stream.
    let mut pipelined = Vec::new();
    for i in 0..32 {
        pipelined
            .extend_from_slice(format!("GET /resource/{i} HTTP/1.1\r\nHost: h\r\n\r\n").as_bytes());
    }
    group.throughput(Throughput::Bytes(pipelined.len() as u64));
    group.bench_function("pipelined_32_gets", |b| {
        b.iter(|| {
            let mut p = HttpParser::new_request(Side::A);
            let msgs = p.feed(&pipelined).expect("valid pipelined requests parse");
            assert_eq!(msgs.len(), 32);
            std::hint::black_box(msgs);
        })
    });

    group.finish();
}

criterion_group!(benches, bench_single_stream);
criterion_main!(benches);
