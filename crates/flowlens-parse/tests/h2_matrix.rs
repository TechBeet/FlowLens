//! HTTP/2 parser matrix (plan §13 M5 DoD: 四协议 fixture 全绿、
//! h2 多流归并正确性 fuzz).
//!
//! Frames are assembled by the local builders (literal-without-indexing
//! HPACK, which any decoder accepts) so the expected bytes are explicit.
//! Feeding is **direction-aware** (RFC7540: each direction is its own
//! frame stream with its own HPACK context), so every part carries a
//! `from_client` tag. The committed fixtures use the same `c`/`s` hex
//! line format as the WebSocket fixture.

use flowlens_parse::{H2Error, H2Parser, HttpMessage, H2_PREFACE};

// ----------------------------- builders -----------------------------

/// One direction-tagged chunk: `(from_client, bytes)`.
type Part = (bool, Vec<u8>);

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn frame(kind: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let len = payload.len();
    let mut f = vec![
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
        kind,
        flags,
    ];
    f.extend_from_slice(&stream_id.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

/// Literal header field without indexing, new name (always legal HPACK).
fn lit(name: &str, value: &str) -> Vec<u8> {
    assert!(
        name.len() < 127 && value.len() < 127,
        "test headers are short"
    );
    let mut v = vec![0x00, name.len() as u8];
    v.extend_from_slice(name.as_bytes());
    v.push(value.len() as u8);
    v.extend_from_slice(value.as_bytes());
    v
}

fn header_block(pairs: &[(&str, &str)]) -> Vec<u8> {
    pairs.iter().flat_map(|(n, v)| lit(n, v)).collect()
}

const SETTINGS: u8 = 0x4;
const HEADERS: u8 = 0x1;
const DATA: u8 = 0x0;
const RST: u8 = 0x3;
const CONTINUATION: u8 = 0x9;
const F_END_STREAM: u8 = 0x01;
const F_END_HEADERS: u8 = 0x04;
const F_ACK: u8 = 0x01;

/// `(from_client, bytes)` of an empty SETTINGS / its ACK.
fn settings_frame(server: bool) -> Part {
    if server {
        (false, frame(SETTINGS, 0, 0, &[]))
    } else {
        (true, frame(SETTINGS, F_ACK, 0, &[]))
    }
}

/// Request HEADERS (no body): END_STREAM | END_HEADERS, client → server.
fn request_headers(stream: u32, path: &str, extra: &[(&str, &str)]) -> Part {
    let mut pairs = vec![
        (":method", "GET"),
        (":path", path),
        (":scheme", "https"),
        (":authority", "example.com"),
    ];
    pairs.extend_from_slice(extra);
    (
        true,
        frame(
            HEADERS,
            F_END_STREAM | F_END_HEADERS,
            stream,
            &header_block(&pairs),
        ),
    )
}

/// Response HEADERS without END_STREAM (a DATA frame follows).
fn response_headers(stream: u32, status: u16, extra: &[(&str, &str)]) -> Part {
    let status_str = status.to_string();
    let mut pairs = vec![(":status", status_str.as_str())];
    pairs.extend_from_slice(extra);
    (
        false,
        frame(HEADERS, F_END_HEADERS, stream, &header_block(&pairs)),
    )
}

/// Response HEADERS ending the stream (no body).
fn response_headers_end(stream: u32, status: u16) -> Part {
    let status_str = status.to_string();
    (
        false,
        frame(
            HEADERS,
            F_END_STREAM | F_END_HEADERS,
            stream,
            &header_block(&[(":status", status_str.as_str())]),
        ),
    )
}

/// Response DATA frame (server → client).
fn data(stream: u32, body: &str, end: bool) -> Part {
    (
        false,
        frame(
            DATA,
            if end { F_END_STREAM } else { 0 },
            stream,
            body.as_bytes(),
        ),
    )
}

/// Feed a whole conversation (preface first) and collect every message.
fn run(parts: &[Part]) -> Result<Vec<HttpMessage>, H2Error> {
    let mut p = H2Parser::new();
    let mut out = Vec::new();
    out.extend(p.feed(true, H2_PREFACE, 0)?);
    for (i, (from_client, bytes)) in parts.iter().enumerate() {
        out.extend(p.feed(*from_client, bytes, ((i + 1) * 1000) as i64)?);
    }
    Ok(out)
}

fn txn(msg: HttpMessage) -> (u32, String, String, u16, String) {
    match msg {
        HttpMessage::Transaction {
            stream_id,
            request,
            response,
            ..
        } => (
            stream_id,
            request.method.clone(),
            request.path.clone(),
            response.status,
            String::from_utf8_lossy(&response.body).into_owned(),
        ),
        other => panic!("expected Transaction, got {other:?}"),
    }
}

// ----------------------------- unit tests ----------------------------

#[test]
fn single_stream_get_with_body() {
    let msgs = run(&[
        settings_frame(false),
        settings_frame(true),
        request_headers(1, "/plain", &[]),
        response_headers(1, 200, &[("content-type", "text/plain")]),
        data(1, "hello", true),
    ])
    .expect("valid conversation");
    assert_eq!(msgs.len(), 1);
    let (stream, method, path, status, body) = txn(msgs.into_iter().next().unwrap());
    assert_eq!(stream, 1);
    assert_eq!(method, "GET");
    assert_eq!(path, "/plain");
    assert_eq!(status, 200);
    assert_eq!(body, "hello");
}

#[test]
fn authority_becomes_host_and_headers_survive() {
    let msgs = run(&[
        request_headers(1, "/hdrs", &[("x-custom", "abc")]),
        response_headers_end(1, 204),
    ])
    .expect("valid");
    match &msgs[0] {
        HttpMessage::Transaction {
            request, response, ..
        } => {
            assert_eq!(
                request.headers.get("host"),
                Some(&"example.com".to_string())
            );
            assert_eq!(request.headers.get("x-custom"), Some(&"abc".to_string()));
            assert_eq!(response.status, 204);
            assert!(response.body.is_empty());
        }
        other => panic!("expected Transaction, got {other:?}"),
    }
}

#[test]
fn multiplexed_streams_pair_by_id_not_fifo() {
    // Two requests, responses delivered in REVERSE order: FIFO pairing
    // would cross-wire them; stream-id pairing must not.
    let msgs = run(&[
        settings_frame(false),
        settings_frame(true),
        request_headers(1, "/first", &[]),
        request_headers(3, "/second", &[]),
        response_headers_end(3, 201),
        response_headers_end(1, 200),
    ])
    .expect("valid");
    assert_eq!(msgs.len(), 2);
    // Emission follows response arrival: stream 3 answered first.
    let (s3, _, path3, status3, _) = txn(msgs[0].clone());
    let (s1, _, path1, status1, _) = txn(msgs[1].clone());
    assert_eq!((s3, path3.as_str(), status3), (3, "/second", 201));
    assert_eq!((s1, path1.as_str(), status1), (1, "/first", 200));
}

#[test]
fn request_body_direction_routes_to_request_side() {
    // POST with a body: client DATA frames fill the request even while
    // the server has not answered yet (direction decides the side).
    let post = |stream: u32, body: &str, end: bool| -> Part {
        (
            true,
            frame(
                DATA,
                if end { F_END_STREAM } else { 0 },
                stream,
                body.as_bytes(),
            ),
        )
    };
    let mut req_head = request_headers(1, "/upload", &[]);
    // Turn the request into a non-terminal HEADERS (body follows).
    req_head.1[4] &= !F_END_STREAM;
    let msgs = run(&[
        req_head,
        post(1, "chunk-", false),
        post(1, "ed", true),
        response_headers_end(1, 201),
    ])
    .expect("valid");
    assert_eq!(msgs.len(), 1);
    match &msgs[0] {
        HttpMessage::Transaction {
            request, response, ..
        } => {
            assert_eq!(String::from_utf8_lossy(&request.body), "chunk-ed");
            assert!(response.body.is_empty());
            assert_eq!(response.status, 201);
        }
        other => panic!("expected Transaction, got {other:?}"),
    }
}

#[test]
fn continuation_frames_assemble_one_header_block() {
    let block = header_block(&[
        (":method", "POST"),
        (":path", "/split"),
        (":scheme", "https"),
        (":authority", "example.com"),
    ]);
    // Split the block across HEADERS (no END_HEADERS) + CONTINUATION.
    let (head, tail) = block.split_at(10);
    let parts = [
        (
            true,
            frame(HEADERS, F_END_STREAM, 1, head), // END_STREAM, not END_HEADERS
        ),
        (true, frame(CONTINUATION, F_END_HEADERS, 1, tail)),
        response_headers_end(1, 200),
    ];
    let msgs = run(&parts).expect("continuation assembles");
    assert_eq!(msgs.len(), 1);
    let (_, method, path, _, _) = txn(msgs.into_iter().next().unwrap());
    assert_eq!((method.as_str(), path.as_str()), ("POST", "/split"));
}

#[test]
fn padded_and_priority_headers_are_stripped() {
    // HEADERS with PADDED | PRIORITY: 5 priority bytes + 1 pad byte.
    let mut payload = vec![0u8; 5]; // stream dependency + weight
    let block = header_block(&[
        (":method", "GET"),
        (":path", "/padded"),
        (":scheme", "https"),
        (":authority", "example.com"),
    ]);
    payload.extend_from_slice(&block);
    payload.push(0); // one padding byte
    let parts = [
        (
            true,
            frame(
                HEADERS,
                F_END_STREAM | F_END_HEADERS | 0x08 | 0x20,
                1,
                &payload,
            ),
        ),
        response_headers_end(1, 200),
    ];
    let msgs = run(&parts).expect("padded headers parse");
    assert_eq!(msgs.len(), 1);
    let (_, _, path, _, _) = txn(msgs.into_iter().next().unwrap());
    assert_eq!(path, "/padded");
}

#[test]
fn rst_stream_drops_the_stream_permanently() {
    let msgs = run(&[
        request_headers(1, "/dead", &[]),
        (false, frame(RST, 0, 1, &0u32.to_be_bytes())),
        response_headers_end(1, 200), // arrives too late
    ])
    .expect("valid frames");
    assert!(msgs.is_empty(), "reset stream never completes");
}

#[test]
fn preface_is_required() {
    let mut p = H2Parser::new();
    // A full-length wrong prefix fails; shorter input just waits.
    let wrong = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n";
    assert_eq!(p.feed(true, wrong, 0), Err(H2Error::Preface));
    let mut p = H2Parser::new();
    assert!(p.feed(true, &H2_PREFACE[..10], 0).unwrap().is_empty());
    assert!(p.feed(true, &H2_PREFACE[10..], 0).unwrap().is_empty());
    // Server bytes before the preface are buffered, not parsed.
    let mut p = H2Parser::new();
    assert!(p
        .feed(false, &frame(SETTINGS, 0, 0, &[]), 0)
        .unwrap()
        .is_empty());
    assert!(p.feed(true, H2_PREFACE, 0).unwrap().is_empty());
}

#[test]
fn midstream_parser_skips_the_preface() {
    let mut p = H2Parser::new_midstream();
    let msgs = p
        .feed(false, &frame(SETTINGS, 0, 0, &[]), 0)
        .expect("settings parse");
    assert!(msgs.is_empty());
    let msgs = p
        .feed(true, &frame(SETTINGS, F_ACK, 0, &[]), 1)
        .expect("ack parse");
    assert!(msgs.is_empty());
}

#[test]
fn oversized_frame_is_refused_without_allocating() {
    let mut p = H2Parser::new();
    let mut bad = H2_PREFACE.to_vec();
    bad.extend_from_slice(&[
        0xff, 0xff, 0xff, // length = 0xffffff > ceiling
        SETTINGS, 0, 0, 0, 0, 0,
    ]);
    let err = p.feed(true, &bad, 0).expect_err("oversized");
    assert!(matches!(err, H2Error::Oversized { .. }), "got {err:?}");
}

#[test]
fn unknown_extension_frames_are_skipped() {
    let msgs = run(&[
        (false, frame(0xb, 0, 0, &[1, 2, 3])), // unknown type on stream 0
        request_headers(1, "/ext", &[]),
        response_headers_end(1, 200),
    ])
    .expect("valid");
    assert_eq!(msgs.len(), 1);
}

#[test]
fn timing_and_raw_sizes_reach_the_transaction() {
    let msgs = run(&[
        request_headers(1, "/timed", &[]),
        response_headers(1, 200, &[("content-type", "text/plain")]),
        data(1, "abc", true),
    ])
    .expect("valid");
    match &msgs[0] {
        HttpMessage::Transaction {
            timing,
            request_raw_size,
            response_raw_size,
            ..
        } => {
            assert_eq!(timing.request_first, 1000, "client stamp from feed 1");
            assert_eq!(timing.request_done, 1000);
            assert_eq!(timing.response_first, 2000);
            assert_eq!(timing.response_done, 3000);
            assert!(*request_raw_size >= 9, "frame header counted");
            assert!(*response_raw_size >= 9 + 3, "headers + data counted");
        }
        other => panic!("expected Transaction, got {other:?}"),
    }
}

// ------------------------- byte-by-byte feeding -----------------------

#[test]
fn feeding_byte_by_byte_matches_one_shot() {
    let parts: Vec<Part> = vec![
        settings_frame(false),
        settings_frame(true),
        request_headers(1, "/slow", &[("x-a", "b")]),
        response_headers(1, 200, &[("content-type", "text/plain")]),
        data(1, "chunked-ish", true),
        request_headers(3, "/second", &[]),
        response_headers_end(3, 204),
    ];

    let a = run(&parts).expect("one-shot");

    let mut drip = H2Parser::new();
    let mut b = Vec::new();
    b.extend(drip.feed(true, H2_PREFACE, 0).expect("preface"));
    for (i, (from_client, bytes)) in parts.iter().enumerate() {
        for byte in bytes {
            b.extend(
                drip.feed(*from_client, std::slice::from_ref(byte), (i + 1) as i64)
                    .expect("byte feed"),
            );
        }
    }
    // Compare semantic content: per-byte feeds carry different arrival
    // stamps, so timing fields legitimately differ.
    let key = |msgs: &[HttpMessage]| -> Vec<_> { msgs.iter().cloned().map(txn).collect() };
    assert_eq!(
        key(&a),
        key(&b),
        "incremental feeding produces identical messages"
    );
    assert_eq!(b.len(), 2);
}

// ----------------------------- fixtures ------------------------------

fn fixture(name: &str) -> Vec<Part> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("read {path}: {e}"));
    parse_fixture(&text)
}

/// Fixture format: one frame per line, `c<hex>` = client → server,
/// `s<hex>` = server → client (same style as `ws-echo.bin`).
fn parse_fixture(text: &str) -> Vec<Part> {
    let mut parts = Vec::new();
    for line in text.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let (tag, hex) = line.split_at(1);
        let bytes = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
            .collect::<Vec<u8>>();
        parts.push((tag == "c", bytes));
    }
    parts
}

fn run_fixture(parts: &[Part]) -> Vec<HttpMessage> {
    let mut p = H2Parser::new();
    let mut out = Vec::new();
    out.extend(p.feed(true, H2_PREFACE, 0).expect("preface"));
    for (i, (from_client, bytes)) in parts.iter().enumerate() {
        out.extend(
            p.feed(*from_client, bytes, ((i + 1) * 1000) as i64)
                .expect("fixture parses"),
        );
    }
    out
}

#[test]
fn h2_fixture_get_with_body() {
    let parts = fixture("h2-get-plain.bin");
    let msgs = run_fixture(&parts);
    assert_eq!(msgs.len(), 1);
    let (stream, method, path, status, body) = txn(msgs.into_iter().next().unwrap());
    assert_eq!(
        (
            stream,
            method.as_str(),
            path.as_str(),
            status,
            body.as_str()
        ),
        (1, "GET", "/plain", 200, "hello world")
    );
}

#[test]
fn h2_fixture_multiplexed_out_of_order_responses() {
    let parts = fixture("h2-multiplexed.bin");
    let msgs = run_fixture(&parts);
    assert_eq!(msgs.len(), 3);
    let first = txn(msgs[0].clone());
    let second = txn(msgs[1].clone());
    let third = txn(msgs[2].clone());
    // Responses arrive in stream order 3,5,1 — pairing must follow ids.
    assert_eq!(first.0, 3);
    assert_eq!(first.2, "/s3");
    assert_eq!(second.0, 5);
    assert_eq!(second.2, "/s5");
    assert_eq!(third.0, 1);
    assert_eq!(third.2, "/s1");
}

/// Regenerates the committed fixtures (`cargo test -- --ignored`); the
/// normal tests only ever read them.
#[test]
#[ignore = "writes fixture files on demand"]
fn write_fixtures() {
    let dir = format!("{}/tests/fixtures", env!("CARGO_MANIFEST_DIR"));
    let hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
    let dump = |parts: &[Part]| -> String {
        parts
            .iter()
            .map(|(c, b)| format!("{}{}\n", if *c { "c" } else { "s" }, hex(b)))
            .collect()
    };

    let plain: Vec<Part> = vec![
        settings_frame(false),
        settings_frame(true),
        request_headers(1, "/plain", &[]),
        response_headers(1, 200, &[("content-type", "text/plain")]),
        data(1, "hello world", true),
    ];
    std::fs::write(format!("{dir}/h2-get-plain.bin"), dump(&plain)).expect("write plain");

    let multi: Vec<Part> = vec![
        settings_frame(false),
        settings_frame(true),
        request_headers(1, "/s1", &[]),
        request_headers(3, "/s3", &[]),
        request_headers(5, "/s5", &[]),
        response_headers_end(3, 200),
        response_headers_end(5, 201),
        response_headers_end(1, 204),
    ];
    std::fs::write(format!("{dir}/h2-multiplexed.bin"), dump(&multi)).expect("write multi");
}

// ----------------------------- proptests -----------------------------

mod prop {
    use super::*;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        /// 多流归并正确性 fuzz (DoD): any number of streams, any response
        /// order — each transaction keeps its own path/status pairing.
        #[test]
        fn multiplex_pairing_survives_any_response_order(
            paths in proptest::collection::vec("[a-z0-9]{1,12}", 1..8),
            seed in any::<u64>(),
        ) {
            let mut parts: Vec<Part> = vec![settings_frame(false), settings_frame(true)];
            let mut ids = Vec::new();
            for (i, path) in paths.iter().enumerate() {
                let id = (i as u32) * 2 + 1; // client-initiated odd ids
                ids.push(id);
                parts.push(request_headers(id, &format!("/{path}"), &[]));
            }
            // Deterministic shuffle of the response order from `seed`.
            let mut order = ids.clone();
            let mut state = seed;
            for i in (1..order.len()).rev() {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
                order.swap(i, (state >> 33) as usize % (i + 1));
            }
            for id in &order {
                parts.push(response_headers_end(*id, 200));
            }

            let msgs = run(&parts).expect("generated conversation");
            prop_assert_eq!(msgs.len(), paths.len());
            for (i, msg) in msgs.iter().enumerate() {
                let (stream, _, path, status, _) = txn(msg.clone());
                // Emission follows response arrival order; each id maps
                // back to its request via the odd-id formula.
                prop_assert_eq!(stream, order[i], "emitted in response-arrival order");
                let request_index = ((stream - 1) / 2) as usize;
                prop_assert_eq!(path, format!("/{}", paths[request_index]));
                prop_assert_eq!(status, 200);
            }
        }

        /// Any split point inside a frame produces the same messages as
        /// one shot (frame boundaries need not align with feed chunks).
        #[test]
        fn arbitrary_splits_are_transparent(cut in 0usize..4096) {
            let parts: Vec<Part> = vec![
                settings_frame(false),
                settings_frame(true),
                request_headers(1, "/split-me", &[("x-trim", "value")]),
                response_headers(1, 200, &[("content-type", "text/plain")]),
                data(1, "payload-bytes", true),
            ];
            // Choose one part to split (the response DATA frame is the
            // largest; fall back to modulo for tiny inputs).
            let split_idx = cut % parts.len();
            let (dir, bytes) = &parts[split_idx];
            let at = cut % (bytes.len() + 1);

            let feed_all = |p: &mut H2Parser, chunks: &[Part]| -> Vec<HttpMessage> {
                let mut out = Vec::new();
                out.extend(p.feed(true, H2_PREFACE, 0).expect("preface"));
                for (i, (c, b)) in chunks.iter().enumerate() {
                    out.extend(
                        p.feed(*c, b, (i + 1) as i64)
                            .expect("chunk parses"),
                    );
                }
                out
            };

            // One-shot reference.
            let mut p1 = H2Parser::new();
            let reference = feed_all(&mut p1, &parts);

            // Same conversation, but `split_idx`'s bytes arrive in two
            // feeds split at `at`.
            let mut split_parts: Vec<Part> = parts[..split_idx].to_vec();
            split_parts.push((*dir, bytes[..at].to_vec()));
            split_parts.push((*dir, bytes[at..].to_vec()));
            split_parts.extend_from_slice(&parts[split_idx + 1..]);

            let mut p2 = H2Parser::new();
            let split = feed_all(&mut p2, &split_parts);

            prop_assert_eq!(split.len(), 1);
            // Timing stamps differ between chunkings by construction;
            // compare the semantic pairing instead.
            let key = |msgs: &[HttpMessage]| -> Vec<_> {
                msgs.iter().cloned().map(txn).collect()
            };
            prop_assert_eq!(key(&reference), key(&split));
        }

        /// Arbitrary bytes: explicit error or clean output, never a panic.
        #[test]
        fn arbitrary_bytes_never_panic(
            data in proptest::collection::vec(any::<u8>(), 0..2048),
            from_client in any::<bool>(),
        ) {
            let mut p = H2Parser::new();
            let _ = p.feed(from_client, &data, 0);
            let _ = p.buffered();
            let _ = p.open_streams();
            let mut m = H2Parser::new_midstream();
            let _ = m.feed(from_client, &data, 0);
        }
    }
}

#[test]
fn settings_header_table_size_allows_large_dynamic_table_update() {
    // Real Google/Cloudflare response headers start with an HPACK dynamic
    // table size update to 12288, legal only because the client advertised
    // SETTINGS_HEADER_TABLE_SIZE=16384. The parser must apply that setting
    // to the response-direction decoder instead of keeping the 4096 default.
    let settings_payload = [0x00u8, 0x01, 0x00, 0x00, 0x40, 0x00];
    let block = hex(
        "3fe15f885f9b1d75d0620d263d4c741f71a0961ab4fda849c7620a98386fc2b3df5a0262727b8b84842d695b05443c86aa6f0f1296dc34fd282714be52282009c5000b8d37700253168dff6496dc34fd282714be52282009c5000b8d37700253168dff588faec3771a4bf4a523f2b0e62c0f801f4094258742163d8698d52d61507b6c2156acf4189ebf89258742163d8698d57f768dc473cd4154de3994d03a87316c5c820b21408cf2b794216aec3a4a4498f57f013040851d09591dc9a49d983f9b8d34cff3f6a523804dbe20001f53b2b09f83f9b8d34cff3f6a523804dbe20001",
    );
    let msgs = run(&[
        (true, frame(SETTINGS, 0, 0, &settings_payload)),
        request_headers(1, "/gtm.js", &[]),
        (false, frame(HEADERS, F_END_HEADERS, 1, &block)),
        data(1, "x", true),
    ])
    .expect("valid real-world header block");
    assert_eq!(msgs.len(), 1);
    match &msgs[0] {
        HttpMessage::Transaction {
            request, response, ..
        } => {
            assert_eq!(request.path, "/gtm.js");
            assert_eq!(response.status, 200);
            assert_eq!(
                response.headers.get("content-type"),
                Some(&"application/javascript; charset=UTF-8".to_string())
            );
            assert_eq!(
                response.headers.get("content-length"),
                Some(&"131".to_string())
            );
            assert_eq!(response.body, b"x");
        }
        other => panic!("expected Transaction, got {other:?}"),
    }
}
