//! WS / SSE / gRPC parser matrix (plan §13 M5 DoD: 四协议 fixture 全绿、
//! WS 帧长上限边界测试).

use flowlens_parse::{
    is_event_stream, is_grpc_content_type, split_grpc_path, GrpcParser, SseParser, WsMessage,
    WsParser,
};

// ------------------------------ WS builders -----------------------------

const MASK_KEY: [u8; 4] = [0x12, 0x34, 0x56, 0x78];

fn ws_frame(fin: bool, opcode: u8, masked: bool, payload: &[u8]) -> Vec<u8> {
    let mut b0 = opcode & 0x0f;
    if fin {
        b0 |= 0x80;
    }
    let mut out = vec![b0];
    let mask_bit = if masked { 0x80 } else { 0 };
    if payload.len() < 126 {
        out.push(mask_bit | payload.len() as u8);
    } else if payload.len() <= u16::MAX as usize {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    if masked {
        out.extend_from_slice(&MASK_KEY);
        for (i, byte) in payload.iter().enumerate() {
            out.push(byte ^ MASK_KEY[i % 4]);
        }
    } else {
        out.extend_from_slice(payload);
    }
    out
}

fn feed_all(parser: &mut WsParser, from_client: bool, bytes: &[u8]) -> Vec<WsMessage> {
    parser.feed(from_client, bytes).expect("frames parse")
}

// ------------------------------ WS tests -------------------------------

#[test]
fn ws_text_roundtrip_masked_and_unmasked() {
    let mut client = WsParser::new();
    let msgs = feed_all(&mut client, true, &ws_frame(true, 0x1, true, b"hello"));
    assert_eq!(msgs, vec![WsMessage::Text("hello".into())]);

    let mut server = WsParser::new();
    let msgs = feed_all(&mut server, false, &ws_frame(true, 0x1, false, b"world"));
    assert_eq!(msgs, vec![WsMessage::Text("world".into())]);
}

#[test]
fn ws_mask_direction_is_enforced() {
    // Client frames must be masked; an unmasked client frame is a
    // protocol violation (RFC6455 §5.1).
    let mut p = WsParser::new();
    let err = p.feed(true, &ws_frame(true, 0x1, false, b"x")).unwrap_err();
    assert!(err.to_string().contains("mask"), "got {err}");

    // Server frames must NOT be masked.
    let mut p = WsParser::new();
    let err = p.feed(false, &ws_frame(true, 0x1, true, b"x")).unwrap_err();
    assert!(err.to_string().contains("mask"), "got {err}");
}

#[test]
fn ws_fragmented_text_reassembles() {
    let mut p = WsParser::new();
    let mut all = Vec::new();
    all.extend(ws_frame(false, 0x1, true, b"frag"));
    all.extend(ws_frame(false, 0x0, true, b"mented"));
    all.extend(ws_frame(true, 0x0, true, b"!"));
    let msgs = feed_all(&mut p, true, &all);
    assert_eq!(msgs, vec![WsMessage::Text("fragmented!".into())]);
}

#[test]
fn ws_control_frames_and_close_codes() {
    let mut p = WsParser::new();
    let mut all = Vec::new();
    all.extend(ws_frame(true, 0x9, true, b"ping!"));
    all.extend(ws_frame(true, 0xA, true, b"pong!"));
    let mut close = vec![0x03, 0xe8]; //1000 normal closure
    close.extend_from_slice(b"bye");
    all.extend(ws_frame(true, 0x8, true, &close));
    let msgs = feed_all(&mut p, true, &all);
    assert_eq!(
        msgs,
        vec![
            WsMessage::Ping(b"ping!".to_vec()),
            WsMessage::Pong(b"pong!".to_vec()),
            WsMessage::Close {
                code: 1000,
                reason: "bye".into()
            },
        ]
    );
}

#[test]
fn ws_extended_lengths_use_16_and_64_bit_forms() {
    //126-byte payload →16-bit length.
    let payload126 = vec![b'a'; 126];
    let mut p = WsParser::new();
    let msgs = feed_all(&mut p, true, &ws_frame(true, 0x2, true, &payload126));
    assert_eq!(msgs, vec![WsMessage::Binary(payload126)]);

    //70_000-byte payload →64-bit length form.
    let big = vec![b'b'; 70_000];
    let mut p = WsParser::new();
    let msgs = feed_all(&mut p, true, &ws_frame(true, 0x2, true, &big));
    assert_eq!(msgs, vec![WsMessage::Binary(big)]);
}

#[test]
fn ws_frame_length_ceiling_is_exact() {
    // DoD 边界: claim exactly0x7FFFFFFF → accepted (waits for bytes that
    // will never be needed for a header-only assertion).
    let mut header = vec![0x82u8, 0xff]; // FIN + binary, masked,64-bit length
    header.extend_from_slice(&0x7FFF_FFFFu64.to_be_bytes());
    header.extend_from_slice(&MASK_KEY);
    let mut p = WsParser::new();
    assert!(
        p.feed(true, &header).is_ok(),
        "a claim at the ceiling parses and simply waits"
    );
    assert!(p.buffered() > 0, "nothing consumed until the body arrives");

    // One byte over → refused before allocating.
    let mut over = vec![0x82u8, 0xff];
    over.extend_from_slice(&0x8000_0000u64.to_be_bytes());
    over.extend_from_slice(&MASK_KEY);
    let mut p = WsParser::new();
    let err = p.feed(true, &over).unwrap_err();
    assert!(
        err.to_string().contains("0x7FFFFFFF"),
        "oversized claim names the ceiling: {err}"
    );
}

#[test]
fn ws_reserved_bits_and_opcodes_are_rejected() {
    let mut p = WsParser::new();
    let mut bad = ws_frame(true, 0x1, true, b"x");
    bad[0] |= 0x40; // set RSV2
    assert!(p.feed(true, &bad).is_err());

    let mut p = WsParser::new();
    let reserved = ws_frame(true, 0x3, true, b"x");
    assert!(p.feed(true, &reserved).is_err());

    // Fragmented control frame is illegal (RFC6455 §5.5).
    let mut p = WsParser::new();
    let frag_ping = ws_frame(false, 0x9, true, b"x");
    assert!(p.feed(true, &frag_ping).is_err());
}

// ------------------------------ SSE tests ------------------------------

#[test]
fn sse_content_type_recognition() {
    assert!(is_event_stream("text/event-stream"));
    assert!(is_event_stream("text/event-stream; charset=utf-8"));
    assert!(is_event_stream("TEXT/EVENT-STREAM"));
    assert!(!is_event_stream("text/plain"));
    assert!(!is_event_stream(""));
}

#[test]
fn sse_messages_carry_offsets_and_fields() {
    let body = ": keep-alive\n\nevent: update\ndata: first\ndata: second\nid:7\n\n";
    let mut p = SseParser::new();
    let msgs = p.feed(body.as_bytes()).expect("parses");
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].offset, body.find("event").unwrap());
    assert_eq!(msgs[0].event.as_deref(), Some("update"));
    assert_eq!(msgs[0].id.as_deref(), Some("7"));
    assert_eq!(
        msgs[0].data, "first\nsecond",
        "data lines join with newline"
    );
    assert_eq!(p.buffered(), 0);
}

#[test]
fn sse_offsets_track_message_starts_across_feeds() {
    let part1 = "data: one\n\n";
    let part2 = "data: two\n\n";
    let mut p = SseParser::new();
    let a = p.feed(part1.as_bytes()).expect("part1");
    assert_eq!(a[0].offset, 0);
    let b = p.feed(part2.as_bytes()).expect("part2");
    assert_eq!(
        b[0].offset,
        part1.len(),
        "second message starts after the first"
    );

    // CRLF line endings are tolerated too.
    let mut p = SseParser::new();
    let msgs = p.feed(b"data: crlf\r\n\r\n").expect("crlf");
    assert_eq!(msgs[0].data, "crlf");
}

#[test]
fn sse_byte_by_byte_is_transparent() {
    let body = "data: drip\n\nid:9\nevent: tick\ndata: fed slowly\n\n";
    let mut one = SseParser::new();
    let whole = one.feed(body.as_bytes()).expect("whole");
    let mut drip = SseParser::new();
    let mut parts = Vec::new();
    for byte in body.bytes() {
        parts.extend(drip.feed(std::slice::from_ref(&byte)).expect("byte"));
    }
    assert_eq!(whole, parts);
    assert_eq!(whole.len(), 2);
}

// ------------------------------ gRPC tests -----------------------------

#[test]
fn grpc_content_types_and_path_split() {
    assert!(is_grpc_content_type("application/grpc"));
    assert!(is_grpc_content_type("application/grpc+proto"));
    assert!(is_grpc_content_type("application/grpc-web+proto"));
    assert!(is_grpc_content_type("application/grpc; charset=utf-8"));
    assert!(!is_grpc_content_type("application/json"));
    assert!(!is_grpc_content_type("text/grpc"));

    assert_eq!(
        split_grpc_path("/helloworld.Greeter/SayHello"),
        (Some("helloworld.Greeter".into()), Some("SayHello".into()))
    );
    assert_eq!(split_grpc_path("/bad"), (None, None));
    assert_eq!(split_grpc_path("bad/no-slash"), (None, None));
    assert_eq!(split_grpc_path("/only/"), (None, None));
}

#[test]
fn grpc_length_prefixed_messages() {
    fn msg(flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut v = vec![flags];
        v.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        v.extend_from_slice(payload);
        v
    }
    let mut wire = msg(0, b"hello");
    wire.extend_from_slice(&msg(0x01, b"compressed"));

    let mut p = GrpcParser::new();
    let msgs = p.feed(&wire).expect("parses");
    assert_eq!(msgs.len(), 2);
    assert_eq!(msgs[0].payload, b"hello");
    assert!(!msgs[0].compressed);
    assert_eq!(msgs[1].payload, b"compressed");
    assert!(msgs[1].compressed);
    assert_eq!(p.buffered(), 0);

    // Partial: header without the full payload waits.
    let mut p = GrpcParser::new();
    assert!(p.feed(&msg(0, b"abc")[..4]).expect("waits").is_empty());
    assert_eq!(p.buffered(), 4);
}

#[test]
fn grpc_web_trailer_frames_are_not_messages() {
    fn frame(flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut v = vec![flags];
        v.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        v.extend_from_slice(payload);
        v
    }
    // gRPC-Web over HTTP/1.1: two data messages, then a trailer frame
    // (flag bit7) carrying grpc-status at the end of the response body.
    let trailer = b"grpc-status:0\r\ngrpc-message:\r\n";
    let mut wire = frame(0, b"msg-one");
    wire.extend_from_slice(&frame(0, b"msg-two"));
    wire.extend_from_slice(&frame(0x80, trailer));

    let mut p = GrpcParser::new();
    let msgs = p.feed(&wire).expect("parses");
    assert_eq!(msgs.len(), 2, "trailer frames never count as messages");
    assert_eq!(msgs[0].payload, b"msg-one");
    assert_eq!(msgs[1].payload, b"msg-two");

    let trailers = p.take_trailers();
    assert_eq!(
        trailers,
        vec![
            ("grpc-status".to_string(), "0".to_string()),
            ("grpc-message".to_string(), String::new()),
        ],
        "trailer text parses into lower-cased pairs"
    );
    assert!(p.take_trailers().is_empty(), "take_trailers drains");
    assert_eq!(p.buffered(), 0);
}

// ------------------------------ fixtures -------------------------------

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"));
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

#[test]
fn ws_fixture_echo_conversation() {
    let bytes = fixture("ws-echo.bin");
    let mut client = WsParser::new();
    let mut server = WsParser::new();
    // Frames are concatenated; split them back by parsing client frames
    // from the front (the fixture interleaves directions explicitly).
    let (from_client, from_server) = split_ws_fixture(&bytes);
    let c = client.feed(true, &from_client).expect("client frames");
    let s = server.feed(false, &from_server).expect("server frames");
    assert_eq!(c[0], WsMessage::Text("hello".into()));
    assert_eq!(s[0], WsMessage::Text("world".into()));
    assert!(matches!(
        c.last(),
        Some(WsMessage::Close { code: 1000, .. })
    ));
}

/// The fixture stores lines: `c<hex>` = client frame, `s<hex>` = server
/// frame (direction tags keep the interleaving explicit and readable).
fn split_ws_fixture(bytes: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let text = String::from_utf8(bytes.to_vec()).expect("fixture is text");
    let (mut client, mut server) = (Vec::new(), Vec::new());
    for line in text.lines() {
        let (tag, hex) = line.split_at(1);
        let frame = (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("hex"))
            .collect::<Vec<u8>>();
        if tag == "c" {
            client.extend_from_slice(&frame);
        } else {
            server.extend_from_slice(&frame);
        }
    }
    (client, server)
}

#[test]
fn sse_fixture_streams_two_events() {
    let bytes = fixture("sse-events.bin");
    let mut p = SseParser::new();
    let msgs = p.feed(&bytes).expect("fixture parses");
    assert_eq!(msgs.len(), 2);
    assert_eq!(msgs[0].event.as_deref(), Some("greet"));
    assert_eq!(msgs[0].data, "hello");
    assert_eq!(msgs[1].id.as_deref(), Some("42"));
    assert_eq!(
        msgs[1].offset,
        msgs[0].offset + "event: greet\ndata: hello\n\n".len()
    );
}

#[test]
fn grpc_fixture_two_messages() {
    let bytes = fixture("grpc-hello.bin");
    let mut p = GrpcParser::new();
    let msgs = p.feed(&bytes).expect("fixture parses");
    assert_eq!(msgs.len(), 2);
    assert_eq!(msgs[0].payload, b"hello");
    assert_eq!(msgs[1].payload, b"world");
    assert_eq!(
        split_grpc_path("/demo.Echo/Unary"),
        (Some("demo.Echo".into()), Some("Unary".into()))
    );
}

/// Regenerates the committed fixtures (`cargo test -- --ignored`).
#[test]
#[ignore = "writes fixture files on demand"]
fn write_protocol_fixtures() {
    let dir = format!("{}/tests/fixtures", env!("CARGO_MANIFEST_DIR"));

    // WS: one masked client text frame, one unmasked server reply, a close.
    let mut ws = String::new();
    ws.push_str(&format!("c{}\n", hex(&ws_frame(true, 0x1, true, b"hello"))));
    ws.push_str(&format!(
        "s{}\n",
        hex(&ws_frame(true, 0x1, false, b"world"))
    ));
    ws.push_str(&format!(
        "c{}\n",
        hex(&ws_frame(true, 0x8, true, &[0x03, 0xe8]))
    ));
    std::fs::write(format!("{dir}/ws-echo.bin"), ws).expect("write ws");

    // SSE: two events, second with an id.
    let sse = "event: greet\ndata: hello\n\nid:42\ndata: again\n\n";
    std::fs::write(format!("{dir}/sse-events.bin"), sse).expect("write sse");

    // gRPC: two length-prefixed messages.
    fn grpc(flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut v = vec![flags];
        v.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        v.extend_from_slice(payload);
        v
    }
    let mut wire = grpc(0, b"hello");
    wire.extend_from_slice(&grpc(0, b"world"));
    std::fs::write(format!("{dir}/grpc-hello.bin"), wire).expect("write grpc");
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
