//! Proptest matrix for the HTTP/1.1 parser (W3 DoD: ≥200 cases per suite).
//!
//! Every suite generates well-formed input from a grammar and asserts the
//! parser round-trips it exactly; the malformed suite throws arbitrary bytes
//! at the parser and asserts it never panics.

use flowlens_parse::{HttpMessage, HttpParser, Side};
use proptest::prelude::*;

fn req(msg: &HttpMessage) -> &flowlens_parse::HttpRequest {
    msg.as_request().expect("expected a request")
}

fn resp(msg: &HttpMessage) -> &flowlens_parse::HttpResponse {
    msg.as_response().expect("expected a response")
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Request line round-trips: method, path, version, Host lookup.
    #[test]
    fn request_line_round_trips(
        method in "[A-Z]{3,10}",
        path in "[A-Za-z0-9._~!$&'()*+,;=:@%/-]+",
        host in "[A-Za-z0-9.-]+(:[0-9]{1,5})?",
    ) {
        let raw = format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\n\r\n");
        let mut p = HttpParser::new_request(Side::A);
        let msgs = p.feed(raw.as_bytes()).unwrap_or_else(|e| panic!("{raw:?}: {e}"));
        prop_assert_eq!(msgs.len(), 1);
        let r = req(&msgs[0]);
        prop_assert_eq!(&r.method, &method);
        prop_assert_eq!(&r.path, &path);
        prop_assert_eq!(r.version, (1, 1));
        prop_assert_eq!(r.headers.get("host").map(String::as_str), Some(host.as_str()));
        prop_assert_eq!(p.buffer_len(), 0);
    }

    /// Duplicate headers keep their order; lookup is case-insensitive and
    /// returns the first occurrence.
    #[test]
    fn duplicate_headers_preserve_order(
        name in "[A-Za-z0-9-]+",
        value in "[!-~][!-~ ]*",
        count in 1usize..8,
    ) {
        let mut raw = String::from("GET / HTTP/1.1\r\n");
        for i in 0..count {
            raw.push_str(&format!("{name}: {value} #{i}\r\n"));
        }
        raw.push_str("\r\n");

        let mut p = HttpParser::new_request(Side::A);
        let msgs = p.feed(raw.as_bytes()).unwrap_or_else(|e| panic!("{raw:?}: {e}"));
        prop_assert_eq!(msgs.len(), 1);
        let r = req(&msgs[0]);

        let vals: Vec<&str> = r.headers.get_all(&name.to_ascii_lowercase()).map(String::as_str).collect();
        prop_assert_eq!(vals.len(), count);
        let expected: Vec<String> = (0..count).map(|i| format!("{value} #{i}")).collect();
        for (i, v) in vals.iter().enumerate() {
            prop_assert_eq!(*v, expected[i].as_str());
        }
        // Case-insensitive single lookup returns the first value.
        prop_assert_eq!(
            r.headers.get(&name.to_ascii_uppercase()).map(String::as_str),
            Some(expected[0].as_str())
        );
        prop_assert_eq!(r.headers.len(), count);
    }

    /// Content-Length bodies round-trip byte-for-byte at arbitrary sizes.
    #[test]
    fn content_length_bodies_round_trip(
        body in proptest::collection::vec(any::<u8>(), 0..2048),
    ) {
        let mut raw = format!("POST /upload HTTP/1.1\r\nHost: h\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
        raw.extend_from_slice(&body);
        let mut p = HttpParser::new_request(Side::A);
        let msgs = p.feed(&raw).unwrap_or_else(|e| panic!("CL {}: {e}", body.len()));
        prop_assert_eq!(msgs.len(), 1);
        prop_assert_eq!(req(&msgs[0]).body.as_slice(), body.as_slice());
        prop_assert_eq!(p.buffer_len(), 0);
    }

    /// Chunked bodies with extensions reassemble exactly; the final 0-chunk
    /// and its blank line close the message.
    #[test]
    fn chunked_bodies_round_trip(
        sizes in proptest::collection::vec(1usize..400, 1..12),
        with_ext in any::<bool>(),
    ) {
        let mut raw = String::from("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
        let mut expect = Vec::new();
        for (i, &n) in sizes.iter().enumerate() {
            let chunk = vec![b'a' + (i % 26) as u8; n];
            if with_ext {
                raw.push_str(&format!("{:x};part={i}\r\n", n));
            } else {
                raw.push_str(&format!("{:x}\r\n", n));
            }
            raw.push_str(std::str::from_utf8(&chunk).unwrap());
            raw.push_str("\r\n");
            expect.extend_from_slice(&chunk);
        }
        raw.push_str("0\r\n\r\n");

        let mut p = HttpParser::new_response(Side::B);
        let msgs = p.feed(raw.as_bytes()).unwrap_or_else(|e| panic!("{sizes:?}: {e}"));
        prop_assert_eq!(msgs.len(), 1);
        prop_assert_eq!(resp(&msgs[0]).body.as_slice(), expect.as_slice());
        prop_assert_eq!(p.buffer_len(), 0);
    }

    /// Status codes across all classes parse; body presence follows RFC 9110
    /// (1xx / 204 / 304 never carry a body regardless of Content-Length).
    #[test]
    fn status_classes_and_body_rules(
        status in 100u16..600,
        reason in prop_oneof![Just(String::new()), "[!-~][!-~ ]*".prop_map(String::from)],
    ) {
        let bodyless = status < 200 || status == 204 || status == 304;
        let mut raw = format!("HTTP/1.1 {status} {reason}\r\nContent-Length: 4\r\n\r\n");
        if !bodyless {
            // Only statuses that may carry a body get one on the wire;
            // a stray body after 1xx/204/304 would be a framing violation.
            raw.push_str("body");
        }
        let mut p = HttpParser::new_response(Side::B);
        let msgs = p.feed(raw.as_bytes()).unwrap_or_else(|e| panic!("{raw:?}: {e}"));
        prop_assert_eq!(msgs.len(), 1);
        let r = resp(&msgs[0]);
        prop_assert_eq!(r.status, status);
        prop_assert_eq!(&r.reason, &reason);
        if bodyless {
            prop_assert!(r.body.is_empty(), "status {status} must not have a body");
            prop_assert_eq!(p.buffer_len(), 0);
        } else {
            prop_assert_eq!(r.body.as_slice(), b"body");
        }
    }

    /// The upgrade marker flips only for 101 and halts further parsing.
    #[test]
    fn upgrade_marker_only_for_101(status in 100u16..600) {
        let raw = format!("HTTP/1.1 {status} X\r\n\r\n");
        let mut p = HttpParser::new_response(Side::B);
        let msgs = p.feed(raw.as_bytes()).unwrap_or_else(|e| panic!("{raw:?}: {e}"));
        prop_assert_eq!(msgs.len(), 1);
        prop_assert_eq!(p.is_upgraded(), status == 101);
        if status == 101 {
            let more = p.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").unwrap();
            prop_assert!(more.is_empty(), "parsing halts after 101");
        }
    }

    /// Pipelined requests on one stream are delimited correctly at every
    /// split point (incremental re-parse must not double-count or drop).
    #[test]
    fn pipelined_requests_split_anywhere(
        path1 in "[a-z0-9/]{1,20}",
        path2 in "[a-z0-9/]{1,20}",
        cut in 0usize..200,
    ) {
        let raw = format!(
            "GET {path1} HTTP/1.1\r\nHost: a\r\n\r\nGET {path2} HTTP/1.1\r\nHost: b\r\n\r\n"
        );
        let bytes = raw.as_bytes();
        let cut = cut.min(bytes.len());

        let mut p = HttpParser::new_request(Side::A);
        let first = p.feed(&bytes[..cut]).unwrap();
        let second = p.feed(&bytes[cut..]).unwrap();
        let total = first.len() + second.len();
        prop_assert_eq!(total, 2, "cut={} raw={:?}", cut, raw);
        let all: Vec<_> = first.iter().chain(second.iter()).collect();
        prop_assert_eq!(&req(all[0]).path, &path1);
        prop_assert_eq!(&req(all[1]).path, &path2);
        prop_assert_eq!(p.buffer_len(), 0);
    }

    /// Arbitrary bytes never panic the parser, in either direction, no matter
    /// how they are fed.
    #[test]
    fn arbitrary_bytes_never_panic(
        data in proptest::collection::vec(any::<u8>(), 0..1024),
        is_request in any::<bool>(),
        split in 0usize..1100,
    ) {
        let mut p = if is_request {
            HttpParser::new_request(Side::A)
        } else {
            HttpParser::new_response(Side::B)
        };
        let _ = p.feed(&data);
        let cut = split.min(data.len());
        let _ = p.feed(&data[..cut]);
        let _ = p.feed(&data[cut..]);
        let _ = p.buffer_len();
    }
}
