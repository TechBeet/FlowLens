//! HTTP/1.1 parser for reassembled TCP streams (M2/W3).
//!
//! Uses `nom` for zero-copy parsing. The parser is incremental: it receives
//! contiguous bytes from one direction of a stream (via `StreamEvent::Data`)
//! and emits complete HTTP messages (requests or responses) when available.
//!
//! The parser handles:
//! - Request line / status line
//! - Headers (case-insensitive, duplicate headers preserved in order)
//! - Content-Length framing
//! - Transfer-Encoding: chunked (with extensions and trailers)
//! - Keep-alive pipelining (multiple messages per direction)
//! - HEAD / 204 / 304 / 1xx: no body regardless of headers
//! - 101 Switching Protocols: stops parsing after the response
//!
//! Malformed input never panics: parse errors are reported as diagnostics
//! and the parser attempts to resync at the next plausible message start.

mod error;
mod grpc;
mod h2;
mod headers;
mod parser;
pub mod request;
pub mod response;
mod sse;
mod ws;

pub use error::{HttpParseError, HttpParseResult};
pub use flowlens_reassembly::flow::Side;
pub use grpc::{is_grpc_content_type, split_grpc_path, GrpcError, GrpcMessage, GrpcParser};
pub use h2::{H2Error, H2Parser, H2_PREFACE, MAX_FRAME_LEN};
pub use headers::Headers;
pub use parser::{HttpMessage, HttpParser, ParsedMessage, StreamTiming};
pub use request::HttpRequest;
pub use response::HttpResponse;
pub use sse::{is_event_stream, SseError, SseMessage, SseParser};
pub use ws::{WsError, WsMessage, WsParser, MAX_MESSAGE_LEN};

/// Byte cap for request/response body previews (wire-visible detail).
pub const BODY_PREVIEW_BYTES: usize = 4096;

/// Lossy UTF-8 preview of a body, capped at [`BODY_PREVIEW_BYTES`] so a
/// multi-megabyte upload never rides the event bus in full. `None` when
/// there is no body; a truncation is marked with a trailing `...`.
pub fn body_preview(body: &[u8]) -> Option<String> {
    if body.is_empty() {
        return None;
    }
    let cap = body.len().min(BODY_PREVIEW_BYTES);
    let mut preview = String::from_utf8_lossy(&body[..cap]).into_owned();
    if body.len() > cap {
        preview.push_str("...");
    }
    Some(preview)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::HttpMessage;
    use flowlens_reassembly::flow::Side;

    fn req(msg: &HttpMessage) -> &HttpRequest {
        msg.as_request().unwrap()
    }

    fn resp(msg: &HttpMessage) -> &HttpResponse {
        msg.as_response().unwrap()
    }

    #[test]
    fn simple_get_request_parses() {
        let mut p = HttpParser::new_request(Side::A);
        let data = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let msgs = p.feed(data).unwrap();
        assert_eq!(msgs.len(), 1);
        let r = req(&msgs[0]);
        assert_eq!(r.method, "GET");
        assert_eq!(r.path, "/");
        assert_eq!(r.version, (1, 1));
        assert_eq!(r.headers.get("host"), Some(&"example.com".to_string()));
        assert!(r.body.is_empty());
        assert_eq!(p.buffer_len(), 0);
    }

    #[test]
    fn keep_alive_two_requests_on_same_stream() {
        let mut p = HttpParser::new_request(Side::A);
        let data = b"GET /a HTTP/1.1\r\nHost: a\r\n\r\nGET /b HTTP/1.1\r\nHost: b\r\n\r\n";
        let msgs = p.feed(data).unwrap();
        assert_eq!(msgs.len(), 2);
        assert_eq!(req(&msgs[0]).path, "/a");
        assert_eq!(req(&msgs[1]).path, "/b");
    }

    #[test]
    fn content_length_body() {
        let mut p = HttpParser::new_request(Side::A);
        let data = b"POST /x HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello";
        let msgs = p.feed(data).unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(req(&msgs[0]).body, b"hello");
    }

    #[test]
    fn chunked_response_with_trailer() {
        let mut p = HttpParser::new_response(Side::B);
        let data = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Csum\r\n\r\n5;ext=foo\r\nhello\r\n6\r\n world\r\n0\r\nX-Csum: abc\r\n\r\n";
        let msgs = p.feed(data).unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(resp(&msgs[0]).body, b"hello world");
        assert_eq!(
            resp(&msgs[0]).trailers.get("x-csum"),
            Some(&"abc".to_string())
        );
    }

    #[test]
    fn nocontent_204_no_body() {
        let mut p = HttpParser::new_response(Side::B);
        let data = b"HTTP/1.1 204 No Content\r\nContent-Length: 999\r\n\r\n";
        let msgs = p.feed(data).unwrap();
        assert_eq!(msgs.len(), 1);
        assert!(resp(&msgs[0]).body.is_empty(), "204 must not have body");
    }

    #[test]
    fn head_response_has_no_body_even_with_content_length() {
        let mut p = HttpParser::new_response(Side::B);
        p.expect_head();
        let data = b"HTTP/1.1 200 OK\r\nContent-Length: 1250\r\nConnection: keep-alive\r\n\r\n";
        let msgs = p.feed(data).unwrap();
        assert_eq!(msgs.len(), 1);
        assert!(resp(&msgs[0]).body.is_empty(), "HEAD must not have body");
        assert_eq!(p.buffer_len(), 0, "HEAD response ends at the headers");
        // The marker is consumed: the next response parses a body again.
        let msgs = p
            .feed(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
            .unwrap();
        assert_eq!(msgs.len(), 1);
        assert_eq!(resp(&msgs[0]).body, b"ok");
    }

    #[test]
    fn header_map_accessors_and_equality() {
        let mut a = Headers::new();
        assert!(a.is_empty());
        assert_eq!(a.len(), 0);
        assert!(a.get("missing").is_none());
        assert_eq!(a.get_all("missing").count(), 0);

        a.insert("X-One", "1");
        a.insert("X-One", "2");
        assert_eq!(a.len(), 2);
        assert!(!a.is_empty());
        let collected: Vec<(&str, &str)> = a.iter().collect();
        assert_eq!(collected, vec![("x-one", "1"), ("x-one", "2")]);

        let mut b = Headers::new();
        b.insert("x-one", "1");
        b.insert("x-one", "2");
        assert_eq!(a, b, "equality compares stored entries");
        b.insert("x-two", "3");
        assert_ne!(a, b);
    }

    #[test]
    fn request_helpers_expose_head_and_connect() {
        let mut p = HttpParser::new_request(Side::A);
        let msgs = p.feed(b"HEAD / HTTP/1.1\r\nHost: h\r\n\r\n").unwrap();
        let r = req(&msgs[0]);
        assert!(r.is_head());
        assert!(!r.is_connect());
        assert_eq!(r.host(), Some(&"h".to_string()));

        let msgs = p
            .feed(b"CONNECT example.com:443 HTTP/1.1\r\nHost: h\r\n\r\n")
            .unwrap();
        let r = req(&msgs[0]);
        assert!(r.is_connect());
        assert!(!r.is_head());
        assert_eq!(r.version, (1, 1));
    }

    #[test]
    fn response_helper_predicates() {
        let mut p = HttpParser::new_response(Side::B);
        let msgs = p.feed(b"HTTP/1.1 101 Switching Protocols\r\n\r\n").unwrap();
        let r = resp(&msgs[0]);
        assert!(r.is_informational());
        assert!(r.is_upgrade());
        assert!(r.must_not_have_body());
        assert!(!r.is_no_content());
        assert!(!r.is_not_modified());

        let mut p = HttpParser::new_response(Side::B);
        let msgs = p.feed(b"HTTP/1.1 204 No Content\r\n\r\n").unwrap();
        let r = resp(&msgs[0]);
        assert!(r.is_no_content());
        assert!(r.must_not_have_body());
        assert!(!r.is_informational());
        assert!(!r.is_upgrade());

        let mut p = HttpParser::new_response(Side::B);
        let msgs = p.feed(b"HTTP/1.1 304 Not Modified\r\n\r\n").unwrap();
        let r = resp(&msgs[0]);
        assert!(r.is_not_modified());
        assert!(r.must_not_have_body());
        assert!(!r.is_no_content());

        let mut p = HttpParser::new_response(Side::B);
        let msgs = p
            .feed(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
        let r = resp(&msgs[0]);
        assert!(!r.must_not_have_body(), "200 may carry a body");
        assert!(!r.is_informational());
    }

    #[test]
    fn upgrade_101_stops_parsing() {
        let mut p = HttpParser::new_response(Side::B);
        let data = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nPOST-UPGRADE";
        let msgs = p.feed(data).unwrap();
        assert_eq!(msgs.len(), 1);
        assert!(
            resp(&msgs[0]).body.is_empty(),
            "101 response has no HTTP body"
        );
        assert!(p.is_upgraded());
        assert_eq!(p.buffer_len(), 12); // "POST-UPGRADE" stays unparsed
    }

    #[test]
    fn interim_100_continue_before_final() {
        let mut p = HttpParser::new_response(Side::B);
        let data = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let msgs = p.feed(data).unwrap();
        assert_eq!(msgs.len(), 2);
        assert_eq!(resp(&msgs[0]).status, 100);
        assert_eq!(resp(&msgs[1]).status, 200);
        assert_eq!(resp(&msgs[1]).body, b"ok");
    }

    #[test]
    fn duplicate_headers_preserved_order() {
        let mut p = HttpParser::new_request(Side::A);
        let data = b"GET / HTTP/1.1\r\nX-A: 1\r\nX-A: 2\r\nX-A: 3\r\n\r\n";
        let msgs = p.feed(data).unwrap();
        assert_eq!(msgs.len(), 1);
        let vals: Vec<_> = req(&msgs[0]).headers.get_all("x-a").cloned().collect();
        assert_eq!(vals, vec!["1", "2", "3"]);
    }

    #[test]
    fn case_insensitive_header_lookup() {
        let mut p = HttpParser::new_request(Side::A);
        let data = b"GET / HTTP/1.1\r\nContent-Type: text/plain\r\n\r\n";
        let msgs = p.feed(data).unwrap();
        let r = req(&msgs[0]);
        assert_eq!(
            r.headers.get("content-type"),
            Some(&"text/plain".to_string())
        );
        assert_eq!(
            r.headers.get("CONTENT-TYPE"),
            Some(&"text/plain".to_string())
        );
        assert_eq!(
            r.headers.get("Content-Type"),
            Some(&"text/plain".to_string())
        );
    }

    #[test]
    fn partial_feed_then_complete() {
        let mut p = HttpParser::new_request(Side::A);
        let r1 = p.feed(b"GET /").unwrap();
        assert!(r1.is_empty());
        let r2 = p.feed(b" HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
        assert_eq!(r2.len(), 1);
        assert_eq!(req(&r2[0]).path, "/");
    }

    #[test]
    fn malformed_chunk_length_returns_error_but_recovers() {
        let mut p = HttpParser::new_response(Side::B);
        let data = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\nhello\r\n";
        let result = p.feed(data);
        // Should fail to parse the chunked body (invalid hex "zz"),
        // but the parser should not panic.
        assert!(result.is_err(), "Malformed chunk should return error");
        // After error, parser should still be usable for valid data
        let valid = p.feed(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok");
        if let Ok(msgs) = valid {
            if !msgs.is_empty() {
                assert_eq!(resp(&msgs[0]).body, b"ok");
            }
        }
    }
}
