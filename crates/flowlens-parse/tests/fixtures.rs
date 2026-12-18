//! Fixture-driven tests: every recorded sample under `tests/fixtures/` is
//! fed to the parser exactly as it came off the wire (CRLF preserved) and
//! asserted against the message shapes it represents. The malformed samples
//! double as M4 fuzz seeds: they must never panic.

use flowlens_parse::{HttpMessage, HttpParser, Side};

fn fixture(name: &str) -> Vec<u8> {
    let path = format!("{}/tests/fixtures/{}", env!("CARGO_MANIFEST_DIR"), name);
    std::fs::read(&path).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

fn req(msg: &HttpMessage) -> &flowlens_parse::HttpRequest {
    msg.as_request().expect("expected a request")
}

fn resp(msg: &HttpMessage) -> &flowlens_parse::HttpResponse {
    msg.as_response().expect("expected a response")
}

// ===================== Valid traffic =====================

#[test]
fn curl_requests_two_gets() {
    let mut p = HttpParser::new_request(Side::A);
    let msgs = p.feed(&fixture("curl-requests.txt")).unwrap();
    assert_eq!(msgs.len(), 2);
    for (msg, path) in msgs.iter().zip(["/a", "/b"]) {
        let r = req(msg);
        assert_eq!(r.method, "GET");
        assert_eq!(r.path, path);
        assert_eq!(r.version, (1, 1));
        assert_eq!(r.headers.get("host"), Some(&"127.0.0.1:18765".to_string()));
        assert_eq!(
            r.headers.get("user-agent"),
            Some(&"curl/8.23.0".to_string())
        );
        assert!(r.body.is_empty());
    }
    assert_eq!(p.buffer_len(), 0);
}

#[test]
fn curl_post_request_with_body() {
    let mut p = HttpParser::new_request(Side::A);
    let msgs = p.feed(&fixture("curl-post-request.txt")).unwrap();
    assert_eq!(msgs.len(), 1);
    let r = req(&msgs[0]);
    assert_eq!(r.method, "POST");
    assert_eq!(r.path, "/submit");
    assert_eq!(
        r.headers.get("content-type"),
        Some(&"application/x-www-form-urlencoded".to_string())
    );
    assert_eq!(r.body, b"name=flowlens&job=reassembly");
}

#[test]
fn python_request_parses() {
    let mut p = HttpParser::new_request(Side::A);
    let msgs = p.feed(&fixture("python-request.txt")).unwrap();
    assert_eq!(msgs.len(), 1);
    let r = req(&msgs[0]);
    assert_eq!(r.method, "GET");
    assert_eq!(
        r.headers.get("user-agent"),
        Some(&"python-httpclient/3.15".to_string())
    );
}

#[test]
fn edge_requests_keep_alive_pair() {
    let mut p = HttpParser::new_request(Side::A);
    let msgs = p.feed(&fixture("edge-requests.txt")).unwrap();
    assert_eq!(msgs.len(), 2, "Edge fixture carries two pipelined GETs");
    for msg in &msgs {
        let r = req(msg);
        assert_eq!(r.method, "GET");
        assert_eq!(r.headers.get("host"), Some(&"127.0.0.1:18768".to_string()));
        // Browser headers survive case folding.
        assert!(r.headers.get("sec-fetch-site").is_some());
    }
    assert_eq!(p.buffer_len(), 0);
}

#[test]
fn chunked_response_decodes_body_and_trailer() {
    let mut p = HttpParser::new_response(Side::B);
    let msgs = p.feed(&fixture("chunked-response.txt")).unwrap();
    assert_eq!(msgs.len(), 1);
    let r = resp(&msgs[0]);
    assert_eq!(r.status, 200);
    assert_eq!(r.body, b"hello world");
    assert_eq!(
        r.headers.get("content-type"),
        Some(&"text/plain".to_string())
    );
    assert_eq!(r.trailers.get("x-checksum"), Some(&"abc123".to_string()));
    assert_eq!(p.buffer_len(), 0);
}

#[test]
fn continue_100_then_final_response() {
    let mut p = HttpParser::new_response(Side::B);
    let msgs = p.feed(&fixture("continue-100-response.txt")).unwrap();
    assert_eq!(msgs.len(), 2);
    assert_eq!(resp(&msgs[0]).status, 100);
    assert!(resp(&msgs[0]).body.is_empty());
    let final_resp = resp(&msgs[1]);
    assert_eq!(final_resp.status, 200);
    assert_eq!(final_resp.body, b"ok");
    assert_eq!(p.buffer_len(), 0);
}

#[test]
fn keepalive_responses_back_to_back() {
    let mut p = HttpParser::new_response(Side::B);
    let msgs = p.feed(&fixture("keepalive-responses.txt")).unwrap();
    assert_eq!(msgs.len(), 2);
    for msg in &msgs {
        let r = resp(msg);
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"hello");
        assert_eq!(
            r.headers.get("content-type"),
            Some(&"text/html; charset=utf-8".to_string())
        );
    }
    assert_eq!(p.buffer_len(), 0);
}

#[test]
fn pyserver_http10_response_with_html_body() {
    let mut p = HttpParser::new_response(Side::B);
    let msgs = p.feed(&fixture("pyserver-response.txt")).unwrap();
    assert_eq!(msgs.len(), 1);
    let r = resp(&msgs[0]);
    assert_eq!(r.version, (1, 0));
    assert_eq!(r.status, 404);
    assert_eq!(r.body.len(), 460, "Content-Length: 460 body is intact");
    assert!(r.body.starts_with(b"<!DOCTYPE HTML>"));
    assert_eq!(
        r.headers.get("content-type"),
        Some(&"text/html;charset=utf-8".to_string())
    );
    assert_eq!(p.buffer_len(), 0);
}

#[test]
fn nocontent_204_ignores_content_length() {
    let mut p = HttpParser::new_response(Side::B);
    let msgs = p.feed(&fixture("nocontent-204-response.txt")).unwrap();
    assert_eq!(msgs.len(), 1);
    assert_eq!(resp(&msgs[0]).status, 204);
    assert!(resp(&msgs[0]).body.is_empty(), "204 carries no body");
    assert_eq!(
        p.buffer_len(),
        0,
        "7 bytes of claimed body are not consumed"
    );
}

#[test]
fn head_response_ends_at_headers() {
    let mut p = HttpParser::new_response(Side::B);
    p.expect_head();
    let msgs = p.feed(&fixture("head-response.txt")).unwrap();
    assert_eq!(msgs.len(), 1);
    let r = resp(&msgs[0]);
    assert_eq!(r.status, 200);
    assert!(r.body.is_empty(), "HEAD response body is suppressed");
    assert_eq!(
        r.headers.get("content-length"),
        Some(&"1250".to_string()),
        "the advertised length is still visible"
    );
    assert_eq!(p.buffer_len(), 0);
}

#[test]
fn upgrade_101_stops_and_keeps_post_upgrade_bytes() {
    let mut p = HttpParser::new_response(Side::B);
    let data = fixture("upgrade-101-response.txt");
    let msgs = p.feed(&data).unwrap();
    assert_eq!(msgs.len(), 1);
    let r = resp(&msgs[0]);
    assert_eq!(r.status, 101);
    assert!(r.headers.get("upgrade").is_some());
    assert!(r.body.is_empty());
    assert!(p.is_upgraded(), "101 flips the upgrade marker");
    let leftover = p.buffer_len();
    assert!(leftover > 0, "post-upgrade bytes stay unparsed");
    // Feeding more data after the upgrade must not produce HTTP messages.
    let more = p.feed(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").unwrap();
    assert!(more.is_empty(), "parsing is halted after an upgrade");
}

// ===================== Malformed samples (fuzz seeds) =====================

#[test]
fn malformed_request_line_errors_without_panic() {
    let mut p = HttpParser::new_request(Side::A);
    let result = p.feed(&fixture("malformed-request-line.txt"));
    assert!(result.is_err(), "request line without URI must fail");
}

#[test]
fn malformed_status_line_errors_without_panic() {
    let mut p = HttpParser::new_response(Side::B);
    let result = p.feed(&fixture("malformed-status-line.txt"));
    assert!(result.is_err(), "non-numeric status must fail");
}

#[test]
fn malformed_bad_chunk_length_errors_without_panic() {
    let mut p = HttpParser::new_response(Side::B);
    let result = p.feed(&fixture("malformed-bad-chunk-len.txt"));
    assert!(result.is_err(), "non-hex chunk size must fail");
}

#[test]
fn malformed_content_length_does_not_panic() {
    let mut p = HttpParser::new_request(Side::A);
    // Non-numeric Content-Length: parser tolerates it (treated as no body)
    // rather than panicking or consuming arbitrary bytes.
    let result = p.feed(&fixture("malformed-content-length.txt"));
    if let Ok(msgs) = result {
        for msg in &msgs {
            assert!(req(msg).body.len() <= 4);
        }
    }
}

#[test]
fn oversized_url_parses_without_panic() {
    let mut p = HttpParser::new_request(Side::A);
    let msgs = p.feed(&fixture("malformed-oversized-url.txt")).unwrap();
    assert_eq!(msgs.len(), 1);
    let r = req(&msgs[0]);
    assert!(r.path.len() > 16_000, "long URI survives intact");
}

#[test]
fn header_overflow_rejected_without_panic() {
    let mut p = HttpParser::new_request(Side::A);
    let data = fixture("malformed-header-overflow.txt");
    assert!(data.len() > 300_000, "overflow fixture is large");
    let result = p.feed(&data);
    assert!(result.is_err(), "header area above the 64KiB cap must fail");
}

// ===================== Incremental feeding =====================

#[test]
fn fixture_feeds_byte_by_byte_too() {
    // Every valid fixture must parse identically when fed one byte at a
    // time: this exercises every Incomplete path in the parser.
    for name in [
        "curl-requests.txt",
        "curl-post-request.txt",
        "chunked-response.txt",
        "continue-100-response.txt",
        "keepalive-responses.txt",
        "nocontent-204-response.txt",
        "python-request.txt",
    ] {
        let data = fixture(name);
        let is_request = data.starts_with(b"GET") || data.starts_with(b"POST");
        let mut p = if is_request {
            HttpParser::new_request(Side::A)
        } else {
            HttpParser::new_response(Side::B)
        };
        let mut total = 0usize;
        for byte in &data {
            let msgs = p
                .feed(std::slice::from_ref(byte))
                .unwrap_or_else(|e| panic!("{name}: byte feed failed: {e}"));
            total += msgs.len();
        }
        assert!(total >= 1, "{name}: byte-by-byte feed produced no message");
        assert_eq!(p.buffer_len(), 0, "{name}: byte feed left residue");
    }
}
