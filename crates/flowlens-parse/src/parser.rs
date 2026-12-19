//! HTTP message parser using nom (zero-copy, incremental).

use nom::{
    bytes::complete::{tag, take_till, take_while1},
    character::complete::{char, digit1, space0, space1},
    combinator::{map_res, recognize},
    IResult, Parser,
};
use std::num::NonZeroUsize;

use crate::error::{HttpParseError, HttpParseResult};
use crate::headers::Headers;
use crate::request::HttpRequest;
use crate::response::HttpResponse;
use flowlens_reassembly::flow::Side;

/// Returns true if the nom error points at an empty remaining input,
/// which means the parser ran out of bytes mid-token rather than
/// encountering genuinely malformed data.
fn nom_error_input_is_empty(e: &nom::error::Error<&[u8]>) -> bool {
    e.input.is_empty()
}

/// Like nom's `tag`, but distinguishes truncation from malformation: if the
/// input is a strict prefix of the pattern the parse is merely incomplete
/// (more bytes may still arrive), which nom's `complete` combinators erase.
fn tag_prefix<'a>(pattern: &[u8], input: &'a [u8]) -> IResult<&'a [u8], &'a [u8]> {
    if let Some(rest) = input.strip_prefix(pattern) {
        return Ok((rest, &input[..pattern.len()]));
    }
    if input.len() < pattern.len() && pattern.starts_with(input) {
        let need = NonZeroUsize::new(pattern.len() - input.len()).unwrap();
        return Err(nom::Err::Incomplete(nom::Needed::Size(need)));
    }
    Err(nom::Err::Error(nom::error::Error::new(
        input,
        nom::error::ErrorKind::Tag,
    )))
}

/// Consume a CRLF, reporting Incomplete when the input runs out mid-sequence.
fn take_crlf(input: &[u8]) -> IResult<&[u8], ()> {
    match tag_prefix(b"\r\n", input) {
        Ok((rest, _)) => Ok((rest, ())),
        Err(nom::Err::Incomplete(_)) if input.len() < 2 => Err(nom::Err::Incomplete(
            nom::Needed::Size(NonZeroUsize::new(2).unwrap()),
        )),
        Err(e) => Err(e),
    }
}

/// Incremental HTTP parser for one direction of a stream.
#[derive(Debug)]
pub struct HttpParser {
    buffer: Vec<u8>,
    messages: Vec<ParsedMessage>,
    is_request: bool,
    side: Side,
    upgrade_seen: bool,
    /// Set when the pending request on this session was HEAD: the next
    /// completed response must not carry a body regardless of Content-Length.
    head_pending: bool,
    /// Parse stage state is per-attempt: every `feed` re-parses the buffer
    /// from the current message start, so no cross-attempt body state exists.
    /// Total header bytes seen in current message (for overflow detection)
    header_bytes: usize,
    /// Max header bytes before error
    max_header_bytes: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpMessage {
    Request(HttpRequest),
    Response(HttpResponse),
    /// A complete HTTP/2/gRPC transaction already paired **by stream id**
    /// (M5): multiplexed streams can complete out of order, so FIFO
    /// pairing at the session layer would cross-wire them. The halves are
    /// boxed so this variant stays pointer-sized next to Request/Response.
    ///
    /// `timing` carries the four per-side arrival stamps (µs) and the
    /// `*_raw_size` fields the frame layer counted, so the core can build
    /// the 23-field model without re-measuring (plan §6.3).
    Transaction {
        stream_id: u32,
        request: Box<HttpRequest>,
        response: Box<HttpResponse>,
        timing: StreamTiming,
        request_raw_size: u64,
        response_raw_size: u64,
    },
}

/// Arrival timestamps of one completed HTTP/2 transaction (plan §6.3
/// `Timings` input). HTTP/1.x fills the same four slots in the core.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StreamTiming {
    /// First request-side byte seen (µs since epoch).
    pub request_first: i64,
    /// Request complete (END_STREAM / message end).
    pub request_done: i64,
    /// First response-side byte seen.
    pub response_first: i64,
    /// Response complete.
    pub response_done: i64,
}

impl HttpMessage {
    pub fn as_request(&self) -> Option<&HttpRequest> {
        match self {
            HttpMessage::Request(r) => Some(r),
            _ => None,
        }
    }

    pub fn as_response(&self) -> Option<&HttpResponse> {
        match self {
            HttpMessage::Response(r) => Some(r),
            _ => None,
        }
    }
}

/// One completed message plus the exact number of wire bytes it consumed.
///
/// `bytes` is what the message occupied on the stream (start line + headers +
/// body framing), which is what callers need for `request_bytes` /
/// `response_bytes` accounting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedMessage {
    pub message: HttpMessage,
    pub bytes: usize,
}

impl HttpParser {
    /// Create a parser for request direction (client -> server).
    pub fn new_request(side: Side) -> Self {
        Self {
            is_request: true,
            side,
            max_header_bytes: 64 * 1024, // 64KB default
            ..Default::default()
        }
    }

    /// Create a parser for response direction (server -> client).
    pub fn new_response(side: Side) -> Self {
        Self {
            is_request: false,
            side,
            max_header_bytes: 64 * 1024, // 64KB default
            ..Default::default()
        }
    }

    /// Feed new bytes; returns completed messages (requests or responses).
    pub fn feed(&mut self, data: &[u8]) -> HttpParseResult<Vec<HttpMessage>> {
        Ok(self
            .feed_parsed(data)?
            .into_iter()
            .map(|p| p.message)
            .collect())
    }

    /// Like [`HttpParser::feed`], but also reports how many wire bytes each
    /// message consumed (for `request_bytes` / `response_bytes` accounting).
    pub fn feed_parsed(&mut self, data: &[u8]) -> HttpParseResult<Vec<ParsedMessage>> {
        self.buffer.extend_from_slice(data);
        self.parse_available()?;
        let completed = std::mem::take(&mut self.messages);
        Ok(completed)
    }

    /// Returns true if the parser saw a 101 Upgrade and stopped parsing HTTP.
    pub fn is_upgraded(&self) -> bool {
        self.upgrade_seen
    }

    /// Which side of the connection this parser reads.
    pub fn side(&self) -> Side {
        self.side
    }

    /// Mark that the pending request on this session was HEAD: the next
    /// completed response is parsed without a body even when it advertises
    /// a Content-Length (RFC 9110 §9.3.2).
    pub fn expect_head(&mut self) {
        self.head_pending = true;
    }

    /// Bytes remaining in the internal buffer.
    pub fn buffer_len(&self) -> usize {
        self.buffer.len()
    }

    /// Peek at the unconsumed buffer.
    pub fn buffer(&self) -> &[u8] {
        &self.buffer
    }

    /// Drain and return the unconsumed buffer (M5: bytes after a `101`
    /// upgrade belong to the WebSocket frame layer, not to HTTP).
    pub fn take_buffer(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.buffer)
    }

    fn parse_available(&mut self) -> HttpParseResult<()> {
        while !self.buffer.is_empty() {
            if self.upgrade_seen {
                return Ok(()); // Stop parsing after upgrade
            }
            // Use a clone of the buffer for parsing to avoid borrow issues
            let buf = std::mem::take(&mut self.buffer);
            let result = if self.is_request {
                self.parse_request(&buf)
            } else {
                self.parse_response(&buf)
            };
            match result {
                Ok((remaining, msg)) => {
                    if remaining.len() >= buf.len() {
                        // Defensive: a successful parse must consume input;
                        // otherwise the loop below would spin forever.
                        self.buffer = buf;
                        return Err(HttpParseError::InvalidHeader(
                            "parser made no progress".into(),
                        ));
                    }
                    let bytes = buf.len() - remaining.len();
                    self.buffer = remaining.to_vec();
                    self.messages.push(ParsedMessage {
                        message: msg,
                        bytes,
                    });
                    // After a complete message, check if it was an upgrade
                    if let HttpMessage::Response(r) = &self.messages.last().unwrap().message {
                        if r.status == 101 {
                            self.upgrade_seen = true;
                        }
                    }
                }
                Err(nom::Err::Incomplete(_)) => {
                    // Need more data - put the buffer back
                    self.buffer = buf;
                    return Ok(());
                }
                Err(nom::Err::Error(e)) | Err(nom::Err::Failure(e)) => {
                    // An error at empty input means the input simply ran out
                    // mid-token (nom's complete parsers report Error instead of
                    // Incomplete at EOF). Put the buffer back and wait for more.
                    if nom_error_input_is_empty(&e) {
                        self.buffer = buf;
                        return Ok(());
                    }
                    // Parse error: record diagnostic and attempt resync
                    use std::fmt::Write;
                    let mut msg = String::new();
                    write!(msg, "nom parse error: {:?}", e).ok();
                    self.buffer = buf;
                    self.drain_to_next_message();
                    return Err(HttpParseError::InvalidHeader(msg));
                }
            }
        }
        Ok(())
    }

    fn drain_to_next_message(&mut self) {
        // Resync: find next plausible request/status line start
        let mut i = 0;
        while i < self.buffer.len() {
            if self.buffer[i..].starts_with(b"HTTP/")
                || self.buffer[i..].starts_with(b"GET ")
                || self.buffer[i..].starts_with(b"POST ")
                || self.buffer[i..].starts_with(b"PUT ")
                || self.buffer[i..].starts_with(b"DELETE ")
                || self.buffer[i..].starts_with(b"HEAD ")
                || self.buffer[i..].starts_with(b"OPTIONS ")
                || self.buffer[i..].starts_with(b"PATCH ")
                || self.buffer[i..].starts_with(b"TRACE ")
                || self.buffer[i..].starts_with(b"CONNECT ")
            {
                break;
            }
            i += 1;
        }
        if i > 0 {
            self.buffer.drain(0..i);
        }
    }

    // ===================== Request line =====================
    fn parse_request<'a>(&mut self, input: &'a [u8]) -> IResult<&'a [u8], HttpMessage> {
        let (input, method) = self.parse_method(input)?;
        let (input, _) = space1(input)?;
        let (input, path) = self.parse_path(input)?;
        let (input, _) = space1(input)?;
        let (input, version) = self.parse_request_http_version(input)?;
        let (input, _) = take_crlf(input)?;

        let (input, headers) = self.parse_headers(input)?;
        let (input, (body, trailers)) = self.parse_body(input, &headers, None)?;

        let mut req = HttpRequest {
            method: String::from_utf8_lossy(method).to_string(),
            path: String::from_utf8_lossy(path).to_string(),
            version,
            headers,
            body,
            trailers,
        };
        req.normalize_headers();

        Ok((input, HttpMessage::Request(req)))
    }

    fn parse_method<'a>(&self, input: &'a [u8]) -> IResult<&'a [u8], &'a [u8]> {
        recognize(take_while1(|c: u8| c.is_ascii_uppercase())).parse(input)
    }

    fn parse_path<'a>(&self, input: &'a [u8]) -> IResult<&'a [u8], &'a [u8]> {
        recognize(take_till(|c: u8| c == b' ' || c == b'\r' || c == b'\n')).parse(input)
    }

    /// Parse HTTP version in request line: "HTTP/x.y"
    fn parse_request_http_version<'a>(&self, input: &'a [u8]) -> IResult<&'a [u8], (u8, u8)> {
        let (input, _) = tag_prefix(b"HTTP/", input)?;
        let (input, major) = map_res(digit1, |s: &[u8]| {
            std::str::from_utf8(s).unwrap().parse::<u8>()
        })
        .parse(input)?;
        let (input, _) = char('.')(input)?;
        let (input, minor) = map_res(digit1, |s: &[u8]| {
            std::str::from_utf8(s).unwrap().parse::<u8>()
        })
        .parse(input)?;
        Ok((input, (major, minor)))
    }

    // ===================== Status line =====================
    fn parse_response<'a>(&mut self, input: &'a [u8]) -> IResult<&'a [u8], HttpMessage> {
        let (input, _) = tag_prefix(b"HTTP/", input)?;
        let (input, version) = self.parse_http_version(input)?;
        let (input, _) = space1(input)?;
        let (input, status) = self.parse_status_code(input)?;
        let (input, _) = space1(input)?;
        let (input, reason) = take_till(|c: u8| c == b'\r' || c == b'\n')(input)?;
        let (input, _) = take_crlf(input)?;

        let (input, headers) = self.parse_headers(input)?;
        let (input, (body, trailers)) = self.parse_body(input, &headers, Some(status))?;
        // The HEAD marker is consumed by the final response it applies to;
        // interim 1xx responses do not end the transaction.
        if status >= 200 {
            self.head_pending = false;
        }

        let mut resp = HttpResponse {
            version,
            status,
            reason: String::from_utf8_lossy(reason).to_string(),
            headers,
            body,
            trailers,
        };
        resp.normalize_headers();

        Ok((input, HttpMessage::Response(resp)))
    }

    fn parse_http_version<'a>(&self, input: &'a [u8]) -> IResult<&'a [u8], (u8, u8)> {
        // Parse "x.y" format (HTTP/ already consumed by caller)
        let (input, major) = map_res(digit1, |s: &[u8]| {
            std::str::from_utf8(s).unwrap().parse::<u8>()
        })
        .parse(input)?;
        let (input, _) = char('.')(input)?;
        let (input, minor) = map_res(digit1, |s: &[u8]| {
            std::str::from_utf8(s).unwrap().parse::<u8>()
        })
        .parse(input)?;
        Ok((input, (major, minor)))
    }

    fn parse_status_code<'a>(&self, input: &'a [u8]) -> IResult<&'a [u8], u16> {
        map_res(recognize(digit1), |s: &[u8]| -> Result<u16, _> {
            std::str::from_utf8(s).unwrap().parse::<u16>()
        })
        .parse(input)
    }

    // ===================== Headers =====================
    fn parse_headers<'a>(&mut self, input: &'a [u8]) -> IResult<&'a [u8], Headers> {
        let mut headers = Headers::new();
        let mut remaining = input;
        self.header_bytes = 0;
        let mut terminated = false;

        while !remaining.is_empty() {
            if remaining.starts_with(b"\r\n") {
                remaining = &remaining[2..];
                terminated = true;
                break;
            }

            // Check header size limit
            if self.header_bytes > self.max_header_bytes {
                return Err(nom::Err::Failure(nom::error::Error::new(
                    remaining,
                    nom::error::ErrorKind::TooLarge,
                )));
            }

            let (next, name) = take_till(|c: u8| c == b':' || c == b'\r' || c == b'\n')(remaining)?;
            if next.is_empty() {
                // Ran out of input while scanning for ':' or a line ending:
                // the header name is truncated, not malformed.
                return Err(nom::Err::Incomplete(nom::Needed::Size(
                    NonZeroUsize::new(1).unwrap(),
                )));
            }
            if name.is_empty() && next.len() == 1 && next[0] == b'\r' {
                // A lone CR may be the first half of the blank line that
                // terminates the header block.
                return Err(nom::Err::Incomplete(nom::Needed::Size(
                    NonZeroUsize::new(2).unwrap(),
                )));
            }
            if name.is_empty() || !next.starts_with(b":") {
                return Err(nom::Err::Failure(nom::error::Error::new(
                    remaining,
                    nom::error::ErrorKind::Tag,
                )));
            }
            let (next, _) = tag(":")(next)?;
            let (next, _) = space0(next)?;
            let (next, value) = take_till(|c: u8| c == b'\r' || c == b'\n')(next)?;
            if next.is_empty() {
                // Header value line not terminated yet.
                return Err(nom::Err::Incomplete(nom::Needed::Size(
                    NonZeroUsize::new(1).unwrap(),
                )));
            }
            if next.len() == 1 && next[0] == b'\r' {
                // CR seen, LF may still be in flight.
                return Err(nom::Err::Incomplete(nom::Needed::Size(
                    NonZeroUsize::new(2).unwrap(),
                )));
            }
            if !next.starts_with(b"\r\n") {
                return Err(nom::Err::Failure(nom::error::Error::new(
                    next,
                    nom::error::ErrorKind::Tag,
                )));
            }
            let (next, _) = take_crlf(next)?;

            headers.insert(
                std::str::from_utf8(name).map_err(|_| {
                    nom::Err::Failure(nom::error::Error::new(
                        remaining,
                        nom::error::ErrorKind::AlphaNumeric,
                    ))
                })?,
                std::str::from_utf8(value).map_err(|_| {
                    nom::Err::Failure(nom::error::Error::new(
                        remaining,
                        nom::error::ErrorKind::AlphaNumeric,
                    ))
                })?,
            );

            self.header_bytes += name.len() + 1 + value.len() + 2; // name: value\r\n

            remaining = next;
        }
        if !terminated {
            // Input ended before the blank line that closes the header block.
            return Err(nom::Err::Incomplete(nom::Needed::Size(
                NonZeroUsize::new(2).unwrap(),
            )));
        }
        Ok((remaining, headers))
    }

    // ===================== Body =====================
    fn parse_body<'a>(
        &mut self,
        input: &'a [u8],
        headers: &Headers,
        status: Option<u16>,
    ) -> IResult<&'a [u8], (Vec<u8>, Headers)> {
        // Check for no-body responses (1xx, 204, 304) and HEAD responses
        if let Some(st) = status {
            if st < 200 || st == 204 || st == 304 || self.head_pending {
                return Ok((input, (Vec::new(), Headers::new())));
            }
        }

        // Check for Content-Length
        if let Some(cl_str) = headers.get("content-length") {
            if let Ok(cl) = cl_str.parse::<usize>() {
                if input.len() >= cl {
                    let (body, rest) = input.split_at(cl);
                    return Ok((rest, (body.to_vec(), Headers::new())));
                } else {
                    return Err(nom::Err::Incomplete(nom::Needed::Size(
                        NonZeroUsize::new(cl).unwrap(),
                    )));
                }
            }
        }

        // Check for Transfer-Encoding: chunked
        if headers
            .get("transfer-encoding")
            .map(|v: &String| v.to_ascii_lowercase().contains("chunked"))
            .unwrap_or(false)
        {
            return self.parse_chunked_body(input);
        }

        // No explicit length: treat as body until connection close
        // (not really applicable for incremental parsing without EOF)
        Ok((input, (Vec::new(), Headers::new())))
    }

    fn parse_chunked_body<'a>(&mut self, input: &'a [u8]) -> IResult<&'a [u8], (Vec<u8>, Headers)> {
        let mut body = Vec::new();
        let mut remaining = input;
        let mut trailers = Headers::new();
        // Bytes still owed by the chunk currently being read. This is local
        // state: every parse attempt restarts from the message head, so
        // nothing here may survive across attempts.
        let mut chunk_remaining: usize = 0;

        loop {
            if chunk_remaining > 0 {
                let take = std::cmp::min(chunk_remaining, remaining.len());
                body.extend_from_slice(&remaining[..take]);
                remaining = &remaining[take..];
                chunk_remaining -= take;
                if chunk_remaining == 0 {
                    // Expect CRLF after chunk data
                    if remaining.starts_with(b"\r\n") {
                        remaining = &remaining[2..];
                    } else {
                        return Err(nom::Err::Incomplete(nom::Needed::Size(
                            NonZeroUsize::new(2).unwrap(),
                        )));
                    }
                } else {
                    return Err(nom::Err::Incomplete(nom::Needed::Unknown));
                }
            }

            // Find end of chunk size line
            let crlf_pos = remaining.windows(2).position(|w| w == b"\r\n");
            let crlf_pos = match crlf_pos {
                Some(p) => p,
                None => return Err(nom::Err::Incomplete(nom::Needed::Unknown)),
            };

            let line = &remaining[..crlf_pos];
            remaining = &remaining[crlf_pos + 2..];

            // Parse chunk size (hex, possibly with extensions)
            let chunk_size_end = line.iter().position(|&c| c == b';').unwrap_or(line.len());
            let size_str = &line[..chunk_size_end];
            let size = match std::str::from_utf8(size_str) {
                Ok(s) => match usize::from_str_radix(s.trim(), 16) {
                    Ok(n) => n,
                    Err(_) => {
                        return Err(nom::Err::Failure(nom::error::Error::new(
                            line,
                            nom::error::ErrorKind::HexDigit,
                        )))
                    }
                },
                Err(_) => {
                    return Err(nom::Err::Failure(nom::error::Error::new(
                        line,
                        nom::error::ErrorKind::HexDigit,
                    )))
                }
            };

            if size == 0 {
                // Last chunk: optional trailer fields followed by the blank
                // line that terminates the message. Running out of input at
                // any point here is Incomplete, never "message done".
                loop {
                    if remaining.starts_with(b"\r\n") {
                        remaining = &remaining[2..];
                        break;
                    }
                    if remaining.is_empty() {
                        return Err(nom::Err::Incomplete(nom::Needed::Size(
                            NonZeroUsize::new(2).unwrap(),
                        )));
                    }
                    let crlf = remaining.windows(2).position(|w| w == b"\r\n");
                    let crlf = match crlf {
                        Some(p) => p,
                        None => return Err(nom::Err::Incomplete(nom::Needed::Unknown)),
                    };
                    let tline = &remaining[..crlf];
                    remaining = &remaining[crlf + 2..];
                    if let Some(colon) = tline.iter().position(|&c| c == b':') {
                        let tname = &tline[..colon];
                        let tvalue = &tline[colon + 1..];
                        trailers.insert(
                            std::str::from_utf8(tname).unwrap_or(""),
                            std::str::from_utf8(tvalue).unwrap_or("").trim(),
                        );
                    }
                }
                return Ok((remaining, (body, trailers)));
            } else {
                chunk_remaining = size;
            }
        }
    }
}

impl Default for HttpParser {
    fn default() -> Self {
        Self {
            buffer: Vec::new(),
            messages: Vec::new(),
            is_request: false,
            side: Side::A, // dummy, will be overwritten by new_request/new_response
            upgrade_seen: false,
            head_pending: false,
            header_bytes: 0,
            max_header_bytes: 64 * 1024,
        }
    }
}
