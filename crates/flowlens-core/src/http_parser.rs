//! Parse stage: protocol routing + transaction emission (M2/W3 h1, M5
//! HTTP/2 / WebSocket / SSE / gRPC — plan §6.2).
//!
//! One [`SessionFlow`] per live session, classified from the first bytes
//! on the wire:
//!
//! - `Detect` buffers both directions until the flow is known (client
//!   preface → HTTP/2, `HTTP/` status line → HTTP/1.x, a plausible h2
//!   frame header → mid-stream HTTP/2 attach), then replays the buffered
//!   chunks through the chosen flow in arrival order;
//! - `Http1` keeps the W3 request/response pairing, sniffs response
//!   headers for SSE (`Content-Type: text/event-stream`), diverts the
//!   body to the SSE frame layer, and switches the whole session to `Ws`
//!   when a `101` upgrade completes;
//! - `Http2` feeds both directions through [`H2Parser`] (per-direction
//!   buffers + HPACK contexts) and emits stream-paired transactions;
//! - `Ws` feeds each direction through its own [`WsParser`].
//!
//! Every HTTP transaction carries the 23-field model scalars (plan §6.3)
//! so the detail panel renders without a second round-trip. Parse errors
//! are swallowed: the underlying parsers resync, so a malformed message
//! costs at most that message, never the stream.

use std::collections::{HashMap, VecDeque};

use flowlens_parse::{
    body_preview, is_event_stream, is_grpc_content_type, split_grpc_path, GrpcParser, H2Parser,
    Headers, HttpMessage, HttpParser as DirectionParser, ParsedMessage, Side, SseParser,
    StreamTiming, WsParser, H2_PREFACE,
};
use flowlens_store::BlobStore;
use flowlens_types::events::{
    BlobRef, EventDirection, EventMeta, GrpcDetail, HttpDetail, HttpEvent, HttpProtocol, SseEvent,
    TrafficEvent, TransactionTimings, TxScalars, WsEvent,
};
use flowlens_types::status::EngineKind;

use crate::session::{ParseContext, SessionTable, StreamParser};
use crate::tls_peek::TlsPeeker;

/// Bodies up to this size ride the event inline; larger ones offload to
/// the blob store (plan §10: ">1MB 不走环"). Without a configured store
/// they degrade to the preview (marked truncated by `...`).
const INLINE_BODY_BYTES: usize = 1024 * 1024;

/// Header bytes beyond this give up SSE sniffing and hand the buffer to
/// the HTTP/1 parser (matches its own `max_header_bytes`).
const SNIFF_CAP: usize = 64 * 1024;

/// Header pairs in wire order, names as the parser stores them (lowercase).
fn header_pairs(headers: &Headers) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect()
}

/// Split a parsed body per plan §10: inline (full) when it fits the
/// threshold, a [`BlobRef`] when a store is configured, else the preview.
/// The third element reports truncation for the detail model (§6.3).
pub(crate) fn split_body(
    body: &[u8],
    blobs: Option<&BlobStore>,
) -> (Option<String>, Option<BlobRef>, bool) {
    if body.is_empty() {
        return (None, None, false);
    }
    if body.len() <= INLINE_BODY_BYTES {
        return (
            Some(String::from_utf8_lossy(body).into_owned()),
            None,
            false,
        );
    }
    match blobs {
        Some(store) => match store.write(body) {
            Ok(reference) => (None, Some(reference), false),
            // A failed offload must not lose the evidence entirely.
            Err(_) => (body_preview(body), None, true),
        },
        None => (body_preview(body), None, true),
    }
}

/// One request waiting for its response (FIFO: pipelined requests pair with
/// responses in arrival order).
#[derive(Debug)]
struct PendingRequest {
    method: String,
    path: String,
    host: Option<String>,
    /// Wall time the request's first byte arrived (plan §6.3 Timings).
    request_first: i64,
    /// Wall time the chunk that completed the request; the response
    /// event's `duration_micros` is measured against it.
    timestamp_micros: i64,
    bytes: u64,
    /// Detail captured at request completion (M4 body semantics: full
    /// inline body or blob ref, preview only as the no-store fallback).
    headers: Vec<(String, String)>,
    body: Option<String>,
    body_ref: Option<BlobRef>,
    /// The body did not survive intact (preview fallback / no store).
    truncated: bool,
}

#[derive(Debug)]
struct SessionHttp {
    request: DirectionParser,
    response: DirectionParser,
    pending: VecDeque<PendingRequest>,
    /// First byte of the request currently being parsed (Timings input).
    request_start: Option<i64>,
    /// First byte of the response currently being parsed (Timings input).
    response_start: Option<i64>,
    /// Response-header sniff buffer: `Some` while scanning for SSE
    /// (armed at session start and after each completed response).
    sniff: Option<Vec<u8>>,
    /// Active SSE message layer for this session.
    sse: Option<SseParser>,
    /// Framed SSE (content-length / chunked): h1 assembles the body and
    /// the message layer runs once at completion instead of streaming.
    sse_framed: bool,
    /// Host captured for SSE messages of the current stream.
    sse_host: Option<String>,
}

impl SessionHttp {
    fn new(client_side: Side) -> Self {
        let server_side = if client_side == Side::A {
            Side::B
        } else {
            Side::A
        };
        Self {
            request: DirectionParser::new_request(client_side),
            response: DirectionParser::new_response(server_side),
            pending: VecDeque::new(),
            request_start: None,
            response_start: None,
            sniff: Some(Vec::new()),
            sse: None,
            sse_framed: false,
            sse_host: None,
        }
    }
}

/// Per-session protocol state (plan §6.2 routing).
#[derive(Debug)]
enum SessionFlow {
    /// First bytes buffered as `(from_client, timestamp, bytes)` until
    /// [`classify`] can decide.
    Detect {
        chunks: Vec<(bool, i64, Vec<u8>)>,
    },
    Http1(Box<SessionHttp>),
    Http2 {
        parser: Box<H2Parser>,
    },
    Ws {
        client: WsParser,
        server: WsParser,
    },
}

/// Classification outcome of the buffered first bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Detected {
    Http1,
    /// Fresh connection whose client preface was observed.
    Http2,
    /// Capture attached after the preface; classify from frame headers.
    Http2Midstream,
}

/// Classify buffered first bytes. `None` = need more bytes.
fn classify(client: &[u8], server: &[u8]) -> Option<Detected> {
    if !client.is_empty() {
        // A strict prefix of the preface may still grow into it.
        if H2_PREFACE.starts_with(client) && client.len() < H2_PREFACE.len() {
            if server.starts_with(b"HTTP/") {
                return Some(Detected::Http1);
            }
            return None;
        }
        if client.starts_with(H2_PREFACE) {
            return Some(Detected::Http2);
        }
        // Client diverged from the preface: an HTTP method, a TLS record
        // (its length ceiling rejects it as a frame), or junk → HTTP/1.x.
        if server.starts_with(b"HTTP/") {
            return Some(Detected::Http1);
        }
        if h2_frame_plausible(client) {
            return Some(Detected::Http2Midstream);
        }
        return Some(Detected::Http1);
    }
    if server.is_empty() {
        return None;
    }
    if server.starts_with(b"HTTP/") {
        return Some(Detected::Http1);
    }
    if h2_frame_plausible(server) {
        return Some(Detected::Http2Midstream);
    }
    // A full frame header that doesn't look like one: not h2.
    if server.len() >= 9 {
        return Some(Detected::Http1);
    }
    None
}

/// Would these bytes be a legal HTTP/2 frame header? Bounded checks:
/// length ceiling, known type, stream-id rule per type. TLS records fail
/// the length check (`0x1603..` > 1MB) and HTTP methods fail the type
/// check (`byte[3]` is a capital or space).
fn h2_frame_plausible(b: &[u8]) -> bool {
    if b.len() < 9 {
        return false;
    }
    let len = ((b[0] as usize) << 16) | ((b[1] as usize) << 8) | (b[2] as usize);
    if len > flowlens_parse::MAX_FRAME_LEN {
        return false;
    }
    let kind = b[3];
    let stream = u32::from_be_bytes([b[5] & 0x7f, b[6], b[7], b[8]]);
    match kind {
        // Connection-control frames must target stream 0.
        0x4 | 0x6 | 0x7 | 0x8 => stream == 0,
        // Stream frames must not target stream 0.
        0x0 | 0x1 | 0x3 | 0x9 => stream != 0,
        _ => false,
    }
}

/// Six QPC-style millisecond timings from the four arrival stamps
/// (plan §6.3; `blocked`/`dns` are not observable on the capture path).
fn make_timings(
    started: i64,
    req_first: i64,
    req_done: i64,
    resp_first: i64,
    resp_done: i64,
) -> String {
    let ms = |from: i64, to: i64| to.saturating_sub(from).max(0) as u64 / 1000;
    TransactionTimings {
        blocked_ms: 0,
        dns_ms: 0,
        connect_ms: ms(started, req_first),
        send_ms: ms(req_first, req_done),
        wait_ms: ms(req_done, resp_first),
        receive_ms: ms(resp_first, resp_done),
    }
    .to_colon_string()
}

/// True when the body is encoded and no decode path ran (plan §6.3:
/// `*UnzipSize` reports 0 rather than a wrong number).
pub(crate) fn unzip_size(headers: &Headers, body_len: u64) -> u64 {
    match headers.get("content-encoding") {
        Some(v) => {
            let v = v.trim();
            if v.is_empty() || v.eq_ignore_ascii_case("identity") {
                body_len
            } else {
                0
            }
        }
        None => body_len,
    }
}

/// gRPC facts for one transaction (plan §6.2: content type + `:path` +
/// the 5B message framing; R9 allows exactly this depth).
fn grpc_detail(
    path: &str,
    request_headers: &Headers,
    response_headers: &Headers,
    response_trailers: &Headers,
    request_body: &[u8],
    response_body: &[u8],
) -> Option<GrpcDetail> {
    let req_ct = request_headers
        .get("content-type")
        .cloned()
        .unwrap_or_default();
    let resp_ct = response_headers
        .get("content-type")
        .cloned()
        .unwrap_or_default();
    if !is_grpc_content_type(&req_ct) && !is_grpc_content_type(&resp_ct) {
        return None;
    }
    let (service, method) = split_grpc_path(path);
    let mut rp = GrpcParser::new();
    let req_count = rp.feed(request_body).map(|m| m.len() as u32).unwrap_or(0);
    let mut pp = GrpcParser::new();
    let resp_count = pp.feed(response_body).map(|m| m.len() as u32).unwrap_or(0);
    // gRPC-Web over HTTP/1.1 carries grpc-status in a trailer frame at
    // the end of the response body (flag bit7); h2 carries it in
    // HEADERS trailers or response headers. All three sources count.
    let web_trailers = pp.take_trailers();
    let pick = |name: &str| -> Option<String> {
        response_trailers
            .get(name)
            .or_else(|| response_headers.get(name))
            .cloned()
            .or_else(|| {
                web_trailers
                    .iter()
                    .find(|(k, _)| k == name)
                    .map(|(_, v)| v.clone())
            })
    };
    Some(GrpcDetail {
        service,
        method,
        status: pick("grpc-status"),
        message: pick("grpc-message"),
        encoding: request_headers.get("grpc-encoding").cloned(),
        accept_encoding: request_headers.get("grpc-accept-encoding").cloned(),
        request_message_count: req_count,
        response_message_count: resp_count,
    })
}

/// Build the 23-field scalar block for one completed transaction.
#[allow(clippy::too_many_arguments)]
fn build_tx(
    session_id: u64,
    table: &SessionTable,
    protocol: HttpProtocol,
    stream_id: u32,
    status_line: String,
    protocol_version: u32,
    request_headers: &Headers,
    response_headers: &Headers,
    response_trailers: &Headers,
    request_body: &[u8],
    response_body: &[u8],
    request_raw_size: u64,
    response_raw_size: u64,
    path: &str,
    timings: String,
) -> TxScalars {
    let summary = table.get(session_id);
    let process = table.process_of(session_id);
    let grpc = grpc_detail(
        path,
        request_headers,
        response_headers,
        response_trailers,
        request_body,
        response_body,
    );
    TxScalars {
        status_line,
        user: process.as_ref().and_then(|p| p.user_sid.clone()),
        ip_addr: summary.map(|s| s.server.ip.to_string()).unwrap_or_default(),
        is_64bit: matches!(
            process.as_ref().map(|p| p.arch),
            Some(flowlens_types::events::Arch::X64 | flowlens_types::events::Arch::Arm64)
        ),
        is_client: true,
        timings,
        request_raw_size,
        request_unzip_size: unzip_size(request_headers, request_body.len() as u64),
        response_raw_size,
        response_unzip_size: unzip_size(response_headers, response_body.len() as u64),
        protocol_version,
        connection_id: session_id,
        stream_id,
        // h2 implies the `h2` ALPN was negotiated (or prior-knowledge
        // cleartext); HTTP/1.x offers are not retained per session.
        negotiated_alpn: match protocol {
            HttpProtocol::Http1 => None,
            _ => Some("h2".to_string()),
        },
        is_grpc: grpc.is_some(),
        grpc_service: grpc.as_ref().and_then(|g| g.service.clone()),
        grpc_method: grpc.as_ref().and_then(|g| g.method.clone()),
        grpc_status: grpc.as_ref().and_then(|g| g.status.clone()),
        grpc_message: grpc.as_ref().and_then(|g| g.message.clone()),
        grpc_encoding: grpc.as_ref().and_then(|g| g.encoding.clone()),
        grpc_accept_encoding: grpc.as_ref().and_then(|g| g.accept_encoding.clone()),
        request_message_count: grpc.as_ref().map(|g| g.request_message_count).unwrap_or(0),
        response_message_count: grpc.as_ref().map(|g| g.response_message_count).unwrap_or(0),
    }
}

/// The h1 status line (`HTTP/1.1 200 OK`).
fn status_line(major: u8, minor: u8, status: u16, reason: &str) -> String {
    if reason.is_empty() {
        format!("HTTP/{major}.{minor} {status}")
    } else {
        format!("HTTP/{major}.{minor} {status} {reason}")
    }
}

/// First `\r\n\r\n` in `buf`, returning the exclusive end index.
fn header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

/// Cheap content-type check on a raw header block (case-insensitive).
fn block_is_sse(block: &[u8]) -> bool {
    String::from_utf8_lossy(block)
        .to_ascii_lowercase()
        .contains("text/event-stream")
}

/// Does the raw header block frame a body (chunked / content-length)?
/// Those SSE streams must assemble through h1 before message parsing.
fn block_has_framing(block: &[u8]) -> bool {
    let text = String::from_utf8_lossy(block).to_ascii_lowercase();
    text.contains("transfer-encoding: chunked") || text.contains("content-length:")
}

fn flip(direction: EventDirection) -> EventDirection {
    match direction {
        EventDirection::Inbound => EventDirection::Outbound,
        EventDirection::Outbound => EventDirection::Inbound,
    }
}

/// Parse stage plugged into [`TrafficPipeline`](crate::session::TrafficPipeline)
/// via `with_parser`; the pipeline's default constructors build one.
///
/// Besides HTTP transactions it runs the TLS handshake peek (M3 §6.1):
/// the first handshake records of a session become a display-only
/// [`TrafficEvent::Tls`] row.
#[derive(Debug, Default)]
pub struct HttpStreamParser {
    sessions: HashMap<u64, SessionFlow>,
    tls: TlsPeeker,
    /// Offload target for bodies over the inline threshold (M4); `None`
    /// when persistence is disabled.
    blobs: Option<BlobStore>,
}

impl HttpStreamParser {
    pub fn new() -> Self {
        Self::default()
    }

    /// Attach the blob store used to offload oversized bodies.
    pub fn with_blobs(blobs: Option<BlobStore>) -> Self {
        Self {
            blobs,
            ..Self::default()
        }
    }

    /// Number of sessions with live parse state (test/metrics hook).
    pub fn tracked_sessions(&self) -> usize {
        self.sessions.len()
    }

    /// Sessions currently buffering TLS handshake bytes (test/metrics hook).
    pub fn tls_tracked_sessions(&self) -> usize {
        self.tls.tracked_sessions()
    }

    /// Feed one chunk through the session's flow. Returns the leftover
    /// byte pairs `(server, client)` when an HTTP/1 session upgrades to
    /// WebSocket — those bytes are the first frames of each direction.
    #[allow(clippy::too_many_arguments)]
    fn dispatch(
        &mut self,
        session_id: u64,
        from_client: bool,
        ts: i64,
        data: &[u8],
        direction: EventDirection,
        engine: EngineKind,
        client_side: Side,
        table: &mut SessionTable,
        events: &mut Vec<TrafficEvent>,
    ) -> Option<(Vec<u8>, Vec<u8>)> {
        let Self {
            sessions, blobs, ..
        } = self;
        let flow = sessions.get_mut(&session_id)?;
        let mut upgrade: Option<(Vec<u8>, Vec<u8>)> = None;
        match flow {
            SessionFlow::Detect { .. } => {}
            SessionFlow::Http1(sh) => {
                let ws = route_http1(
                    sh,
                    session_id,
                    from_client,
                    ts,
                    data,
                    direction,
                    engine,
                    table,
                    blobs.as_ref(),
                    events,
                );
                if ws {
                    upgrade = Some((sh.response.take_buffer(), sh.request.take_buffer()));
                }
            }
            SessionFlow::Http2 { parser } => match parser.feed(from_client, data, ts) {
                Ok(messages) => {
                    for msg in messages {
                        if let HttpMessage::Transaction {
                            stream_id,
                            request,
                            response,
                            timing,
                            request_raw_size,
                            response_raw_size,
                        } = msg
                        {
                            emit_h2_transaction(
                                session_id,
                                stream_id,
                                &request,
                                &response,
                                timing,
                                request_raw_size,
                                response_raw_size,
                                direction,
                                engine,
                                table,
                                blobs.as_ref(),
                                events,
                            );
                        }
                    }
                }
                Err(_) => {
                    // Corrupt or misdetected h2: degrade to HTTP/1.x,
                    // whose parser drains byte junk without panicking.
                    *flow = SessionFlow::Http1(Box::new(SessionHttp::new(client_side)));
                }
            },
            SessionFlow::Ws { client, server } => {
                let parser = if from_client { client } else { server };
                match parser.feed(from_client, data) {
                    Ok(messages) => {
                        let process = table.process_of(session_id);
                        for msg in messages {
                            let mut meta = EventMeta::new(Some(session_id), ts, direction);
                            meta.process = process.clone();
                            events.push(TrafficEvent::Ws(ws_event(meta, msg, engine)));
                        }
                    }
                    Err(_) => {
                        // Unparseable frames: drop this direction's state so
                        // a garbage peer cannot grow the buffer without bound.
                        *parser = WsParser::new();
                    }
                }
            }
        }
        upgrade
    }

    /// Replace an upgrading HTTP/1 session with the WebSocket flow and
    /// feed the leftover frames that arrived alongside the `101`.
    #[allow(clippy::too_many_arguments)]
    fn switch_to_ws(
        &mut self,
        session_id: u64,
        server_leftover: Vec<u8>,
        client_leftover: Vec<u8>,
        ts: i64,
        direction: EventDirection,
        engine: EngineKind,
        table: &mut SessionTable,
        events: &mut Vec<TrafficEvent>,
    ) {
        if matches!(self.sessions.get(&session_id), Some(SessionFlow::Http1(_))) {
            self.sessions.insert(
                session_id,
                SessionFlow::Ws {
                    client: WsParser::new(),
                    server: WsParser::new(),
                },
            );
        }
        let process = table.process_of(session_id);
        let Some(SessionFlow::Ws { client, server }) = self.sessions.get_mut(&session_id) else {
            return;
        };
        let mut feed = |parser: &mut WsParser,
                        from_client: bool,
                        bytes: Vec<u8>,
                        direction: EventDirection| {
            if bytes.is_empty() {
                return;
            }
            if let Ok(msgs) = parser.feed(from_client, &bytes) {
                for msg in msgs {
                    let mut meta = EventMeta::new(Some(session_id), ts, direction);
                    meta.process = process.clone();
                    events.push(TrafficEvent::Ws(ws_event(meta, msg, engine)));
                }
            }
        };
        feed(server, false, server_leftover, direction);
        feed(client, true, client_leftover, flip(direction));
    }
}

fn process_request_messages(
    sh: &mut SessionHttp,
    session_id: u64,
    ts: i64,
    table: &mut SessionTable,
    parsed: Vec<ParsedMessage>,
    blobs: Option<&BlobStore>,
) {
    for pm in parsed {
        let HttpMessage::Request(req) = pm.message else {
            continue;
        };
        // Host and method are known the moment the request completes;
        // status follows with the response.
        table.annotate_http(
            session_id,
            req.headers.get("host").map(String::as_str),
            Some(&req.method),
            None,
        );
        if req.method.eq_ignore_ascii_case("HEAD") {
            // RFC 9110: a HEAD response carries no body even when it
            // advertises a Content-Length.
            sh.response.expect_head();
        }
        let (body, body_ref, truncated) = split_body(&req.body, blobs);
        let request_first = sh.request_start.take().unwrap_or(ts);
        sh.pending.push_back(PendingRequest {
            method: req.method,
            path: req.path,
            host: req.headers.get("host").cloned(),
            request_first,
            timestamp_micros: ts,
            bytes: pm.bytes as u64,
            headers: header_pairs(&req.headers),
            body,
            body_ref,
            truncated,
        });
    }
}

/// Process completed responses. Returns `true` when the session must
/// switch to the WebSocket frame layer (`101` upgrade).
#[allow(clippy::too_many_arguments)]
fn process_response_messages(
    sh: &mut SessionHttp,
    session_id: u64,
    ts: i64,
    direction: EventDirection,
    engine: EngineKind,
    table: &mut SessionTable,
    parsed: Vec<ParsedMessage>,
    blobs: Option<&BlobStore>,
    events: &mut Vec<TrafficEvent>,
) -> bool {
    let mut ws_upgrade = false;
    for pm in parsed {
        let HttpMessage::Response(resp) = pm.message else {
            continue;
        };
        // Interim 1xx (except the terminal 101) does not complete a
        // transaction: no request consumed, no event, no status.
        if (100..200).contains(&resp.status) && resp.status != 101 {
            if sh.sniff.is_none() {
                sh.sniff = Some(Vec::new());
            }
            continue;
        }
        if resp.status == 101
            && resp
                .headers
                .get("upgrade")
                .map(|v| v.to_ascii_lowercase().contains("websocket"))
                .unwrap_or(false)
        {
            ws_upgrade = true;
        }
        let response_first = sh.response_start.take().unwrap_or(ts);
        let pending = sh.pending.pop_front();
        let (
            host,
            method,
            path,
            request_bytes,
            duration_micros,
            req_first,
            req_done,
            req_headers,
            req_body,
            req_body_ref,
            req_truncated,
        ) = match &pending {
            Some(req) => (
                req.host.clone(),
                req.method.clone(),
                req.path.clone(),
                req.bytes,
                Some(ts.saturating_sub(req.timestamp_micros)),
                req.request_first,
                req.timestamp_micros,
                req.headers.clone(),
                req.body.clone(),
                req.body_ref.clone(),
                req.truncated,
            ),
            // A response with no observed request still matters: status
            // and content type are reported, request fields stay empty.
            None => (
                None,
                String::new(),
                String::new(),
                0,
                None,
                ts,
                ts,
                Vec::new(),
                None,
                None,
                false,
            ),
        };
        table.annotate_http(
            session_id,
            host.as_deref(),
            Some(&method),
            Some(resp.status),
        );
        let (response_body, response_body_ref, response_truncated) = split_body(&resp.body, blobs);
        let detail = Some(HttpDetail {
            request_headers: req_headers.clone(),
            response_headers: header_pairs(&resp.headers),
            request_body: req_body.clone(),
            response_body,
            request_body_ref: req_body_ref.clone(),
            response_body_ref,
            request_truncated: req_truncated,
            response_truncated,
            hdp: None,
        });
        let started = table
            .get(session_id)
            .map(|s| s.started_at_micros)
            .unwrap_or(req_first);
        let timings = make_timings(started, req_first, req_done, response_first, ts);
        let req_headers_h = Headers::from_pairs(&req_headers);
        let is_grpc = is_grpc_content_type(
            &resp
                .headers
                .get("content-type")
                .cloned()
                .unwrap_or_default(),
        ) || is_grpc_content_type(
            &req_headers_h
                .get("content-type")
                .cloned()
                .unwrap_or_default(),
        );
        let tx = build_tx(
            session_id,
            table,
            if is_grpc {
                HttpProtocol::Grpc
            } else {
                HttpProtocol::Http1
            },
            0,
            status_line(resp.version.0, resp.version.1, resp.status, &resp.reason),
            (resp.version.0 as u32) * 10 + resp.version.1 as u32,
            &req_headers_h,
            &resp.headers,
            &resp.trailers,
            req_body.as_deref().map(|s| s.as_bytes()).unwrap_or(&[]),
            &resp.body,
            request_bytes,
            pm.bytes as u64,
            &path,
            timings,
        );
        let mut meta = EventMeta::new(Some(session_id), ts, direction);
        meta.process = table.process_of(session_id);
        let protocol = if tx.is_grpc {
            HttpProtocol::Grpc
        } else {
            HttpProtocol::Http1
        };
        events.push(TrafficEvent::Http(Box::new(HttpEvent {
            meta,
            host: host.clone(),
            method,
            path,
            status: Some(resp.status),
            content_type: resp.headers.get("content-type").cloned(),
            request_bytes,
            response_bytes: pm.bytes as u64,
            duration_micros,
            detail,
            protocol,
            stream_id: None,
            tx: Some(tx),
            replayed_from: None,
            mocked: false,
            engine,
        })));
        // Framed SSE completes with its body: run the message layer over
        // it once (streaming SSE diverted before this point).
        if sh.sse_framed {
            sh.sse_framed = false;
            if let Some(parser) = sh.sse.as_mut() {
                let msgs = parser.feed(&resp.body).unwrap_or_default();
                let process = table.process_of(session_id);
                for m in msgs {
                    let mut meta = EventMeta::new(Some(session_id), ts, direction);
                    meta.process = process.clone();
                    events.push(TrafficEvent::Sse(SseEvent {
                        meta,
                        offset: m.offset as u64,
                        id: m.id,
                        event: m.event,
                        data: m.data,
                        host: host.clone(),
                        engine,
                    }));
                }
            }
            sh.sse = None;
        }
        // Response done: re-arm the sniff for the next one.
        if sh.sniff.is_none() {
            sh.sniff = Some(Vec::new());
        }
    }
    ws_upgrade
}

/// Feed bytes to the h1 response parser and process what completes.
#[allow(clippy::too_many_arguments)]
fn feed_h1_response(
    sh: &mut SessionHttp,
    session_id: u64,
    ts: i64,
    data: &[u8],
    direction: EventDirection,
    engine: EngineKind,
    table: &mut SessionTable,
    blobs: Option<&BlobStore>,
    events: &mut Vec<TrafficEvent>,
) -> bool {
    let parsed = match sh.response.feed_parsed(data) {
        Ok(parsed) => parsed,
        Err(_) => return false,
    };
    process_response_messages(
        sh, session_id, ts, direction, engine, table, parsed, blobs, events,
    )
}

/// Emit one SSE message as a wire event.
#[allow(clippy::too_many_arguments)]
fn push_sse(
    events: &mut Vec<TrafficEvent>,
    m: flowlens_parse::SseMessage,
    session_id: u64,
    ts: i64,
    direction: EventDirection,
    engine: EngineKind,
    host: Option<String>,
    process: Option<flowlens_types::events::ProcessInfo>,
) {
    let mut meta = EventMeta::new(Some(session_id), ts, direction);
    meta.process = process;
    events.push(TrafficEvent::Sse(SseEvent {
        meta,
        offset: m.offset as u64,
        id: m.id,
        event: m.event,
        data: m.data,
        host,
        engine,
    }));
}

/// Route one chunk through an HTTP/1 session: the request side always
/// goes to h1; the response side runs the SSE sniff / diversion first.
/// Returns `true` when a `101` upgrade completed.
#[allow(clippy::too_many_arguments)]
fn route_http1(
    sh: &mut SessionHttp,
    session_id: u64,
    from_client: bool,
    ts: i64,
    data: &[u8],
    direction: EventDirection,
    engine: EngineKind,
    table: &mut SessionTable,
    blobs: Option<&BlobStore>,
    events: &mut Vec<TrafficEvent>,
) -> bool {
    if from_client {
        if sh.request.buffer_len() == 0 {
            sh.request_start = Some(ts);
        }
        let parsed = match sh.request.feed_parsed(data) {
            Ok(parsed) => parsed,
            Err(_) => return false,
        };
        process_request_messages(sh, session_id, ts, table, parsed, blobs);
        return false;
    }

    // Active streaming SSE: the body diverts straight to the frame layer.
    if sh.sse.is_some() && !sh.sse_framed {
        if sh.response_start.is_none() {
            sh.response_start = Some(ts);
        }
        let host = sh.sse_host.clone();
        let process = table.process_of(session_id);
        let msgs = sh.sse.as_mut().and_then(|p| p.feed(data).ok());
        if let Some(msgs) = msgs {
            for m in msgs {
                push_sse(
                    events,
                    m,
                    session_id,
                    ts,
                    direction,
                    engine,
                    host.clone(),
                    process.clone(),
                );
            }
        }
        return false;
    }

    // Response-header sniff (armed between responses).
    if let Some(scan) = sh.sniff.as_mut() {
        if sh.response_start.is_none() {
            sh.response_start = Some(ts);
        }
        scan.extend_from_slice(data);
        let Some(end) = header_end(scan) else {
            if scan.len() > SNIFF_CAP {
                // Not a parseable header block: hand it back to h1.
                let buf = sh.sniff.take().unwrap_or_default();
                return feed_h1_response(
                    sh, session_id, ts, &buf, direction, engine, table, blobs, events,
                );
            }
            return false;
        };
        let sse = block_is_sse(&scan[..end]);
        let framed = block_has_framing(&scan[..end]);
        let buf = sh.sniff.take().unwrap_or_default();
        if !sse {
            // Normal response: the whole accumulated block goes to h1
            // (sniff re-arms when this response completes).
            return feed_h1_response(
                sh, session_id, ts, &buf, direction, engine, table, blobs, events,
            );
        }
        let (head, rest) = buf.split_at(end);
        let host = sh.pending.front().and_then(|p| p.host.clone());
        let parsed = sh.response.feed_parsed(head).unwrap_or_default();
        let ws = process_response_messages(
            sh, session_id, ts, direction, engine, table, parsed, blobs, events,
        );
        sh.sse_host = host;
        sh.sse = Some(SseParser::new());
        if framed {
            // content-length / chunked: h1 assembles the body; the
            // message layer runs once when the response completes.
            sh.sse_framed = true;
            if !rest.is_empty() {
                let more = feed_h1_response(
                    sh, session_id, ts, rest, direction, engine, table, blobs, events,
                );
                return ws || more;
            }
            return ws;
        }
        // Streaming SSE: h1 completed the row at the headers; the frame
        // layer takes the stream from the first body byte.
        let host = sh.sse_host.clone();
        let process = table.process_of(session_id);
        let msgs = sh.sse.as_mut().and_then(|p| p.feed(rest).ok());
        if let Some(msgs) = msgs {
            for m in msgs {
                push_sse(
                    events,
                    m,
                    session_id,
                    ts,
                    direction,
                    engine,
                    host.clone(),
                    process.clone(),
                );
            }
        }
        return ws;
    }

    if sh.response_start.is_none() {
        sh.response_start = Some(ts);
    }
    feed_h1_response(
        sh, session_id, ts, data, direction, engine, table, blobs, events,
    )
}

/// Emit one completed HTTP/2 transaction: pairing by stream id already
/// happened in the frame layer (plan §6.2 流多路复用归并到 session).
#[allow(clippy::too_many_arguments)]
fn emit_h2_transaction(
    session_id: u64,
    stream_id: u32,
    request: &flowlens_parse::HttpRequest,
    response: &flowlens_parse::HttpResponse,
    timing: StreamTiming,
    request_raw_size: u64,
    response_raw_size: u64,
    direction: EventDirection,
    engine: EngineKind,
    table: &mut SessionTable,
    blobs: Option<&BlobStore>,
    events: &mut Vec<TrafficEvent>,
) {
    let host = request.headers.get("host").cloned();
    table.annotate_http(
        session_id,
        host.as_deref(),
        Some(&request.method),
        Some(response.status),
    );
    let (request_body, request_body_ref, request_truncated) = split_body(&request.body, blobs);
    let (response_body, response_body_ref, response_truncated) = split_body(&response.body, blobs);
    let detail = Some(HttpDetail {
        request_headers: header_pairs(&request.headers),
        response_headers: header_pairs(&response.headers),
        request_body,
        response_body,
        request_body_ref,
        response_body_ref,
        request_truncated,
        response_truncated,
        hdp: None,
    });
    let started = table
        .get(session_id)
        .map(|s| s.started_at_micros)
        .unwrap_or(timing.request_first);
    let timings = make_timings(
        started,
        timing.request_first,
        timing.request_done,
        timing.response_first,
        timing.response_done,
    );
    let resp_ct = response
        .headers
        .get("content-type")
        .cloned()
        .unwrap_or_default();
    let req_ct = request
        .headers
        .get("content-type")
        .cloned()
        .unwrap_or_default();
    let is_grpc = is_grpc_content_type(&resp_ct) || is_grpc_content_type(&req_ct);
    let tx = build_tx(
        session_id,
        table,
        if is_grpc {
            HttpProtocol::Grpc
        } else {
            HttpProtocol::Http2
        },
        stream_id,
        format!("HTTP/2 {}", response.status),
        20,
        &request.headers,
        &response.headers,
        &response.trailers,
        &request.body,
        &response.body,
        request_raw_size,
        response_raw_size,
        &request.path,
        timings,
    );
    let mut meta = EventMeta::new(Some(session_id), timing.response_done, direction);
    meta.process = table.process_of(session_id);
    let protocol = if tx.is_grpc {
        HttpProtocol::Grpc
    } else {
        HttpProtocol::Http2
    };
    events.push(TrafficEvent::Http(Box::new(HttpEvent {
        meta,
        host: host.clone(),
        method: request.method.clone(),
        path: request.path.clone(),
        status: Some(response.status),
        content_type: response.headers.get("content-type").cloned(),
        request_bytes: request_raw_size,
        response_bytes: response_raw_size,
        duration_micros: Some(
            timing
                .response_done
                .saturating_sub(timing.request_done)
                .max(0),
        ),
        detail,
        protocol,
        stream_id: Some(stream_id),
        tx: Some(tx),
        replayed_from: None,
        mocked: false,
        engine,
    })));
    // SSE over h2: the transaction completes with the full body, so the
    // message layer parses it once (offsets are body-relative).
    if is_event_stream(&resp_ct) {
        let mut parser = SseParser::new();
        let process = table.process_of(session_id);
        if let Ok(msgs) = parser.feed(&response.body) {
            for m in msgs {
                push_sse(
                    events,
                    m,
                    session_id,
                    timing.response_done,
                    direction,
                    engine,
                    host.clone(),
                    process.clone(),
                );
            }
        }
    }
}

/// Map a frame-layer message onto the wire event (plan §6.1).
fn ws_event(meta: EventMeta, msg: flowlens_parse::WsMessage, engine: EngineKind) -> WsEvent {
    use flowlens_parse::WsMessage;
    let (kind, len, preview, close_code) = match msg {
        WsMessage::Text(s) => {
            let len = s.len() as u64;
            ("text", len, Some(truncate(&s, 4096)), None)
        }
        WsMessage::Binary(b) => {
            let len = b.len() as u64;
            ("binary", len, body_preview(&b), None)
        }
        WsMessage::Close { code, reason } => (
            "close",
            reason.len() as u64 + 2,
            Some(truncate(&reason, 512)),
            Some(code),
        ),
        WsMessage::Ping(p) => {
            let len = p.len() as u64;
            ("ping", len, body_preview(&p), None)
        }
        WsMessage::Pong(p) => {
            let len = p.len() as u64;
            ("pong", len, body_preview(&p), None)
        }
    };
    WsEvent {
        meta,
        kind: kind.to_string(),
        len,
        preview,
        close_code,
        engine,
    }
}

fn truncate(s: &str, cap: usize) -> String {
    if s.len() <= cap {
        return s.to_string();
    }
    let mut out: String = s.chars().take(cap).collect();
    out.push_str("...");
    out
}

impl StreamParser for HttpStreamParser {
    fn parse_data(&mut self, ctx: ParseContext<'_>, table: &mut SessionTable) -> Vec<TrafficEvent> {
        // TLS handshake peek first: a handshake precedes any HTTP on the
        // same session, and both directions feed it.
        let mut events = self.tls.observe(
            ctx.session_id,
            ctx.from,
            ctx.data,
            ctx.timestamp_micros,
            ctx.direction,
            ctx.engine,
            table.process_of(ctx.session_id),
        );

        let Some(client_side) = table.client_side(ctx.session_id) else {
            // No session record (e.g. reaped mid-chunk): nothing to pair
            // against, and fabricating state would orphan it forever.
            return events;
        };
        let from_client = ctx.from == client_side;

        // First bytes: buffer both directions until the flow is known,
        // then replay everything (including this chunk) through it.
        let mut replay: Vec<(bool, i64, Vec<u8>)> = Vec::new();
        {
            let entry = self
                .sessions
                .entry(ctx.session_id)
                .or_insert_with(|| SessionFlow::Detect { chunks: Vec::new() });
            // Only undetermined sessions buffer; classified ones fall
            // through to the dispatch below with an empty replay. The
            // classification result is computed while `entry` is borrowed
            // and applied afterwards so the borrow can end.
            let classified = match entry {
                SessionFlow::Detect { chunks } => {
                    chunks.push((from_client, ctx.timestamp_micros, ctx.data.to_vec()));
                    let client_bytes: Vec<u8> = chunks
                        .iter()
                        .filter(|c| c.0)
                        .flat_map(|c| c.2.iter().copied())
                        .collect();
                    let server_bytes: Vec<u8> = chunks
                        .iter()
                        .filter(|c| !c.0)
                        .flat_map(|c| c.2.iter().copied())
                        .collect();
                    match classify(&client_bytes, &server_bytes) {
                        None => return events, // need more bytes
                        Some(d) => Some((d, std::mem::take(chunks))),
                    }
                }
                _ => None,
            };
            if let Some((detected, chunks)) = classified {
                replay = chunks;
                *entry = match detected {
                    Detected::Http1 => SessionFlow::Http1(Box::new(SessionHttp::new(client_side))),
                    Detected::Http2 => SessionFlow::Http2 {
                        parser: Box::new(H2Parser::new()),
                    },
                    Detected::Http2Midstream => SessionFlow::Http2 {
                        parser: Box::new(H2Parser::new_midstream()),
                    },
                };
            }
        }

        let mut pending_upgrade: Option<(Vec<u8>, Vec<u8>)> = None;
        if replay.is_empty() {
            // Already classified on an earlier chunk: route this one.
            pending_upgrade = self.dispatch(
                ctx.session_id,
                from_client,
                ctx.timestamp_micros,
                ctx.data,
                ctx.direction,
                ctx.engine,
                client_side,
                table,
                &mut events,
            );
        } else {
            // Replay the buffered first bytes in arrival order.
            for (fc, ts, bytes) in &replay {
                let up = self.dispatch(
                    ctx.session_id,
                    *fc,
                    *ts,
                    bytes,
                    ctx.direction,
                    ctx.engine,
                    client_side,
                    table,
                    &mut events,
                );
                if up.is_some() {
                    pending_upgrade = up;
                }
            }
        }
        if let Some((server_leftover, client_leftover)) = pending_upgrade {
            self.switch_to_ws(
                ctx.session_id,
                server_leftover,
                client_leftover,
                ctx.timestamp_micros,
                ctx.direction,
                ctx.engine,
                table,
                &mut events,
            );
        }
        events
    }

    fn session_closed(&mut self, session_id: u64) {
        // Drop parse state (including queued unanswered requests) so a long
        // capture cannot grow this map without bound.
        self.sessions.remove(&session_id);
        self.tls.drop_session(session_id);
    }
}

#[cfg(test)]
mod grpc_web_tests {
    use super::*;
    use flowlens_parse::Headers;

    /// gRPC-Web over HTTP/1.1 (P-grpc-web): the response body carries
    /// the5B-framed messages and ends with a trailer frame (flag bit7)
    /// that holds grpc-status — all three header/trailer sources feed
    /// the same pick.
    #[test]
    fn grpc_web_over_http1_reads_trailer_status() {
        let req_h = Headers::from_pairs(&[(
            "content-type".to_string(),
            "application/grpc-web+proto".to_string(),
        )]);
        let resp_h = Headers::from_pairs(&[(
            "content-type".to_string(),
            "application/grpc-web+proto".to_string(),
        )]);
        let no_h2_trailers = Headers::from_pairs(&[]);

        // One request message; one response message + trailer frame.
        let mut req_body = vec![0u8, 0, 0, 0, 2, b'h', b'i'];
        let _ = &mut req_body;
        let mut resp_body = vec![0u8, 0, 0, 0, 3, b'o', b'k', b'!'];
        resp_body.extend_from_slice(&[0x80, 0, 0, 0, 15]);
        resp_body.extend_from_slice(b"grpc-status:0\r\n");

        let detail = grpc_detail(
            "/helloworld.Greeter/SayHello",
            &req_h,
            &resp_h,
            &no_h2_trailers,
            &req_body,
            &resp_body,
        )
        .expect("grpc-web content type is grpc");

        assert_eq!(detail.service.as_deref(), Some("helloworld.Greeter"));
        assert_eq!(detail.method.as_deref(), Some("SayHello"));
        // The trailer frame is NOT a message: only one response message.
        assert_eq!(detail.request_message_count, 1);
        assert_eq!(detail.response_message_count, 1);
        // grpc-status came from the body trailer, not a header.
        assert_eq!(detail.status.as_deref(), Some("0"));
    }

    #[test]
    fn plain_json_transactions_stay_out_of_grpc() {
        let h =
            Headers::from_pairs(&[("content-type".to_string(), "application/json".to_string())]);
        assert!(grpc_detail("/a/b", &h, &h, &h, b"", b"{}").is_none());
    }
}
