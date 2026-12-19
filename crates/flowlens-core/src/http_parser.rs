//! W3 HTTP/1.1 parse stage: turns reassembled stream bytes into
//! [`TrafficEvent::Http`] transactions and session annotations.
//!
//! The stage keeps one [`DirectionParser`] pair per live session:
//!
//! - data from the session's client side feeds the request parser,
//! - data from the server side feeds the response parser,
//! - a completed request is annotated immediately (host/method) and queued,
//! - a completed response pops the oldest queued request (HTTP/1.1 preserves
//!   pipelining order) and emits one transaction event with status,
//!   `annotate_http` fills the status, and interim 1xx responses (other than
//!   the terminal 101) neither consume a request nor emit an event.
//!
//! Parse errors are swallowed: the underlying parser has already resynced to
//! the next plausible message start, so a malformed message costs at most
//! that message, never the stream.

use std::collections::{HashMap, VecDeque};

use flowlens_parse::{
    body_preview, Headers, HttpMessage, HttpParser as DirectionParser, ParsedMessage, Side,
};
use flowlens_store::BlobStore;
use flowlens_types::events::{BlobRef, EventMeta, HttpDetail, HttpEvent, TrafficEvent};

use crate::session::{ParseContext, SessionTable, StreamParser};
use crate::tls_peek::TlsPeeker;

/// Bodies up to this size ride the event inline; larger ones offload to
/// the blob store (plan §10: ">1MB 不走环"). Without a configured store
/// they degrade to the preview (marked truncated by `...`).
const INLINE_BODY_BYTES: usize = 1024 * 1024;

/// Header pairs in wire order, names as the parser stores them (lowercase).
fn header_pairs(headers: &Headers) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect()
}

/// Split a parsed body per plan §10: inline (full) when it fits the
/// threshold, a [`BlobRef`] when a store is configured, else the preview.
fn split_body(body: &[u8], blobs: Option<&BlobStore>) -> (Option<String>, Option<BlobRef>) {
    if body.is_empty() {
        return (None, None);
    }
    if body.len() <= INLINE_BODY_BYTES {
        return (Some(String::from_utf8_lossy(body).into_owned()), None);
    }
    match blobs {
        Some(store) => match store.write(body) {
            Ok(reference) => (None, Some(reference)),
            // A failed offload must not lose the evidence entirely.
            Err(_) => (body_preview(body), None),
        },
        None => (body_preview(body), None),
    }
}

/// One request waiting for its response (FIFO: pipelined requests pair with
/// responses in arrival order).
#[derive(Debug)]
struct PendingRequest {
    method: String,
    path: String,
    host: Option<String>,
    /// Wall time of the chunk that completed the request; the response
    /// event's `duration_micros` is measured against it.
    timestamp_micros: i64,
    bytes: u64,
    /// Detail captured at request completion (M4 body semantics: full
    /// inline body or blob ref, preview only as the no-store fallback).
    headers: Vec<(String, String)>,
    body: Option<String>,
    body_ref: Option<BlobRef>,
}

#[derive(Debug)]
struct SessionHttp {
    request: DirectionParser,
    response: DirectionParser,
    pending: VecDeque<PendingRequest>,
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
        }
    }
}

/// Parse stage plugged into [`TrafficPipeline`](crate::session::TrafficPipeline)
/// via `with_parser`; the pipeline's default constructors build one.
///
/// Besides HTTP/1.1 transactions it runs the TLS handshake peek
/// (M3 §6.1/§6.2): the first handshake records of a session become a
/// display-only [`TrafficEvent::Tls`] row.
#[derive(Debug, Default)]
pub struct HttpStreamParser {
    sessions: HashMap<u64, SessionHttp>,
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

    fn process_request_messages(
        session: &mut SessionHttp,
        session_id: u64,
        ctx: &ParseContext<'_>,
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
                session.response.expect_head();
            }
            let (body, body_ref) = split_body(&req.body, blobs);
            session.pending.push_back(PendingRequest {
                method: req.method,
                path: req.path,
                host: req.headers.get("host").cloned(),
                timestamp_micros: ctx.timestamp_micros,
                bytes: pm.bytes as u64,
                headers: header_pairs(&req.headers),
                body,
                body_ref,
            });
        }
    }

    fn process_response_messages(
        session: &mut SessionHttp,
        session_id: u64,
        ctx: &ParseContext<'_>,
        table: &mut SessionTable,
        parsed: Vec<ParsedMessage>,
        blobs: Option<&BlobStore>,
    ) -> Vec<TrafficEvent> {
        let mut events = Vec::new();
        for pm in parsed {
            let HttpMessage::Response(resp) = pm.message else {
                continue;
            };
            // Interim 1xx (except the terminal 101) does not complete a
            // transaction: no request consumed, no event, no status.
            if (100..200).contains(&resp.status) && resp.status != 101 {
                continue;
            }
            let pending = session.pending.pop_front();
            let (host, method, path, request_bytes, duration_micros) = match &pending {
                Some(req) => (
                    req.host.clone(),
                    req.method.clone(),
                    req.path.clone(),
                    req.bytes,
                    Some(ctx.timestamp_micros.saturating_sub(req.timestamp_micros)),
                ),
                // A response with no observed request still matters: status
                // and content type are reported, request fields stay empty.
                None => (None, String::new(), String::new(), 0, None),
            };
            table.annotate_http(
                session_id,
                host.as_deref(),
                Some(&method),
                Some(resp.status),
            );
            // Detail panel payload (M4): queued request headers/body plus
            // this response's, bodies either inline, previewed or offloaded.
            let (response_body, response_body_ref) = split_body(&resp.body, blobs);
            let detail = Some(HttpDetail {
                request_headers: pending
                    .as_ref()
                    .map(|req| req.headers.clone())
                    .unwrap_or_default(),
                response_headers: header_pairs(&resp.headers),
                request_body: pending.as_ref().and_then(|req| req.body.clone()),
                response_body,
                request_body_ref: pending.as_ref().and_then(|req| req.body_ref.clone()),
                response_body_ref,
            });
            let mut meta = EventMeta::new(Some(session_id), ctx.timestamp_micros, ctx.direction);
            meta.process = table.process_of(session_id);
            events.push(TrafficEvent::Http(HttpEvent {
                meta,
                host,
                method,
                path,
                status: Some(resp.status),
                content_type: resp.headers.get("content-type").cloned(),
                request_bytes,
                response_bytes: pm.bytes as u64,
                duration_micros,
                detail,
                engine: ctx.engine,
            }));
        }
        events
    }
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
        let session = self
            .sessions
            .entry(ctx.session_id)
            .or_insert_with(|| SessionHttp::new(client_side));

        if ctx.from == client_side {
            // Requests only: parse errors are swallowed (the parser has
            // resynced internally) and an unmatched request simply waits.
            if let Ok(parsed) = session.request.feed_parsed(ctx.data) {
                Self::process_request_messages(
                    session,
                    ctx.session_id,
                    &ctx,
                    table,
                    parsed,
                    self.blobs.as_ref(),
                );
            }
        } else {
            let parsed = match session.response.feed_parsed(ctx.data) {
                Ok(parsed) => parsed,
                Err(_) => return events,
            };
            events.extend(Self::process_response_messages(
                session,
                ctx.session_id,
                &ctx,
                table,
                parsed,
                self.blobs.as_ref(),
            ));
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
