//! HTTP/2 connection parser (plan §6.2 M5: "h2 前言状态机 + 9B 帧循环，
//! 流多路复用归并到 session").
//!
//! Decodes the preface, walks the 9-byte frame layer and decodes HPACK
//! header blocks (static + dynamic + huffman via the formally verified
//! `verilith-hpack` decoder — the `hpack` crate carries panic and
//! unmaintained advisories and cannot satisfy the no-panic fuzz contract).
//!
//! Direction matters (RFC7540/7541): each direction is an independent
//! byte stream with its own frame sequence **and** its own HPACK dynamic
//! table, so the parser keeps one buffer + one decoder per direction
//! while streams are tracked connection-wide. Streams are emitted as an
//! [`HttpMessage::Transaction`] only once **both** sides ended — pairing
//! by stream id, so interleaved multiplexed streams can never cross-wire
//! the way FIFO pairing would.
//!
//! Everything is bounds-checked: truncated input waits, malformed input
//! is an explicit [`H2Error`], never a panic (fuzz contract, plan §8.2).

use std::collections::HashMap;

use verilith_hpack::{Decoder as HpackDecoder, Feed as HpackFeed};

use crate::parser::{HttpMessage, StreamTiming};
use crate::request::HttpRequest;
use crate::response::HttpResponse;
use crate::Headers;

/// Client connection preface (RFC7540 §3.5).
pub const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

/// Lenient frame-size ceiling: the spec default is 16384, but a peer may
/// advertise more; 1MB bounds the parser without rejecting legal traffic.
pub const MAX_FRAME_LEN: usize = 1024 * 1024;

/// Frame types we interpret (others are skipped per RFC extensibility).
mod frame_type {
    pub const DATA: u8 = 0x0;
    pub const HEADERS: u8 = 0x1;
    pub const RST_STREAM: u8 = 0x3;
    pub const SETTINGS: u8 = 0x4;
    pub const PING: u8 = 0x6;
    pub const GOAWAY: u8 = 0x7;
    pub const WINDOW_UPDATE: u8 = 0x8;
    pub const CONTINUATION: u8 = 0x9;
}

const FLAG_END_STREAM: u8 = 0x01;
const FLAG_END_HEADERS: u8 = 0x04;
const FLAG_PADDED: u8 = 0x08;
const FLAG_PRIORITY: u8 = 0x20;

/// Why a byte stream is not a valid HTTP/2 connection.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum H2Error {
    #[error("missing http/2 connection preface")]
    Preface,
    #[error("frame length {len} exceeds the parser ceiling")]
    Oversized { len: usize },
    #[error("hpack: {0}")]
    Hpack(String),
    #[error("protocol: {0}")]
    Protocol(String),
}

/// Per-stream assembly state.
#[derive(Debug, Default)]
struct StreamState {
    request: Option<HttpRequest>,
    response: Option<HttpResponse>,
    request_done: bool,
    response_done: bool,
    /// Arrival timestamps (µs) of the first/last request-side frame.
    request_first: i64,
    request_done_at: i64,
    /// Arrival timestamps (µs) of the first/last response-side frame.
    response_first: i64,
    response_done_at: i64,
    /// Wire bytes (9B header + payload) of this stream's frames, per side.
    request_bytes: u64,
    response_bytes: u64,
}

/// In-flight HEADERS + CONTINUATION block (per direction: RFC7540 §6.2
/// forbids other frames between HEADERS and its CONTINUATIONs).
#[derive(Debug)]
struct PendingHeaders {
    stream_id: u32,
    end_stream: bool,
    block: Vec<u8>,
}

/// One direction's byte stream: its frame buffer and open header block.
#[derive(Debug, Default)]
struct Direction {
    buf: Vec<u8>,
    pending: Option<PendingHeaders>,
}

/// Incremental HTTP/2 parser for one connection's byte stream.
pub struct H2Parser {
    state: PrefaceState,
    /// `[0]` = client → server, `[1]` = server → client.
    dirs: [Direction; 2],
    /// One HPACK context per direction (RFC7541: each encoder keeps its
    /// own dynamic table; sharing one would decode indexed fields wrong).
    hpack: [HpackDecoder; 2],
    streams: HashMap<u32, StreamState>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PrefaceState {
    ExpectPreface,
    Frames,
}

impl Default for H2Parser {
    fn default() -> Self {
        Self::new()
    }
}

impl std::fmt::Debug for H2Parser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The hpack decoder has no Debug; show what matters instead.
        f.debug_struct("H2Parser")
            .field("state", &self.state)
            .field("buffered", &self.buffered())
            .field(
                "pending",
                &[
                    self.dirs[0].pending.is_some(),
                    self.dirs[1].pending.is_some(),
                ],
            )
            .field("streams", &self.streams.len())
            .finish_non_exhaustive()
    }
}

impl H2Parser {
    pub fn new() -> Self {
        Self {
            state: PrefaceState::ExpectPreface,
            dirs: [Direction::default(), Direction::default()],
            hpack: [
                HpackDecoder::new().expect("hpack decoder init"),
                HpackDecoder::new().expect("hpack decoder init"),
            ],
            streams: HashMap::new(),
        }
    }

    /// A parser for a connection whose preface was never observed (the
    /// capture attached mid-stream and classified the flow from its first
    /// SETTINGS frame instead).
    pub fn new_midstream() -> Self {
        Self {
            state: PrefaceState::Frames,
            ..Self::new()
        }
    }

    /// Feed one contiguous chunk from one direction; returns every
    /// transaction that completed with these bytes.
    ///
    /// `now_micros` stamps per-stream timing for the 23-field model.
    pub fn feed(
        &mut self,
        from_client: bool,
        data: &[u8],
        now_micros: i64,
    ) -> Result<Vec<HttpMessage>, H2Error> {
        let idx = if from_client { 0 } else { 1 };
        self.dirs[idx].buf.extend_from_slice(data);
        let mut out = Vec::new();

        if self.state == PrefaceState::ExpectPreface {
            if !from_client {
                // Server frames may arrive while the preface is still in
                // flight; they stay buffered until the state flips.
                return Ok(out);
            }
            let buf = &self.dirs[0].buf;
            if buf.is_empty() {
                return Ok(out);
            }
            if !H2_PREFACE.starts_with(buf) && buf.len() < H2_PREFACE.len() {
                // Diverged from the preface before its full length.
                return Err(H2Error::Preface);
            }
            if buf.len() < H2_PREFACE.len() {
                return Ok(out); // need more bytes
            }
            if buf[..H2_PREFACE.len()] != *H2_PREFACE {
                return Err(H2Error::Preface);
            }
            self.dirs[0].buf.drain(..H2_PREFACE.len());
            self.state = PrefaceState::Frames;
        }

        // Parse the fed direction's frames (the other side's buffered
        // frames wait for its next feed — order within a direction is
        // what HPACK and CONTINUATION sequencing require).
        self.parse_direction(idx, now_micros, &mut out)?;
        Ok(out)
    }

    /// Bytes still buffered across both directions (test/metrics hook).
    pub fn buffered(&self) -> usize {
        self.dirs[0].buf.len() + self.dirs[1].buf.len()
    }

    /// Streams currently mid-assembly (test hook).
    pub fn open_streams(&self) -> usize {
        self.streams.len()
    }

    /// Parse one frame from direction `idx` if available; `false` means
    /// "need more bytes". `now` is the arrival stamp of the chunk being
    /// parsed (all frames in it share it — they arrived together).
    fn parse_direction(
        &mut self,
        idx: usize,
        now: i64,
        out: &mut Vec<HttpMessage>,
    ) -> Result<bool, H2Error> {
        if self.dirs[idx].buf.len() < 9 {
            return Ok(false);
        }
        let length = ((self.dirs[idx].buf[0] as usize) << 16)
            | ((self.dirs[idx].buf[1] as usize) << 8)
            | (self.dirs[idx].buf[2] as usize);
        if length > MAX_FRAME_LEN {
            return Err(H2Error::Oversized { len: length });
        }
        if self.dirs[idx].buf.len() < 9 + length {
            return Ok(false);
        }
        let kind = self.dirs[idx].buf[3];
        let flags = self.dirs[idx].buf[4];
        let stream_id = u32::from_be_bytes([
            self.dirs[idx].buf[5] & 0x7f,
            self.dirs[idx].buf[6],
            self.dirs[idx].buf[7],
            self.dirs[idx].buf[8],
        ]);
        let payload = self.dirs[idx].buf[9..9 + length].to_vec();
        self.dirs[idx].buf.drain(..9 + length);
        let from_client = idx == 0;

        // Frame wire size counts toward the transaction's raw sizes.
        if stream_id != 0 {
            let frame_bytes = (9 + length) as u64;
            let stream = self.streams.entry(stream_id).or_default();
            if from_client {
                stream.request_bytes += frame_bytes;
                if stream.request_first == 0 {
                    stream.request_first = now;
                }
            } else {
                stream.response_bytes += frame_bytes;
                if stream.response_first == 0 {
                    stream.response_first = now;
                }
            }
        }

        match kind {
            frame_type::HEADERS => self.on_headers(idx, stream_id, flags, &payload, now)?,
            frame_type::CONTINUATION => {
                self.on_continuation(idx, stream_id, flags, &payload, now)?
            }
            frame_type::DATA => self.on_data(from_client, stream_id, flags, &payload, now)?,
            frame_type::RST_STREAM => {
                // Reset: the stream can never complete; drop its state.
                self.streams.remove(&stream_id);
            }
            frame_type::SETTINGS => self.on_settings(idx, flags, &payload),
            frame_type::PING | frame_type::WINDOW_UPDATE | frame_type::GOAWAY => {}
            // Unknown extension frames are skipped (RFC extensibility).
            _ => {}
        }
        self.collect_completed(now, out);
        self.parse_direction(idx, now, out)
    }

    /// SETTINGS_HEADER_TABLE_SIZE (id 0x1) advertised by one peer limits the
    /// HPACK dynamic table of the **other** direction's encoder, so apply it
    /// to the decoder that reads the opposite direction. Without this, real
    /// servers (e.g. Google/Cloudflare) that grow their table past the 4096
    /// default send a valid dynamic table size update that we would reject.
    fn on_settings(&mut self, idx: usize, flags: u8, payload: &[u8]) {
        const FLAG_ACK: u8 = 0x1;
        const SETTINGS_HEADER_TABLE_SIZE: u16 = 0x1;
        if flags & FLAG_ACK != 0 || payload.len() % 6 != 0 {
            return;
        }
        let decoder_idx = 1 - idx;
        for chunk in payload.chunks_exact(6) {
            let id = u16::from_be_bytes([chunk[0], chunk[1]]);
            if id != SETTINGS_HEADER_TABLE_SIZE {
                continue;
            }
            let value = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
            let _ = self.hpack[decoder_idx].change_settings(value);
        }
    }

    fn on_headers(
        &mut self,
        idx: usize,
        stream_id: u32,
        flags: u8,
        payload: &[u8],
        now: i64,
    ) -> Result<(), H2Error> {
        if self.dirs[idx].pending.is_some() {
            return Err(H2Error::Protocol(
                "HEADERS while a header block is still open".into(),
            ));
        }
        if stream_id == 0 {
            return Err(H2Error::Protocol("HEADERS on stream 0".into()));
        }
        let mut data = payload;
        if flags & FLAG_PADDED != 0 {
            let pad = *data
                .last()
                .ok_or_else(|| H2Error::Protocol("padded HEADERS without padding length".into()))?
                as usize;
            let keep = data
                .len()
                .checked_sub(1 + pad)
                .ok_or_else(|| H2Error::Protocol("HEADERS padding overruns".into()))?;
            data = &data[..keep];
        }
        if flags & FLAG_PRIORITY != 0 {
            data = data
                .get(5..)
                .ok_or_else(|| H2Error::Protocol("priority fields overrun HEADERS".into()))?;
        }
        let end_stream = flags & FLAG_END_STREAM != 0;
        let block = data.to_vec();
        if flags & FLAG_END_HEADERS != 0 {
            self.finish_headers(idx, stream_id, end_stream, &block, now)?;
        } else {
            self.dirs[idx].pending = Some(PendingHeaders {
                stream_id,
                end_stream,
                block,
            });
        }
        Ok(())
    }

    fn on_continuation(
        &mut self,
        idx: usize,
        stream_id: u32,
        flags: u8,
        payload: &[u8],
        now: i64,
    ) -> Result<(), H2Error> {
        let mut pending = self.dirs[idx]
            .pending
            .take()
            .ok_or_else(|| H2Error::Protocol("CONTINUATION without HEADERS".into()))?;
        if pending.stream_id != stream_id {
            return Err(H2Error::Protocol(
                "CONTINUATION for a different stream".into(),
            ));
        }
        pending.block.extend_from_slice(payload);
        if flags & FLAG_END_HEADERS != 0 {
            self.finish_headers(
                idx,
                pending.stream_id,
                pending.end_stream,
                &pending.block,
                now,
            )?;
        } else {
            self.dirs[idx].pending = Some(pending);
        }
        Ok(())
    }

    fn finish_headers(
        &mut self,
        idx: usize,
        stream_id: u32,
        end_stream: bool,
        block: &[u8],
        now: i64,
    ) -> Result<(), H2Error> {
        // Drive the verified decoder: every suffix of this block ends at
        // the block boundary, so `fin` is always true for these calls.
        let mut headers: Vec<(String, String)> = Vec::new();
        let mut pos = 0usize;
        loop {
            if pos >= block.len() {
                break;
            }
            match self.hpack[idx].feed(&block[pos..], true) {
                HpackFeed::Field(consumed, _) => {
                    if consumed == 0 || pos + consumed > block.len() {
                        return Err(H2Error::Hpack("decoder made no progress".into()));
                    }
                    let name = String::from_utf8_lossy(self.hpack[idx].name()).into_owned();
                    let value = String::from_utf8_lossy(self.hpack[idx].value()).into_owned();
                    headers.push((name, value));
                    pos += consumed;
                }
                HpackFeed::Final => break,
                HpackFeed::More => break, // input exhausted before block end
                HpackFeed::Bad => return Err(H2Error::Hpack("decoding error".into())),
            }
        }

        let from_client = idx == 0;
        let stream = self.streams.entry(stream_id).or_default();
        if !from_client {
            // Server HEADERS: the response (or its trailers / a 1xx
            // interim that the final response replaces).
            let is_status = headers.iter().any(|(n, _)| n == ":status");
            if !is_status {
                return Err(H2Error::Protocol("response HEADERS without :status".into()));
            }
            let status = headers
                .iter()
                .find(|(n, _)| n == ":status")
                .and_then(|(_, v)| v.parse::<u16>().ok())
                .ok_or_else(|| H2Error::Protocol("invalid :status".into()))?;
            let replace_existing = match stream.response.as_ref() {
                // A1xx (e.g. 103 Early Hints) is superseded by the real
                // response; trailers follow a final response.
                Some(resp) => resp.status < 200,
                None => true,
            };
            if !replace_existing {
                if let Some(resp) = stream.response.as_mut() {
                    for (n, v) in &headers {
                        resp.trailers.insert(n, v);
                    }
                }
                if end_stream {
                    stream.response_done = true;
                    stream.response_done_at = now;
                }
                return Ok(());
            }
            let mut resp = HttpResponse {
                version: (2, 0),
                status,
                reason: String::new(),
                headers: Headers::new(),
                body: Vec::new(),
                trailers: Headers::new(),
            };
            for (n, v) in &headers {
                if n != ":status" {
                    resp.headers.insert(n, v);
                }
            }
            stream.response = Some(resp);
            if end_stream {
                stream.response_done = true;
                stream.response_done_at = now;
            }
        } else if stream.request.is_some() {
            // Client HEADERS after the request head: request trailers.
            if let Some(req) = stream.request.as_mut() {
                for (n, v) in &headers {
                    req.trailers.insert(n, v);
                }
            }
            if end_stream {
                stream.request_done = true;
                stream.request_done_at = now;
            }
        } else {
            // Request HEADERS.
            let method = headers
                .iter()
                .find(|(n, _)| n == ":method")
                .map(|(_, v)| v.clone())
                .ok_or_else(|| H2Error::Protocol("missing :method".into()))?;
            let path = headers
                .iter()
                .find(|(n, _)| n == ":path")
                .map(|(_, v)| v.clone())
                .ok_or_else(|| H2Error::Protocol("missing :path".into()))?;
            let mut req = HttpRequest {
                method,
                path,
                version: (2, 0),
                headers: Headers::new(),
                body: Vec::new(),
                trailers: Headers::new(),
            };
            for (n, v) in headers {
                match n.as_str() {
                    ":method" | ":path" | ":scheme" => {}
                    // :authority is the HTTP/1-style Host of h2.
                    ":authority" => req.headers.insert("host", &v),
                    other => req.headers.insert(other, &v),
                }
            }
            stream.request = Some(req);
            if end_stream {
                stream.request_done = true;
                stream.request_done_at = now;
            }
        }
        Ok(())
    }

    fn on_data(
        &mut self,
        from_client: bool,
        stream_id: u32,
        flags: u8,
        payload: &[u8],
        now: i64,
    ) -> Result<(), H2Error> {
        let mut data = payload;
        if flags & FLAG_PADDED != 0 {
            let pad = *data
                .last()
                .ok_or_else(|| H2Error::Protocol("padded DATA without length".into()))?
                as usize;
            let keep = data
                .len()
                .checked_sub(1 + pad)
                .ok_or_else(|| H2Error::Protocol("DATA padding overruns".into()))?;
            data = &data[..keep];
        }
        let end_stream = flags & FLAG_END_STREAM != 0;
        if let Some(stream) = self.streams.get_mut(&stream_id) {
            // Direction decides the side: client DATA is always request
            // body, server DATA always response body — even when the
            // server answered before the request finished streaming.
            if from_client {
                if let Some(req) = stream.request.as_mut() {
                    req.body.extend_from_slice(data);
                }
                if end_stream {
                    stream.request_done = true;
                    stream.request_done_at = now;
                }
            } else if let Some(resp) = stream.response.as_mut() {
                resp.body.extend_from_slice(data);
                if end_stream {
                    stream.response_done = true;
                    stream.response_done_at = now;
                }
            }
        }
        Ok(())
    }

    /// Emit every stream whose request and response both ended. `now` is
    /// the fallback stamp for sides that never recorded one (possible
    /// only for streams observed mid-life).
    fn collect_completed(&mut self, now: i64, out: &mut Vec<HttpMessage>) {
        let completed: Vec<u32> = self
            .streams
            .iter()
            .filter(|(_, s)| {
                s.request_done && s.response_done && s.request.is_some() && s.response.is_some()
            })
            .map(|(id, _)| *id)
            .collect();
        for id in completed {
            if let Some(stream) = self.streams.remove(&id) {
                let timing = StreamTiming {
                    request_first: nonzero(stream.request_first, now),
                    request_done: nonzero(stream.request_done_at, now),
                    response_first: nonzero(stream.response_first, now),
                    response_done: nonzero(stream.response_done_at, now),
                };
                out.push(HttpMessage::Transaction {
                    stream_id: id,
                    request: Box::new(stream.request.expect("filtered above")),
                    response: Box::new(stream.response.expect("filtered above")),
                    timing,
                    request_raw_size: stream.request_bytes,
                    response_raw_size: stream.response_bytes,
                });
            }
        }
    }
}

fn nonzero(v: i64, fallback: i64) -> i64 {
    if v == 0 {
        fallback
    } else {
        v
    }
}
