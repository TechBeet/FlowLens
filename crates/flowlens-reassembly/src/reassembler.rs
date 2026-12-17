//! The reassembler: per-connection, per-direction byte-stream reconstruction.
//!
//! Design rules (W1):
//! - **Four-tuple merge with direction flip**: both directions of a
//!   conversation land on one [`FlowKey`]; each direction has its own cursor.
//! - **RFC 1987 arithmetic**: all sequence handling goes through
//!   [`crate::seq`], so ISNs near `u32::MAX` wrap transparently.
//! - **BTreeMap out-of-order window**: pending bytes are keyed by absolute
//!   stream offset; delivery advances the cursor and coalesces contiguous runs.
//! - **First seen wins**: retransmitted bytes never overwrite delivered bytes;
//!   content conflicts are counted in [`Diagnostics`], never silently applied.
//! - **Explicit gaps**: a hole is only skipped by emitting
//!   [`StreamEvent::Gap`] (and advancing the cursor past it) when the
//!   buffered span exceeds the reassembly window, or when the stream closes.
//!   Delivered bytes are never fabricated.

use crate::flow::{
    CloseReason, Diagnostics, FlowKey, Side, StreamEvent, StreamId, TcpFlags, TcpSegment,
};
use crate::seq::offset_from;
use std::collections::{BTreeMap, HashMap};
use std::time::Duration;

/// Reassembly tuning. Defaults are sized for HTTP/1.1 traffic at M2 volumes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// Maximum bytes buffered ahead of a direction's delivery cursor before a
    /// gap is declared (bounds memory; also the "hole tolerance").
    pub reassembly_window: usize,
    /// Streams idle longer than this are closed with [`CloseReason::Timeout`].
    pub idle_timeout: Duration,
    /// Live-stream table cap; exceeding it evicts the least-recently-seen
    /// stream with [`CloseReason::Evicted`].
    pub max_streams: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            reassembly_window: 256 * 1024,
            idle_timeout: Duration::from_secs(120),
            max_streams: 16_384,
        }
    }
}

/// Delivered-content tail retained for conflict detection on
/// retransmissions. Bounded so a long download cannot pin memory.
const TAIL_RETENTION: usize = 8192;

/// One direction of a connection.
#[derive(Debug)]
struct Half {
    /// Absolute offset of the last byte delivered + 1. 0 = nothing delivered.
    next_offset: u64,
    /// Out-of-order bytes keyed by absolute start offset.
    pending: BTreeMap<u64, Vec<u8>>,
    /// Total bytes held in `pending`.
    buffered: usize,
    /// Base (first payload byte) established by SYN or the first data segment.
    base_seq: u32,
    base_known: bool,
    syn_seen: bool,
    /// Any payload byte was observed on this half.
    saw_data: bool,
    /// FIN sequence number (the sequence it consumes, i.e. after the payload).
    /// Kept separate from `fin_offset`: a FIN can be observed before any data
    /// of its direction (reordered capture), and the offset is only
    /// resolvable once the base is known.
    fin_seq: Option<u32>,
    /// FIN's absolute stream offset (resolved from `fin_seq` + base).
    fin_offset: Option<u64>,
    /// Bytes delivered so far (diagnostics + tests).
    delivered: u64,
    /// Tail of delivered content (with its absolute start offset) used to
    /// detect conflicting retransmissions; first-seen content wins.
    tail: std::collections::VecDeque<u8>,
    tail_start: u64,
}

impl Half {
    fn new() -> Self {
        Self {
            next_offset: 0,
            pending: BTreeMap::new(),
            buffered: 0,
            base_seq: 0,
            base_known: false,
            syn_seen: false,
            saw_data: false,
            fin_seq: None,
            fin_offset: None,
            delivered: 0,
            tail: std::collections::VecDeque::new(),
            tail_start: 0,
        }
    }

    /// Record delivered bytes into the conflict-detection tail.
    fn extend_tail(&mut self, offset: u64, data: &[u8]) {
        let end = offset + data.len() as u64;
        if self.tail.is_empty() || self.tail_start + self.tail.len() as u64 != offset {
            // Discontinuity (gap skip or first bytes): reset the tail window.
            self.tail.clear();
            self.tail_start = offset;
        }
        self.tail.extend(data.iter().copied());
        let excess = self.tail.len().saturating_sub(TAIL_RETENTION);
        if excess > 0 {
            self.tail.drain(..excess);
            self.tail_start += excess as u64;
        }
        let _ = end;
    }

    /// Compare a retransmitted span `[start, start + bytes)` against the
    /// retained delivered tail; count differing bytes.
    fn count_conflicts(&self, start: u64, bytes: &[u8]) -> u64 {
        if self.tail.is_empty() {
            return 0;
        }
        let tail_end = self.tail_start + self.tail.len() as u64;
        let overlap_start = start.max(self.tail_start);
        let overlap_end = (start + bytes.len() as u64).min(tail_end);
        if overlap_start >= overlap_end {
            return 0;
        }
        let mut conflicts = 0u64;
        for absolute in overlap_start..overlap_end {
            let mine = self.tail[(absolute - self.tail_start) as usize];
            let theirs = bytes[(absolute - start) as usize];
            if mine != theirs {
                conflicts += 1;
            }
        }
        conflicts
    }
}
#[derive(Debug)]
struct Stream {
    id: StreamId,
    key: FlowKey,
    last_seen_micros: i64,
    halves: [Half; 2],
    closed: bool,
    diagnostics: Diagnostics,
}

impl Stream {
    fn new(id: StreamId, key: FlowKey, now: i64) -> Self {
        Self {
            id,
            key,
            last_seen_micros: now,
            halves: [Half::new(), Half::new()],
            closed: false,
            diagnostics: Diagnostics::default(),
        }
    }

    fn half_mut(&mut self, side: Side) -> &mut Half {
        &mut self.halves[side.index()]
    }

    fn both_fin(&self) -> bool {
        // Either form counts: a resolved offset, or a FIN on a half that never
        // carried data (its base can never be established).
        self.halves
            .iter()
            .all(|half| half.fin_offset.is_some() || (half.fin_seq.is_some() && !half.saw_data))
    }
}

/// Reassembles TCP streams from segments. Feed every captured segment through
/// [`Reassembler::push`]; call [`Reassembler::sweep`] periodically to reap
/// idle streams (the service event loop does this in M2/W2).
#[derive(Debug)]
pub struct Reassembler {
    config: Config,
    streams: HashMap<FlowKey, Stream>,
    next_id: StreamId,
}

impl Reassembler {
    pub fn new(config: Config) -> Self {
        Self::with_next_id(config, 1)
    }

    /// Construct a reassembler whose first stream id is `next_id`. The
    /// controller seeds this from the previous capture's next id so session
    /// ids stay unique across capture restarts within one service lifetime.
    pub fn with_next_id(config: Config, next_id: StreamId) -> Self {
        Self {
            config,
            streams: HashMap::new(),
            next_id: next_id.max(1),
        }
    }

    /// Next stream id that will be allocated (monotonic, never reused).
    pub fn next_stream_id(&self) -> StreamId {
        self.next_id
    }

    pub fn config(&self) -> &Config {
        &self.config
    }

    pub fn live_streams(&self) -> usize {
        self.streams.len()
    }

    /// Total diagnostics across live streams (closed ones report theirs in
    /// the `Close` event).
    pub fn aggregate_diagnostics(&self) -> Diagnostics {
        let mut total = Diagnostics::default();
        for stream in self.streams.values() {
            let d = &stream.diagnostics;
            total.retransmitted_segments += d.retransmitted_segments;
            total.retransmitted_bytes += d.retransmitted_bytes;
            total.conflicting_retransmit_bytes += d.conflicting_retransmit_bytes;
            total.out_of_order_segments += d.out_of_order_segments;
            total.gaps_declared += d.gaps_declared;
            total.gap_bytes += d.gap_bytes;
        }
        total
    }

    /// Feed one segment and get the resulting events (Open/Data/Gap/Close).
    pub fn push(&mut self, segment: TcpSegment) -> Vec<StreamEvent> {
        let mut events = Vec::new();
        let (key, side) = FlowKey::orient(segment.src, segment.dst);
        let now = segment.timestamp_micros;

        if !self.streams.contains_key(&key) {
            // Make room first: evicting before insert keeps the table capped.
            while self.streams.len() >= self.config.max_streams {
                match self.evict_least_recent(now) {
                    Some(evicted) => events.extend(evicted),
                    None => break,
                }
            }
            // A late segment for an already-closed conversation opens a new
            // stream epoch (new id) — it can never resurrect delivered bytes.
            let id = self.next_id;
            self.next_id += 1;
            events.push(StreamEvent::Open {
                id,
                key,
                initiator: side,
                timestamp_micros: now,
            });
            self.streams.insert(key, Stream::new(id, key, now));
        }

        let Some(stream) = self.streams.get_mut(&key) else {
            return events;
        };
        stream.last_seen_micros = now;

        // A stray segment on an already-closed stream cannot happen here
        // (closed streams are removed); this guards a future retention mode.
        if stream.closed {
            return events;
        }

        // Reset: deliver nothing further, close immediately.
        if segment.flags.has(TcpFlags::RST) {
            events.extend(self.close_stream(key, CloseReason::Reset, now));
            return events;
        }

        // SYN establishes the base sequence for this half: the first data
        // byte lives at ISN+1, so offset 0 == first payload byte. A SYN with
        // data (TFO) is handled by the normal path below.
        //
        // A late SYN never re-anchors a half that already has a base (a
        // shuffled capture can deliver data before the SYN; re-anchoring
        // would shift all offsets mid-stream).
        if segment.flags.has(TcpFlags::SYN) {
            let half = stream.half_mut(side);
            if !half.syn_seen {
                half.syn_seen = true;
                if !half.base_known {
                    half.base_seq = segment.seq.wrapping_add(1);
                    half.base_known = true;
                }
            }
        }

        let flags = segment.flags;
        let payload = &segment.payload;
        let data_seq = segment.data_seq();

        {
            // Split the borrows: `merge_data` needs one half and the
            // diagnostics mutably at the same time.
            let Stream {
                id,
                key,
                diagnostics,
                halves,
                ..
            } = stream;
            let (id, key) = (*id, *key);
            let window = self.config.reassembly_window;
            let half = &mut halves[side.index()];
            if !half.base_known {
                // Mid-stream capture (no SYN): the first observed payload byte
                // is offset 0. A payload-less segment never anchors the base.
                if !payload.is_empty() {
                    half.base_known = true;
                    half.base_seq = data_seq;
                }
            }
            if !payload.is_empty() {
                half.saw_data = true;
            }
            if half.base_known {
                let start = offset_from(half.base_seq, data_seq);
                let fin_abs = half.fin_offset;
                events.extend(merge_data(
                    id,
                    key,
                    side,
                    half,
                    diagnostics,
                    start,
                    payload,
                    now,
                    window,
                    fin_abs,
                ));
            }

            // FIN consumes the sequence number right after the payload.
            if flags.has(TcpFlags::FIN) && half.fin_seq.is_none() {
                half.fin_seq = Some(data_seq.wrapping_add(payload.len() as u32));
            }
            resolve_fin(half);
        }

        // Close once both FINs are seen and every byte up to both FINs was
        // delivered (out-of-order FIN keeps the stream open for the rest).
        if stream.both_fin()
            && delivered_through_fin(&stream.halves[0])
            && delivered_through_fin(&stream.halves[1])
        {
            events.extend(self.close_stream(key, CloseReason::FinBoth, now));
        }

        events
    }

    /// Reap streams idle longer than `idle_timeout`. Returns one Close event
    /// per reaped stream.
    pub fn sweep(&mut self, now_micros: i64) -> Vec<StreamEvent> {
        let timeout = self.config.idle_timeout.as_micros() as i64;
        let expired: Vec<FlowKey> = self
            .streams
            .iter()
            .filter(|(_, stream)| now_micros.saturating_sub(stream.last_seen_micros) >= timeout)
            .map(|(key, _)| *key)
            .collect();
        let mut events = Vec::new();
        for key in expired {
            events.extend(self.close_stream(key, CloseReason::Timeout, now_micros));
        }
        events
    }

    /// Force-close every live stream (service shutdown); emits
    /// [`CloseReason::CaptureStopped`] closes.
    pub fn close_all(&mut self, now_micros: i64) -> Vec<StreamEvent> {
        let keys: Vec<FlowKey> = self.streams.keys().copied().collect();
        let mut events = Vec::new();
        for key in keys {
            events.extend(self.close_stream(key, CloseReason::CaptureStopped, now_micros));
        }
        events
    }

    /// Close one stream: flush what is deliverable, emit explicit gaps for
    /// anything still missing, then emit Close and drop the state.
    fn close_stream(&mut self, key: FlowKey, reason: CloseReason, now: i64) -> Vec<StreamEvent> {
        let Some(mut stream) = self.streams.remove(&key) else {
            return Vec::new();
        };
        if stream.closed {
            return Vec::new();
        }
        stream.closed = true;

        let mut events = Vec::new();
        // On close every hole is real: declare gaps so downstream never
        // believes the stream was contiguous.
        for side in [Side::A, Side::B] {
            let id = stream.id;
            let key = stream.key;
            let diagnostics = &mut stream.diagnostics;
            let half = &mut stream.halves[side.index()];
            events.extend(flush_with_gaps(
                id,
                key,
                side,
                half,
                diagnostics,
                usize::MAX,
                now,
            ));
        }
        events.push(StreamEvent::Close {
            id: stream.id,
            key: stream.key,
            reason,
            diagnostics: stream.diagnostics,
            timestamp_micros: now,
        });
        events
    }

    fn evict_least_recent(&mut self, now: i64) -> Option<Vec<StreamEvent>> {
        let victim = self
            .streams
            .iter()
            .min_by_key(|(_, stream)| stream.last_seen_micros)
            .map(|(key, _)| *key)?;
        Some(self.close_stream(victim, CloseReason::Evicted, now))
    }
}

/// Resolve a half's FIN offset once its base is known (idempotent).
fn resolve_fin(half: &mut Half) {
    if half.fin_offset.is_some() {
        return;
    }
    if let (Some(fin_seq), true) = (half.fin_seq, half.base_known) {
        half.fin_offset = Some(offset_from(half.base_seq, fin_seq));
    }
}

/// True when the half has delivered everything up to its FIN. A FIN on a
/// data-less half is complete by definition (nothing to reassemble).
fn delivered_through_fin(half: &Half) -> bool {
    match half.fin_offset {
        Some(fin) => half.next_offset >= fin && half.pending.is_empty(),
        None => half.fin_seq.is_some() && !half.saw_data && half.pending.is_empty(),
    }
}

/// Merge a segment's payload into the half's pending window, then deliver.
#[allow(clippy::too_many_arguments)]
fn merge_data(
    id: StreamId,
    key: FlowKey,
    side: Side,
    half: &mut Half,
    diagnostics: &mut Diagnostics,
    start: u64,
    payload: &[u8],
    now: i64,
    window: usize,
    fin_abs: Option<u64>,
) -> Vec<StreamEvent> {
    let mut events = Vec::new();
    if payload.is_empty() {
        // Pure ACK / SYN / FIN without payload: still deliver whatever the
        // window now allows (a hole may have just been bounded by FIN).
        return events;
    }

    let mut start = start;
    let mut payload = payload;
    let mut end = start + payload.len() as u64;

    // Bytes at or beyond a known FIN can never belong to the stream: the FIN
    // boundary is authoritative (first seen wins).
    if let Some(fin) = fin_abs {
        if start >= fin {
            diagnostics.retransmitted_segments += 1;
            diagnostics.retransmitted_bytes += payload.len() as u64;
            return events;
        }
        if end > fin {
            payload = &payload[..(fin - start) as usize];
            end = fin;
        }
    }

    // Entirely behind the delivery cursor: pure retransmission.
    if end <= half.next_offset {
        diagnostics.retransmitted_segments += 1;
        diagnostics.retransmitted_bytes += payload.len() as u64;
        diagnostics.conflicting_retransmit_bytes += half.count_conflicts(start, payload);
        return events;
    }

    // Trim the already-delivered prefix (first seen wins); content conflicts
    // are counted against the retained delivered tail, never applied.
    if start < half.next_offset {
        let skip = (half.next_offset - start) as usize;
        diagnostics.retransmitted_segments += 1;
        diagnostics.retransmitted_bytes += skip as u64;
        diagnostics.conflicting_retransmit_bytes += half.count_conflicts(start, &payload[..skip]);
        start = half.next_offset;
        payload = &payload[skip..];
    }

    if start > half.next_offset {
        diagnostics.out_of_order_segments += 1;
    }

    insert_into_pending(half, diagnostics, start, payload);

    // Deliver contiguous bytes from the cursor.
    events.extend(deliver(id, key, side, half, now));

    // Window enforcement: too much buffered ahead of the cursor means at
    // least one hole is permanent at this point. Declare it explicitly.
    while half.buffered > window {
        let Some((&hole_end, _)) = half.pending.iter().next() else {
            break;
        };
        if hole_end <= half.next_offset {
            events.extend(deliver(id, key, side, half, now));
            continue;
        }
        let gap_len = hole_end - half.next_offset;
        if gap_len == 0 {
            break;
        }
        diagnostics.gaps_declared += 1;
        diagnostics.gap_bytes += gap_len;
        events.push(StreamEvent::Gap {
            id,
            key,
            from: side,
            at: half.next_offset,
            len: gap_len,
        });
        half.next_offset = hole_end;
        events.extend(deliver(id, key, side, half, now));
    }

    events
}

/// Insert payload bytes at `start`, keeping first-seen bytes on overlap.
fn insert_into_pending(half: &mut Half, diagnostics: &mut Diagnostics, start: u64, payload: &[u8]) {
    let mut cursor = start;
    let mut rest = payload;
    while !rest.is_empty() {
        let rest_end = cursor + rest.len() as u64;
        // Does an existing span cover `cursor`? Range search instead of a scan.
        let covering = half
            .pending
            .range(..=cursor)
            .next_back()
            .and_then(|(&span_start, span)| {
                let span_end = span_start + span.len() as u64;
                (span_start <= cursor && cursor < span_end).then_some(span_start)
            });

        match covering {
            Some(span_start) => {
                let span_len = half.pending[&span_start].len() as u64;
                let span_end = span_start + span_len;
                // Compare the overlapping bytes: conflicts are reported,
                // the first-seen copy is kept.
                let overlap_end = rest_end.min(span_end);
                let local = (cursor - span_start) as usize;
                let incoming = &rest[..(overlap_end - cursor) as usize];
                let existing = &half.pending[&span_start][local..local + incoming.len()];
                if existing != incoming {
                    let differing = existing
                        .iter()
                        .zip(incoming.iter())
                        .filter(|(a, b)| a != b)
                        .count() as u64;
                    diagnostics.conflicting_retransmit_bytes += differing;
                }
                if overlap_end >= rest_end {
                    return; // fully covered, nothing new
                }
                let consumed = (overlap_end - cursor) as usize;
                rest = &rest[consumed..];
                cursor = overlap_end;
            }
            None => {
                // Free space: insert everything up to the next span start.
                let next_start = half
                    .pending
                    .range(cursor + 1..)
                    .next()
                    .map(|(s, _)| *s)
                    .unwrap_or(u64::MAX);
                let take = if next_start == u64::MAX {
                    rest.len()
                } else {
                    ((next_start - cursor) as usize).min(rest.len())
                };
                half.pending.insert(cursor, rest[..take].to_vec());
                half.buffered += take;
                rest = &rest[take..];
                cursor += take as u64;
            }
        }
    }
}

/// Deliver every pending span starting at the cursor, coalescing contiguous
/// runs into a single `Data` event.
fn deliver(id: StreamId, key: FlowKey, side: Side, half: &mut Half, now: i64) -> Vec<StreamEvent> {
    let mut events = Vec::new();
    loop {
        let Some((&start, _)) = half.pending.iter().next() else {
            break;
        };
        if start > half.next_offset {
            break;
        }
        let data = half.pending.remove(&start).expect("key from iteration");
        half.buffered -= data.len();
        let (offset, data) = if start < half.next_offset {
            let skip = (half.next_offset - start) as usize;
            (half.next_offset, data[skip..].to_vec())
        } else {
            (start, data)
        };
        if data.is_empty() {
            continue;
        }
        half.delivered += data.len() as u64;
        half.extend_tail(offset, &data);
        let len = data.len() as u64;
        events.push(StreamEvent::Data {
            id,
            key,
            from: side,
            timestamp_micros: now,
            offset,
            data,
        });
        half.next_offset = offset + len;
    }

    // Coalesce adjacent Data events into one contiguous run.
    if events.len() > 1 {
        let mut merged: Vec<StreamEvent> = Vec::with_capacity(1);
        for event in events {
            match (merged.last_mut(), event) {
                (
                    Some(StreamEvent::Data {
                        offset, data: prev, ..
                    }),
                    StreamEvent::Data {
                        offset: next_offset,
                        data: next,
                        ..
                    },
                ) if *offset + prev.len() as u64 == next_offset => {
                    prev.extend_from_slice(&next);
                }
                (_, event) => merged.push(event),
            }
        }
        merged
    } else {
        events
    }
}

/// Deliver everything, declaring explicit gaps for holes (used on close and
/// when the window forces a skip; `window = usize::MAX` = flush all).
fn flush_with_gaps(
    id: StreamId,
    key: FlowKey,
    side: Side,
    half: &mut Half,
    diagnostics: &mut Diagnostics,
    window: usize,
    now: i64,
) -> Vec<StreamEvent> {
    let mut events = Vec::new();
    loop {
        events.extend(deliver(id, key, side, half, now));
        let Some((&hole_end, _)) = half.pending.iter().next() else {
            break;
        };
        if hole_end > half.next_offset {
            if half.buffered > window {
                break;
            }
            let gap_len = hole_end - half.next_offset;
            diagnostics.gaps_declared += 1;
            diagnostics.gap_bytes += gap_len;
            events.push(StreamEvent::Gap {
                id,
                key,
                from: side,
                at: half.next_offset,
                len: gap_len,
            });
            half.next_offset = hole_end;
        } else {
            break; // defensive: deliver() would have consumed this span
        }
    }
    events
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::flow::Endpoint;
    use std::net::{IpAddr, Ipv4Addr};

    fn ep(port: u16) -> Endpoint {
        Endpoint::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), port)
    }

    fn seg(seq: u32, payload: &[u8], flags: TcpFlags) -> TcpSegment {
        seg_from(ep(1234), ep(80), seq, payload, flags)
    }

    fn seg_from(
        src: Endpoint,
        dst: Endpoint,
        seq: u32,
        payload: &[u8],
        flags: TcpFlags,
    ) -> TcpSegment {
        TcpSegment {
            timestamp_micros: 0,
            src,
            dst,
            seq,
            ack: 0,
            flags,
            payload: payload.to_vec(),
        }
    }

    fn collect_data(events: &[StreamEvent]) -> Vec<u8> {
        let mut out = Vec::new();
        for event in events {
            if let StreamEvent::Data { data, .. } = event {
                out.extend_from_slice(data);
            }
        }
        out
    }

    #[test]
    fn in_order_stream_opens_delivers_and_closes() {
        let mut r = Reassembler::new(Config::default());
        let mut events = r.push(seg(1000, b"", TcpFlags::syn()));
        assert!(matches!(events[0], StreamEvent::Open { id: 1, .. }));

        events = r.push(seg(1001, b"GET / HTTP/1.1\r\n", TcpFlags::psh_ack()));
        assert_eq!(collect_data(&events), b"GET / HTTP/1.1\r\n");
        assert!(matches!(events[0], StreamEvent::Data { offset: 0, .. }));

        events = r.push(seg(1001 + 16, b"Host: x\r\n\r\n", TcpFlags::psh_ack()));
        assert_eq!(collect_data(&events), b"Host: x\r\n\r\n");

        // Both FINs; the second FIN closes the stream.
        events = r.push(seg_from(ep(80), ep(1234), 5000, b"", TcpFlags::fin()));
        assert!(!events
            .iter()
            .any(|e| matches!(e, StreamEvent::Close { .. })));
        events = r.push(seg(1001 + 27, b"", TcpFlags::fin()));
        let close = events
            .iter()
            .find(|e| matches!(e, StreamEvent::Close { .. }))
            .expect("closed after both FINs");
        match close {
            StreamEvent::Close { reason, .. } => assert_eq!(*reason, CloseReason::FinBoth),
            _ => unreachable!(),
        }
        assert_eq!(r.live_streams(), 0);
    }

    #[test]
    fn out_of_order_segments_are_buffered_and_delivered_in_order() {
        let mut r = Reassembler::new(Config::default());
        r.push(seg(1000, b"", TcpFlags::syn()));

        // Second chunk arrives first: buffered, no data yet.
        let events = r.push(seg(1006, b"world", TcpFlags::psh_ack()));
        assert!(collect_data(&events).is_empty());
        assert_eq!(r.live_streams(), 1);

        // First chunk fills the hole: both delivered as one run.
        let events = r.push(seg(1001, b"hello", TcpFlags::psh_ack()));
        assert_eq!(collect_data(&events), b"helloworld");
        let offsets: Vec<u64> = events
            .iter()
            .filter_map(|e| match e {
                StreamEvent::Data { offset, .. } => Some(*offset),
                _ => None,
            })
            .collect();
        assert_eq!(offsets, vec![0]);
    }

    #[test]
    fn retransmissions_never_overwrite_delivered_bytes() {
        let mut r = Reassembler::new(Config::default());
        r.push(seg(1000, b"", TcpFlags::syn()));
        let events = r.push(seg(1001, b"abcdef", TcpFlags::psh_ack()));
        assert_eq!(collect_data(&events), b"abcdef");

        // Pure retransmission of the same span.
        let events = r.push(seg(1001, b"abcdef", TcpFlags::psh_ack()));
        assert!(collect_data(&events).is_empty());
        let d = r.aggregate_diagnostics();
        assert_eq!(d.retransmitted_segments, 1);
        assert_eq!(d.retransmitted_bytes, 6);
        assert_eq!(d.conflicting_retransmit_bytes, 0);
    }

    #[test]
    fn conflicting_retransmission_is_reported() {
        let mut r = Reassembler::new(Config::default());
        r.push(seg(1000, b"", TcpFlags::syn()));
        let events = r.push(seg(1001, b"abcd", TcpFlags::psh_ack()));
        assert_eq!(collect_data(&events), b"abcd");

        // Overlapping retransmission: byte at offset 3 differs from the
        // delivered copy (conflict counted, delivered bytes untouched), and
        // the bytes beyond the cursor are legitimate new data.
        let events = r.push(seg(1004, b"abZZ", TcpFlags::psh_ack()));
        assert_eq!(collect_data(&events), b"bZZ");
        let d = r.aggregate_diagnostics();
        assert!(d.conflicting_retransmit_bytes >= 1, "{d:?}");
        assert_eq!(d.retransmitted_segments, 1);
    }

    #[test]
    fn window_overflow_declares_explicit_gap() {
        let mut r = Reassembler::new(Config {
            reassembly_window: 4,
            ..Config::default()
        });
        r.push(seg(1000, b"", TcpFlags::syn()));
        // Skip 10 bytes: hole is bounded once buffered exceeds the window.
        let events = r.push(seg(1011, b"later", TcpFlags::psh_ack()));
        let gap = events
            .iter()
            .find(|e| matches!(e, StreamEvent::Gap { .. }))
            .expect("explicit gap");
        match gap {
            StreamEvent::Gap { at, len, .. } => {
                assert_eq!(*at, 0);
                assert_eq!(*len, 10);
            }
            _ => unreachable!(),
        }
        assert_eq!(collect_data(&events), b"later");
        assert_eq!(r.aggregate_diagnostics().gaps_declared, 1);
    }

    #[test]
    fn close_flushes_pending_with_trailing_gap() {
        let mut r = Reassembler::new(Config::default());
        let mut data = Vec::new();
        let mut gaps = Vec::new();
        let mut closed = None;
        let mut push = |r: &mut Reassembler, segment: TcpSegment| {
            for event in r.push(segment) {
                match event {
                    StreamEvent::Data { data: d, .. } => data.extend_from_slice(&d),
                    StreamEvent::Gap { at, len, .. } => gaps.push((at, len)),
                    StreamEvent::Close { reason, .. } => closed = Some(reason),
                    StreamEvent::Open { .. } => {}
                }
            }
        };
        push(&mut r, seg(1000, b"", TcpFlags::syn()));
        push(&mut r, seg(1001, b"abc", TcpFlags::psh_ack()));
        // Hole, then tail, then RST: tail delivered, hole explicit.
        push(&mut r, seg(1010, b"tail", TcpFlags::psh_ack()));
        push(&mut r, seg(1020, b"", TcpFlags::rst()));

        assert_eq!(data, b"abctail");
        assert_eq!(gaps, vec![(3, 6)]);
        assert_eq!(closed, Some(CloseReason::Reset));
        assert_eq!(r.live_streams(), 0);
    }

    #[test]
    fn out_of_order_fin_waits_for_missing_data() {
        let mut r = Reassembler::new(Config::default());
        r.push(seg(1000, b"", TcpFlags::syn()));
        // FIN for the client arrives before its data.
        let events = r.push(seg(1006, b"", TcpFlags::fin()));
        assert!(!events
            .iter()
            .any(|e| matches!(e, StreamEvent::Close { .. })));
        // Data fills the hole, plus the server side closes.
        r.push(seg_from(ep(80), ep(1234), 5000, b"", TcpFlags::fin()));
        let events = r.push(seg(1001, b"hello", TcpFlags::psh_ack()));
        assert_eq!(collect_data(&events), b"hello");
        assert!(events.iter().any(|e| matches!(
            e,
            StreamEvent::Close {
                reason: CloseReason::FinBoth,
                ..
            }
        )));
    }

    #[test]
    fn mid_stream_capture_starts_at_zero() {
        let mut r = Reassembler::new(Config::default());
        // No SYN at all (capture started mid-connection).
        let events = r.push(seg(777_777, b"mid", TcpFlags::psh_ack()));
        assert!(matches!(events[0], StreamEvent::Open { .. }));
        assert_eq!(collect_data(&events), b"mid");
        let events = r.push(seg(777_780, b"stream", TcpFlags::psh_ack()));
        assert_eq!(collect_data(&events), b"stream");
    }

    #[test]
    fn wraparound_isn_reassembles_correctly() {
        let mut r = Reassembler::new(Config::default());
        let isn = u32::MAX - 2; // next byte after ISN is 0xFFFF_FFFF, then wraps
        r.push(seg(isn, b"", TcpFlags::syn()));
        let events = r.push(seg(isn.wrapping_add(1), b"wrap", TcpFlags::psh_ack()));
        assert_eq!(collect_data(&events), b"wrap");
        let events = r.push(seg(
            isn.wrapping_add(1).wrapping_add(4),
            b"around",
            TcpFlags::psh_ack(),
        ));
        assert_eq!(collect_data(&events), b"around");
        let offsets: Vec<u64> = events
            .iter()
            .filter_map(|e| match e {
                StreamEvent::Data { offset, .. } => Some(*offset),
                _ => None,
            })
            .collect();
        assert_eq!(offsets, vec![4]);
    }

    #[test]
    fn sweep_reaps_idle_streams() {
        let mut r = Reassembler::new(Config {
            idle_timeout: Duration::from_millis(10),
            ..Config::default()
        });
        let mut hello = seg(1000, b"", TcpFlags::syn());
        hello.timestamp_micros = 1_000_000;
        r.push(hello);
        assert_eq!(r.sweep(1_000_000 + 5_000).len(), 0);
        let events = r.sweep(1_000_000 + 20_000);
        assert!(events.iter().any(|e| matches!(
            e,
            StreamEvent::Close {
                reason: CloseReason::Timeout,
                ..
            }
        )));
        assert_eq!(r.live_streams(), 0);
    }

    #[test]
    fn max_streams_evicts_least_recent() {
        let mut r = Reassembler::new(Config {
            max_streams: 2,
            ..Config::default()
        });
        let mut first = seg_from(ep(1001), ep(80), 1, b"", TcpFlags::syn());
        first.timestamp_micros = 1;
        r.push(first);
        let mut second = seg_from(ep(1002), ep(80), 1, b"", TcpFlags::syn());
        second.timestamp_micros = 2;
        r.push(second);
        let mut third = seg_from(ep(1003), ep(80), 1, b"", TcpFlags::syn());
        third.timestamp_micros = 3;
        let events = r.push(third);
        assert!(events.iter().any(|e| matches!(
            e,
            StreamEvent::Close {
                reason: CloseReason::Evicted,
                ..
            }
        )));
        assert_eq!(r.live_streams(), 2);
    }

    #[test]
    fn direction_flip_merges_into_one_stream() {
        let mut r = Reassembler::new(Config::default());
        r.push(seg(1000, b"", TcpFlags::syn()));
        r.push(seg_from(
            ep(80),
            ep(1234),
            9000,
            b"HTTP/1.1 200 OK\r\n",
            TcpFlags::psh_ack(),
        ));
        r.push(seg(1001, b"GET / HTTP/1.1\r\n", TcpFlags::psh_ack()));
        assert_eq!(r.live_streams(), 1, "both directions share one stream");
    }

    #[test]
    fn close_all_flushes_everything() {
        let mut r = Reassembler::new(Config::default());
        r.push(seg(1000, b"", TcpFlags::syn()));
        r.push(seg(1001, b"abc", TcpFlags::psh_ack()));
        let events = r.close_all(42);
        assert!(events.iter().any(|e| matches!(
            e,
            StreamEvent::Close {
                reason: CloseReason::CaptureStopped,
                ..
            }
        )));
        assert_eq!(r.live_streams(), 0);
        // No stray bytes fabricated: only the 3 delivered bytes exist.
        assert_eq!(collect_data(&events), b"");
    }
}
