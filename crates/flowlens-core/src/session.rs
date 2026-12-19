//! Session correlation and the traffic pipeline (M2/W2).
//!
//! [`TrafficPipeline`] turns raw captured packets into [`TrafficEvent`]s:
//!
//! ```text
//! RawPacket -> IP/TCP demux -> Reassembler -> session table -> TrafficEvent
//! ```
//!
//! - `session_id` is the reassembler's stream id: monotonic, never reused, so a
//!   late packet can never resurrect an ended session (id reuse protection).
//! - The table keeps live sessions plus a bounded history of closed summaries
//!   for `list_sessions`.
//! - HTTP annotations (`host`/`method`/`status`) are filled by the W3 parser
//!   through [`SessionTable::annotate_http`] as requests and responses
//!   complete; they stay `None` until then.
//! - Nothing is fabricated: non-TCP packets still produce a `Packet` event
//!   with `session_id = None`, and reassembly gaps stay explicit diagnostics.

use flowlens_capture::{Direction, RawPacket};
use flowlens_procattr::ProcResolver;
use flowlens_reassembly::flow::{CloseReason, Side, StreamEvent, TcpFlags};
use flowlens_reassembly::ip::segment_from_ip;
use flowlens_reassembly::{Config as ReassemblyConfig, Diagnostics, FlowKey, Reassembler};
use flowlens_store::{BlobStore, SessionStore, SqliteStore};
use flowlens_types::events::{
    CloseReasonDto, ClosedEvent, ConnectionEvent, DiagnosticsDto, EventDirection, EventMeta,
    NetEndpoint, PacketEvent, ProcessInfo, SessionFilter, SessionPage, SessionState,
    SessionSummary, TrafficEvent,
};
use flowlens_types::status::EngineKind;
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, SocketAddrV4};

use crate::http_parser::HttpStreamParser;

/// `NetEndpoint` as the v4 socket address the owner-PID table keys on.
/// The M3 light path is IPv4-only; IPv6 flows stay unattributed (`None`).
fn endpoint_v4(ep: &NetEndpoint) -> Option<SocketAddrV4> {
    match ep.ip {
        IpAddr::V4(v4) => Some(SocketAddrV4::new(v4, ep.port)),
        IpAddr::V6(_) => None,
    }
}

/// Pipeline tuning.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PipelineConfig {
    /// Reassembly knobs (window, idle timeout, live-stream cap).
    pub reassembly: ReassemblyConfig,
    /// Closed session summaries retained for `list_sessions`.
    pub session_history: usize,
    /// Durable storage directory (M4): when set, closed sessions are
    /// written through to `sessions.db` (SQLite/WAL) and the newest
    /// `session_history` rows are restored on startup ("重启后会话
    /// 完整回归"); large HTTP bodies offload to `blobs/` beside it.
    pub persistence: Option<std::path::PathBuf>,
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            reassembly: ReassemblyConfig::default(),
            session_history: 10_000,
            persistence: None,
        }
    }
}

/// One correlated session (live or closed).
#[derive(Debug, Clone)]
struct SessionRecord {
    summary: SessionSummary,
    /// Side that opened the conversation = the client in M2 (SYN sender, or
    /// first segment for mid-stream captures). W3 may correct this from the
    /// HTTP request direction.
    client_side: Side,
    /// Owning process resolved at open (M3 `flowlens-procattr`); `None`
    /// when the flow has no honest attribution.
    process: Option<ProcessInfo>,
    diagnostics: Diagnostics,
    /// Direction of the most recent packet; timeout/shutdown closes have no
    /// packet of their own, so they report the session's last direction.
    last_direction: EventDirection,
}

fn endpoint(value: flowlens_reassembly::Endpoint) -> NetEndpoint {
    NetEndpoint {
        ip: value.ip,
        port: value.port,
    }
}

fn close_reason(reason: CloseReason) -> CloseReasonDto {
    match reason {
        CloseReason::FinBoth => CloseReasonDto::Fin,
        CloseReason::Reset => CloseReasonDto::Reset,
        CloseReason::Timeout => CloseReasonDto::Timeout,
        CloseReason::Evicted => CloseReasonDto::Evicted,
        CloseReason::CaptureStopped => CloseReasonDto::CaptureStopped,
    }
}

fn diagnostics_dto(d: Diagnostics) -> DiagnosticsDto {
    DiagnosticsDto {
        retransmitted_segments: d.retransmitted_segments,
        retransmitted_bytes: d.retransmitted_bytes,
        conflicting_retransmit_bytes: d.conflicting_retransmit_bytes,
        out_of_order_segments: d.out_of_order_segments,
        gaps_declared: d.gaps_declared,
        gap_bytes: d.gap_bytes,
    }
}

/// In-memory session table exposed through `list_sessions`.
#[derive(Debug)]
pub struct SessionTable {
    sessions: BTreeMap<u64, SessionRecord>,
    by_key: HashMap<FlowKey, u64>,
    history: usize,
}

impl SessionTable {
    pub fn new(history: usize) -> Self {
        Self {
            sessions: BTreeMap::new(),
            by_key: HashMap::new(),
            history,
        }
    }

    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    /// Live (open) session count.
    pub fn live(&self) -> usize {
        self.by_key.len()
    }

    pub fn get(&self, session_id: u64) -> Option<&SessionSummary> {
        self.sessions.get(&session_id).map(|r| &r.summary)
    }

    pub fn session_for_key(&self, key: &FlowKey) -> Option<u64> {
        self.by_key.get(key).copied()
    }

    /// Direction of the session's last observed packet.
    fn last_direction(&self, id: u64) -> EventDirection {
        self.sessions
            .get(&id)
            .map(|r| r.last_direction)
            .unwrap_or(EventDirection::Outbound)
    }

    fn open(
        &mut self,
        id: u64,
        key: FlowKey,
        initiator: Side,
        now_micros: i64,
        direction: EventDirection,
    ) {
        let (client, server) = if initiator == Side::A {
            (key.a, key.b)
        } else {
            (key.b, key.a)
        };
        let summary = SessionSummary {
            session_id: id,
            state: SessionState::Open,
            client: endpoint(client),
            server: endpoint(server),
            started_at_micros: now_micros,
            last_seen_micros: now_micros,
            packets: 0,
            bytes_up: 0,
            bytes_down: 0,
            host: None,
            method: None,
            status: None,
            close_reason: None,
        };
        self.sessions.insert(
            id,
            SessionRecord {
                summary,
                client_side: initiator,
                process: None,
                diagnostics: Diagnostics::default(),
                last_direction: direction,
            },
        );
        self.by_key.insert(key, id);
    }

    /// Attach the owning process resolved at session open (M3).
    pub fn set_process(&mut self, session_id: u64, process: Option<ProcessInfo>) {
        if let Some(record) = self.sessions.get_mut(&session_id) {
            record.process = process;
        }
    }

    /// Owning process of a session, if it has one.
    pub fn process_of(&self, session_id: u64) -> Option<ProcessInfo> {
        self.sessions
            .get(&session_id)
            .and_then(|r| r.process.clone())
    }

    /// Rehydrate closed rows loaded from persistent storage at startup
    /// (M4 "重启后会话完整回归"). Rows still marked open belong to a dead
    /// process and are finalized as `capture_stopped`; wire-side facts
    /// (client side, diagnostics) are gone with the old process, so they
    /// restart empty — no further data can arrive for these sessions.
    /// Returns the highest restored id so callers can continue numbering
    /// past it (ids are never reused, M2 invariant).
    pub fn restore_closed(&mut self, rows: Vec<SessionSummary>) -> u64 {
        let mut max_id = 0u64;
        for mut summary in rows {
            max_id = max_id.max(summary.session_id);
            if summary.state == SessionState::Open {
                summary.state = SessionState::Closed;
                if summary.close_reason.is_none() {
                    summary.close_reason = Some(CloseReasonDto::CaptureStopped);
                }
            }
            self.sessions.insert(
                summary.session_id,
                SessionRecord {
                    summary,
                    client_side: Side::A,
                    process: None,
                    diagnostics: Diagnostics::default(),
                    last_direction: EventDirection::Outbound,
                },
            );
        }
        max_id
    }

    fn record_packet(&mut self, id: u64, now_micros: i64, direction: EventDirection) {
        if let Some(record) = self.sessions.get_mut(&id) {
            record.summary.packets += 1;
            record.summary.last_seen_micros = now_micros;
            record.last_direction = direction;
        }
    }

    fn record_data(&mut self, id: u64, from: Side, len: usize, now_micros: i64) {
        if let Some(record) = self.sessions.get_mut(&id) {
            if from == record.client_side {
                record.summary.bytes_up += len as u64;
            } else {
                record.summary.bytes_down += len as u64;
            }
            record.summary.last_seen_micros = now_micros;
        }
    }

    fn record_gap(&mut self, id: u64, len: u64) {
        if let Some(record) = self.sessions.get_mut(&id) {
            record.diagnostics.gaps_declared += 1;
            record.diagnostics.gap_bytes += len;
        }
    }

    /// Merge the reassembler's final diagnostics and mark the session closed.
    fn close(&mut self, id: u64, reason: CloseReason, diagnostics: Diagnostics, now_micros: i64) {
        self.by_key.retain(|_, value| *value != id);
        if let Some(record) = self.sessions.get_mut(&id) {
            // Reassembly diagnostics are authoritative on close (retransmits,
            // conflicts, out-of-order); gaps were already counted live.
            let merged = Diagnostics {
                retransmitted_segments: record.diagnostics.retransmitted_segments
                    + diagnostics.retransmitted_segments,
                retransmitted_bytes: record.diagnostics.retransmitted_bytes
                    + diagnostics.retransmitted_bytes,
                conflicting_retransmit_bytes: record.diagnostics.conflicting_retransmit_bytes
                    + diagnostics.conflicting_retransmit_bytes,
                out_of_order_segments: record.diagnostics.out_of_order_segments
                    + diagnostics.out_of_order_segments,
                gaps_declared: record.diagnostics.gaps_declared,
                gap_bytes: record.diagnostics.gap_bytes,
            };
            record.diagnostics = merged;
            record.summary.state = SessionState::Closed;
            record.summary.close_reason = Some(close_reason(reason));
            record.summary.last_seen_micros = now_micros;
        }
        self.prune_history();
    }

    /// Side that opened the conversation (client guess: SYN sender, or the
    /// first segment for mid-stream captures).
    pub fn client_side(&self, session_id: u64) -> Option<Side> {
        self.sessions.get(&session_id).map(|r| r.client_side)
    }

    /// HTTP annotations from the W3 parser (host/method/status on the session).
    pub fn annotate_http(
        &mut self,
        session_id: u64,
        host: Option<&str>,
        method: Option<&str>,
        status: Option<u16>,
    ) {
        if let Some(record) = self.sessions.get_mut(&session_id) {
            if let Some(host) = host {
                record.summary.host = Some(host.to_string());
            }
            if let Some(method) = method {
                record.summary.method = Some(method.to_string());
            }
            if let Some(status) = status {
                record.summary.status = Some(status);
            }
        }
    }

    /// Drop the oldest closed summaries beyond the history budget.
    fn prune_history(&mut self) {
        let mut closed = self
            .sessions
            .values()
            .filter(|r| r.summary.state == SessionState::Closed)
            .count();
        if closed <= self.history {
            return;
        }
        let mut victims = Vec::new();
        for (id, record) in self.sessions.iter() {
            if closed <= self.history {
                break;
            }
            if record.summary.state == SessionState::Closed {
                victims.push(*id);
                closed -= 1;
            }
        }
        for id in victims {
            self.sessions.remove(&id);
        }
    }

    /// One page of sessions matching `filter`, newest session first.
    pub fn list(&self, filter: &SessionFilter) -> SessionPage {
        let filter = filter.clone().clamped();
        let host = filter.host.as_ref().map(|h| h.to_lowercase());
        let method = filter.method.as_ref().map(|m| m.to_lowercase());
        let matching = self
            .sessions
            .values()
            .rev()
            .map(|r| &r.summary)
            .filter(|s| {
                if let Some(host) = &host {
                    match &s.host {
                        Some(actual) if actual.to_lowercase().contains(host) => {}
                        _ => return false,
                    }
                }
                if let Some(method) = &method {
                    match &s.method {
                        Some(actual) if actual.to_lowercase() == *method => {}
                        _ => return false,
                    }
                }
                if let Some(status) = filter.status {
                    match s.status {
                        Some(actual) if status.matches(actual) => {}
                        _ => return false,
                    }
                }
                true
            });
        let total = matching.clone().count();
        let sessions = matching
            .skip(filter.offset)
            .take(filter.limit)
            .cloned()
            .collect();
        SessionPage {
            sessions,
            total,
            offset: filter.offset,
            limit: filter.limit,
        }
    }
}

/// Context handed to the parse stage for one reassembled contiguous chunk.
#[derive(Debug, Clone, Copy)]
pub struct ParseContext<'a> {
    pub session_id: u64,
    pub from: Side,
    pub data: &'a [u8],
    pub timestamp_micros: i64,
    pub direction: EventDirection,
    pub engine: EngineKind,
}

/// Parse stage between reassembly and traffic events.
///
/// The default stage is [`crate::HttpStreamParser`] (W3): it emits
/// [`TrafficEvent::Http`] transactions and annotates the session table
/// through [`SessionTable::annotate_http`]. [`NoopParser`] remains for
/// tests that only exercise reassembly, and [`TrafficPipeline::with_parser`]
/// lets tests inject fakes.
pub trait StreamParser: Send + std::fmt::Debug {
    fn parse_data(&mut self, ctx: ParseContext<'_>, table: &mut SessionTable) -> Vec<TrafficEvent>;

    /// Notification that a session will receive no more data: parsers with
    /// per-session state must drop it here so long captures stay bounded.
    fn session_closed(&mut self, _session_id: u64) {}
}

/// Parse stage that ignores stream bytes (reassembly-only tests).
#[derive(Debug, Default)]
pub struct NoopParser;

impl StreamParser for NoopParser {
    fn parse_data(
        &mut self,
        _ctx: ParseContext<'_>,
        _table: &mut SessionTable,
    ) -> Vec<TrafficEvent> {
        Vec::new()
    }
}

/// Raw packets -> reassembly -> parse -> session correlation ->
/// [`TrafficEvent`]s.
#[derive(Debug)]
pub struct TrafficPipeline {
    engine: EngineKind,
    reassembler: Reassembler,
    table: SessionTable,
    parser: Box<dyn StreamParser>,
    /// Owner-PID attribution light path (M3 搂5.4).
    procattr: ProcResolver,
    /// Durable write-through for closed sessions (M4); `None` disables
    /// persistence (tests, M2 behavior).
    persistence: Option<SqliteStore>,
}

impl TrafficPipeline {
    pub fn new(engine: EngineKind, config: PipelineConfig) -> Self {
        Self::with_parts(engine, config, 1, None)
    }

    /// Build a pipeline whose first stream id is `next_id`; the controller
    /// seeds this from the previous capture so ids stay unique per service.
    pub fn with_next_id(engine: EngineKind, config: PipelineConfig, next_id: u64) -> Self {
        Self::with_parts(engine, config, next_id, None)
    }

    /// Build a pipeline with a dedicated parse stage (tests inject fakes;
    /// production uses the HTTP parser installed by the constructors above).
    pub fn with_parser(
        engine: EngineKind,
        config: PipelineConfig,
        parser: Box<dyn StreamParser>,
    ) -> Self {
        Self::with_parts(engine, config, 1, Some(parser))
    }

    fn with_parts(
        engine: EngineKind,
        config: PipelineConfig,
        next_id: u64,
        parser: Option<Box<dyn StreamParser>>,
    ) -> Self {
        let mut table = SessionTable::new(config.session_history);
        let mut persistence = None;
        let mut blobs = None;
        let mut next_id = next_id;
        if let Some(dir) = &config.persistence {
            // Durable half of M4: write-through target + startup restore.
            let store = SqliteStore::open(&dir.join("sessions.db")).expect("open session db");
            let rows = store
                .load_latest(config.session_history)
                .expect("load persisted sessions");
            // Restored ids continue the numbering: never reuse an id the
            // previous service life already persisted (M2 invariant).
            let restored_max = table.restore_closed(rows);
            next_id = next_id.max(restored_max.saturating_add(1));
            blobs = Some(BlobStore::new(dir.join("blobs")).expect("open blob store"));
            persistence = Some(store);
        }
        let parser = parser.unwrap_or_else(|| Box::new(HttpStreamParser::with_blobs(blobs)));
        Self {
            engine,
            table,
            reassembler: Reassembler::with_next_id(config.reassembly, next_id),
            parser,
            procattr: ProcResolver::new(),
            persistence,
        }
    }

    pub fn engine(&self) -> EngineKind {
        self.engine
    }

    /// Next stream id that will be allocated (monotonic, never reused).
    pub fn next_stream_id(&self) -> u64 {
        self.reassembler.next_stream_id()
    }

    pub fn sessions(&self) -> &SessionTable {
        &self.table
    }

    pub fn sessions_mut(&mut self) -> &mut SessionTable {
        &mut self.table
    }

    /// Feed one captured packet; returns every event it produced, in causal
    /// order: the `Connection` that a SYN opens comes before that packet's own
    /// `Packet` event, and a `Closed` event comes after the final data.
    pub fn ingest(&mut self, raw: &RawPacket) -> Vec<TrafficEvent> {
        let now = raw.timestamp_micros;
        let direction = direction_of(raw.direction);
        let Some(segment) = segment_from_ip(&raw.data, now) else {
            // Not TCP (or fragmented): no session, but the packet is still a
            // first-class event so the table never silently loses traffic.
            return vec![self.packet_event(None, direction, raw)];
        };

        let (key, _side) = FlowKey::orient(segment.src, segment.dst);
        // A connection opened mid-stream (no SYN) makes client/server a guess;
        // the event says so instead of pretending the handshake was seen.
        let opening_had_syn = segment.flags.has(TcpFlags::SYN);
        let mut events = Vec::new();
        let mut packet_session: Option<u64> = None;
        let mut packet_counted = false;
        for event in self.reassembler.push(segment) {
            match event {
                StreamEvent::Open {
                    id,
                    key: opened_key,
                    initiator,
                    ..
                } => {
                    self.table.open(id, opened_key, initiator, now, direction);
                    if opened_key == key {
                        packet_session = Some(id);
                        self.table.record_packet(id, now, direction);
                        packet_counted = true;
                    }
                    // M3: attribute the flow to the process that owns the
                    // client endpoint (owner-PID table light path).
                    let process = {
                        let probe = self.table.get(id).expect("session was just inserted");
                        match (endpoint_v4(&probe.client), endpoint_v4(&probe.server)) {
                            (Some(client), Some(server)) => self.procattr.resolve(client, server),
                            _ => None,
                        }
                    };
                    self.table.set_process(id, process.clone());
                    let record = self.table.get(id).expect("session was just inserted");
                    let mut meta = EventMeta::new(Some(id), now, direction);
                    meta.process = process;
                    events.push(TrafficEvent::Connection(ConnectionEvent {
                        meta,
                        client: record.client,
                        server: record.server,
                        mid_stream: !opening_had_syn,
                        engine: self.engine,
                    }));
                }
                StreamEvent::Data { id, from, data, .. } => {
                    self.table.record_data(id, from, data.len(), now);
                    let ctx = ParseContext {
                        session_id: id,
                        from,
                        data: &data,
                        timestamp_micros: now,
                        direction,
                        engine: self.engine,
                    };
                    let parsed = self.parser.parse_data(ctx, &mut self.table);
                    events.extend(parsed);
                }
                StreamEvent::Gap { id, len, .. } => {
                    self.table.record_gap(id, len);
                }
                StreamEvent::Close {
                    id,
                    key: closed_key,
                    reason,
                    diagnostics,
                    ..
                } => {
                    let event_direction = if closed_key == key {
                        if !packet_counted {
                            self.table.record_packet(id, now, direction);
                            packet_counted = true;
                        }
                        packet_session = Some(id);
                        direction
                    } else {
                        // Another stream was evicted by this packet; its last
                        // direction is its own, not this packet's.
                        self.table.last_direction(id)
                    };
                    let summary = self.table.get(id).cloned();
                    let process = self.table.process_of(id);
                    self.table.close(id, reason, diagnostics, now);
                    self.parser.session_closed(id);
                    // M4 write-through: persist the finalized row.
                    if let Some(store) = self.persistence.as_mut() {
                        if let Some(saved) = self.table.get(id) {
                            store.upsert(saved.clone());
                        }
                    }
                    if let Some(summary) = summary {
                        let mut meta = EventMeta::new(Some(id), now, event_direction);
                        meta.process = process;
                        events.push(TrafficEvent::Closed(ClosedEvent {
                            meta,
                            reason: close_reason(reason),
                            packets: summary.packets,
                            bytes_up: summary.bytes_up,
                            bytes_down: summary.bytes_down,
                            duration_micros: now.saturating_sub(summary.started_at_micros),
                            diagnostics: diagnostics_dto(diagnostics),
                            engine: self.engine,
                        }));
                    }
                }
            }
        }

        // A packet that only carried data (no SYN) still belongs to the flow
        // if the flow is already known.
        if !packet_counted {
            if let Some(id) = self.table.session_for_key(&key) {
                self.table.record_packet(id, now, direction);
                packet_session = Some(id);
            }
        }
        let session_id = packet_session.or_else(|| self.table.session_for_key(&key));
        events.push(self.packet_event(session_id, direction, raw));
        events
    }

    fn packet_event(
        &self,
        session_id: Option<u64>,
        direction: EventDirection,
        raw: &RawPacket,
    ) -> TrafficEvent {
        TrafficEvent::Packet(PacketEvent::new(
            EventMeta::new(session_id, raw.timestamp_micros, direction),
            &raw.data,
            self.engine,
        ))
    }

    /// Reap idle sessions; returns one `Closed` event per reaped session.
    pub fn sweep(&mut self, now_micros: i64) -> Vec<TrafficEvent> {
        let mut events = Vec::new();
        for event in self.reassembler.sweep(now_micros) {
            if let StreamEvent::Close {
                id,
                reason,
                diagnostics,
                ..
            } = event
            {
                let direction = self.table.last_direction(id);
                let summary = self.table.get(id).cloned();
                let process = self.table.process_of(id);
                self.table.close(id, reason, diagnostics, now_micros);
                self.parser.session_closed(id);
                // M4 write-through: persist the finalized row.
                if let Some(store) = self.persistence.as_mut() {
                    if let Some(saved) = self.table.get(id) {
                        store.upsert(saved.clone());
                    }
                }
                if let Some(summary) = summary {
                    let mut meta = EventMeta::new(Some(id), now_micros, direction);
                    meta.process = process;
                    events.push(TrafficEvent::Closed(ClosedEvent {
                        meta,
                        reason: close_reason(reason),
                        packets: summary.packets,
                        bytes_up: summary.bytes_up,
                        bytes_down: summary.bytes_down,
                        duration_micros: now_micros.saturating_sub(summary.started_at_micros),
                        diagnostics: diagnostics_dto(diagnostics),
                        engine: self.engine,
                    }));
                }
            }
        }
        events
    }

    /// Close every live session (capture stopped).
    pub fn shutdown(&mut self, now_micros: i64) -> Vec<TrafficEvent> {
        self.close_all(now_micros)
    }

    fn close_all(&mut self, now_micros: i64) -> Vec<TrafficEvent> {
        let mut events = Vec::new();
        for event in self.reassembler.close_all(now_micros) {
            if let StreamEvent::Close {
                id,
                reason,
                diagnostics,
                ..
            } = event
            {
                let direction = self.table.last_direction(id);
                let summary = self.table.get(id).cloned();
                let process = self.table.process_of(id);
                self.table.close(id, reason, diagnostics, now_micros);
                self.parser.session_closed(id);
                // M4 write-through: persist the finalized row.
                if let Some(store) = self.persistence.as_mut() {
                    if let Some(saved) = self.table.get(id) {
                        store.upsert(saved.clone());
                    }
                }
                if let Some(summary) = summary {
                    let mut meta = EventMeta::new(Some(id), now_micros, direction);
                    meta.process = process;
                    events.push(TrafficEvent::Closed(ClosedEvent {
                        meta,
                        reason: close_reason(reason),
                        packets: summary.packets,
                        bytes_up: summary.bytes_up,
                        bytes_down: summary.bytes_down,
                        duration_micros: now_micros.saturating_sub(summary.started_at_micros),
                        diagnostics: diagnostics_dto(diagnostics),
                        engine: self.engine,
                    }));
                }
            }
        }
        events
    }
}

fn direction_of(direction: Direction) -> EventDirection {
    match direction {
        Direction::Inbound => EventDirection::Inbound,
        _ => EventDirection::Outbound,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flowlens_reassembly::ip::ipv4_tcp_packet;
    use flowlens_types::events::{
        CloseReasonDto, DiagnosticsDto, HttpEvent, SessionState, StatusFilter, TlsEvent,
        BODY_PREVIEW_BYTES, DEFAULT_SESSION_PAGE, MAX_SESSION_PAGE,
    };
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const SERVER_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
    const CLIENT_PORT: u16 = 40_000;
    const SERVER_PORT: u16 = 80;
    const CLIENT_ISN: u32 = 1_000;
    const SERVER_ISN: u32 = 5_000;

    fn raw(dir: Direction, ts: i64, data: Vec<u8>) -> RawPacket {
        RawPacket {
            timestamp_micros: ts,
            direction: dir,
            data,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn pkt(
        dir: Direction,
        ts: i64,
        src: Ipv4Addr,
        dst: Ipv4Addr,
        sport: u16,
        dport: u16,
        seq: u32,
        flags: u8,
        payload: &[u8],
    ) -> RawPacket {
        raw(
            dir,
            ts,
            ipv4_tcp_packet(src, dst, sport, dport, seq, 0, flags, payload),
        )
    }

    fn syn(ts: i64) -> RawPacket {
        pkt(
            Direction::Outbound,
            ts,
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            CLIENT_ISN,
            TcpFlags::SYN,
            &[],
        )
    }

    fn synack(ts: i64) -> RawPacket {
        pkt(
            Direction::Inbound,
            ts,
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            SERVER_ISN,
            TcpFlags::SYN | TcpFlags::ACK,
            &[],
        )
    }

    fn client_data(ts: i64, seq: u32, payload: &[u8]) -> RawPacket {
        pkt(
            Direction::Outbound,
            ts,
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            seq,
            TcpFlags::PSH | TcpFlags::ACK,
            payload,
        )
    }

    fn server_data(ts: i64, seq: u32, payload: &[u8]) -> RawPacket {
        pkt(
            Direction::Inbound,
            ts,
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            seq,
            TcpFlags::PSH | TcpFlags::ACK,
            payload,
        )
    }

    fn client_fin(ts: i64, seq: u32) -> RawPacket {
        pkt(
            Direction::Outbound,
            ts,
            CLIENT_IP,
            SERVER_IP,
            CLIENT_PORT,
            SERVER_PORT,
            seq,
            TcpFlags::FIN | TcpFlags::ACK,
            &[],
        )
    }

    fn server_fin(ts: i64, seq: u32) -> RawPacket {
        pkt(
            Direction::Inbound,
            ts,
            SERVER_IP,
            CLIENT_IP,
            SERVER_PORT,
            CLIENT_PORT,
            seq,
            TcpFlags::FIN | TcpFlags::ACK,
            &[],
        )
    }

    fn rst(ts: i64, from_client: bool) -> RawPacket {
        if from_client {
            pkt(
                Direction::Outbound,
                ts,
                CLIENT_IP,
                SERVER_IP,
                CLIENT_PORT,
                SERVER_PORT,
                CLIENT_ISN,
                TcpFlags::RST,
                &[],
            )
        } else {
            pkt(
                Direction::Inbound,
                ts,
                SERVER_IP,
                CLIENT_IP,
                SERVER_PORT,
                CLIENT_PORT,
                SERVER_ISN,
                TcpFlags::RST,
                &[],
            )
        }
    }

    fn pipeline() -> TrafficPipeline {
        TrafficPipeline::new(EngineKind::Mock, PipelineConfig::default())
    }

    fn types(events: &[TrafficEvent]) -> Vec<&'static str> {
        events.iter().map(|e| e.kind().as_str()).collect()
    }

    #[test]
    fn syn_opens_session_before_its_packet_event() {
        let mut p = pipeline();
        let events = p.ingest(&syn(1_000));
        assert_eq!(types(&events), vec!["connection", "packet"]);
        let TrafficEvent::Connection(conn) = &events[0] else {
            panic!("expected connection");
        };
        assert_eq!(conn.meta.session_id, Some(1));
        assert_eq!(conn.meta.schema_version, 1);
        assert_eq!(conn.meta.timestamp_micros, 1_000);
        assert_eq!(conn.meta.direction, EventDirection::Outbound);
        assert_eq!(conn.meta.process, None);
        assert!(!conn.mid_stream, "SYN was observed");
        assert_eq!(
            conn.client,
            NetEndpoint {
                ip: IpAddr::V4(CLIENT_IP),
                port: CLIENT_PORT
            }
        );
        assert_eq!(
            conn.server,
            NetEndpoint {
                ip: IpAddr::V4(SERVER_IP),
                port: SERVER_PORT
            }
        );
        assert_eq!(conn.engine, EngineKind::Mock);
        assert_eq!(events[1].session_id(), Some(1));
        let TrafficEvent::Packet(packet) = &events[1] else {
            panic!("expected packet");
        };
        assert_eq!(packet.meta.direction, EventDirection::Outbound);
        assert_eq!(packet.len, 40, "20B IP + 20B TCP header");
        let summary = p.sessions().get(1).expect("session recorded");
        assert_eq!(summary.state, SessionState::Open);
        assert_eq!(summary.packets, 1);
        assert_eq!(summary.started_at_micros, 1_000);
    }

    #[test]
    fn full_flow_tracks_bytes_and_closes_after_data() {
        let mut p = pipeline();
        let events = [
            p.ingest(&syn(1_000)),
            p.ingest(&client_data(1_010, CLIENT_ISN + 1, b"hi")),
            p.ingest(&synack(1_020)),
            p.ingest(&client_fin(1_030, CLIENT_ISN + 3)),
            p.ingest(&server_fin(1_040, SERVER_ISN + 1)),
        ]
        .concat();
        assert_eq!(
            types(&events),
            vec![
                "connection",
                "packet",
                "packet",
                "packet",
                "packet",
                "closed",
                "packet"
            ]
        );
        assert!(events.iter().all(|e| e.session_id() == Some(1)));

        let TrafficEvent::Closed(closed) = &events[5] else {
            panic!("expected closed");
        };
        assert_eq!(closed.reason, CloseReasonDto::Fin);
        assert_eq!(closed.packets, 5);
        assert_eq!(closed.bytes_up, 2);
        assert_eq!(closed.bytes_down, 0);
        assert_eq!(closed.duration_micros, 40);
        assert_eq!(closed.meta.direction, EventDirection::Inbound);
        assert_eq!(closed.diagnostics, DiagnosticsDto::default());
        assert_eq!(closed.engine, EngineKind::Mock);
        // The Closed event precedes only the FIN packet that caused it; it
        // follows every data packet of the conversation.
        let last_data_packet = &events[2];
        assert_eq!(last_data_packet.kind().as_str(), "packet");
        assert!(events[5].timestamp_micros() >= events[2].timestamp_micros());

        let summary = p.sessions().get(1).unwrap();
        assert_eq!(summary.state, SessionState::Closed);
        assert_eq!(summary.close_reason, Some(CloseReasonDto::Fin));
        assert_eq!(summary.packets, 5);
        assert_eq!(summary.bytes_up, 2);
        assert_eq!(summary.last_seen_micros, 1_040);
        assert_eq!(p.sessions().live(), 0);
        // The packet that closed the stream still carries its session id.
        assert_eq!(events[6].session_id(), Some(1));
    }

    #[test]
    fn mid_stream_capture_marks_connection_as_inferred() {
        let mut p = pipeline();
        let events = p.ingest(&client_data(2_000, 77, b"GET / HTTP/1.1\r\n\r\n"));
        assert_eq!(types(&events), vec!["connection", "packet"]);
        let TrafficEvent::Connection(conn) = &events[0] else {
            panic!("expected connection");
        };
        assert!(conn.mid_stream);
        assert_eq!(conn.client.port, CLIENT_PORT);
        assert_eq!(conn.server.port, SERVER_PORT);
        assert_eq!(p.sessions().get(1).unwrap().bytes_up, 18);
    }

    #[test]
    fn non_tcp_packets_become_packet_events_without_a_session() {
        let mut p = pipeline();
        let events = p.ingest(&raw(Direction::Inbound, 500, vec![0xde, 0xad, 0xbe, 0xef]));
        assert_eq!(types(&events), vec!["packet"]);
        let TrafficEvent::Packet(packet) = &events[0] else {
            panic!("expected packet");
        };
        assert_eq!(packet.meta.session_id, None);
        assert_eq!(packet.meta.direction, EventDirection::Inbound);
        assert_eq!(packet.len, 4);
        assert_eq!(packet.preview_hex, "deadbeef");
        assert!(p.sessions().is_empty());
    }

    #[test]
    fn idle_sessions_are_swept_with_timeout_and_last_direction() {
        let mut p = TrafficPipeline::new(
            EngineKind::Mock,
            PipelineConfig {
                reassembly: ReassemblyConfig {
                    idle_timeout: Duration::from_millis(10),
                    ..ReassemblyConfig::default()
                },
                session_history: 16,
                persistence: None,
            },
        );
        let _ = p.ingest(&syn(1_000_000));
        let _ = p.ingest(&synack(1_000_100));
        // Just before the deadline: nothing is reaped.
        assert!(p.sweep(1_010_099).is_empty());
        assert_eq!(p.sessions().live(), 1);
        let events = p.sweep(1_010_100);
        assert_eq!(types(&events), vec!["closed"]);
        let TrafficEvent::Closed(closed) = &events[0] else {
            panic!("expected closed");
        };
        assert_eq!(closed.reason, CloseReasonDto::Timeout);
        assert_eq!(closed.meta.session_id, Some(1));
        // Timeout closes report the session's own last packet direction.
        assert_eq!(closed.meta.direction, EventDirection::Inbound);
        assert_eq!(closed.duration_micros, 10_100);
        let summary = p.sessions().get(1).unwrap();
        assert_eq!(summary.state, SessionState::Closed);
        assert_eq!(summary.close_reason, Some(CloseReasonDto::Timeout));
        assert_eq!(p.sessions().live(), 0);
        // A later sweep finds nothing left.
        assert!(p.sweep(2_000_000).is_empty());
    }

    #[test]
    fn closed_session_ids_are_never_reused_and_late_packets_open_a_new_epoch() {
        let mut p = pipeline();
        let first = p.ingest(&syn(1_000));
        assert_eq!(first[0].session_id(), Some(1));
        assert_eq!(first[1].session_id(), Some(1));
        let close = p.ingest(&rst(1_010, true));
        assert_eq!(types(&close), vec!["closed", "packet"]);
        assert_eq!(close[0].session_id(), Some(1));
        let TrafficEvent::Closed(closed) = &close[0] else {
            panic!("expected closed");
        };
        assert_eq!(closed.reason, CloseReasonDto::Reset);
        assert_eq!(closed.packets, 2);
        assert_eq!(p.next_stream_id(), 2);

        // A late packet for the same four-tuple opens a new session id; the
        // closed session keeps its summary and is never resurrected.
        let late = p.ingest(&client_data(1_020, CLIENT_ISN + 1, b"late"));
        assert_eq!(types(&late), vec!["connection", "packet"]);
        let TrafficEvent::Connection(conn) = &late[0] else {
            panic!("expected connection");
        };
        assert_eq!(conn.meta.session_id, Some(2));
        assert!(conn.mid_stream, "late data has no SYN");
        assert_eq!(late[1].session_id(), Some(2));
        assert_eq!(p.sessions().get(1).unwrap().state, SessionState::Closed);
        assert_eq!(p.sessions().get(1).unwrap().packets, 2);
        assert_eq!(p.sessions().get(2).unwrap().bytes_up, 4);
        assert_eq!(
            p.sessions().session_for_key(
                &FlowKey::orient(
                    flowlens_reassembly::Endpoint::new(IpAddr::V4(CLIENT_IP), CLIENT_PORT),
                    flowlens_reassembly::Endpoint::new(IpAddr::V4(SERVER_IP), SERVER_PORT),
                )
                .0
            ),
            Some(2)
        );
        assert_eq!(p.next_stream_id(), 3);
        // The old id still names its own closed row when listed.
        let page = p.sessions().list(&SessionFilter {
            limit: 10,
            ..SessionFilter::default()
        });
        assert_eq!(
            page.sessions
                .iter()
                .map(|s| s.session_id)
                .collect::<Vec<_>>(),
            vec![2, 1],
            "newest session first"
        );
    }

    #[test]
    fn seeded_pipeline_continues_ids_across_restarts() {
        let p = TrafficPipeline::with_next_id(EngineKind::Mock, PipelineConfig::default(), 41);
        assert_eq!(p.next_stream_id(), 41);
        let mut p = p;
        let events = p.ingest(&syn(1));
        assert_eq!(events[0].session_id(), Some(41));
        assert_eq!(events[1].session_id(), Some(41));
        assert_eq!(p.next_stream_id(), 42);
    }

    #[test]
    fn shutdown_closes_open_sessions_with_capture_stopped() {
        let mut p = pipeline();
        let _ = p.ingest(&syn(1_000));
        let events = p.shutdown(2_000);
        assert_eq!(types(&events), vec!["closed"]);
        let TrafficEvent::Closed(closed) = &events[0] else {
            panic!("expected closed");
        };
        assert_eq!(closed.reason, CloseReasonDto::CaptureStopped);
        assert_eq!(closed.packets, 1);
        assert_eq!(closed.meta.direction, EventDirection::Outbound);
        assert_eq!(closed.duration_micros, 1_000);
        assert!(p.shutdown(3_000).is_empty());
    }

    /// Open and immediately RST a session on `port`, returning its id.
    fn open_and_close(p: &mut TrafficPipeline, port: u16, ts: i64) -> u64 {
        let open = p.ingest(&pkt(
            Direction::Outbound,
            ts,
            CLIENT_IP,
            SERVER_IP,
            port,
            SERVER_PORT,
            10,
            TcpFlags::SYN,
            &[],
        ));
        let id = open[0].session_id().unwrap();
        let close = p.ingest(&pkt(
            Direction::Outbound,
            ts + 1,
            CLIENT_IP,
            SERVER_IP,
            port,
            SERVER_PORT,
            10,
            TcpFlags::RST,
            &[],
        ));
        assert_eq!(close[0].kind().as_str(), "closed");
        id
    }

    #[test]
    fn list_sessions_filters_by_host_method_and_status() {
        let mut p = pipeline();
        for (idx, port) in [40_001u16, 40_002, 40_003, 40_004].into_iter().enumerate() {
            let id = open_and_close(&mut p, port, 1_000 + idx as i64 * 10);
            assert_eq!(id, idx as u64 + 1);
        }
        {
            let table = p.sessions_mut();
            table.annotate_http(1, Some("Example.COM"), Some("GET"), Some(200));
            table.annotate_http(2, Some("api.example.com"), Some("POST"), Some(404));
            table.annotate_http(3, Some("static.other.net"), Some("GET"), Some(204));
            table.annotate_http(4, Some("api.example.com"), Some("GET"), Some(301));
        }

        let all = p.sessions().list(&SessionFilter {
            limit: 10,
            ..SessionFilter::default()
        });
        assert_eq!(all.total, 4);
        assert_eq!(all.limit, 10);
        assert_eq!(
            all.sessions
                .iter()
                .map(|s| s.session_id)
                .collect::<Vec<_>>(),
            vec![4, 3, 2, 1]
        );

        let host = p.sessions().list(&SessionFilter {
            host: Some("EXAMPLE".into()),
            limit: 10,
            ..SessionFilter::default()
        });
        assert_eq!(
            host.sessions
                .iter()
                .map(|s| s.session_id)
                .collect::<Vec<_>>(),
            vec![4, 2, 1],
            "case-insensitive substring"
        );
        assert_eq!(host.total, 3);

        let method = p.sessions().list(&SessionFilter {
            method: Some("post".into()),
            limit: 10,
            ..SessionFilter::default()
        });
        assert_eq!(
            method
                .sessions
                .iter()
                .map(|s| s.session_id)
                .collect::<Vec<_>>(),
            vec![2]
        );

        let exact = p.sessions().list(&SessionFilter {
            status: Some(StatusFilter::parse("404").unwrap()),
            limit: 10,
            ..SessionFilter::default()
        });
        assert_eq!(exact.sessions.len(), 1);
        assert_eq!(exact.sessions[0].session_id, 2);

        let class = p.sessions().list(&SessionFilter {
            status: Some(StatusFilter::parse("2xx").unwrap()),
            limit: 10,
            ..SessionFilter::default()
        });
        assert_eq!(
            class
                .sessions
                .iter()
                .map(|s| s.session_id)
                .collect::<Vec<_>>(),
            vec![3, 1]
        );

        let combined = p.sessions().list(&SessionFilter {
            host: Some("example".into()),
            method: Some("GET".into()),
            status: Some(StatusFilter::parse("3xx").unwrap()),
            limit: 10,
            ..SessionFilter::default()
        });
        assert_eq!(
            combined
                .sessions
                .iter()
                .map(|s| s.session_id)
                .collect::<Vec<_>>(),
            vec![4]
        );
        assert_eq!(combined.total, 1);

        // Sessions without annotations never match a narrowing filter.
        let p2 = {
            let mut p2 = pipeline();
            open_and_close(&mut p2, 40_009, 1);
            p2
        };
        for filter in [
            SessionFilter {
                host: Some("example".into()),
                ..SessionFilter::default()
            },
            SessionFilter {
                method: Some("GET".into()),
                ..SessionFilter::default()
            },
            SessionFilter {
                status: Some(StatusFilter::Class(2)),
                ..SessionFilter::default()
            },
        ] {
            let page = p2.sessions().list(&filter);
            assert_eq!(page.total, 0);
            assert!(page.sessions.is_empty());
        }
    }

    #[test]
    fn list_sessions_paginates_and_clamps_limit() {
        let mut p = pipeline();
        for i in 0..5 {
            open_and_close(&mut p, 41_000 + i, 100 + i as i64);
        }
        let page = p.sessions().list(&SessionFilter {
            offset: 1,
            limit: 2,
            ..SessionFilter::default()
        });
        assert_eq!(
            page.sessions
                .iter()
                .map(|s| s.session_id)
                .collect::<Vec<_>>(),
            vec![4, 3]
        );
        assert_eq!(page.total, 5);
        assert_eq!(page.offset, 1);
        assert_eq!(page.limit, 2);

        let past_end = p.sessions().list(&SessionFilter {
            offset: 10,
            limit: 2,
            ..SessionFilter::default()
        });
        assert!(past_end.sessions.is_empty());
        assert_eq!(past_end.total, 5);

        let clamped = p.sessions().list(&SessionFilter {
            limit: 0,
            ..SessionFilter::default()
        });
        assert_eq!(clamped.limit, 1);
        assert_eq!(clamped.sessions.len(), 1);
        let clamped = p.sessions().list(&SessionFilter {
            limit: usize::MAX,
            ..SessionFilter::default()
        });
        assert_eq!(clamped.limit, MAX_SESSION_PAGE);
        assert_eq!(clamped.sessions.len(), 5);
    }

    #[test]
    fn session_history_is_bounded_and_keeps_live_sessions() {
        let mut p = TrafficPipeline::new(
            EngineKind::Mock,
            PipelineConfig {
                session_history: 2,
                ..PipelineConfig::default()
            },
        );
        for i in 0..4 {
            open_and_close(&mut p, 42_000 + i, 10 + i as i64);
        }
        assert_eq!(p.sessions().len(), 2, "oldest closed summaries pruned");
        assert!(p.sessions().get(1).is_none());
        assert!(p.sessions().get(2).is_none());
        assert!(p.sessions().get(3).is_some());
        assert!(p.sessions().get(4).is_some());

        // Live sessions are not counted against the closed-history budget.
        let live = p.ingest(&pkt(
            Direction::Outbound,
            999,
            CLIENT_IP,
            SERVER_IP,
            42_100,
            SERVER_PORT,
            1,
            TcpFlags::SYN,
            &[],
        ));
        assert_eq!(live[0].session_id(), Some(5));
        let _ = open_and_close(&mut p, 42_101, 1_000);
        assert_eq!(p.sessions().len(), 3, "two closed + one live");
        assert!(p.sessions().get(3).is_none(), "pruned 3, kept 4 and 6");
        assert!(p.sessions().get(4).is_some());
        assert!(p.sessions().get(5).is_some());
        assert!(p.sessions().get(6).is_some());
    }

    #[test]
    fn annotate_http_is_partial_and_ignores_unknown_sessions() {
        let mut p = pipeline();
        let _ = p.ingest(&syn(1));
        {
            let table = p.sessions_mut();
            table.annotate_http(1, Some("example.com"), Some("GET"), Some(200));
            table.annotate_http(1, None, None, None);
            table.annotate_http(99, Some("ghost"), Some("GET"), Some(500));
        }
        let s = p.sessions().get(1).unwrap();
        assert_eq!(s.host.as_deref(), Some("example.com"));
        assert_eq!(s.method.as_deref(), Some("GET"));
        assert_eq!(s.status, Some(200));
        assert!(p.sessions().get(99).is_none());
    }

    #[derive(Debug, Clone)]
    struct RecordingParser {
        seen: Arc<Mutex<Vec<RecordedParse>>>,
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct RecordedParse {
        session_id: u64,
        from: Side,
        data: Vec<u8>,
        timestamp_micros: i64,
    }

    impl StreamParser for RecordingParser {
        fn parse_data(
            &mut self,
            ctx: ParseContext<'_>,
            table: &mut SessionTable,
        ) -> Vec<TrafficEvent> {
            self.seen.lock().unwrap().push(RecordedParse {
                session_id: ctx.session_id,
                from: ctx.from,
                data: ctx.data.to_vec(),
                timestamp_micros: ctx.timestamp_micros,
            });
            table.annotate_http(
                ctx.session_id,
                Some("recorded.test"),
                Some("GET"),
                Some(200),
            );
            vec![TrafficEvent::Http(HttpEvent {
                meta: EventMeta::new(Some(ctx.session_id), ctx.timestamp_micros, ctx.direction),
                host: Some("recorded.test".into()),
                method: "GET".into(),
                path: "/".into(),
                status: Some(200),
                content_type: None,
                request_bytes: ctx.data.len() as u64,
                response_bytes: 0,
                duration_micros: None,
                detail: None,
                engine: ctx.engine,
            })]
        }
    }

    #[test]
    fn parse_hook_sits_between_reassembly_and_event_emission() {
        let seen = Arc::new(Mutex::new(Vec::new()));
        let parser = RecordingParser { seen: seen.clone() };
        let mut p = TrafficPipeline::with_parser(
            EngineKind::Mock,
            PipelineConfig::default(),
            Box::new(parser),
        );
        let events = [
            p.ingest(&syn(100)),
            p.ingest(&client_data(110, CLIENT_ISN + 1, b"GET / HTTP/1.1\r\n\r\n")),
        ]
        .concat();
        assert_eq!(
            types(&events),
            vec!["connection", "packet", "http", "packet"]
        );
        let TrafficEvent::Http(http) = &events[2] else {
            panic!("expected http");
        };
        assert_eq!(http.meta.session_id, Some(1));
        assert_eq!(http.meta.timestamp_micros, 110);
        assert_eq!(http.host.as_deref(), Some("recorded.test"));
        assert_eq!(http.request_bytes, 18);
        let calls = seen.lock().unwrap();
        assert_eq!(calls.len(), 1);
        assert_eq!(
            calls[0],
            RecordedParse {
                session_id: 1,
                from: Side::A,
                data: b"GET / HTTP/1.1\r\n\r\n".to_vec(),
                timestamp_micros: 110,
            }
        );
        let s = p.sessions().get(1).unwrap();
        assert_eq!(s.host.as_deref(), Some("recorded.test"));
        assert_eq!(s.status, Some(200));
    }

    #[test]
    fn empty_pipeline_lists_nothing_with_default_page() {
        let p = TrafficPipeline::new(EngineKind::Mock, PipelineConfig::default());
        let page = p.sessions().list(&SessionFilter::default());
        assert_eq!(page.total, 0);
        assert_eq!(page.limit, DEFAULT_SESSION_PAGE);
        assert!(page.sessions.is_empty());
    }

    // ===================== W3 HTTP parse stage =====================

    const GET_REQ: &[u8] = b"GET /api/v1 HTTP/1.1\r\nHost: api.test\r\n\r\n";

    fn http_events(events: &[TrafficEvent]) -> Vec<&HttpEvent> {
        events
            .iter()
            .filter_map(|e| match e {
                TrafficEvent::Http(h) => Some(h),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn http_request_annotates_session_without_emitting_event() {
        let mut p = pipeline();
        let _ = p.ingest(&syn(1_000));
        let _ = p.ingest(&synack(1_010));
        let events = p.ingest(&client_data(1_100, CLIENT_ISN + 1, GET_REQ));
        assert_eq!(
            types(&events),
            vec!["packet"],
            "a transaction row needs the response; the request only annotates"
        );
        let s = p.sessions().get(1).unwrap();
        assert_eq!(s.host.as_deref(), Some("api.test"));
        assert_eq!(s.method.as_deref(), Some("GET"));
        assert_eq!(s.status, None, "status arrives with the response");
    }

    #[test]
    fn http_transaction_event_pairs_request_and_response() {
        let mut p = pipeline();
        let _ = p.ingest(&syn(1_000));
        let _ = p.ingest(&synack(1_010));
        let _ = p.ingest(&client_data(1_100, CLIENT_ISN + 1, GET_REQ));
        let response =
            b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\nok";
        let events = p.ingest(&server_data(1_350, SERVER_ISN + 1, response));
        assert_eq!(types(&events), vec!["http", "packet"]);
        let http = http_events(&events)[0];
        assert_eq!(http.meta.session_id, Some(1));
        assert_eq!(http.meta.timestamp_micros, 1_350);
        assert_eq!(http.host.as_deref(), Some("api.test"));
        assert_eq!(http.method, "GET");
        assert_eq!(http.path, "/api/v1");
        assert_eq!(http.status, Some(200));
        assert_eq!(http.content_type.as_deref(), Some("application/json"));
        assert_eq!(http.request_bytes, GET_REQ.len() as u64);
        assert_eq!(http.response_bytes, response.len() as u64);
        assert_eq!(http.duration_micros, Some(250), "1350 - 1100");
        let s = p.sessions().get(1).unwrap();
        assert_eq!(s.host.as_deref(), Some("api.test"));
        assert_eq!(s.method.as_deref(), Some("GET"));
        assert_eq!(s.status, Some(200));
    }

    #[test]
    fn interim_100_continue_does_not_complete_transaction() {
        let mut p = pipeline();
        let _ = p.ingest(&syn(1_000));
        let _ = p.ingest(&synack(1_010));
        let req = b"POST /upload HTTP/1.1\r\nHost: h.test\r\nContent-Length: 4\r\n\r\nbody";
        let _ = p.ingest(&client_data(1_100, CLIENT_ISN + 1, req));
        let response =
            b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 201 Created\r\nContent-Length: 0\r\n\r\n";
        let events = p.ingest(&server_data(1_300, SERVER_ISN + 1, response));
        let http = http_events(&events);
        assert_eq!(http.len(), 1, "interim 100 must not emit a transaction");
        assert_eq!(http[0].status, Some(201));
        assert_eq!(http[0].method, "POST");
        assert_eq!(p.sessions().get(1).unwrap().status, Some(201));
    }

    #[test]
    fn head_response_completes_at_headers_without_body() {
        let mut p = pipeline();
        let _ = p.ingest(&syn(1_000));
        let _ = p.ingest(&synack(1_010));
        let req = b"HEAD /index.html HTTP/1.1\r\nHost: h.test\r\n\r\n";
        let _ = p.ingest(&client_data(1_100, CLIENT_ISN + 1, req));
        // Advertises 1250 bytes but a HEAD response carries none: without the
        // HEAD rule this would wait forever and emit no event.
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 1250\r\nConnection: keep-alive\r\n\r\n";
        let events = p.ingest(&server_data(1_400, SERVER_ISN + 1, response));
        let http = http_events(&events);
        assert_eq!(http.len(), 1, "HEAD transaction must complete at headers");
        assert_eq!(http[0].status, Some(200));
        assert_eq!(http[0].response_bytes, response.len() as u64);
        assert_eq!(http[0].method, "HEAD");
    }

    #[test]
    fn pipelined_requests_pair_with_responses_in_order() {
        let mut p = pipeline();
        let _ = p.ingest(&syn(1_000));
        let _ = p.ingest(&synack(1_010));
        let req_a: &[u8] = b"GET /a HTTP/1.1\r\nHost: p.test\r\n\r\n";
        let req_b: &[u8] = b"GET /b HTTP/1.1\r\nHost: p.test\r\n\r\n";
        let mut reqs = req_a.to_vec();
        reqs.extend_from_slice(req_b);
        let _ = p.ingest(&client_data(1_100, CLIENT_ISN + 1, &reqs));
        let resp_a: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\n1";
        let resp_b: &[u8] = b"HTTP/1.1 204 No Content\r\n\r\n";
        let mut resps = resp_a.to_vec();
        resps.extend_from_slice(resp_b);
        let events = p.ingest(&server_data(1_300, SERVER_ISN + 1, &resps));
        let http = http_events(&events);
        assert_eq!(http.len(), 2);
        assert_eq!(http[0].path, "/a");
        assert_eq!(http[0].status, Some(200));
        assert_eq!(http[0].request_bytes, req_a.len() as u64);
        assert_eq!(http[0].response_bytes, resp_a.len() as u64);
        assert_eq!(http[1].path, "/b");
        assert_eq!(http[1].status, Some(204));
        assert_eq!(http[1].request_bytes, req_b.len() as u64);
        assert_eq!(http[1].response_bytes, resp_b.len() as u64);
        assert_eq!(p.sessions().get(1).unwrap().status, Some(204));
    }

    #[test]
    fn http_event_carries_detail_for_the_panel() {
        let mut p = pipeline();
        let _ = p.ingest(&syn(1_000));
        let _ = p.ingest(&synack(1_010));
        let req = b"POST /up HTTP/1.1\r\nHost: api.test\r\nContent-Type: text/plain\r\nContent-Length: 5\r\n\r\nhello";
        let _ = p.ingest(&client_data(1_100, CLIENT_ISN + 1, req));
        let resp =
            b"HTTP/1.1 201 Created\r\nContent-Type: text/plain\r\nContent-Length: 7\r\n\r\ncreated";
        let events = p.ingest(&server_data(1_300, SERVER_ISN + 1, resp));
        let http = http_events(&events)[0];
        let detail = http.detail.as_ref().expect("detail rides on the event");

        let req_headers: Vec<&str> = detail
            .request_headers
            .iter()
            .map(|(n, _)| n.as_str())
            .collect();
        assert_eq!(req_headers, vec!["host", "content-type", "content-length"]);
        assert!(detail
            .request_headers
            .contains(&("host".to_string(), "api.test".to_string())));
        assert!(detail
            .response_headers
            .contains(&("content-type".to_string(), "text/plain".to_string())));
        assert_eq!(detail.request_body.as_deref(), Some("hello"));
        assert_eq!(detail.response_body.as_deref(), Some("created"));
    }

    /// Feed `payload` as sequential in-order segments (the u16 total
    /// length field caps a single packet at ~64KB).
    fn client_data_chunked(p: &mut TrafficPipeline, base_ts: i64, base_seq: u32, payload: &[u8]) {
        let mut seq = base_seq;
        for (i, chunk) in payload.chunks(60_000).enumerate() {
            let _ = p.ingest(&client_data(base_ts + i as i64, seq, chunk));
            seq += chunk.len() as u32;
        }
    }

    #[test]
    fn http_small_body_rings_inline_in_full() {
        let mut p = pipeline();
        let _ = p.ingest(&syn(1_000));
        let _ = p.ingest(&synack(1_010));
        // M4 contract: bodies up to the1MB threshold ride the event in
        // full (plan §10), not as a preview.
        let body = vec![b'x'; BODY_PREVIEW_BYTES + 100];
        let mut req = format!(
            "POST /inline HTTP/1.1\r\nHost: h.test\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        req.extend_from_slice(&body);
        let _ = p.ingest(&client_data(1_100, CLIENT_ISN + 1, &req));
        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let events = p.ingest(&server_data(1_300, SERVER_ISN + 1, resp));
        let detail = http_events(&events)[0]
            .detail
            .as_ref()
            .expect("detail rides on the event");
        let inline = detail.request_body.as_deref().expect("small body inlines");
        assert_eq!(inline.len(), body.len(), "the full body, not a preview");
        assert!(detail.request_body_ref.is_none(), "no ref while inline");
        assert_eq!(detail.response_body.as_deref(), Some("ok"));
    }

    #[test]
    fn http_oversized_body_without_store_falls_back_to_preview() {
        let mut p = pipeline();
        let _ = p.ingest(&syn(1_000));
        let _ = p.ingest(&synack(1_010));
        // Over the threshold but persistence is off: degrade to the
        // truncated preview instead of inflating the event ring.
        let body = vec![b'y'; 1024 * 1024 + 1000];
        let mut req = format!(
            "POST /huge HTTP/1.1\r\nHost: h.test\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        req.extend_from_slice(&body);
        client_data_chunked(&mut p, 1_100, CLIENT_ISN + 1, &req);
        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let events = p.ingest(&server_data(1_900, SERVER_ISN + 1, resp));
        let detail = http_events(&events)[0]
            .detail
            .as_ref()
            .expect("detail rides on the event");
        let preview = detail.request_body.as_deref().expect("preview fallback");
        assert!(
            preview.len() <= BODY_PREVIEW_BYTES + 3,
            "preview capped at {} bytes, got {}",
            BODY_PREVIEW_BYTES,
            preview.len()
        );
        assert!(preview.ends_with("..."), "truncation is visible");
        assert!(detail.request_body_ref.is_none(), "no store configured");
        assert_eq!(detail.response_body.as_deref(), Some("ok"));
    }

    #[test]
    fn persistence_offloads_oversized_bodies_to_blobs() {
        let dir = std::env::temp_dir().join(format!("flowlens-offload-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cfg = PipelineConfig {
            persistence: Some(dir.clone()),
            ..PipelineConfig::default()
        };
        let mut p = TrafficPipeline::new(EngineKind::Mock, cfg);

        let _ = p.ingest(&syn(1_000));
        let _ = p.ingest(&synack(1_010));
        let body = vec![b'z'; 1024 * 1024 + 1000];
        let mut req = format!(
            "POST /blobbed HTTP/1.1\r\nHost: h.test\r\nContent-Length: {}\r\n\r\n",
            body.len()
        )
        .into_bytes();
        req.extend_from_slice(&body);
        client_data_chunked(&mut p, 1_100, CLIENT_ISN + 1, &req);
        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let events = p.ingest(&server_data(1_900, SERVER_ISN + 1, resp));

        let detail = http_events(&events)[0]
            .detail
            .as_ref()
            .expect("detail rides on the event");
        assert!(
            detail.request_body.is_none(),
            "oversized body does not ride the ring"
        );
        let reference = detail.request_body_ref.as_ref().expect("blob ref");
        let store = flowlens_store::BlobStore::new(dir.join("blobs")).expect("reopen blobs");
        assert_eq!(
            store.read_all(reference).expect("read back"),
            body,
            "the blob holds the exact body"
        );
        assert_eq!(
            detail.response_body.as_deref(),
            Some("ok"),
            "small response stays inline"
        );
        assert!(detail.response_body_ref.is_none());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persistence_restores_sessions_across_restarts() {
        let dir = std::env::temp_dir().join(format!("flowlens-restore-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let cfg = PipelineConfig {
            persistence: Some(dir.clone()),
            ..PipelineConfig::default()
        };

        {
            let mut p = TrafficPipeline::new(EngineKind::Mock, cfg.clone());
            let _ = p.ingest(&syn(1_000));
            let _ = p.ingest(&synack(1_010));
            let req = b"GET /persist HTTP/1.1\r\nHost: api.test\r\n\r\n";
            let _ = p.ingest(&client_data(1_100, CLIENT_ISN + 1, req));
            let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
            let _ = p.ingest(&server_data(1_300, SERVER_ISN + 1, resp));
            let _ = p.ingest(&client_fin(1_400, req.len() as u32 + CLIENT_ISN + 1));
            let _ = p.ingest(&server_fin(1_410, resp.len() as u32 + SERVER_ISN + 1));
            let live = p.sessions().get(1).expect("session before restart");
            assert_eq!(live.state, SessionState::Closed);
            assert_eq!(live.close_reason, Some(CloseReasonDto::Fin));
        }

        // "Restart": a fresh pipeline over the same directory sees the
        // whole conversation again (DoD: 重启后会话完整回归).
        let mut p2 = TrafficPipeline::new(EngineKind::Mock, cfg);
        let restored = p2.sessions().get(1).expect("session restored");
        assert_eq!(restored.host.as_deref(), Some("api.test"));
        assert_eq!(restored.method.as_deref(), Some("GET"));
        assert_eq!(restored.status, Some(200));
        assert_eq!(restored.state, SessionState::Closed);
        assert_eq!(restored.close_reason, Some(CloseReasonDto::Fin));
        assert!(restored.packets > 0, "packet accounting survived");

        // Numbering continues past the restored max: a new conversation
        // must not clobber the persisted row (ids are never reused).
        assert_eq!(p2.next_stream_id(), 2, "ids continue after restore");
        let _ = p2.ingest(&syn(10_000));
        assert!(
            p2.sessions().get(1).is_some(),
            "the restored row survives the new capture"
        );
        assert!(p2.sessions().get(2).is_some(), "new session got a fresh id");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn process_attribution_stamps_connection_http_and_closed() {
        use flowlens_procattr::TcpConnection;
        let mut p = pipeline();
        // This process owns the flow's client endpoint in the owner-PID
        // table; seeding bypasses the OS pull so the test is deterministic.
        p.procattr.seed_row(TcpConnection::new(
            SocketAddrV4::new(CLIENT_IP, CLIENT_PORT),
            SocketAddrV4::new(SERVER_IP, SERVER_PORT),
            std::process::id(),
        ));

        let events = p.ingest(&syn(1_000));
        let TrafficEvent::Connection(conn) = &events[0] else {
            panic!("expected connection");
        };
        let process = conn.meta.process.as_ref().expect("connection stamped");
        assert_eq!(process.pid, std::process::id());
        assert!(!process.name.is_empty(), "name comes from the image path");
        assert_ne!(process.pid, 0, "never a fabricated pid");

        let _ = p.ingest(&synack(1_010));
        let req = b"GET /attr HTTP/1.1\r\nHost: attr.test\r\n\r\n";
        let _ = p.ingest(&client_data(1_100, CLIENT_ISN + 1, req));
        let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        let events = p.ingest(&server_data(1_300, SERVER_ISN + 1, resp));
        let http = http_events(&events)[0];
        assert_eq!(
            http.meta.process.as_ref().map(|pr| pr.pid),
            Some(std::process::id()),
            "http transaction carries the attribution"
        );

        let _ = p.ingest(&client_fin(1_400, req.len() as u32 + CLIENT_ISN + 1));
        let events = p.ingest(&server_fin(1_410, resp.len() as u32 + SERVER_ISN + 1));
        let closed = events
            .iter()
            .find_map(|e| match e {
                TrafficEvent::Closed(c) => Some(c),
                _ => None,
            })
            .expect("closed event");
        assert_eq!(
            closed.meta.process.as_ref().map(|pr| pr.pid),
            Some(std::process::id()),
            "closed event carries the attribution"
        );
    }

    #[test]
    fn process_attribution_stays_none_for_unmatchable_flows() {
        // No seeded row and the crafted10.0.0.x endpoints are not local:
        // attribution must remain None (never a fabricated value).
        let mut p = pipeline();
        let events = p.ingest(&syn(1_000));
        let TrafficEvent::Connection(conn) = &events[0] else {
            panic!("expected connection");
        };
        assert!(conn.meta.process.is_none());
    }

    #[test]
    fn tls_handshake_peeks_emit_display_rows() {
        use flowlens_procattr::TcpConnection;
        use flowlens_types::events::TlsHandshakeKind;

        let mut p = pipeline();
        p.procattr.seed_row(TcpConnection::new(
            SocketAddrV4::new(CLIENT_IP, CLIENT_PORT),
            SocketAddrV4::new(SERVER_IP, SERVER_PORT),
            std::process::id(),
        ));
        let _ = p.ingest(&syn(1_000));

        // Client direction: a ClientHello becomes one display row.
        let hello = client_hello_bytes("secure.example");
        let events = p.ingest(&client_data(1_100, CLIENT_ISN + 1, &hello));
        let tls: Vec<&TlsEvent> = events
            .iter()
            .filter_map(|e| match e {
                TrafficEvent::Tls(t) => Some(t),
                _ => None,
            })
            .collect();
        assert_eq!(tls.len(), 1, "one row per handshake message");
        assert_eq!(tls[0].handshake, TlsHandshakeKind::ClientHello);
        assert_eq!(tls[0].sni.as_deref(), Some("secure.example"));
        assert_eq!(tls[0].alpn.as_deref(), Some("h2, http/1.1"));
        assert_eq!(tls[0].cipher.as_deref(), Some("0x1301"));
        assert_eq!(tls[0].version.as_deref(), Some("TLSv1.2"));
        assert!(!tls[0].decrypted, "capture path never decrypts");
        assert_eq!(
            tls[0].meta.process.as_ref().map(|pr| pr.pid),
            Some(std::process::id()),
            "the tls row carries the session's process attribution"
        );

        // A later non-display handshake record on the same side adds no row.
        let after = p.ingest(&client_data(
            1_200,
            CLIENT_ISN + 1 + hello.len() as u32,
            &[0x16, 0x03, 0x03, 0x00, 0x04, 0x10, 0x00, 0x00, 0x00, 0x00],
        ));
        assert!(
            http_events(&after).is_empty()
                && !after.iter().any(|e| matches!(e, TrafficEvent::Tls(_))),
            "client side resolved: no duplicate rows"
        );

        // Server direction: the ServerHello yields its own row.
        let events = p.ingest(&server_data(
            1_300,
            SERVER_ISN + 1,
            &server_hello_bytes(0xc02b),
        ));
        let tls: Vec<&TlsEvent> = events
            .iter()
            .filter_map(|e| match e {
                TrafficEvent::Tls(t) => Some(t),
                _ => None,
            })
            .collect();
        assert_eq!(tls.len(), 1);
        assert_eq!(tls[0].handshake, TlsHandshakeKind::ServerHello);
        assert_eq!(tls[0].cipher.as_deref(), Some("0xc02b"));
        assert!(tls[0].sni.is_none());
        assert!(!tls[0].decrypted);

        // Plain HTTP sessions never open TLS state.
        let plain = pipeline();
        let mut plain = plain;
        let _ = plain.ingest(&syn(1_000));
        let events = plain.ingest(&client_data(
            1_100,
            CLIENT_ISN + 1,
            b"GET / HTTP/1.1\r\n\r\n",
        ));
        assert!(
            !events.iter().any(|e| matches!(e, TrafficEvent::Tls(_))),
            "no tls row for plaintext"
        );
    }

    #[test]
    fn tls_buffer_state_drops_when_session_closes() {
        let mut table = SessionTable::new(16);
        let (key, side) = FlowKey::orient(
            flowlens_reassembly::Endpoint::new(IpAddr::V4(CLIENT_IP), CLIENT_PORT),
            flowlens_reassembly::Endpoint::new(IpAddr::V4(SERVER_IP), SERVER_PORT),
        );
        table.open(1, key, side, 1_000, EventDirection::Outbound);
        let mut parser = HttpStreamParser::new();

        // A partial ClientHello keeps buffering state alive...
        let ctx = ParseContext {
            session_id: 1,
            from: side,
            data: &client_hello_bytes("partial.example")[..10],
            timestamp_micros: 1_100,
            direction: EventDirection::Outbound,
            engine: EngineKind::Mock,
        };
        let _ = parser.parse_data(ctx, &mut table);
        assert_eq!(parser.tls_tracked_sessions(), 1);

        // ...until the session ends.
        parser.session_closed(1);
        assert_eq!(parser.tls_tracked_sessions(), 0);
    }

    /// Minimal ClientHello offering one cipher + ALPN (test fixture).
    fn client_hello_bytes(sni: &str) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0x42u8; 32]);
        body.push(0);
        body.extend_from_slice(&[0x00, 0x02, 0x13, 0x01]);
        body.push(1);
        body.push(0);
        let sni = sni.as_bytes();
        let entry_len = 1 + 2 + sni.len();
        let sni_ext = {
            let mut e = Vec::new();
            e.extend_from_slice(&0x0000u16.to_be_bytes());
            e.extend_from_slice(&(2 + entry_len as u16).to_be_bytes());
            e.extend_from_slice(&(entry_len as u16).to_be_bytes());
            e.push(0);
            e.extend_from_slice(&(sni.len() as u16).to_be_bytes());
            e.extend_from_slice(sni);
            e
        };
        let alpn_list = [b"h2".to_vec(), b"http/1.1".to_vec()];
        let mut alpn_wire = Vec::new();
        for p in &alpn_list {
            alpn_wire.push(p.len() as u8);
            alpn_wire.extend_from_slice(p);
        }
        let alpn_ext = {
            let mut e = Vec::new();
            e.extend_from_slice(&0x0010u16.to_be_bytes());
            e.extend_from_slice(&((2 + alpn_wire.len()) as u16).to_be_bytes());
            e.extend_from_slice(&(alpn_wire.len() as u16).to_be_bytes());
            e.extend_from_slice(&alpn_wire);
            e
        };
        let mut exts = sni_ext;
        exts.extend_from_slice(&alpn_ext);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut record = Vec::new();
        record.push(0x16);
        record.extend_from_slice(&[0x03, 0x01]);
        record.extend_from_slice(&((body.len() + 4) as u16).to_be_bytes());
        record.push(0x01);
        let n = body.len() as u32;
        record.extend_from_slice(&[
            ((n >> 16) & 0xff) as u8,
            ((n >> 8) & 0xff) as u8,
            (n & 0xff) as u8,
        ]);
        record.extend_from_slice(&body);
        record
    }

    /// Minimal ServerHello selecting `selected` (test fixture).
    fn server_hello_bytes(selected: u16) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&[0x43u8; 32]);
        body.push(0);
        body.extend_from_slice(&selected.to_be_bytes());
        body.push(0);

        let mut record = Vec::new();
        record.push(0x16);
        record.extend_from_slice(&[0x03, 0x01]);
        record.extend_from_slice(&((body.len() + 4) as u16).to_be_bytes());
        record.push(0x02);
        let n = body.len() as u32;
        record.extend_from_slice(&[
            ((n >> 16) & 0xff) as u8,
            ((n >> 8) & 0xff) as u8,
            (n & 0xff) as u8,
        ]);
        record.extend_from_slice(&body);
        record
    }

    #[test]
    fn http_parse_state_drops_when_session_closes() {
        let mut table = SessionTable::new(16);
        let (key, side) = FlowKey::orient(
            flowlens_reassembly::Endpoint::new(IpAddr::V4(CLIENT_IP), CLIENT_PORT),
            flowlens_reassembly::Endpoint::new(IpAddr::V4(SERVER_IP), SERVER_PORT),
        );
        table.open(1, key, side, 1_000, EventDirection::Outbound);
        let mut parser = HttpStreamParser::new();
        let ctx = ParseContext {
            session_id: 1,
            from: side,
            data: GET_REQ,
            timestamp_micros: 1_100,
            direction: EventDirection::Outbound,
            engine: EngineKind::Mock,
        };
        let events = parser.parse_data(ctx, &mut table);
        assert!(events.is_empty(), "unanswered request emits no event");
        assert_eq!(parser.tracked_sessions(), 1);
        parser.session_closed(1);
        assert_eq!(
            parser.tracked_sessions(),
            0,
            "closed sessions must not keep parse state"
        );
    }
}
