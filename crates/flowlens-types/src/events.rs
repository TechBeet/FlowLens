//! Traffic event model (ADR 0010 §7) and session DTOs.
//!
//! M2 subset of [`TrafficEvent`]: `Connection`, `Http`, `Packet`, `Closed`
//! (`Tls`/`Ws`/`Sse`/`Dropped` arrive with their milestones). Every variant
//! embeds [`EventMeta`] (`schema_version`, `session_id`, timestamp, direction,
//! reserved `process`), so wire shape is uniform and additive.
//!
//! The enum is internally tagged (`"type": "connection" | "http" | "packet" |
//! "closed"`) so clients can route on one field without guessing.

use crate::status::EngineKind;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Schema version of every [`TrafficEvent`] on the wire (unchanged from M1;
/// M2 evolves the model additively).
pub const EVENT_SCHEMA_VERSION: u16 = 1;

/// Preview cap: enough for a table row / CLI line without flooding the pipe.
pub const PREVIEW_BYTES: usize = 32;

/// Packet / event direction, serialized as snake_case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventDirection {
    Inbound,
    Outbound,
}

/// Reserved process attribution (M3: `flowlens-procattr`). `None` in M2.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exe_path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_sid: Option<String>,
    #[serde(default)]
    pub arch: Arch,
    #[serde(default)]
    pub match_quality: MatchQuality,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Arch {
    X86,
    X64,
    Arm64,
    #[default]
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MatchQuality {
    Exact,
    HeuristicPort,
    Cached,
    #[default]
    Unknown,
}

/// Metadata every traffic event carries (ADR 0010 §7.1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventMeta {
    pub schema_version: u16,
    /// Assigned by the core once a flow is correlated; `None` for packets
    /// that are not part of any reassembled TCP session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<u64>,
    /// Event time, microseconds since Unix epoch (stamped at arrival).
    pub timestamp_micros: i64,
    pub direction: EventDirection,
    /// Reserved for M3 process attribution; `None` in M2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessInfo>,
}

impl EventMeta {
    pub fn new(session_id: Option<u64>, timestamp_micros: i64, direction: EventDirection) -> Self {
        Self {
            schema_version: EVENT_SCHEMA_VERSION,
            session_id,
            timestamp_micros,
            direction,
            process: None,
        }
    }
}

/// One TCP endpoint as serialized on the wire.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct NetEndpoint {
    pub ip: IpAddr,
    pub port: u16,
}

/// Connection lifecycle event: emitted when a flow is first observed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConnectionEvent {
    pub meta: EventMeta,
    pub client: NetEndpoint,
    pub server: NetEndpoint,
    /// True when the opening segment was not a SYN: the capture started
    /// mid-conversation and `client`/`server` are inferred from the first
    /// observed packet, not from the handshake.
    #[serde(default)]
    pub mid_stream: bool,
    pub engine: EngineKind,
}

/// Reference into the external blob store for bodies that skip the event
/// ring (plan §9.2/§10: bodies over the inline threshold are written to
/// the daily blob log; the control plane serves paged reads by ref).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobRef {
    /// Days since epoch identifying the daily blob file.
    pub store_id: u64,
    /// Byte offset of the record (length prefix) inside that file.
    pub offset: u64,
    /// Payload length in bytes.
    pub len: u64,
}

/// Wire-visible HTTP detail for the UI detail panel (M2/W4): header pairs
/// as the parser saw them (names lowercased by the header store).
///
/// M4 body semantics: bodies up to the inline threshold ride the event in
/// full; larger bodies are offloaded to the blob store and addressed by
/// `*_ref` (plan §9.2/§10 — 大 body 不走环).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpDetail {
    pub request_headers: Vec<(String, String)>,
    pub response_headers: Vec<(String, String)>,
    /// Full request body when it fits the inline threshold, else `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_body: Option<String>,
    /// Full response body when it fits the inline threshold, else `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_body: Option<String>,
    /// Set when the request body was offloaded to the blob store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_body_ref: Option<BlobRef>,
    /// Set when the response body was offloaded to the blob store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_body_ref: Option<BlobRef>,
}

/// Byte cap for request/response body previews shipped on the wire.
pub const BODY_PREVIEW_BYTES: usize = 4096;

/// HTTP transaction event (M2 defines the shape; W3 `flowlens-parse` fills
/// it from reassembled streams).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpEvent {
    pub meta: EventMeta,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    pub method: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub content_type: Option<String>,
    pub request_bytes: u64,
    pub response_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_micros: Option<i64>,
    /// Headers and body previews for the detail panel; `None` for events
    /// produced before W4 (serde default keeps old payloads readable).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<HttpDetail>,
    pub engine: EngineKind,
}

/// One captured packet as delivered to clients.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacketEvent {
    pub meta: EventMeta,
    /// Total packet length in bytes.
    pub len: u32,
    /// First [`PREVIEW_BYTES`] bytes, hex-encoded (empty when `len == 0`).
    pub preview_hex: String,
    pub engine: EngineKind,
}

impl PacketEvent {
    /// Build a packet event, truncating the preview to [`PREVIEW_BYTES`].
    pub fn new(meta: EventMeta, data: &[u8], engine: EngineKind) -> Self {
        let preview = &data[..data.len().min(PREVIEW_BYTES)];
        Self {
            meta,
            len: data.len() as u32,
            preview_hex: preview.iter().map(|b| format!("{b:02x}")).collect(),
            engine,
        }
    }
}

/// Why a session ended (mirrors the reassembler's close reasons).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CloseReasonDto {
    /// Both directions sent FIN after all bytes were delivered.
    Fin,
    /// RST observed on either side.
    Reset,
    /// Idle longer than the session timeout.
    Timeout,
    /// Evicted because the live session table hit its cap.
    Evicted,
    /// Capture was stopped while the session was still open.
    CaptureStopped,
}

impl CloseReasonDto {
    pub fn as_str(self) -> &'static str {
        match self {
            CloseReasonDto::Fin => "fin",
            CloseReasonDto::Reset => "reset",
            CloseReasonDto::Timeout => "timeout",
            CloseReasonDto::Evicted => "evicted",
            CloseReasonDto::CaptureStopped => "capture_stopped",
        }
    }
}

/// Reassembly diagnostics as reported on stream close (never swallowed).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsDto {
    pub retransmitted_segments: u64,
    pub retransmitted_bytes: u64,
    pub conflicting_retransmit_bytes: u64,
    pub out_of_order_segments: u64,
    pub gaps_declared: u64,
    pub gap_bytes: u64,
}

/// Session lifecycle event: emitted when a session ends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClosedEvent {
    pub meta: EventMeta,
    pub reason: CloseReasonDto,
    pub packets: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    pub duration_micros: i64,
    pub diagnostics: DiagnosticsDto,
    pub engine: EngineKind,
}

/// Which handshake message produced a [`TlsEvent`] (M3 §6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TlsHandshakeKind {
    ClientHello,
    ServerHello,
}

/// TLS handshake observation from the capture path (M3 §6.1/§6.2): record
/// frames are *peeked*, never decrypted — SNI, ALPN offers and cipher
/// facts only. `decrypted` is always false here; the MITM path reports
/// plaintext through [`TrafficEvent::Http`] instead.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TlsEvent {
    pub meta: EventMeta,
    pub handshake: TlsHandshakeKind,
    /// Server Name Indication from the ClientHello, when visible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    /// ALPN offers as a display list (`h2, http/1.1`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alpn: Option<String>,
    /// Selected cipher (ServerHello) or the first offer (ClientHello),
    /// hex form like `0x1301`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cipher: Option<String>,
    /// Legacy handshake version (`TLSv1.2` etc).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    /// Always false on the capture path (display-only peeking).
    pub decrypted: bool,
    pub engine: EngineKind,
}

/// The versioned traffic event union (M2 subset + M3 `Tls`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TrafficEvent {
    Connection(ConnectionEvent),
    Http(HttpEvent),
    Packet(PacketEvent),
    Closed(ClosedEvent),
    Tls(TlsEvent),
}

/// Discriminant of [`TrafficEvent`] without borrowing the payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TrafficEventKind {
    Connection,
    Http,
    Packet,
    Closed,
    Tls,
}

impl TrafficEventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            TrafficEventKind::Connection => "connection",
            TrafficEventKind::Http => "http",
            TrafficEventKind::Packet => "packet",
            TrafficEventKind::Closed => "closed",
            TrafficEventKind::Tls => "tls",
        }
    }
}

impl TrafficEvent {
    pub fn meta(&self) -> &EventMeta {
        match self {
            TrafficEvent::Connection(e) => &e.meta,
            TrafficEvent::Http(e) => &e.meta,
            TrafficEvent::Packet(e) => &e.meta,
            TrafficEvent::Closed(e) => &e.meta,
            TrafficEvent::Tls(e) => &e.meta,
        }
    }

    pub fn session_id(&self) -> Option<u64> {
        self.meta().session_id
    }

    pub fn timestamp_micros(&self) -> i64 {
        self.meta().timestamp_micros
    }

    pub fn kind(&self) -> TrafficEventKind {
        match self {
            TrafficEvent::Connection(_) => TrafficEventKind::Connection,
            TrafficEvent::Http(_) => TrafficEventKind::Http,
            TrafficEvent::Packet(_) => TrafficEventKind::Packet,
            TrafficEvent::Closed(_) => TrafficEventKind::Closed,
            TrafficEvent::Tls(_) => TrafficEventKind::Tls,
        }
    }
}

// ---------------------------------------------------------------------------
// Session listing (list_sessions RPC, M2 in-memory implementation)
// ---------------------------------------------------------------------------

/// Whether a session is still live or already ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    Open,
    Closed,
}

/// One row of `list_sessions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionSummary {
    pub session_id: u64,
    pub state: SessionState,
    pub client: NetEndpoint,
    pub server: NetEndpoint,
    pub started_at_micros: i64,
    pub last_seen_micros: i64,
    pub packets: u64,
    pub bytes_up: u64,
    pub bytes_down: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_reason: Option<CloseReasonDto>,
}

/// Status filter value: exact code (`"404"`) or a class (`"2xx"`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusFilter {
    Exact(u16),
    Class(u16),
}

impl StatusFilter {
    /// Parse `"404"` or `"2xx"`; `None` for anything else.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        if text.len() == 3 {
            let bytes = text.as_bytes();
            if bytes[1].eq_ignore_ascii_case(&b'x')
                && bytes[2].eq_ignore_ascii_case(&b'x')
                && (b'1'..=b'5').contains(&bytes[0])
            {
                return Some(StatusFilter::Class((bytes[0] - b'0') as u16));
            }
        }
        text.parse::<u16>()
            .ok()
            .filter(|code| (100..=599).contains(code))
            .map(StatusFilter::Exact)
    }

    pub fn matches(self, status: u16) -> bool {
        match self {
            StatusFilter::Exact(code) => status == code,
            StatusFilter::Class(class) => status / 100 == class,
        }
    }
}

/// Query parameters of `list_sessions` (after validation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionFilter {
    /// Number of matching rows to skip (ascending session order is reversed
    /// for display: results come newest-first).
    pub offset: usize,
    /// Maximum rows to return; clamped to `1..=MAX_SESSION_PAGE`.
    pub limit: usize,
    /// Case-insensitive substring match against the HTTP host.
    pub host: Option<String>,
    /// Case-insensitive exact match against the HTTP method.
    pub method: Option<String>,
    /// Exact status code or class (`2xx`).
    pub status: Option<StatusFilter>,
}

impl Default for SessionFilter {
    fn default() -> Self {
        Self {
            offset: 0,
            limit: DEFAULT_SESSION_PAGE,
            host: None,
            method: None,
            status: None,
        }
    }
}

/// Upper bound on a single `list_sessions` page.
pub const MAX_SESSION_PAGE: usize = 500;
/// Default page size.
pub const DEFAULT_SESSION_PAGE: usize = 100;

impl SessionFilter {
    pub fn clamped(mut self) -> Self {
        self.limit = self.limit.clamp(1, MAX_SESSION_PAGE);
        self
    }
}

/// One page of `list_sessions` results (newest session first).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionPage {
    pub sessions: Vec<SessionSummary>,
    /// Number of sessions matching the filter, ignoring pagination.
    pub total: usize,
    pub offset: usize,
    pub limit: usize,
}

/// Statistics snapshot, returned by `get_stats`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureStats {
    pub packets: u64,
    pub bytes: u64,
    /// Events dropped because a subscriber could not keep up (fail-open).
    pub dropped_events: u64,
    pub running: bool,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(a: u8, b: u8, c: u8, d: u8, port: u16) -> NetEndpoint {
        NetEndpoint {
            ip: IpAddr::V4(std::net::Ipv4Addr::new(a, b, c, d)),
            port,
        }
    }

    #[test]
    fn preview_is_truncated_and_hex_encoded() {
        let data: Vec<u8> = (0..64).collect();
        let ev = PacketEvent::new(
            EventMeta::new(Some(7), 1_000, EventDirection::Outbound),
            &data,
            EngineKind::Mock,
        );
        assert_eq!(ev.len, 64);
        assert_eq!(ev.preview_hex.len(), PREVIEW_BYTES * 2);
        assert!(ev.preview_hex.starts_with("00010203"));
        assert_eq!(ev.meta.schema_version, EVENT_SCHEMA_VERSION);
    }

    #[test]
    fn empty_packet_is_legal() {
        let ev = PacketEvent::new(
            EventMeta::new(None, 0, EventDirection::Inbound),
            &[],
            EngineKind::Mock,
        );
        assert_eq!(ev.len, 0);
        assert!(ev.preview_hex.is_empty());
    }

    #[test]
    fn traffic_event_wire_shape_is_internally_tagged() {
        let ev = TrafficEvent::Packet(PacketEvent::new(
            EventMeta::new(Some(1), 2, EventDirection::Inbound),
            &[0xab, 0xcd],
            EngineKind::Mock,
        ));
        let json = serde_json::to_string(&ev).unwrap();
        assert!(json.contains("\"type\":\"packet\""), "{json}");
        assert!(json.contains("\"direction\":\"inbound\""), "{json}");
        assert!(json.contains("\"engine\":\"mock\""), "{json}");
        assert!(json.contains("\"schema_version\":1"), "{json}");
        assert!(!json.contains("process"), "process is skipped when None");
        let back: TrafficEvent = serde_json::from_str(&json).unwrap();
        assert_eq!(back, ev);
        assert_eq!(back.kind(), TrafficEventKind::Packet);
        assert_eq!(back.session_id(), Some(1));
        assert_eq!(back.timestamp_micros(), 2);
    }

    #[test]
    fn all_four_kinds_roundtrip_with_expected_tags() {
        let meta = EventMeta::new(Some(42), 9, EventDirection::Outbound);
        let events = vec![
            (
                "connection",
                TrafficEvent::Connection(ConnectionEvent {
                    meta: meta.clone(),
                    client: v4(10, 0, 0, 1, 1234),
                    server: v4(10, 0, 0, 2, 80),
                    mid_stream: false,
                    engine: EngineKind::Mock,
                }),
            ),
            (
                "http",
                TrafficEvent::Http(HttpEvent {
                    meta: meta.clone(),
                    host: Some("example.com".into()),
                    method: "GET".into(),
                    path: "/".into(),
                    status: Some(200),
                    content_type: Some("text/html".into()),
                    request_bytes: 12,
                    response_bytes: 34,
                    duration_micros: Some(5),
                    detail: None,
                    engine: EngineKind::Mock,
                }),
            ),
            (
                "packet",
                TrafficEvent::Packet(PacketEvent::new(
                    meta.clone(),
                    &[1, 2, 3],
                    EngineKind::WinDivert,
                )),
            ),
            (
                "closed",
                TrafficEvent::Closed(ClosedEvent {
                    meta,
                    reason: CloseReasonDto::Fin,
                    packets: 3,
                    bytes_up: 10,
                    bytes_down: 20,
                    duration_micros: 100,
                    diagnostics: DiagnosticsDto::default(),
                    engine: EngineKind::Mock,
                }),
            ),
        ];
        for (tag, event) in events {
            let json = serde_json::to_value(&event).unwrap();
            assert_eq!(json["type"], tag, "{json}");
            assert_eq!(json["meta"]["session_id"], 42);
            assert_eq!(event.kind().as_str(), tag);
            let back: TrafficEvent = serde_json::from_value(json).unwrap();
            assert_eq!(back, event);
        }
    }

    #[test]
    fn close_reason_and_session_state_are_snake_case() {
        let json = serde_json::to_string(&CloseReasonDto::CaptureStopped).unwrap();
        assert_eq!(json, "\"capture_stopped\"");
        let json = serde_json::to_string(&SessionState::Open).unwrap();
        assert_eq!(json, "\"open\"");
        assert_eq!(CloseReasonDto::Reset.as_str(), "reset");
        assert_eq!(TrafficEventKind::Http.as_str(), "http");
    }

    #[test]
    fn status_filter_parses_codes_and_classes() {
        assert_eq!(StatusFilter::parse("404"), Some(StatusFilter::Exact(404)));
        assert_eq!(StatusFilter::parse(" 200 "), Some(StatusFilter::Exact(200)));
        assert_eq!(StatusFilter::parse("2xx"), Some(StatusFilter::Class(2)));
        assert_eq!(StatusFilter::parse("4XX"), Some(StatusFilter::Class(4)));
        assert_eq!(StatusFilter::parse("0xx"), None);
        assert_eq!(StatusFilter::parse("6xx"), None);
        assert_eq!(StatusFilter::parse("99"), None);
        assert_eq!(StatusFilter::parse("abc"), None);
        assert!(StatusFilter::Class(2).matches(204));
        assert!(!StatusFilter::Class(2).matches(404));
        assert!(StatusFilter::Exact(404).matches(404));
    }

    #[test]
    fn session_filter_clamps_limit() {
        let f = SessionFilter::default();
        assert_eq!(f.limit, DEFAULT_SESSION_PAGE);
        assert_eq!(f.offset, 0);
        let f = SessionFilter {
            limit: 0,
            ..SessionFilter::default()
        }
        .clamped();
        assert_eq!(f.limit, 1);
        let f = SessionFilter {
            limit: usize::MAX,
            ..SessionFilter::default()
        }
        .clamped();
        assert_eq!(f.limit, MAX_SESSION_PAGE);
    }

    #[test]
    fn session_page_roundtrips() {
        let page = SessionPage {
            sessions: vec![SessionSummary {
                session_id: 3,
                state: SessionState::Closed,
                client: v4(10, 0, 0, 1, 5555),
                server: v4(93, 184, 216, 34, 443),
                started_at_micros: 1,
                last_seen_micros: 2,
                packets: 4,
                bytes_up: 100,
                bytes_down: 200,
                host: Some("example.com".into()),
                method: Some("GET".into()),
                status: Some(200),
                close_reason: Some(CloseReasonDto::Fin),
            }],
            total: 1,
            offset: 0,
            limit: 100,
        };
        let json = serde_json::to_string(&page).unwrap();
        let back: SessionPage = serde_json::from_str(&json).unwrap();
        assert_eq!(back, page);
        assert!(json.contains("\"state\":\"closed\""));
        assert!(json.contains("\"close_reason\":\"fin\""));
    }
}
