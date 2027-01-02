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
    /// Resolved account name (HDP's 用户 column: `21306`, `SYSTEM`, ...).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_name: Option<String>,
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
    /// Row color set by a Highlighting rule (M6 plan §10); `None` when no
    /// rule matched. Kept as the fallback color for older clients: the
    /// rule's `dark_color` when present, otherwise its `color`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub highlight: Option<String>,
    /// Dark-theme highlight color (`RuleAction::Highlight.dark_color`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub highlight_dark: Option<String>,
    /// Light-theme highlight color (`RuleAction::Highlight.light_color`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub highlight_light: Option<String>,
    /// Highlight rule asked for bold text.
    #[serde(default, skip_serializing_if = "is_false")]
    pub highlight_bold: bool,
    /// Highlight rule asked to paint the whole row.
    #[serde(default, skip_serializing_if = "is_false")]
    pub highlight_whole_row: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl EventMeta {
    pub fn new(session_id: Option<u64>, timestamp_micros: i64, direction: EventDirection) -> Self {
        Self {
            schema_version: EVENT_SCHEMA_VERSION,
            session_id,
            timestamp_micros,
            direction,
            process: None,
            highlight: None,
            highlight_dark: None,
            highlight_light: None,
            highlight_bold: false,
            highlight_whole_row: false,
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
    /// The request body did not survive intact (preview fallback when no
    /// store was configured; plan §6.3 截断标记).
    #[serde(default)]
    pub request_truncated: bool,
    /// See [`HttpDetail::request_truncated`].
    #[serde(default)]
    pub response_truncated: bool,
    /// HDP-parity payload/metadata fields (raw headers, content blocks,
    /// SSE/WebSocket/gRPC, timings, sizes). `None` for older payloads.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hdp: Option<HdpDetail>,
}

/// One request/response payload block (HTTP Debugger Pro `content[]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct ContentBlock {
    /// Packet/frame ordinal within this transaction.
    pub packet_id: u32,
    /// Absolute wall-clock microseconds when this block was observed.
    pub timing_micros: i64,
    /// Decoded text for text blocks, base64 for binary blocks.
    pub content: String,
    pub is_text: bool,
    pub payload_base64: bool,
    pub is_websocket: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub op_code: Option<u8>,
    pub compress: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub masked: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub final_frame: Option<bool>,
    pub payload_decoded: bool,
}

/// One Server-Sent Event inside a transaction response (HDP `sseEvents[]`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct SseDetailEvent {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub event: Option<String>,
    pub data: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry: Option<u64>,
    /// Byte offset of the event's first byte in the decoded response body.
    pub offset: u64,
    /// Absolute wall-clock microseconds when the event was observed.
    pub timing_micros: i64,
}

/// HDP's six-phase absolute microsecond timestamps (`timings{}`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HdpTimings {
    pub con_start: i64,
    pub con_end: i64,
    pub send_start: i64,
    pub send_end: i64,
    pub recv_start: i64,
    pub recv_end: i64,
}

/// Everything HDP exposes beyond FlowLens' original 23-field model.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct HdpDetail {
    /// Request line + headers as seen on the wire (`GET / HTTP/1.1\r\n...`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_header_raw: Option<String>,
    /// Status line + headers as seen on the wire.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_header_raw: Option<String>,
    /// HTTP/2 metadata (`:method: ...\r\n`); `None` for HTTP/1.x.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_metadata_raw: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_metadata_raw: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub request_content_type: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_content_type: Option<String>,
    pub request_content: Vec<ContentBlock>,
    pub response_content: Vec<ContentBlock>,
    pub request_web_socket_bytes_on_wire: u64,
    pub response_web_socket_bytes_on_wire: u64,
    pub sse_events: Vec<SseDetailEvent>,
    pub sse_total_events: u32,
    pub sse_captured_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sse_last_event_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sse_completion_reason: Option<String>,
    pub sse_ended_cleanly: bool,
    pub sse_was_truncated: bool,
    pub sse_summary_received: bool,
    pub sse_final_response_state_received: bool,
    pub is_websocket: bool,
    pub is_sse: bool,
    pub is_grpc: bool,
    /// Raw body bytes (request + response), the HDP 大小 column.
    pub content_size: u64,
    /// Wire bytes (heads + bodies), the HDP totalSize field.
    pub total_size: u64,
    pub total_sent_size: u64,
    pub total_recv_size: u64,
    pub timings: HdpTimings,
    /// `ip:port` of the origin (HDP `ip`).
    pub server_addr: String,
    /// `host[:port]` as sent in the Host/:authority header (HDP `serverName`).
    pub server_name: String,
    /// Path without query string (HDP `urlPath`).
    pub url_path: String,
    /// Query string including the leading `?` (HDP `extraInfo`).
    pub extra_info: String,
    /// HDP status text (`200`, `""` on errors).
    pub status_code: String,
    /// HDP version text (`HTTP/1.1`, `HTTP/2`, `""` on errors).
    pub version: String,
    /// `name x86` / `name x64` (HDP `application`).
    pub application: String,
    /// Account name (HDP `user`).
    pub user: String,
    pub is_error: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// Byte cap for request/response body previews shipped on the wire.
pub const BODY_PREVIEW_BYTES: usize = 4096;

/// Which HTTP dialect a transaction used (M5 plan §6.2).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HttpProtocol {
    #[default]
    Http1,
    Http2,
    /// gRPC (over h2 or h1): recognized by its content type, decoded with
    /// the same `:path` + length-prefix rules as the original (R9).
    Grpc,
}

impl HttpProtocol {
    pub fn as_str(self) -> &'static str {
        match self {
            HttpProtocol::Http1 => "http1",
            HttpProtocol::Http2 => "http2",
            HttpProtocol::Grpc => "grpc",
        }
    }
}

/// The six QPC-style millisecond timings of one transaction (plan §6.3:
/// the original serialized exactly six 64-bit values joined by `:`; the
/// labels were its UI's business, so FlowLens names them HAR-style).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionTimings {
    /// Not observable on the capture path (reserved, always 0).
    pub blocked_ms: u64,
    /// Not observable on the capture path (reserved, always 0).
    pub dns_ms: u64,
    /// Session open → first request byte (TCP + TLS + queueing).
    pub connect_ms: u64,
    /// First request byte → request complete.
    pub send_ms: u64,
    /// Request complete → first response byte (server think time).
    pub wait_ms: u64,
    /// First response byte → response complete.
    pub receive_ms: u64,
}

impl TransactionTimings {
    /// The original's wire shape: six values joined by `:`.
    pub fn to_colon_string(self) -> String {
        format!(
            "{}:{}:{}:{}:{}:{}",
            self.blocked_ms,
            self.dns_ms,
            self.connect_ms,
            self.send_ms,
            self.wait_ms,
            self.receive_ms
        )
    }
}

/// gRPC facts extracted from `:path` / content type / the5B message
/// framing (plan §6.2, R9: `:path` + frame header is the whole story).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GrpcDetail {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    /// `grpc-status` trailer/header as a string (gRPC status code).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encoding: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accept_encoding: Option<String>,
    /// Length-prefixed messages counted in the request body.
    pub request_message_count: u32,
    /// Length-prefixed messages counted in the response body.
    pub response_message_count: u32,
}

/// The 23-field transaction model (plan §6.3, aligned with
/// `docs/reverse-engineering/06-transaction-model.md` but named our own way).
///
/// Scalars only: headers and bodies stay in [`HttpDetail`] so the wire
/// event carries each payload exactly once. Attached to every M5+ HTTP
/// event; `None` on payloads from earlier milestones (serde default).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct TxScalars {
    /// Status line (`HTTP/1.1 200 OK` / `HTTP/2 200`).
    pub status_line: String,
    /// Owning process user (SID) when attribution resolved one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<String>,
    /// Server endpoint address (the peer being inspected).
    pub ip_addr: String,
    pub is_64bit: bool,
    /// Always true: FlowLens observes from the client's perspective.
    pub is_client: bool,
    /// Six QPC-style millisecond values, `:`-joined (original wire shape).
    pub timings: String,
    pub request_raw_size: u64,
    /// Decoded body size; 0 when the body is encoded and no decode path
    /// ran (the capture path never decompresses).
    pub request_unzip_size: u64,
    pub response_raw_size: u64,
    /// See `request_unzip_size`.
    pub response_unzip_size: u64,
    /// HTTP version ×10 (`10`/`11`/`20`).
    pub protocol_version: u32,
    /// The session this transaction belongs to.
    pub connection_id: u64,
    /// HTTP/2 stream id; 0 for HTTP/1.x.
    pub stream_id: u32,
    /// Negotiated ALPN when known (`h2` on h2 connections).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub negotiated_alpn: Option<String>,
    pub is_grpc: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc_service: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc_method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc_status: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc_message: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc_encoding: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grpc_accept_encoding: Option<String>,
    pub request_message_count: u32,
    pub response_message_count: u32,
}

impl Default for TxScalars {
    fn default() -> Self {
        Self {
            status_line: String::new(),
            user: None,
            ip_addr: String::new(),
            is_64bit: false,
            is_client: true,
            timings: "0:0:0:0:0:0".into(),
            request_raw_size: 0,
            request_unzip_size: 0,
            response_raw_size: 0,
            response_unzip_size: 0,
            protocol_version: 11,
            connection_id: 0,
            stream_id: 0,
            negotiated_alpn: None,
            is_grpc: false,
            grpc_service: None,
            grpc_method: None,
            grpc_status: None,
            grpc_message: None,
            grpc_encoding: None,
            grpc_accept_encoding: None,
            request_message_count: 0,
            response_message_count: 0,
        }
    }
}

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
    /// Which HTTP dialect carried this transaction (M5; defaults to
    /// HTTP/1.x for payloads from earlier milestones).
    #[serde(default)]
    pub protocol: HttpProtocol,
    /// HTTP/2 stream id when `protocol` is `http2`/`grpc` over h2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stream_id: Option<u32>,
    /// The 23-field transaction model scalars (M5 plan §6.3); `None` on
    /// payloads from earlier milestones.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tx: Option<TxScalars>,
    /// Set when this row was produced by replaying another transaction
    /// (M6 plan §10 重放入 store): the source id (`{session}-{timestamp}`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replayed_from: Option<String>,
    /// True when an AutoResponder rule answered locally instead of the
    /// network (M6 Mock).
    #[serde(default)]
    pub mocked: bool,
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

/// One WebSocket message surfaced from the frame layer (M5 plan §6.2:
/// RFC6455 frames, reassembled per message before emission).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WsEvent {
    pub meta: EventMeta,
    /// Frame opcode name: `text` | `binary` | `close` | `ping` | `pong`.
    pub kind: String,
    /// Payload length on the wire (after unmasking).
    pub len: u64,
    /// Lossy UTF-8 preview of the payload (text frames; hex is not used
    /// here — binary payloads show as replacement characters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview: Option<String>,
    /// Close status code when `kind == "close"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub close_code: Option<u16>,
    pub engine: EngineKind,
}

/// One Server-Sent Event message (M5 plan §6.2: content-type recognition
/// + per-message byte offset for positional display).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SseEvent {
    pub meta: EventMeta,
    /// Byte offset of this message's first byte in the response body.
    pub offset: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event: Option<String>,
    /// `data` lines joined with `\n`.
    pub data: String,
    /// Owning transaction's host when known (for filtering).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    pub engine: EngineKind,
}

/// The versioned traffic event union (M2 subset + M3 `Tls` + M5 `Ws`/`Sse`).
///
/// The HTTP variant is boxed: the 23-field model made `HttpEvent` the
/// dominant payload (752B vs ~224B for the rest), and the union is
/// cloned per subscriber — boxing keeps the enum one pointer wide.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TrafficEvent {
    Connection(ConnectionEvent),
    Http(Box<HttpEvent>),
    Packet(PacketEvent),
    Closed(ClosedEvent),
    Tls(TlsEvent),
    Ws(WsEvent),
    Sse(SseEvent),
}

/// Discriminant of [`TrafficEvent`] without borrowing the payload.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TrafficEventKind {
    Connection,
    Http,
    Packet,
    Closed,
    Tls,
    Ws,
    Sse,
}

impl TrafficEventKind {
    pub fn as_str(self) -> &'static str {
        match self {
            TrafficEventKind::Connection => "connection",
            TrafficEventKind::Http => "http",
            TrafficEventKind::Packet => "packet",
            TrafficEventKind::Closed => "closed",
            TrafficEventKind::Tls => "tls",
            TrafficEventKind::Ws => "ws",
            TrafficEventKind::Sse => "sse",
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
            TrafficEvent::Ws(e) => &e.meta,
            TrafficEvent::Sse(e) => &e.meta,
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
            TrafficEvent::Ws(_) => TrafficEventKind::Ws,
            TrafficEvent::Sse(_) => TrafficEventKind::Sse,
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
///
/// No longer `Copy` since [`CaptureStats::events_by_kind`] owns a map; every
/// call site takes a reference or clones.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureStats {
    pub packets: u64,
    pub bytes: u64,
    /// Events dropped because a subscriber could not keep up (fail-open).
    pub dropped_events: u64,
    /// UDP 443 (QUIC) packets dropped to force a TCP fallback.
    #[serde(default)]
    pub quic_blocked: u64,
    /// UDP 443 (QUIC) packets left untouched (policy disabled, exempt proxy
    /// or unresolvable owner).
    #[serde(default)]
    pub quic_skipped: u64,
    /// Events the service event pump lagged behind and skipped.
    #[serde(default)]
    pub lag_skipped: u64,
    /// Events produced per kind (`connection`, `http`, `packet`, ...).
    #[serde(default)]
    pub events_by_kind: std::collections::BTreeMap<String, u64>,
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
                TrafficEvent::Http(Box::new(HttpEvent {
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
                    protocol: HttpProtocol::Http1,
                    stream_id: None,
                    tx: None,
                    replayed_from: None,
                    mocked: false,
                    engine: EngineKind::Mock,
                })),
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
    fn capture_stats_old_json_defaults_new_fields() {
        let old = r#"{"packets":3,"bytes":120,"dropped_events":1,"running":true}"#;
        let stats: CaptureStats = serde_json::from_str(old).unwrap();
        assert_eq!(stats.packets, 3);
        assert_eq!(stats.dropped_events, 1);
        assert_eq!(stats.quic_blocked, 0);
        assert_eq!(stats.quic_skipped, 0);
        assert_eq!(stats.lag_skipped, 0);
        assert!(stats.events_by_kind.is_empty());
        let mut roundtrip = stats.clone();
        roundtrip.quic_blocked = 2;
        roundtrip.quic_skipped = 4;
        roundtrip.lag_skipped = 5;
        roundtrip.events_by_kind.insert("http".into(), 7);
        let json = serde_json::to_string(&roundtrip).unwrap();
        let back: CaptureStats = serde_json::from_str(&json).unwrap();
        assert_eq!(back, roundtrip);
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
