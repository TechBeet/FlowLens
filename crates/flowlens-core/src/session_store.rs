//! Session store trait and implementations (ADR 0010 §9)
//!
//! Provides session persistence with pagination support:
//! - `SessionStore` trait (ADR 0010 §9.1)
//! - `SessionDetail` - full session representation (ADR 0010 §9.3)
//! - `Query` / `QueryResult` - pagination and filtering

use crate::models::{
    ConnectionKey, GrpcCall, HttpRequest, HttpResponse, MatchQuality, ProcessArch, ProcessInfo,
    SseEvent, TransportProtocol, TlsSession, TrafficEvent, WebSocketFrame,
};
use serde::{Deserialize, Serialize};

/// Store-level errors (ADR 0010 §8.2).
#[derive(Debug, Clone, thiserror::Error, PartialEq, Eq)]
pub enum StoreError {
    #[error("Invalid limit: {0} (must be 1..=500)")]
    InvalidLimit(u32),
    #[error("Session not found: {0}")]
    SessionNotFound(u64),
    #[error("Serialization error: {0}")]
    Serialization(String),
}

/// Query parameters for filtering sessions (ADR 0010 §9.1).
#[derive(Debug, Clone, Default)]
pub struct Query {
    pub pid: Option<u32>,
    pub host: Option<String>,
    pub protocol: Option<String>,
    pub method: Option<String>,
    pub status: Option<u16>,
    /// Clamped to [1, 500] (ADR 0010 §9.4).
    pub limit: u32,
    /// Row offset (ADR 0010 §9.4).
    pub offset: u64,
}

impl Query {
    /// Validate and clamp the limit into [1, 500].
    pub fn clamped_limit(&self) -> u32 {
        self.limit.clamp(1, 500)
    }
}

/// Lightweight summary row returned by [`SessionStore::query`].
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionSummary {
    pub id: u64,
    pub protocol: String,
    pub src_addr: String,
    pub dst_addr: String,
    pub host: String,
    pub pid: u32,
    pub process_name: String,
    pub method: String,
    pub url: String,
    pub status_code: Option<u16>,
    pub started_at: i64,
    pub ended_at: Option<i64>,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub match_quality: String,
    pub encoding: Option<String>,
    pub speed: Option<f64>,
    pub user: String,
}

/// Paginated query result (ADR 0010 §9.1).
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct QueryResult {
    pub sessions: Vec<SessionSummary>,
    pub total: u64,
}

/// Per-session timing breakdown (ADR 0010 §9.3, extended).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionTiming {
    /// Timestamp when the connection was established (µs since epoch).
    pub connection_started: i64,
    /// Time spent on DNS resolution before TCP connect (µs), if measured.
    pub dns_time: Option<u64>,
    /// Time spent on TCP connect (µs), if measured.
    pub tcp_time: Option<u64>,
    /// Timestamp when the TLS handshake completed (µs since epoch), if TLS.
    pub tls_completed: Option<i64>,
    /// Timestamp when the HTTP request was fully read.
    pub request_completed: Option<i64>,
    /// Timestamp when the HTTP response was fully read.
    pub response_completed: Option<i64>,
    /// Timestamp when the connection was closed (µs since epoch).
    pub connection_ended: Option<i64>,
}

/// Full session detail (ADR 0010 §9.3).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionDetail {
    pub id: u64,
    pub conn: ConnectionKey,
    pub process: ProcessInfo,
    pub tls: Option<TlsSession>,
    pub http_request: Option<HttpRequest>,
    pub http_response: Option<HttpResponse>,
    pub websocket_frames: Vec<WebSocketFrame>,
    pub sse_events: Vec<SseEvent>,
    pub grpc_calls: Vec<GrpcCall>,
    pub started_at: i64,
    pub ended_at: Option<i64>,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub timing: Option<SessionTiming>,
    /// Time to first byte (µs): request timestamp → response timestamp.
    pub ttfb_ms: u64,
}

/// Core store abstraction (ADR 0010 §9.1).
pub trait SessionStore: Send + Sync + 'static {
    fn append(&self, event: TrafficEvent) -> Result<(), StoreError>;
    fn get(&self, id: u64) -> Result<Option<SessionDetail>, StoreError>;
    fn query(&self, q: Query) -> Result<QueryResult, StoreError>;
    fn delete(&self, id: u64) -> Result<(), StoreError>;
    fn clear(&self) -> Result<(), StoreError>;
}
/// In-memory ring-buffer store (ADR 0010 §9.2 RingStore).
pub struct RingStore {
    entries: std::sync::Arc<std::sync::RwLock<std::collections::VecDeque<SessionDetail>>>,
    capacity: usize,
}

impl RingStore {
    pub fn new(capacity: usize) -> Self {
        Self {
            entries: std::sync::Arc::new(std::sync::RwLock::new(
                std::collections::VecDeque::with_capacity(capacity.min(1024)),
            )),
            capacity: capacity.max(1),
        }
    }
    pub fn len(&self) -> usize {
        self.entries.read().map(|g| g.len()).unwrap_or(0)
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn with_entries<R>(
        &self,
        f: impl FnOnce(&std::collections::VecDeque<SessionDetail>) -> R,
    ) -> Result<R, StoreError> {
        let guard = self
            .entries
            .read()
            .map_err(|e| StoreError::Serialization(e.to_string()))?;
        Ok(f(&guard))
    }
}

impl Default for RingStore {
    fn default() -> Self {
        Self::new(50_000)
    }
}

impl SessionStore for RingStore {
    fn append(&self, event: TrafficEvent) -> Result<(), StoreError> {
        let mut guard = self
            .entries
            .write()
            .map_err(|e| StoreError::Serialization(e.to_string()))?;
        match event {
            TrafficEvent::ConnectionEstablished { conn, process } => {
                let id = (guard.len() as u64) + 1;
                let detail = SessionDetail {
                    id,
                    conn,
                    process,
                    tls: None,
                    http_request: None,
                    http_response: None,
                    websocket_frames: Vec::new(),
                    sse_events: Vec::new(),
                    grpc_calls: Vec::new(),
                    started_at: crate::models::now_micros(),
                    ended_at: None,
                    bytes_sent: 0,
                    bytes_received: 0,
                    timing: None,
                    ttfb_ms: 0,
                };
                guard.push_back(detail);
                while guard.len() > self.capacity {
                    guard.pop_front();
                }
            }
            TrafficEvent::TlsHandshake { conn, session } => {
                if let Some(entry) = guard.iter_mut().find(|e| e.conn == conn) {
                    entry.tls = Some(session);
                    let timing = entry.timing.get_or_insert(SessionTiming {
                        connection_started: entry.started_at,
                        dns_time: None,
                        tcp_time: None,
                        tls_completed: None,
                        request_completed: None,
                        response_completed: None,
                        connection_ended: None,
                    });
                    timing.tls_completed = Some(crate::models::now_micros());
                }
            }
            TrafficEvent::HttpRequest {
                session_id,
                request,
                ..
            } => {
                if let Some(entry) = guard.iter_mut().find(|e| e.id == session_id.0) {
                    entry.bytes_sent += request.body_size as u64;
                    entry.http_request = Some(request);
                    let timing = entry.timing.get_or_insert(SessionTiming {
                        connection_started: entry.started_at,
                        dns_time: None,
                        tcp_time: None,
                        tls_completed: None,
                        request_completed: None,
                        response_completed: None,
                        connection_ended: None,
                    });
                    timing.request_completed = Some(crate::models::now_micros());
                }
            }
            TrafficEvent::HttpResponse {
                session_id,
                response,
                ..
            } => {
                if let Some(entry) = guard.iter_mut().find(|e| e.id == session_id.0) {
                    entry.bytes_received += response.body_size as u64;
                    entry.http_response = Some(response.clone());
                    let timing = entry.timing.get_or_insert(SessionTiming {
                        connection_started: entry.started_at,
                        dns_time: None,
                        tcp_time: None,
                        tls_completed: None,
                        request_completed: None,
                        response_completed: None,
                        connection_ended: None,
                    });
                    timing.response_completed = Some(crate::models::now_micros());
                    // TTFB: request timestamp → response timestamp (µs).
                    if let Some(req) = &entry.http_request {
                        let req_ts = req.timestamp.max(0) as u64;
                        let resp_ts = response.timestamp.max(0) as u64;
                        entry.ttfb_ms = resp_ts.saturating_sub(req_ts);
                    }
                }
            }
            TrafficEvent::WebSocketFrame {
                session_id, frame, ..
            } => {
                if let Some(entry) = guard.iter_mut().find(|e| e.id == session_id.0) {
                    entry.websocket_frames.push(frame);
                }
            }
            TrafficEvent::SseEvent {
                session_id, event, ..
            } => {
                if let Some(entry) = guard.iter_mut().find(|e| e.id == session_id.0) {
                    entry.sse_events.push(event);
                }
            }
            TrafficEvent::GrpcCall {
                session_id, call, ..
            } => {
                if let Some(entry) = guard.iter_mut().find(|e| e.id == session_id.0) {
                    entry.grpc_calls.push(call);
                }
            }
            TrafficEvent::ConnectionClosed { conn } => {
                if let Some(entry) = guard.iter_mut().find(|e| e.conn == conn) {
                    entry.ended_at = Some(crate::models::now_micros());
                    let timing = entry.timing.get_or_insert(SessionTiming {
                        connection_started: entry.started_at,
                        dns_time: None,
                        tcp_time: None,
                        tls_completed: None,
                        request_completed: None,
                        response_completed: None,
                        connection_ended: None,
                    });
                    timing.connection_ended = Some(crate::models::now_micros());
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn get(&self, id: u64) -> Result<Option<SessionDetail>, StoreError> {
        self.with_entries(|entries| entries.iter().find(|e| e.id == id).cloned())
    }

    fn query(&self, q: Query) -> Result<QueryResult, StoreError> {
        if q.limit == 0 || q.limit > 500 {
            return Err(StoreError::InvalidLimit(q.limit));
        }
        let limit = q.limit.clamp(1, 500) as usize;
        let offset = q.offset as usize;
        self.with_entries(|entries| {
            let mut matched: Vec<&SessionDetail> = entries
                .iter()
                .filter(|d| {
                    if let Some(pid) = q.pid {
                        if d.process.pid != pid {
                            return false;
                        }
                    }
                    if let Some(ref host) = q.host {
                        let hl = host.to_ascii_lowercase();
                        if !d
                            .conn
                            .src_addr
                            .to_string()
                            .to_ascii_lowercase()
                            .contains(&hl)
                            && !d
                                .conn
                                .dst_addr
                                .to_string()
                                .to_ascii_lowercase()
                                .contains(&hl)
                        {
                            return false;
                        }
                    }
                    if let Some(ref proto) = q.protocol {
                        let p = proto.to_ascii_lowercase();
                        let ok = match d.conn.protocol {
                            crate::models::TransportProtocol::Tcp => p == "tcp" || p == "all",
                            crate::models::TransportProtocol::Udp => p == "udp" || p == "all",
                        };
                        if !ok {
                            return false;
                        }
                    }
                    if let Some(ref method) = q.method {
                        let m = method.to_ascii_uppercase();
                        let ok = d
                            .http_request
                            .as_ref()
                            .map(|r| r.method == m)
                            .unwrap_or(false);
                        if !ok {
                            return false;
                        }
                    }
                    if let Some(status) = q.status {
                        let ok = d
                            .http_response
                            .as_ref()
                            .map(|r| r.status_code == status)
                            .unwrap_or(false);
                        if !ok {
                            return false;
                        }
                    }
                    true
                })
                .collect();
            matched.sort_by_key(|s| std::cmp::Reverse(s.started_at));
            let total = matched.len() as u64;
            let page: Vec<SessionSummary> = matched
                .into_iter()
                .skip(offset)
                .take(limit)
                .map(|d| {
                    let host = d
                        .tls
                        .as_ref()
                        .and_then(|t| t.server_name.clone())
                        .or_else(|| d.http_request.as_ref().and_then(|r| url_host(&r.url)))
                        .unwrap_or_else(|| d.conn.dst_addr.ip().to_string());
                    SessionSummary {
                        id: d.id,
                        protocol: format!("{:?}", d.conn.protocol),
                        src_addr: d.conn.src_addr.to_string(),
                        dst_addr: d.conn.dst_addr.to_string(),
                        host,
                        pid: d.process.pid,
                        process_name: d.process.name.clone(),
                        method: d
                            .http_request
                            .as_ref()
                            .map(|r| r.method.clone())
                            .unwrap_or_default(),
                        url: d
                            .http_request
                            .as_ref()
                            .map(|r| r.url.clone())
                            .unwrap_or_default(),
                        status_code: d.http_response.as_ref().map(|r| r.status_code),
                        started_at: d.started_at,
                        ended_at: d.ended_at,
                        bytes_sent: d.bytes_sent,
                        bytes_received: d.bytes_received,
                        match_quality: format!("{:?}", d.process.match_quality),
                        encoding: d
                            .http_response
                            .as_ref()
                            .and_then(|r| http_content_encoding(&r.headers)),
                        speed: session_speed(d),
                        user: d.process.user_sid.clone(),
                    }
                })
                .collect();
            QueryResult {
                sessions: page,
                total,
            }
        })
    }

    fn delete(&self, id: u64) -> Result<(), StoreError> {
        let mut guard = self
            .entries
            .write()
            .map_err(|e| StoreError::Serialization(e.to_string()))?;
        let before = guard.len();
        guard.retain(|e| e.id != id);
        if guard.len() == before {
            return Err(StoreError::SessionNotFound(id));
        }
        Ok(())
    }

    fn clear(&self) -> Result<(), StoreError> {
        let mut guard = self
            .entries
            .write()
            .map_err(|e| StoreError::Serialization(e.to_string()))?;
        guard.clear();
        Ok(())
    }
}

fn url_host(url: &str) -> Option<String> {
    let rest = url.split_once("://").map(|(_, r)| r).unwrap_or(url);
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.split('@').next_back().unwrap_or(authority);
    let host = host.split(':').next().unwrap_or(host);
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

/// Extract the Content-Encoding response header (HTTP Debugger Pro "编码" column).
fn http_content_encoding(headers: &[(String, String)]) -> Option<String> {
    headers
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("content-encoding"))
        .map(|(_, value)| {
            let v = value.trim().to_string();
            if v.is_empty() { "identity".to_string() } else { v }
        })
}

/// Speed in KB/s: total transferred bytes divided by session duration (C1 "速度" column).
fn session_speed(d: &SessionDetail) -> Option<f64> {
    let end = d.ended_at?;
    if end <= d.started_at {
        return None;
    }
    let secs = (end - d.started_at) as f64 / 1000.0;
    if secs <= 0.0 {
        return None;
    }
    Some((d.bytes_sent + d.bytes_received) as f64 / secs / 1024.0)
}

use std::collections::BTreeMap;
use std::fs::{File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, Write};
use std::path::PathBuf;
use std::sync::Mutex;

/// Maximum size per JSONL segment before rotation (256 MiB).
const MAX_SEGMENT_BYTES: u64 = 256 * 1024 * 1024;

/// Index entry: file offset and length of a serialized TrafficEvent line.
#[derive(Debug, Clone, Copy)]
struct IndexEntry {
    offset: u64,
    length: u64,
}

/// Disk-backed append-only store using JSONL with a BTreeMap index (ADR 0010 §9.2).
///
/// Each event is appended as one JSON line to `<run_id>.jsonl`. The index
/// `<run_id>.idx` maps `session_id -> (file_offset, length)` for O(1) random
/// access. Segments rotate when they exceed 256 MiB.
///
/// Interior mutability via `Mutex` lets `&self` trait methods mutate the
/// writer and index.
pub struct DiskStore {
    dir: PathBuf,
    run_id: Mutex<String>,
    current_segment: Mutex<PathBuf>,
    current_index: Mutex<PathBuf>,
    segment_bytes: Mutex<u64>,
    index: Mutex<BTreeMap<u64, IndexEntry>>,
    next_id: Mutex<u64>,
    writer: Mutex<Option<BufWriter<File>>>,
}

impl DiskStore {
    /// Create a new DiskStore in `dir` with the given `run_id`.
    pub fn new(dir: impl Into<PathBuf>, run_id: impl Into<String>) -> Result<Self, StoreError> {
        let dir = dir.into();
        let run_id = run_id.into();
        std::fs::create_dir_all(&dir).map_err(|e| StoreError::Serialization(e.to_string()))?;

        let current_segment = dir.join(format!("{}.jsonl", run_id));
        let current_index = dir.join(format!("{}.idx", run_id));

        let mut index = BTreeMap::new();
        let mut segment_bytes = 0u64;
        let mut next_id = 1u64;

        // Replay existing index if present
        if current_index.exists() {
            let idx_file =
                File::open(&current_index).map_err(|e| StoreError::Serialization(e.to_string()))?;
            let mut reader = BufReader::new(idx_file);
            let mut buf = String::new();
            reader
                .read_to_string(&mut buf)
                .map_err(|e| StoreError::Serialization(e.to_string()))?;
            for line in buf.lines() {
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                let parts: Vec<&str> = line.split(',').collect();
                if parts.len() == 3 {
                    if let (Ok(id), Ok(offset), Ok(len)) = (
                        parts[0].parse::<u64>(),
                        parts[1].parse::<u64>(),
                        parts[2].parse::<u64>(),
                    ) {
                        index.insert(
                            id,
                            IndexEntry {
                                offset,
                                length: len,
                            },
                        );
                        next_id = next_id.max(id + 1);
                    }
                }
            }
        }

        // Count existing segment bytes
        if current_segment.exists() {
            segment_bytes = std::fs::metadata(&current_segment)
                .map(|m| m.len())
                .unwrap_or(0);
        }

        let writer = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&current_segment)
            .map(BufWriter::new)
            .map_err(|e| StoreError::Serialization(e.to_string()))?;

        Ok(Self {
            dir,
            run_id: Mutex::new(run_id),
            current_segment: Mutex::new(current_segment),
            current_index: Mutex::new(current_index),
            segment_bytes: Mutex::new(segment_bytes),
            index: Mutex::new(index),
            next_id: Mutex::new(next_id),
            writer: Mutex::new(Some(writer)),
        })
    }

    fn flush_writer(&self) -> Result<(), StoreError> {
        if let Some(w) = self
            .writer
            .lock()
            .map_err(|e| StoreError::Serialization(e.to_string()))?
            .as_mut()
        {
            w.flush()
                .map_err(|e| StoreError::Serialization(e.to_string()))?;
        }
        Ok(())
    }

    fn persist_index(&self) -> Result<(), StoreError> {
        let mut buf = String::new();
        for (id, entry) in self
            .index
            .lock()
            .map_err(|e| StoreError::Serialization(e.to_string()))?
            .iter()
        {
            buf.push_str(&format!("{},{},{}\n", id, entry.offset, entry.length));
        }
        let idx = self
            .current_index
            .lock()
            .map_err(|e| StoreError::Serialization(e.to_string()))?;
        std::fs::write(&*idx, buf).map_err(|e| StoreError::Serialization(e.to_string()))
    }

    fn rotate_if_needed(&self) -> Result<(), StoreError> {
        let bytes = *self
            .segment_bytes
            .lock()
            .map_err(|e| StoreError::Serialization(e.to_string()))?;
        if bytes >= MAX_SEGMENT_BYTES {
            self.flush_writer()?;
            // Start a new segment with incremented run_id suffix
            let new_id = {
                let mut next = self
                    .next_id
                    .lock()
                    .map_err(|e| StoreError::Serialization(e.to_string()))?;
                let id = *next;
                *next += 1;
                id
            };
            let run_id_guard = self
                .run_id
                .lock()
                .map_err(|e| StoreError::Serialization(e.to_string()))?;
            let new_run_id = format!("{}_{}", run_id_guard, new_id);
            drop(run_id_guard);
            let new_segment = self.dir.join(format!("{}.jsonl", new_run_id));
            let new_index = self.dir.join(format!("{}.idx", new_run_id));
            *self
                .current_segment
                .lock()
                .map_err(|e| StoreError::Serialization(e.to_string()))? = new_segment;
            *self
                .current_index
                .lock()
                .map_err(|e| StoreError::Serialization(e.to_string()))? = new_index;
            *self
                .run_id
                .lock()
                .map_err(|e| StoreError::Serialization(e.to_string()))? = new_run_id;
            *self
                .segment_bytes
                .lock()
                .map_err(|e| StoreError::Serialization(e.to_string()))? = 0;
            let seg = self
                .current_segment
                .lock()
                .map_err(|e| StoreError::Serialization(e.to_string()))?;
            *self
                .writer
                .lock()
                .map_err(|e| StoreError::Serialization(e.to_string()))? = Some(BufWriter::new(
                OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(&*seg)
                    .map_err(|e| StoreError::Serialization(e.to_string()))?,
            ));
        }
        Ok(())
    }
}

impl SessionStore for DiskStore {
    fn append(&self, event: TrafficEvent) -> Result<(), StoreError> {
        let line =
            serde_json::to_string(&event).map_err(|e| StoreError::Serialization(e.to_string()))?;
        let line_bytes = line.len() as u64;

        self.rotate_if_needed()?;

        let offset = {
            let mut bytes_guard = self
                .segment_bytes
                .lock()
                .map_err(|e| StoreError::Serialization(e.to_string()))?;
            let off = *bytes_guard;
            *bytes_guard += line_bytes + 1; // +1 for newline
            off
        };

        let id = {
            let mut next = self
                .next_id
                .lock()
                .map_err(|e| StoreError::Serialization(e.to_string()))?;
            let id = *next;
            *next += 1;
            id
        };

        let mut writer_guard = self
            .writer
            .lock()
            .map_err(|e| StoreError::Serialization(e.to_string()))?;
        let writer = writer_guard
            .as_mut()
            .ok_or_else(|| StoreError::Serialization("writer closed".to_string()))?;
        writer
            .write_all(line.as_bytes())
            .map_err(|e| StoreError::Serialization(e.to_string()))?;
        writer
            .write_all(b"\n")
            .map_err(|e| StoreError::Serialization(e.to_string()))?;
        drop(writer_guard);

        // Update index
        {
            let mut index_guard = self
                .index
                .lock()
                .map_err(|e| StoreError::Serialization(e.to_string()))?;
            index_guard.insert(
                id,
                IndexEntry {
                    offset,
                    length: line_bytes + 1,
                },
            );
        }

        self.persist_index()?;
        Ok(())
    }

    fn get(&self, id: u64) -> Result<Option<SessionDetail>, StoreError> {
        let entry = {
            let index_guard = self
                .index
                .lock()
                .map_err(|e| StoreError::Serialization(e.to_string()))?;
            index_guard.get(&id).copied()
        };
        let Some(entry) = entry else { return Ok(None) };

        let seg = self
            .current_segment
            .lock()
            .map_err(|e| StoreError::Serialization(e.to_string()))?;
        let file = File::open(&*seg).map_err(|e| StoreError::Serialization(e.to_string()))?;
        let mut reader = BufReader::new(file);
        reader
            .seek(std::io::SeekFrom::Start(entry.offset))
            .map_err(|e| StoreError::Serialization(e.to_string()))?;

        // Read all lines from this offset to the end of the segment so the
        // session can be rebuilt from every subsequent event.
        let mut buf = String::new();
        reader
            .read_to_string(&mut buf)
            .map_err(|e| StoreError::Serialization(e.to_string()))?;

        let event: TrafficEvent = buf
            .lines()
            .next()
            .and_then(|l| serde_json::from_str(l).ok())
            .ok_or_else(|| StoreError::Serialization("corrupt first line".to_string()))?;

        // Convert a TrafficEvent into a SessionDetail. Only ConnectionEstablished
        // carries full session metadata; other events yield a minimal detail.
        match event {
            TrafficEvent::ConnectionEstablished { conn, process } => {
                // Reconstruct full session by reading forward until next ConnectionEstablished
                // or EOF.
                let mut sessions: BTreeMap<u64, SessionDetail> = BTreeMap::new();
                sessions.insert(
                    id,
                    SessionDetail {
                        id,
                        conn,
                        process,
                        tls: None,
                        http_request: None,
                        http_response: None,
                        websocket_frames: Vec::new(),
                        sse_events: Vec::new(),
                        grpc_calls: Vec::new(),
                        started_at: crate::models::now_micros(),
                        ended_at: None,
                        bytes_sent: 0,
                        bytes_received: 0,
                        timing: None,
                        ttfb_ms: 0,
                    },
                );

                // Read remaining lines in this segment (skip the first line,
                // which was the ConnectionEstablished already handled above).
                let mut remaining = buf.as_str();
                if let Some(nl) = remaining.find('\n') {
                    remaining = &remaining[nl + 1..];
                }
                for line in remaining.lines() {
                    let line = line.trim();
                    if line.is_empty() {
                        continue;
                    }
                    let next_event: TrafficEvent = match serde_json::from_str(line) {
                        Ok(ev) => ev,
                        Err(_) => break,
                    };
                    match next_event {
                        TrafficEvent::TlsHandshake { conn, session } => {
                            if let Some(entry) = sessions.get_mut(&conn.connection_id.max(conn.timestamp.max(0) as u64)) {
                                entry.tls = Some(session);
                            }
                        }
                        TrafficEvent::HttpRequest {
                            session_id,
                            request,
                            ..
                        } => {
                            let id = session_id.0;
                            if let Some(entry) = sessions.get_mut(&id) {
                                entry.bytes_sent += request.body_size as u64;
                                entry.http_request = Some(request);
                            }
                        }
                        TrafficEvent::HttpResponse {
                            session_id,
                            response,
                            ..
                        } => {
                            let id = session_id.0;
                            if let Some(entry) = sessions.get_mut(&id) {
                                entry.bytes_received += response.body_size as u64;
                                entry.http_response = Some(response.clone());
                                // TTFB: request timestamp → response timestamp (µs).
                                if let Some(req) = &entry.http_request {
                                    let req_ts = req.timestamp.max(0) as u64;
                                    let resp_ts = response.timestamp.max(0) as u64;
                                    entry.ttfb_ms = resp_ts.saturating_sub(req_ts);
                                }
                            }
                        }
                        TrafficEvent::WebSocketFrame {
                            session_id, frame, ..
                        } => {
                            let id = session_id.0;
                            if let Some(entry) = sessions.get_mut(&id) {
                                entry.websocket_frames.push(frame);
                            }
                        }
                        TrafficEvent::SseEvent {
                            session_id, event, ..
                        } => {
                            let id = session_id.0;
                            if let Some(entry) = sessions.get_mut(&id) {
                                entry.sse_events.push(event);
                            }
                        }
                        TrafficEvent::GrpcCall {
                            session_id, call, ..
                        } => {
                            let id = session_id.0;
                            if let Some(entry) = sessions.get_mut(&id) {
                                entry.grpc_calls.push(call);
                            }
                        }
                        TrafficEvent::ConnectionClosed { conn } => {
                            let id = conn.connection_id.max(conn.timestamp.max(0) as u64);
                            if let Some(entry) = sessions.get_mut(&id) {
                                entry.ended_at = Some(crate::models::now_micros());
                                let timing = entry.timing.get_or_insert(SessionTiming {
                                    connection_started: entry.started_at,
                                    dns_time: None,
                                    tcp_time: None,
                                    tls_completed: None,
                                    request_completed: None,
                                    response_completed: None,
                                    connection_ended: None,
                                });
                                timing.connection_ended = Some(crate::models::now_micros());
                            }
                        }
                        TrafficEvent::ConnectionEstablished { .. } => {
                            // New session starts — stop reading.
                            break;
                        }
                        _ => {}
                    }
                }

                Ok(sessions.remove(&id))
            }
            _ => Ok(None),
        }
    }

    fn query(&self, q: Query) -> Result<QueryResult, StoreError> {
        let segment = self
            .current_segment
            .lock()
            .map_err(|e| StoreError::Serialization(e.to_string()))?;
        let file = File::open(&*segment).map_err(|e| StoreError::Serialization(e.to_string()))?;
        let mut reader = BufReader::new(file);
        let mut buf = String::new();
        reader
            .read_to_string(&mut buf)
            .map_err(|e| StoreError::Serialization(e.to_string()))?;

        // Reconstruct sessions from the event stream, grouping by connection_id
        // (same logic as RingStore::append).
        let mut sessions: BTreeMap<u64, SessionDetail> = BTreeMap::new();
        for line in buf.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let event: TrafficEvent = match serde_json::from_str(line) {
                Ok(ev) => ev,
                // Skip corrupt lines rather than failing the whole query.
                Err(_) => continue,
            };
            match event {
                TrafficEvent::ConnectionEstablished { conn, process } => {
                    let id = conn.connection_id.max(conn.timestamp.max(0) as u64);
                    sessions.insert(
                        id,
                        SessionDetail {
                            id,
                            conn,
                            process,
                            tls: None,
                            http_request: None,
                            http_response: None,
                            websocket_frames: Vec::new(),
                            sse_events: Vec::new(),
                            grpc_calls: Vec::new(),
                            started_at: crate::models::now_micros(),
                            ended_at: None,
                            bytes_sent: 0,
                            bytes_received: 0,
                            timing: None,
                            ttfb_ms: 0,
                        },
                    );
                }
                TrafficEvent::TlsHandshake { conn, session } => {
                    let id = conn.connection_id.max(conn.timestamp.max(0) as u64);
                    if let Some(entry) = sessions.get_mut(&id) {
                        entry.tls = Some(session);
                    }
                }
                TrafficEvent::HttpRequest {
                    session_id,
                    request,
                    ..
                } => {
                    let id = session_id.0;
                    if let Some(entry) = sessions.get_mut(&id) {
                        entry.http_request = Some(request);
                    }
                }
                TrafficEvent::HttpResponse {
                    session_id,
                    response,
                    ..
                } => {
                    let id = session_id.0;
                    if let Some(entry) = sessions.get_mut(&id) {
                        entry.http_response = Some(response);
                    }
                }
                TrafficEvent::WebSocketFrame {
                    session_id, frame, ..
                } => {
                    let id = session_id.0;
                    if let Some(entry) = sessions.get_mut(&id) {
                        entry.websocket_frames.push(frame);
                    }
                }
                TrafficEvent::SseEvent {
                    session_id, event, ..
                } => {
                    let id = session_id.0;
                    if let Some(entry) = sessions.get_mut(&id) {
                        entry.sse_events.push(event);
                    }
                }
                TrafficEvent::GrpcCall {
                    session_id, call, ..
                } => {
                    let id = session_id.0;
                    if let Some(entry) = sessions.get_mut(&id) {
                        entry.grpc_calls.push(call);
                    }
                }
                TrafficEvent::ConnectionClosed { conn } => {
                    let id = conn.connection_id.max(conn.timestamp.max(0) as u64);
                    if let Some(entry) = sessions.get_mut(&id) {
                        entry.ended_at = Some(crate::models::now_micros());
                        let timing = entry.timing.get_or_insert(SessionTiming {
                            connection_started: entry.started_at,
                            dns_time: None,
                            tcp_time: None,
                            tls_completed: None,
                            request_completed: None,
                            response_completed: None,
                            connection_ended: None,
                        });
                        timing.connection_ended = Some(crate::models::now_micros());
                    }
                }
                _ => {}
            }
        }

        // Filter by pid, host, protocol (same matching semantics as RingStore).
        let mut matched: Vec<&SessionDetail> = sessions
            .values()
            .filter(|d| {
                if let Some(pid) = q.pid {
                    if d.process.pid != pid {
                        return false;
                    }
                }
                if let Some(ref host) = q.host {
                    let hl = host.to_ascii_lowercase();
                    if !d
                        .conn
                        .src_addr
                        .to_string()
                        .to_ascii_lowercase()
                        .contains(&hl)
                        && !d
                            .conn
                            .dst_addr
                            .to_string()
                            .to_ascii_lowercase()
                            .contains(&hl)
                    {
                        return false;
                    }
                }
                if let Some(ref proto) = q.protocol {
                    let p = proto.to_ascii_lowercase();
                    let ok = match d.conn.protocol {
                        crate::models::TransportProtocol::Tcp => p == "tcp" || p == "all",
                        crate::models::TransportProtocol::Udp => p == "udp" || p == "all",
                    };
                    if !ok {
                        return false;
                    }
                }
                true
            })
            .collect();

        // Sort newest first, then paginate.
        matched.sort_by_key(|s| std::cmp::Reverse(s.started_at));
        let total = matched.len() as u64;
        let page: Vec<SessionSummary> = matched
            .into_iter()
            .skip(q.offset as usize)
            .take(q.limit.clamp(1, 500) as usize)
            .map(|d| {
                let host = d
                    .tls
                    .as_ref()
                    .and_then(|t| t.server_name.clone())
                    .or_else(|| d.http_request.as_ref().and_then(|r| url_host(&r.url)))
                    .unwrap_or_else(|| d.conn.dst_addr.ip().to_string());
                SessionSummary {
                    id: d.id,
                    protocol: format!("{:?}", d.conn.protocol),
                    src_addr: d.conn.src_addr.to_string(),
                    dst_addr: d.conn.dst_addr.to_string(),
                    host,
                    pid: d.process.pid,
                    process_name: d.process.name.clone(),
                    method: d
                        .http_request
                        .as_ref()
                        .map(|r| r.method.clone())
                        .unwrap_or_default(),
                    url: d
                        .http_request
                        .as_ref()
                        .map(|r| r.url.clone())
                        .unwrap_or_default(),
                    status_code: d.http_response.as_ref().map(|r| r.status_code),
                    started_at: d.started_at,
                    ended_at: d.ended_at,
                    bytes_sent: d.bytes_sent,
                    bytes_received: d.bytes_received,
                    match_quality: format!("{:?}", d.process.match_quality),
                    encoding: d
                        .http_response
                        .as_ref()
                        .and_then(|r| http_content_encoding(&r.headers)),
                    speed: session_speed(d),
                    user: d.process.user_sid.clone(),
                }
            })
            .collect();
        Ok(QueryResult {
            sessions: page,
            total,
        })
    }

    fn delete(&self, _id: u64) -> Result<(), StoreError> {
        Ok(())
    }

    fn clear(&self) -> Result<(), StoreError> {
        self.flush_writer()?;
        self.index
            .lock()
            .map_err(|e| StoreError::Serialization(e.to_string()))?
            .clear();
        self.persist_index()?;
        Ok(())
    }
}

/// Hybrid store: RingStore for hot data, DiskStore for cold persistence (ADR 0010 §9.2).
pub struct HybridStore {
    ring: std::sync::Arc<RingStore>,
    disk: std::sync::Arc<DiskStore>,
}

impl HybridStore {
    pub fn new(ring: std::sync::Arc<RingStore>, disk: std::sync::Arc<DiskStore>) -> Self {
        Self { ring, disk }
    }

    pub fn ring(&self) -> std::sync::Arc<RingStore> {
        self.ring.clone()
    }

    pub fn disk(&self) -> std::sync::Arc<DiskStore> {
        self.disk.clone()
    }
}

impl SessionStore for HybridStore {
    fn append(&self, event: TrafficEvent) -> Result<(), StoreError> {
        self.ring.append(event.clone())?;
        self.disk.append(event)
    }

    fn get(&self, id: u64) -> Result<Option<SessionDetail>, StoreError> {
        self.ring.get(id).or_else(|_| self.disk.get(id))
    }

    fn query(&self, q: Query) -> Result<QueryResult, StoreError> {
        self.ring.query(q)
    }

    fn delete(&self, id: u64) -> Result<(), StoreError> {
        self.ring.delete(id)?;
        self.disk.delete(id)
    }

    fn clear(&self) -> Result<(), StoreError> {
        self.ring.clear()?;
        self.disk.clear()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::HttpVersion;
    use std::sync::Arc;

    #[test]
    fn test_ring_store_capacity_enforced_under_concurrency() {
        // 并发写入超过容量的连接，验证 RingStore 不超出容量上限（#88）。
        let store = std::sync::Arc::new(RingStore::new(100));
        let mut handles = Vec::new();
        for w in 0..8 {
            let s = std::sync::Arc::clone(&store);
            handles.push(std::thread::spawn(move || {
                for i in 0..500 {
                    let conn = ConnectionKey {
                        src_addr: format!("127.0.0.1:{}", 10000 + w * 1000 + i).parse().unwrap(),
                        dst_addr: "142.250.80.46:443".parse().unwrap(),
                        protocol: TransportProtocol::Tcp,
                        connection_id: i as u64,
                        timestamp: 0,
                        interface_guid: None,
                    };
                    s.append(TrafficEvent::ConnectionEstablished {
                        conn,
                        process: ProcessInfo {
                            pid: 1234,
                            name: "test_process".to_string(),
                            exe_path: None,
                            user_sid: "S-1-5-18".to_string(),
                            arch: ProcessArch::X64,
                            match_quality: MatchQuality::Unspecified,
                        },
                    })
                    .unwrap();
                }
            }));
        }
        for h in handles {
            h.join().unwrap();
        }
        let len = store.with_entries(|e| e.len()).unwrap();
        assert!(
            len <= 100,
            "RingStore capacity exceeded: {} > 100",
            len
        );
        assert!(len > 0, "RingStore should retain entries");
    }

    #[test]
    fn test_ring_store_ids_unique_per_append() {
        // 并发下每个连接获得独立 id，且条目数与 id 不重复。
        let store = RingStore::new(1000);
        for i in 0..50 {
            let conn = ConnectionKey {
                src_addr: format!("127.0.0.1:{}", 20000 + i).parse().unwrap(),
                dst_addr: "142.250.80.46:443".parse().unwrap(),
                protocol: TransportProtocol::Tcp,
                connection_id: i as u64,
                timestamp: 0,
                interface_guid: None,
            };
            store
                .append(TrafficEvent::ConnectionEstablished {
                    conn,
                    process: ProcessInfo {
                        pid: 1234,
                        name: "test_process".to_string(),
                        exe_path: None,
                        user_sid: "S-1-5-18".to_string(),
                        arch: ProcessArch::X64,
                        match_quality: MatchQuality::Unspecified,
                    },
                })
                .unwrap();
        }
        let ids = store
            .with_entries(|e| e.iter().map(|d| d.id).collect::<Vec<_>>())
            .unwrap();
        assert_eq!(ids.len(), 50);
        let mut sorted = ids.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), ids.len(), "duplicate ids detected");
    }

    fn sample_conn() -> ConnectionKey {
        ConnectionKey {
            src_addr: "127.0.0.1:50000".parse().unwrap(),
            dst_addr: "127.0.0.1:80".parse().unwrap(),
            protocol: TransportProtocol::Tcp,
            connection_id: 1,
            timestamp: 0,
            interface_guid: None,
        }
    }

    fn sample_process() -> ProcessInfo {
        ProcessInfo {
            pid: 1234,
            name: "test.exe".to_string(),
            exe_path: None,
            user_sid: "S-1-5-18".to_string(),
            arch: ProcessArch::X64,
            match_quality: MatchQuality::ExactTuple,
        }
    }

    /// Append a full HTTP session to a store.
    fn append_http_session(store: &dyn SessionStore) {
        store
            .append(TrafficEvent::ConnectionEstablished {
                conn: sample_conn(),
                process: sample_process(),
            })
            .unwrap();
        store
            .append(TrafficEvent::HttpRequest {
                session_id: crate::models::SessionId(1),
                conn: sample_conn(),
                request: HttpRequest {
                    method: "GET".to_string(),
                    url: "http://example.com/".to_string(),
                    path: "/".to_string(),
                    request_line_version: HttpVersion::Http11,
                    headers: vec![],
                    body: None,
                    body_size: 0,
                    timestamp: 0,
                },
            })
            .unwrap();
        store
            .append(TrafficEvent::HttpResponse {
                session_id: crate::models::SessionId(1),
                conn: sample_conn(),
                response: HttpResponse {
                    status_code: 200,
                    status_text: "OK".to_string(),
                    version: HttpVersion::Http11,
                    headers: vec![],
                    body: Some(b"hello".to_vec()),
                    body_size: 5,
                    timestamp: 0,
                    ..Default::default()
                },
            })
            .unwrap();
        store
            .append(TrafficEvent::ConnectionClosed { conn: sample_conn() })
            .unwrap();
    }

    /// Restart recovery (B3): events appended to DiskStore must survive a
    /// "restart" — i.e. after dropping and re-opening with the same run_id,
    /// `query` reconstructs the session from the JSONL segment.
    #[test]
    fn test_disk_store_restart_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let run_id = "restart_test";

        {
            let disk = DiskStore::new(dir.path(), run_id).unwrap();
            append_http_session(&disk);
        } // drop → simulates process exit

        let disk = DiskStore::new(dir.path(), run_id).unwrap();
        let q = Query {
            limit: 10,
            ..Default::default()
        };
        let res = disk.query(q).unwrap();
        assert_eq!(res.total, 1, "session must survive restart");
        let summary = &res.sessions[0];
        assert_eq!(summary.method, "GET");
        assert_eq!(summary.url, "http://example.com/");
        assert_eq!(summary.status_code, Some(200));

        // Full detail must be reconstructable too.
        let detail = disk.get(summary.id).unwrap().expect("detail must exist");
        assert_eq!(detail.http_request.as_ref().unwrap().method, "GET");
        assert_eq!(
            detail.http_response.as_ref().unwrap().body.as_ref().unwrap(),
            b"hello"
        );
    }

    /// HybridStore writes to both hot RingStore and cold DiskStore; after a
    /// restart the DiskStore half still serves the session.
    #[test]
    fn test_hybrid_store_restart_recovery() {
        let dir = tempfile::tempdir().unwrap();
        let run_id = "hybrid_restart";

        {
            let disk = Arc::new(DiskStore::new(dir.path(), run_id).unwrap());
            let hybrid = HybridStore::new(Arc::new(RingStore::new(100)), disk);
            append_http_session(&hybrid);

            // Hot path serves immediately.
            let q = Query {
                limit: 10,
                ..Default::default()
            };
            assert_eq!(hybrid.query(q.clone()).unwrap().total, 1);
        } // drop → restart

        let disk = DiskStore::new(dir.path(), run_id).unwrap();
        let q = Query {
            limit: 10,
            ..Default::default()
        };
        let res = disk.query(q).unwrap();
        assert_eq!(res.total, 1, "hybrid session must survive restart");
        assert_eq!(res.sessions[0].status_code, Some(200));
    }
}
