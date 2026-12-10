//! Session aggregator: correlates ConnectionEstablished → TlsHandshake → HttpRequest/Response
//! into complete SessionDetail and publishes TrafficEvent to the event bus.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use flowlens_core::{
    models::{ConnectionKey, SessionId, TrafficEvent},
    session_store::{Query, QueryResult, SessionDetail, SessionStore, StoreError},
    EventBus,
};

/// Aggregates per-connection events into full sessions.
///
/// Keeps an in-memory map `ConnectionKey -> SessionDetail` and also writes
/// every incoming event to the `EventBus` for live subscribers.
pub struct SessionAggregator {
    store: Arc<dyn SessionStore>,
    bus: Arc<dyn EventBus>,
    /// Active sessions indexed by ConnectionKey.
    sessions: Arc<RwLock<HashMap<ConnectionKey, SessionDetail>>>,
    /// Reverse index: SessionId -> ConnectionKey
    id_to_conn: Arc<RwLock<HashMap<SessionId, ConnectionKey>>>,
}

impl SessionAggregator {
    pub fn new(store: Arc<dyn SessionStore>, bus: Arc<dyn EventBus>) -> Self {
        Self {
            store,
            bus,
            sessions: Arc::new(RwLock::new(HashMap::new())),
            id_to_conn: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    /// Ingest a single traffic event, update session state, and broadcast.
    /// Returns the newly assigned `SessionId` when a `ConnectionEstablished`
    /// event created a new session; `None` otherwise.
    pub fn ingest(&self, event: TrafficEvent) -> Option<SessionId> {
        // Broadcast to live subscribers first.
        let _ = self.bus.publish(event.clone());

        // Then update local session state.
        let mut sessions = self.sessions.write().unwrap();
        let mut id_to_conn = self.id_to_conn.write().unwrap();

        match event {
            TrafficEvent::ConnectionEstablished { conn, process } => {
                let id = SessionId(sessions.len() as u64 + 1);
                let detail = SessionDetail {
                    id: id.0,
                    conn: conn.clone(),
                    process,
                    tls: None,
                    http_request: None,
                    http_response: None,
                    websocket_frames: Vec::new(),
                    sse_events: Vec::new(),
                    grpc_calls: Vec::new(),
                    started_at: flowlens_core::models::now_micros(),
                    ended_at: None,
                    bytes_sent: 0,
                    bytes_received: 0,
                    timing: None,
                    ttfb_ms: 0,
                };
                sessions.insert(conn.clone(), detail);
                id_to_conn.insert(id, conn);
                Some(id)
            }

            TrafficEvent::TlsHandshake { conn, session } => {
                if let Some(detail) = sessions.get_mut(&conn) {
                    detail.tls = Some(session);
                    let now = flowlens_core::models::now_micros();
                    let timing = detail
                        .timing
                        .get_or_insert(flowlens_core::session_store::SessionTiming {
                            connection_started: detail.started_at,
                            dns_time: None,
                            tcp_time: None,
                            tls_completed: None,
                            request_completed: None,
                            response_completed: None,
                            connection_ended: None,
                        });
                    timing.tls_completed = Some(now);
                }
                None
            }

            TrafficEvent::HttpRequest { conn, request, .. } => {
                if let Some(detail) = sessions.get_mut(&conn) {
                    detail.http_request = Some(request);
                    let now = flowlens_core::models::now_micros();
                    let timing = detail
                        .timing
                        .get_or_insert(flowlens_core::session_store::SessionTiming {
                            connection_started: detail.started_at,
                            dns_time: None,
                            tcp_time: None,
                            tls_completed: None,
                            request_completed: None,
                            response_completed: None,
                            connection_ended: None,
                        });
                    timing.request_completed = Some(now);
                }
                None
            }

            TrafficEvent::HttpResponse { conn, response, .. } => {
                if let Some(detail) = sessions.get_mut(&conn) {
                    detail.http_response = Some(response.clone());
                    let now = flowlens_core::models::now_micros();
                    let timing = detail
                        .timing
                        .get_or_insert(flowlens_core::session_store::SessionTiming {
                            connection_started: detail.started_at,
                            dns_time: None,
                            tcp_time: None,
                            tls_completed: None,
                            request_completed: None,
                            response_completed: None,
                            connection_ended: None,
                        });
                    timing.response_completed = Some(now);
                    // TTFB: request timestamp → response timestamp (µs).
                    if let Some(req) = &detail.http_request {
                        let req_ts = req.timestamp.max(0) as u64;
                        let resp_ts = response.timestamp.max(0) as u64;
                        detail.ttfb_ms = resp_ts.saturating_sub(req_ts);
                    }
                }
                None
            }

            TrafficEvent::WebSocketFrame { conn, frame, .. } => {
                if let Some(detail) = sessions.get_mut(&conn) {
                    detail.websocket_frames.push(frame);
                }
                None
            }

            TrafficEvent::SseEvent { conn, event, .. } => {
                if let Some(detail) = sessions.get_mut(&conn) {
                    detail.sse_events.push(event);
                }
                None
            }

            TrafficEvent::GrpcCall { conn, call, .. } => {
                if let Some(detail) = sessions.get_mut(&conn) {
                    detail.grpc_calls.push(call);
                }
                None
            }

            TrafficEvent::ConnectionClosed { conn } => {
                if let Some(detail) = sessions.get_mut(&conn) {
                    detail.ended_at = Some(flowlens_core::models::now_micros());
                    let now = flowlens_core::models::now_micros();
                    let timing = detail
                        .timing
                        .get_or_insert(flowlens_core::session_store::SessionTiming {
                            connection_started: detail.started_at,
                            dns_time: None,
                            tcp_time: None,
                            tls_completed: None,
                            request_completed: None,
                            response_completed: None,
                            connection_ended: None,
                        });
                    timing.connection_ended = Some(now);
                }
                None
            }

            TrafficEvent::PacketReceived { .. } | TrafficEvent::CaptureDropped { .. } => {
                // Packets/drops don't map to a single session; ignore for aggregation.
                None
            }
        }
    }

    /// Persist all in-memory sessions to the backing store.
    pub fn flush(&self) -> Result<(), StoreError> {
        let sessions = self.sessions.read().unwrap();
        for detail in sessions.values() {
            self.store.append(TrafficEvent::ConnectionEstablished {
                conn: detail.conn.clone(),
                process: detail.process.clone(),
            })?;
            if let Some(tls) = &detail.tls {
                self.store.append(TrafficEvent::TlsHandshake {
                    conn: detail.conn.clone(),
                    session: tls.clone(),
                })?;
            }
            if let Some(req) = &detail.http_request {
                self.store.append(TrafficEvent::HttpRequest {
                    session_id: SessionId(detail.id),
                    conn: detail.conn.clone(),
                    request: req.clone(),
                })?;
            }
            if let Some(resp) = &detail.http_response {
                self.store.append(TrafficEvent::HttpResponse {
                    session_id: SessionId(detail.id),
                    conn: detail.conn.clone(),
                    response: resp.clone(),
                })?;
            }
            for frame in &detail.websocket_frames {
                self.store.append(TrafficEvent::WebSocketFrame {
                    session_id: SessionId(detail.id),
                    conn: detail.conn.clone(),
                    frame: frame.clone(),
                })?;
            }
            for sse in &detail.sse_events {
                self.store.append(TrafficEvent::SseEvent {
                    session_id: SessionId(detail.id),
                    conn: detail.conn.clone(),
                    event: sse.clone(),
                })?;
            }
            for call in &detail.grpc_calls {
                self.store.append(TrafficEvent::GrpcCall {
                    session_id: SessionId(detail.id),
                    conn: detail.conn.clone(),
                    call: call.clone(),
                })?;
            }
            if detail.ended_at.is_some() {
                self.store.append(TrafficEvent::ConnectionClosed {
                    conn: detail.conn.clone(),
                })?;
            }
        }
        Ok(())
    }

    /// Get a session by ID (looks up in-memory first, then falls back to store).
    pub fn get_session(&self, id: u64) -> Result<Option<SessionDetail>, StoreError> {
        // Check in-memory first
        {
            let id_to_conn = self.id_to_conn.read().unwrap();
            let sessions = self.sessions.read().unwrap();
            if let Some(conn) = id_to_conn.get(&SessionId(id)) {
                if let Some(detail) = sessions.get(conn) {
                    return Ok(Some(detail.clone()));
                }
            }
        }
        // Fall back to store
        self.store.get(id)
    }

    /// Query sessions with pagination and filters.
    pub fn query_sessions(&self, q: Query) -> Result<QueryResult, StoreError> {
        self.store.query(q)
    }

    /// Get count of active in-memory sessions.
    pub fn active_count(&self) -> usize {
        self.sessions.read().unwrap().len()
    }

    /// Clear in-memory state (store is NOT cleared).
    pub fn clear_memory(&self) {
        self.sessions.write().unwrap().clear();
        self.id_to_conn.write().unwrap().clear();
    }

    /// Clear all sessions from both memory and the backing store.
    pub fn clear(&self) -> Result<(), StoreError> {
        self.clear_memory();
        self.store.clear()
    }

    /// Ingest a complete `TrafficSession` into the aggregator.
    ///
    /// Expands the session into the individual `TrafficEvent`s that make up the
    /// full request/response lifecycle (`ConnectionEstablished`,
    /// `TlsHandshake`, `HttpRequest`, `HttpResponse`, `WebSocketFrame`,
    /// `SseEvent`, `GrpcCall`, `ConnectionClosed`) so that import commands can
    /// restore complete sessions rather than just the connection record
    /// (task 6).
    pub fn ingest_session(&self, session: &flowlens_core::models::TrafficSession) {
        // Connection established.
        self.ingest(flowlens_core::models::TrafficEvent::ConnectionEstablished {
            conn: session.conn.clone(),
            process: session.process.clone(),
        });

        if let Some(tls) = &session.tls {
            self.ingest(flowlens_core::models::TrafficEvent::TlsHandshake {
                conn: session.conn.clone(),
                session: tls.clone(),
            });
        }

        if let Some(req) = &session.http_request {
            self.ingest(flowlens_core::models::TrafficEvent::HttpRequest {
                session_id: session.session_id,
                conn: session.conn.clone(),
                request: req.clone(),
            });
        }

        if let Some(resp) = &session.http_response {
            self.ingest(flowlens_core::models::TrafficEvent::HttpResponse {
                session_id: session.session_id,
                conn: session.conn.clone(),
                response: resp.clone(),
            });
        }

        for frame in &session.websocket_frames {
            self.ingest(flowlens_core::models::TrafficEvent::WebSocketFrame {
                session_id: session.session_id,
                conn: session.conn.clone(),
                frame: frame.clone(),
            });
        }

        for event in &session.sse_events {
            self.ingest(flowlens_core::models::TrafficEvent::SseEvent {
                session_id: session.session_id,
                conn: session.conn.clone(),
                event: event.clone(),
            });
        }

        if let Some(call) = &session.grpc_call {
            self.ingest(flowlens_core::models::TrafficEvent::GrpcCall {
                session_id: session.session_id,
                conn: session.conn.clone(),
                call: call.clone(),
            });
        }

        if session.ended_at.is_some() {
            self.ingest(flowlens_core::models::TrafficEvent::ConnectionClosed {
                conn: session.conn.clone(),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flowlens_core::{
        event_bus::BroadcastEventBus,
        models::{
            ConnectionKey, HttpRequest, HttpVersion, MatchQuality, ProcessArch, ProcessInfo,
            TlsSession, TransportProtocol,
        },
        session_store::RingStore,
    };

    fn make_conn() -> ConnectionKey {
        ConnectionKey {
            src_addr: "127.0.0.1:12345".parse().unwrap(),
            dst_addr: "8.8.8.8:443".parse().unwrap(),
            protocol: TransportProtocol::Tcp,
            connection_id: 1,
            timestamp: 0,
            interface_guid: None,
        }
    }

    fn make_process() -> ProcessInfo {
        ProcessInfo {
            pid: 1234,
            name: "test.exe".into(),
            exe_path: None,
            user_sid: "S-1-5-21".into(),
            arch: ProcessArch::X64,
            match_quality: MatchQuality::Heuristic,
        }
    }

    #[test]
    fn test_aggregator_ingest_connection() {
        let store = Arc::new(RingStore::new(100));
        let bus = Arc::new(BroadcastEventBus::new(16));
        let agg = SessionAggregator::new(store, bus);

        let conn = make_conn();
        let proc = make_process();

        agg.ingest(TrafficEvent::ConnectionEstablished {
            conn: conn.clone(),
            process: proc.clone(),
        });

        assert_eq!(agg.active_count(), 1);
    }

    #[test]
    fn test_aggregator_ingest_tls() {
        let store = Arc::new(RingStore::new(100));
        let bus = Arc::new(BroadcastEventBus::new(16));
        let agg = SessionAggregator::new(store, bus);

        let conn = make_conn();
        let proc = make_process();

        agg.ingest(TrafficEvent::ConnectionEstablished {
            conn: conn.clone(),
            process: proc,
        });

        agg.ingest(TrafficEvent::TlsHandshake {
            conn: conn.clone(),
            session: TlsSession {
                server_name: Some("example.com".into()),
                tls_version: flowlens_core::models::TlsVersion::Tls12,
                cipher_suite: "TLS_AES_256_GCM_SHA384".into(),
                alpn: Some("h2".into()),
                client_hello: None,
                server_hello: None,
                master_secret: None,
            },
        });

        let sessions = agg.sessions.read().unwrap();
        let detail = sessions.get(&conn).unwrap();
        assert!(detail.tls.is_some());
        assert_eq!(
            detail.tls.as_ref().unwrap().server_name,
            Some("example.com".into())
        );
    }

    #[test]
    fn test_aggregator_ingest_http() {
        let store = Arc::new(RingStore::new(100));
        let bus = Arc::new(BroadcastEventBus::new(16));
        let agg = SessionAggregator::new(store, bus);

        let conn = make_conn();
        let proc = make_process();

        agg.ingest(TrafficEvent::ConnectionEstablished {
            conn: conn.clone(),
            process: proc,
        });

        let req = HttpRequest {
            method: "GET".into(),
            url: "https://example.com/".into(),
            path: "/".into(),
            request_line_version: HttpVersion::Http11,
            headers: vec![("host".into(), "example.com".into())],
            body: None,
            body_size: 0,
            timestamp: 0,
        };
        agg.ingest(TrafficEvent::HttpRequest {
            session_id: SessionId(1),
            conn: conn.clone(),
            request: req.clone(),
        });

        let sessions = agg.sessions.read().unwrap();
        let detail = sessions.get(&conn).unwrap();
        assert!(detail.http_request.is_some());
        assert_eq!(detail.http_request.as_ref().unwrap().method, "GET");
    }

    #[test]
    fn test_aggregator_concurrent_stream_isolation() {
        // 并发 ingest 多个独立连接，各流 session_id 互不混淆，互不污染。
        let store = Arc::new(RingStore::new(1000));
        let bus = Arc::new(BroadcastEventBus::new(16));
        let agg = Arc::new(SessionAggregator::new(store, bus));

        let mut handles = vec![];
        for i in 0..20u64 {
            let agg = Arc::clone(&agg);
            let conn = ConnectionKey {
                src_addr: format!("127.0.0.1:{}", 10000 + i).parse().unwrap(),
                dst_addr: "142.250.80.46:443".parse().unwrap(),
                protocol: TransportProtocol::Tcp,
                connection_id: i,
                timestamp: 0,
                interface_guid: None,
            };
            let proc = make_process();
            handles.push(std::thread::spawn(move || {
                agg.ingest(TrafficEvent::ConnectionEstablished {
                    conn: conn.clone(),
                    process: proc.clone(),
                });
                conn
            }));
        }
        for h in handles {
            let conn = h.join().unwrap();
            let sessions = agg.sessions.read().unwrap();
            let detail = sessions.get(&conn).unwrap();
            assert_eq!(detail.conn.connection_id, conn.connection_id);
        }
        assert_eq!(agg.active_count(), 20);
    }
}
