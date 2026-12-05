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
    pub fn ingest(&self, event: TrafficEvent) {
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
                };
                sessions.insert(conn.clone(), detail);
                id_to_conn.insert(id, conn);
            }

            TrafficEvent::TlsHandshake { conn, session } => {
                if let Some(detail) = sessions.get_mut(&conn) {
                    detail.tls = Some(session);
                }
            }

            TrafficEvent::HttpRequest { conn, request, .. } => {
                if let Some(detail) = sessions.get_mut(&conn) {
                    detail.http_request = Some(request);
                }
            }

            TrafficEvent::HttpResponse { conn, response, .. } => {
                if let Some(detail) = sessions.get_mut(&conn) {
                    detail.http_response = Some(response);
                }
            }

            TrafficEvent::WebSocketFrame { conn, frame, .. } => {
                if let Some(detail) = sessions.get_mut(&conn) {
                    detail.websocket_frames.push(frame);
                }
            }

            TrafficEvent::SseEvent { conn, event, .. } => {
                if let Some(detail) = sessions.get_mut(&conn) {
                    detail.sse_events.push(event);
                }
            }

            TrafficEvent::GrpcCall { conn, call, .. } => {
                if let Some(detail) = sessions.get_mut(&conn) {
                    detail.grpc_calls.push(call);
                }
            }

            TrafficEvent::ConnectionClosed { conn } => {
                if let Some(detail) = sessions.get_mut(&conn) {
                    detail.ended_at = Some(flowlens_core::models::now_micros());
                }
            }

            TrafficEvent::PacketReceived { .. } | TrafficEvent::CaptureDropped { .. } => {
                // Packets/drops don't map to a single session; ignore for aggregation.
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
}
