//! Session/transaction detail model (plan §6.3).
//!
//! Mirrors the reverse-engineered 23-field JSON Schema
//! (`docs/reverse-engineering/06-transaction-model.md`) **semantically**
//! while keeping FlowLens naming — the plan explicitly asks for alignment
//! without verbatim replication. The scalar half lives in
//! [`crate::events::TxScalars`] (it travels on every HTTP event); this
//! module adds the session-level container, headers/bodies, truncation
//! markers and the replay history the detail panel renders.

use serde::{Deserialize, Serialize};

use crate::events::{
    BlobRef, HttpDetail, HttpEvent, HttpProtocol, ProcessInfo, SessionSummary, TxScalars,
};

/// One replay attempt against a transaction (plan §6.3 重放历史; filled
/// from M6 onward — the field exists so the shape never breaks).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayRecord {
    /// Wall time of the replay, microseconds since epoch.
    pub timestamp_micros: i64,
    /// Resulting status code when the replay produced a response.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    /// Latency of the replay in microseconds.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration_micros: Option<i64>,
    /// Human-readable failure (`timeout`, `refused`, …) when it failed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// One transaction in full detail: the 23 aligned scalars plus headers,
/// bodies and markers the panel needs (plan §6.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransactionDetail {
    /// The 23-field aligned scalar block (shared with the wire event).
    #[serde(flatten)]
    pub scalars: TxScalars,
    /// Transaction time, microseconds since epoch.
    pub timestamp_micros: i64,
    pub method: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    pub protocol: HttpProtocol,
    /// Full header pairs as parsed (names lowercased).
    pub request_headers: Vec<(String, String)>,
    pub response_headers: Vec<(String, String)>,
    /// Inline bodies when they fit the threshold; larger ones are
    /// addressed by the `*_ref` fields (plan §9.2/§10).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_body: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_body: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_body_ref: Option<BlobRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_body_ref: Option<BlobRef>,
    /// True when the request body was cut (preview fallback or IPC cap).
    pub request_truncated: bool,
    /// True when the response body was cut (preview fallback or IPC cap).
    pub response_truncated: bool,
    /// Replay attempts, oldest first (empty until M6 ships replay).
    #[serde(default)]
    pub replay_history: Vec<ReplayRecord>,
    /// Set on rows produced by replaying another transaction (M6): the
    /// source id (`{session_id}-{timestamp_micros}`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub replayed_from: Option<String>,
    /// Server port of the session this transaction ran against (M6 MCP
    /// `scheme` derivation);0 when unknown (pre-M6 rows).
    #[serde(default)]
    pub port: u16,
}

impl TransactionDetail {
    /// Build the detail view from the wire event (single source of truth:
    /// the event carries scalars + headers/bodies, this assembles them).
    pub fn from_event(event: &HttpEvent) -> Option<Self> {
        let scalars = event.tx.clone()?;
        let detail: HttpDetail = event.detail.clone().unwrap_or(HttpDetail {
            request_headers: Vec::new(),
            response_headers: Vec::new(),
            request_body: None,
            response_body: None,
            request_body_ref: None,
            response_body_ref: None,
            request_truncated: false,
            response_truncated: false,
            hdp: None,
        });
        Some(Self {
            scalars,
            timestamp_micros: event.meta.timestamp_micros,
            method: event.method.clone(),
            path: event.path.clone(),
            host: event.host.clone(),
            status: event.status,
            protocol: event.protocol,
            request_headers: detail.request_headers,
            response_headers: detail.response_headers,
            request_body: detail.request_body,
            response_body: detail.response_body,
            request_body_ref: detail.request_body_ref,
            response_body_ref: detail.response_body_ref,
            request_truncated: detail.request_truncated,
            response_truncated: detail.response_truncated,
            replay_history: Vec::new(),
            replayed_from: None,
            port: 0,
        })
    }
}

/// Full session view returned by `get_session_detail` (plan §6.3): the
/// listing summary (endpoints and state live there), process attribution
/// and every transaction observed on the session, in arrival order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionDetail {
    pub summary: SessionSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessInfo>,
    /// Transactions in arrival order (HTTP/1.x, HTTP/2 and gRPC alike).
    #[serde(default)]
    pub transactions: Vec<TransactionDetail>,
}

/// Convenience view of a session summary's core numbers, used by the CLI
/// and tests to assert a detail payload without re-parsing JSON.
impl SessionDetail {
    pub fn session_id(&self) -> u64 {
        self.summary.session_id
    }

    pub fn transaction_count(&self) -> usize {
        self.transactions.len()
    }
}

impl TransactionDetail {
    /// Stable public id: `{connection_id}-{timestamp_micros}` — unique
    /// within a service life (µs timestamps) and parseable back into its
    /// parts by `get_transaction` / `replay_start`.
    pub fn id(&self) -> String {
        format!("{}-{}", self.scalars.connection_id, self.timestamp_micros)
    }
}

/// Build a `TransactionDetail` from an event, tolerating events that
/// predate the 23-field model (they simply have no scalar block).
pub fn detail_from_event(event: &HttpEvent) -> Option<TransactionDetail> {
    TransactionDetail::from_event(event)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::{
        EventDirection, EventMeta, HttpDetail, HttpEvent, SessionState, TrafficEvent, TxScalars,
    };
    use crate::status::EngineKind;
    use std::net::IpAddr;

    fn http_event() -> HttpEvent {
        HttpEvent {
            meta: EventMeta::new(Some(7), 1_000, EventDirection::Inbound),
            host: Some("example.com".into()),
            method: "GET".into(),
            path: "/x".into(),
            status: Some(200),
            content_type: Some("application/json".into()),
            request_bytes: 100,
            response_bytes: 200,
            duration_micros: Some(42),
            detail: Some(HttpDetail {
                request_headers: vec![("host".into(), "example.com".into())],
                response_headers: vec![("content-type".into(), "application/json".into())],
                request_body: None,
                response_body: Some("{\"ok\":true}".into()),
                request_body_ref: None,
                response_body_ref: None,
                request_truncated: false,
                response_truncated: false,
                hdp: None,
            }),
            protocol: HttpProtocol::Http2,
            stream_id: Some(3),
            tx: Some(TxScalars {
                status_line: "HTTP/2 200".into(),
                ip_addr: "93.184.216.34".into(),
                connection_id: 7,
                stream_id: 3,
                negotiated_alpn: Some("h2".into()),
                timings: "0:0:1:2:3:4".into(),
                ..TxScalars::default()
            }),
            replayed_from: None,
            mocked: false,
            engine: EngineKind::Mock,
        }
    }

    #[test]
    fn transaction_detail_assembles_from_event() {
        let ev = http_event();
        let tx = TransactionDetail::from_event(&ev).expect("tx scalars present");
        assert_eq!(tx.scalars.status_line, "HTTP/2 200");
        assert_eq!(tx.scalars.stream_id, 3);
        assert_eq!(tx.scalars.negotiated_alpn.as_deref(), Some("h2"));
        assert_eq!(tx.method, "GET");
        assert_eq!(tx.status, Some(200));
        assert_eq!(tx.protocol, HttpProtocol::Http2);
        assert_eq!(tx.response_body.as_deref(), Some("{\"ok\":true}"));
        assert_eq!(tx.request_headers.len(), 1);
        assert!(tx.replay_history.is_empty());
        assert!(!tx.request_truncated && !tx.response_truncated);
    }

    #[test]
    fn detail_is_absent_for_pre_m5_events() {
        let mut ev = http_event();
        ev.tx = None;
        assert!(TransactionDetail::from_event(&ev).is_none());
        assert!(detail_from_event(&ev).is_none());
    }

    #[test]
    fn scalars_carry_the_aligned_field_names() {
        // The 23-field contract: serialize one fully-populated block and
        // assert every reverse-engineered key is present under our naming.
        // (None options are skipped on the wire, so fill them all here.)
        let full = TxScalars {
            user: Some("user".into()),
            negotiated_alpn: Some("h2".into()),
            grpc_service: Some("svc".into()),
            grpc_method: Some("M".into()),
            grpc_status: Some("0".into()),
            grpc_message: Some(String::new()),
            grpc_encoding: Some("identity".into()),
            grpc_accept_encoding: Some("gzip".into()),
            ..TxScalars::default()
        };
        let json = serde_json::to_value(full).unwrap();
        for key in [
            "status_line",
            "user",
            "ip_addr",
            "is_64bit",
            "is_client",
            "timings",
            "request_raw_size",
            "request_unzip_size",
            "response_raw_size",
            "response_unzip_size",
            "protocol_version",
            "connection_id",
            "stream_id",
            "negotiated_alpn",
            "is_grpc",
            "grpc_service",
            "grpc_method",
            "grpc_status",
            "grpc_message",
            "grpc_encoding",
            "grpc_accept_encoding",
            "request_message_count",
            "response_message_count",
        ] {
            assert!(json.get(key).is_some(), "missing aligned field {key}");
        }
        assert_eq!(json.as_object().unwrap().len(), 23, "exactly 23 fields");
    }

    #[test]
    fn colon_timings_match_the_original_wire_shape() {
        let t = crate::events::TransactionTimings {
            blocked_ms: 0,
            dns_ms: 0,
            connect_ms: 1,
            send_ms: 2,
            wait_ms: 3,
            receive_ms: 4,
        };
        assert_eq!(t.to_colon_string(), "0:0:1:2:3:4");
    }

    #[test]
    fn session_detail_roundtrips_through_json() {
        let summary = SessionSummary {
            session_id: 7,
            state: SessionState::Closed,
            client: crate::events::NetEndpoint {
                ip: IpAddr::from([10, 0, 0, 1]),
                port: 1234,
            },
            server: crate::events::NetEndpoint {
                ip: IpAddr::from([93, 184, 216, 34]),
                port: 443,
            },
            started_at_micros: 0,
            last_seen_micros: 2_000,
            packets: 4,
            bytes_up: 100,
            bytes_down: 200,
            host: Some("example.com".into()),
            method: Some("GET".into()),
            status: Some(200),
            close_reason: None,
        };
        let detail = SessionDetail {
            summary: summary.clone(),
            process: None,
            transactions: vec![TransactionDetail::from_event(&http_event()).unwrap()],
        };
        let json = serde_json::to_string(&detail).unwrap();
        let back: SessionDetail = serde_json::from_str(&json).unwrap();
        assert_eq!(back, detail);
        assert_eq!(back.session_id(), 7);
        assert_eq!(back.transaction_count(), 1);
        // The event union still roundtrips with the new variants attached.
        let ev = TrafficEvent::Http(Box::new(http_event()));
        let wire = serde_json::to_string(&ev).unwrap();
        let back: TrafficEvent = serde_json::from_str(&wire).unwrap();
        assert_eq!(back, ev);
        assert_eq!(back.kind().as_str(), "http");
    }
}
