//! Minimal traffic event model for M1.
//!
//! M2 replaces this with the full `TrafficEvent` union (connection/http/tls/
//! ws/sse/packet/closed/dropped, ADR 0010 §7). M1 needs only a packet-level
//! event that the service can push over the control plane so the CLI can show
//! a live stream — the shape here is already versioned (`schema_version`) so
//! the wire stays compatible when the model grows.

use crate::status::EngineKind;
use serde::{Deserialize, Serialize};

/// Schema version of [`PacketEvent`] on the wire.
pub const EVENT_SCHEMA_VERSION: u16 = 1;

/// One packet as delivered to clients (M1 subset).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PacketEvent {
    pub schema_version: u16,
    /// Monotonic per-session id assigned by the service.
    pub session_id: u64,
    /// Packet arrival time, microseconds since Unix epoch.
    pub timestamp_micros: i64,
    /// `inbound` / `outbound` (serialized as snake_case).
    pub direction: EventDirection,
    /// Total packet length in bytes.
    pub len: u32,
    /// First [`PREVIEW_BYTES`] bytes, hex-encoded (empty when `len == 0`).
    pub preview_hex: String,
    /// Backend that produced the packet.
    pub engine: EngineKind,
}

/// Preview cap: enough for the CLI to look alive without flooding the pipe.
pub const PREVIEW_BYTES: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventDirection {
    Inbound,
    Outbound,
}

impl PacketEvent {
    /// Build an event, truncating the preview to [`PREVIEW_BYTES`].
    pub fn new(
        session_id: u64,
        timestamp_micros: i64,
        direction: EventDirection,
        data: &[u8],
        engine: EngineKind,
    ) -> Self {
        let preview = &data[..data.len().min(PREVIEW_BYTES)];
        Self {
            schema_version: EVENT_SCHEMA_VERSION,
            session_id,
            timestamp_micros,
            direction,
            len: data.len() as u32,
            preview_hex: preview.iter().map(|b| format!("{b:02x}")).collect(),
            engine,
        }
    }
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

    #[test]
    fn preview_is_truncated_and_hex_encoded() {
        let data: Vec<u8> = (0..64).collect();
        let ev = PacketEvent::new(7, 1_000, EventDirection::Outbound, &data, EngineKind::Mock);
        assert_eq!(ev.len, 64);
        assert_eq!(ev.preview_hex.len(), PREVIEW_BYTES * 2);
        assert!(ev.preview_hex.starts_with("00010203"));
        assert_eq!(ev.schema_version, EVENT_SCHEMA_VERSION);
    }

    #[test]
    fn empty_packet_is_legal() {
        let ev = PacketEvent::new(1, 0, EventDirection::Inbound, &[], EngineKind::Mock);
        assert_eq!(ev.len, 0);
        assert!(ev.preview_hex.is_empty());
    }

    #[test]
    fn wire_shape_is_snake_case_and_stable() {
        let ev = PacketEvent::new(1, 2, EventDirection::Inbound, &[0xab], EngineKind::Mock);
        let json = serde_json::to_string(&ev).unwrap();
        assert!(json.contains("\"direction\":\"inbound\""));
        assert!(json.contains("\"engine\":\"mock\""));
        let back: PacketEvent = serde_json::from_str(&json).unwrap();
        assert_eq!(back, ev);
    }
}
