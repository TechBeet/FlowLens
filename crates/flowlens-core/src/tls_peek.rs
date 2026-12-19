//! TLS handshake peek on the capture path (M3 §6.1/§6.2).
//!
//! Non-consuming: each direction's bytes are buffered (up to
//! [`PEEK_LIMIT`]) until the record layer yields display facts or gives
//! up, then [`TrafficEvent::Tls`] is emitted with SNI/ALPN/cipher/version
//! and `decrypted = false` — the capture path never decrypts (plan §6.2
//! "不解密路径也要能展示握手/证书信息").

use std::collections::HashMap;

use flowlens_reassembly::flow::Side;
use flowlens_tls::{peek_handshake_facts, FactsPeek, PEEK_LIMIT};
use flowlens_types::events::{EventDirection, EventMeta, ProcessInfo, TlsEvent, TrafficEvent};
use flowlens_types::status::EngineKind;

/// Per-session buffering for both directions of one flow.
#[derive(Debug, Default)]
struct SessionTls {
    /// Indexed by [`side_index`]: [Side::A, Side::B].
    sides: [Vec<u8>; 2],
    /// The side produced display facts or was abandoned (never TLS, or
    /// past the peek budget).
    resolved: [bool; 2],
}

fn side_index(side: Side) -> usize {
    match side {
        Side::A => 0,
        Side::B => 1,
    }
}

/// Buffers TLS-looking session data and emits at most one row per
/// handshake message (ClientHello and/or ServerHello).
#[derive(Debug, Default)]
pub struct TlsPeeker {
    sessions: HashMap<u64, SessionTls>,
}

impl TlsPeeker {
    /// Observe one contiguous chunk of one direction; returns the `Tls`
    /// events that became displayable with this chunk (0 or 1).
    #[allow(clippy::too_many_arguments)]
    pub fn observe(
        &mut self,
        session_id: u64,
        from: Side,
        data: &[u8],
        timestamp_micros: i64,
        direction: EventDirection,
        engine: EngineKind,
        process: Option<ProcessInfo>,
    ) -> Vec<TrafficEvent> {
        let idx = side_index(from);

        // Fast path: no buffered state and this chunk does not open a
        // handshake record → plain traffic costs nothing.
        if data.first() != Some(&0x16) && !self.sessions.contains_key(&session_id) {
            return Vec::new();
        }

        let (event, done) = {
            let session = self.sessions.entry(session_id).or_default();
            if session.resolved[idx] {
                (None, session.resolved[0] && session.resolved[1])
            } else if session.sides[idx].len() + data.len() > PEEK_LIMIT {
                // Past the peek budget the handshake can never parse.
                session.resolved[idx] = true;
                (None, session.resolved[0] && session.resolved[1])
            } else {
                session.sides[idx].extend_from_slice(data);
                match peek_handshake_facts(&session.sides[idx]) {
                    FactsPeek::NeedMore => (None, false),
                    FactsPeek::NotTls => {
                        session.resolved[idx] = true;
                        (None, session.resolved[0] && session.resolved[1])
                    }
                    FactsPeek::Found(facts) => {
                        session.resolved[idx] = true;
                        let mut meta =
                            EventMeta::new(Some(session_id), timestamp_micros, direction);
                        meta.process = process;
                        let alpn = if facts.alpn.is_empty() {
                            None
                        } else {
                            Some(
                                facts
                                    .alpn
                                    .iter()
                                    .map(|p| String::from_utf8_lossy(p).into_owned())
                                    .collect::<Vec<_>>()
                                    .join(", "),
                            )
                        };
                        let event = TrafficEvent::Tls(TlsEvent {
                            meta,
                            handshake: facts.handshake,
                            sni: facts.sni,
                            alpn,
                            cipher: facts.cipher,
                            version: Some(facts.version),
                            decrypted: false,
                            engine,
                        });
                        (Some(event), session.resolved[0] && session.resolved[1])
                    }
                }
            }
        };
        if done {
            self.sessions.remove(&session_id);
        }
        event.into_iter().collect()
    }

    /// Drop buffering state when the session ends (StreamParser hook).
    pub fn drop_session(&mut self, session_id: u64) {
        self.sessions.remove(&session_id);
    }

    /// Sessions currently buffering (test/metrics hook).
    pub fn tracked_sessions(&self) -> usize {
        self.sessions.len()
    }
}
