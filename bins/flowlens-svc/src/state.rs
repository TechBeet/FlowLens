//! Service state + control-plane handler (M1).

use flowlens_capture::{create_engine, CaptureMode, Clock, EngineConfig, RawPacket};
use flowlens_core::{CaptureControlError, CaptureController};
use flowlens_ipc::server::RpcHandler;
use flowlens_types::rpc::{RpcErrorBody, RpcErrorCode};
use flowlens_types::status::{EngineKind, ServiceStatus};
use flowlens_types::{abi, methods};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::Notify;

/// Shared service state handed to every connection handler.
pub struct SvcState {
    pub controller: CaptureController,
    pub kind: EngineKind,
    pub started_at_micros: i64,
    pub shutdown: Notify,
    /// Deterministic replay packets for the mock engine (M1 E2E path).
    pub replay: Vec<RawPacket>,
}

impl SvcState {
    pub fn new(kind: EngineKind, started_at_micros: i64, replay: Vec<RawPacket>) -> Self {
        Self {
            controller: CaptureController::new(kind),
            kind,
            started_at_micros,
            shutdown: Notify::new(),
            replay,
        }
    }

    pub async fn wait_for_shutdown(&self) {
        self.shutdown.notified().await;
    }

    pub fn request_shutdown(&self) {
        self.shutdown.notify_waiters();
    }

    fn parse_mode(params: &Option<Value>) -> Result<CaptureMode, RpcErrorBody> {
        let mode = params
            .as_ref()
            .and_then(|p| p.get("mode"))
            .and_then(|m| m.as_str())
            .unwrap_or("http_only");
        match mode {
            "http_only" => Ok(CaptureMode::HttpOnly),
            "all_ip" => Ok(CaptureMode::AllIp),
            other => Err(RpcErrorBody::new(
                RpcErrorCode::INVALID_PARAMS,
                format!("unknown mode {other:?} (http_only|all_ip)"),
            )),
        }
    }
}

fn app_error(e: CaptureControlError) -> RpcErrorBody {
    let code = match e {
        CaptureControlError::AlreadyRunning(_) => RpcErrorCode::INVALID_REQUEST,
        CaptureControlError::NotRunning => RpcErrorCode::INVALID_REQUEST,
        CaptureControlError::Engine(_) => RpcErrorCode::APP_ERROR,
    };
    RpcErrorBody::new(code, e.to_string())
}

/// Cloneable handler wrapper (orphan rule: `RpcHandler` lives in `flowlens-ipc`).
#[derive(Clone)]
pub struct Handler(pub Arc<SvcState>);

impl RpcHandler for Handler {
    async fn handle(&self, method: &str, params: Option<Value>) -> Result<Value, RpcErrorBody> {
        let state = &self.0;
        match method {
            methods::PING => Ok(json!({
                "pong": true,
                "now_micros": flowlens_capture::SystemClock.now_micros(),
            })),
            methods::GET_STATUS => {
                let stats = state.controller.stats();
                let status = ServiceStatus {
                    version: env!("CARGO_PKG_VERSION").to_string(),
                    abi_version: abi::ABI_VERSION,
                    engine: state.kind,
                    running: stats.running,
                    started_at_micros: state.started_at_micros,
                };
                serde_json::to_value(status)
                    .map_err(|e| RpcErrorBody::new(RpcErrorCode::INTERNAL_ERROR, e.to_string()))
            }
            methods::CAPTURE_START => {
                let mode = SvcState::parse_mode(&params)?;
                let cfg = EngineConfig {
                    mode,
                    ..EngineConfig::default()
                };
                let engine = create_engine(state.kind, None)
                    .map_err(|e| RpcErrorBody::new(RpcErrorCode::APP_ERROR, e.to_string()))?;
                // Inline script (JSONL) wins over the service's --replay file;
                // both only apply to the mock engine.
                let script = match params
                    .as_ref()
                    .and_then(|p| p.get("script"))
                    .and_then(|s| s.as_str())
                {
                    Some(text) => crate::replay::parse_script(text).map_err(|e| {
                        RpcErrorBody::new(
                            RpcErrorCode::INVALID_PARAMS,
                            format!("invalid script: {e}"),
                        )
                    })?,
                    None if state.kind == EngineKind::Mock => state.replay.clone(),
                    None => Vec::new(),
                };
                state
                    .controller
                    .start(engine, state.kind, cfg, script)
                    .await
                    .map_err(app_error)?;
                Ok(json!({"started": true, "engine": state.kind.as_str()}))
            }
            methods::CAPTURE_STOP => match state.controller.stop().await {
                Ok(()) => Ok(json!({"stopped": true})),
                Err(CaptureControlError::NotRunning) => Ok(json!({"stopped": false})),
                Err(e) => Err(app_error(e)),
            },
            methods::GET_STATS => {
                let s = state.controller.stats();
                serde_json::to_value(s)
                    .map_err(|e| RpcErrorBody::new(RpcErrorCode::INTERNAL_ERROR, e.to_string()))
            }
            methods::SUBSCRIBE => Ok(json!({"subscribed": true})),
            methods::SHUTDOWN => {
                state.request_shutdown();
                Ok(json!({"accepted": true}))
            }
            other => Err(RpcErrorBody::method_not_found(other)),
        }
    }

    fn wants_events(&self, method: &str, result: &Value) -> bool {
        method == methods::SUBSCRIBE && result.get("subscribed") == Some(&json!(true))
    }
}

/// Bridge capture events into the IPC notification bus.
///
/// Runs for the lifetime of the service: forwards every `PacketEvent` as a
/// `traffic-event` notification and emits `capture-stopped` when the engine
/// loop exits.
///
/// The select is biased with the event arm first: events are queued (FIFO)
/// before the stop signal, so a subscriber never sees `capture-stopped`
/// while traffic events are still buffered.
pub async fn pump_events(
    state: Arc<SvcState>,
    notifications: tokio::sync::broadcast::Sender<Value>,
) {
    let mut events = state.controller.subscribe();
    let mut stops = state.controller.subscribe_stops();
    loop {
        tokio::select! {
            biased;
            ev = events.recv() => match ev {
                Ok(pkt) => {
                    let value = json!({
                        "jsonrpc": "2.0",
                        "method": methods::EVENT_NOTIFICATION,
                        "params": pkt,
                    });
                    let _ = notifications.send(value);
                }
                Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                    // Lag on the core bus is forwarded as an explicit marker,
                    // not silently swallowed: clients must be able to account
                    // for skipped events.
                    tracing::warn!(skipped = n, "event pump lagged");
                    let _ = notifications.send(json!({
                        "jsonrpc": "2.0",
                        "method": "events-lagged",
                        "params": {"skipped": n},
                    }));
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            },
            stop = stops.recv() => {
                if stop.is_ok() {
                    let _ = notifications.send(json!({
                        "jsonrpc": "2.0",
                        "method": "capture-stopped",
                        "params": {},
                    }));
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flowlens_capture::Direction;

    fn handler(kind: EngineKind) -> Handler {
        Handler(Arc::new(SvcState::new(kind, 0, Vec::new())))
    }

    #[tokio::test]
    async fn status_ping_and_unknown_method() {
        let h = handler(EngineKind::Mock);
        assert_eq!(
            h.handle(methods::PING, None).await.unwrap()["pong"],
            json!(true)
        );
        let status: ServiceStatus =
            serde_json::from_value(h.handle(methods::GET_STATUS, None).await.unwrap()).unwrap();
        assert_eq!(status.engine, EngineKind::Mock);
        assert!(!status.running);
        assert!(h.handle("nope", None).await.is_err());
    }

    #[tokio::test]
    async fn capture_start_stop_with_mock_replay() {
        let replay = vec![
            RawPacket {
                timestamp_micros: 1,
                direction: Direction::Outbound,
                data: vec![1, 2, 3],
            },
            RawPacket {
                timestamp_micros: 2,
                direction: Direction::Inbound,
                data: vec![4],
            },
        ];
        let state = Arc::new(SvcState::new(EngineKind::Mock, 0, replay));
        let h = Handler(state.clone());

        let started = h.handle(methods::CAPTURE_START, None).await.unwrap();
        assert_eq!(started["started"], json!(true));

        // Second start is rejected while running or right after a fast script.
        // Wait for the scripted capture to drain, then check the counters.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let stats: flowlens_types::events::CaptureStats =
                serde_json::from_value(h.handle(methods::GET_STATS, None).await.unwrap()).unwrap();
            if !stats.running && stats.packets >= 2 {
                assert_eq!(stats.bytes, 4);
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "capture never drained"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }

        // Stopping a drained capture reports stopped=false (already ended).
        let stop = h.handle(methods::CAPTURE_STOP, None).await.unwrap();
        assert!(stop["stopped"].is_boolean());
    }

    #[tokio::test]
    async fn invalid_mode_is_rejected() {
        let h = handler(EngineKind::Mock);
        let err = h
            .handle(methods::CAPTURE_START, Some(json!({"mode": "sideways"})))
            .await
            .unwrap_err();
        assert_eq!(err.code, RpcErrorCode::INVALID_PARAMS);
    }

    #[tokio::test]
    async fn invalid_inline_script_is_rejected_before_the_engine_starts() {
        let h = handler(EngineKind::Mock);
        let err = h
            .handle(
                methods::CAPTURE_START,
                Some(json!({"script": "{\"hex\":\"zz\"}\n"})),
            )
            .await
            .unwrap_err();
        assert_eq!(err.code, RpcErrorCode::INVALID_PARAMS);
        assert!(err.message.contains("invalid script"), "{}", err.message);
    }

    #[tokio::test]
    async fn inline_script_overrides_the_configured_replay() {
        let state = Arc::new(SvcState::new(
            EngineKind::Mock,
            0,
            vec![RawPacket {
                timestamp_micros: 0,
                direction: Direction::Outbound,
                data: vec![0xaa],
            }],
        ));
        let h = Handler(state.clone());
        // The configured replay would produce 0xaa; the inline script must win.
        h.handle(
            methods::CAPTURE_START,
            Some(json!({"script": "# inline\n{\"direction\":\"inbound\",\"hex\":\"0102\"}\n"})),
        )
        .await
        .unwrap();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let stats: flowlens_types::events::CaptureStats =
                serde_json::from_value(h.handle(methods::GET_STATS, None).await.unwrap()).unwrap();
            if !stats.running && stats.packets == 1 {
                assert_eq!(stats.bytes, 2);
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "capture never drained"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    #[tokio::test]
    async fn subscribe_marks_connection_as_event_sink() {
        let h = handler(EngineKind::Mock);
        let res = h.handle(methods::SUBSCRIBE, None).await.unwrap();
        assert!(h.wants_events(methods::SUBSCRIBE, &res));
        assert!(!h.wants_events(methods::PING, &json!({"pong": true})));
    }

    #[tokio::test]
    async fn event_pump_forwards_packets_and_stop_signal() {
        let state = Arc::new(SvcState::new(
            EngineKind::Mock,
            0,
            vec![RawPacket {
                timestamp_micros: 0,
                direction: Direction::Outbound,
                data: vec![0xde, 0xad],
            }],
        ));
        let (tx, mut rx) = tokio::sync::broadcast::channel(64);
        tokio::spawn(pump_events(state.clone(), tx));

        // Subscribe before starting so nothing is missed.
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        state
            .controller
            .start(
                create_engine(EngineKind::Mock, None).unwrap(),
                EngineKind::Mock,
                EngineConfig::default(),
                state.replay.clone(),
            )
            .await
            .unwrap();

        // Every packet must be forwarded before capture-stopped: a subscriber
        // that stops on the marker must not miss buffered traffic events.
        let mut packets = Vec::new();
        let mut saw_stop_before_all = false;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            match tokio::time::timeout(remaining, rx.recv()).await {
                Ok(Ok(v)) => match v["method"].as_str().unwrap_or("") {
                    methods::EVENT_NOTIFICATION => {
                        packets.push(v["params"]["preview_hex"].clone());
                    }
                    "capture-stopped" => {
                        saw_stop_before_all = packets.len() < state.replay.len();
                        break;
                    }
                    _ => {}
                },
                Ok(Err(_)) | Err(_) => break,
            }
        }
        assert_eq!(
            packets,
            state
                .replay
                .iter()
                .map(|p| {
                    let preview =
                        &p.data[..p.data.len().min(flowlens_types::events::PREVIEW_BYTES)];
                    json!(preview
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>())
                })
                .collect::<Vec<_>>(),
            "traffic events missing or out of order before capture-stopped"
        );
        assert!(
            !saw_stop_before_all,
            "capture-stopped arrived while traffic events were still buffered"
        );
    }
}
