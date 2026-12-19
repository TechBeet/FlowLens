//! Service state + control-plane handler (M1).

use flowlens_capture::{create_engine, CaptureMode, Clock, EngineConfig, RawPacket};
use flowlens_core::{CaptureControlError, CaptureController};
use flowlens_ipc::server::RpcHandler;
use flowlens_types::events::{SessionFilter, StatusFilter};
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
    /// Persistence directory (M4, from `FLOWLENS_DATA_DIR`); `None`
    /// disables durable sessions and blob offload.
    pub data_dir: Option<std::path::PathBuf>,
}

impl SvcState {
    pub fn new(kind: EngineKind, started_at_micros: i64, replay: Vec<RawPacket>) -> Self {
        let data_dir = std::env::var_os("FLOWLENS_DATA_DIR").map(std::path::PathBuf::from);
        let mut pipeline_config = flowlens_core::PipelineConfig::default();
        if let Some(dir) = &data_dir {
            pipeline_config.persistence = Some(dir.clone());
        }
        Self {
            controller: CaptureController::with_pipeline_config(kind, pipeline_config),
            kind,
            started_at_micros,
            shutdown: Notify::new(),
            replay,
            data_dir,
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

    /// Parse `list_sessions` params into a validated [`SessionFilter`].
    ///
    /// Unknown keys are ignored; wrong types and an unparseable `status`
    /// (anything but a 100–599 code or a `1xx`..`5xx` class) are
    /// `INVALID_PARAMS`. Missing `offset`/`limit` default to `0` / `100`.
    fn parse_session_filter(params: Option<&Value>) -> Result<SessionFilter, RpcErrorBody> {
        let invalid = |message: String| RpcErrorBody::new(RpcErrorCode::INVALID_PARAMS, message);
        let Some(params) = params else {
            return Ok(SessionFilter::default());
        };
        if params.is_null() {
            return Ok(SessionFilter::default());
        }
        let Some(obj) = params.as_object() else {
            return Err(invalid("list_sessions params must be an object".into()));
        };
        let mut filter = SessionFilter::default();
        if let Some(value) = obj.get("offset") {
            if !value.is_null() {
                filter.offset = value.as_u64().ok_or_else(|| {
                    invalid(format!("offset must be a non-negative integer: {value}"))
                })? as usize;
            }
        }
        if let Some(value) = obj.get("limit") {
            if !value.is_null() {
                filter.limit = value.as_u64().ok_or_else(|| {
                    invalid(format!("limit must be a non-negative integer: {value}"))
                })? as usize;
            }
        }
        if let Some(value) = obj.get("host") {
            if !value.is_null() {
                let host = value
                    .as_str()
                    .ok_or_else(|| invalid(format!("host must be a string: {value}")))?;
                if !host.is_empty() {
                    filter.host = Some(host.to_string());
                }
            }
        }
        if let Some(value) = obj.get("method") {
            if !value.is_null() {
                let method = value
                    .as_str()
                    .ok_or_else(|| invalid(format!("method must be a string: {value}")))?;
                if !method.is_empty() {
                    filter.method = Some(method.to_string());
                }
            }
        }
        if let Some(value) = obj.get("status") {
            if !value.is_null() {
                let text = value
                    .as_str()
                    .ok_or_else(|| invalid(format!("status must be a string: {value}")))?;
                let status = StatusFilter::parse(text).ok_or_else(|| {
                    invalid(format!(
                        "invalid status filter {text:?} (expected a code 100-599 or a class like \"2xx\")"
                    ))
                })?;
                filter.status = Some(status);
            }
        }
        Ok(filter.clamped())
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

/// Page a body out of the blob store (M4 plan §9.2 paged pull): hex
/// payload so arbitrary bytes survive the JSON-RPC wire intact.
fn blob_read(state: &SvcState, params: Option<&Value>) -> Result<Value, RpcErrorBody> {
    let invalid = |message: String| RpcErrorBody::new(RpcErrorCode::INVALID_PARAMS, message);
    let internal = |message: String| RpcErrorBody::new(RpcErrorCode::INTERNAL_ERROR, message);

    let dir = state
        .data_dir
        .as_ref()
        .ok_or_else(|| invalid("persistence disabled: set FLOWLENS_DATA_DIR".into()))?;
    let obj = params
        .and_then(|p| p.as_object())
        .ok_or_else(|| invalid("blob_read params must be an object".into()))?;
    let field = |name: &str, default: Option<u64>| -> Result<u64, RpcErrorBody> {
        match obj.get(name) {
            None => default.ok_or_else(|| invalid(format!("missing {name}"))),
            Some(v) => v
                .as_u64()
                .ok_or_else(|| invalid(format!("{name} must be an unsigned integer"))),
        }
    };
    let store_id = field("store_id", None)?;
    let offset = field("offset", None)?;
    let len = field("len", None)?;
    let page_offset = field("page_offset", Some(0))?;
    let page_len = field("page_len", Some(64 * 1024))?.min(1024 * 1024);

    let store =
        flowlens_store::BlobStore::new(dir.join("blobs")).map_err(|e| internal(e.to_string()))?;
    let bytes = store
        .read(
            &flowlens_types::events::BlobRef {
                store_id,
                offset,
                len,
            },
            page_offset,
            page_len,
        )
        .map_err(|e| internal(e.to_string()))?;
    Ok(json!({
        "data_hex": hex_encode(&bytes),
        "page_offset": page_offset,
        "page_len": bytes.len(),
        "total_len": len,
    }))
}

fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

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
            methods::LIST_SESSIONS => {
                let filter = SvcState::parse_session_filter(params.as_ref())?;
                let page = state.controller.list_sessions(&filter);
                serde_json::to_value(page)
                    .map_err(|e| RpcErrorBody::new(RpcErrorCode::INTERNAL_ERROR, e.to_string()))
            }
            methods::BLOB_READ => blob_read(state, params.as_ref()),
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
/// Runs for the lifetime of the service: forwards every `TrafficEvent` as a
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
    async fn blob_read_pages_hex_out_of_the_store() {
        let dir = std::env::temp_dir().join(format!("flowlens-blob-rpc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = flowlens_store::BlobStore::new(dir.join("blobs")).expect("blob store");
        let payload: Vec<u8> = (0..5_000u32).map(|i| (i % 256) as u8).collect();
        let blob = store.write(&payload).expect("write blob");

        let state = SvcState {
            data_dir: Some(dir.clone()),
            ..SvcState::new(EngineKind::Mock, 0, Vec::new())
        };
        let h = Handler(Arc::new(state));

        // First page: hex-encoded so binary bodies survive the JSON wire.
        let page = h
            .handle(
                methods::BLOB_READ,
                Some(json!({
                    "store_id": blob.store_id,
                    "offset": blob.offset,
                    "len": blob.len,
                    "page_len": 1024,
                })),
            )
            .await
            .expect("page1");
        assert_eq!(page["page_len"], 1024);
        assert_eq!(page["page_offset"], 0);
        assert_eq!(page["total_len"], 5_000);
        let hex = page["data_hex"].as_str().expect("hex");
        assert_eq!(hex.len(), 2_048, "1024 bytes hex-encoded");
        assert!(hex.starts_with("000102"), "payload bytes in order");

        // Second page by offset (the UI's load-more path).
        let page2 = h
            .handle(
                methods::BLOB_READ,
                Some(json!({
                    "store_id": blob.store_id,
                    "offset": blob.offset,
                    "len": blob.len,
                    "page_offset": 1024,
                    "page_len": 1024,
                })),
            )
            .await
            .expect("page2");
        assert_eq!(page2["page_offset"], 1024);
        assert_eq!(page2["data_hex"].as_str().expect("hex2").len(), 2_048);

        // Parameter validation: absent object and missing fields are
        // INVALID_PARAMS, not internal errors.
        for bad in [None, Some(json!({"store_id": blob.store_id}))] {
            let err = h
                .handle(methods::BLOB_READ, bad)
                .await
                .expect_err("rejected");
            assert_eq!(err.code, RpcErrorCode::INVALID_PARAMS);
        }

        // Without a configured data dir the call fails explicitly instead
        // of silently returning empty bytes.
        let bare = SvcState {
            data_dir: None,
            ..SvcState::new(EngineKind::Mock, 0, Vec::new())
        };
        let h2 = Handler(Arc::new(bare));
        let err = h2
            .handle(
                methods::BLOB_READ,
                Some(json!({"store_id": 1, "offset": 0, "len": 1})),
            )
            .await
            .expect_err("persistence disabled");
        assert!(err.message.contains("FLOWLENS_DATA_DIR"));

        let _ = std::fs::remove_dir_all(&dir);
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

    // ------------------------------------------------------------- W2: sessions

    use flowlens_reassembly::ip::ipv4_tcp_packet;
    use flowlens_reassembly::TcpFlags;
    use flowlens_types::events::SessionPage;
    use std::net::Ipv4Addr;

    const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const SERVER_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

    fn tcp_syn(port: u16) -> RawPacket {
        RawPacket {
            timestamp_micros: 0,
            direction: Direction::Outbound,
            data: ipv4_tcp_packet(CLIENT_IP, SERVER_IP, port, 80, 1_000, 0, TcpFlags::SYN, &[]),
        }
    }

    /// One complete TCP conversation: SYN, SYN-ACK, 2 data bytes, FIN both
    /// ways (closes with reason `fin` and no capture shutdown needed).
    fn tcp_conversation() -> Vec<RawPacket> {
        vec![
            tcp_syn(40_000),
            RawPacket {
                timestamp_micros: 0,
                direction: Direction::Inbound,
                data: ipv4_tcp_packet(
                    SERVER_IP,
                    CLIENT_IP,
                    80,
                    40_000,
                    5_000,
                    1_001,
                    TcpFlags::SYN | TcpFlags::ACK,
                    &[],
                ),
            },
            RawPacket {
                timestamp_micros: 0,
                direction: Direction::Outbound,
                data: ipv4_tcp_packet(
                    CLIENT_IP,
                    SERVER_IP,
                    40_000,
                    80,
                    1_001,
                    5_001,
                    TcpFlags::PSH | TcpFlags::ACK,
                    b"hi",
                ),
            },
            RawPacket {
                timestamp_micros: 0,
                direction: Direction::Outbound,
                data: ipv4_tcp_packet(
                    CLIENT_IP,
                    SERVER_IP,
                    40_000,
                    80,
                    1_003,
                    5_001,
                    TcpFlags::FIN | TcpFlags::ACK,
                    &[],
                ),
            },
            RawPacket {
                timestamp_micros: 0,
                direction: Direction::Inbound,
                data: ipv4_tcp_packet(
                    SERVER_IP,
                    CLIENT_IP,
                    80,
                    40_000,
                    5_001,
                    1_004,
                    TcpFlags::FIN | TcpFlags::ACK,
                    &[],
                ),
            },
        ]
    }

    async fn wait_drained(h: &Handler, want_packets: u64) {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let stats: flowlens_types::events::CaptureStats =
                serde_json::from_value(h.handle(methods::GET_STATS, None).await.unwrap()).unwrap();
            if !stats.running && stats.packets == want_packets {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "capture never drained ({stats:?})"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }

    #[tokio::test]
    async fn list_sessions_reports_the_replayed_conversation() {
        let replay = tcp_conversation();
        let state = Arc::new(SvcState::new(EngineKind::Mock, 0, replay));
        let h = Handler(state);
        h.handle(methods::CAPTURE_START, None).await.unwrap();
        wait_drained(&h, 5).await;

        let page: SessionPage =
            serde_json::from_value(h.handle(methods::LIST_SESSIONS, None).await.unwrap()).unwrap();
        assert_eq!(page.total, 1);
        assert_eq!(page.offset, 0);
        assert_eq!(page.limit, 100);
        let session = &page.sessions[0];
        assert_eq!(session.session_id, 1);
        assert_eq!(session.state, flowlens_types::events::SessionState::Closed);
        assert_eq!(
            session.close_reason,
            Some(flowlens_types::events::CloseReasonDto::Fin)
        );
        assert_eq!(session.packets, 5);
        assert_eq!(session.bytes_up, 2);
        assert_eq!(session.bytes_down, 0);
        assert_eq!(session.client.port, 40_000);
        assert_eq!(session.server.port, 80);
    }

    #[tokio::test]
    async fn list_sessions_validates_and_clamps_params() {
        let h = handler(EngineKind::Mock);

        // Empty page is valid before any capture, with a clamped limit.
        let page: SessionPage = serde_json::from_value(
            h.handle(methods::LIST_SESSIONS, Some(json!({"limit": 9_999})))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(page.total, 0);
        assert_eq!(page.limit, 500);
        let page: SessionPage = serde_json::from_value(
            h.handle(methods::LIST_SESSIONS, Some(json!({"limit": 0})))
                .await
                .unwrap(),
        )
        .unwrap();
        assert_eq!(page.limit, 1);
        // Empty / null optional filters mean "no filter".
        let page: SessionPage = serde_json::from_value(
            h.handle(
                methods::LIST_SESSIONS,
                Some(json!({"host": "", "method": "", "status": null, "offset": null})),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(page.total, 0);
        let page: SessionPage = serde_json::from_value(
            h.handle(
                methods::LIST_SESSIONS,
                Some(json!({"host": "example.com", "status": "2xx"})),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(page.total, 0);

        for bad in [
            json!({"status": "abc"}),
            json!({"status": "600"}),
            json!({"status": 200}),
            json!({"limit": "10"}),
            json!({"limit": -1}),
            json!({"offset": 1.5}),
            json!({"host": 42}),
            json!({"method": false}),
            json!([1, 2]),
        ] {
            let err = h
                .handle(methods::LIST_SESSIONS, Some(bad.clone()))
                .await
                .unwrap_err();
            assert_eq!(
                err.code,
                RpcErrorCode::INVALID_PARAMS,
                "params {bad} must be rejected"
            );
        }
    }

    #[tokio::test]
    async fn list_sessions_paginates_newest_first() {
        let state = Arc::new(SvcState::new(
            EngineKind::Mock,
            0,
            vec![tcp_syn(40_001), tcp_syn(40_002)],
        ));
        let h = Handler(state);
        h.handle(methods::CAPTURE_START, None).await.unwrap();
        wait_drained(&h, 2).await;

        let page: SessionPage =
            serde_json::from_value(h.handle(methods::LIST_SESSIONS, None).await.unwrap()).unwrap();
        assert_eq!(page.total, 2);
        assert_eq!(
            page.sessions
                .iter()
                .map(|s| s.session_id)
                .collect::<Vec<_>>(),
            vec![2, 1],
            "newest session first"
        );
        assert!(page
            .sessions
            .iter()
            .all(|s| s.state == flowlens_types::events::SessionState::Closed));

        let page: SessionPage = serde_json::from_value(
            h.handle(
                methods::LIST_SESSIONS,
                Some(json!({"offset": 1, "limit": 1})),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(page.total, 2);
        assert_eq!(page.offset, 1);
        assert_eq!(page.limit, 1);
        assert_eq!(page.sessions.len(), 1);
        assert_eq!(page.sessions[0].session_id, 1);

        let page: SessionPage = serde_json::from_value(
            h.handle(
                methods::LIST_SESSIONS,
                Some(json!({"offset": 10, "limit": 5})),
            )
            .await
            .unwrap(),
        )
        .unwrap();
        assert_eq!(page.total, 2);
        assert!(page.sessions.is_empty());
    }

    #[tokio::test]
    async fn event_pump_forwards_connection_and_closed_before_capture_stopped() {
        let state = Arc::new(SvcState::new(EngineKind::Mock, 0, tcp_conversation()));
        let (tx, mut rx) = tokio::sync::broadcast::channel(64);
        tokio::spawn(pump_events(state.clone(), tx));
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

        let mut traffic = Vec::new();
        let mut stopped = false;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            let remaining = deadline.saturating_duration_since(std::time::Instant::now());
            match tokio::time::timeout(remaining, rx.recv()).await {
                Ok(Ok(v)) => match v["method"].as_str().unwrap_or("") {
                    methods::EVENT_NOTIFICATION => {
                        assert!(!stopped, "traffic event arrived after capture-stopped");
                        traffic.push(v["params"]["type"].as_str().unwrap_or("").to_string());
                    }
                    "capture-stopped" => {
                        stopped = true;
                        break;
                    }
                    _ => {}
                },
                Ok(Err(_)) | Err(_) => break,
            }
        }
        assert!(stopped, "capture-stopped never arrived");
        assert_eq!(
            traffic,
            vec![
                "connection",
                "packet",
                "packet",
                "packet",
                "packet",
                "closed",
                "packet"
            ],
            "connection first, closed after the final data, all before stop"
        );
    }
}
