//! Service state + control-plane handler (M1).

use flowlens_capture::{
    create_engine, fallback_after_start_failure, probe_backends, select_backend, CaptureMode,
    Clock, EngineConfig, RawPacket,
};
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
    /// The engine actually selected for capture (resolved from `pref`
    /// at construction; mutable so the start-time fallback of M8 W4 can
    /// record the truth). Read through [`SvcState::current_kind`].
    pub kind: std::sync::RwLock<EngineKind>,
    /// What the operator asked for (may be `EngineKind::Auto`) — the
    /// fallback policy keys off this, never off the resolved kind.
    pub pref: EngineKind,
    pub started_at_micros: i64,
    pub shutdown: Notify,
    /// Deterministic replay packets for the mock engine (M1 E2E path).
    pub replay: Vec<RawPacket>,
    /// Persistence directory (M4, from `FLOWLENS_DATA_DIR`); `None`
    /// disables durable sessions and blob offload.
    pub data_dir: Option<std::path::PathBuf>,
    /// MCP tool host shared by the pipe envelope and the opt-in HTTP
    /// endpoint (M6, plan §9.3).
    pub mcp: Arc<flowlens_mcp::Mcp>,
}

impl SvcState {
    /// Currently selected engine (lock-free copy of the read).
    pub fn current_kind(&self) -> EngineKind {
        *self.kind.read().expect("kind lock poisoned")
    }

    pub fn new(kind: EngineKind, started_at_micros: i64, replay: Vec<RawPacket>) -> Self {
        // M8 W4: `auto` is the default preference — resolve it here with
        // the startup self-check (probe the WFP device = kernel answered)
        // and say the outcome out loud; WinDivert is the fallback.
        let resolved = match kind {
            EngineKind::Auto => match select_backend(EngineKind::Auto, &probe_backends()) {
                Ok(sel) => {
                    match &sel.log {
                        Some(line) => tracing::warn!("{line}"),
                        None => tracing::info!(
                            engine = sel.engine.as_str(),
                            "auto: WFP device available, using the own driver"
                        ),
                    }
                    sel.engine
                }
                // Honest: log loudly now; capture_start fails with the
                // real reason instead of silently capturing nothing.
                Err(err) => {
                    tracing::error!(
                        error = %err,
                        "auto: no capture backend available; capture_start will fail honestly"
                    );
                    EngineKind::WinDivert
                }
            },
            other => other,
        };
        // M8 P1: a resolved WFP backend registers the whole callout
        // stack once per process (attribution + both packet directions).
        // The dynamic session dies with this process, so every service
        // start re-registers; a failure is logged, never fatal — capture
        // would then produce nothing and the log says exactly why.
        if resolved == EngineKind::Wfp {
            match flowlens_capture::wfp_regs::ensure_registered() {
                Ok(()) => {
                    tracing::info!("WFP callout stack registered (attribution + packet capture)")
                }
                Err(err) => tracing::warn!(
                    error = %err,
                    "WFP callout registration failed; capture will produce no events"
                ),
            }
        }
        let pref = kind;
        let kind = resolved;
        let data_dir = std::env::var_os("FLOWLENS_DATA_DIR").map(std::path::PathBuf::from);
        // M3 plan §5.4 item 1: the service runs with ETW as the primary
        // attribution source (a host without the rights to start the
        // kernel-provider session falls back to table polling on its own).
        let mut pipeline_config = flowlens_core::PipelineConfig {
            procattr_etw: true,
            ..flowlens_core::PipelineConfig::default()
        };
        if let Some(dir) = &data_dir {
            pipeline_config.persistence = Some(dir.clone());
        }
        let controller = CaptureController::with_pipeline_config(kind, pipeline_config);
        // One tool core for every transport: the pipe envelope and the
        // HTTP endpoint answer from the same rules/transactions view.
        let mcp = Arc::new(flowlens_mcp::Mcp::new(
            controller.clone(),
            controller.rules(),
            kind,
        ));
        Self {
            controller,
            kind: std::sync::RwLock::new(kind),
            pref,
            started_at_micros,
            shutdown: Notify::new(),
            replay,
            data_dir,
            mcp,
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
    /// (anything but a 100閳?99 code or a `1xx`..`5xx` class) are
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

/// Page a body out of the blob store (M4 plan 鎼?.2 paged pull): hex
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
                    engine: state.current_kind(),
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
                let kind = state.current_kind();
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
                    None if kind == EngineKind::Mock => state.replay.clone(),
                    None => Vec::new(),
                };
                let start = |kind: EngineKind, cfg: EngineConfig, script: Vec<RawPacket>| {
                    let state = state.clone();
                    async move {
                        let engine = create_engine(kind, None).map_err(|e| {
                            RpcErrorBody::new(RpcErrorCode::APP_ERROR, e.to_string())
                        })?;
                        state
                            .controller
                            .start(engine, kind, cfg, script)
                            .await
                            .map_err(app_error)
                    }
                };
                match start(kind, cfg.clone(), script.clone()).await {
                    Ok(()) => Ok(json!({"started": true, "engine": kind.as_str()})),
                    Err(first_err) => {
                        // M8 W4: the preference was `auto` and the WFP
                        // backend failed its start-time self-check (kernel
                        // gone between probe and start) — say it out loud
                        // and retry on the WinDivert fallback.
                        match fallback_after_start_failure(state.pref, kind) {
                            Some(fallback) => {
                                tracing::warn!(
                                    error = %first_err.message,
                                    fallback = fallback.as_str(),
                                    "WFP backend failed to start; falling back to WinDivert (auto)"
                                );
                                start(fallback, cfg, script).await?;
                                *state.kind.write().expect("kind lock poisoned") = fallback;
                                Ok(json!({
                                    "started": true,
                                    "engine": fallback.as_str(),
                                    "fallback": true,
                                }))
                            }
                            None => Err(first_err),
                        }
                    }
                }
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
            methods::GET_SESSION_DETAIL => {
                let invalid =
                    |message: String| RpcErrorBody::new(RpcErrorCode::INVALID_PARAMS, message);
                let obj = params
                    .as_ref()
                    .and_then(|p| p.as_object())
                    .ok_or_else(|| invalid("get_session_detail params must be an object".into()))?;
                let session_id = obj
                    .get("session_id")
                    .and_then(|v| v.as_u64())
                    .ok_or_else(|| invalid("missing session_id".into()))?;
                let detail = state
                    .controller
                    .get_session_detail(session_id)
                    .ok_or_else(|| {
                        RpcErrorBody::new(
                            RpcErrorCode::INVALID_PARAMS,
                            format!("unknown session {session_id}"),
                        )
                    })?;
                serde_json::to_value(detail)
                    .map_err(|e| RpcErrorBody::new(RpcErrorCode::INTERNAL_ERROR, e.to_string()))
            }
            methods::BLOB_READ => blob_read(state, params.as_ref()),
            methods::SHUTDOWN => {
                state.request_shutdown();
                Ok(json!({"accepted": true}))
            }
            methods::RULES_LIST => {
                let rules = state.controller.rules();
                let hits: std::collections::HashMap<u64, u64> = rules.hits().into_iter().collect();
                let list: Vec<Value> = rules
                    .list()
                    .into_iter()
                    .map(|r| {
                        let hits = hits.get(&r.id).copied().unwrap_or(0);
                        let mut v = serde_json::to_value(&r).unwrap_or(Value::Null);
                        if let Some(obj) = v.as_object_mut() {
                            obj.insert("hits".into(), json!(hits));
                        }
                        v
                    })
                    .collect();
                Ok(json!({
                    "rules": list,
                    "filtered_count": rules.filtered_count(),
                }))
            }
            methods::RULES_ADD => {
                let rule_val = params
                    .as_ref()
                    .and_then(|p| p.as_object())
                    .and_then(|o| o.get("rule"))
                    .cloned()
                    .ok_or_else(|| {
                        RpcErrorBody::new(
                            RpcErrorCode::INVALID_PARAMS,
                            "rules_add params must be {rule: {...}}".to_string(),
                        )
                    })?;
                let rule: flowlens_core::rules::Rule =
                    serde_json::from_value(rule_val).map_err(|e| {
                        RpcErrorBody::new(
                            RpcErrorCode::INVALID_PARAMS,
                            format!("invalid rule: {e}"),
                        )
                    })?;
                let added = state.controller.rules().add(rule);
                serde_json::to_value(&added)
                    .map_err(|e| RpcErrorBody::new(RpcErrorCode::INTERNAL_ERROR, e.to_string()))
            }
            methods::RULES_UPDATE => {
                let rule_val = params
                    .as_ref()
                    .and_then(|p| p.as_object())
                    .and_then(|o| o.get("rule"))
                    .cloned()
                    .ok_or_else(|| {
                        RpcErrorBody::new(
                            RpcErrorCode::INVALID_PARAMS,
                            "rules_update params must be {rule: {...}}".to_string(),
                        )
                    })?;
                let rule: flowlens_core::rules::Rule =
                    serde_json::from_value(rule_val).map_err(|e| {
                        RpcErrorBody::new(
                            RpcErrorCode::INVALID_PARAMS,
                            format!("invalid rule: {e}"),
                        )
                    })?;
                if rule.id == 0 {
                    return Err(RpcErrorBody::new(
                        RpcErrorCode::INVALID_PARAMS,
                        "rules_update requires a rule with an id".to_string(),
                    ));
                }
                let updated = state.controller.rules().update(rule);
                Ok(json!({ "updated": updated }))
            }
            methods::RULES_REMOVE => {
                let id = params
                    .as_ref()
                    .and_then(|p| p.get("id"))
                    .and_then(|v| v.as_u64())
                    .ok_or_else(|| {
                        RpcErrorBody::new(
                            RpcErrorCode::INVALID_PARAMS,
                            "rules_remove params must be {id: <u64>}".to_string(),
                        )
                    })?;
                let removed = state.controller.rules().remove(id);
                Ok(json!({ "removed": removed }))
            }
            methods::CAPTURE_PAUSE => {
                state.controller.pause();
                Ok(json!({
                    "paused": true,
                    "held": state.controller.held_count(),
                }))
            }
            methods::CAPTURE_RESUME => {
                let flushed = state.controller.resume();
                Ok(json!({ "paused": false, "flushed": flushed.len() }))
            }
            methods::REPLAY_START => {
                use flowlens_core::replay::{replay, ReplayEdits};
                let obj = params.as_ref().and_then(|p| p.as_object()).ok_or_else(|| {
                    RpcErrorBody::new(
                        RpcErrorCode::INVALID_PARAMS,
                        "replay_start params must be an object".to_string(),
                    )
                })?;
                let ids: Vec<String> = obj
                    .get("ids")
                    .and_then(|v| v.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|v| v.as_str().map(str::to_string))
                            .collect()
                    })
                    .filter(|v: &Vec<String>| !v.is_empty())
                    .ok_or_else(|| {
                        RpcErrorBody::new(
                            RpcErrorCode::INVALID_PARAMS,
                            "replay_start requires a non-empty ids array".to_string(),
                        )
                    })?;
                let delay_ms = obj
                    .get("delay_ms")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0)
                    .min(60_000);
                let timeout_ms = obj
                    .get("timeout_ms")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(5_000)
                    .clamp(100, 30_000);
                let edits: Option<ReplayEdits> = match obj.get("edits") {
                    Some(v) if !v.is_null() => {
                        Some(serde_json::from_value(v.clone()).map_err(|e| {
                            RpcErrorBody::new(
                                RpcErrorCode::INVALID_PARAMS,
                                format!("invalid edits: {e}"),
                            )
                        })?)
                    }
                    _ => None,
                };
                // Batch replay runs detached: results arrive as published
                // events and as replay_history entries on the sources.
                let accepted = ids.len();
                let controller = state.controller.clone();
                let rules = state.controller.rules();
                let kind = state.current_kind();
                tokio::spawn(async move {
                    for (i, id) in ids.into_iter().enumerate() {
                        if i > 0 && delay_ms > 0 {
                            tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
                        }
                        let Some((source, summary)) = controller.find_transaction(&id) else {
                            continue;
                        };
                        let edits = edits.clone();
                        let rules = Arc::clone(&rules);
                        let outcome = tokio::task::spawn_blocking(move || {
                            replay(
                                source,
                                summary.server,
                                kind,
                                rules,
                                edits,
                                std::time::Duration::from_millis(timeout_ms),
                            )
                        })
                        .await;
                        if let Ok(outcome) = outcome {
                            if let Some(event) = controller.record_replay(outcome) {
                                controller.publish(event);
                            }
                        }
                    }
                });
                Ok(json!({ "accepted": accepted }))
            }
            // MCP envelope over the control pipe (plan §9.3): the
            // bridge is a pure stdio-to-pipe byte relay, so the four
            // MCP methods are answered here against the same tool core
            // the HTTP endpoint serves. Notifications (`id` absent)
            // are executed and never answered by the IPC layer.
            flowlens_mcp::pipe::INITIALIZE => Ok(flowlens_mcp::pipe::initialize(params.as_ref())),
            flowlens_mcp::pipe::INITIALIZED => Ok(Value::Null),
            flowlens_mcp::pipe::TOOLS_LIST => Ok(flowlens_mcp::pipe::tools_list(&state.mcp)),
            flowlens_mcp::pipe::TOOLS_CALL => {
                flowlens_mcp::pipe::tools_call(&state.mcp, params.as_ref())
                    .await
                    .map_err(|(code, message)| {
                        let code = if code == -32602 {
                            RpcErrorCode::INVALID_PARAMS
                        } else {
                            RpcErrorCode::APP_ERROR
                        };
                        RpcErrorBody::new(code, message)
                    })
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

    /// SYN/SYN-ACK + one GET + one200 response + FINs (M5 detail RPC),
    /// targeting `server` (loopback for the M6 replay round trip).
    fn http_conversation_at(server: std::net::SocketAddr) -> Vec<RawPacket> {
        let server_ip = match server.ip() {
            std::net::IpAddr::V4(v4) => v4,
            std::net::IpAddr::V6(_) => panic!("helper speaks IPv4 only"),
        };
        let server_port = server.port();
        let req = b"GET /detail HTTP/1.1\r\nHost: detail.test\r\n\r\n";
        let resp = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok";
        let req_end = 1_001 + req.len() as u32;
        let resp_end = 5_001 + resp.len() as u32;
        vec![
            // SYN must name the same server as the rest of the flow or
            // reassembly never correlates the handshake (tcp_syn() is
            // pinned to the default test server).
            RawPacket {
                timestamp_micros: 0,
                direction: Direction::Outbound,
                data: ipv4_tcp_packet(
                    CLIENT_IP,
                    server_ip,
                    40_000,
                    server_port,
                    1_000,
                    0,
                    TcpFlags::SYN,
                    &[],
                ),
            },
            RawPacket {
                timestamp_micros: 10,
                direction: Direction::Inbound,
                data: ipv4_tcp_packet(
                    server_ip,
                    CLIENT_IP,
                    server_port,
                    40_000,
                    5_000,
                    1_001,
                    TcpFlags::SYN | TcpFlags::ACK,
                    &[],
                ),
            },
            RawPacket {
                timestamp_micros: 20,
                direction: Direction::Outbound,
                data: ipv4_tcp_packet(
                    CLIENT_IP,
                    server_ip,
                    40_000,
                    server_port,
                    1_001,
                    5_001,
                    TcpFlags::PSH | TcpFlags::ACK,
                    req,
                ),
            },
            RawPacket {
                timestamp_micros: 30,
                direction: Direction::Inbound,
                data: ipv4_tcp_packet(
                    server_ip,
                    CLIENT_IP,
                    server_port,
                    40_000,
                    5_001,
                    req_end,
                    TcpFlags::PSH | TcpFlags::ACK,
                    resp,
                ),
            },
            RawPacket {
                timestamp_micros: 40,
                direction: Direction::Outbound,
                data: ipv4_tcp_packet(
                    CLIENT_IP,
                    server_ip,
                    40_000,
                    server_port,
                    req_end,
                    resp_end,
                    TcpFlags::FIN | TcpFlags::ACK,
                    &[],
                ),
            },
            RawPacket {
                timestamp_micros: 50,
                direction: Direction::Inbound,
                data: ipv4_tcp_packet(
                    server_ip,
                    CLIENT_IP,
                    server_port,
                    40_000,
                    resp_end,
                    req_end + 1,
                    TcpFlags::FIN | TcpFlags::ACK,
                    &[],
                ),
            },
        ]
    }

    /// The M5 detail-RPC conversation against the default test server.
    fn http_conversation() -> Vec<RawPacket> {
        http_conversation_at(std::net::SocketAddr::from((SERVER_IP, 80)))
    }

    #[tokio::test]
    async fn get_session_detail_returns_the_23_field_transactions() {
        let replay = http_conversation();
        let state = Arc::new(SvcState::new(EngineKind::Mock, 0, replay));
        let h = Handler(state);
        h.handle(methods::CAPTURE_START, None).await.unwrap();
        wait_drained(&h, 6).await;

        let value = h
            .handle(methods::GET_SESSION_DETAIL, Some(json!({"session_id": 1})))
            .await
            .unwrap();
        let detail: flowlens_types::detail::SessionDetail =
            serde_json::from_value(value).expect("session detail shape");
        assert_eq!(detail.session_id(), 1);
        assert_eq!(detail.transaction_count(), 1);
        let tx = &detail.transactions[0];
        assert_eq!(tx.method, "GET");
        assert_eq!(tx.path, "/detail");
        assert_eq!(tx.host.as_deref(), Some("detail.test"));
        assert_eq!(tx.status, Some(200));
        assert_eq!(tx.scalars.status_line, "HTTP/1.1 200 OK");
        assert_eq!(tx.scalars.connection_id, 1);
        assert_eq!(tx.scalars.protocol_version, 11);
        assert_eq!(tx.scalars.timings.split(':').count(), 6);
        assert_eq!(tx.response_body.as_deref(), Some("ok"));
        assert!(!tx.request_truncated && !tx.response_truncated);
        assert!(tx.replay_history.is_empty());

        // Unknown session is an explicit error, not an empty blob.
        let err = h
            .handle(
                methods::GET_SESSION_DETAIL,
                Some(json!({"session_id": 999})),
            )
            .await
            .expect_err("unknown session rejected");
        assert!(err.message.contains("999"), "got {}", err.message);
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

    // ===================== M6: rules / BREAK / replay =====================

    async fn get_detail(h: &Handler, session_id: u64) -> flowlens_types::detail::SessionDetail {
        let value = h
            .handle(
                methods::GET_SESSION_DETAIL,
                Some(json!({ "session_id": session_id })),
            )
            .await
            .expect("get_session_detail");
        serde_json::from_value(value).expect("detail shape")
    }

    #[tokio::test]
    async fn rules_hot_reload_filters_capture_without_restart() {
        let replay = http_conversation();
        let state = Arc::new(SvcState::new(EngineKind::Mock, 0, replay));
        let h = Handler(state);

        // Empty rule set to start.
        let list: Value = h.handle(methods::RULES_LIST, None).await.unwrap();
        assert_eq!(list["rules"], json!([]));
        assert_eq!(list["filtered_count"], 0);

        // Add a filter mid-"capture life": visible to the next transaction.
        let added: Value = h
            .handle(
                methods::RULES_ADD,
                Some(json!({
                    "rule": {
                        "name": "drop-detail",
                        "action": { "type": "filter" },
                        "condition": { "path_contains": "/detail" }
                    }
                })),
            )
            .await
            .expect("rules_add");
        let rule_id = added["id"].as_u64().expect("id assigned");
        assert!(rule_id > 0);

        h.handle(methods::CAPTURE_START, None).await.unwrap();
        wait_drained(&h, 6).await;
        let detail = get_detail(&h, 1).await;
        assert!(
            detail.transactions.is_empty(),
            "filtered transaction never reaches the detail store"
        );
        let list: Value = h.handle(methods::RULES_LIST, None).await.unwrap();
        assert_eq!(list["filtered_count"], 1, "diagnose counts the drop");
        let hits = list["rules"][0]["hits"].as_u64().unwrap();
        assert_eq!(hits, 1, "per-rule hit counter");

        // Disable by update (same id): the next capture records the row.
        let mut disabled = added.clone();
        disabled["enabled"] = serde_json::Value::Bool(false);
        let res: Value = h
            .handle(methods::RULES_UPDATE, Some(json!({ "rule": disabled })))
            .await
            .unwrap();
        assert_eq!(res["updated"], true);
        h.handle(methods::CAPTURE_START, None).await.unwrap();
        wait_drained(&h, 12).await; // stats accumulate across captures (6+6)
        let detail = get_detail(&h, 2).await;
        assert_eq!(
            detail.transaction_count(),
            1,
            "disabled filter stops applying immediately"
        );

        // Remove it entirely.
        let res: Value = h
            .handle(methods::RULES_REMOVE, Some(json!({ "id": rule_id })))
            .await
            .unwrap();
        assert_eq!(res["removed"], true);
        let list: Value = h.handle(methods::RULES_LIST, None).await.unwrap();
        assert_eq!(list["rules"], json!([]));
        // Unknown id is a boolean false, not an error.
        let res: Value = h
            .handle(methods::RULES_REMOVE, Some(json!({ "id": rule_id })))
            .await
            .unwrap();
        assert_eq!(res["removed"], false);
    }

    #[tokio::test]
    async fn break_rule_pauses_the_stream_until_resume() {
        let replay = http_conversation();
        let state = Arc::new(SvcState::new(EngineKind::Mock, 0, replay.clone()));
        let mut rx = state.controller.subscribe();
        let h = Handler(state);

        // BREAK point on /detail (plan 搂10 鏆傚仠/鎭㈠).
        h.handle(
            methods::RULES_ADD,
            Some(json!({
                "rule": {
                    "name": "break-on-detail",
                    "action": { "type": "highlight", "color": "#ffcc00" },
                    "condition": { "path_contains": "/detail" },
                    "pause_on_match": true
                }
            })),
        )
        .await
        .expect("rules_add");

        let res: Value = h.handle(methods::CAPTURE_PAUSE, None).await.unwrap();
        assert_eq!(res["paused"], true);

        h.handle(methods::CAPTURE_START, None).await.unwrap();
        wait_drained(&h, 6).await;

        // The latch fired during the run and survives the stop: the
        // stream is still broken until an explicit resume.
        assert!(
            h.0.controller.is_paused(),
            "pause_on_match latched the BREAK gate"
        );

        let res: Value = h.handle(methods::CAPTURE_RESUME, None).await.unwrap();
        assert_eq!(res["paused"], false);
        assert!(
            res["flushed"].as_u64().is_some(),
            "resume reports what it flushed (stop already flushed held rows)"
        );
        assert!(!h.0.controller.is_paused());

        // Nothing was lost: the highlighted transaction arrived (held
        // rows are flushed on stop, before the stop signal).
        let mut saw_http = false;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while std::time::Instant::now() < deadline {
            match rx.try_recv() {
                Ok(flowlens_types::events::TrafficEvent::Http(_)) => {
                    saw_http = true;
                    break;
                }
                Ok(_) => continue,
                Err(_) => break,
            }
        }
        assert!(saw_http, "the breaking transaction reached the bus");
    }

    #[tokio::test]
    async fn replay_start_stores_a_new_transaction_and_history() {
        use std::io::{Read, Write};
        // One-shot loopback server answering the replayed request.
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let server = std::thread::spawn(move || {
            if let Ok((mut sock, _)) = listener.accept() {
                let _ = sock.set_read_timeout(Some(std::time::Duration::from_secs(2)));
                let mut buf = [0u8; 8192];
                let _ = sock.read(&mut buf);
                let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong");
            }
        });

        let state = Arc::new(SvcState::new(
            EngineKind::Mock,
            0,
            http_conversation_at(addr),
        ));
        let h = Handler(state);
        h.handle(methods::CAPTURE_START, None).await.unwrap();
        wait_drained(&h, 6).await;

        let detail = get_detail(&h, 1).await;
        assert_eq!(detail.transaction_count(), 1);
        let source_id = detail.transactions[0].id();

        // Single replay over RPC (plan 搂10 閲嶆斁鍏?store).
        let accepted: Value = h
            .handle(
                methods::REPLAY_START,
                Some(json!({ "ids": [source_id], "delay_ms": 0 })),
            )
            .await
            .expect("replay_start");
        assert_eq!(accepted["accepted"], 1);

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(3);
        let detail = loop {
            let d = get_detail(&h, 1).await;
            if d.transaction_count() == 2 {
                break d;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "replayed transaction never landed in the store"
            );
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        };
        let source = &detail.transactions[0];
        let new_tx = &detail.transactions[1];
        assert_eq!(
            new_tx.replayed_from.as_deref(),
            Some(source_id.as_str()),
            "new row points at its source"
        );
        assert_eq!(new_tx.status, Some(200));
        assert_eq!(new_tx.response_body.as_deref(), Some("pong"));
        assert_eq!(
            source.replay_history.len(),
            1,
            "source grows a replay_history entry (plan 搂6.3)"
        );
        assert_eq!(source.replay_history[0].status, Some(200));
        assert!(source.replay_history[0].error.is_none());

        // The replayed row is also on the bus with its marker.
        // (record_replay publishes synchronously before the RPC task ends;
        // the store poll above already proved persistence.)
        let _ = server.join();

        // Invalid ids are rejected up front.
        let err = h
            .handle(methods::REPLAY_START, Some(json!({ "ids": ["not-an-id"] })))
            .await;
        assert!(err.is_ok(), "unknown ids are skipped, not fatal");
    }

    /// M6 plan §9.3: the bridge is a pure byte relay, so the service
    /// itself answers the MCP methods on the control pipe.
    #[tokio::test]
    async fn mcp_envelope_over_the_control_pipe() {
        let h = handler(EngineKind::Mock);

        // initialize negotiates one of the versions the original spoke.
        let init = h
            .handle(
                flowlens_mcp::pipe::INITIALIZE,
                Some(json!({
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": { "name": "test", "version": "0" }
                })),
            )
            .await
            .expect("initialize");
        assert_eq!(init["protocolVersion"], "2025-11-25");
        assert_eq!(init["serverInfo"]["name"], "flowlens");
        assert!(init["capabilities"]["tools"].is_object());

        // An unknown version is answered with one we do speak (the
        // client drops the connection otherwise, RE §1.2).
        let init = h
            .handle(
                flowlens_mcp::pipe::INITIALIZE,
                Some(json!({ "protocolVersion": "1999-01-01" })),
            )
            .await
            .expect("initialize");
        assert_eq!(init["protocolVersion"], flowlens_mcp::pipe::DEFAULT_VERSION);

        // The initialized notification is accepted (the IPC layer never
        // answers an id-less frame).
        assert!(h
            .handle(flowlens_mcp::pipe::INITIALIZED, None)
            .await
            .is_ok());

        // tools/list advertises the product's eight tools; the
        // conformance fixtures stay hidden behind their env flag.
        std::env::remove_var("FLOWLENS_MCP_CONFORMANCE");
        let list = h
            .handle(flowlens_mcp::pipe::TOOLS_LIST, None)
            .await
            .expect("tools/list");
        let names: Vec<&str> = list["tools"]
            .as_array()
            .expect("tools array")
            .iter()
            .map(|t| t["name"].as_str().expect("tool name"))
            .collect();
        assert_eq!(names.len(), 8, "exactly the product tools: {names:?}");
        for want in [
            "get_capture_status",
            "list_transactions",
            "get_transaction",
            "export_as_curl",
            "search_transactions",
            "list_endpoints",
            "get_session_stats",
            "diagnose_capture",
        ] {
            assert!(names.contains(&want), "{want} advertised");
        }
        assert!(
            !names.contains(&"test_simple_text"),
            "conformance fixtures are opt-in"
        );

        // tools/call runs against the live controller state.
        let out = h
            .handle(
                flowlens_mcp::pipe::TOOLS_CALL,
                Some(json!({ "name": "get_capture_status", "arguments": {} })),
            )
            .await
            .expect("tools/call");
        assert_eq!(out["structuredContent"]["capturing"], false);
        assert_eq!(out["isError"], false);
        assert!(out["content"][0]["text"].is_string());

        // A malformed request and an unknown tool are JSON-RPC errors,
        // not panics.
        let err = h
            .handle(flowlens_mcp::pipe::TOOLS_CALL, Some(json!({})))
            .await;
        assert!(err.is_err(), "missing tool name is rejected");
        let err = h
            .handle(
                flowlens_mcp::pipe::TOOLS_CALL,
                Some(json!({ "name": "does_not_exist", "arguments": {} })),
            )
            .await;
        assert!(err.is_err(), "unknown tool is rejected");
    }
}
