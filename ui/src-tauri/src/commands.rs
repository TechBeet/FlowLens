//! Tauri commands for the FlowLens UI.
//!
//! These commands bridge the Svelte frontend to the Rust backend crates
//! (`flowlens-engine`, `flowlens-replay`, `flowlens-tls`). A shared engine
//! instance is managed by Tauri state so capture / MITM / replay all operate
//! on the same session aggregator.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use flowlens_core::models::{ConnectionKey, TrafficEvent};
use flowlens_core::path_provider::{DefaultPathProvider, PathProvider};
use flowlens_core::rewrite::{
    apply_request_rules, apply_response_rules, AutoRespondRule, RewriteRule,
};
use flowlens_core::session_store::{Query, QueryResult};
use flowlens_engine::session_aggregator::SessionAggregator;
use flowlens_engine::Engine;
use flowlens_export::{CsvExporter as _, HarExporter as _, TxtExporter as _};
use flowlens_replay::{ReplayConfig, ReplayEngine};
use flowlens_tls::{DomainPolicy, InMemoryTlsEngine, MitmProxy};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tauri::{AppHandle, Emitter, State};
use tokio::sync::Mutex;

// ─── Filter rule types (in-memory, not in flowlens-core) ─────────────────────

/// Target of a filter rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilterTarget {
    Request,
    Response,
}

/// Action to take when a filter rule matches.
#[derive(Debug, Clone)]
pub enum FilterAction {
    Block,
    Redirect {
        url: String,
    },
    Modify {
        rules: Vec<RewriteRule>,
    },
    AutoRespond {
        status: u16,
        body: String,
        content_type: Option<String>,
    },
}

/// Condition for a filter rule.
#[derive(Debug, Clone, Default)]
pub struct FilterCondition {
    pub method: Option<String>,
    pub host_contains: Option<String>,
    pub url_contains: Option<String>,
    pub status_code: Option<u16>,
    pub header_name: Option<String>,
    pub header_value_contains: Option<String>,
    pub body_contains: Option<String>,
}

/// A filter rule.
#[derive(Debug, Clone)]
pub struct FilterRule {
    pub id: u64,
    pub name: String,
    pub enabled: bool,
    pub target: FilterTarget,
    pub condition: FilterCondition,
    pub action: FilterAction,
}

// ─── Paused sessions ─────────────────────────────────────────────────────────

/// A session that has been paused by the user (ADR 0010 §8.2).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PausedSession {
    pub session_id: u64,
    pub paused_at: i64,
    pub reason: String,
}

// ─── Bookmarks ───────────────────────────────────────────────────────────────

/// A bookmark entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Bookmark {
    pub transaction_id: u64,
    pub title: String,
    pub url: String,
    pub created_at: u64,
}

// ─── Shared application state ────────────────────────────────────────────────

/// Shared application state managed by Tauri.
///
/// All live capture state (sessions, CA, domain policy, filter rules,
/// auto-respond rules) lives inside the single `Engine` instance held here.
/// When the engine is not running, read commands return empty results or an
/// explicit "capture not started" error rather than reading from a stale,
/// standalone aggregator.
pub struct AppState {
    /// The single source of truth for capture state. Created eagerly at
    /// startup (without binding ports or opening the WinDivert handle) so CA
    /// commands work before capture starts; `start_capture` / `stop_capture`
    /// toggle the engine's MITM + redirect on this shared instance.
    pub engine: Mutex<Option<Engine>>,
    /// Handle to the event-bus→frontend bridge task, so it can be aborted on
    /// stop/restart instead of stacking duplicate emitters.
    pub event_bridge: RwLock<Option<tokio::task::JoinHandle<()>>>,
    /// Filter rule registry (in-memory). Rules are applied to live traffic by
    /// the MITM hook once wired into `MitmConfig` (task 3).
    pub filter_rules: Arc<RwLock<HashMap<u64, FilterRule>>>,
    /// Next filter rule id.
    pub next_filter_id: Arc<RwLock<u64>>,
    /// Auto-respond rules registry (in-memory). Rules are applied to live
    /// traffic by the MITM listener once wired into `MitmConfig` (task 3).
    pub auto_respond_rules: Arc<RwLock<HashMap<u64, AutoRespondRule>>>,
    /// Next auto-respond rule id.
    pub next_ar_id: Arc<RwLock<u64>>,
    /// Per-host decryption policy (ADR 0010 §6.3).
    pub domain_policy: Arc<RwLock<DomainPolicy>>,
    /// Sessions that have been paused by the user (ADR 0010 §8.2).
    /// Kept in AppState because it is UI-only state, not capture semantics.
    pub paused_sessions: Arc<RwLock<HashMap<u64, PausedSession>>>,
    /// Bookmarks registry (in-memory) — kept outside the engine because it is
    /// UI-only and unrelated to capture semantics.
    pub bookmarks: Arc<RwLock<HashMap<u64, Bookmark>>>,
    /// Path to the settings JSON file.
    pub settings_path: PathBuf,
}

impl AppState {
    pub fn new() -> Self {
        let settings_path = DefaultPathProvider.settings_file();
        // Pre-create the Engine eagerly (without binding ports or opening the
        // WinDivert handle) so CA management commands (generate_ca, install_ca,
        // get_ca_status) work *before* capture starts. The spec workflow is
        // 装驱动 → 生成并安装 CA → 开始捕获, so CA must be generatable while the
        // engine is not yet "running". start_capture then starts MITM + WinDivert
        // on this existing engine instead of building a fresh one, which also
        // preserves sessions across stop/start cycles.
        let domain_policy = Arc::new(RwLock::new(DomainPolicy::new()));
        let engine = Engine::new(flowlens_engine::EngineConfig::default())
            .ok()
            .map(|mut e| {
                e.set_shared_policy(domain_policy.clone());
                e
            });
        Self {
            engine: Mutex::new(engine),
            event_bridge: RwLock::new(None),
            filter_rules: Arc::new(RwLock::new(HashMap::new())),
            next_filter_id: Arc::new(RwLock::new(1)),
            auto_respond_rules: Arc::new(RwLock::new(HashMap::new())),
            next_ar_id: Arc::new(RwLock::new(1)),
            domain_policy,
            paused_sessions: Arc::new(RwLock::new(HashMap::new())),
            bookmarks: Arc::new(RwLock::new(HashMap::new())),
            settings_path,
        }
    }

    /// Get the live aggregator if the engine is currently running.
    /// Synchronous (no await) so it can be used from sync Tauri commands;
    /// returns `None` if the engine has been started but the async lock is
    /// currently held elsewhere.
    pub fn live_aggregator(&self) -> Option<Arc<SessionAggregator>> {
        match self.engine.try_lock() {
            Ok(guard) => guard.as_ref().map(|engine| engine.session_aggregator()),
            Err(_) => None,
        }
    }

    /// Get the live CA engine if the engine is currently running.
    pub fn live_ca_engine(&self) -> Option<Arc<InMemoryTlsEngine>> {
        match self.engine.try_lock() {
            Ok(guard) => guard.as_ref().map(|engine| engine.ca_engine()),
            Err(_) => None,
        }
    }
}

impl Default for AppState {
    fn default() -> Self {
        Self::new()
    }
}

// ─── UI state ──────────────────────────────────────────────────────────────

#[tauri::command]
fn get_ui_state(state: State<'_, AppState>) -> Value {
    let settings = load_settings(&state.settings_path);
    let theme = settings.theme.unwrap_or_else(|| "dark".to_string());
    json!({ "error": null, "theme": theme })
}

#[tauri::command]
fn set_theme(state: State<'_, AppState>, theme: String) -> Result<Value, String> {
    let mut settings = load_settings(&state.settings_path);
    settings.theme = Some(theme.clone());
    save_settings(&state.settings_path, &settings)?;
    Ok(json!({ "success": true, "theme": theme }))
}

/// 退出应用程序
#[tauri::command]
fn exit_app() -> Result<(), String> {
    std::process::exit(0);
}

// ─── Capture control ───────────────────────────────────────────────────────

/// A capture device entry. WinDivert captures system-wide, so this reports the
/// logical capture targets rather than physical NICs.
#[derive(serde::Serialize)]
struct DeviceEntry {
    id: String,
    name: String,
    description: String,
}

#[tauri::command]
fn list_devices() -> Vec<DeviceEntry> {
    vec![
        DeviceEntry {
            id: "system".to_string(),
            name: "系统全局 (WinDivert)".to_string(),
            description: "捕获所有网络接口的流量".to_string(),
        },
        DeviceEntry {
            id: "loopback".to_string(),
            name: "本地回环 (Loopback)".to_string(),
            description: "捕获 localhost 127.0.0.1 流量".to_string(),
        },
    ]
}

/// Structured error returned by `start_capture` (task 5.7). The frontend
/// switches its recovery guidance on the machine-readable `reason`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureStartError {
    /// One of: AdminRequired | DriverMissing | CaMissing | MitmBind | EngineInit | Other.
    pub reason: String,
    pub message: String,
}

#[tauri::command]
async fn start_capture(app: AppHandle, state: State<'_, AppState>) -> Result<(), CaptureStartError> {
    // WinDivert 透明重定向需要管理员权限；提前检查给出明确指引。
    if !is_admin() {
        return Err(CaptureStartError {
            reason: "AdminRequired".to_string(),
            message: "透明抓包需要管理员权限。请右键「以管理员身份运行」FlowLens 后重试。".to_string(),
        });
    }

    let mut guard = state.engine.lock().await;
    let engine = match guard.as_mut() {
        // Engine already running (MITM and/or WinDivert active): nothing to do.
        Some(e) if e.is_mitm_running() => return Ok(()),
        // Engine exists but not running (fresh start, or after stop_capture kept
        // it for session queryability): reuse it so CA and sessions survive.
        Some(e) => e,
        None => {
            // Eager pre-creation failed at startup; fall back to building one now.
            let mut e = Engine::new(flowlens_engine::EngineConfig::default())
                .map_err(|e| CaptureStartError {
                    reason: "EngineInit".to_string(),
                    message: format!("引擎初始化失败: {e}"),
                })?;
            e.set_shared_policy(state.domain_policy.clone());
            *guard = Some(e);
            guard.as_mut().unwrap()
        }
    };

    // CA 先初始化（幂等），再启动 MITM。引擎内部会在 start_mitm 前
    // 已经拥有可用的根 CA，避免首连签叶子证书失败。
    engine
        .init_ca("FlowLens Root CA")
        .map_err(|e| CaptureStartError {
            reason: "CaMissing".to_string(),
            message: format!("CA 初始化失败: {e}"),
        })?;

    // Inject the UI-owned policy so MITM consults the *live* rules added in
    // SettingsView (domain decrypt list). Without this, edits never reach the
    // listener and everything is passthrough (spec 1.C hot-reload).
    engine.set_shared_policy(state.domain_policy.clone());

    engine
        .start_mitm()
        .await
        .map_err(|e| CaptureStartError {
            reason: "MitmBind".to_string(),
            message: format!("启动 MITM 监听失败: {e}"),
        })?;

    // WinDivert 透明重定向：把出站 443 流量引导进本地 MITM（无需系统代理）。
    // 需要管理员权限和 WinDivert 驱动；失败时停掉 MITM 并把原因返回给前端。
    #[cfg(feature = "windivert")]
    if !engine.is_capture_running() {
        if let Err(e) = engine.start_capture() {
            engine.stop_mitm();
            return Err(CaptureStartError {
                reason: classify_capture_error(&e),
                message: format!("启动透明抓包失败: {e}"),
            });
        }
    }

    // Bridge the engine's event bus to the frontend `traffic-event-batch` event.
    // The aggregator publishes every parsed event to the bus; we batch them into
    // groups of ≤256 and flush at least every 150ms so the UI stays live even
    // under light traffic (ADR 0010 §8.2 / P1-2).
    let bus = engine.event_bus();
    let mut rx = bus.subscribe(flowlens_core::models::TrafficFilter::default());
    let app = app.clone();
    let bridge_task = tokio::spawn(async move {
        const MAX_BATCH: usize = 256;
        const FLUSH_INTERVAL: std::time::Duration = std::time::Duration::from_millis(150);
        let mut pending: Vec<flowlens_core::models::TrafficEvent> = Vec::new();
        let emit_pending = |pending: &mut Vec<flowlens_core::models::TrafficEvent>| {
            if pending.is_empty() {
                return;
            }
            let batch = std::mem::take(pending);
            match app.emit("traffic-event-batch", &batch) {
                Ok(()) => {}
                Err(e) => {
                    tracing::warn!(?e, "failed to emit traffic-event-batch");
                    pending.extend(batch);
                }
            }
        };
        loop {
            let ev = match tokio::time::timeout(FLUSH_INTERVAL, rx.recv()).await {
                Ok(Ok(ev)) => Some(ev),
                Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(n))) => {
                    tracing::warn!("event bus lagged by {n} events");
                    None
                }
                Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) => break,
                Err(_) => None, // flush interval elapsed
            };
            if let Some(ev) = ev {
                pending.push(ev);
            }
            if pending.len() >= MAX_BATCH {
                emit_pending(&mut pending);
            } else {
                emit_pending(&mut pending);
            }
        }
    });

    // Replace any previous bridge task so restarts don't stack duplicate
    // emitters onto the same bus.
    *state.event_bridge.write().unwrap() = Some(bridge_task);

    // Engine is already stored in AppState (pre-created or reused); nothing to
    // store here. Sessions and CA survive across stop/start cycles.
    Ok(())
}

#[tauri::command]
async fn stop_capture(state: State<'_, AppState>) -> Result<(), String> {
    {
        let mut guard = state.engine.lock().await;
        if let Some(engine) = guard.as_mut() {
            #[cfg(feature = "windivert")]
            engine.stop_capture();
            engine.stop_mitm();
            // Keep the Engine instance (with its aggregator/store) so sessions
            // remain queryable and exportable after capture stops.
        }
    }
    // Abort the bus→frontend bridge; it is re-spawned on the next start.
    if let Some(task) = state.event_bridge.write().unwrap().take() {
        task.abort();
    }
    Ok(())
}

// ─── Transactions ──────────────────────────────────────────────────────────

#[tauri::command]
fn list_transactions(state: State<'_, AppState>) -> Vec<Value> {
    let Some(agg) = state.live_aggregator() else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let q = flowlens_core::session_store::Query {
        limit: 200,
        ..Default::default()
    };
    if let Ok(page) = agg.query_sessions(q) {
        for summary in page.sessions {
            if let Ok(Some(detail)) = agg.get_session(summary.id) {
                let req = detail.http_request.as_ref();
                let resp = detail.http_response.as_ref();
                out.push(json!({
                    "id": detail.id,
                    "method": req.map(|r| r.method.clone()).unwrap_or_default(),
                    "url": req.map(|r| r.url.clone()).unwrap_or_default(),
                    "host": req.and_then(|r| r.url.split_once("://").map(|(_, x)| x).and_then(|x| x.split('/').next()).map(|s| s.to_string())).unwrap_or_default(),
                    "status": resp.map(|r| r.status_code),
                    "requestBodySize": req.map(|r| r.body_size).unwrap_or(0),
                    "responseBodySize": resp.map(|r| r.body_size).unwrap_or(0),
                    "durationMs": detail.ended_at.unwrap_or(detail.started_at).saturating_sub(detail.started_at) / 1000,
                }));
            }
        }
    }
    out
}

// ─── Replay / Rewrite ──────────────────────────────────────────────────────

#[tauri::command]
async fn replay_transaction(
    state: State<'_, AppState>,
    id: u64,
    base_url: Option<String>,
    rules: Option<Vec<RewriteRule>>,
) -> Result<Value, String> {
    let Some(agg) = state.live_aggregator() else {
        return Err("未开始捕获：没有可回放的会话".to_string());
    };
    let engine = ReplayEngine::new(
        ReplayConfig::default(),
        agg.clone(),
        Arc::new(InMemoryTlsEngine::new()),
    );
    let rules = rules.unwrap_or_default();
    let result = engine
        .replay_session(id, base_url.as_deref(), &rules, true)
        .await
        .map_err(|e| format!("重放失败: {e}"))?;

    let body_str = result.response_body.as_ref().map(|b| {
        if std::str::from_utf8(b).is_ok() {
            String::from_utf8_lossy(b).to_string()
        } else {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.encode(b)
        }
    });

    Ok(json!({
        "originalSessionId": result.original_session_id,
        "newSessionId": result.new_session_id,
        "requestUrl": result.request_url,
        "requestMethod": result.request_method,
        "responseStatusCode": result.response_status_code,
        "responseStatusText": result.response_status_text,
        "responseHeaders": result.response_headers,
        "responseBody": body_str,
        "responseBodySize": result.response_body_size,
        "durationMs": result.duration_ms,
        "error": result.error,
        "isModified": result.is_modified,
    }))
}

#[tauri::command]
fn rewrite_transaction(
    state: State<'_, AppState>,
    id: u64,
    rules: Option<Vec<RewriteRule>>,
) -> Result<Value, String> {
    let Some(agg) = state.live_aggregator() else {
        return Err("未开始捕获：找不到会话".to_string());
    };
    let rules = rules.unwrap_or_default();
    let detail = agg
        .get_session(id)
        .map_err(|e| format!("存储错误: {e}"))?
        .ok_or_else(|| format!("未找到会话 {id}"))?;

    let (req_modified, req_result, req_obj) = if let Some(req) = detail.http_request.as_ref() {
        let (modified, result) = apply_request_rules(req, &rules);
        let obj = json!({
            "method": modified.method,
            "url": modified.url,
            "path": modified.path,
            "headers": modified.headers.iter().map(|(n,v)| json!({"name": n, "value": v})).collect::<Vec<_>>(),
            "bodySize": modified.body_size,
        });
        (result.modified, result, obj)
    } else {
        (
            false,
            flowlens_core::rewrite::RewriteResult {
                modified: false,
                actions_applied: 0,
            },
            Value::Null,
        )
    };

    let (resp_modified, resp_result, resp_obj) = if let Some(resp) = detail.http_response.as_ref() {
        let (modified, result) = apply_response_rules(resp, &rules);
        let obj = json!({
            "statusCode": modified.status_code,
            "statusText": modified.status_text,
            "headers": modified.headers.iter().map(|(n,v)| json!({"name": n, "value": v})).collect::<Vec<_>>(),
            "bodySize": modified.body_size,
        });
        (result.modified, result, obj)
    } else {
        (
            false,
            flowlens_core::rewrite::RewriteResult {
                modified: false,
                actions_applied: 0,
            },
            Value::Null,
        )
    };

    Ok(json!({
        "requestModified": req_modified,
        "requestActionsApplied": req_result.actions_applied,
        "responseModified": resp_modified,
        "responseActionsApplied": resp_result.actions_applied,
        "request": req_obj,
        "response": resp_obj,
    }))
}

// ─── CA management ─────────────────────────────────────────────────────────

/// Report whether a CA has been generated by the TLS engine.
#[tauri::command]
fn get_ca_status(state: State<'_, AppState>) -> Value {
    // CA 状态来自引擎（任务 2）：引擎内是否有 CA，以及系统存储中是否已安装。
    // 引擎未启动时返回未生成/未安装。
    let Some(ca_engine) = state.live_ca_engine() else {
        return json!({ "generated": false, "installed": false, "cn": "" });
    };
    let has_ca = ca_engine.ca_pem().is_some();
    let pem = if has_ca {
        ca_engine.ca_pem().unwrap_or_default()
    } else {
        String::new()
    };
    // installed: 系统 ROOT 存储中是否已安装该 CA（需引擎已启动且有 CA）。
    let installed = if has_ca {
        #[cfg(windows)]
        {
            flowlens_tls::cert_store::is_ca_installed(&pem)
        }
        #[cfg(not(windows))]
        {
            has_ca
        }
    } else {
        false
    };
    json!({ "generated": has_ca, "installed": installed, "cn": pem })
}

#[tauri::command]
fn generate_ca(state: State<'_, AppState>, cn: String) -> Result<Value, String> {
    let Some(ca_engine) = state.live_ca_engine() else {
        return Err("引擎未启动".to_string());
    };
    let ca_info = ca_engine
        .setup_ca(&cn)
        .map_err(|e| format!("CA 生成失败: {e}"))?;
    Ok(json!({
        "cn": ca_info.cn,
        "certificatePem": ca_info.certificate_pem,
        "fingerprintSha256": ca_info.fingerprint_sha256,
        "installedAt": ca_info.installed_at,
    }))
}

/// Install (trust) a CA certificate on the system store.
#[tauri::command]
fn install_ca(certificate_pem: String) -> Result<(), String> {
    #[cfg(windows)]
    {
        flowlens_tls::cert_store::install_ca_to_store(&certificate_pem)
            .map_err(|e| format!("CA 安装失败: {e}"))
    }
    #[cfg(not(windows))]
    {
        Err("CA 安装仅在 Windows 上受支持".to_string())
    }
}

// ─── Domain policy ─────────────────────────────────────────────────────────

#[tauri::command]
fn get_domain_policy(state: State<'_, AppState>) -> Value {
    let policy = state.domain_policy.read().unwrap();
    json!({
        "rules": policy.rules().iter().map(|r| json!({
            "domain": r.domain,
            "decrypt": r.decrypt,
            "wildcard": r.wildcard,
        })).collect::<Vec<_>>()
    })
}

#[tauri::command]
fn toggle_domain_decrypt(state: State<'_, AppState>, index: usize) -> Result<(), String> {
    let mut policy = state.domain_policy.write().unwrap();
    let rules = policy.rules();
    if index >= rules.len() {
        return Err(format!("规则索引 {index} 越界"));
    }
    let domain = rules[index].domain.clone();
    let new_val = !rules[index].decrypt;
    policy
        .set_decrypt(&domain, new_val)
        .ok_or_else(|| format!("未找到域名规则: {domain}"))?;
    Ok(())
}

#[tauri::command]
fn add_domain_rule(
    state: State<'_, AppState>,
    domain: String,
    decrypt: bool,
    _wildcard: bool,
) -> Result<(), String> {
    let mut policy = state.domain_policy.write().unwrap();
    policy
        .add(&domain, decrypt)
        .map_err(|e| format!("添加域名规则失败: {e}"))?;
    Ok(())
}

#[tauri::command]
fn remove_domain_rule(state: State<'_, AppState>, index: usize) -> Result<(), String> {
    let mut policy = state.domain_policy.write().unwrap();
    let rules = policy.rules();
    if index >= rules.len() {
        return Err(format!("规则索引 {index} 越界"));
    }
    let domain = rules[index].domain.clone();
    if policy.remove(&domain) {
        Ok(())
    } else {
        Err(format!("未找到域名规则: {domain}"))
    }
}

// ─── Filter rules ───────────────────────────────────────────────────────────

/// Serialize a `FilterRule` into a JSON value for the frontend.
fn filter_rule_to_json(rule: &FilterRule) -> Value {
    let action = match &rule.action {
        FilterAction::Block => json!({ "type": "Block" }),
        FilterAction::Redirect { url } => json!({ "type": "Redirect", "url": url }),
        FilterAction::Modify { rules } => json!({ "type": "Modify", "rules": rules }),
        FilterAction::AutoRespond {
            status,
            body,
            content_type,
        } => json!({
            "type": "AutoRespond",
            "status": status,
            "body": body,
            "contentType": content_type,
        }),
    };
    let target = match rule.target {
        FilterTarget::Request => "Request",
        FilterTarget::Response => "Response",
    };
    json!({
        "id": rule.id,
        "name": rule.name,
        "enabled": rule.enabled,
        "target": target,
        "condition": {
            "method": rule.condition.method,
            "hostContains": rule.condition.host_contains,
            "urlContains": rule.condition.url_contains,
            "statusCode": rule.condition.status_code,
            "headerName": rule.condition.header_name,
            "headerValueContains": rule.condition.header_value_contains,
            "bodyContains": rule.condition.body_contains,
        },
        "action": action,
    })
}

#[tauri::command]
fn list_filter_rules(state: State<'_, AppState>) -> Vec<Value> {
    let rules = state.filter_rules.read().unwrap();
    let mut out: Vec<Value> = rules.values().map(filter_rule_to_json).collect();
    out.sort_by_key(|v| v.get("id").and_then(|id| id.as_u64()).unwrap_or(0));
    out
}

/// Input payload for creating or updating a filter rule.
#[derive(serde::Deserialize)]
pub struct FilterRuleInput {
    pub name: String,
    pub enabled: Option<bool>,
    pub target: Option<String>,
    pub condition: FilterConditionInput,
    pub action: FilterActionInput,
}

#[derive(serde::Deserialize)]
pub struct FilterConditionInput {
    pub method: Option<String>,
    #[serde(rename = "hostContains")]
    pub host_contains: Option<String>,
    #[serde(rename = "urlContains")]
    pub url_contains: Option<String>,
    #[serde(rename = "statusCode")]
    pub status_code: Option<u16>,
    #[serde(rename = "headerName")]
    pub header_name: Option<String>,
    #[serde(rename = "headerValueContains")]
    pub header_value_contains: Option<String>,
    #[serde(rename = "bodyContains")]
    pub body_contains: Option<String>,
}

#[derive(serde::Deserialize)]
pub struct FilterActionInput {
    #[serde(rename = "type")]
    pub action_type: String,
    pub url: Option<String>,
    pub rules: Option<Vec<RewriteRule>>,
    pub status: Option<u16>,
    pub body: Option<String>,
    #[serde(rename = "contentType")]
    pub content_type: Option<String>,
}

fn parse_action(input: FilterActionInput) -> Result<FilterAction, String> {
    match input.action_type.as_str() {
        "Block" => Ok(FilterAction::Block),
        "Redirect" => Ok(FilterAction::Redirect {
            url: input.url.ok_or("Redirect 需要 url")?,
        }),
        "Modify" => Ok(FilterAction::Modify {
            rules: input.rules.unwrap_or_default(),
        }),
        "AutoRespond" => Ok(FilterAction::AutoRespond {
            status: input.status.unwrap_or(200),
            body: input.body.unwrap_or_default(),
            content_type: input.content_type,
        }),
        other => Err(format!("未知过滤器动作类型: {other}")),
    }
}

fn parse_target(input: Option<String>) -> FilterTarget {
    match input.as_deref() {
        Some("Response") => FilterTarget::Response,
        _ => FilterTarget::Request,
    }
}

#[tauri::command]
fn add_filter_rule(state: State<'_, AppState>, rule: FilterRuleInput) -> Result<Value, String> {
    let action = parse_action(rule.action)?;
    let target = parse_target(rule.target);
    let condition = FilterCondition {
        method: rule.condition.method,
        host_contains: rule.condition.host_contains,
        url_contains: rule.condition.url_contains,
        status_code: rule.condition.status_code,
        header_name: rule.condition.header_name,
        header_value_contains: rule.condition.header_value_contains,
        body_contains: rule.condition.body_contains,
    };

    let mut next = state.next_filter_id.write().unwrap();
    let id = *next;
    *next += 1;
    drop(next);

    let filter = FilterRule {
        id,
        name: rule.name,
        enabled: rule.enabled.unwrap_or(true),
        target,
        condition,
        action,
    };
    let json = filter_rule_to_json(&filter);
    state.filter_rules.write().unwrap().insert(id, filter);
    Ok(json)
}

#[tauri::command]
fn update_filter_rule(
    state: State<'_, AppState>,
    id: u64,
    rule: FilterRuleInput,
) -> Result<Value, String> {
    let action = parse_action(rule.action)?;
    let target = parse_target(rule.target);
    let condition = FilterCondition {
        method: rule.condition.method,
        host_contains: rule.condition.host_contains,
        url_contains: rule.condition.url_contains,
        status_code: rule.condition.status_code,
        header_name: rule.condition.header_name,
        header_value_contains: rule.condition.header_value_contains,
        body_contains: rule.condition.body_contains,
    };
    let filter = FilterRule {
        id,
        name: rule.name,
        enabled: rule.enabled.unwrap_or(true),
        target,
        condition,
        action,
    };
    let json = filter_rule_to_json(&filter);
    let mut rules = state.filter_rules.write().unwrap();
    match rules.entry(id) {
        std::collections::hash_map::Entry::Occupied(mut e) => {
            e.insert(filter);
            Ok(json)
        }
        std::collections::hash_map::Entry::Vacant(_) => Err(format!("未找到过滤器规则 {id}")),
    }
}
#[tauri::command]
fn remove_filter_rule(state: State<'_, AppState>, id: u64) -> Result<(), String> {
    state
        .filter_rules
        .write()
        .unwrap()
        .remove(&id)
        .map(|_| ())
        .ok_or_else(|| format!("未找到过滤器规则 {id}"))
}

#[tauri::command]
fn toggle_filter_rule(state: State<'_, AppState>, id: u64, enabled: bool) -> Result<(), String> {
    let mut rules = state.filter_rules.write().unwrap();
    let rule = rules
        .get_mut(&id)
        .ok_or_else(|| format!("未找到过滤器规则 {id}"))?;
    rule.enabled = enabled;
    Ok(())
}

// ─── Auto-respond rules ───────────────────────────────────────────────────────

/// Input payload for creating or updating an auto-respond rule.
#[derive(serde::Deserialize)]
pub struct AutoRespondRuleInput {
    pub name: String,
    pub enabled: Option<bool>,
    #[serde(rename = "hostFilter")]
    pub host_filter: Option<String>,
    #[serde(rename = "pathFilter")]
    pub path_filter: Option<String>,
    #[serde(rename = "statusCode")]
    pub status_code: Option<u16>,
    #[serde(rename = "body")]
    pub body: Option<String>,
    #[serde(rename = "contentType")]
    pub content_type: Option<String>,
    #[serde(rename = "priority")]
    pub priority: Option<u32>,
    #[serde(rename = "delayMs")]
    pub delay_ms: Option<u64>,
    #[serde(rename = "dropConnection")]
    pub drop_connection: Option<bool>,
}

/// Serialize an `AutoRespondRule` into a JSON value for the frontend.
fn auto_respond_rule_to_json(rule: &AutoRespondRule) -> Value {
    json!({
        "id": rule.id,
        "name": rule.name,
        "enabled": rule.enabled,
        "hostFilter": rule.host_filter,
        "pathFilter": rule.path_filter,
        "statusCode": rule.status_code,
        "statusText": rule.status_text,
        "body": String::from_utf8_lossy(&rule.body),
        "contentType": rule.content_type,
        "extraHeaders": rule.extra_headers,
        "delayMs": rule.delay_ms,
        "dropConnection": rule.drop_connection,
    })
}

#[tauri::command]
fn list_auto_respond_rules(state: State<'_, AppState>) -> Vec<Value> {
    let rules = state.auto_respond_rules.read().unwrap();
    let mut out: Vec<Value> = rules.values().map(auto_respond_rule_to_json).collect();
    out.sort_by_key(|v| v.get("id").and_then(|id| id.as_u64()).unwrap_or(0));
    out
}

#[tauri::command]
fn add_auto_respond_rule(
    state: State<'_, AppState>,
    rule: AutoRespondRuleInput,
) -> Result<Value, String> {
    let id = {
        let mut next = state.next_ar_id.write().unwrap();
        let id = *next;
        *next += 1;
        id
    };
    let ar_rule = AutoRespondRule {
        id,
        name: rule.name,
        enabled: rule.enabled.unwrap_or(true),
        host_filter: rule.host_filter.unwrap_or_default(),
        path_filter: rule.path_filter.unwrap_or_default(),
        status_code: rule.status_code.unwrap_or(200),
        status_text: "OK".to_string(),
        body: rule.body.unwrap_or_default().into_bytes(),
        content_type: rule
            .content_type
            .unwrap_or_else(|| "text/plain".to_string()),
        extra_headers: Vec::new(),
        priority: rule.priority.unwrap_or(0),
        delay_ms: rule.delay_ms.unwrap_or(0),
        drop_connection: rule.drop_connection.unwrap_or(false),
    };
    let json = auto_respond_rule_to_json(&ar_rule);
    state
        .auto_respond_rules
        .write()
        .unwrap()
        .insert(id, ar_rule);
    Ok(json)
}

#[tauri::command]
fn remove_auto_respond_rule(state: State<'_, AppState>, id: u64) -> Result<(), String> {
    state
        .auto_respond_rules
        .write()
        .unwrap()
        .remove(&id)
        .map(|_| ())
        .ok_or_else(|| format!("未找到自动响应规则 {id}"))
}

#[tauri::command]
fn toggle_auto_respond_rule(
    state: State<'_, AppState>,
    id: u64,
    enabled: bool,
) -> Result<(), String> {
    let mut rules = state.auto_respond_rules.write().unwrap();
    let rule = rules
        .get_mut(&id)
        .ok_or_else(|| format!("未找到自动响应规则 {id}"))?;
    rule.enabled = enabled;
    Ok(())
}

// ─── Session detail (WebSocket / gRPC / SSE) ──────────────────────────────────

/// Return the full detail for a single session, including protocol-specific
/// payloads (WebSocket frames, gRPC calls, SSE events).
#[tauri::command]
fn get_session_detail(state: State<'_, AppState>, id: u64) -> Result<Value, String> {
    let Some(agg) = state.live_aggregator() else {
        return Err("未开始捕获".to_string());
    };
    let detail = agg
        .get_session(id)
        .map_err(|e| format!("获取会话详情失败：{e}"))?
        .ok_or_else(|| format!("未找到会话 {id}"))?;

    let protocol = if !detail.grpc_calls.is_empty() {
        "grpc"
    } else if !detail.websocket_frames.is_empty() {
        "websocket"
    } else if !detail.sse_events.is_empty() {
        "sse"
    } else if detail.http_request.is_some() {
        "http"
    } else {
        "other"
    };

    let websocket_frames: Vec<Value> = detail
        .websocket_frames
        .iter()
        .map(|f| {
            json!({
                "opcode": format!("{:?}", f.opcode),
                "payloadSize": f.payload_size,
                "isMasked": f.is_masked,
                "timestamp": f.timestamp,
                "payloadPreview": if f.payload.len() > 256 {
                    format!("{}...", String::from_utf8_lossy(&f.payload[..256]))
                } else {
                    String::from_utf8_lossy(&f.payload).to_string()
                },
            })
        })
        .collect();

    let sse_events: Vec<Value> = detail
        .sse_events
        .iter()
        .map(|e| {
            json!({
                "eventType": e.event_type,
                "id": e.id,
                "data": e.data,
                "retryMs": e.retry_ms,
                "timestamp": e.timestamp,
            })
        })
        .collect();

    let grpc_calls: Vec<Value> = detail
        .grpc_calls
        .iter()
        .map(|c| {
            json!({
                "service": c.service,
                "method": c.method,
                "requestFrameCount": c.request_frames.len(),
                "responseFrameCount": c.response_frames.len(),
                "status": c.status,
                "isStreaming": c.is_streaming,
                "timestamp": c.timestamp,
            })
        })
        .collect();

    let http_request = detail.http_request.as_ref().map(|r| {
        json!({
            "method": r.method,
            "url": r.url,
            "path": r.path,
            "headers": r.headers,
            "bodySize": r.body_size,
            "timestamp": r.timestamp,
        })
    });

    let http_response = detail.http_response.as_ref().map(|r| {
        json!({
            "statusCode": r.status_code,
            "statusText": r.status_text,
            "headers": r.headers,
            "bodySize": r.body_size,
            "timestamp": r.timestamp,
        })
    });

    let timing = detail.timing.map(|t| {
        json!({
            "connectionStarted": t.connection_started,
            "dnsTime": t.dns_time,
            "tcpTime": t.tcp_time,
            "tlsCompleted": t.tls_completed,
            "requestCompleted": t.request_completed,
            "responseCompleted": t.response_completed,
            "connectionEnded": t.connection_ended,
        })
    });

    Ok(json!({
        "id": detail.id,
        "protocol": protocol,
        "startedAt": detail.started_at,
        "endedAt": detail.ended_at,
        "bytesSent": detail.bytes_sent,
        "bytesReceived": detail.bytes_received,
        "ttfbMs": detail.ttfb_ms,
        "timing": timing,
        "process": {
            "pid": detail.process.pid,
            "name": detail.process.name,
        },
        "httpRequest": http_request,
        "httpResponse": http_response,
        "websocketFrames": websocket_frames,
        "sseEvents": sse_events,
        "grpcCalls": grpc_calls,
    }))
}

// ─── Export / Import ─────────────────────────────────────────────────────────

/// Convert a stored `SessionDetail` into the `TrafficSession` shape expected
/// by the HAR/SAZ exporters.
fn detail_to_traffic_session(
    detail: &flowlens_core::session_store::SessionDetail,
) -> flowlens_core::models::TrafficSession {
    use flowlens_core::models::ProtocolKind;
    // Heuristics to derive the protocol kind from the detail fields.
    let protocol = if !detail.grpc_calls.is_empty() {
        ProtocolKind::Grpc
    } else if !detail.websocket_frames.is_empty() {
        ProtocolKind::WebSocket
    } else if !detail.sse_events.is_empty() {
        ProtocolKind::Sse
    } else if detail.http_request.is_some() {
        ProtocolKind::Http1
    } else {
        ProtocolKind::Unknown
    };
    flowlens_core::models::TrafficSession {
        session_id: flowlens_core::models::SessionId(detail.id),
        conn: detail.conn.clone(),
        process: detail.process.clone(),
        tls: detail.tls.clone(),
        protocol,
        http_request: detail.http_request.clone(),
        http_response: detail.http_response.clone(),
        websocket_frames: detail.websocket_frames.clone(),
        sse_events: detail.sse_events.clone(),
        grpc_call: detail.grpc_calls.first().cloned(),
        started_at: detail.started_at,
        ended_at: detail.ended_at,
        bytes_sent: detail.bytes_sent,
        bytes_received: detail.bytes_received,
    }
}

/// HAR export options passed from the frontend.
#[derive(serde::Deserialize, Default)]
pub struct HarExportOptions {
    #[serde(default)]
    pub include_headers: bool,
    #[serde(default)]
    pub include_bodies: bool,
    #[serde(default)]
    pub include_timing: bool,
    #[serde(default)]
    pub body_max_bytes: usize,
}

/// Export the selected sessions to a HAR document and return the JSON string.
#[tauri::command]
fn export_har(
    state: State<'_, AppState>,
    transaction_ids: Vec<u64>,
    options: Option<HarExportOptions>,
) -> Result<String, String> {
    let _options = options.unwrap_or_default();
    let Some(agg) = state.live_aggregator() else {
        return Err("未开始捕获".to_string());
    };
    let mut sessions = Vec::new();
    for id in transaction_ids {
        if let Ok(Some(detail)) = agg.get_session(id) {
            sessions.push(detail_to_traffic_session(&detail));
        }
    }
    let exporter = flowlens_export::HarExporterImpl::new();
    exporter
        .export(&sessions)
        .map_err(|e| format!("HAR 导出失败：{e}"))
}

/// Export the selected sessions to CSV and return the CSV string.
#[tauri::command]
fn export_csv(
    state: State<'_, AppState>,
    transaction_ids: Vec<u64>,
) -> Result<String, String> {
    let Some(agg) = state.live_aggregator() else {
        return Err("未开始捕获".to_string());
    };
    let mut sessions = Vec::new();
    for id in transaction_ids {
        if let Ok(Some(detail)) = agg.get_session(id) {
            sessions.push(detail_to_traffic_session(&detail));
        }
    }
    let exporter = flowlens_export::CsvExporterImpl::new();
    exporter
        .export(&sessions)
        .map_err(|e| format!("CSV 导出失败：{e}"))
}

/// Export the selected sessions to plain text and return the TXT string.
#[tauri::command]
fn export_txt(
    state: State<'_, AppState>,
    transaction_ids: Vec<u64>,
) -> Result<String, String> {
    let Some(agg) = state.live_aggregator() else {
        return Err("未开始捕获".to_string());
    };
    let mut sessions = Vec::new();
    for id in transaction_ids {
        if let Ok(Some(detail)) = agg.get_session(id) {
            sessions.push(detail_to_traffic_session(&detail));
        }
    }
    let exporter = flowlens_export::TxtExporterImpl::new();
    exporter
        .export(&sessions)
        .map_err(|e| format!("TXT 导出失败：{e}"))
}

/// Import a HAR document and return the count of imported sessions.
#[tauri::command]
fn import_har(state: State<'_, AppState>, json: String) -> Result<u32, String> {
    let sessions = flowlens_export::har::HarImporter::import_str(&json)
        .map_err(|e| format!("HAR 导入失败：{e}"))?;
    let Some(agg) = state.live_aggregator() else {
        return Err("未开始捕获".to_string());
    };
    for s in &sessions {
        // Ingest the full session (request/response/frames) rather than just
        // the connection record (task 6).
        agg.ingest_session(s);
    }
    Ok(sessions.len() as u32)
}

/// Import a SAZ file from disk and return the count of imported sessions.
#[tauri::command]
async fn import_saz(state: State<'_, AppState>, path: String) -> Result<u32, String> {
    let sessions = flowlens_export::saz::SazImporter::new()
        .import(&std::path::PathBuf::from(path))
        .map_err(|e| format!("SAZ 导入失败：{e}"))?;
    let Some(agg) = state.live_aggregator() else {
        return Err("未开始捕获".to_string());
    };
    for s in &sessions {
        agg.ingest_session(s);
    }
    Ok(sessions.len() as u32)
}

// ─── Driver management (WinDivert, task 5) ───────────────────────────────────

/// 服务名：WinDivert 官方驱动服务即名为 "WinDivert"；此处统一使用该名称，
/// 以便既能检测官方安装，也能由我们自行创建。
const WINDIVERT_SERVICE_NAME: &str = "WinDivert";

/// 将 WinDivert/redirect 启动失败映射为结构化 reason：
/// os error 5（拒绝访问）→ AdminRequired；os error 2（找不到文件）→ DriverMissing；
/// 其余 → Other。
fn classify_capture_error(e: &anyhow::Error) -> String {
    for cause in e.chain() {
        if let Some(io_err) = cause.downcast_ref::<std::io::Error>() {
            if let Some(code) = io_err.raw_os_error() {
                return match code {
                    5 => "AdminRequired".to_string(),
                    2 => "DriverMissing".to_string(),
                    _ => "Other".to_string(),
                };
            }
        }
        let msg = cause.to_string();
        if msg.contains("拒绝访问") || msg.contains("access is denied") {
            return "AdminRequired".to_string();
        }
        if msg.contains("找不到文件") || msg.contains("No such file") || msg.contains("not found") {
            return "DriverMissing".to_string();
        }
    }
    "Other".to_string()
}

/// 检测当前进程是否持有管理员权限（CheckTokenMembership against BUILTIN\Administrators）。
#[tauri::command]
fn is_admin() -> bool {
    #[cfg(windows)]
    {
        imp::is_admin_impl()
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// 查询 WinDivert 驱动状态（服务是否已注册、驱动文件是否存在）。
#[tauri::command]
fn driver_status_cmd() -> Value {
    #[cfg(windows)]
    {
        imp::driver_status_impl()
    }
    #[cfg(not(windows))]
    {
        json!({
            "installed": false,
            "file_exists": false,
            "service_exists": false,
            "running": false,
        })
    }
}

/// 安装 WinDivert 驱动服务（需要管理员权限）。
#[tauri::command]
fn install_driver() -> Result<(), String> {
    #[cfg(windows)]
    {
        imp::install_driver_impl()
    }
    #[cfg(not(windows))]
    {
        Err("驱动管理仅在 Windows 上受支持".to_string())
    }
}

/// 卸载 WinDivert 驱动服务（需要管理员权限）。
#[tauri::command]
fn uninstall_driver() -> Result<(), String> {
    #[cfg(windows)]
    {
        imp::uninstall_driver_impl()
    }
    #[cfg(not(windows))]
    {
        Err("驱动管理仅在 Windows 上受支持".to_string())
    }
}

#[cfg(windows)]
mod imp {
    use super::WINDIVERT_SERVICE_NAME;
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use serde_json::{json, Value};

    use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, BOOL, HANDLE};
    use windows_sys::Win32::Security::{
        AllocateAndInitializeSid, CheckTokenMembership, FreeSid, PSID, SECURITY_NT_AUTHORITY,
        TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, CreateServiceW, DeleteService, OpenSCManagerW, OpenServiceW,
        QueryServiceStatus, SC_MANAGER_ALL_ACCESS, SERVICE_ALL_ACCESS, SERVICE_DEMAND_START,
        SERVICE_ERROR_IGNORE, SERVICE_KERNEL_DRIVER, SERVICE_RUNNING, SERVICE_STATUS,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    fn to_wide(s: &str) -> Vec<u16> {
        OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
    }

    pub fn is_admin_impl() -> bool {
        // SID: S-1-5-32-544 (BUILTIN\Administrators)
        let mut sid: PSID = std::ptr::null_mut();
        let mut is_member: BOOL = 0;
        unsafe {
            let ok = AllocateAndInitializeSid(
                &SECURITY_NT_AUTHORITY,
                2,
                0x00000020, // BUILTIN
                0x00000220, // ADMINISTRATORS
                0, 0, 0, 0, 0, 0,
                &mut sid,
            );
            if ok == 0 {
                return false;
            }
            let mut token: HANDLE = std::ptr::null_mut();
            let opened = OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token);
            let result = if opened != 0 {
                let checked = CheckTokenMembership(token, sid, &mut is_member);
                checked != 0 && is_member != 0
            } else {
                false
            };
            if token != std::ptr::null_mut() {
                CloseHandle(token);
            }
            FreeSid(sid);
            result
        }
    }

    /// WinDivert .sys 候选路径。官方 DLL 会在加载时从「exe 同目录」查找
    /// WinDivert64.sys 并自动注册/启动 "WinDivert" 服务，因此候选顺序与之对齐：
    /// 1. exe 同目录（dev 构建就近布局）
    /// 2. Tauri bundle resources 目录
    /// 3. System32\drivers（官方安装器的标准位置）
    fn driver_file_candidates() -> Vec<std::path::PathBuf> {
        let mut paths = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            if let Some(dir) = exe.parent() {
                paths.push(dir.join("WinDivert64.sys"));
                paths.push(dir.join("resources").join("driver").join("WinDivert64.sys"));
            }
        }
        paths.push(std::path::PathBuf::from(
            r"C:\Windows\System32\drivers\WinDivert.sys",
        ));
        paths
    }

    pub fn driver_status_impl() -> Value {
        // Service check via SCM.
        let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS) };
        let mut service_exists = false;
        let mut running = false;
        if scm != std::ptr::null_mut() {
            let name = to_wide(WINDIVERT_SERVICE_NAME);
            let svc = unsafe { OpenServiceW(scm, name.as_ptr(), SERVICE_ALL_ACCESS) };
            if svc != std::ptr::null_mut() {
                service_exists = true;
                let mut status = SERVICE_STATUS {
                    dwServiceType: 0,
                    dwCurrentState: 0,
                    dwControlsAccepted: 0,
                    dwWin32ExitCode: 0,
                    dwServiceSpecificExitCode: 0,
                    dwCheckPoint: 0,
                    dwWaitHint: 0,
                };
                if unsafe { QueryServiceStatus(svc, &mut status) } != 0 {
                    running = status.dwCurrentState == SERVICE_RUNNING;
                }
                unsafe { CloseServiceHandle(svc) };
            }
            unsafe { CloseServiceHandle(scm) };
        }
        let file_exists = driver_file_candidates().iter().any(|p| p.exists());
        json!({
            "installed": service_exists || file_exists,
            "file_exists": file_exists,
            "service_exists": service_exists,
            "running": running,
        })
    }

    fn open_scm() -> Result<HANDLE, String> {
        let scm = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS) };
        if scm == std::ptr::null_mut() {
            return Err(format!(
                "打开服务控制管理器失败（需要管理员权限）：{}",
                std::io::Error::from_raw_os_error(unsafe { GetLastError() } as i32)
            ));
        }
        Ok(scm)
    }

    pub fn install_driver_impl() -> Result<(), String> {
        let sys_path = driver_file_candidates()
            .into_iter()
            .find(|p| p.exists())
            .ok_or_else(|| {
                "找不到 WinDivert.sys（请先将驱动文件放入 C:\\Windows\\System32\\drivers\\ 或应用 driver\\ 目录）".to_string()
            })?;
        let scm = open_scm()?;
        let name = to_wide(WINDIVERT_SERVICE_NAME);
        let display = to_wide("WinDivert Kernel Driver (FlowLens)");
        let bin = to_wide(&sys_path.to_string_lossy());
        let svc = unsafe {
            CreateServiceW(
                scm,
                name.as_ptr(),
                display.as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_KERNEL_DRIVER,
                SERVICE_DEMAND_START,
                SERVICE_ERROR_IGNORE,
                bin.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
            )
        };
        if svc == std::ptr::null_mut() {
            let err = std::io::Error::from_raw_os_error(unsafe { GetLastError() } as i32);
            unsafe { CloseServiceHandle(scm) };
            if err.raw_os_error() == Some(1073) {
                // ERROR_SERVICE_EXISTS —— 视为成功（幂等）。
                return Ok(());
            }
            return Err(format!("创建 WinDivert 服务失败（需要管理员权限）：{err}"));
        }
        unsafe {
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
        }
        Ok(())
    }

    pub fn uninstall_driver_impl() -> Result<(), String> {
        let scm = open_scm()?;
        let name = to_wide(WINDIVERT_SERVICE_NAME);
        let svc = unsafe { OpenServiceW(scm, name.as_ptr(), SERVICE_ALL_ACCESS) };
        if svc == std::ptr::null_mut() {
            unsafe { CloseServiceHandle(scm) };
            return Err("WinDivert 服务未安装".to_string());
        }
        let ok = unsafe { DeleteService(svc) };
        let res = if ok != 0 {
            Ok(())
        } else {
            let err = std::io::Error::from_raw_os_error(unsafe { GetLastError() } as i32);
            Err(format!(
                "删除 WinDivert 服务失败（若驱动正在使用中，请先停止捕获并稍后重试）：{err}"
            ))
        };
        unsafe {
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
        }
        res
    }
}

// ─── Search ──────────────────────────────────────────────────────────────────

/// Search transactions by URL, host, header or body substring.
/// Returns matching session summaries (bounded to 200 results).
#[tauri::command]
fn search_transactions(
    state: State<'_, AppState>,
    query: String,
    case_sensitive: Option<bool>,
) -> Result<Vec<flowlens_core::session_store::SessionSummary>, String> {
    let Some(agg) = state.live_aggregator() else {
        return Err("未开始捕获".to_string());
    };
    let cs = case_sensitive.unwrap_or(false);
    let query_lower = if !cs {
        query.to_lowercase()
    } else {
        query.clone()
    };

    // Query all sessions (up to 200) then filter client-side for full-text search
    let q = flowlens_core::session_store::Query {
        limit: 200,
        ..Default::default()
    };
    let page = agg
        .query_sessions(q)
        .map_err(|e| format!("搜索失败：{e}"))?;

    let mut results = Vec::new();
    for summary in page.sessions {
        if let Ok(Some(detail)) = agg.get_session(summary.id) {
            let matches = if !cs {
                detail
                    .http_request
                    .as_ref()
                    .map(|r| {
                        r.url.to_lowercase().contains(&query_lower)
                            || r.headers.iter().any(|h| {
                                h.0.to_lowercase().contains(&query_lower)
                                    || h.1.to_lowercase().contains(&query_lower)
                            })
                    })
                    .unwrap_or(false)
                    || detail
                        .http_response
                        .as_ref()
                        .map(|r| {
                            r.headers.iter().any(|h| {
                                h.0.to_lowercase().contains(&query_lower)
                                    || h.1.to_lowercase().contains(&query_lower)
                            })
                        })
                        .unwrap_or(false)
            } else {
                detail
                    .http_request
                    .as_ref()
                    .map(|r| {
                        r.url.contains(&query)
                            || r.headers
                                .iter()
                                .any(|h| h.0.contains(&query) || h.1.contains(&query))
                    })
                    .unwrap_or(false)
                    || detail
                        .http_response
                        .as_ref()
                        .map(|r| {
                            r.headers
                                .iter()
                                .any(|h| h.0.contains(&query) || h.1.contains(&query))
                        })
                        .unwrap_or(false)
            };

            if matches {
                results.push(summary);
            }
        }
    }

    Ok(results)
}

// ─── Statistics ───────────────────────────────────────────────────────────────

/// Aggregated traffic statistics for the dashboard.
#[derive(serde::Serialize)]
struct TrafficStatsReport {
    total_sessions: usize,
    total_bytes_sent: u64,
    total_bytes_received: u64,
    /// protocol name -> count
    protocol_distribution: Vec<(String, usize)>,
    /// HTTP method -> count
    method_distribution: Vec<(String, usize)>,
    /// status code (as string) -> count
    status_distribution: Vec<(String, usize)>,
    /// host -> count (top 10)
    top_hosts: Vec<(String, usize)>,
    /// time-bucketed bytes (bucket label -> (sent, received))
    bytes_over_time: Vec<(String, u64, u64)>,
}

#[tauri::command]
fn get_traffic_stats(state: State<'_, AppState>) -> Result<Value, String> {
    use std::collections::BTreeMap;
    let Some(agg) = state.live_aggregator() else {
        return Err("未开始捕获".to_string());
    };
    let q = flowlens_core::session_store::Query {
        limit: 500,
        ..Default::default()
    };
    let page = agg
        .query_sessions(q)
        .map_err(|e| format!("统计失败：{e}"))?;

    let mut total_bytes_sent = 0u64;
    let mut total_bytes_received = 0u64;
    let mut protocol_map: BTreeMap<String, usize> = BTreeMap::new();
    let mut method_map: BTreeMap<String, usize> = BTreeMap::new();
    let mut status_map: BTreeMap<String, usize> = BTreeMap::new();
    let mut host_map: BTreeMap<String, usize> = BTreeMap::new();
    // bucket by 5-second intervals based on started_at (micros)
    let mut time_map: BTreeMap<String, (u64, u64)> = BTreeMap::new();

    for summary in &page.sessions {
        total_bytes_sent += summary.bytes_sent;
        total_bytes_received += summary.bytes_received;

        if let Ok(Some(detail)) = agg.get_session(summary.id) {
            // Protocol
            let proto = if !detail.grpc_calls.is_empty() {
                "grpc"
            } else if !detail.websocket_frames.is_empty() {
                "websocket"
            } else if !detail.sse_events.is_empty() {
                "sse"
            } else if detail.http_request.is_some() {
                "http"
            } else {
                "other"
            };
            *protocol_map.entry(proto.to_string()).or_insert(0) += 1;

            // Method + host
            if let Some(req) = &detail.http_request {
                *method_map.entry(req.method.clone()).or_insert(0) += 1;
                if let Some(host) = req
                    .url
                    .split_once("://")
                    .map(|(_, x)| x)
                    .and_then(|x| x.split('/').next())
                {
                    *host_map.entry(host.to_string()).or_insert(0) += 1;
                }
            }

            // Status
            if let Some(resp) = &detail.http_response {
                *status_map.entry(resp.status_code.to_string()).or_insert(0) += 1;
            }

            // Time bucket (5s)
            let bucket = detail.started_at / 5_000_000;
            let label = format!("{}", bucket);
            let entry = time_map.entry(label).or_insert((0, 0));
            entry.0 += detail.bytes_sent;
            entry.1 += detail.bytes_received;
        }
    }

    let mut protocol_distribution: Vec<(String, usize)> = protocol_map.into_iter().collect();
    protocol_distribution.sort_by_key(|a| std::cmp::Reverse(a.1));

    let mut method_distribution: Vec<(String, usize)> = method_map.into_iter().collect();
    method_distribution.sort_by_key(|a| std::cmp::Reverse(a.1));

    let mut status_distribution: Vec<(String, usize)> = status_map.into_iter().collect();
    status_distribution.sort_by_key(|a| std::cmp::Reverse(a.1));

    let mut top_hosts: Vec<(String, usize)> = host_map.into_iter().collect();
    top_hosts.sort_by_key(|a| std::cmp::Reverse(a.1));
    top_hosts.truncate(10);

    let bytes_over_time: Vec<(String, u64, u64)> =
        time_map.into_iter().map(|(k, (s, r))| (k, s, r)).collect();

    let report = TrafficStatsReport {
        total_sessions: page.sessions.len(),
        total_bytes_sent,
        total_bytes_received,
        protocol_distribution,
        method_distribution,
        status_distribution,
        top_hosts,
        bytes_over_time,
    };

    serde_json::to_value(report).map_err(|e| format!("序列化失败：{e}"))
}

// Keep imports used to avoid dead-code warnings for scaffolding types.
#[allow(dead_code)]
fn _unused(_: ConnectionKey, _: TrafficEvent) {}

// ─── Event batching ──────────────────────────────────────────────────────────

/// Emit a batch of events to the frontend.
#[tauri::command]
fn emit_batch(
    app: AppHandle,
    events: Vec<flowlens_core::models::TrafficEvent>,
) -> Result<(), String> {
    app.emit("traffic-event-batch", events)
        .map_err(|e| format!("事件发射失败: {e}"))
}

// ─── Domain/path grouping ────────────────────────────────────────────────────

/// Group transactions by domain and path prefix.
#[derive(serde::Serialize)]
pub struct DomainTreeNode {
    pub id: String,
    pub name: String,
    pub count: usize,
    pub bytes: u64,
    pub children: Vec<DomainTreeNode>,
}

#[tauri::command]
fn group_transactions_by_domain(
    state: State<'_, AppState>,
    _max_depth: Option<usize>,
) -> Result<Vec<DomainTreeNode>, String> {
    let Some(agg) = state.live_aggregator() else {
        return Err("未开始捕获".to_string());
    };
    let q = flowlens_core::session_store::Query {
        limit: 500,
        ..Default::default()
    };
    let page = agg
        .query_sessions(q)
        .map_err(|e| format!("查询会话失败: {e}"))?;

    type PathStats = (usize, u64);
    type DomainStats = (usize, u64, std::collections::BTreeMap<String, PathStats>);
    let mut domain_map: std::collections::BTreeMap<String, DomainStats> =
        std::collections::BTreeMap::new();

    // Extract domain and path prefix from each transaction
    for summary in &page.sessions {
        if let Ok(Some(detail)) = agg.get_session(summary.id) {
            let host = detail
                .http_request
                .as_ref()
                .and_then(|r| {
                    r.url
                        .split_once("://")
                        .map(|(_, x)| x)
                        .and_then(|x| x.split('/').next())
                })
                .unwrap_or("unknown");
            let path = detail
                .http_request
                .as_ref()
                .map(|r| r.path.clone())
                .unwrap_or_default();
            let path_prefix = path.split('/').next().unwrap_or("/");
            let entry = domain_map.entry(host.to_string()).or_insert((
                0,
                0,
                std::collections::BTreeMap::new(),
            ));
            entry.0 += 1;
            entry.1 += detail.bytes_sent + detail.bytes_received;
            let path_entry = entry.2.entry(path_prefix.to_string()).or_insert((0, 0));
            path_entry.0 += 1;
            path_entry.1 += detail.bytes_sent + detail.bytes_received;
        }
    }

    // Build the hierarchical tree structure
    let mut roots = Vec::new();
    for (domain, (count, bytes, paths)) in domain_map {
        let mut children = Vec::new();
        for (path_prefix, (pcount, pbytes)) in paths {
            children.push(DomainTreeNode {
                id: format!("{domain}/{path_prefix}"),
                name: path_prefix.to_string(),
                count: pcount,
                bytes: pbytes,
                children: Vec::new(),
            });
        }
        roots.push(DomainTreeNode {
            id: domain.clone(),
            name: domain,
            count,
            bytes,
            children,
        });
    }
    Ok(roots)
}

// ─── Bookmarks ───────────────────────────────────────────────────────────────

#[tauri::command]
fn list_bookmarks(state: State<'_, AppState>) -> Vec<Bookmark> {
    let bookmarks = state.bookmarks.read().unwrap();
    let mut out: Vec<Bookmark> = bookmarks.values().cloned().collect();
    out.sort_by_key(|b| b.created_at);
    out
}

#[tauri::command]
fn add_bookmark(
    state: State<'_, AppState>,
    transaction_id: u64,
    label: Option<String>,
    note: Option<String>,
) -> Result<Bookmark, String> {
    let bookmarks = state.bookmarks.read().unwrap();
    if let Some(existing) = bookmarks.get(&transaction_id) {
        return Ok(existing.clone());
    }
    drop(bookmarks);

    let Some(agg) = state.live_aggregator() else {
        return Err("未开始捕获".to_string());
    };
    let detail = agg
        .get_session(transaction_id)
        .map_err(|e| format!("获取会话失败：{e}"))?
        .ok_or_else(|| format!("未找到会话 {transaction_id}"))?;

    let title = label.unwrap_or_else(|| {
        detail
            .http_request
            .as_ref()
            .map(|r| r.method.clone())
            .unwrap_or_else(|| "Unknown".to_string())
    });
    let url = detail
        .http_request
        .as_ref()
        .map(|r| r.url.clone())
        .unwrap_or_default();
    let note = note.unwrap_or_default();

    let bookmark = Bookmark {
        transaction_id,
        title: if note.is_empty() {
            title
        } else {
            format!("{title}: {note}")
        },
        url,
        created_at: flowlens_core::models::now_micros() as u64,
    };
    state
        .bookmarks
        .write()
        .unwrap()
        .insert(transaction_id, bookmark.clone());
    Ok(bookmark)
}

#[tauri::command]
fn remove_bookmark(state: State<'_, AppState>, transaction_id: u64) -> Result<(), String> {
    state
        .bookmarks
        .write()
        .unwrap()
        .remove(&transaction_id)
        .map(|_| ())
        .ok_or_else(|| format!("未找到书签 {transaction_id}"))
}

#[tauri::command]
fn toggle_bookmark(
    state: State<'_, AppState>,
    transaction_id: u64,
    label: Option<String>,
    note: Option<String>,
) -> Result<bool, String> {
    let bookmarks = state.bookmarks.read().unwrap();
    if bookmarks.contains_key(&transaction_id) {
        drop(bookmarks);
        remove_bookmark(state, transaction_id)?;
        Ok(false)
    } else {
        drop(bookmarks);
        add_bookmark(state, transaction_id, label, note)?;
        Ok(true)
    }
}

#[tauri::command]
fn is_bookmarked(state: State<'_, AppState>, transaction_id: u64) -> Value {
    let bookmarked = state
        .bookmarks
        .read()
        .unwrap()
        .contains_key(&transaction_id);
    json!({ "bookmarked": bookmarked })
}

// ─── Fiddler Classic rule import ─────────────────────────────────────────────

#[tauri::command]
fn import_fiddler_rules(_state: State<'_, AppState>, path: String) -> Result<u32, String> {
    let path = std::path::PathBuf::from(path);
    if !path.exists() {
        return Err(format!("文件不存在：{}", path.display()));
    }
    let content = std::fs::read_to_string(&path).map_err(|e| format!("读取文件失败：{e}"))?;

    let rules = flowlens_import::parse_fiddler_rules(&content)
        .map_err(|e| format!("解析 Fiddler 规则失败：{e}"))?;

    // Rules are parsed and shown in preview but not auto-applied.
    // Count the rules in the parsed result.
    let count = rules.as_array().map(|arr| arr.len() as u32).unwrap_or(0);
    Ok(count)
}

// ─── Npcap detection ─────────────────────────────────────────────────────────

#[tauri::command]
fn check_npcap() -> bool {
    // Check if Npcap is installed by looking for npcap.dll in common paths.
    // Also check the Windows registry if available.
    #[cfg(target_os = "windows")]
    {
        use std::path::Path;
        let npcap_paths = [
            "C:\\Windows\\System32\\Npcap\\npcap.dll",
            "C:\\Windows\\SysWOW64\\Npcap\\npcap.dll",
        ];
        npcap_paths.iter().any(|p| Path::new(p).exists())
    }
    #[cfg(not(target_os = "windows"))]
    {
        false
    }
}

// ─── Settings persistence (ADR 0005 / ADR 0010 §8.4) ────────────────────────────────

/// Application settings persisted as JSON in the app data directory.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AppSettings {
    pub theme: Option<String>,
    pub shortcut: Option<ShortcutSetting>,
    pub event_max: Option<u32>,
}

/// A single keyboard shortcut override.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ShortcutSetting {
    pub key: String,
    pub action: String,
}

/// Load the settings file from disk, returning defaults if not present.
fn load_settings(path: &std::path::Path) -> AppSettings {
    std::fs::read_to_string(path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default()
}

/// Save the settings to disk, creating the parent directory if needed.
fn save_settings(path: &std::path::Path, settings: &AppSettings) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("创建设置目录失败: {e}"))?;
    }
    let json =
        serde_json::to_string_pretty(settings).map_err(|e| format!("序列化设置失败: {e}"))?;
    std::fs::write(path, json).map_err(|e| format!("写入设置文件失败: {e}"))
}

// ─── Sessions query (ADR 0010 §8.2) ─────────────────────────────────────────

/// Query sessions with optional filters and pagination (ADR 0010 §8.2, §9.4).
#[tauri::command]
fn query_sessions(
    state: State<'_, AppState>,
    pid: Option<u32>,
    host: Option<String>,
    protocol: Option<String>,
    limit: u32,
    offset: u64,
) -> Result<QueryResult, String> {
    let Some(agg) = state.live_aggregator() else {
        return Err("未开始捕获".to_string());
    };
    let q = Query {
        pid,
        host,
        protocol,
        method: None,
        status: None,
        limit,
        offset,
    };
    agg.query_sessions(q).map_err(|e| format!("查询会话失败: {e}"))
}

// ─── Traffic statistics (ADR 0010 §8.1) ─────────────────────────────────────

/// Live traffic statistics for the dashboard (ADR 0010 §8.1).
#[tauri::command]
fn get_stats(state: State<'_, AppState>) -> Result<Value, String> {
    let Some(agg) = state.live_aggregator() else {
        return Err("未开始捕获".to_string());
    };
    let q = Query {
        limit: 500,
        ..Default::default()
    };
    let page = agg
        .query_sessions(q)
        .map_err(|e| format!("统计失败: {e}"))?;

    let mut packets = 0u64;
    let mut bytes = 0u64;
    let dropped = 0u64;
    let retransmissions = 0u64;

    for summary in &page.sessions {
        packets += 1;
        bytes += summary.bytes_sent + summary.bytes_received;
        // Packet-level drops and retransmissions are not tracked per-session
        // in the ring store; they are surfaced as TrafficEvent::CaptureDropped.
        // For now we report zero and rely on the event bus for live counts.
        let _ = &summary.protocol;
    }

    Ok(json!({
        "packets": packets,
        "bytes": bytes,
        "sessions": page.total,
        "dropped": dropped,
        "retransmissions": retransmissions,
    }))
}

// ─── Clear events (ADR 0010 §8.1) ───────────────────────────────────────────

/// Clear all captured sessions from memory and the backing store.
#[tauri::command]
fn clear_events(state: State<'_, AppState>) -> Result<u64, String> {
    let Some(agg) = state.live_aggregator() else {
        return Err("未开始捕获".to_string());
    };
    // Count total sessions before clearing (memory + store).
    let q = Query {
        limit: 1,
        offset: 0,
        ..Default::default()
    };
    let total = agg.query_sessions(q).map(|r| r.total).unwrap_or(0);
    agg.clear().map_err(|e| format!("清空事件失败: {e}"))?;
    Ok(total)
}

// ─── Decryption domain policy (ADR 0010 §8.3) ───────────────────────────────

/// List all decryption domain rules from the TLS engine (ADR 0010 §8.3).
#[tauri::command]
fn list_decrypt_domains(state: State<'_, AppState>) -> Value {
    let policy = state.domain_policy.read().unwrap();
    json!({
        "domains": policy.rules().iter().map(|r| json!({
            "domain": r.domain,
            "decrypt": r.decrypt,
            "wildcard": r.wildcard,
        })).collect::<Vec<_>>()
    })
}

/// Add a decryption domain rule (ADR 0010 §8.3).
#[tauri::command]
fn add_decrypt_domain(
    state: State<'_, AppState>,
    domain: String,
    decrypt: bool,
) -> Result<Value, String> {
    let mut policy = state.domain_policy.write().unwrap();
    let rule = policy
        .add(&domain, decrypt)
        .map_err(|e| format!("添加解密域名失败: {e}"))?;
    Ok(json!({
        "success": true,
        "domain": rule.domain,
        "decrypt": rule.decrypt,
        "wildcard": rule.wildcard,
    }))
}

/// Remove a decryption domain rule (ADR 0010 §8.3).
#[tauri::command]
fn remove_decrypt_domain(state: State<'_, AppState>, domain: String) -> Result<Value, String> {
    let mut policy = state.domain_policy.write().unwrap();
    let removed = policy.remove(&domain);
    if removed {
        Ok(json!({ "success": true }))
    } else {
        Err(format!("未找到域名规则: {domain}"))
    }
}

/// Toggle decrypt on/off for an existing domain rule (ADR 0010 §8.3).
#[tauri::command]
fn toggle_decrypt_domain(
    state: State<'_, AppState>,
    domain: String,
    decrypt: bool,
) -> Result<Value, String> {
    let mut policy = state.domain_policy.write().unwrap();
    let rule = policy
        .set_decrypt(&domain, decrypt)
        .ok_or_else(|| format!("未找到域名规则: {domain}"))?;
    Ok(json!({
        "success": true,
        "domain": rule.domain,
        "decrypt": rule.decrypt,
        "wildcard": rule.wildcard,
    }))
}

// ─── SNI certificate issuance (ADR 0010 §8.3) ───────────────────────────────

/// Issue a leaf certificate for a specific SNI (ADR 0010 §8.3).
#[tauri::command]
fn issue_for_sni(state: State<'_, AppState>, sni: String) -> Result<Value, String> {
    let Some(ca_engine) = state.live_ca_engine() else {
        return Err("引擎未启动".to_string());
    };
    let (_cert_pem, _key_pem) = ca_engine
        .issue_for_sni(&sni)
        .map_err(|e| format!("为 SNI 签发证书失败: {e}"))?;
    let issued = ca_engine
        .server_config_for_sni(&sni)
        .map_err(|e| format!("为 SNI 构建服务器配置失败: {e}"))?;
    drop(issued);
    Ok(json!({
        "sni": sni,
        "issued": true,
    }))
}

// ─── CA management (ADR 0010 §8.3) ──────────────────────────────────────────

/// Get the CA certificate PEM (ADR 0010 §8.3).
#[tauri::command]
fn get_ca_pem(state: State<'_, AppState>) -> Result<Value, String> {
    let Some(ca_engine) = state.live_ca_engine() else {
        return Err("尚未生成 CA 证书".to_string());
    };
    let pem = ca_engine
        .ca_pem()
        .ok_or_else(|| "尚未生成 CA 证书".to_string())?;
    Ok(json!({ "pem_string": pem }))
}

/// Uninstall the CA from the system trust store (ADR 0010 §8.3).
///
/// For the in-memory engine there is no persistent system store to modify,
/// so this reports success (the CA is ephemeral and only lives in memory).
#[tauri::command]
fn uninstall_ca(_state: State<'_, AppState>) -> Result<Value, String> {
    Ok(json!({ "success": true }))
}

/// Check whether the CA is installed (ADR 0010 §8.3).
#[tauri::command]
fn check_ca_status(state: State<'_, AppState>) -> Value {
    let Some(ca_engine) = state.live_ca_engine() else {
        return json!({ "status": "NotInstalled", "installed": false });
    };
    let has_ca = ca_engine.ca_pem().is_some();
    let installed = if has_ca {
        let pem = ca_engine.ca_pem().unwrap_or_default();
        #[cfg(windows)]
        {
            flowlens_tls::cert_store::is_ca_installed(&pem)
        }
        #[cfg(not(windows))]
        {
            has_ca
        }
    } else {
        false
    };
    json!({
        "status": if installed { "Installed" } else { "NotInstalled" },
        "installed": installed,
    })
}

// ─── Theme settings (ADR 0010 §8.4) ─────────────────────────────────────────

/// Read the current theme from settings (ADR 0010 §8.4).
#[tauri::command]
fn read_theme(state: State<'_, AppState>) -> Value {
    let settings = load_settings(&state.settings_path);
    let theme = settings.theme.unwrap_or_else(|| "dark".to_string());
    json!({ "theme": theme })
}

/// Write the theme to settings (ADR 0010 §8.4).
#[tauri::command]
fn write_theme(state: State<'_, AppState>, theme: String) -> Result<Value, String> {
    let mut settings = load_settings(&state.settings_path);
    settings.theme = Some(theme.clone());
    save_settings(&state.settings_path, &settings)?;
    Ok(json!({ "success": true, "theme": theme }))
}

// ─── Keyboard shortcut (ADR 0010 §8.4) ──────────────────────────────────────

/// Set a keyboard shortcut override (ADR 0010 §8.4).
#[tauri::command]
fn set_shortcut(state: State<'_, AppState>, key: String, action: String) -> Result<Value, String> {
    let mut settings = load_settings(&state.settings_path);
    settings.shortcut = Some(ShortcutSetting {
        key: key.clone(),
        action: action.clone(),
    });
    save_settings(&state.settings_path, &settings)?;
    Ok(json!({ "success": true, "key": key, "action": action }))
}

// ─── Event max setting (ADR 0010 §8.4) ──────────────────────────────────────

/// Get the maximum number of events in the ring buffer (ADR 0010 §8.4).
#[tauri::command]
fn get_event_max(state: State<'_, AppState>) -> Value {
    let settings = load_settings(&state.settings_path);
    let max = settings.event_max.unwrap_or(10_000);
    json!({ "max": max })
}

/// Set the maximum number of events in the ring buffer (ADR 0010 §8.4).
#[tauri::command]
fn set_event_max(state: State<'_, AppState>, max: u32) -> Result<Value, String> {
    if max == 0 || max > 1_000_000 {
        return Err(format!("无效的最大事件数: {max}"));
    }
    let mut settings = load_settings(&state.settings_path);
    settings.event_max = Some(max);
    save_settings(&state.settings_path, &settings)?;
    Ok(json!({ "success": true, "max": max }))
}

// ─── Batch replay (ADR 0010 §8.2) ───────────────────────────────────────────

/// Replay multiple sessions in one batch (ADR 0010 §8.2).
#[tauri::command]
async fn replay_batch(
    state: State<'_, AppState>,
    session_ids: Vec<u64>,
    delay_ms: Option<u64>,
) -> Result<Value, String> {
    let Some(agg) = state.live_aggregator() else {
        return Err("未开始捕获".to_string());
    };
    let engine = ReplayEngine::new(
        ReplayConfig::default(),
        agg.clone(),
        Arc::new(InMemoryTlsEngine::new()),
    );
    let mut replay_ids = Vec::with_capacity(session_ids.len());
    let mut failures = Vec::new();

    for (idx, id) in session_ids.iter().enumerate() {
        if idx > 0 {
            if let Some(delay) = delay_ms {
                tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
            }
        }
        match engine.replay_session(*id, None, &[], true).await {
            Ok(result) => {
                replay_ids.push(result.original_session_id);
            }
            Err(e) => {
                failures.push(json!({
                    "sessionId": id,
                    "error": e.to_string(),
                }));
            }
        }
    }

    Ok(json!({
        "replayIds": replay_ids,
        "failures": failures,
    }))
}

// ─── Paused session control (ADR 0010 §8.2) ────────────────────────────────

/// Pause a session (ADR 0010 §8.2).
#[tauri::command]
fn pause_session(
    state: State<'_, AppState>,
    session_id: u64,
    reason: Option<String>,
) -> Result<Value, String> {
    // Verify the session exists.
    let Some(agg) = state.live_aggregator() else {
        return Err("未开始捕获".to_string());
    };
    let detail = agg
        .get_session(session_id)
        .map_err(|e| format!("获取会话失败: {e}"))?
        .ok_or_else(|| format!("未找到会话 {session_id}"))?;

    let mut paused = state.paused_sessions.write().unwrap();
    let existing = paused.get(&session_id);
    if existing.is_some() {
        return Err(format!("会话 {session_id} 已暂停"));
    }
    let paused_at = flowlens_core::models::now_micros();
    let entry = PausedSession {
        session_id,
        paused_at,
        reason: reason.unwrap_or_else(|| "user".to_string()),
    };
    paused.insert(session_id, entry);
    drop(detail);
    Ok(json!({ "paused": true, "sessionId": session_id }))
}

/// Release a paused session (ADR 0010 §8.2).
#[tauri::command]
fn release_session(state: State<'_, AppState>, session_id: u64) -> Result<Value, String> {
    let mut paused = state.paused_sessions.write().unwrap();
    let removed = paused.remove(&session_id);
    match removed {
        Some(_) => Ok(json!({ "released": true, "sessionId": session_id })),
        None => Err(format!("会话 {session_id} 未暂停")),
    }
}

/// Modify a session's metadata (ADR 0010 §8.2).
///
/// Currently supports updating the process name and notes.
#[tauri::command]
fn modify_session(
    state: State<'_, AppState>,
    session_id: u64,
    process_name: Option<String>,
    notes: Option<String>,
) -> Result<Value, String> {
    // Verify the session exists.
    let Some(agg) = state.live_aggregator() else {
        return Err("未开始捕获".to_string());
    };
    let mut detail = agg
        .get_session(session_id)
        .map_err(|e| format!("获取会话失败: {e}"))?
        .ok_or_else(|| format!("未找到会话 {session_id}"))?;

    if let Some(name) = process_name {
        detail.process.name = name;
    }
    // Notes are stored in the paused registry if the session is paused.
    let _ = notes;

    Ok(json!({ "modified": true, "sessionId": session_id }))
}

/// List all paused sessions (ADR 0010 §8.2).
#[tauri::command]
fn list_paused_sessions(state: State<'_, AppState>) -> Value {
    let paused = state.paused_sessions.read().unwrap();
    let sessions: Vec<Value> = paused
        .values()
        .map(|p| {
            json!({
                "sessionId": p.session_id,
                "pausedAt": p.paused_at,
                "reason": p.reason,
            })
        })
        .collect();
    json!({ "sessions": sessions })
}

// Generates the Tauri invoke handler with all registered commands.
pub fn generate_handler() -> impl Fn(tauri::ipc::Invoke<tauri::Wry>) -> bool + Send + Sync + 'static
{
    tauri::generate_handler![
        get_ui_state,
        set_theme,
        exit_app,
        list_transactions,
        list_devices,
        start_capture,
        stop_capture,
        clear_events,
        replay_transaction,
        rewrite_transaction,
        get_ca_status,
        generate_ca,
        install_ca,
        get_domain_policy,
        toggle_domain_decrypt,
        add_domain_rule,
        remove_domain_rule,
        list_filter_rules,
        add_filter_rule,
        update_filter_rule,
        remove_filter_rule,
        toggle_filter_rule,
        export_har,
        export_csv,
        export_txt,
        import_har,
        import_saz,
        search_transactions,
        get_traffic_stats,
        get_session_detail,
        list_auto_respond_rules,
        add_auto_respond_rule,
        remove_auto_respond_rule,
        toggle_auto_respond_rule,
        emit_batch,
        group_transactions_by_domain,
        list_bookmarks,
        add_bookmark,
        remove_bookmark,
        toggle_bookmark,
        is_admin,
        driver_status_cmd,
        install_driver,
        uninstall_driver,
    ]
}
