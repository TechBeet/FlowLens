//! FlowLens desktop shell (M2/W0 scaffold).
//!
//! The shell is a plain unelevated named-pipe client of the service
//! (ADR 0012): commands go through `svc_call`, the `traffic-event` stream is
//! forwarded to the webview as a Tauri event. Everything privileged stays in
//! the service process.
//!
//! Probe hooks (W0 gates): `FLOWLENS_PROBE=fps|stress` switches the frontend
//! into a self-running measurement mode; `probe_report` writes the JSON
//! report and optionally exits, so the whole probe is scriptable from CI.

use std::os::windows::process::CommandExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

use flowlens_ipc::client::Incoming;
use flowlens_ipc::{connect, pipe_name};
use serde_json::Value;
use tauri::{AppHandle, Emitter};

static SUBSCRIBED: AtomicBool = AtomicBool::new(false);
/// 退出流程已开始：bridge 不再尝试重新拉起后台，避免“刚关掉又被拉起来”。
static EXITING: AtomicBool = AtomicBool::new(false);
static LAST_ERROR: OnceLock<Mutex<String>> = OnceLock::new();

fn last_error_slot() -> &'static Mutex<String> {
    LAST_ERROR.get_or_init(|| Mutex::new(String::new()))
}

fn set_last_error(message: String) {
    if message.is_empty() {
        tracing::info!("bridge: error cleared");
    } else {
        tracing::warn!(%message, "bridge");
    }
    *last_error_slot().lock().expect("last_error poisoned") = message;
}

fn default_out_path() -> std::path::PathBuf {
    match std::env::var("FLOWLENS_PROBE_OUT") {
        Ok(path) if !path.is_empty() => path.into(),
        _ => std::env::temp_dir()
            .join("flowlens-w0")
            .join("probe-report.json"),
    }
}

// ---------------------------------------------------------------------------
// Backend lifetime: the GUI owns the capture service
// ---------------------------------------------------------------------------
//
// 桌面壳与后台同生共死：
// * 启动：管道不可用就先 `flowlens-svc.exe start` 拉起已安装服务，等到管道
//   就绪后才创建窗口，杜绝“前端起来了、后台没起来”；
// * 运行：bridge 断开且管道消失时（后台崩溃）按 5 s 节流自动重新拉起；
// * 退出：先 `ui_detach` 让服务立即关停，再等管道消失，兜底 `stop`；
//   进程被强杀时由服务侧看门狗等待 PID 退出后自行关停。

/// 后台启动等待上限（含 SCM 启动 + 设备打开）。
const BACKEND_WAIT: Duration = Duration::from_secs(20);
/// 后台退出等待上限（含抓包停止、MITM 线程收尾）。
const BACKEND_STOP_WAIT: Duration = Duration::from_secs(10);

fn pipe_ready() -> bool {
    // tokio 的命名管道客户端在构造时就要向 reactor 注册，必须在运行时内
    // 调用，否则 panic "there is no reactor running"。
    match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(runtime) => runtime.block_on(async { connect(&pipe_name()).is_ok() }),
        Err(_) => false,
    }
}

/// 定位与 UI 同目录的 `flowlens-svc.exe`（`FLOWLENS_SVC_EXE` 可覆盖）。
fn svc_exe() -> Option<PathBuf> {
    if let Ok(path) = std::env::var("FLOWLENS_SVC_EXE") {
        if !path.is_empty() {
            return Some(PathBuf::from(path));
        }
    }
    let dir = std::env::current_exe().ok()?.parent()?.to_path_buf();
    let candidate = dir.join("flowlens-svc.exe");
    candidate.exists().then_some(candidate)
}

/// 同步跑一次 IPC 调用（启动/退出钩子里还没有 tokio 运行时）。
fn call_blocking(method: &str, params: Option<Value>, timeout: Duration) -> Result<Value, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("tokio runtime: {e}"))?;
    runtime.block_on(async {
        let call = async {
            let mut client = connect(&pipe_name()).map_err(|e| e.to_string())?;
            client.call(method, params).await.map_err(|e| e.to_string())
        };
        tokio::time::timeout(timeout, call)
            .await
            .map_err(|_| format!("{method}: timed out after {timeout:?}"))?
    })
}

/// 确保后台可用：已就绪直接返回；否则启动已安装服务并等待管道。
fn ensure_backend() -> Result<&'static str, String> {
    if pipe_ready() {
        return Ok("running");
    }
    if EXITING.load(Ordering::SeqCst) {
        return Err("shutting down".into());
    }
    let exe = svc_exe().ok_or_else(|| {
        "flowlens-svc.exe not found next to the desktop shell \
         (set FLOWLENS_SVC_EXE to override)"
            .to_string()
    })?;
    let mut cmd = std::process::Command::new(&exe);
    cmd.arg("start").creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    let out = cmd
        .output()
        .map_err(|e| format!("spawn {}: {e}", exe.display()))?;
    if !out.status.success() {
        return Err(format!(
            "start backend: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let deadline = Instant::now() + BACKEND_WAIT;
    while Instant::now() < deadline {
        if pipe_ready() {
            return Ok("started");
        }
        if EXITING.load(Ordering::SeqCst) {
            return Err("shutting down".into());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("backend service started but its control pipe never became ready".into())
}

/// GUI 退出：注销租约（服务立即关停），等进程真正消失，兜底 SCM stop。
fn shutdown_backend() {
    EXITING.store(true, Ordering::SeqCst);
    let pid = std::process::id();
    let _ = call_blocking(
        flowlens_types::methods::UI_DETACH,
        Some(serde_json::json!({ "pid": pid })),
        Duration::from_secs(2),
    );

    let deadline = Instant::now() + BACKEND_STOP_WAIT;
    while Instant::now() < deadline {
        if !pipe_ready() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }

    // 兜底：服务没响应租约时直接让 SCM 停止（需要服务 ACL 允许本用户）。
    if let Some(exe) = svc_exe() {
        let mut cmd = std::process::Command::new(exe);
        cmd.arg("stop").creation_flags(0x0800_0000);
        let _ = cmd.output();
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if !pipe_ready() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    tracing::warn!("backend still reachable after shutdown request");
}

fn env_parse(name: &str, default: u32) -> u32 {
    std::env::var(name)
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(default)
}

/// Events are forwarded in batches: on Windows each `emit` is a synchronous
/// script evaluation on the webview UI thread (~25 ms round trip — measured in
/// the W0 stress runs), so the flush cadence must match that cost. A flush
/// every ~25 ms with up to 1024 events tops out at ~40k events/s while
/// keeping worst-case latency at ~50 ms (ADR 0003 batch window).
const BATCH_MS: u64 = 25;
const BATCH_MAX: usize = 1024;

/// Long-lived bridge: one pipe connection for the app lifetime, subscribed to
/// the service event stream, reconnecting with a fixed backoff.
fn bridge(app: AppHandle) {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            set_last_error(format!("tokio runtime: {e}"));
            return;
        }
    };
    runtime.block_on(async move {
        let mut last_ensure: Option<Instant> = None;
        loop {
            let pipe = pipe_name();
            match connect(&pipe) {
                Ok(mut client) => match client.call("subscribe", None).await {
                    Ok(_) => {
                        tracing::info!(pipe = %pipe, "bridge subscribed");
                        SUBSCRIBED.store(true, Ordering::SeqCst);
                        set_last_error(String::new());
                        // 登记 GUI 租约：本进程退出（含崩溃）后服务自行关停。
                        let _ = client
                            .call(
                                flowlens_types::methods::UI_ATTACH,
                                Some(serde_json::json!({ "pid": std::process::id() })),
                            )
                            .await;
                        let mut batch: Vec<Value> = Vec::with_capacity(BATCH_MAX);
                        let mut tick = tokio::time::interval(Duration::from_millis(BATCH_MS));
                        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
                        loop {
                            tokio::select! {
                                biased;
                                incoming = client.read_incoming() => match incoming {
                                    Ok(Some(Incoming::Notification { method, params })) => {
                                        let payload = params.unwrap_or(Value::Null);
                                        match method.as_str() {
                                            "traffic-event" => {
                                                batch.push(payload);
                                                if batch.len() >= BATCH_MAX {
                                                    flush_batch(&app, &mut batch);
                                                }
                                            }
                                            "capture-stopped" => {
                                                flush_batch(&app, &mut batch);
                                                let _ = app.emit("capture-stopped", payload);
                                            }
                                            // The service reports subscriber lag
                                            // explicitly; forward it so clients can
                                            // account for skipped events.
                                            "events-lagged" => {
                                                flush_batch(&app, &mut batch);
                                                let _ = app.emit("events-lagged", payload);
                                            }
                                            _ => {}
                                        }
                                    }
                                    // Stray responses cannot appear on this
                                    // connection (it only ever sends `subscribe`).
                                    Ok(Some(Incoming::Response(_))) => {}
                                    Ok(None) => {
                                        flush_batch(&app, &mut batch);
                                        set_last_error("pipe closed by service".into());
                                        break;
                                    }
                                    Err(e) => {
                                        flush_batch(&app, &mut batch);
                                        set_last_error(format!("pipe read: {e}"));
                                        break;
                                    }
                                },
                                _ = tick.tick() => {
                                    if !batch.is_empty() {
                                        flush_batch(&app, &mut batch);
                                    }
                                }
                            }
                        }
                    }
                    Err(e) => set_last_error(format!("subscribe: {e}")),
                },
                Err(e) => set_last_error(format!("connect: {e}")),
            }
            SUBSCRIBED.store(false, Ordering::SeqCst);
            // 后台崩溃后自愈：管道消失时按 5 s 节流重新拉起服务（退出流程中不拉起）。
            if !EXITING.load(Ordering::SeqCst)
                && last_ensure
                    .map(|at| at.elapsed() >= Duration::from_secs(5))
                    .unwrap_or(true)
            {
                last_ensure = Some(Instant::now());
                let _ = tokio::task::spawn_blocking(ensure_backend).await;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
}

fn flush_batch(app: &AppHandle, batch: &mut Vec<Value>) {
    if batch.is_empty() {
        return;
    }
    let events = std::mem::take(batch);
    let _ = app.emit("traffic-batch", serde_json::json!({ "events": events }));
}

#[tauri::command]
async fn svc_call(method: String, params: Option<Value>) -> Result<Value, String> {
    // One connection per call keeps the command stateless; the event stream
    // has its own long-lived connection in `bridge`.
    let call = async {
        let mut client = connect(&pipe_name()).map_err(|e| format!("connect: {e}"))?;
        client
            .call(&method, params)
            .await
            .map_err(|e| e.to_string())
    };
    tokio::time::timeout(Duration::from_secs(10), call)
        .await
        .map_err(|_| format!("svc_call {method}: timed out after 10s"))?
}

#[tauri::command]
fn probe_config() -> Value {
    let mode = std::env::var("FLOWLENS_PROBE").unwrap_or_else(|_| "live".into());
    serde_json::json!({
        "mode": mode,
        "rows": env_parse("FLOWLENS_PROBE_ROWS", 10_000),
        "events": env_parse("FLOWLENS_PROBE_EVENTS", 10_000),
        "durationMs": env_parse("FLOWLENS_PROBE_DURATION_MS", 10_000),
        "speedPxPerFrame": env_parse("FLOWLENS_PROBE_SPEED", 40),
        "script": std::env::var("FLOWLENS_PROBE_SCRIPT").unwrap_or_default(),
        "out": default_out_path().display().to_string(),
        "exitOnFinish": std::env::var("FLOWLENS_PROBE_EXIT")
            .map(|v| v == "1")
            .unwrap_or(false),
    })
}

#[tauri::command]
fn probe_report(app: AppHandle, report: Value) -> Result<(), String> {
    let out = default_out_path();
    if let Some(parent) = out.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", out.display()))?;
    }
    let body = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
    std::fs::write(&out, &body).map_err(|e| format!("write {}: {e}", out.display()))?;
    println!("PROBE_REPORT {body}");
    if std::env::var("FLOWLENS_PROBE_EXIT")
        .map(|v| v == "1")
        .unwrap_or(false)
    {
        app.exit(0);
    }
    Ok(())
}

#[tauri::command]
fn bridge_status() -> Value {
    serde_json::json!({
        "subscribed": SUBSCRIBED.load(Ordering::SeqCst),
        "last_error": last_error_slot()
            .lock()
            .expect("last_error poisoned")
            .clone(),
    })
}

/// Frontend diagnostics: page errors and mode transitions surface on the
/// shell's stdout so headless probe runs can be debugged without devtools.
#[tauri::command]
fn frontend_log(message: String) {
    println!("FRONTEND: {message}");
}

/// Export the UI's HTTP transactions as a HAR1.2 document (M4). The
/// frontend owns the events, so they travel in as JSON; an empty `path`
/// resolves to `%TEMP%\flowlens.har` and the resolved path is returned.
#[tauri::command]
fn har_export(events_json: String, path: String) -> Result<String, String> {
    let events: Vec<flowlens_types::events::HttpEvent> =
        serde_json::from_str(&events_json).map_err(|e| format!("parse events: {e}"))?;
    let resolved = if path.trim().is_empty() {
        std::env::temp_dir().join("flowlens.har")
    } else {
        std::path::PathBuf::from(path)
    };
    let har = flowlens_store::export_har(&events).map_err(|e| e.to_string())?;
    std::fs::write(&resolved, har).map_err(|e| format!("write {}: {e}", resolved.display()))?;
    Ok(resolved.display().to_string())
}

/// Import a HAR1.2 document back into ingestable `traffic-event` JSON
/// (M4 round trip: the UI ingests the result into its table).
/// Save a text payload (context-menu 保存内容) into Downloads by default;
/// an absolute path in `filename` is honored as-is.
#[tauri::command]
fn save_content(content: String, filename: String) -> Result<String, String> {
    let name = if filename.trim().is_empty() {
        "flowlens-content.txt".to_string()
    } else {
        filename.trim().to_string()
    };
    let resolved = if std::path::Path::new(&name).is_absolute() {
        std::path::PathBuf::from(name)
    } else {
        let base = std::env::var_os("USERPROFILE")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(std::env::temp_dir);
        base.join("Downloads").join(name)
    };
    if let Some(parent) = resolved.parent() {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    std::fs::write(&resolved, content)
        .map_err(|e| format!("write {}: {e}", resolved.display()))?;
    Ok(resolved.display().to_string())
}

/// Read-only snapshot of the WinINET system proxy (never writes anything).
/// Used by the UI to warn when browser/app traffic is not routed through
/// the local FlowLens proxy.
#[tauri::command]
fn system_proxy_status() -> Result<Value, String> {
    const KEY: &str = r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings";
    let query = |name: &str| -> String {
        let mut cmd = std::process::Command::new("reg");
        cmd.args(["query", KEY, "/v", name]);
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
        match cmd.output() {
            Ok(out) => String::from_utf8_lossy(&out.stdout).into_owned(),
            Err(_) => String::new(),
        }
    };
    let enable_out = query("ProxyEnable");
    let enabled = enable_out
        .split("REG_DWORD")
        .nth(1)
        .map(|rest| rest.trim_start().starts_with("0x1"))
        .unwrap_or(false);
    let server_out = query("ProxyServer");
    let server = server_out
        .split("REG_SZ")
        .nth(1)
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    Ok(serde_json::json!({ "enabled": enabled, "server": server }))
}

/// Open the Windows proxy settings page so the user can point the system
/// proxy at FlowLens manually (the product never rewrites proxy settings).
#[tauri::command]
fn open_proxy_settings() -> Result<(), String> {
    let mut cmd = std::process::Command::new("cmd");
    cmd.args(["/C", "start", "", "ms-settings:network-proxy"]);
    cmd.creation_flags(0x0800_0000);
    cmd.spawn()
        .map(|_| ())
        .map_err(|e| format!("open proxy settings: {e}"))
}

#[tauri::command]
fn har_import(path: String) -> Result<String, String> {
    let json = std::fs::read_to_string(&path).map_err(|e| format!("read {path}: {e}"))?;
    let events = flowlens_store::import_har(&json).map_err(|e| e.to_string())?;
    // Tag each row so the frontend store sees `type: "http"`.
    let tagged: Vec<flowlens_types::events::TrafficEvent> = events
        .into_iter()
        .map(|e| flowlens_types::events::TrafficEvent::Http(Box::new(e)))
        .collect();
    serde_json::to_string(&tagged).map_err(|e| e.to_string())
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,flowlens_ui=info".into()),
        )
        .init();

    // 后台先于窗口就绪：窗口一旦显示，bridge 一定能连上，不会出现
    // “前端起来了、后台没起来”的空壳状态。
    match ensure_backend() {
        Ok(state) => tracing::info!(state, "backend ready"),
        Err(e) => {
            tracing::error!(error = %e, "backend unavailable");
            set_last_error(e);
        }
    }

    let app = tauri::Builder::default()
        .setup(|app| {
            let handle = app.handle().clone();
            std::thread::spawn(move || bridge(handle));
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            svc_call,
            probe_config,
            probe_report,
            bridge_status,
            frontend_log,
            har_export,
            har_import,
            save_content,
            system_proxy_status,
            open_proxy_settings
        ])
        .build(tauri::generate_context!())
        .expect("flowlens-ui: tauri build failed");

    // GUI 关窗即等同于后台退出：注销租约 + 等进程消失 + SCM 兜底 stop。
    app.run(|_app, event| {
        if let tauri::RunEvent::Exit = event {
            tracing::info!("desktop shell exiting; stopping the capture backend");
            shutdown_backend();
        }
    });
}
