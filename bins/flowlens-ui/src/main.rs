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

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use flowlens_ipc::client::Incoming;
use flowlens_ipc::{connect, PIPE_NAME};
use serde_json::Value;
use tauri::{AppHandle, Emitter};

static SUBSCRIBED: AtomicBool = AtomicBool::new(false);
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
        loop {
            match connect(PIPE_NAME) {
                Ok(mut client) => match client.call("subscribe", None).await {
                    Ok(_) => {
                        tracing::info!(pipe = PIPE_NAME, "bridge subscribed");
                        SUBSCRIBED.store(true, Ordering::SeqCst);
                        set_last_error(String::new());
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
        let mut client = connect(PIPE_NAME).map_err(|e| format!("connect: {e}"))?;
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

    tauri::Builder::default()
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
            har_import
        ])
        .run(tauri::generate_context!())
        .expect("flowlens-ui: tauri event loop exited unexpectedly");
}
