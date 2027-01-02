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
//!
//! The shell is Windows-only today (SCM/service control, `CREATE_NO_WINDOW`
//! process spawning); other platforms compile a stub entry point so the
//! workspace's Linux/macOS CI lanes can build the whole tree. The TUN
//! daemon path (spec complete-optional-scope) drives the service there.

mod security;

#[cfg(windows)]
mod imp {

    use std::os::windows::process::CommandExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    use flowlens_ipc::client::Incoming;
    use flowlens_ipc::{connect, pipe_name};
    use serde_json::Value;
    use tauri::{AppHandle, Emitter, Manager};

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
        match tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        {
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
    fn call_blocking(
        method: &str,
        params: Option<Value>,
        timeout: Duration,
    ) -> Result<Value, String> {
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
        // Shell-side allowlist (align-hdp-parity S3/D3): the webview may only
        // invoke the RPCs the UI actually uses. Control-plane methods
        // (`shutdown`, `ui_attach`, `ui_detach`, ...) never reach the pipe.
        crate::security::check_svc_method(&method)?;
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
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create {}: {e}", out.display()))?;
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
    /// frontend owns the events, so they travel in as JSON. An empty `path`
    /// resolves to a timestamped file in Downloads; a non-empty `path` must be
    /// an absolute `.har` path without `..`. The resolved path is returned.
    #[tauri::command]
    fn har_export(events_json: String, path: String) -> Result<String, String> {
        let events: Vec<flowlens_types::events::HttpEvent> =
            serde_json::from_str(&events_json).map_err(|e| format!("parse events: {e}"))?;
        let resolved = if path.trim().is_empty() {
            crate::security::downloads_dir()
                .join(format!("flowlens-export-{}.har", crate::security::unix_stamp()))
        } else {
            crate::security::validate_write_path(&path, crate::security::HAR_EXPORT_EXTS)?
        };
        let har = flowlens_store::export_har(&events).map_err(|e| e.to_string())?;
        if har.len() as u64 > crate::security::MAX_WRITE_BYTES {
            return Err(format!(
                "export too large: {} bytes exceeds the 256 MB limit",
                har.len()
            ));
        }
        if let Some(parent) = resolved.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create {}: {e}", parent.display()))?;
        }
        std::fs::write(&resolved, har).map_err(|e| format!("write {}: {e}", resolved.display()))?;
        Ok(resolved.display().to_string())
    }

    /// Save a text payload (context-menu 保存内容 / table / session / settings
    /// export) into Downloads. `filename` must be a plain basename with an
    /// allowed extension (`.json/.txt/.har/.xml/.tsv`) — path separators, `..`,
    /// colons and NUL are rejected, so the write can never escape Downloads.
    #[tauri::command]
    fn save_content(content: String, filename: String) -> Result<String, String> {
        let name = crate::security::sanitize_save_filename(&filename)?;
        if content.len() as u64 > crate::security::MAX_WRITE_BYTES {
            return Err(format!(
                "content too large: {} bytes exceeds the 256 MB limit",
                content.len()
            ));
        }
        let dir = crate::security::downloads_dir();
        std::fs::create_dir_all(&dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
        let resolved = dir.join(name);
        std::fs::write(&resolved, content)
            .map_err(|e| format!("write {}: {e}", resolved.display()))?;
        Ok(resolved.display().to_string())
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

    /// Open an external project link (system-menu 访问网站 / 提交反馈) in the
    /// default browser. Only `https://github.com/TechBeet/FlowLens...` URLs
    /// pass the allowlist (scheme + host + path + safe charset), so the
    /// `cmd /C start` launcher can never be abused for arbitrary protocols or
    /// command injection.
    #[tauri::command]
    async fn open_external(url: String) -> Result<(), String> {
        let url = crate::security::validate_external_url(&url)?;
        let mut cmd = std::process::Command::new("cmd");
        cmd.args(["/C", "start", "", url.as_str()]);
        cmd.creation_flags(0x0800_0000);
        cmd.spawn()
            .map(|_| ())
            .map_err(|e| format!("open external url: {e}"))
    }

    #[tauri::command]
    fn har_import(path: String) -> Result<String, String> {
        let p = crate::security::validate_existing_file(
            &path,
            crate::security::HAR_IMPORT_EXTS,
            crate::security::MAX_READ_BYTES,
        )?;
        let json = std::fs::read_to_string(&p).map_err(|e| format!("read {}: {e}", p.display()))?;
        let events = flowlens_store::import_har(&json).map_err(|e| e.to_string())?;
        // Tag each row so the frontend store sees `type: "http"`.
        let tagged: Vec<flowlens_types::events::TrafficEvent> = events
            .into_iter()
            .map(|e| flowlens_types::events::TrafficEvent::Http(Box::new(e)))
            .collect();
        serde_json::to_string(&tagged).map_err(|e| e.to_string())
    }

    // ---------------------------------------------------------------------------
    // Compositor / export / session commands (frontend-initiated only)
    // ---------------------------------------------------------------------------
    //
    // 安全边界：以下命令只经本地 tauri IPC 触发，不进入任何 MCP 工具目录，
    // 代码中不拼接 shell 命令；文件操作全部由用户在 UI 中显式发起。

    use base64::Engine as _;
    use flowlens_types::events::{
        EventDirection, EventMeta, HttpDetail, HttpEvent, HttpProtocol, TrafficEvent,
    };
    use flowlens_types::status::EngineKind;
    use std::collections::HashMap;
    use std::io::Read as _;

    /// Parse a multi-line `名称: 值` header block (frontend passes the editor
    /// content verbatim). Blank lines and malformed lines are skipped silently.
    fn parse_header_block(text: &str) -> reqwest::header::HeaderMap {
        let mut map = reqwest::header::HeaderMap::new();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let Some((name, value)) = line.split_once(':') else {
                continue; // no colon -> not a header line
            };
            let name = name.trim();
            if name.is_empty() {
                continue;
            }
            let (Ok(name), Ok(value)) = (
                reqwest::header::HeaderName::from_bytes(name.as_bytes()),
                reqwest::header::HeaderValue::from_str(value.trim()),
            ) else {
                continue; // illegal name/value -> ignored, never an error
            };
            map.append(name, value);
        }
        map
    }

    /// Send one request from the compositor (提交器真实发送).
    ///
    /// `proto`: "auto" (reqwest negotiates, h2 preferred) | "http/1.1" |
    /// "http/2" (prior knowledge). Only http/https URLs are accepted; the
    /// request is capped at 30 s (connect + total) and the response body at
    /// 10 MB (longer bodies are truncated and flagged). Returns a JSON string:
    /// `{status, status_text, proto, headers: [[name,value],...], body,
    /// body_b64, truncated, duration_ms}` — non-UTF-8 bodies come back as the
    /// base64 of their first 64 KB with `body_b64: true`.
    #[tauri::command]
    async fn send_request(
        method: String,
        url: String,
        proto: String,
        headers: String,
        body: Option<String>,
    ) -> Result<String, String> {
        const MAX_BODY: usize = 10 * 1024 * 1024; // 10 MB response cap
        const BODY_B64_PREFIX: usize = 64 * 1024; // binary preview cap

        let parsed = reqwest::Url::parse(&url).map_err(|e| format!("invalid url: {e}"))?;
        match parsed.scheme() {
            "http" | "https" => {}
            other => return Err(format!("unsupported scheme `{other}` (only http/https)")),
        }
        let method = reqwest::Method::from_bytes(method.trim().as_bytes())
            .map_err(|e| format!("invalid method: {e}"))?;

        let mut builder = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(30));
        builder = match proto.as_str() {
            "auto" => builder, // reqwest default: http1 + http2 via ALPN (h2 first)
            "http/1.1" => builder.http1_only(),
            "http/2" => builder.http2_prior_knowledge(),
            other => return Err(format!("unknown proto `{other}` (auto|http/1.1|http/2)")),
        };
        let client = builder.build().map_err(|e| format!("client build: {e}"))?;

        let mut req = client
            .request(method, parsed)
            .headers(parse_header_block(&headers));
        if let Some(body) = body {
            req = req.body(body);
        }

        let started = Instant::now();
        let mut resp = req.send().await.map_err(|e| format!("send: {e}"))?;
        let status = resp.status();
        let header_pairs: Vec<(String, String)> = resp
            .headers()
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_string(),
                    String::from_utf8_lossy(value.as_bytes()).into_owned(),
                )
            })
            .collect();

        // Read the body with a hard cap: anything past 10 MB is dropped and flagged.
        let mut buf: Vec<u8> = Vec::new();
        let mut truncated = false;
        while let Some(chunk) = resp.chunk().await.map_err(|e| format!("read body: {e}"))? {
            if buf.len() + chunk.len() > MAX_BODY {
                buf.extend_from_slice(&chunk[..MAX_BODY - buf.len()]);
                truncated = true;
                break;
            }
            buf.extend_from_slice(&chunk);
        }

        let (body_text, body_b64) = match std::str::from_utf8(&buf) {
            Ok(text) => (text.to_string(), false),
            Err(_) => {
                let head = &buf[..buf.len().min(BODY_B64_PREFIX)];
                (base64::engine::general_purpose::STANDARD.encode(head), true)
            }
        };
        let proto_text = match resp.version() {
            reqwest::Version::HTTP_09 => "HTTP/0.9",
            reqwest::Version::HTTP_10 => "HTTP/1.0",
            reqwest::Version::HTTP_11 => "HTTP/1.1",
            reqwest::Version::HTTP_2 => "HTTP/2",
            reqwest::Version::HTTP_3 => "HTTP/3",
            _ => "unknown",
        };

        serde_json::to_string(&serde_json::json!({
            "status": status.as_u16(),
            "status_text": status.canonical_reason().unwrap_or(""),
            "proto": proto_text,
            "headers": header_pairs,
            "body": body_text,
            "body_b64": body_b64,
            "truncated": truncated,
            "duration_ms": started.elapsed().as_millis(),
        }))
        .map_err(|e| e.to_string())
    }

    /// Write a table export as a real .xlsx workbook (`rows_json` is
    /// `[[cell, ...], ...]`, first row = header). Column widths follow content
    /// (capped at 60). Returns the resolved path.
    #[tauri::command]
    fn export_xlsx(rows_json: String, path: String) -> Result<String, String> {
        let rows: Vec<Vec<String>> =
            serde_json::from_str(&rows_json).map_err(|e| format!("parse rows: {e}"))?;
        let resolved = if path.trim().is_empty() {
            // 默认落 Downloads（带时间戳避免覆盖）——Temp 目录用户找不到，
            // 会被当成"导出没反应"。
            crate::security::downloads_dir()
                .join(format!("flowlens-export-{}.xlsx", crate::security::unix_stamp()))
        } else {
            crate::security::validate_write_path(&path, crate::security::XLSX_EXPORT_EXTS)?
        };

        // Column width = longest cell in the column, capped at 60 characters.
        let mut widths: Vec<usize> = Vec::new();
        for row in &rows {
            for (c, cell) in row.iter().enumerate() {
                let len = cell.chars().count();
                if widths.len() <= c {
                    widths.push(len);
                } else if len > widths[c] {
                    widths[c] = len;
                }
            }
        }

        let mut workbook = rust_xlsxwriter::Workbook::new();
        let sheet = workbook.add_worksheet();
        for (r, row) in rows.iter().enumerate() {
            for (c, cell) in row.iter().enumerate() {
                sheet
                    .write_string(r as u32, c as u16, cell)
                    .map_err(|e| format!("xlsx cell {r},{c}: {e}"))?;
            }
        }
        for (c, width) in widths.iter().enumerate() {
            sheet
                .set_column_width(c as u16, (*width).clamp(1, 60) as f64)
                .map_err(|e| format!("xlsx column {c}: {e}"))?;
        }
        if let Some(parent) = resolved.parent() {
            std::fs::create_dir_all(parent)
                .map_err(|e| format!("create {}: {e}", parent.display()))?;
        }
        workbook
            .save(&resolved)
            .map_err(|e| format!("write {}: {e}", resolved.display()))?;
        Ok(resolved.display().to_string())
    }

    /// Generic UTF-8 file read (session load / settings import). Only absolute
    /// `.json/.har/.txt` files up to 64 MB are readable; the error names the
    /// reason (illegal path / extension not allowed / file too large).
    #[tauri::command]
    fn read_file(path: String) -> Result<String, String> {
        let p = crate::security::validate_existing_file(
            &path,
            crate::security::READ_FILE_EXTS,
            crate::security::MAX_READ_BYTES,
        )?;
        std::fs::read_to_string(&p).map_err(|e| format!("read {}: {e}", p.display()))
    }

    /// Split a raw HTTP message (`{n}_c.txt` / `{n}_s.txt`) into its head
    /// (request/status line + headers) and body bytes.
    fn split_http_message(raw: &[u8]) -> (&[u8], &[u8]) {
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            (&raw[..pos], &raw[pos + 4..])
        } else if let Some(pos) = raw.windows(2).position(|w| w == b"\n\n") {
            (&raw[..pos], &raw[pos + 2..])
        } else {
            (raw, &[])
        }
    }

    /// Parse the header lines of an HTTP head into (name, value) pairs.
    /// Blank line terminates the block; malformed lines are skipped.
    fn parse_http_headers<'a>(lines: impl Iterator<Item = &'a str>) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for line in lines {
            let line = line.trim_end_matches('\r');
            if line.is_empty() {
                break;
            }
            let Some((name, value)) = line.split_once(':') else {
                continue;
            };
            let name = name.trim();
            if name.is_empty() {
                continue;
            }
            out.push((name.to_string(), value.trim().to_string()));
        }
        out
    }

    /// Header lookup, case-insensitive (HTTP header names are ASCII-lowercased
    /// by convention but SAZ files come from arbitrary tools).
    fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Import a SAZ (Fiddler session archive — 导入菜单与 Fiddler 导入共用
    /// 本命令) into ingestable `traffic-event` JSON.
    ///
    /// 安全限制：条目总数 ≤ 5000；单条目解压后 ≤ 10 MB；累计解压 ≤ 200 MB
    /// （超限立即 Err）。zip 内容只在内存中解析，从不落盘，天然没有路径
    /// 穿越面；非 zip 文件给出清晰错误。
    /// 退出应用（走正常 Exit 路径：注销租约 + 停抓取后端）。
    /// 关窗本身被拦截为最小化（见 main 的 `ExitRequested` 处理）。
    #[tauri::command]
    fn quit_app(app: tauri::AppHandle) {
        app.exit(0);
    }

    #[tauri::command]
    fn import_saz(path: String) -> Result<String, String> {
        const MAX_ENTRIES: usize = 5_000;
        const MAX_ENTRY: u64 = 10 * 1024 * 1024; // 10 MB per entry
        const MAX_TOTAL: u64 = 200 * 1024 * 1024; // 200 MB decompressed total

        // Input archive: absolute `.saz` path, ≤ 64 MB on disk (the extracted
        // limits above stay in force).
        let p = crate::security::validate_existing_file(
            &path,
            crate::security::IMPORT_SAZ_EXTS,
            crate::security::MAX_READ_BYTES,
        )?;
        let file = std::fs::File::open(&p).map_err(|e| format!("open {}: {e}", p.display()))?;
        let mut archive = zip::ZipArchive::new(file)
            .map_err(|e| format!("open {}: not a valid zip/SAZ archive: {e}", p.display()))?;
        if archive.len() > MAX_ENTRIES {
            return Err(format!(
                "saz: {} entries exceeds the {MAX_ENTRIES} entry limit",
                archive.len()
            ));
        }

        // Group raw `{n}_c.txt` (client request) / `{n}_s.txt` (server response)
        // entries by their numeric prefix.
        let mut requests: HashMap<u32, Vec<u8>> = HashMap::new();
        let mut responses: HashMap<u32, Vec<u8>> = HashMap::new();
        let mut total: u64 = 0;
        for i in 0..archive.len() {
            let mut entry = archive
                .by_index(i)
                .map_err(|e| format!("saz entry {i}: {e}"))?;
            let name = entry
                .name()
                .map_err(|e| format!("saz entry {i}: {e}"))?
                .to_string();
            let is_request = if name.ends_with("_c.txt") {
                true
            } else if name.ends_with("_s.txt") {
                false
            } else {
                continue; // raw dumps, metadata, ... — not a message pair
            };
            let stem = &name[..name.len() - 6];
            if stem.is_empty() || !stem.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            let Ok(n) = stem.parse::<u32>() else {
                continue;
            };

            if entry.size() > MAX_ENTRY {
                return Err(format!(
                    "saz: entry `{name}` is {} MB, over the 10 MB per-entry limit",
                    entry.size() / (1024 * 1024)
                ));
            }
            let mut buf = Vec::new();
            (&mut entry)
                .take(MAX_ENTRY + 1)
                .read_to_end(&mut buf)
                .map_err(|e| format!("saz: read `{name}`: {e}"))?;
            if buf.len() as u64 > MAX_ENTRY {
                return Err(format!(
                    "saz: entry `{name}` exceeds the 10 MB per-entry limit"
                ));
            }
            total += buf.len() as u64;
            if total > MAX_TOTAL {
                return Err("saz: decompressed size exceeds the 200 MB total limit".into());
            }
            if is_request {
                requests.insert(n, buf);
            } else {
                responses.insert(n, buf);
            }
        }

        let mut numbers: Vec<u32> = requests.keys().chain(responses.keys()).copied().collect();
        numbers.sort_unstable();
        numbers.dedup();
        if numbers.is_empty() {
            return Err("saz: no `{n}_c.txt` / `{n}_s.txt` message entries found".into());
        }

        let base_ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_micros() as i64)
            .unwrap_or(0);
        let mut tagged: Vec<TrafficEvent> = Vec::with_capacity(numbers.len());
        let mut ids: Vec<String> = Vec::with_capacity(numbers.len());

        for (seq, n) in numbers.iter().enumerate() {
            let req_raw = requests.get(n).map(Vec::as_slice).unwrap_or(&[]);
            let resp_raw = responses.get(n).map(Vec::as_slice).unwrap_or(&[]);

            // --- request: request line -> headers -> body ---
            let (req_head, req_body_raw) = split_http_message(req_raw);
            let req_head_text = String::from_utf8_lossy(req_head);
            let mut req_lines = req_head_text.split('\n');
            let request_line = req_lines.next().unwrap_or("").trim_end_matches('\r');
            let mut parts = request_line.split_whitespace();
            let (Some(method), Some(target)) = (parts.next(), parts.next()) else {
                continue; // malformed request line -> skip this pair
            };
            let req_headers = parse_http_headers(req_lines);

            // Fiddler stores binary bodies base64-encoded behind this marker.
            let req_body = decode_fiddler_body(&req_headers, req_body_raw);

            // --- response: status line -> headers -> body ---
            let (resp_head, resp_body_raw) = split_http_message(resp_raw);
            let resp_head_text = String::from_utf8_lossy(resp_head);
            let mut resp_lines = resp_head_text.split('\n');
            let status_line = resp_lines.next().unwrap_or("").trim_end_matches('\r');
            let mut status_parts = status_line.split_whitespace();
            let status = status_parts
                .nth(1)
                .and_then(|code| code.parse::<u16>().ok())
                .filter(|code| (100..=599).contains(code));
            let resp_version = status_line.split_whitespace().next().unwrap_or("");
            let resp_headers = parse_http_headers(resp_lines);
            let resp_body = decode_fiddler_body(&resp_headers, resp_body_raw);

            let req_body_text = String::from_utf8_lossy(&req_body).into_owned();
            let resp_body_text = String::from_utf8_lossy(&resp_body).into_owned();
            let host = header_value(&req_headers, "host")
                .filter(|h| !h.is_empty())
                .map(str::to_string);
            let content_type = header_value(&resp_headers, "content-type")
                .filter(|v| !v.is_empty())
                .map(str::to_string);
            let req_version = request_line.split_whitespace().nth(2).unwrap_or("");
            let protocol = if resp_version.contains('2') || req_version.contains("h2") {
                HttpProtocol::Http2
            } else {
                HttpProtocol::Http1
            };

            let event = HttpEvent {
                meta: EventMeta::new(None, base_ts + seq as i64, EventDirection::Outbound),
                host,
                method: method.to_string(),
                path: target.to_string(),
                status,
                content_type,
                request_bytes: req_body.len() as u64,
                response_bytes: resp_body.len() as u64,
                duration_micros: Some(0),
                detail: Some(HttpDetail {
                    request_headers: req_headers,
                    response_headers: resp_headers,
                    request_body: Some(req_body_text),
                    response_body: Some(resp_body_text),
                    request_body_ref: None,
                    response_body_ref: None,
                    request_truncated: false,
                    response_truncated: false,
                    hdp: None,
                }),
                protocol,
                stream_id: None,
                tx: None,
                replayed_from: None,
                mocked: false,
                engine: EngineKind::Mock,
            };
            tagged.push(TrafficEvent::Http(Box::new(event)));
            ids.push(format!("saz-{n}"));
        }

        // Stamp the row id the frontend asked for (`saz-{n}`), then serialize.
        let mut value = serde_json::to_value(&tagged).map_err(|e| e.to_string())?;
        if let Some(rows) = value.as_array_mut() {
            for (row, id) in rows.iter_mut().zip(&ids) {
                if let Some(obj) = row.as_object_mut() {
                    obj.insert("id".into(), serde_json::json!(id));
                }
            }
        }
        serde_json::to_string(&value).map_err(|e| e.to_string())
    }

    /// Fiddler body decode: base64 when `x-Fiddler-Encoding: base64` says so
    /// (binary payloads), raw bytes otherwise. Bad base64 falls back to raw.
    fn decode_fiddler_body(headers: &[(String, String)], raw: &[u8]) -> Vec<u8> {
        let encoded = header_value(headers, "x-fiddler-encoding")
            .is_some_and(|v| v.eq_ignore_ascii_case("base64"));
        if !encoded {
            return raw.to_vec();
        }
        let text = String::from_utf8_lossy(raw);
        base64::engine::general_purpose::STANDARD
            .decode(text.trim())
            .unwrap_or_else(|_| raw.to_vec())
    }

    pub(super) fn main() {
        tracing_subscriber::fmt()
            .with_env_filter(
                tracing_subscriber::EnvFilter::try_from_default_env()
                    .unwrap_or_else(|_| "info,flowlens_ui=info".into()),
            )
            .init();

        // P5-1：首次运行把安装者 SID 记到 %ProgramData%\FlowLens\installer.sid，
        // 服务建管道时用它替换 DACL 的 Users 组；已存在则不覆盖。记录失败只降级
        // 为 Users 兜底，不阻塞启动。
        if let Err(e) = flowlens_ipc::pipe_acl::record_installer_sid() {
            tracing::warn!(%e, "installer SID not recorded; pipe DACL falls back to BUILTIN\\Users");
        }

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
                open_proxy_settings,
                open_external,
                send_request,
                export_xlsx,
                read_file,
                import_saz,
                quit_app
            ])
            .build(tauri::generate_context!())
            .expect("flowlens-ui: tauri build failed");

        // 关窗 = 最小化到任务栏，抓取不中断（测试/回放期间窗口常被让出，
        // 关窗即停服务会漏掉整段流量）。退出走菜单"退出 FlowLens"→ app.exit。
        app.run(|app, event| match event {
            tauri::RunEvent::ExitRequested { api, .. } => {
                api.prevent_exit();
                for (_, window) in app.webview_windows() {
                    let _ = window.minimize();
                }
            }
            tauri::RunEvent::Exit => {
                tracing::info!("desktop shell exiting; stopping the capture backend");
                shutdown_backend();
            }
            _ => {}
        });
    }
} // mod imp (windows)

#[cfg(windows)]
fn main() {
    imp::main();
}

/// Non-Windows stub: the desktop shell has no Windows-free implementation
/// yet (service control and process spawning are Windows-specific). The
/// capture service itself runs fine on Linux via `flowlens-svc`; this stub
/// only exists so `cargo test --workspace` links on the macOS/Linux CI
/// lanes (spec complete-optional-scope Task 2).
#[cfg(not(windows))]
fn main() {
    eprintln!("flowlens-ui: the desktop shell is Windows-only; on this platform run flowlens-svc and open the web UI");
    std::process::exit(1);
}
