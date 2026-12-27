//! Service state + control-plane handler (M1).

use flowlens_capture::{create_engine, CaptureMode, Clock, EngineConfig, RawPacket};
use flowlens_core::{CaptureControlError, CaptureController};
use flowlens_ipc::server::RpcHandler;
use flowlens_types::events::{SessionFilter, StatusFilter};
use flowlens_types::methods;
use flowlens_types::rpc::{RpcErrorBody, RpcErrorCode};
use flowlens_types::status::{EngineKind, ServiceStatus};
use flowlens_types::CaptureConfig;
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::Notify;

/// Shared service state handed to every connection handler.
pub struct SvcState {
    pub controller: CaptureController,
    /// Engine preference as requested at startup (`auto` may fall back to
    /// the local MITM proxy when WinDivert cannot start).
    pub engine_pref: EngineKind,
    /// The engine actually selected for capture (resolved at
    /// construction; updated when `auto` falls back to the proxy).
    /// Read through [`SvcState::current_kind`].
    pub kind: std::sync::RwLock<EngineKind>,
    /// Last bound proxy listen address (shown by `proxy_status`).
    pub proxy_listen: std::sync::Mutex<Option<std::net::SocketAddr>>,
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
    /// Shared exemption/whitelist policy. The redirect engine borrows this
    /// via its own Arc clone; IPC handler hot-updates it on `capture_start`.
    pub exempt_policy: Arc<Mutex<flowlens_capture::exempt::ProxyExemption>>,
    /// GUI 进程租约（桌面壳启动时经 `ui_attach` 登记 PID）。最后一个 GUI
    /// 退出后服务自行关停，保证 GUI 与后台同生共死、不留孤立进程。
    pub ui_pids: Mutex<Vec<u32>>,
    /// MCP 工具面开关（设置菜单“启用 MCP”）。关闭后 `tools/list` 为空、
    /// `tools/call` 被拒——真实语义，不是装饰性勾选。
    pub mcp_enabled: AtomicBool,
    /// 用户手动配置的 `netfilter2.sys` 完整路径（HDP 的驱动文件**不随
    /// FlowLens 分发**，由用户在设置中指定本机副本）。启动 netfilter
    /// 捕获前据此部署 `FlowLensNf` 驱动服务；持久化在 data_dir。
    pub nf_driver_path: Mutex<Option<String>>,
}

impl SvcState {
    /// Currently selected engine (lock-free copy of the read).
    pub fn current_kind(&self) -> EngineKind {
        *self.kind.read().expect("kind lock poisoned")
    }

    pub fn new(kind: EngineKind, started_at_micros: i64, replay: Vec<RawPacket>) -> Self {
        let engine_pref = kind;
        // `auto` prefers netfilter2 kernel stream interception: it captures
        // every TCP flow without a system proxy and decrypts HTTPS in-process,
        // and — crucially — it is *invisible* to applications (WFP stream
        // callout, no packet rewriting). The transparent WinDivert redirect
        // can break dedicated clients (observed: ClassIn login/CDN when its
        // 80/443 flows were rewritten).
        let resolved = match kind {
            EngineKind::Auto => EngineKind::Netfilter,
            other => other,
        };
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
        // 上次会话配置的 netfilter2.sys 路径（持久化文件，随 data_dir）。
        let nf_driver_path = Mutex::new(data_dir.as_ref().and_then(|dir| {
            std::fs::read_to_string(dir.join("nf-driver-path.txt"))
                .ok()
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
        }));
        Self {
            controller,
            engine_pref,
            kind: std::sync::RwLock::new(kind),
            proxy_listen: std::sync::Mutex::new(None),
            started_at_micros,
            shutdown: Notify::new(),
            replay,
            data_dir,
            mcp,
            exempt_policy: Arc::new(Mutex::new(flowlens_capture::exempt::ProxyExemption::new())),
            ui_pids: Mutex::new(Vec::new()),
            mcp_enabled: AtomicBool::new(true),
            nf_driver_path,
        }
    }

    /// 当前配置的 `netfilter2.sys` 路径（`None` = 未配置/已禁用）。
    pub fn nf_driver_path(&self) -> Option<String> {
        self.nf_driver_path
            .lock()
            .expect("nf driver path lock")
            .clone()
    }

    /// 保存（或清除）驱动路径：内存 + data_dir 持久化文件。
    /// 服务部署发生在下次启动 netfilter 捕获时（RPC 保持无副作用）。
    pub fn set_nf_driver_path(&self, path: Option<String>) -> std::io::Result<()> {
        if let Some(dir) = &self.data_dir {
            let file = dir.join("nf-driver-path.txt");
            match &path {
                Some(p) => {
                    std::fs::create_dir_all(dir)?;
                    std::fs::write(file, p)?;
                }
                None => {
                    let _ = std::fs::remove_file(file);
                }
            }
        }
        *self.nf_driver_path.lock().expect("nf driver path lock") = path;
        Ok(())
    }

    fn set_kind(&self, kind: EngineKind) {
        *self.kind.write().expect("kind lock poisoned") = kind;
    }

    /// Start one proxy capture and record the bound listen address.
    async fn start_proxy_capture(
        &self,
        listen: Option<std::net::SocketAddr>,
    ) -> Result<serde_json::Value, RpcErrorBody> {
        let config = flowlens_core::proxy::ProxyCaptureConfig {
            listen: listen.unwrap_or_else(|| {
                flowlens_core::proxy::ProxyCaptureConfig::default().listen
            }),
        };
        let info = self
            .controller
            .start_proxy(config)
            .await
            .map_err(app_error)?;
        self.set_kind(EngineKind::Proxy);
        *self.proxy_listen.lock().expect("proxy listen lock") = Some(info.listen);
        Ok(json!({
            "started": true,
            "engine": EngineKind::Proxy.as_str(),
            "listen": info.listen.to_string(),
            "proxy": {
                "listen": info.listen.to_string(),
                "ca_pem_path": info.ca_pem_path.display().to_string(),
            },
        }))
    }

    /// Start transparent WinDivert capture (no system proxy; requires admin).
    async fn start_transparent_capture(
        &self,
        listen: Option<std::net::SocketAddr>,
    ) -> Result<serde_json::Value, RpcErrorBody> {
        let port = listen
            .map(|a| a.port())
            .unwrap_or_else(|| {
                flowlens_core::proxy::ProxyCaptureConfig::default()
                    .listen
                    .port()
            });
        let info = self
            .controller
            .start_windivert_transparent(port, Some(self.exempt_policy.clone()))
            .await
            .map_err(app_error)?;
        self.set_kind(EngineKind::WinDivert);
        if let Ok(mut guard) = self.proxy_listen.lock() {
            *guard = Some(info.listen);
        }
        Ok(json!({
            "started": true,
            "engine": EngineKind::WinDivert.as_str(),
            "transparent": true,
            "listen": info.listen.to_string(),
        }))
    }

    /// Start transparent kernel stream capture through `netfilter2.sys`
    /// (no system proxy; every TCP flow is intercepted and HTTPS is decrypted
    /// in-process).
    async fn start_netfilter_capture(&self) -> Result<serde_json::Value, RpcErrorBody> {
        // 按用户配置部署 netfilter2.sys 驱动服务（驱动文件不分发）：
        // 不存在则创建 FlowLensNf 指向该路径；路径变化则停服务并更新。
        // 随后的 controller.start_netfilter → NetfilterClient::connect
        // 内部会启动服务。失败仅告警——让 connect 的现有错误分类
        // （not installed → 回退代理）继续兜底。
        if let Some(path) = self.nf_driver_path() {
            match flowlens_netfilter::NetfilterClient::deploy_driver_service(&path) {
                Ok(outcome) => {
                    tracing::info!(
                        %path,
                        ?outcome,
                        "netfilter driver deployed from configured path"
                    );
                    if let Err(e) = crate::winsvc::grant_driver_control() {
                        tracing::warn!(error = %e, "grant FlowLensNf interactive rights failed");
                    }
                }
                Err(e) => {
                    tracing::warn!(
                        error = %e,
                        %path,
                        "configured netfilter driver deploy failed; capture will classify on connect"
                    );
                }
            }
        }
        let info = self
            .controller
            .start_netfilter(None)
            .await
            .map_err(app_error)?;
        self.set_kind(EngineKind::Netfilter);
        if let Ok(mut guard) = self.proxy_listen.lock() {
            *guard = Some(info.listen);
        }
        Ok(json!({
            "started": true,
            "engine": EngineKind::Netfilter.as_str(),
            "transparent": true,
            "listen": info.listen.to_string(),
        }))
    }

    pub async fn wait_for_shutdown(&self) {
        self.shutdown.notified().await;
    }

    pub fn request_shutdown(&self) {
        // `notify_one` keeps a permit when nobody is awaiting yet, so a
        // shutdown request can never be lost (notify_waiters drops it).
        self.shutdown.notify_one();
    }

    /// 登记一个 GUI 进程；`true` 表示新建租约（调用方需启动看门狗）。
    pub fn attach_ui(&self, pid: u32) -> bool {
        let mut pids = self.ui_pids.lock().expect("ui pids lock poisoned");
        if pids.contains(&pid) {
            return false;
        }
        pids.push(pid);
        true
    }

    /// 注销一个 GUI 进程；已知租约清空时请求服务关停（未知 PID 不关停，
    /// 避免误杀为 MCP/CLI 单独启动的后台）。
    pub fn detach_ui(&self, pid: u32) -> bool {
        let (removed, remaining) = {
            let mut pids = self.ui_pids.lock().expect("ui pids lock poisoned");
            let before = pids.len();
            pids.retain(|p| *p != pid);
            (before != pids.len(), pids.len())
        };
        if !removed {
            return false;
        }
        tracing::info!(pid, remaining, "GUI lease released");
        if remaining == 0 {
            tracing::info!("last GUI exited; shutting the capture service down");
            self.request_shutdown();
        }
        true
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

fn ca_status_name(status: flowlens_tls::CaStatus) -> &'static str {
    match status {
        flowlens_tls::CaStatus::NotInstalled => "not_installed",
        flowlens_tls::CaStatus::InstalledUser => "installed_user",
        flowlens_tls::CaStatus::InstalledMachine => "installed_machine",
    }
}

fn parse_scope(
    params: Option<&Value>,
) -> Result<(flowlens_tls::StoreScope, &'static str), RpcErrorBody> {
    let name = params
        .and_then(|p| p.get("scope"))
        .and_then(|v| v.as_str())
        .unwrap_or("user");
    match name {
        "user" | "current_user" => Ok((flowlens_tls::StoreScope::CurrentUser, "user")),
        "machine" | "local_machine" => Ok((flowlens_tls::StoreScope::LocalMachine, "machine")),
        other => Err(RpcErrorBody::new(
            RpcErrorCode::INVALID_PARAMS,
            format!("unknown scope {other:?} (user|machine)"),
        )),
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

/// `sc.exe query FlowLensNf` → (installed, running)。供 `nf_driver_status`
/// 展示部署状态；sc 不可用或查询失败按 (false, false)。
fn probe_driver_service() -> (bool, bool) {
    let mut cmd = std::process::Command::new("sc.exe");
    cmd.args(["query", "FlowLensNf"]);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW
    }
    let Ok(out) = cmd.output() else {
        return (false, false);
    };
    if !out.status.success() {
        return (false, false);
    }
    let text = String::from_utf8_lossy(&out.stdout);
    (true, text.contains("RUNNING"))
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

/// `ui_attach` / `ui_detach` 的 `{pid}` 参数校验。
fn ui_pid(params: Option<&Value>) -> Result<u32, RpcErrorBody> {
    params
        .and_then(|p| p.get("pid"))
        .and_then(|v| v.as_u64())
        .filter(|pid| *pid > 0 && *pid <= u32::MAX as u64)
        .map(|pid| pid as u32)
        .ok_or_else(|| {
            RpcErrorBody::new(
                RpcErrorCode::INVALID_PARAMS,
                "ui_attach/ui_detach require {pid: <u32>}".to_string(),
            )
        })
}

/// 等待 GUI 进程退出后注销租约。正常退出走 `ui_detach`；进程被强杀时
/// 由这里收尾，保证“前端没了后台也一定结束”。
#[cfg(windows)]
fn spawn_ui_watchdog(state: Arc<SvcState>, pid: u32) {
    std::thread::spawn(move || {
        use windows_sys::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0};
        use windows_sys::Win32::System::Threading::{OpenProcess, WaitForSingleObject, INFINITE};
        /// `SYNCHRONIZE`（winnt.h）——只等进程退出，不需要其它权限。
        const SYNCHRONIZE: u32 = 0x0010_0000;

        let handle = unsafe { OpenProcess(SYNCHRONIZE, 0, pid) };
        if handle.is_null() {
            tracing::warn!(pid, "GUI process already gone; releasing lease");
            state.detach_ui(pid);
            return;
        }
        let wait = unsafe { WaitForSingleObject(handle, INFINITE) };
        unsafe { CloseHandle(handle) };
        if wait == WAIT_OBJECT_0 {
            tracing::info!(pid, "GUI process exited; releasing lease");
            state.detach_ui(pid);
        }
    });
}

/// 真实 MCP 状态：`clients` 统计正在运行的 `flowlens-mcp-bridge` 进程数
/// （MCP 客户端专用入口，进程活着即有客户端在用），`enabled` 是设置菜单
/// 的开关位，HTTP 端点看自身环境变量。对话框状态行与“测试”按钮都读这里。
fn mcp_status(state: &SvcState) -> Value {
    let enabled = state.mcp_enabled.load(Ordering::Relaxed);
    let clients = count_bridge_processes();
    let http = std::env::var("FLOWLENS_MCP_HTTP").is_ok();
    let text = if !enabled {
        "已禁用".to_string()
    } else if clients > 0 {
        format!("已连接 {clients} 个客户端")
    } else {
        "就绪，等待连接".to_string()
    };
    json!({"enabled": enabled, "clients": clients, "http": http, "text": text})
}

/// 枚举进程快照数出 bridge 数量；快照失败按 0 处理（状态行降级为
/// “就绪，等待连接”，不影响控制面）。
#[cfg(windows)]
fn count_bridge_processes() -> u64 {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap as isize == -1 {
            return 0;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut clients = 0u64;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let end = entry
                    .szExeFile
                    .iter()
                    .position(|&c| c == 0)
                    .unwrap_or(entry.szExeFile.len());
                let name = String::from_utf16_lossy(&entry.szExeFile[..end]);
                if name.eq_ignore_ascii_case("flowlens-mcp-bridge.exe") {
                    clients += 1;
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
        clients
    }
}

#[cfg(not(windows))]
fn count_bridge_processes() -> u64 {
    0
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
                    abi_version: flowlens_types::ABI_VERSION,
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
                // Optional per-call engine override (CLI/tests): otherwise
                // the startup preference (`auto` falls back to the proxy).
                let pref = params
                    .as_ref()
                    .and_then(|p| p.get("engine"))
                    .and_then(|v| v.as_str())
                    .and_then(EngineKind::from_name)
                    .unwrap_or(state.engine_pref);
                let listen = params
                    .as_ref()
                    .and_then(|p| p.get("listen").or_else(|| p.get("proxy_listen")))
                    .and_then(|v| v.as_str())
                    .and_then(|s| s.parse::<std::net::SocketAddr>().ok());
                // Optional whitelist pushed by the UI. Parsed eagerly so a
                // malformed payload returns INVALID_PARAMS before we touch
                // the engine. When present we inject it into the shared
                // exemption policy before the redirect thread starts.
                let whitelist = params
                    .as_ref()
                    .and_then(|p| p.get("whitelist"))
                    .map(|v| {
                        serde_json::from_value::<CaptureConfig>(v.clone()).map_err(|e| {
                            RpcErrorBody::new(
                                RpcErrorCode::INVALID_PARAMS,
                                format!("invalid whitelist: {e}"),
                            )
                        })
                    })
                    .transpose()?;
                if let Some(wl) = &whitelist {
                    if let Ok(guard) = state.exempt_policy.lock() {
                        guard.set_whitelist(wl.clone());
                    }
                }
                // Idempotent start: a second CAPTURE_START (e.g. the UI
                // clicking "开始捕获" while a capture started by the CLI is
                // still running) reports success so the caller subscribes
                // instead of falling through to an engine conflict.
                if state.controller.is_running() {
                    let kind = state.current_kind();
                    let listen = state
                        .proxy_listen
                        .lock()
                        .ok()
                        .and_then(|g| *g)
                        .unwrap_or_else(|| {
                            flowlens_core::proxy::ProxyCaptureConfig::default().listen
                        });
                    return Ok(json!({
                        "started": true,
                        "already_running": true,
                        "engine": kind.as_str(),
                        "listen": listen.to_string(),
                        "transparent": kind == EngineKind::WinDivert
                            || kind == EngineKind::Netfilter,
                    }));
                }
                let kind_hint = state.current_kind();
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
                    None if pref == EngineKind::Mock || kind_hint == EngineKind::Mock => {
                        state.replay.clone()
                    }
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
                match pref {
                    EngineKind::Mock => match start(EngineKind::Mock, cfg, script).await {
                        Ok(()) => {
                            state.set_kind(EngineKind::Mock);
                            Ok(json!({"started": true, "engine": EngineKind::Mock.as_str()}))
                        }
                        Err(e) => Err(e),
                    },
                    EngineKind::Proxy => state.start_proxy_capture(listen).await,
                    EngineKind::WinDivert => state.start_transparent_capture(listen).await,
                    EngineKind::Netfilter => state.start_netfilter_capture().await,
                    EngineKind::Auto => {
                        // Prefer netfilter2 kernel stream interception (no
                        // system proxy, HTTPS decrypted in-process, invisible
                        // to applications), then the local MITM proxy
                        // (explicit Windows proxy), then transparent
                        // WinDivert packet redirect — last resort, can break
                        // dedicated clients that use 80/443.
                        match state.start_netfilter_capture().await {
                            Ok(value) => Ok(value),
                            Err(nf_err) => {
                                tracing::info!(
                                    error = %nf_err.message,
                                    "netfilter2 capture unavailable; falling back to local MITM proxy"
                                );
                                match state.start_proxy_capture(listen).await {
                                    Ok(value) => Ok(value),
                                    Err(proxy_err) => {
                                        tracing::info!(
                                            error = %proxy_err.message,
                                            "local MITM proxy unavailable; falling back to transparent WinDivert"
                                        );
                                        match state.start_transparent_capture(listen).await {
                                            Ok(value) => Ok(value),
                                            Err(wd_err) => Err(RpcErrorBody::new(
                                                RpcErrorCode::APP_ERROR,
                                                format!(
                                                    "netfilter2 failed ({}); local proxy failed ({}); transparent redirect failed ({})",
                                                    nf_err.message, proxy_err.message, wd_err.message
                                                ),
                                            )),
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            methods::PROXY_STATUS => {
                let (ca, pem_path) = flowlens_core::proxy::ensure_proxy_ca().map_err(|e| {
                    RpcErrorBody::new(RpcErrorCode::APP_ERROR, e)
                })?;
                let status = flowlens_tls::check_ca_status(ca.der());
                let listen = state
                    .proxy_listen
                    .lock()
                    .ok()
                    .and_then(|g| *g)
                    .unwrap_or_else(|| flowlens_core::proxy::ProxyCaptureConfig::default().listen);
                let kind = state.current_kind();
                let running = state.controller.is_running();
                Ok(json!({
                    "running": running
                        && (kind == EngineKind::Proxy || kind == EngineKind::Netfilter),
                    "transparent": running
                        && (kind == EngineKind::WinDivert || kind == EngineKind::Netfilter),
                    "engine": kind.as_str(),
                    "listen": listen.to_string(),
                    "ca_pem_path": pem_path.display().to_string(),
                    "ca_pem": ca.pem(),
                    "ca_status": ca_status_name(status),
                }))
            }
            methods::CA_INSTALL => {
                let (ca, _) = flowlens_core::proxy::ensure_proxy_ca()
                    .map_err(|e| RpcErrorBody::new(RpcErrorCode::APP_ERROR, e))?;
                let (scope, mut scope_name) = parse_scope(params.as_ref())?;
                // When the service runs as SYSTEM (installed Windows service),
                // `CERT_SYSTEM_STORE_CURRENT_USER` resolves to the SYSTEM
                // profile, not the interactive user, and `CertAdd...` fails
                // with win32 error 50 (ERROR_NOT_SUPPORTED). Retry the
                // LocalMachine scope on the *install* failure: SYSTEM holds
                // full LocalMachine\Root access, so the CA lands in a store
                // every user trusts. Uninstall keeps the requested scope (a
                // machine-store CA must be explicitly removed from machine).
                let install_result = flowlens_tls::install_ca(ca.der(), scope);
                let install_result = match (scope, &install_result) {
                    (flowlens_tls::StoreScope::CurrentUser, Err(_)) => {
                        tracing::warn!(
                            error = %install_result.as_ref().unwrap_err(),
                            "CurrentUser CA install failed (likely SYSTEM context), retrying LocalMachine"
                        );
                        scope_name = "machine";
                        flowlens_tls::install_ca(ca.der(), flowlens_tls::StoreScope::LocalMachine)
                    }
                    _ => install_result,
                };
                install_result
                    .map_err(|e| RpcErrorBody::new(RpcErrorCode::APP_ERROR, e.to_string()))?;
                let status = flowlens_tls::check_ca_status(ca.der());
                Ok(json!({
                    "installed": true,
                    "scope": scope_name,
                    "status": ca_status_name(status),
                }))
            }
            methods::CA_UNINSTALL => {
                let (ca, _) = flowlens_core::proxy::ensure_proxy_ca()
                    .map_err(|e| RpcErrorBody::new(RpcErrorCode::APP_ERROR, e))?;
                let (scope, scope_name) = parse_scope(params.as_ref())?;
                let removed = flowlens_tls::uninstall_ca(ca.der(), scope)
                    .map_err(|e| RpcErrorBody::new(RpcErrorCode::APP_ERROR, e.to_string()))?;
                let status = flowlens_tls::check_ca_status(ca.der());
                Ok(json!({
                    "removed": removed,
                    "scope": scope_name,
                    "status": ca_status_name(status),
                }))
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
            methods::UI_ATTACH => {
                let pid = ui_pid(params.as_ref())?;
                if state.attach_ui(pid) {
                    #[cfg(windows)]
                    spawn_ui_watchdog(state.clone(), pid);
                    tracing::info!(pid, "GUI lease registered");
                }
                Ok(json!({"attached": true, "pid": pid}))
            }
            methods::UI_DETACH => {
                let pid = ui_pid(params.as_ref())?;
                Ok(json!({"detached": state.detach_ui(pid), "pid": pid}))
            }
            methods::MCP_STATUS => Ok(mcp_status(state)),
            methods::MCP_SET_ENABLED => {
                let enabled = params
                    .as_ref()
                    .and_then(|p| p.get("enabled"))
                    .and_then(Value::as_bool)
                    .ok_or_else(|| {
                        RpcErrorBody::new(RpcErrorCode::INVALID_PARAMS, "enabled (bool) required")
                    })?;
                state.mcp_enabled.store(enabled, Ordering::Relaxed);
                tracing::info!(enabled, "MCP tool surface toggled");
                Ok(json!({"enabled": enabled}))
            }
            methods::NF_DRIVER_SET_PATH => {
                let path = params
                    .as_ref()
                    .and_then(|p| p.get("path"))
                    .and_then(Value::as_str)
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string);
                if let Some(p) = &path {
                    if !std::path::Path::new(p).is_file() {
                        return Err(RpcErrorBody::new(
                            RpcErrorCode::INVALID_PARAMS,
                            format!("driver file not found: {p}"),
                        ));
                    }
                }
                state.set_nf_driver_path(path.clone()).map_err(|e| {
                    RpcErrorBody::new(
                        RpcErrorCode::INTERNAL_ERROR,
                        format!("persist netfilter driver path: {e}"),
                    )
                })?;
                // 无副作用保存：服务部署在下次启动 netfilter 捕获时执行。
                let exists = path.is_some();
                Ok(json!({ "path": path, "exists": exists }))
            }
            methods::NF_DRIVER_STATUS => {
                let (installed, running) = probe_driver_service();
                Ok(json!({
                    "path": state.nf_driver_path(),
                    "service_installed": installed,
                    "service_running": running,
                }))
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
            flowlens_mcp::pipe::TOOLS_LIST => {
                if state.mcp_enabled.load(Ordering::Relaxed) {
                    Ok(flowlens_mcp::pipe::tools_list(&state.mcp))
                } else {
                    Ok(json!({"tools": []}))
                }
            }
            flowlens_mcp::pipe::TOOLS_CALL => {
                if !state.mcp_enabled.load(Ordering::Relaxed) {
                    return Err(RpcErrorBody::new(
                        RpcErrorCode::APP_ERROR,
                        "MCP is disabled in settings",
                    ));
                }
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

    /// `nf_driver_set_path` 校验（文件必须存在）+ 持久化 + `nf_driver_status`
    /// 回报配置的完整链路（不触碰真实 SCM：部署只发生在启动捕获时）。
    #[tokio::test]
    async fn nf_driver_path_persists_and_validates() {
        let dir =
            std::env::temp_dir().join(format!("flowlens-nf-path-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let h = Handler(Arc::new(SvcState {
            data_dir: Some(dir.clone()),
            ..SvcState::new(EngineKind::Mock, 0, Vec::new())
        }));
        h.0.set_nf_driver_path(None).expect("baseline clear");

        // 空路径 = 清除配置
        let out = h
            .handle(methods::NF_DRIVER_SET_PATH, Some(json!({"path": "  "})))
            .await
            .expect("clear");
        assert!(out["path"].is_null());

        // 不存在的驱动文件 → INVALID_PARAMS（不落盘）
        let err = h
            .handle(
                methods::NF_DRIVER_SET_PATH,
                Some(json!({"path": r"C:\no\such\netfilter2.sys"})),
            )
            .await
            .expect_err("missing file must be rejected");
        assert_eq!(err.code, RpcErrorCode::INVALID_PARAMS);
        assert_eq!(h.0.nf_driver_path(), None);

        // 真实文件 → 保存并持久化
        std::fs::create_dir_all(&dir).expect("mkdir");
        let driver = dir.join("netfilter2.sys");
        std::fs::write(&driver, b"MZ").expect("write fake driver");
        let driver_str = driver.to_string_lossy().into_owned();
        let out = h
            .handle(
                methods::NF_DRIVER_SET_PATH,
                Some(json!({"path": driver_str})),
            )
            .await
            .expect("save");
        assert_eq!(out["exists"], json!(true));
        let on_disk = std::fs::read_to_string(dir.join("nf-driver-path.txt")).expect("persisted");
        assert_eq!(on_disk.trim(), driver_str);
        assert_eq!(h.0.nf_driver_path().as_deref(), Some(driver_str.as_str()));

        // status 回报配置（SCM 状态由 sc.exe 查询，断言字段存在即可）
        let st = h
            .handle(methods::NF_DRIVER_STATUS, Some(json!({})))
            .await
            .expect("status");
        assert_eq!(st["path"].as_str(), Some(driver_str.as_str()));
        assert!(st["service_installed"].is_boolean());
        assert!(st["service_running"].is_boolean());

        h.0.set_nf_driver_path(None).expect("clear");
        assert!(!dir.join("nf-driver-path.txt").exists());
        let _ = std::fs::remove_dir_all(&dir);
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
    async fn auto_capture_prefers_transparent_or_falls_back_to_proxy() {
        let dir = std::env::temp_dir().join(format!("flowlens-svc-auto-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::env::set_var("FLOWLENS_CA_DIR", &dir);
        let h = handler(EngineKind::Auto);

        let started = h
            .handle(
                methods::CAPTURE_START,
                Some(json!({"engine": "auto", "listen": "127.0.0.1:0"})),
            )
            .await
            .unwrap();
        assert_eq!(started["started"], json!(true));
        // Hosts with the netfilter2 driver device use kernel stream capture;
        // otherwise transparent WinDivert or the local MITM proxy.
        let engine = started["engine"].as_str().unwrap();
        assert!(
            engine == "netfilter" || engine == "proxy" || engine == "windivert",
            "unexpected auto engine: {engine}"
        );
        assert!(started["listen"].is_string());

        h.handle(methods::CAPTURE_STOP, None).await.unwrap();
        let _ = std::env::remove_var("FLOWLENS_CA_DIR");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn proxy_capture_start_reports_listen_and_ca_status() {
        let dir = std::env::temp_dir().join(format!("flowlens-svc-proxy-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::env::set_var("FLOWLENS_CA_DIR", &dir);
        let h = handler(EngineKind::Proxy);

        let status = h.handle(methods::PROXY_STATUS, None).await.unwrap();
        assert!(status["ca_pem_path"].as_str().unwrap().ends_with("flowlens-ca.pem"));
        assert!(status["ca_pem"].as_str().unwrap().contains("BEGIN CERTIFICATE"));
        assert_eq!(status["running"], json!(false));

        let started = h
            .handle(
                methods::CAPTURE_START,
                Some(json!({"engine": "proxy", "listen": "127.0.0.1:0"})),
            )
            .await
            .unwrap();
        assert_eq!(started["started"], json!(true));
        assert_eq!(started["engine"], json!("proxy"));
        assert!(started["listen"].as_str().unwrap().starts_with("127.0.0.1:"));

        let status = h.handle(methods::PROXY_STATUS, None).await.unwrap();
        assert_eq!(status["running"], json!(true));
        assert_eq!(status["engine"], json!("proxy"));
        assert!(status["ca_status"].is_string());

        h.handle(methods::CAPTURE_STOP, None).await.unwrap();
        let status = h.handle(methods::PROXY_STATUS, None).await.unwrap();
        assert_eq!(status["running"], json!(false));
        let _ = std::env::remove_var("FLOWLENS_CA_DIR");
        let _ = std::fs::remove_dir_all(&dir);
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
