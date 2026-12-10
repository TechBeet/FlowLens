//! FlowLens Engine binary entry point.
//!
//! This is the `HttpEngine` process that:
//! - Runs WinDivert transparent capture with packet redirect to local MITM listener
//! - Runs the MITM TLS termination listener
//! - Exposes 5 named pipes for UI ↔ Engine IPC (§3.1 of reverse-engineering doc)
//! - Handles Engine commands: Start, Stop, Clear
//! - Supports `/run` (console) and `/install` (service) modes

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};
use flowlens_attribution::{AttributionEngine, InMemoryAttributionEngine, WindowsIpHelper};
use flowlens_core::{event_bus::BroadcastEventBus, session_store::RingStore};
use flowlens_ipc::{serve_loop, EngineCommand, ALL_IPC_PIPES};
use flowlens_ipc::{PipeListener, SingleInstanceGuard};
use flowlens_tls::{DomainPolicy, InMemoryTlsEngine};
use tracing::{info, warn};

use flowlens_engine::mitm_listener::{MitmConfig, MitmHandle, MitmListener};
use flowlens_engine::session_aggregator::SessionAggregator;

#[cfg(feature = "windivert")]
use flowlens_capture::{spawn_redirect, RedirectEngine, RedirectHandle, DEFAULT_HTTPS_FILTER};

/// Engine configuration loaded from CLI or defaults.
#[derive(Debug, Clone)]
struct EngineConfig {
    /// WinDivert filter (only used with `windivert` feature).
    #[cfg(feature = "windivert")]
    windivert_filter: String,
    /// MITM listener bind address.
    mitm_bind_addr: SocketAddr,
    /// Upstream connect timeout for MITM.
    upstream_timeout: Duration,
    /// Maximum number of sessions to keep in memory.
    max_sessions: usize,
    /// Event bus channel capacity.
    bus_capacity: usize,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            #[cfg(feature = "windivert")]
            windivert_filter: DEFAULT_HTTPS_FILTER.to_string(),
            mitm_bind_addr: "127.0.0.1:18080".parse().unwrap(),
            upstream_timeout: Duration::from_secs(10),
            max_sessions: 10_000,
            bus_capacity: 256,
        }
    }
}

/// Main engine handle controlling capture, MITM, redirect, and IPC.
struct Engine {
    config: EngineConfig,
    bus: Arc<BroadcastEventBus>,
    store: Arc<RingStore>,
    aggregator: Arc<SessionAggregator>,
    tls_engine: Arc<InMemoryTlsEngine>,
    policy: Arc<DomainPolicy>,
    attribution: Arc<dyn AttributionEngine>,
    mitm_handle: Option<MitmHandle>,
    #[cfg(feature = "windivert")]
    redirect_handle: Option<RedirectHandle>,
    running: Arc<AtomicBool>,
    single_instance: Option<SingleInstanceGuard>,
}

impl Engine {
    /// Create a new engine with the given configuration.
    fn new(config: EngineConfig) -> Result<Self> {
        let bus = Arc::new(BroadcastEventBus::new(config.bus_capacity));
        let store = Arc::new(RingStore::new(config.max_sessions));
        let aggregator = Arc::new(SessionAggregator::new(store.clone(), bus.clone()));
        let tls_engine = Arc::new(InMemoryTlsEngine::new());
        let policy = Arc::new(DomainPolicy::new());
        let attribution: Arc<dyn AttributionEngine> = Arc::new(InMemoryAttributionEngine::new(
            Arc::new(WindowsIpHelper::new()),
        ));

        Ok(Self {
            config,
            bus,
            store,
            aggregator,
            tls_engine,
            policy,
            attribution,
            mitm_handle: None,
            #[cfg(feature = "windivert")]
            redirect_handle: None,
            running: Arc::new(AtomicBool::new(false)),
            single_instance: None,
        })
    }

    /// Initialize the CA (generate or load root CA cert/key).
    fn init_ca(&self, cn: &str) -> Result<flowlens_tls::CaInfo> {
        Ok(self.tls_engine.setup_ca(cn)?)
    }

    /// Acquire the single-instance mutex.
    fn acquire_single_instance(&mut self) -> Result<()> {
        let guard = SingleInstanceGuard::acquire()?.ok_or_else(|| {
            anyhow!("Another FlowLens Engine instance is already running (mutex held)")
        })?;
        self.single_instance = Some(guard);
        info!("Acquired single-instance mutex");
        Ok(())
    }

    /// Start the MITM listener on the configured bind address.
    async fn start_mitm(&mut self) -> Result<()> {
        let config = MitmConfig {
            bind_addr: self.config.mitm_bind_addr,
            upstream_timeout: self.config.upstream_timeout,
            enable_h2: true,
            rewrite_rules: std::sync::Arc::new(std::sync::RwLock::new(Vec::new())),
            auto_respond_rules: std::sync::Arc::new(std::sync::RwLock::new(Vec::new())),
        };

        let listener = MitmListener::new(
            config,
            self.tls_engine.clone(),
            self.policy.clone(),
            self.aggregator.clone(),
            self.attribution.clone(),
        );

        let handle = listener.run().await?;
        self.mitm_handle = Some(handle);
        info!("MITM listener started on {}", self.config.mitm_bind_addr);
        Ok(())
    }

    /// Stop the MITM listener.
    fn stop_mitm(&mut self) {
        if let Some(h) = self.mitm_handle.take() {
            h.stop();
            info!("MITM listener stopped");
        }
    }

    /// Start WinDivert transparent capture with redirect engine.
    #[cfg(feature = "windivert")]
    fn start_capture(&mut self) -> Result<()> {
        let mitm_port = self.config.mitm_bind_addr.port();
        let redirect_engine = RedirectEngine::new(mitm_port)?;
        let mitm_port = redirect_engine.mitm_port();
        redirect_engine.start()?;
        let handle = spawn_redirect(redirect_engine)?;
        self.redirect_handle = Some(handle);
        info!("WinDivert redirect engine started (MITM port: {mitm_port})");
        Ok(())
    }

    /// Stop WinDivert capture.
    #[cfg(feature = "windivert")]
    fn stop_capture(&mut self) {
        if let Some(h) = self.redirect_handle.take() {
            h.stop();
            info!("WinDivert redirect engine stopped");
        }
    }

    /// Start both MITM listener and WinDivert capture.
    async fn start_all(&mut self) -> Result<()> {
        self.start_mitm().await?;
        #[cfg(feature = "windivert")]
        self.start_capture()?;
        self.running.store(true, Ordering::SeqCst);
        Ok(())
    }

    /// Stop both MITM and capture.
    fn stop_all(&mut self) {
        self.stop_mitm();
        #[cfg(feature = "windivert")]
        self.stop_capture();
        self.running.store(false, Ordering::SeqCst);
    }

    /// Check if engine is running.
    fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    /// Handle an Engine command from the UI.
    async fn handle_command(&mut self, cmd: EngineCommand) -> Result<()> {
        match cmd {
            EngineCommand::Start => {
                if self.is_running() {
                    warn!("Engine already running, ignoring Start command");
                    return Ok(());
                }
                info!("Engine command: Start");
                self.start_all().await?;
                Ok(())
            }
            EngineCommand::Stop => {
                if !self.is_running() {
                    warn!("Engine not running, ignoring Stop command");
                    return Ok(());
                }
                info!("Engine command: Stop");
                self.stop_all();
                Ok(())
            }
            EngineCommand::Clear => {
                info!("Engine command: Clear");
                self.aggregator.clear_memory();
                Ok(())
            }
        }
    }
}

/// Run the IPC command server loop (async).
async fn run_ipc_servers(
    engine: Arc<tokio::sync::Mutex<Engine>>,
    bus: Arc<BroadcastEventBus>,
    aggregator: Arc<SessionAggregator>,
    store: Arc<RingStore>,
) -> Result<()> {
    info!("Starting IPC pipe servers");

    for pipe_name in ALL_IPC_PIPES.iter() {
        let listener = PipeListener::bind(pipe_name)
            .with_context(|| format!("Failed to bind pipe {pipe_name}"))?;
        let engine = engine.clone();
        let bus = bus.clone();
        let aggregator = aggregator.clone();
        let store = store.clone();
        let pipe_name_owned = pipe_name.to_string();

        // Spawn a task for each pipe server
        tokio::spawn(run_pipe_server(
            listener,
            pipe_name_owned,
            engine,
            bus,
            aggregator,
            store,
        ));
    }

    Ok(())
}

/// Run a single IPC pipe server.
async fn run_pipe_server(
    listener: flowlens_ipc::PipeListener,
    pipe_name: String,
    engine: Arc<tokio::sync::Mutex<Engine>>,
    bus: Arc<BroadcastEventBus>,
    aggregator: Arc<SessionAggregator>,
    store: Arc<RingStore>,
) {
    serve_loop(listener, move |pipe| {
        let engine = engine.clone();
        let bus = bus.clone();
        let aggregator = aggregator.clone();
        let store = store.clone();
        let pipe_name_local = pipe_name.clone();
        let pipe_name_for_warn = pipe_name.clone();
        async move {
            if let Err(e) =
                handle_pipe_connection(pipe, pipe_name_local, engine, bus, aggregator, store).await
            {
                warn!(pipe = %pipe_name_for_warn, err = ?e, "Pipe connection error");
            }
        }
    })
    .await;
}

/// Handle a single pipe connection from the UI.
async fn handle_pipe_connection<S>(
    pipe: S,
    pipe_name: String,
    engine: Arc<tokio::sync::Mutex<Engine>>,
    _bus: Arc<BroadcastEventBus>,
    _aggregator: Arc<SessionAggregator>,
    _store: Arc<RingStore>,
) -> Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let (r, mut w) = tokio::io::split(pipe);
    let mut reader = BufReader::new(r);
    let mut line = String::new();

    loop {
        line.clear();
        match reader.read_line(&mut line).await {
            Ok(0) => break, // EOF
            Ok(_) => {}
            Err(e) => {
                warn!(pipe = %pipe_name, err = ?e, "Read error");
                break;
            }
        }

        let msg = line.trim();
        if msg.is_empty() {
            continue;
        }

        info!(pipe = %pipe_name, msg, "Received IPC message");

        if pipe_name.contains("IpcEngineCommand") {
            if let Some(cmd) = parse_engine_command(msg) {
                info!(cmd = ?cmd, "Engine command received");
                let mut eng = engine.lock().await;
                eng.handle_command(cmd).await?;
            }
        } else if pipe_name.contains("IpcSettings") {
            info!(msg, "Settings sync message received");
        }

        w.write_all(b"{\"ok\":true}\n").await?;
        w.flush().await?;
    }

    Ok(())
}

/// Parse an engine command from a JSON message.
fn parse_engine_command(msg: &str) -> Option<EngineCommand> {
    if let Ok(val) = serde_json::from_str::<serde_json::Value>(msg) {
        if let Some(cmd_num) = val.get("cmd").and_then(|v| v.as_u64()) {
            return EngineCommand::from_tag(cmd_num as u8);
        }
    }
    None
}

/// Run the engine in console mode (`/run`).
async fn run_console(config: EngineConfig) -> Result<()> {
    info!("Starting FlowLens Engine in console mode");

    // Create engine, acquire single-instance mutex, init CA
    let mut engine = Engine::new(config)?;
    engine.acquire_single_instance()?;
    let ca = engine.init_ca("FlowLens Root CA")?;
    info!(
        "CA initialized: {}",
        ca.certificate_pem.lines().next().unwrap_or("")
    );

    // Wrap engine in a Mutex for IPC command handling from UI
    let engine_mutex = Arc::new(tokio::sync::Mutex::new(engine));

    // Start MITM + capture
    {
        let mut engine = engine_mutex.lock().await;
        engine.start_all().await?;
    }

    // Start IPC servers
    run_ipc_servers(
        engine_mutex.clone(),
        // Clone bus, aggregator, store before locking
        {
            let engine = engine_mutex.lock().await;
            engine.bus.clone()
        },
        {
            let engine = engine_mutex.lock().await;
            engine.aggregator.clone()
        },
        {
            let engine = engine_mutex.lock().await;
            engine.store.clone()
        },
    )
    .await?;

    info!("Engine running. Press Ctrl+C to stop.");

    // Wait for Ctrl+C
    tokio::signal::ctrl_c().await?;

    info!("Shutdown signal received, stopping engine...");
    {
        let mut engine = engine_mutex.lock().await;
        engine.stop_all();
        engine.aggregator.flush()?;
    }

    info!("Engine stopped");
    Ok(())
}

/// Install the engine as a Windows service (`/install`).
#[cfg(windows)]
fn install_service() -> Result<()> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::Services::*;

    info!("Installing FlowLens Engine as Windows service");

    let exe_path = std::env::current_exe()?;
    let exe_path_wide: Vec<u16> = OsStr::new(&exe_path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let service_name = "FlowLensEngine";
    let display_name = "FlowLens Engine";
    let service_name_wide: Vec<u16> = OsStr::new(service_name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let display_name_wide: Vec<u16> = OsStr::new(display_name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let scm = OpenSCManagerW(
            std::ptr::null(),
            std::ptr::null(),
            SC_MANAGER_CREATE_SERVICE,
        );
        if scm.is_null() {
            return Err(anyhow!(
                "OpenSCManager failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        let service = CreateServiceW(
            scm,
            service_name_wide.as_ptr(),
            display_name_wide.as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            exe_path_wide.as_ptr(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        );

        if service.is_null() {
            let err = std::io::Error::last_os_error();
            CloseServiceHandle(scm);
            return Err(anyhow!("CreateService failed: {}", err));
        }

        CloseServiceHandle(service);
        CloseServiceHandle(scm);

        info!("Service installed successfully");
    }

    Ok(())
}

/// Uninstall the Windows service (`/uninstall`).
#[cfg(windows)]
fn uninstall_service() -> Result<()> {
    use std::ffi::OsStr;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::System::Services::*;

    // DELETE access right (0x00010000)
    const DELETE_ACCESS: u32 = 0x00010000;

    info!("Uninstalling FlowLens Engine service");

    let service_name = "FlowLensEngine";
    let service_name_wide: Vec<u16> = OsStr::new(service_name)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    unsafe {
        let scm = OpenSCManagerW(std::ptr::null(), std::ptr::null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return Err(anyhow!(
                "OpenSCManager failed: {}",
                std::io::Error::last_os_error()
            ));
        }

        let service = OpenServiceW(scm, service_name_wide.as_ptr(), DELETE_ACCESS);
        if service.is_null() {
            let err = std::io::Error::last_os_error();
            CloseServiceHandle(scm);
            return Err(anyhow!("OpenService failed: {}", err));
        }

        if DeleteService(service) == 0 {
            let err = std::io::Error::last_os_error();
            CloseServiceHandle(service);
            CloseServiceHandle(scm);
            return Err(anyhow!("DeleteService failed: {}", err));
        }

        CloseServiceHandle(service);
        CloseServiceHandle(scm);

        info!("Service uninstalled successfully");
    }

    Ok(())
}

/// CLI argument parser.
#[derive(Parser, Debug)]
#[command(name = "FlowLens Engine", version, about = "HTTP Debugger Engine")]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,

    /// MITM listener bind address
    #[arg(long, default_value = "127.0.0.1:18080")]
    mitm_addr: SocketAddr,

    /// WinDivert filter (requires windivert feature)
    #[cfg(feature = "windivert")]
    #[arg(long, default_value = DEFAULT_HTTPS_FILTER)]
    windivert_filter: String,

    /// Max sessions in memory
    #[arg(long, default_value = "10000")]
    max_sessions: usize,
}

#[derive(Subcommand, Debug)]
enum Command {
    /// Run in console mode
    Run,
    /// Install as Windows service
    Install,
    /// Uninstall Windows service
    Uninstall,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();

    // Build config from CLI
    let config = EngineConfig {
        mitm_bind_addr: cli.mitm_addr,
        max_sessions: cli.max_sessions,
        #[cfg(feature = "windivert")]
        windivert_filter: cli.windivert_filter,
        ..EngineConfig::default()
    };

    match cli.command {
        Some(Command::Run) => {
            return run_console(config).await;
        }
        Some(Command::Install) => {
            return install_service();
        }
        Some(Command::Uninstall) => {
            return uninstall_service();
        }
        None => {}
    }

    // Default: run in console mode
    run_console(config).await
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.stop_all();
    }
}
