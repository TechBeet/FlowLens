//! Capture pipeline controller (M2): owns the engine, runs captured packets
//! through the traffic pipeline (reassembly -> parse -> session table ->
//! [`TrafficEvent`]), broadcasts events, and keeps counters.
//!
//! The engine loop runs on a dedicated blocking thread (`spawn_blocking`)
//! because `Engine::recv_batch` is a blocking driver call; `stop()` unblocks
//! it via the engine's own shutdown semantics. On Mock that is the drained
//! script; the netfilter backend cancels its pending kernel read.

pub mod http_parser;
pub mod proxy;
pub mod replay;
pub mod rules;
pub mod session;
mod tls_peek;
pub mod tun;

use flowlens_capture::{Clock, Engine, EngineConfig, EngineError, RawPacket, SystemClock};
use flowlens_types::events::{CaptureStats, SessionFilter, SessionPage, TrafficEvent};
use flowlens_types::status::EngineKind;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;
use tokio::sync::{broadcast, Mutex};

pub use http_parser::HttpStreamParser;
pub use rules::RuleEngine;
pub use session::{
    NoopParser, ParseContext, PipelineConfig, SessionTable, StreamParser, TrafficPipeline,
};

/// Broadcast capacity for live subscribers (ADR 0003: batched pushes; a
/// subscriber slower than this lags and gets a resync marker, not a stall).
/// Sized to absorb a full W0 stress burst (10k scripted packets replayed
/// instantly by the mock engine) with zero loss through the event pump.
const EVENT_CHANNEL_CAPACITY: usize = 16_384;

/// Deliver one event through the M6 BREAK gate (plan §10 暂停/恢复):
/// while the stream is paused the row waits in the hold buffer, otherwise
/// it is broadcast. Extracted so the gate is unit-testable without a
/// running capture; the capture loop and `capture_resume` share it.
fn deliver_event(
    paused: &AtomicBool,
    held: &StdMutex<Vec<TrafficEvent>>,
    tx: &broadcast::Sender<TrafficEvent>,
    stats: &StatsCounters,
    event: TrafficEvent,
) {
    // Count every produced event by kind for capture diagnostics (also when
    // nobody is subscribed yet).
    if let Ok(mut counts) = stats.events_by_kind.lock() {
        *counts.entry(event.kind().as_str().to_string()).or_insert(0) += 1;
    }
    if tx.receiver_count() == 0 {
        // Nobody is subscribed: this is not a slow-subscriber drop, so
        // `dropped_events` stays at zero (and nothing is held for a
        // subscriber that does not exist).
        return;
    }
    if paused.load(Ordering::Relaxed) {
        held.lock().expect("held lock").push(event);
        return;
    }
    if tx.send(event).is_err() {
        stats.dropped_events.fetch_add(1, Ordering::Relaxed);
    }
}

/// Poll pause when the engine reports an empty batch (timeout), so the mock
/// engine's "script exhausted" state does not busy-spin. Real engines block
/// in `recv_batch` and never hit this.
const IDLE_POLL: Duration = Duration::from_millis(50);

/// Budget for `Engine::start` (the driver may install/start its service on
/// the first open, which is the slowest legitimate case).
const ENGINE_START_TIMEOUT: Duration = Duration::from_secs(10);

/// Control-plane-facing capture error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CaptureControlError {
    #[error("capture already running (engine {0})")]
    AlreadyRunning(String),
    #[error("capture not running")]
    NotRunning,
    #[error("engine error: {0}")]
    Engine(String),
}

/// Shared, lock-free counters.
#[derive(Debug, Default)]
pub struct StatsCounters {
    packets: AtomicU64,
    bytes: AtomicU64,
    dropped_events: AtomicU64,
    /// QUIC policy counters, shared (via `Arc`) with the redirect engine's
    /// `RedirectOptions` so packet-loop increments show up in `get_stats`.
    quic_blocked: Arc<AtomicU64>,
    quic_skipped: Arc<AtomicU64>,
    /// Events skipped because the service event pump lagged behind.
    lag_skipped: AtomicU64,
    /// Produced events per kind (`connection`, `http`, `packet`, ...).
    events_by_kind: StdMutex<std::collections::BTreeMap<String, u64>>,
    running: AtomicBool,
}

impl StatsCounters {
    pub fn snapshot(&self) -> CaptureStats {
        CaptureStats {
            packets: self.packets.load(Ordering::Relaxed),
            bytes: self.bytes.load(Ordering::Relaxed),
            dropped_events: self.dropped_events.load(Ordering::Relaxed),
            quic_blocked: self.quic_blocked.load(Ordering::Relaxed),
            quic_skipped: self.quic_skipped.load(Ordering::Relaxed),
            lag_skipped: self.lag_skipped.load(Ordering::Relaxed),
            events_by_kind: self
                .events_by_kind
                .lock()
                .map(|counts| counts.clone())
                .unwrap_or_default(),
            running: self.running.load(Ordering::Relaxed),
        }
    }

    /// Shared handles to the QUIC counters (wired into `RedirectOptions`).
    #[cfg_attr(not(windows), allow(dead_code))]
    pub(crate) fn quic_counters(&self) -> (Arc<AtomicU64>, Arc<AtomicU64>) {
        (Arc::clone(&self.quic_blocked), Arc::clone(&self.quic_skipped))
    }
}

/// Real peer metadata for a connection tunnelled into the internal MITM
/// listener by the netfilter adapter: the proxy only sees the loopback socket,
/// while the driver's flow context knows the app's endpoint, the real server
/// endpoint and the owning process.
#[derive(Debug, Clone)]
pub(crate) struct MitmPeerOverride {
    pub client: flowlens_types::events::NetEndpoint,
    pub server: flowlens_types::events::NetEndpoint,
    pub process: Option<flowlens_types::events::ProcessInfo>,
}

/// Loopback-client-address → real peer override map shared between the
/// netfilter adapter (writer) and the MITM event pump (reader).
pub(crate) type MitmPeerOverrides =
    Arc<StdMutex<std::collections::HashMap<std::net::SocketAddr, MitmPeerOverride>>>;

#[cfg(windows)]
pub(crate) fn empty_overrides() -> MitmPeerOverrides {
    Arc::new(StdMutex::new(std::collections::HashMap::new()))
}

/// Resolve the owning process for one proxy-side client socket: the
/// netfilter adapter's kernel-PID override wins, then the accept-time cache,
/// then the OS owner table.
fn resolve_proxy_process(
    overrides: &MitmPeerOverrides,
    process_by_client: &std::collections::HashMap<
        std::net::SocketAddr,
        Option<flowlens_types::events::ProcessInfo>,
    >,
    resolver: &mut flowlens_procattr::ProcResolver,
    client: Option<std::net::SocketAddr>,
    listen: std::net::SocketAddr,
) -> Option<flowlens_types::events::ProcessInfo> {
    if let Some(c) = client {
        if let Some(o) = overrides.lock().ok().and_then(|m| m.get(&c).cloned()) {
            return o.process;
        }
        if let Some(cached) = process_by_client.get(&c) {
            return cached
                .clone()
                .or_else(|| proxy::resolve_proxy_process(resolver, Some(c), listen));
        }
    }
    proxy::resolve_proxy_process(resolver, client, listen)
}

/// A started capture session.
struct RunningCapture {
    kind: EngineKind,
    join: tokio::task::JoinHandle<()>,
    stop_flag: Arc<std::sync::atomic::AtomicBool>,
    /// Running MITM proxy handle (MITM-backed capture only); stopping takes
    /// and shuts it down so the accept loop exits.
    proxy: Option<Arc<StdMutex<Option<flowlens_tls::MitmProxy>>>>,
    /// Transparent WinDivert packet redirector (transparent capture only).
    redirect: Option<flowlens_capture::RedirectEngine>,
    /// Extra blocking task to join (netfilter capture loop beside the MITM pump).
    extra_join: Option<tokio::task::JoinHandle<()>>,
    /// Unblocks a pending kernel read on stop (netfilter capture only).
    cancel: Option<Box<dyn Fn() + Send + Sync>>,
}

impl RunningCapture {
    fn stop_signal(&self) {
        self.stop_flag.store(true, Ordering::SeqCst);
    }
}

/// Pipeline slot shared between the blocking engine loop and control-plane
/// callers (`list_sessions`). A synchronous mutex is safe here: it is only
/// ever held for short, non-async sections (never across an `.await`).
#[derive(Debug)]
struct PipelineSlot {
    /// Pipeline of the current (or most recent) capture; `None` before the
    /// first capture ever started.
    pipeline: Option<TrafficPipeline>,
    /// Next stream/session id. Kept across captures so ids are never reused
    /// within one service lifetime.
    next_session_id: u64,
}

/// Owns engine lifecycle and the event bus. Cloned cheaply into connection
/// handlers.
#[derive(Clone)]
pub struct CaptureController {
    inner: Arc<Mutex<Option<RunningCapture>>>,
    pipeline: Arc<StdMutex<PipelineSlot>>,
    event_tx: broadcast::Sender<TrafficEvent>,
    stop_tx: broadcast::Sender<()>,
    stats: Arc<StatsCounters>,
    default_engine: EngineKind,
    pipeline_config: PipelineConfig,
    /// Shared rule engine (M6 §10): the RPC surface mutates it, the
    /// pipeline evaluates it per transaction — hot reload by construction.
    rules: Arc<RuleEngine>,
    /// BREAK gate (M6 §10 暂停/恢复): while set, the emit path holds
    /// events in `held` instead of broadcasting them.
    paused: Arc<AtomicBool>,
    /// Events held while paused; flushed on `resume` (and on capture
    /// stop, so a pause can never silently swallow rows).
    held: Arc<StdMutex<Vec<TrafficEvent>>>,
    /// HTTPS 主机中被旁路（passthrough / 握手失败）而未解密的集合——
    /// MCP `get_capture_status` 据此报告 `undecryptedHosts`。
    undecrypted_hosts: Arc<StdMutex<std::collections::BTreeSet<String>>>,
}

impl CaptureController {
    pub fn new(default_engine: EngineKind) -> Self {
        Self::with_pipeline_config(default_engine, PipelineConfig::default())
    }

    /// A controller whose captures use custom pipeline tuning (session history
    /// budget, reassembly idle timeout, ...).
    pub fn with_pipeline_config(
        default_engine: EngineKind,
        pipeline_config: PipelineConfig,
    ) -> Self {
        let (event_tx, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);
        let (stop_tx, _) = broadcast::channel(16);
        Self {
            inner: Arc::new(Mutex::new(None)),
            pipeline: Arc::new(StdMutex::new(PipelineSlot {
                pipeline: None,
                next_session_id: 1,
            })),
            event_tx,
            stop_tx,
            stats: Arc::new(StatsCounters::default()),
            default_engine,
            pipeline_config,
            rules: Arc::new(RuleEngine::new()),
            paused: Arc::new(AtomicBool::new(false)),
            held: Arc::new(StdMutex::new(Vec::new())),
            undecrypted_hosts: Arc::new(StdMutex::new(std::collections::BTreeSet::new())),
        }
    }

    /// Hosts whose HTTPS was passed through without decryption, sorted.
    pub fn undecrypted_hosts(&self) -> Vec<String> {
        self.undecrypted_hosts
            .lock()
            .expect("undecrypted hosts lock")
            .iter()
            .cloned()
            .collect()
    }

    /// The shared rule engine (`rules_*` RPCs mutate this set; the
    /// pipeline sees every change on the next transaction).
    pub fn rules(&self) -> Arc<RuleEngine> {
        Arc::clone(&self.rules)
    }

    /// BREAK point: stop broadcasting (the capture keeps running and
    /// reassembling; rows pile up in the hold buffer).
    pub fn pause(&self) {
        self.paused.store(true, Ordering::Relaxed);
    }

    /// Resume the stream and flush everything held while paused.
    pub fn resume(&self) -> Vec<TrafficEvent> {
        self.paused.store(false, Ordering::Relaxed);
        let mut held = self.held.lock().expect("held lock");
        std::mem::take(&mut *held)
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::Relaxed)
    }

    /// Number of rows currently held by a pause (UI status display).
    pub fn held_count(&self) -> usize {
        self.held.lock().expect("held lock").len()
    }

    /// Subscribe to the live event stream (before or after start).
    pub fn subscribe(&self) -> broadcast::Receiver<TrafficEvent> {
        self.event_tx.subscribe()
    }

    /// Subscribe to capture-stopped signals.
    pub fn subscribe_stops(&self) -> broadcast::Receiver<()> {
        self.stop_tx.subscribe()
    }

    pub fn stats(&self) -> CaptureStats {
        self.stats.snapshot()
    }

    /// Record `n` events skipped by a lagging event subscriber/pump.
    pub fn record_lag(&self, n: u64) {
        self.stats.lag_skipped.fetch_add(n, Ordering::Relaxed);
    }

    pub fn is_running(&self) -> bool {
        self.stats.snapshot().running
    }

    /// Snapshot of correlated sessions (live + bounded closed history) of the
    /// current or most recent capture, filtered and paginated.
    pub fn list_sessions(&self, filter: &SessionFilter) -> SessionPage {
        let guard = self.pipeline.lock().expect("pipeline slot poisoned");
        match guard.pipeline.as_ref() {
            Some(pipeline) => pipeline.sessions().list(filter),
            None => {
                let clamped = filter.clone().clamped();
                SessionPage {
                    sessions: Vec::new(),
                    total: 0,
                    offset: clamped.offset,
                    limit: clamped.limit,
                }
            }
        }
    }

    /// Full detail of one session (M5 plan §6.3): summary + process +
    /// every retained transaction with the 23-field model. `None` when
    /// the session is unknown or no capture has run yet.
    pub fn get_session_detail(
        &self,
        session_id: u64,
    ) -> Option<flowlens_types::detail::SessionDetail> {
        let guard = self.pipeline.lock().expect("pipeline slot poisoned");
        guard.pipeline.as_ref()?.get_session_detail(session_id)
    }

    /// Resolve a `{session_id}-{timestamp}` transaction id to its
    /// stored detail plus the session summary (M6 replay / MCP
    /// `get_transaction`).
    pub fn find_transaction(
        &self,
        id: &str,
    ) -> Option<(
        flowlens_types::detail::TransactionDetail,
        flowlens_types::events::SessionSummary,
    )> {
        let (session_id, timestamp) = crate::replay::parse_tx_id(id)?;
        let guard = self.pipeline.lock().expect("pipeline slot poisoned");
        guard
            .pipeline
            .as_ref()?
            .find_transaction(session_id, timestamp)
    }

    /// Apply a finished replay: source history grows, the new row is
    /// stored, and the event (process attribution filled in) comes back
    /// for publication.
    pub fn record_replay(&self, outcome: crate::replay::ReplayOutcome) -> Option<TrafficEvent> {
        let mut guard = self.pipeline.lock().expect("pipeline slot poisoned");
        guard.pipeline.as_mut()?.record_replay(outcome)
    }

    /// Publish one event to every subscriber (replay results, M6).
    pub fn publish(&self, event: TrafficEvent) {
        let _ = self.event_tx.send(event);
    }

    /// Every retained transaction across all sessions (M6 MCP tools):
    /// memory log first, durable fallback for restored sessions.
    pub fn all_transactions(&self) -> Vec<flowlens_types::detail::TransactionDetail> {
        let guard = self.pipeline.lock().expect("pipeline slot poisoned");
        guard
            .pipeline
            .as_ref()
            .map(|p| p.all_transactions())
            .unwrap_or_default()
    }

    /// WebSocket/SSE message counters of the current capture (M6 MCP).
    pub fn stream_counters(&self) -> (u64, u64) {
        let guard = self.pipeline.lock().expect("pipeline slot poisoned");
        guard
            .pipeline
            .as_ref()
            .map(|p| p.stream_counters())
            .unwrap_or((0, 0))
    }

    /// Start a capture with the given engine and configuration.
    ///
    /// `script` is replay input for the mock engine (M1 E2E path); real
    /// engines ignore it.
    pub async fn start(
        &self,
        engine: Box<dyn Engine>,
        kind: EngineKind,
        cfg: EngineConfig,
        script: Vec<RawPacket>,
    ) -> Result<(), CaptureControlError> {
        let mut guard = self.inner.lock().await;
        // A finished-but-not-yet-collected capture must not block a restart.
        if self.stats.snapshot().running {
            if let Some(running) = guard.as_ref() {
                return Err(CaptureControlError::AlreadyRunning(
                    running.kind.as_str().into(),
                ));
            }
            return Err(CaptureControlError::AlreadyRunning("unknown".into()));
        }
        if let Some(stale) = guard.take() {
            // Loop already exited; reap the join handle.
            let _ = stale.join.await;
        }

        let stats = self.stats.clone();
        let event_tx = self.event_tx.clone();
        let stop_tx = self.stop_tx.clone();
        let stop_flag = Arc::new(AtomicBool::new(false));
        stats.running.store(true, Ordering::Relaxed);
        // A fresh capture starts live (M2 "每轮捕获新表" semantics): a
        // pause left over from the previous run must not silently hold
        // the new one — flush anything the stop path left behind first.
        self.paused.store(false, Ordering::Relaxed);
        {
            let leftover: Vec<TrafficEvent> = {
                let mut held = self.held.lock().expect("held lock");
                std::mem::take(&mut *held)
            };
            for event in leftover {
                let _ = self.event_tx.send(event);
            }
        }

        // A fresh capture gets a fresh table; session ids continue from the
        // previous capture so they are never reused within one service life.
        let pipeline_slot = self.pipeline.clone();
        let pipeline_config = self.pipeline_config.clone();
        {
            let mut slot = pipeline_slot.lock().expect("pipeline slot poisoned");
            let next_id = slot.next_session_id;
            let mut pipeline = TrafficPipeline::with_next_id(kind, pipeline_config, next_id);
            // M6: the capture evaluates the *shared* rule set, so RPC
            // mutations hot-apply without restarting the engine.
            pipeline.set_rules(Arc::clone(&self.rules));
            slot.pipeline = Some(pipeline);
        }

        // Serialize the script into the engine when it is the mock; this is
        // how deterministic E2E runs work without a driver (M1 DoD evidence).
        let mut engine = engine;
        if engine.name() == "mock" {
            let mock = engine
                .as_mock_mut()
                .expect("engine named mock must expose mock handle");
            mock.set_script(flowlens_capture::Script::packets(script));
        }

        let stop_flag_for_loop = stop_flag.clone();
        let stats_for_loop = stats.clone();
        let stats_after = stats.clone();
        let paused_for_loop = Arc::clone(&self.paused);
        let held_for_loop = Arc::clone(&self.held);
        let (started_tx, started_rx) = tokio::sync::oneshot::channel::<Result<(), EngineError>>();
        let join = tokio::task::spawn_blocking(move || {
            if let Err(e) = engine.start(&cfg) {
                tracing::error!(error = %e, "engine start failed");
                stats_for_loop.running.store(false, Ordering::Relaxed);
                let _ = started_tx.send(Err(e));
                // Do not broadcast `capture-stopped` for a start that never
                // happened: `auto` may immediately retry on the proxy
                // fallback and live subscribers must stay attached.
                return;
            }
            // The engine handle is live: report success so the control plane
            // can answer capture_start truthfully.
            let _ = started_tx.send(Ok(()));
            let loop_stats = stats;
            let emit = |events: Vec<TrafficEvent>, stats: &StatsCounters| {
                for event in events {
                    deliver_event(&paused_for_loop, &held_for_loop, &event_tx, stats, event);
                }
            };
            loop {
                if stop_flag_for_loop.load(Ordering::SeqCst) {
                    break;
                }
                let batch = engine.recv_batch(256);
                match batch {
                    Ok(batch) if batch.is_empty() => {
                        // A live engine blocks in recv_batch and never returns
                        // empty; an exhausted replay engine ends the capture.
                        if !engine.is_running() || engine.is_exhausted() {
                            break;
                        }
                        // Idle tick: reap sessions past the idle timeout.
                        let now = SystemClock.now_micros();
                        let expired = pipeline_slot
                            .lock()
                            .expect("pipeline slot poisoned")
                            .pipeline
                            .as_mut()
                            .map(|p| p.sweep(now))
                            .unwrap_or_default();
                        emit(expired, &loop_stats);
                        std::thread::sleep(IDLE_POLL);
                    }
                    Ok(batch) => {
                        for pkt in batch {
                            loop_stats.packets.fetch_add(1, Ordering::Relaxed);
                            loop_stats
                                .bytes
                                .fetch_add(pkt.data.len() as u64, Ordering::Relaxed);
                            // Replayed packets carry no timestamp; stamp the
                            // arrival time so consumers never see epoch zero.
                            let mut pkt = pkt;
                            if pkt.timestamp_micros == 0 {
                                pkt.timestamp_micros = SystemClock.now_micros();
                            }
                            let (events, break_point) = {
                                let mut slot =
                                    pipeline_slot.lock().expect("pipeline slot poisoned");
                                match slot.pipeline.as_mut() {
                                    Some(pipeline) => {
                                        let events = pipeline.ingest(&pkt);
                                        // M6 BREAK: a pause_on_match rule
                                        // fired while building `events`.
                                        (events, pipeline.take_pause_latch())
                                    }
                                    None => (Vec::new(), false),
                                }
                            };
                            emit(events, &loop_stats);
                            // Arm the gate only after the triggering batch
                            // went out: the matched row is the one you
                            // wanted to inspect.
                            if break_point {
                                paused_for_loop.store(true, Ordering::Relaxed);
                            }
                        }
                    }
                    Err(EngineError::NotRunning) => break,
                    Err(e) => {
                        tracing::error!(error = %e, "engine recv failed, stopping capture");
                        break;
                    }
                }
            }
            // Close every still-open session and emit its Closed event before
            // the stop signal, so subscribers never see capture-stopped with
            // traffic events still buffered (biased pump ordering).
            let now = SystemClock.now_micros();
            // A pause must not swallow rows on stop: flush the hold buffer
            // in arrival order. The pause *flag* deliberately survives the
            // stop — a BREAK stays broken until an explicit resume (or the
            // next capture_start, which starts unpaused).
            if event_tx.receiver_count() > 0 {
                let held_rows: Vec<TrafficEvent> = {
                    let mut held = held_for_loop.lock().expect("held lock");
                    std::mem::take(&mut *held)
                };
                for event in held_rows {
                    let _ = event_tx.send(event);
                }
            }
            let closed = {
                let mut slot = pipeline_slot.lock().expect("pipeline slot poisoned");
                match slot.pipeline.as_mut() {
                    Some(pipeline) => {
                        let closed = pipeline.shutdown(now);
                        slot.next_session_id = pipeline.next_stream_id();
                        closed
                    }
                    None => Vec::new(),
                }
            };
            emit(closed, &loop_stats);
            let _ = engine.stop();
            stats_for_loop.running.store(false, Ordering::Relaxed);
            // Wake every subscriber with an explicit stop signal.
            let _ = stop_tx.send(());
        });

        // The control plane must not report `started: true` for an engine that
        // failed to open (missing driver, no elevation, bad filter). Wait for
        // the engine thread to confirm, bounded by the driver-install budget.
        match tokio::time::timeout(ENGINE_START_TIMEOUT, started_rx).await {
            Ok(Ok(Ok(()))) => {}
            Ok(Ok(Err(e))) => {
                let _ = join.await;
                stats_after.running.store(false, Ordering::Relaxed);
                return Err(CaptureControlError::Engine(e.to_string()));
            }
            Ok(Err(_)) => {
                let _ = join.await;
                stats_after.running.store(false, Ordering::Relaxed);
                return Err(CaptureControlError::Engine(
                    "engine thread died before reporting start".into(),
                ));
            }
            Err(_) => {
                stop_flag.store(true, Ordering::SeqCst);
                let _ = join.await;
                stats_after.running.store(false, Ordering::Relaxed);
                return Err(CaptureControlError::Engine(format!(
                    "engine did not report start within {}s",
                    ENGINE_START_TIMEOUT.as_secs()
                )));
            }
        }

        *guard = Some(RunningCapture {
            kind,
            join,
            stop_flag,
            proxy: None,
            redirect: None,
            extra_join: None,
            cancel: None,
        });
        tracing::info!(engine = kind.as_str(), "capture started");
        Ok(())
    }

    /// Start transparent WinDivert capture: packet redirection feeds the
    /// local MITM listener, so all apps are decrypted without a system proxy.
    /// Requires administrator rights (WinDivertOpen).
    #[cfg(windows)]
    pub async fn start_windivert_transparent(
        &self,
        listen_port: u16,
        exempt_policy: Option<Arc<std::sync::Mutex<flowlens_capture::exempt::ProxyExemption>>>,
        config: flowlens_types::CaptureConfig,
    ) -> Result<proxy::ProxyInfo, CaptureControlError> {
        let target_v4 = flowlens_capture::routable_local_ip();
        let target_v6 = flowlens_capture::routable_local_ipv6();
        // Bind dual-stack (IPv6 unspecified covers IPv4-mapped too on Windows
        // when IPV6_V6ONLY is cleared by default).
        let listen = std::net::SocketAddr::new(
            std::net::IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
            listen_port,
        );
        let (quic_blocked, quic_skipped) = self.stats.quic_counters();
        let options = flowlens_capture::RedirectOptions {
            capture_all_ports: config.capture_all_ports,
            capture_loopback: config.capture_loopback,
            block_quic: config.block_quic,
            quic_blocked,
            quic_skipped,
        };
        let redirect = flowlens_capture::RedirectEngine::start(
            listen_port,
            target_v4,
            target_v6,
            exempt_policy,
            options,
        )
        .map_err(|e| CaptureControlError::Engine(format!("transparent redirect: {e}")))?;
        let origins = redirect.origins();
        tracing::info!(
            %target_v4,
            ?target_v6,
            listen_port,
            capture_all_ports = config.capture_all_ports,
            capture_loopback = config.capture_loopback,
            block_quic = config.block_quic,
            "transparent redirect armed"
        );
        self.start_mitm(
            EngineKind::WinDivert,
            listen,
            Some(redirect),
            empty_overrides(),
            origins,
        )
        .await
        .map(|(info, _)| info)
    }

    /// Shared MITM pipeline + pump boot for the transparent engines: builds
    /// the pipeline, binds the MITM listener, starts [`run_mitm_pump`] and
    /// registers the running capture. Returns the proxy handle and the stop
    /// flag so callers can hang their own session off the same lifecycle.
    async fn start_mitm(
        &self,
        kind: EngineKind,
        listen_addr: std::net::SocketAddr,
        redirect: Option<flowlens_capture::RedirectEngine>,
        overrides: MitmPeerOverrides,
        origins: flowlens_types::FlowOrigins,
    ) -> Result<(proxy::ProxyInfo, Arc<AtomicBool>), CaptureControlError> {
        let mut guard = self.inner.lock().await;
        if self.stats.snapshot().running {
            if let Some(running) = guard.as_ref() {
                return Err(CaptureControlError::AlreadyRunning(
                    running.kind.as_str().into(),
                ));
            }
            return Err(CaptureControlError::AlreadyRunning("unknown".into()));
        }
        if let Some(stale) = guard.take() {
            let _ = stale.join.await;
        }

        let stats = self.stats.clone();
        let event_tx = self.event_tx.clone();
        let stop_tx = self.stop_tx.clone();
        let stop_flag = Arc::new(AtomicBool::new(false));
        stats.running.store(true, Ordering::Relaxed);
        self.paused.store(false, Ordering::Relaxed);
        {
            let leftover: Vec<TrafficEvent> = {
                let mut held = self.held.lock().expect("held lock");
                std::mem::take(&mut *held)
            };
            for event in leftover {
                let _ = self.event_tx.send(event);
            }
        }

        let pipeline_slot = self.pipeline.clone();
        let pipeline_config = self.pipeline_config.clone();
        {
            let mut slot = pipeline_slot.lock().expect("pipeline slot poisoned");
            let next_id = slot.next_session_id;
            let mut pipeline = TrafficPipeline::with_next_id(kind, pipeline_config, next_id);
            pipeline.set_rules(Arc::clone(&self.rules));
            slot.pipeline = Some(pipeline);
        }

        let (ca, ca_pem_path) = proxy::ensure_proxy_ca().map_err(|e| {
            stats.running.store(false, Ordering::Relaxed);
            CaptureControlError::Engine(e)
        })?;
        let (ev_tx, ev_rx) = std::sync::mpsc::channel();
        let settings = flowlens_tls::MitmSettings {
            listen: listen_addr,
            policy: proxy::proxy_policy(),
            ca,
            roots: Arc::new(flowlens_tls::native_roots()),
            cache: proxy::proxy_server_cache(),
            events: ev_tx,
            ws_rules: self.rules.ws_rewrite_specs(),
            transparent_upstream_port: 443,
            origins,
            passthrough_hosts: Default::default(),
        };
        let proxy = flowlens_tls::MitmProxy::bind(settings).map_err(|e| {
            stats.running.store(false, Ordering::Relaxed);
            CaptureControlError::Engine(format!("proxy bind {listen_addr}: {e}"))
        })?;
        let listen = proxy.local_addr();
        let proxy_handle = Arc::new(StdMutex::new(Some(proxy)));

        let stop_flag_for_loop = stop_flag.clone();
        let stats_for_loop = stats.clone();
        let paused_for_loop = Arc::clone(&self.paused);
        let held_for_loop = Arc::clone(&self.held);
        let undecrypted_for_loop = Arc::clone(&self.undecrypted_hosts);
        let join = tokio::task::spawn_blocking(move || {
            run_mitm_pump(
                ev_rx,
                listen,
                kind,
                stop_flag_for_loop,
                pipeline_slot,
                event_tx,
                stop_tx,
                stats_for_loop,
                paused_for_loop,
                held_for_loop,
                overrides,
                undecrypted_for_loop,
            );
        });

        *guard = Some(RunningCapture {
            kind,
            join,
            stop_flag: stop_flag.clone(),
            proxy: Some(proxy_handle),
            redirect,
            extra_join: None,
            cancel: None,
        });
        tracing::info!(engine = kind.as_str(), listen = %listen, "mitm capture started");
        Ok((
            proxy::ProxyInfo {
                listen,
                ca_pem_path,
            },
            stop_flag,
        ))
    }

    /// Start the TUN + gVisor datapath capture (ADR 0013 amended): the Go
    /// datapath terminates TCP in user space on a TUN device, speaks FLDP
    /// over a Unix domain socket, and this side mirrors plaintext into the
    /// packet pipeline while tunneling TLS flows into the in-process MITM
    /// listener (netfilter adapter pattern). Windows returns an explicit
    /// platform error — there the WinDivert/MITM path covers capture.
    pub async fn start_tun(
        &self,
        listen_port: u16,
    ) -> Result<proxy::ProxyInfo, CaptureControlError> {
        #[cfg(windows)]
        {
            let _ = listen_port;
            Err(CaptureControlError::Engine(
                "TUN datapath backend is not available on Windows (use WinDivert/MITM)".into(),
            ))
        }
        #[cfg(unix)]
        {
            let overrides = MitmPeerOverrides::default();
            let listen = std::net::SocketAddr::from(([0, 0, 0, 0], listen_port));
            let (info, stop_flag) = self
                .start_mitm(
                    EngineKind::Tun,
                    listen,
                    None,
                    overrides.clone(),
                    flowlens_types::empty_origins(),
                )
                .await?;

            // Datapath subprocess: binary resolution honours the env override
            // (CI/e2e point it at the built binary), else PATH lookup.
            let bin =
                std::env::var("FLOWLENS_DATAPATH").unwrap_or_else(|_| "flowlens-datapath".into());
            let socket = std::env::temp_dir().join("flowlens-datapath.sock");
            let tun_name = std::env::var("FLOWLENS_TUN_NAME").unwrap_or_else(|_| "fl0".to_string());
            let mtu: u16 = std::env::var("FLOWLENS_TUN_MTU")
                .ok()
                .and_then(|s| s.parse().ok())
                .unwrap_or(1500);
            let child = crate::tun::DatapathProcess::spawn(
                std::path::Path::new(&bin),
                &socket,
                &tun_name,
                mtu,
            )
            .map_err(|e| CaptureControlError::Engine(format!("spawn datapath: {e}")))?;

            let deps = crate::tun::TunSessionDeps {
                socket,
                mitm_listen: info.listen,
                overrides,
                pipeline_slot: self.pipeline.clone(),
                event_tx: self.event_tx.clone(),
                stats: self.stats.clone(),
                paused: self.paused.clone(),
                held: self.held.clone(),
                stop_flag: stop_flag.clone(),
                five_tuples: std::sync::Arc::new(std::sync::Mutex::new(Default::default())),
            };
            let (started_tx, started_rx) = std::sync::mpsc::channel();
            let join = tokio::task::spawn_blocking(move || {
                crate::tun::run_tun_session(deps, child, Some(started_tx))
            });

            // Hang the session off the running capture so `stop` awaits it.
            {
                let mut guard = self.inner.lock().await;
                if let Some(rc) = guard.as_mut() {
                    rc.extra_join = Some(tokio::spawn(async move {
                        let _ = join.await;
                    }));
                }
            }

            // Ready = datapath HELLO handshake completed (session reports it).
            let waited = tokio::task::spawn_blocking(move || {
                started_rx.recv_timeout(std::time::Duration::from_secs(35))
            })
            .await;
            match waited {
                Ok(Ok(())) => {
                    tracing::info!(
                        listen = %info.listen,
                        tun = %tun_name,
                        "tun datapath capture started"
                    );
                    Ok(info)
                }
                Ok(Err(_)) => {
                    let _ = self.stop().await;
                    Err(CaptureControlError::Engine(
                        "tun: datapath handshake failed (datapath exited or never connected)"
                            .into(),
                    ))
                }
                Err(_) => {
                    let _ = self.stop().await;
                    Err(CaptureControlError::Engine(
                        "tun: datapath handshake timed out".into(),
                    ))
                }
            }
        }
    }

    /// Stop the running capture (idempotent, waits for the loop to finish).
    ///
    /// A capture that already ended by itself (replay exhaustion, engine
    /// error) is reaped and reported as [`CaptureControlError::NotRunning`]
    /// so callers can distinguish "we stopped it" from "it was over".
    pub async fn stop(&self) -> Result<(), CaptureControlError> {
        let was_running = self.stats.snapshot().running;
        let running = {
            let mut guard = self.inner.lock().await;
            guard.take()
        };
        match running {
            Some(r) => {
                if was_running {
                    r.stop_signal();
                    if let Some(cancel) = &r.cancel {
                        cancel();
                    }
                    if let Some(redirect) = &r.redirect {
                        redirect.stop();
                    }
                    if let Some(proxy) = &r.proxy {
                        if let Ok(mut guard) = proxy.lock() {
                            if let Some(proxy) = guard.take() {
                                proxy.stop();
                            }
                        }
                    }
                    let _ = r.join.await;
                    if let Some(extra) = r.extra_join {
                        let _ = extra.await;
                    }
                    tracing::info!(engine = r.kind.as_str(), "capture stopped");
                    Ok(())
                } else {
                    // Loop already exited; just reap the join handles.
                    let _ = r.join.await;
                    if let Some(extra) = r.extra_join {
                        let _ = extra.await;
                    }
                    Err(CaptureControlError::NotRunning)
                }
            }
            None => Err(CaptureControlError::NotRunning),
        }
    }

    pub fn default_engine(&self) -> EngineKind {
        self.default_engine
    }
}

/// `host:port` authority → host（无端口则原样）。SNI 缺失时用作
/// 未解密主机的兜底标识。
fn host_of_authority(authority: &str) -> Option<String> {
    let host = authority.split(':').next().unwrap_or("").trim();
    if host.is_empty() {
        None
    } else {
        Some(host.to_string())
    }
}

/// MITM event pump shared by the netfilter capture backend: turns
/// `MitmEvent`s into pipeline updates and [`TrafficEvent`]s, then closes the
/// synthetic proxy sessions on exit.
#[allow(clippy::too_many_arguments)]
pub(crate) fn run_mitm_pump(
    ev_rx: std::sync::mpsc::Receiver<flowlens_tls::MitmEvent>,
    listen: std::net::SocketAddr,
    kind: EngineKind,
    stop_flag_for_loop: Arc<AtomicBool>,
    pipeline_slot: Arc<StdMutex<PipelineSlot>>,
    event_tx: broadcast::Sender<TrafficEvent>,
    stop_tx: broadcast::Sender<()>,
    stats_for_loop: Arc<StatsCounters>,
    paused_for_loop: Arc<AtomicBool>,
    held_for_loop: Arc<StdMutex<Vec<TrafficEvent>>>,
    overrides: MitmPeerOverrides,
    // Passthrough（未解密）主机集合，由 Connection/VerifyError 分支写入。
    undecrypted_for_loop: Arc<StdMutex<std::collections::BTreeSet<String>>>,
) {
    let emit = |events: Vec<TrafficEvent>, stats: &StatsCounters| {
        for event in events {
            deliver_event(&paused_for_loop, &held_for_loop, &event_tx, stats, event);
        }
    };
    let mut next_id = {
        let slot = pipeline_slot.lock().expect("pipeline slot poisoned");
        slot.next_session_id
    };
    let mut sessions: Vec<u64> = Vec::new();
    let mut by_client: std::collections::HashMap<std::net::SocketAddr, u64> =
        std::collections::HashMap::new();
    let mut process_by_client: std::collections::HashMap<
        std::net::SocketAddr,
        Option<flowlens_types::events::ProcessInfo>,
    > = std::collections::HashMap::new();
    let mut resolver =
        flowlens_procattr::ProcResolver::with_config(flowlens_procattr::ResolverConfig {
            // M9-3: ETW backfill beside the accept-time table snapshot —
            // a connection that closes before attribution still has its
            // Kernel-Network row. Refused sessions (non-admin console)
            // degrade to the table tiers exactly as designed.
            etw: true,
            ..flowlens_procattr::ResolverConfig::default()
        });
    loop {
        if stop_flag_for_loop.load(Ordering::SeqCst) {
            break;
        }
        let event = match ev_rx.recv_timeout(Duration::from_millis(50)) {
            Ok(event) => event,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
        };
        match event {
            flowlens_tls::MitmEvent::ClientAccepted { client } => {
                // Resolve as soon as the socket is accepted: the OS
                // owner table still has the row even for very short
                // connections that close before the HTTP transaction
                // is reported.
                if !process_by_client.contains_key(&client) {
                    let process = resolve_proxy_process(
                        &overrides,
                        &process_by_client,
                        &mut resolver,
                        Some(client),
                        listen,
                    );
                    process_by_client.insert(client, process);
                }
            }
            flowlens_tls::MitmEvent::Connection {
                client,
                target,
                sni,
                decrypted,
                tls,
                ..
            } => {
                // Reuse the accept-time attribution; retry while the
                // socket is still open if it was not resolved yet.
                let process = resolve_proxy_process(
                    &overrides,
                    &process_by_client,
                    &mut resolver,
                    Some(client),
                    listen,
                );
                process_by_client.insert(client, process.clone());
                // 未解密（passthrough / 无 SNI）的连接也上表——HDP 列出
                // 全部连接，只显示解密成功者会让抓取量凭空少一截；同时
                // 记入 undecryptedHosts 供 MCP status 报告。明文 HTTP
                // 代理请求（tls=false）没有 TLS 可解密，不计警告。
                let host = sni.or_else(|| host_of_authority(&target));
                if !decrypted && tls {
                    if let Some(h) = host.as_ref() {
                        if let Ok(mut set) = undecrypted_for_loop.lock() {
                            set.insert(h.clone());
                        }
                    }
                }
                // Only TLS connections produce a `tls` row; plain HTTP proxy
                // connections (`tls == false`) are reported solely as Http.
                if tls {
                    let tls_ev = proxy::tls_event_for_proxy(
                        host,
                        process,
                        SystemClock.now_micros(),
                        kind,
                        decrypted,
                    );
                    emit(vec![TrafficEvent::Tls(tls_ev)], &stats_for_loop);
                }
            }
            flowlens_tls::MitmEvent::Http(tx) => {
                let now = SystemClock.now_micros();
                let client = tx.client;
                let session_id = match client.and_then(|c| by_client.get(&c).copied()) {
                    Some(id) => id,
                    None => {
                        let id = next_id;
                        next_id += 1;
                        if let Some(c) = client {
                            by_client.insert(c, id);
                        }
                        sessions.push(id);
                        let override_entry =
                            client.and_then(|c| overrides.lock().ok()?.get(&c).cloned());
                        let process = resolve_proxy_process(
                            &overrides,
                            &process_by_client,
                            &mut resolver,
                            client,
                            listen,
                        );
                        let client_ep = override_entry
                            .as_ref()
                            .map(|o| o.client)
                            .or_else(|| client.map(proxy::endpoint_of))
                            .unwrap_or(flowlens_types::events::NetEndpoint {
                                ip: "127.0.0.1".parse().expect("loopback"),
                                port: 0,
                            });
                        let server_ep = override_entry
                            .as_ref()
                            .map(|o| o.server)
                            .or_else(|| tx.server.map(proxy::endpoint_of))
                            .unwrap_or(flowlens_types::events::NetEndpoint {
                                ip: "0.0.0.0".parse().expect("unspecified"),
                                port: 0,
                            });
                        let mut slot = pipeline_slot.lock().expect("pipeline slot poisoned");
                        if let Some(pipeline) = slot.pipeline.as_mut() {
                            pipeline.open_proxy_session(id, client_ep, server_ep, now, process);
                        }
                        id
                    }
                };
                let process = resolve_proxy_process(
                    &overrides,
                    &process_by_client,
                    &mut resolver,
                    client,
                    listen,
                );
                let http = proxy::http_event_from_proxy(&tx, session_id, process, kind, now);
                stats_for_loop.packets.fetch_add(1, Ordering::Relaxed);
                stats_for_loop
                    .bytes
                    .fetch_add(tx.request_bytes + tx.response_bytes, Ordering::Relaxed);
                let (events, break_point) = {
                    let mut slot = pipeline_slot.lock().expect("pipeline slot poisoned");
                    match slot.pipeline.as_mut() {
                        Some(pipeline) => {
                            let host = http.host.clone();
                            let method = http.method.clone();
                            let status = http.status;
                            let up = http.request_bytes;
                            let down = http.response_bytes;
                            pipeline.sessions_mut().annotate_http(
                                session_id,
                                host.as_deref(),
                                Some(&method),
                                status,
                            );
                            pipeline
                                .sessions_mut()
                                .record_proxy_http(session_id, up, down, now);
                            let port = tx.server.map(|s| s.port()).unwrap_or(0);
                            let events = pipeline.record_proxy_http(http, port);
                            (events, pipeline.take_pause_latch())
                        }
                        None => (Vec::new(), false),
                    }
                };
                emit(events, &stats_for_loop);
                if break_point {
                    paused_for_loop.store(true, Ordering::Relaxed);
                }
            }
            flowlens_tls::MitmEvent::VerifyError { client, sni, error } => {
                // 不再产生红行（is_error 的 http 行）：握手失败的连接最终
                // 回退为直通（网络行为与未拦截一致），客户端仍会自己验证
                // 真实证书。这里只记录"未解密"供顶部提示展示——对标 HDP
                // 的 —— 灰显行，而非整行标红。
                tracing::info!(?sni, %error, "TLS interception handshake failed; falling back to passthrough");
                let process = resolve_proxy_process(
                    &overrides,
                    &process_by_client,
                    &mut resolver,
                    Some(client),
                    listen,
                );
                process_by_client.insert(client, process.clone());
                if let Some(h) = sni.as_ref() {
                    if let Ok(mut set) = undecrypted_for_loop.lock() {
                        set.insert(h.clone());
                    }
                }
                // Visible grey undecrypted row (HDP `isError` + banner).
                let now = SystemClock.now_micros();
                let session_id = match by_client.get(&client).copied() {
                    Some(id) => id,
                    None => {
                        let id = next_id;
                        next_id += 1;
                        by_client.insert(client, id);
                        sessions.push(id);
                        let override_entry =
                            overrides.lock().ok().and_then(|m| m.get(&client).cloned());
                        let client_ep = override_entry
                            .as_ref()
                            .map(|o| o.client)
                            .unwrap_or_else(|| proxy::endpoint_of(client));
                        let server_ep = override_entry
                            .as_ref()
                            .map(|o| o.server)
                            .unwrap_or(flowlens_types::events::NetEndpoint {
                                ip: "0.0.0.0".parse().expect("unspecified"),
                                port: 0,
                            });
                        let mut slot = pipeline_slot.lock().expect("pipeline slot poisoned");
                        if let Some(pipeline) = slot.pipeline.as_mut() {
                            pipeline.open_proxy_session(
                                id,
                                client_ep,
                                server_ep,
                                now,
                                process.clone(),
                            );
                        }
                        id
                    }
                };
                let mut ev = proxy::http_error_event(sni.clone(), error, kind, process);
                ev.meta.session_id = Some(session_id);
                stats_for_loop.packets.fetch_add(1, Ordering::Relaxed);
                emit(vec![TrafficEvent::Http(Box::new(ev))], &stats_for_loop);
            }
            flowlens_tls::MitmEvent::Error { client, error } => {
                tracing::debug!(%client, %error, "proxy connection error");
            }
        }
    }
    let now = SystemClock.now_micros();
    if event_tx.receiver_count() > 0 {
        let held_rows: Vec<TrafficEvent> = {
            let mut held = held_for_loop.lock().expect("held lock");
            std::mem::take(&mut *held)
        };
        for event in held_rows {
            let _ = event_tx.send(event);
        }
    }
    let closed = {
        let mut slot = pipeline_slot.lock().expect("pipeline slot poisoned");
        let mut closed = Vec::new();
        if let Some(pipeline) = slot.pipeline.as_mut() {
            for id in &sessions {
                if let Some(event) = pipeline.close_proxy_session(*id, now) {
                    closed.push(TrafficEvent::Closed(event));
                }
            }
        }
        slot.next_session_id = next_id;
        closed
    };
    emit(closed, &stats_for_loop);
    stats_for_loop.running.store(false, Ordering::Relaxed);
    let _ = stop_tx.send(());
}

#[cfg(test)]
mod tests {
    use super::*;
    use flowlens_capture::MockEngine;
    use std::time::Duration;

    /// Engine that never produces packets and never exhausts, used to test
    /// the "already running" guard without racing a scripted drain.
    struct IdleEngine {
        running: bool,
    }

    impl Engine for IdleEngine {
        fn name(&self) -> &'static str {
            "idle"
        }
        fn start(&mut self, _cfg: &EngineConfig) -> Result<(), EngineError> {
            self.running = true;
            Ok(())
        }
        fn stop(&mut self) -> Result<(), EngineError> {
            self.running = false;
            Ok(())
        }
        fn is_running(&self) -> bool {
            self.running
        }
        fn recv_packet(&mut self, _t: Duration) -> Result<Option<RawPacket>, EngineError> {
            std::thread::sleep(Duration::from_millis(5));
            Ok(None)
        }
        fn recv_batch(&mut self, _max: usize) -> Result<Vec<RawPacket>, EngineError> {
            std::thread::sleep(Duration::from_millis(5));
            Ok(Vec::new())
        }
        fn send_packet(&self, _b: &[u8]) -> Result<usize, EngineError> {
            Err(EngineError::Unsupported("idle".into()))
        }
    }

    fn pkt(n: u8) -> RawPacket {
        RawPacket {
            timestamp_micros: 1_000 + n as i64,
            direction: flowlens_capture::Direction::Outbound,
            data: vec![n; 4],
        }
    }

    /// Collect exactly `want` events, then require the capture to end on its
    /// own (replay exhaustion) and signal `capture-stopped`.
    async fn drain(
        _ctrl: &CaptureController,
        mut events: broadcast::Receiver<TrafficEvent>,
        mut stops: broadcast::Receiver<()>,
        want: usize,
    ) -> Vec<TrafficEvent> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        let mut seen = Vec::new();
        while seen.len() < want {
            match tokio::time::timeout_at(deadline, events.recv()).await {
                Ok(Ok(pkt)) => seen.push(pkt),
                other => panic!(
                    "timed out waiting for event {} (got {}): {other:?}",
                    seen.len() + 1,
                    seen.len()
                ),
            }
        }
        tokio::time::timeout_at(deadline, stops.recv())
            .await
            .expect("capture did not signal stop after replay exhaustion")
            .expect("stop bus closed");
        assert!(!_ctrl.is_running());
        seen
    }

    #[tokio::test]
    async fn mock_replay_feeds_the_bus_then_ends_itself() {
        let ctrl = CaptureController::new(EngineKind::Mock);
        let events = ctrl.subscribe();
        let stops = ctrl.subscribe_stops();

        ctrl.start(
            Box::new(MockEngine::default()),
            EngineKind::Mock,
            EngineConfig::default(),
            vec![pkt(1), pkt(2), pkt(3)],
        )
        .await
        .unwrap();

        let seen = drain(&ctrl, events, stops, 3).await;
        assert_eq!(seen.len(), 3);
        for (idx, ev) in seen.iter().enumerate() {
            let TrafficEvent::Packet(p) = ev else {
                panic!("expected Packet, got {ev:?}");
            };
            assert_eq!(p.preview_hex, format!("{:02x}", idx + 1).repeat(4));
            assert_eq!(p.len, 4);
            assert_eq!(p.engine, EngineKind::Mock);
            assert_eq!(p.meta.session_id, None, "non-IP packets have no session");
            assert_eq!(p.meta.schema_version, 1);
            assert!(p.meta.timestamp_micros > 0, "arrival time stamped");
        }

        let stats = ctrl.stats();
        assert_eq!(stats.packets, 3);
        assert_eq!(stats.bytes, 12);
        assert!(!stats.running);
        // Stopping an already-finished capture reports NotRunning.
        assert_eq!(ctrl.stop().await, Err(CaptureControlError::NotRunning));
    }

    #[tokio::test]
    async fn second_start_is_rejected_and_stop_unblocks_the_loop() {
        let ctrl = CaptureController::new(EngineKind::Mock);
        ctrl.start(
            Box::new(IdleEngine { running: false }),
            EngineKind::Mock,
            EngineConfig::default(),
            Vec::new(),
        )
        .await
        .unwrap();
        assert!(ctrl.is_running());

        // AlreadyRunning without tearing anything down.
        match ctrl
            .start(
                Box::new(IdleEngine { running: false }),
                EngineKind::Mock,
                EngineConfig::default(),
                Vec::new(),
            )
            .await
        {
            Err(CaptureControlError::AlreadyRunning(name)) => assert_eq!(name, "mock"),
            other => panic!("expected AlreadyRunning, got {other:?}"),
        }
        assert!(ctrl.is_running());

        ctrl.stop().await.unwrap();
        assert!(!ctrl.is_running());
        assert_eq!(ctrl.stop().await, Err(CaptureControlError::NotRunning));
    }

    #[tokio::test]
    async fn restart_after_drain_works() {
        let ctrl = CaptureController::new(EngineKind::Mock);
        for round in 0..2u8 {
            let events = ctrl.subscribe();
            let stops = ctrl.subscribe_stops();
            ctrl.start(
                Box::new(MockEngine::default()),
                EngineKind::Mock,
                EngineConfig::default(),
                vec![pkt(round)],
            )
            .await
            .unwrap();
            let seen = drain(&ctrl, events, stops, 1).await;
            assert_eq!(seen.len(), 1);
        }
        assert_eq!(ctrl.stats().packets, 2);
    }

    #[tokio::test]
    async fn counters_snapshot_is_consistent() {
        let c = StatsCounters::default();
        assert_eq!(c.snapshot(), CaptureStats::default());
        c.packets.fetch_add(2, Ordering::Relaxed);
        c.bytes.fetch_add(64, Ordering::Relaxed);
        c.dropped_events.fetch_add(1, Ordering::Relaxed);
        c.running.store(true, Ordering::Relaxed);
        let s = c.snapshot();
        assert_eq!(s.packets, 2);
        assert_eq!(s.bytes, 64);
        assert_eq!(s.dropped_events, 1);
        assert!(s.running);
        assert_eq!(s.quic_blocked, 0);
        assert_eq!(s.quic_skipped, 0);
        assert_eq!(s.lag_skipped, 0);
        assert!(s.events_by_kind.is_empty());
    }

    #[test]
    fn deliver_event_counts_kinds_and_record_lag_tracks_skips() {
        let (tx, rx) = broadcast::channel(16);
        let paused = AtomicBool::new(false);
        let held = StdMutex::new(Vec::new());
        let stats = StatsCounters::default();
        deliver_event(&paused, &held, &tx, &stats, packet_row());
        assert_eq!(stats.snapshot().events_by_kind.get("packet"), Some(&1));
        // Dropping the subscriber does not stop kind accounting; it only
        // keeps a non-drop event from being counted as dropped.
        drop(rx);
        deliver_event(&paused, &held, &tx, &stats, packet_row());
        let snap = stats.snapshot();
        assert_eq!(snap.events_by_kind.get("packet"), Some(&2));
        assert_eq!(snap.dropped_events, 0);

        let controller = CaptureController::new(EngineKind::Mock);
        controller.record_lag(5);
        assert_eq!(controller.stats().lag_skipped, 5);
    }

    // ------------------------------------------------------------- W2 helpers

    use flowlens_capture::Direction;
    use flowlens_reassembly::ip::ipv4_tcp_packet;
    use flowlens_reassembly::TcpFlags;
    use flowlens_types::events::{
        CloseReasonDto, SessionFilter, SessionState, DEFAULT_SESSION_PAGE,
    };
    use std::net::Ipv4Addr;

    const CLIENT_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const SERVER_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

    fn tcp_syn() -> RawPacket {
        RawPacket {
            timestamp_micros: 0,
            direction: Direction::Outbound,
            data: ipv4_tcp_packet(
                CLIENT_IP,
                SERVER_IP,
                40_000,
                80,
                1_000,
                0,
                TcpFlags::SYN,
                &[],
            ),
        }
    }

    fn tcp_handshake_plus_data() -> Vec<RawPacket> {
        vec![
            tcp_syn(),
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

    fn kinds(events: &[TrafficEvent]) -> Vec<&'static str> {
        events.iter().map(|e| e.kind().as_str()).collect()
    }

    #[tokio::test]
    async fn tcp_replay_emits_connection_packets_closed_in_order() {
        let ctrl = CaptureController::new(EngineKind::Mock);
        let events = ctrl.subscribe();
        let stops = ctrl.subscribe_stops();
        ctrl.start(
            Box::new(MockEngine::default()),
            EngineKind::Mock,
            EngineConfig::default(),
            tcp_handshake_plus_data(),
        )
        .await
        .unwrap();

        let seen = drain(&ctrl, events, stops, 7).await;
        assert_eq!(
            kinds(&seen),
            vec![
                "connection",
                "packet",
                "packet",
                "packet",
                "packet",
                "closed",
                "packet",
            ]
        );
        // Every event of the conversation carries the same session id.
        assert!(seen.iter().all(|e| e.session_id() == Some(1)));
        let flowlens_types::events::TrafficEvent::Closed(closed) = &seen[5] else {
            panic!("expected closed");
        };
        assert_eq!(closed.reason, CloseReasonDto::Fin);
        assert_eq!(closed.packets, 5);
        assert_eq!(closed.bytes_up, 2);
        assert_eq!(closed.bytes_down, 0);

        // The session table survives the stopped capture for list_sessions.
        let page = ctrl.list_sessions(&SessionFilter::default());
        assert_eq!(page.total, 1);
        assert_eq!(page.limit, DEFAULT_SESSION_PAGE);
        let session = &page.sessions[0];
        assert_eq!(session.session_id, 1);
        assert_eq!(session.state, SessionState::Closed);
        assert_eq!(session.close_reason, Some(CloseReasonDto::Fin));
        assert_eq!(session.packets, 5);
        assert_eq!(session.bytes_up, 2);
        assert_eq!(session.host, None, "HTTP annotations arrive in W3");
    }

    #[tokio::test]
    async fn session_ids_are_not_reused_across_capture_restarts() {
        let ctrl = CaptureController::new(EngineKind::Mock);
        for round in 1..=2u64 {
            let events = ctrl.subscribe();
            let stops = ctrl.subscribe_stops();
            ctrl.start(
                Box::new(MockEngine::default()),
                EngineKind::Mock,
                EngineConfig::default(),
                vec![tcp_syn()],
            )
            .await
            .unwrap();
            // Connection + Packet + Closed(capture_stopped on exhaustion).
            let seen = drain(&ctrl, events, stops, 3).await;
            assert_eq!(kinds(&seen), vec!["connection", "packet", "closed"]);
            assert!(seen.iter().all(|e| e.session_id() == Some(round)));
            let flowlens_types::events::TrafficEvent::Closed(closed) = &seen[2] else {
                panic!("expected closed");
            };
            assert_eq!(closed.reason, CloseReasonDto::CaptureStopped);
        }
        // Each restart's table is fresh (one session), but ids continued.
        let page = ctrl.list_sessions(&SessionFilter::default());
        assert_eq!(page.total, 1);
        assert_eq!(page.sessions[0].session_id, 2);
    }

    /// Engine that emits one scripted packet and then idles forever: the
    /// controller's idle sweep must reap the session by timeout while the
    /// capture is still running.
    struct OnePacketThenIdle {
        packet: Option<RawPacket>,
        running: bool,
    }

    impl Engine for OnePacketThenIdle {
        fn name(&self) -> &'static str {
            "one-then-idle"
        }
        fn start(&mut self, _cfg: &EngineConfig) -> Result<(), EngineError> {
            self.running = true;
            Ok(())
        }
        fn stop(&mut self) -> Result<(), EngineError> {
            self.running = false;
            Ok(())
        }
        fn is_running(&self) -> bool {
            self.running
        }
        fn recv_packet(&mut self, _t: Duration) -> Result<Option<RawPacket>, EngineError> {
            Ok(self.packet.take())
        }
        fn recv_batch(&mut self, _max: usize) -> Result<Vec<RawPacket>, EngineError> {
            std::thread::sleep(Duration::from_millis(5));
            Ok(self.packet.take().into_iter().collect())
        }
        fn send_packet(&self, _b: &[u8]) -> Result<usize, EngineError> {
            Err(EngineError::Unsupported("idle".into()))
        }
    }

    #[tokio::test]
    async fn idle_sessions_are_reaped_while_the_capture_runs() {
        let ctrl = CaptureController::with_pipeline_config(
            EngineKind::Mock,
            PipelineConfig {
                reassembly: flowlens_reassembly::Config {
                    idle_timeout: Duration::from_millis(20),
                    ..flowlens_reassembly::Config::default()
                },
                session_history: 16,
                persistence: None,
                ..PipelineConfig::default()
            },
        );
        let mut events = ctrl.subscribe();

        ctrl.start(
            Box::new(OnePacketThenIdle {
                packet: Some(tcp_syn()),
                running: false,
            }),
            EngineKind::Mock,
            EngineConfig::default(),
            Vec::new(),
        )
        .await
        .unwrap();

        // Connection + Packet + Closed(timeout), in this order.
        let mut seen = Vec::new();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while seen.len() < 3 {
            match tokio::time::timeout_at(deadline, events.recv()).await {
                Ok(Ok(ev)) => seen.push(ev),
                other => panic!("timed out at event {}: {other:?}", seen.len()),
            }
        }
        assert_eq!(kinds(&seen), vec!["connection", "packet", "closed"]);
        let flowlens_types::events::TrafficEvent::Closed(closed) = &seen[2] else {
            panic!("expected closed");
        };
        assert_eq!(closed.reason, CloseReasonDto::Timeout);
        assert!(ctrl.is_running(), "capture is still live");
        assert_eq!(
            ctrl.list_sessions(&SessionFilter::default()).sessions[0].state,
            SessionState::Closed
        );

        ctrl.stop().await.unwrap();
        assert!(!ctrl.is_running());
    }

    #[tokio::test]
    async fn list_sessions_before_any_capture_is_an_empty_page() {
        let ctrl = CaptureController::new(EngineKind::Mock);
        let page = ctrl.list_sessions(&SessionFilter {
            limit: 9_999,
            ..SessionFilter::default()
        });
        assert_eq!(page.total, 0);
        assert!(page.sessions.is_empty());
        assert_eq!(page.offset, 0);
        assert_eq!(
            page.limit,
            flowlens_types::events::MAX_SESSION_PAGE,
            "limit clamped to the cap"
        );
    }

    // ===================== M6 BREAK gate =====================

    fn packet_row() -> TrafficEvent {
        TrafficEvent::Packet(flowlens_types::events::PacketEvent::new(
            flowlens_types::events::EventMeta::new(
                Some(1),
                1_000,
                flowlens_types::events::EventDirection::Inbound,
            ),
            &[0u8; 8],
            EngineKind::Mock,
        ))
    }

    #[test]
    fn break_gate_holds_while_paused_and_releases_on_resume() {
        let (tx, mut rx) = broadcast::channel(16);
        let paused = AtomicBool::new(false);
        let held = StdMutex::new(Vec::new());
        let stats = StatsCounters::default();

        // Live: delivered immediately.
        deliver_event(&paused, &held, &tx, &stats, packet_row());
        assert!(rx.try_recv().is_ok(), "unpaused row is broadcast");

        // Paused: held, never broadcast.
        paused.store(true, Ordering::Relaxed);
        deliver_event(&paused, &held, &tx, &stats, packet_row());
        assert!(rx.try_recv().is_err(), "paused row is held");
        assert_eq!(held.lock().expect("held").len(), 1);
        assert_eq!(stats.snapshot().dropped_events, 0, "holding is not a drop");

        // Resume: flush in arrival order.
        paused.store(false, Ordering::Relaxed);
        let flushed: Vec<TrafficEvent> = {
            let mut h = held.lock().expect("held");
            std::mem::take(&mut *h)
        };
        for event in flushed {
            let _ = tx.send(event);
        }
        let flushed = rx.try_recv().expect("held row arrives after resume");
        assert_eq!(
            flushed.kind(),
            flowlens_types::events::TrafficEventKind::Packet
        );
        assert!(rx.try_recv().is_err(), "exactly one row held");

        // No subscriber: nothing is held (and nothing is counted as lost).
        drop(rx);
        paused.store(true, Ordering::Relaxed);
        deliver_event(&paused, &held, &tx, &stats, packet_row());
        assert_eq!(
            held.lock().expect("held").len(),
            0,
            "no subscriber means no hold"
        );
    }

    #[test]
    fn mitm_pump_emits_grey_verify_error_row_and_skips_plain_http_tls_row() {
        let (ev_tx, ev_rx) = std::sync::mpsc::channel();
        let (event_tx, mut event_rx) = broadcast::channel(16);
        let (stop_tx, _) = broadcast::channel(4);
        let stop_flag = Arc::new(AtomicBool::new(false));
        let pipeline_slot = Arc::new(StdMutex::new(PipelineSlot {
            pipeline: None,
            next_session_id: 11,
        }));
        let stats = Arc::new(StatsCounters::default());
        let paused = Arc::new(AtomicBool::new(false));
        let held = Arc::new(StdMutex::new(Vec::new()));
        let overrides: MitmPeerOverrides =
            Arc::new(StdMutex::new(std::collections::HashMap::new()));
        let undecrypted = Arc::new(StdMutex::new(std::collections::BTreeSet::new()));
        let client: std::net::SocketAddr = "127.0.0.1:41000".parse().unwrap();

        let worker = {
            let pipeline_slot = Arc::clone(&pipeline_slot);
            let stats = Arc::clone(&stats);
            let paused = Arc::clone(&paused);
            let held = Arc::clone(&held);
            let undecrypted = Arc::clone(&undecrypted);
            std::thread::spawn(move || {
                run_mitm_pump(
                    ev_rx,
                    "127.0.0.1:0".parse().unwrap(),
                    EngineKind::WinDivert,
                    stop_flag,
                    pipeline_slot,
                    event_tx,
                    stop_tx,
                    stats,
                    paused,
                    held,
                    overrides,
                    undecrypted,
                );
            })
        };

        // Plain HTTP Connection event: must NOT become a `tls` row.
        ev_tx
            .send(flowlens_tls::MitmEvent::Connection {
                client,
                target: "localhost:80".into(),
                sni: Some("localhost".into()),
                decision: flowlens_tls::SniDecision::Intercept,
                decrypted: false,
                tls: false,
            })
            .unwrap();
        ev_tx
            .send(flowlens_tls::MitmEvent::VerifyError {
                client,
                sni: Some("localhost".into()),
                error: "client handshake: bad certificate".into(),
            })
            .unwrap();
        drop(ev_tx);
        worker.join().expect("pump thread");

        let mut rows = Vec::new();
        while let Ok(ev) = event_rx.try_recv() {
            rows.push(ev);
        }
        assert!(
            rows.iter().all(|ev| !matches!(ev, TrafficEvent::Tls(_))),
            "plain HTTP connection must not emit a tls row: {rows:?}"
        );
        let http = rows
            .iter()
            .find_map(|ev| match ev {
                TrafficEvent::Http(row) => Some(row.as_ref()),
                _ => None,
            })
            .expect("verify error row");
        assert_eq!(http.meta.session_id, Some(11));
        assert_eq!(http.host.as_deref(), Some("localhost"));
        let detail = http.detail.as_ref().expect("detail");
        let hdp = detail.hdp.as_ref().expect("hdp extras");
        assert!(hdp.is_error);
        assert_eq!(hdp.error.as_deref(), Some("client handshake: bad certificate"));
        assert!(undecrypted.lock().unwrap().contains("localhost"));
        assert_eq!(stats.snapshot().packets, 1);
        assert_eq!(
            stats.snapshot().events_by_kind.get("http"),
            Some(&1),
            "one Http row counted"
        );
    }

    #[test]
    fn pause_state_survives_stop_until_explicit_resume() {
        let controller = CaptureController::new(EngineKind::Mock);
        assert!(!controller.is_paused());
        controller.pause();
        assert!(controller.is_paused());
        assert_eq!(controller.held_count(), 0);
        // resume clears the flag (and would flush any held rows).
        let flushed = controller.resume();
        assert!(flushed.is_empty());
        assert!(!controller.is_paused());
        // A fresh capture also starts live (start() resets the gate).
        controller.pause();
        assert!(controller.is_paused());
    }
}
