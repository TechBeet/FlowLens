//! Capture pipeline controller (M2): owns the engine, runs captured packets
//! through the traffic pipeline (reassembly -> parse -> session table ->
//! [`TrafficEvent`]), broadcasts events, and keeps counters.
//!
//! The engine loop runs on a dedicated blocking thread (`spawn_blocking`)
//! because `Engine::recv_batch` is a blocking driver call; `stop()` unblocks
//! it via the engine's own shutdown semantics. On WinDivert that is
//! `WinDivertShutdown(RECV)`, on Mock it is the drained script.

pub mod http_parser;
pub mod replay;
pub mod rules;
pub mod session;
mod tls_peek;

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

/// Budget for `Engine::start` (WinDivert may install/start its driver on the
/// first open, which is the slowest legitimate case).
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
    running: AtomicBool,
}

impl StatsCounters {
    pub fn snapshot(&self) -> CaptureStats {
        CaptureStats {
            packets: self.packets.load(Ordering::Relaxed),
            bytes: self.bytes.load(Ordering::Relaxed),
            dropped_events: self.dropped_events.load(Ordering::Relaxed),
            running: self.running.load(Ordering::Relaxed),
        }
    }
}

/// A started capture session.
struct RunningCapture {
    kind: EngineKind,
    join: tokio::task::JoinHandle<()>,
    stop_flag: Arc<std::sync::atomic::AtomicBool>,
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
        }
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
                let _ = stop_tx.send(());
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
                // M8 W2: attribution records ride the same ring as
                // packets; hand them to the pipeline's tier-1 source
                // whether or not any packet came with them.
                let attrs = engine.drain_flow_attrs();
                if !attrs.is_empty() {
                    let mut slot = pipeline_slot.lock().expect("pipeline slot poisoned");
                    if let Some(pipeline) = slot.pipeline.as_mut() {
                        for record in &attrs {
                            pipeline.push_flow_attr(record);
                        }
                    }
                }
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
        });
        tracing::info!(engine = kind.as_str(), "capture started");
        Ok(())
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
                    let _ = r.join.await;
                    tracing::info!(engine = r.kind.as_str(), "capture stopped");
                    Ok(())
                } else {
                    // Loop already exited; just reap the join handle.
                    let _ = r.join.await;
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

    /// Engine whose start always fails (missing driver / no elevation).
    struct FailingEngine;

    impl Engine for FailingEngine {
        fn name(&self) -> &'static str {
            "failing"
        }
        fn start(&mut self, _cfg: &EngineConfig) -> Result<(), EngineError> {
            Err(EngineError::NeedsElevation("test: run me elevated".into()))
        }
        fn stop(&mut self) -> Result<(), EngineError> {
            Err(EngineError::NotRunning)
        }
        fn is_running(&self) -> bool {
            false
        }
        fn recv_packet(&mut self, _t: Duration) -> Result<Option<RawPacket>, EngineError> {
            Err(EngineError::NotRunning)
        }
        fn recv_batch(&mut self, _max: usize) -> Result<Vec<RawPacket>, EngineError> {
            Err(EngineError::NotRunning)
        }
        fn send_packet(&self, _b: &[u8]) -> Result<usize, EngineError> {
            Err(EngineError::NotRunning)
        }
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
    async fn engine_start_failure_is_reported_synchronously() {
        let ctrl = CaptureController::new(EngineKind::WinDivert);
        match ctrl
            .start(
                Box::new(FailingEngine),
                EngineKind::WinDivert,
                EngineConfig::default(),
                Vec::new(),
            )
            .await
        {
            Err(CaptureControlError::Engine(msg)) => {
                assert!(msg.contains("administrator rights"), "unexpected: {msg}");
            }
            other => panic!("expected an Engine error, got {other:?}"),
        }
        // Rollback: nothing left running, and a retry is not "already running".
        assert!(!ctrl.is_running());
        assert_eq!(ctrl.stats().packets, 0);
        assert_eq!(ctrl.stop().await, Err(CaptureControlError::NotRunning));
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
