//! Capture pipeline controller (M1): owns the engine, pumps packets into a
//! broadcast event bus, and keeps counters.
//!
//! The engine loop runs on a dedicated blocking thread (`spawn_blocking`)
//! because `Engine::recv_batch` is a blocking driver call; `stop()` unblocks
//! it via the engine's own shutdown semantics. On WinDivert that is
//! `WinDivertShutdown(RECV)`, on Mock it is the drained script.

use flowlens_capture::{
    Clock, Direction, Engine, EngineConfig, EngineError, RawPacket, SystemClock,
};
use flowlens_types::events::{CaptureStats, PacketEvent};
use flowlens_types::status::EngineKind;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, Mutex};

/// Broadcast capacity for live subscribers (ADR 0003: batched pushes; a
/// subscriber slower than this lags and gets a resync marker, not a stall).
/// Sized to absorb a full W0 stress burst (10k scripted packets replayed
/// instantly by the mock engine) with zero loss through the event pump.
const EVENT_CHANNEL_CAPACITY: usize = 16_384;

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

/// Owns engine lifecycle and the event bus. Cloned cheaply into connection
/// handlers.
#[derive(Clone)]
pub struct CaptureController {
    inner: Arc<Mutex<Option<RunningCapture>>>,
    event_tx: broadcast::Sender<PacketEvent>,
    stop_tx: broadcast::Sender<()>,
    stats: Arc<StatsCounters>,
    default_engine: EngineKind,
}

impl CaptureController {
    pub fn new(default_engine: EngineKind) -> Self {
        let (event_tx, _) = broadcast::channel(EVENT_CHANNEL_CAPACITY);
        let (stop_tx, _) = broadcast::channel(16);
        Self {
            inner: Arc::new(Mutex::new(None)),
            event_tx,
            stop_tx,
            stats: Arc::new(StatsCounters::default()),
            default_engine,
        }
    }

    /// Subscribe to the live event stream (before or after start).
    pub fn subscribe(&self) -> broadcast::Receiver<PacketEvent> {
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
            loop {
                if stop_flag_for_loop.load(Ordering::SeqCst) {
                    break;
                }
                match engine.recv_batch(256) {
                    Ok(batch) if batch.is_empty() => {
                        // A live engine blocks in recv_batch and never returns
                        // empty; an exhausted replay engine ends the capture.
                        if !engine.is_running() || engine.is_exhausted() {
                            break;
                        }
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
                            let ts = if pkt.timestamp_micros == 0 {
                                SystemClock.now_micros()
                            } else {
                                pkt.timestamp_micros
                            };
                            let event = PacketEvent::new(
                                0, // session correlation lands in M2
                                ts,
                                packet_direction(&pkt.direction),
                                &pkt.data,
                                kind,
                            );
                            if event_tx.send(event).is_err() {
                                loop_stats.dropped_events.fetch_add(1, Ordering::Relaxed);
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

fn packet_direction(d: &Direction) -> flowlens_types::events::EventDirection {
    match d {
        Direction::Inbound => flowlens_types::events::EventDirection::Inbound,
        _ => flowlens_types::events::EventDirection::Outbound,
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
            direction: Direction::Outbound,
            data: vec![n; 4],
        }
    }

    /// Collect exactly `want` events, then require the capture to end on its
    /// own (replay exhaustion) and signal `capture-stopped`.
    async fn drain(
        _ctrl: &CaptureController,
        mut events: broadcast::Receiver<PacketEvent>,
        mut stops: broadcast::Receiver<()>,
        want: usize,
    ) -> Vec<PacketEvent> {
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
        assert_eq!(seen[0].preview_hex, "01010101");
        assert_eq!(seen[0].len, 4);
        assert_eq!(seen[0].engine, EngineKind::Mock);
        // Replayed packets (timestamp 0) are stamped with arrival time.
        assert!(seen.iter().all(|e| e.timestamp_micros > 0));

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
}
