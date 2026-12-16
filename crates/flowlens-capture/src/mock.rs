//! Deterministic mock engine: replays a scripted sequence of packets/errors so
//! the whole pipeline can be tested without a driver (ADR 0010 §4.4).

use crate::clock::{Clock, SystemClock};
use crate::engine::{Engine, EngineConfig, EngineError, RawPacket};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// One scripted step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScriptStep {
    Packet(RawPacket),
    /// Fail the next recv with this error (then continue with the script).
    Error(EngineError),
}

/// A deterministic script.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Script {
    steps: Vec<ScriptStep>,
}

impl Script {
    pub fn new(steps: Vec<ScriptStep>) -> Self {
        Self { steps }
    }

    /// Convenience: a script of plain packets.
    pub fn packets(packets: Vec<RawPacket>) -> Self {
        Self {
            steps: packets.into_iter().map(ScriptStep::Packet).collect(),
        }
    }

    pub fn len(&self) -> usize {
        self.steps.len()
    }

    pub fn is_empty(&self) -> bool {
        self.steps.is_empty()
    }
}

/// Mock engine. `send_packet` records injected bytes so tests can assert on
/// them; the clock is injectable so timestamps are deterministic.
pub struct MockEngine {
    script: Vec<ScriptStep>,
    cursor: usize,
    running: bool,
    sent: Arc<Mutex<Vec<Vec<u8>>>>,
    clock: Arc<dyn Clock>,
    last_config: Option<EngineConfig>,
}

impl Default for MockEngine {
    fn default() -> Self {
        Self::new(Script::default())
    }
}

impl MockEngine {
    pub fn new(script: Script) -> Self {
        Self::with_clock(script, Arc::new(SystemClock))
    }

    pub fn with_clock(script: Script, clock: Arc<dyn Clock>) -> Self {
        Self {
            script: script.steps,
            cursor: 0,
            running: false,
            sent: Arc::new(Mutex::new(Vec::new())),
            clock,
            last_config: None,
        }
    }

    /// Bytes injected through `send_packet`, in order.
    pub fn sent_bytes(&self) -> Vec<Vec<u8>> {
        self.sent.lock().expect("sent buffer poisoned").clone()
    }

    /// Configuration the engine was started with (for assertions).
    pub fn last_config(&self) -> Option<&EngineConfig> {
        self.last_config.as_ref()
    }

    /// Remaining scripted steps.
    pub fn remaining(&self) -> usize {
        self.script.len().saturating_sub(self.cursor)
    }

    /// Replace the script and rewind (used by the replay path).
    pub fn set_script(&mut self, script: Script) {
        self.script = script.steps;
        self.cursor = 0;
    }

    fn next_step(&mut self) -> Option<ScriptStep> {
        let step = self.script.get(self.cursor).cloned();
        if step.is_some() {
            self.cursor += 1;
        }
        step
    }
}

impl Engine for MockEngine {
    fn name(&self) -> &'static str {
        "mock"
    }

    fn start(&mut self, cfg: &EngineConfig) -> Result<(), EngineError> {
        if self.running {
            return Err(EngineError::AlreadyRunning);
        }
        self.running = true;
        self.cursor = 0;
        self.last_config = Some(cfg.clone());
        Ok(())
    }

    fn stop(&mut self) -> Result<(), EngineError> {
        if !self.running {
            return Err(EngineError::NotRunning);
        }
        self.running = false;
        Ok(())
    }

    fn is_running(&self) -> bool {
        self.running
    }

    fn is_exhausted(&self) -> bool {
        self.running && self.cursor >= self.script.len()
    }

    fn recv_packet(&mut self, _timeout: Duration) -> Result<Option<RawPacket>, EngineError> {
        if !self.running {
            return Err(EngineError::NotRunning);
        }
        match self.next_step() {
            Some(ScriptStep::Packet(pkt)) => Ok(Some(pkt)),
            Some(ScriptStep::Error(e)) => Err(e),
            None => Ok(None),
        }
    }

    fn recv_batch(&mut self, max: usize) -> Result<Vec<RawPacket>, EngineError> {
        if !self.running {
            return Err(EngineError::NotRunning);
        }
        let mut out = Vec::new();
        while out.len() < max {
            match self.next_step() {
                Some(ScriptStep::Packet(pkt)) => out.push(pkt),
                Some(ScriptStep::Error(e)) => return Err(e),
                None => break,
            }
        }
        Ok(out)
    }

    fn send_packet(&self, bytes: &[u8]) -> Result<usize, EngineError> {
        if !self.running {
            return Err(EngineError::NotRunning);
        }
        self.sent
            .lock()
            .expect("sent buffer poisoned")
            .push(bytes.to_vec());
        let _ = self.clock.now_micros();
        Ok(bytes.len())
    }

    fn as_mock_mut(&mut self) -> Option<&mut MockEngine> {
        Some(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;
    use crate::engine::Direction;

    fn pkt(n: u8) -> RawPacket {
        RawPacket {
            timestamp_micros: 1_000 + n as i64,
            direction: Direction::Outbound,
            data: vec![n; 8],
        }
    }

    #[test]
    fn requires_start_before_recv() {
        let mut e = MockEngine::new(Script::packets(vec![pkt(1)]));
        assert_eq!(e.recv_packet(Duration::ZERO), Err(EngineError::NotRunning));
        assert_eq!(e.send_packet(b"x"), Err(EngineError::NotRunning));
        assert_eq!(e.stop(), Err(EngineError::NotRunning));
    }

    #[test]
    fn start_is_guarded_and_resets_cursor() {
        let mut e = MockEngine::new(Script::packets(vec![pkt(1), pkt(2)]));
        let cfg = EngineConfig::default();
        e.start(&cfg).unwrap();
        assert_eq!(e.start(&cfg), Err(EngineError::AlreadyRunning));
        assert_eq!(e.recv_packet(Duration::ZERO), Ok(Some(pkt(1))));
        e.stop().unwrap();
        e.start(&cfg).unwrap();
        // Cursor reset: replay from the beginning.
        assert_eq!(e.recv_packet(Duration::ZERO), Ok(Some(pkt(1))));
        assert_eq!(e.last_config(), Some(&cfg));
    }

    #[test]
    fn batch_respects_max_and_timeout_is_empty_vec() {
        let mut e = MockEngine::new(Script::packets(vec![pkt(1), pkt(2), pkt(3)]));
        e.start(&EngineConfig::default()).unwrap();
        assert!(!e.is_exhausted());
        assert_eq!(e.recv_batch(2).unwrap().len(), 2);
        assert_eq!(e.recv_batch(10).unwrap(), vec![pkt(3)]);
        assert!(e.recv_batch(10).unwrap().is_empty());
        assert_eq!(e.remaining(), 0);
        // Script drained: the controller can end the capture without a stop.
        assert!(e.is_exhausted());
        assert!(e.is_running(), "exhausted is not the same as stopped");
    }

    #[test]
    fn error_step_propagates_then_script_continues() {
        let script = Script::new(vec![
            ScriptStep::Error(EngineError::Backpressure("ring full".into())),
            ScriptStep::Packet(pkt(9)),
        ]);
        let mut e = MockEngine::new(script);
        e.start(&EngineConfig::default()).unwrap();
        assert!(matches!(
            e.recv_packet(Duration::ZERO),
            Err(EngineError::Backpressure(_))
        ));
        assert_eq!(e.recv_packet(Duration::ZERO), Ok(Some(pkt(9))));
    }

    #[test]
    fn sent_bytes_are_recorded_in_order() {
        let mut e = MockEngine::new(Script::default());
        e.start(&EngineConfig::default()).unwrap();
        assert_eq!(e.send_packet(b"abc").unwrap(), 3);
        assert_eq!(e.send_packet(b"de").unwrap(), 2);
        assert_eq!(e.sent_bytes(), vec![b"abc".to_vec(), b"de".to_vec()]);
    }

    #[test]
    fn injected_clock_is_used() {
        let clock = Arc::new(ManualClock::new(42));
        let mut e = MockEngine::with_clock(Script::default(), clock.clone());
        e.start(&EngineConfig::default()).unwrap();
        clock.advance(8);
        assert_eq!(clock.now_micros(), 50);
        assert_eq!(e.name(), "mock");
    }
}
