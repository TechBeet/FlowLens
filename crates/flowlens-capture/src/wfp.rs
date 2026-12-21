//! User-mode WFP engine (M8 W1 skeleton): the `Engine` half that talks to
//! the kernel through the dual-ring section instead of a driver ioctl.
//!
//! [`WfpEngine`] is unbound by default — `start` then reports
//! [`EngineError::DeviceNotFound`] until a [`SharedSection`] is bound (W1
//! binds the real device mapping; tests bind the in-process mock). Every
//! state transition is pushed onto the **command** ring
//! ([`flowlens_abi::CMD_START_CAPTURE`] / [`flowlens_abi::CMD_STOP_CAPTURE`]
//! / [`flowlens_abi::CMD_INJECT`]) and every packet is pulled from the
//! **event** ring ([`flowlens_abi::EVT_PACKET`]), so the round trip —
//! open ring, send command, receive packet, close ring — is fully
//! testable before the driver exists.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use flowlens_abi::{
    PacketRecord, StartCaptureCmd, CMD_INJECT, CMD_START_CAPTURE, CMD_STOP_CAPTURE, DIR_BOTH,
    DIR_INBOUND, DIR_OUTBOUND, EVT_PACKET, FILTER_MAX, MODE_ALL_IP, MODE_HTTP_ONLY,
};

use crate::engine::{CaptureMode, Direction, Engine, EngineConfig, EngineError, RawPacket};
use crate::ring::SharedSection;

/// How long [`WfpEngine::recv_batch`] waits for the *first* record before
/// reporting a timeout. The ring has no blocking wait yet (the cursor
/// notification IRP is W1 work), so the batch path polls.
const BATCH_WAIT: Duration = Duration::from_millis(100);

/// Wire size of an encoded [`StartCaptureCmd`]: four `u32` fields + the
/// fixed filter buffer.
const START_CMD_LEN: usize = 16 + FILTER_MAX;

/// The WFP capture backend behind the `Engine` trait.
#[derive(Default)]
pub struct WfpEngine {
    section: Option<Arc<Mutex<SharedSection>>>,
    running: bool,
}

impl WfpEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Bind the dual-ring section this engine drives.
    ///
    /// W1 binds the mapping the kernel device hands out; tests bind the
    /// in-process [`SharedSection`]. Rejects a section whose descriptor or
    /// ring headers do not agree — a mapped view that fails this check
    /// must never receive a cursor write.
    pub fn bind(&mut self, section: Arc<Mutex<SharedSection>>) -> Result<(), EngineError> {
        let guard = section.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.is_valid() {
            return Err(EngineError::Driver(
                "dual-ring section failed validation (descriptor/ring headers disagree)".into(),
            ));
        }
        drop(guard);
        self.section = Some(section);
        Ok(())
    }

    fn section(&self) -> Result<&Arc<Mutex<SharedSection>>, EngineError> {
        self.section.as_ref().ok_or_else(|| {
            EngineError::DeviceNotFound(
                "flowlens-wfp device is not available yet (M8 W1): bind the dual-ring section first"
                    .into(),
            )
        })
    }
}

/// `CaptureMode` → wire value ([`flowlens_abi::MODE_*`]).
fn mode_wire(mode: CaptureMode) -> u32 {
    match mode {
        CaptureMode::HttpOnly => MODE_HTTP_ONLY,
        CaptureMode::AllIp => MODE_ALL_IP,
    }
}

/// `Direction` → wire value ([`flowlens_abi::DIR_*`]).
fn direction_wire(direction: Direction) -> u32 {
    match direction {
        Direction::Both => DIR_BOTH,
        Direction::Inbound => DIR_INBOUND,
        Direction::Outbound => DIR_OUTBOUND,
    }
}

/// Wire value → `Direction`; `None` for a value this build does not know.
fn direction_from_wire(value: u32) -> Option<Direction> {
    match value {
        DIR_BOTH => Some(Direction::Both),
        DIR_INBOUND => Some(Direction::Inbound),
        DIR_OUTBOUND => Some(Direction::Outbound),
        _ => None,
    }
}

/// Encode a start command to its fixed-width wire form (little endian,
/// filter as the trailing prefix buffer).
fn encode_start(cmd: &StartCaptureCmd) -> [u8; START_CMD_LEN] {
    let mut out = [0u8; START_CMD_LEN];
    out[0..4].copy_from_slice(&cmd.mode.to_le_bytes());
    out[4..8].copy_from_slice(&cmd.direction.to_le_bytes());
    out[8..12].copy_from_slice(&cmd.batch_size.to_le_bytes());
    out[12..16].copy_from_slice(&cmd.filter_len.to_le_bytes());
    out[16..].copy_from_slice(&cmd.filter);
    out
}

/// Decode the wire form back into a [`StartCaptureCmd`] (the kernel side
/// of the wire; tests play that role today).
#[cfg(test)]
fn decode_start(payload: &[u8]) -> Option<StartCaptureCmd> {
    if payload.len() < 16 {
        return None;
    }
    let mode = u32::from_le_bytes(payload[0..4].try_into().expect("4 bytes"));
    let direction = u32::from_le_bytes(payload[4..8].try_into().expect("4 bytes"));
    let batch_size = u32::from_le_bytes(payload[8..12].try_into().expect("4 bytes"));
    let filter_len = u32::from_le_bytes(payload[12..16].try_into().expect("4 bytes")) as usize;
    if filter_len > FILTER_MAX || payload.len() < 16 + filter_len {
        return None;
    }
    let mut filter = [0u8; FILTER_MAX];
    filter[..filter_len].copy_from_slice(&payload[16..16 + filter_len]);
    Some(StartCaptureCmd {
        mode,
        direction,
        batch_size,
        filter_len: filter_len as u32,
        filter,
    })
}

/// Decode an [`EVT_PACKET`] payload: [`PacketRecord`] metadata followed by
/// `packet_len` frame bytes. `None` for a torn or unknown-direction
/// record — the caller drops it and keeps reading (fail-open).
fn parse_packet_payload(payload: &[u8]) -> Option<RawPacket> {
    if payload.len() < core::mem::size_of::<PacketRecord>() {
        return None;
    }
    let timestamp_micros = i64::from_le_bytes(payload[0..8].try_into().expect("8 bytes"));
    let direction = direction_from_wire(u32::from_le_bytes(
        payload[8..12].try_into().expect("4 bytes"),
    ))?;
    let packet_len = u32::from_le_bytes(payload[12..16].try_into().expect("4 bytes")) as usize;
    let frame = payload.get(16..16 + packet_len)?;
    Some(RawPacket {
        timestamp_micros,
        direction,
        data: frame.to_vec(),
    })
}

/// Encode an [`EVT_PACKET`] payload (the kernel producer's side; tests
/// play that role today).
#[cfg(test)]
fn encode_packet(timestamp_micros: i64, direction: u32, frame: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + frame.len());
    out.extend_from_slice(&timestamp_micros.to_le_bytes());
    out.extend_from_slice(&direction.to_le_bytes());
    out.extend_from_slice(&(frame.len() as u32).to_le_bytes());
    out.extend_from_slice(frame);
    out
}

impl Engine for WfpEngine {
    fn name(&self) -> &'static str {
        "wfp"
    }

    fn start(&mut self, cfg: &EngineConfig) -> Result<(), EngineError> {
        if self.running {
            return Err(EngineError::AlreadyRunning);
        }
        let section = self.section()?;
        if let Some(filter) = &cfg.filter {
            if filter.len() > FILTER_MAX {
                return Err(EngineError::InvalidConfig(format!(
                    "filter expression is {} bytes, the kernel limit is {FILTER_MAX}",
                    filter.len()
                )));
            }
        }
        let cmd = StartCaptureCmd::new(
            mode_wire(cfg.mode),
            direction_wire(cfg.direction),
            cfg.batch_size as u32,
            cfg.filter.as_deref().map(str::as_bytes).unwrap_or(b""),
        );
        let mut guard = section.lock().unwrap_or_else(|e| e.into_inner());
        if !guard.push_command(CMD_START_CAPTURE, 0, &encode_start(&cmd)) {
            return Err(EngineError::Backpressure(
                "command ring is full: start command not delivered".into(),
            ));
        }
        drop(guard);
        self.running = true;
        Ok(())
    }

    fn stop(&mut self) -> Result<(), EngineError> {
        if !self.running {
            return Err(EngineError::NotRunning);
        }
        let section = self.section()?;
        // If the stop command does not fit, the kernel never hears it:
        // report the failure and keep `running` true rather than lying
        // about the capture state (fail-open goes to the packet path, not
        // to control state).
        if !section
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push_command(CMD_STOP_CAPTURE, 0, &[])
        {
            return Err(EngineError::Backpressure(
                "command ring is full: stop command not delivered".into(),
            ));
        }
        self.running = false;
        Ok(())
    }

    fn is_running(&self) -> bool {
        self.running
    }

    fn recv_packet(&mut self, timeout: Duration) -> Result<Option<RawPacket>, EngineError> {
        if !self.running {
            return Err(EngineError::NotRunning);
        }
        let section = self.section()?.clone();
        let deadline = Instant::now() + timeout;
        loop {
            {
                let mut guard = section.lock().unwrap_or_else(|e| e.into_inner());
                while let Some((record_type, _session_id, payload)) = guard.pop_event() {
                    if record_type != EVT_PACKET {
                        continue; // forward-compatible: unknown kinds are skipped
                    }
                    if let Some(packet) = parse_packet_payload(&payload) {
                        return Ok(Some(packet));
                    }
                    // Torn/unknown record: drop it and keep reading
                    // (fail-open; the cursor already moved past it).
                }
            }
            if Instant::now() >= deadline {
                return Ok(None);
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn recv_batch(&mut self, max: usize) -> Result<Vec<RawPacket>, EngineError> {
        if !self.running {
            return Err(EngineError::NotRunning);
        }
        let section = self.section()?.clone();
        let deadline = Instant::now() + BATCH_WAIT;
        let mut out = Vec::new();
        loop {
            {
                let mut guard = section.lock().unwrap_or_else(|e| e.into_inner());
                while out.len() < max {
                    match guard.pop_event() {
                        None => break,
                        Some((record_type, _session_id, payload)) => {
                            if record_type != EVT_PACKET {
                                continue;
                            }
                            if let Some(packet) = parse_packet_payload(&payload) {
                                out.push(packet);
                            }
                        }
                    }
                }
            }
            // Deliver as soon as anything arrived (the core loop absorbs
            // per-packet calls, same reasoning as the WinDivert backend);
            // an empty batch after the wait budget means "timed out".
            if !out.is_empty() || Instant::now() >= deadline || max == 0 {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        Ok(out)
    }

    fn send_packet(&self, bytes: &[u8]) -> Result<usize, EngineError> {
        if !self.running {
            return Err(EngineError::NotRunning);
        }
        let section = self.section()?;
        if !section
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push_command(CMD_INJECT, 0, bytes)
        {
            return Err(EngineError::Backpressure(
                "command ring is full: inject command not delivered".into(),
            ));
        }
        Ok(bytes.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A bound engine plus the handle tests use to play the kernel side.
    fn bound(event_capacity: u64, command_capacity: u64) -> (WfpEngine, Arc<Mutex<SharedSection>>) {
        let section = Arc::new(Mutex::new(SharedSection::new(
            event_capacity,
            command_capacity,
        )));
        let mut engine = WfpEngine::new();
        engine.bind(Arc::clone(&section)).expect("bind validates");
        (engine, section)
    }

    fn cfg() -> EngineConfig {
        EngineConfig {
            mode: CaptureMode::AllIp,
            direction: Direction::Inbound,
            batch_size: 64,
            filter: Some("tcp port 443".into()),
            ..EngineConfig::default()
        }
    }

    #[test]
    fn unbound_engine_reports_the_missing_device() {
        let mut engine = WfpEngine::new();
        assert_eq!(engine.name(), "wfp");
        assert!(!engine.is_running());
        let err = engine
            .start(&EngineConfig::default())
            .expect_err("no section");
        assert!(matches!(err, EngineError::DeviceNotFound(_)), "got {err:?}");
    }

    #[test]
    fn bind_rejects_a_section_whose_headers_disagree() {
        let mut engine = WfpEngine::new();
        let section = Arc::new(Mutex::new(SharedSection::new(4096, 4096)));
        {
            let mut guard = section.lock().unwrap();
            guard.event_header_mut().capacity = 7; // break the descriptor match
        }
        let err = engine.bind(section).expect_err("must validate");
        assert!(matches!(err, EngineError::Driver(_)), "got {err:?}");
    }

    /// The control round trip: start/stop land on the command ring with
    /// every field of the capture request intact ("open ring, close ring").
    #[test]
    fn start_and_stop_roundtrip_the_command_ring() {
        let (mut engine, section) = bound(4096, 4096);
        engine.start(&cfg()).expect("start");
        assert!(engine.is_running());

        let (kind, _sid, payload) = section
            .lock()
            .unwrap()
            .pop_command()
            .expect("the start command arrived");
        assert_eq!(kind, CMD_START_CAPTURE);
        let cmd = decode_start(&payload).expect("wire form decodes");
        assert_eq!(cmd.mode, MODE_ALL_IP);
        assert_eq!(cmd.direction, DIR_INBOUND);
        assert_eq!(cmd.batch_size, 64);
        assert_eq!(cmd.filter_bytes(), b"tcp port 443");

        engine.stop().expect("stop");
        assert!(!engine.is_running());
        let (kind, _sid, payload) = section
            .lock()
            .unwrap()
            .pop_command()
            .expect("the stop command arrived");
        assert_eq!(kind, CMD_STOP_CAPTURE);
        assert!(payload.is_empty());

        // The state machine is strict in both directions.
        assert!(matches!(engine.stop(), Err(EngineError::NotRunning)));
        assert!(matches!(
            engine.recv_packet(Duration::ZERO),
            Err(EngineError::NotRunning)
        ));
        assert!(matches!(
            engine.send_packet(b"x"),
            Err(EngineError::NotRunning)
        ));
        // Starting twice is AlreadyRunning.
        engine.start(&cfg()).expect("restart after stop");
        assert!(matches!(
            engine.start(&cfg()),
            Err(EngineError::AlreadyRunning)
        ));
    }

    /// The packet path: event-ring records become `RawPacket`s with their
    /// metadata intact, in order, and an empty ring times out cleanly.
    #[test]
    fn event_ring_roundtrip_delivers_raw_packets() {
        let (mut engine, section) = bound(4096, 4096);
        engine.start(&EngineConfig::default()).expect("start");

        {
            let mut guard = section.lock().unwrap();
            let inbound = encode_packet(1_000, DIR_INBOUND, b"hello");
            let outbound = encode_packet(2_000, DIR_OUTBOUND, b"world!");
            assert!(guard.push_event(EVT_PACKET, 1, &inbound));
            assert!(guard.push_event(EVT_PACKET, 1, &outbound));
        }

        let first = engine
            .recv_packet(Duration::ZERO)
            .expect("poll")
            .expect("the first packet");
        assert_eq!(first.timestamp_micros, 1_000);
        assert_eq!(first.direction, Direction::Inbound);
        assert_eq!(first.data, b"hello");

        let batch = engine.recv_batch(8).expect("drain");
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].timestamp_micros, 2_000);
        assert_eq!(batch[0].direction, Direction::Outbound);
        assert_eq!(batch[0].data, b"world!");

        // Empty ring: a bounded poll reports a timeout, never an error.
        let empty = engine.recv_packet(Duration::from_millis(5)).expect("poll");
        assert!(empty.is_none());
        let empty_batch = engine.recv_batch(8).expect("drain");
        assert!(empty_batch.is_empty());
    }

    /// A torn or unknown record is dropped and the read continues
    /// (fail-open): the next good packet still arrives.
    #[test]
    fn malformed_event_records_are_skipped_fail_open() {
        let (mut engine, section) = bound(4096, 4096);
        engine.start(&EngineConfig::default()).expect("start");
        {
            let mut guard = section.lock().unwrap();
            assert!(guard.push_event(EVT_PACKET, 1, &[0u8; 4])); // torn
            assert!(guard.push_event(0xDEAD, 1, b"unknown kind")); // unknown
            assert!(guard.push_event(EVT_PACKET, 1, &encode_packet(3_000, DIR_BOTH, b"ok")));
        }
        let packet = engine
            .recv_packet(Duration::from_millis(100))
            .expect("poll")
            .expect("the good packet survives the junk before it");
        assert_eq!(packet.data, b"ok");
        assert_eq!(packet.direction, Direction::Both);
    }

    /// Injection rides the command ring: the engine's `send_packet` is
    /// readable by the kernel side byte for byte.
    #[test]
    fn injection_pushes_raw_bytes_onto_the_command_ring() {
        let (mut engine, section) = bound(4096, 4096);
        engine.start(&EngineConfig::default()).expect("start");
        section.lock().unwrap().pop_command(); // consume the start

        let frame = [0x45u8, 0x00, 0x00, 0x28];
        assert_eq!(engine.send_packet(&frame).expect("inject"), frame.len());
        let (kind, _sid, payload) = section.lock().unwrap().pop_command().expect("the inject");
        assert_eq!(kind, CMD_INJECT);
        assert_eq!(payload, frame);
    }

    /// A full command ring surfaces as `Backpressure` instead of silently
    /// losing a control command; `running` stays honest when stop cannot
    /// be delivered.
    #[test]
    fn command_ring_full_is_backpressure_not_data_loss() {
        // Command capacity == exactly one start record (16 +272 padded):
        // the start fits, the stop cannot.
        let (mut engine, section) = bound(4096, 288);
        engine.start(&cfg()).expect("start fits");
        let err = engine.stop().expect_err("stop does not fit");
        assert!(matches!(err, EngineError::Backpressure(_)), "got {err:?}");
        assert!(engine.is_running(), "the kernel never heard the stop");
        // Drain the start; a retry now succeeds.
        section.lock().unwrap().pop_command();
        engine.stop().expect("retry after draining");
        assert!(!engine.is_running());
    }

    /// Oversized filter expressions are rejected before they reach the
    /// wire, not truncated into a different rule.
    #[test]
    fn oversized_filters_are_rejected_before_the_wire() {
        let (mut engine, _section) = bound(4096, 4096);
        let cfg = EngineConfig {
            filter: Some("x".repeat(FILTER_MAX + 1)),
            ..EngineConfig::default()
        };
        let err = engine.start(&cfg).expect_err("too long");
        assert!(matches!(err, EngineError::InvalidConfig(_)), "got {err:?}");
        assert!(!engine.is_running());
    }
}
