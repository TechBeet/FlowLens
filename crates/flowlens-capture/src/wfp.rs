//! User-mode WFP engine (M8 W1): the `Engine` half that talks to the
//! kernel through the dual-ring section instead of a driver ioctl.
//!
//! Two ways to bind, one set of cursor rules:
//!
//! * [`WfpEngine::bind`] — an in-process [`SharedSection`] (tests play the
//!   kernel side; no device needed);
//! * [`WfpEngine::open_device`] — opens `\\.\flowlens-wfp`, maps the
//!   section the driver hands out (RE §5.1) and waits on cursor
//!   notifications instead of polling (RE §4.2).
//!
//! Control rides the **command** ring (start/stop/inject, plus a doorbell
//! write when a real device is bound, RE §4.3) and packets come off the
//! **event** ring, so the round trip — open ring, send command, receive
//! packet, close ring — is fully testable before the driver loads.

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use flowlens_abi::{
    record_span, FlowAttrRecord, PacketRecord, StartCaptureCmd, CMD_INJECT, CMD_PUSH_RULE,
    CMD_START_CAPTURE, CMD_STOP_CAPTURE, DIR_BOTH, DIR_INBOUND, DIR_OUTBOUND, EVT_FLOW_ATTR,
    EVT_PACKET, FILTER_MAX, MODE_ALL_IP, MODE_HTTP_ONLY,
};

use crate::device::WfpDevice;
use crate::engine::{CaptureMode, Direction, Engine, EngineConfig, EngineError, RawPacket};
use crate::ring::SharedSection;

/// How long [`WfpEngine::recv_batch`] waits for the *first* record before
/// reporting a timeout. With a real device this is spent waiting on the
/// cursor notification; on a mock section the engine polls.
const BATCH_WAIT: Duration = Duration::from_millis(100);
/// Bound on the undrained attribution queue (M8 W2): if the consumer
/// stalls, shed the oldest records instead of growing without limit.
const FLOW_ATTR_QUEUE_MAX: usize = 512;

/// The WFP capture backend behind the `Engine` trait.
#[derive(Default)]
pub struct WfpEngine {
    section: Option<Arc<Mutex<SharedSection>>>,
    /// Present only after [`Self::open_device`]; drives the waits.
    device: Option<WfpDevice>,
    running: bool,
    /// `EVT_FLOW_ATTR` records picked up while receiving (M8 W2), handed
    /// to the core loop through [`Engine::drain_flow_attrs`]. Bounded:
    /// the oldest record goes first when the consumer stalls.
    flow_attrs: Vec<FlowAttrRecord>,
}

impl WfpEngine {
    pub fn new() -> Self {
        Self::default()
    }

    /// Bind an in-process dual-ring section (tests play the kernel side;
    /// W1's device path uses [`Self::open_device`] instead).
    ///
    /// Rejects a section whose descriptor or ring headers do not agree —
    /// a mapped view that fails this check must never receive a cursor
    /// write.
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

    /// Open the real device and bind the section it maps into this
    /// process (`IOCTL_GET_SECTION`, RE §5.1). Without a loaded driver
    /// this is [`EngineError::DeviceNotFound`] — the CI path — and an
    /// explicitly bound mock section keeps working.
    pub fn open_device(&mut self) -> Result<(), EngineError> {
        if self.running {
            return Err(EngineError::AlreadyRunning);
        }
        let device = WfpDevice::open()?;
        let info = device.map_section()?;
        // SAFETY: the driver mapped `section_size` bytes at `section_va`
        // into THIS process for the life of the handle (RE §5.1), and
        // `from_mapped` re-validates every header before a cursor moves.
        let section = unsafe {
            SharedSection::from_mapped(info.section_va as usize as *mut u8, info.section_size)
        }
        .map_err(EngineError::Driver)?;
        self.section = Some(Arc::new(Mutex::new(section)));
        self.device = Some(device);
        Ok(())
    }

    fn section(&self) -> Result<&Arc<Mutex<SharedSection>>, EngineError> {
        self.section.as_ref().ok_or_else(|| {
            EngineError::DeviceNotFound(
                "flowlens-wfp is not bound (M8 W1): open_device() or bind() a dual-ring section first"
                    .into(),
            )
        })
    }

    /// Append one command record and, when a real device is bound, ring
    /// the doorbell with the record's span (RE §4.3: the write carries the
    /// total length, the bytes already live in the ring).
    fn push_command(&self, record_type: u32, payload: &[u8]) -> Result<(), EngineError> {
        let span = {
            let mut guard = self.section()?.lock().unwrap_or_else(|e| e.into_inner());
            if !guard.push_command(record_type, 0, payload) {
                return Err(EngineError::Backpressure(
                    "command ring is full: control command not delivered".into(),
                ));
            }
            record_span(payload.len() as u32)
        };
        if let Some(device) = &self.device {
            // A failed doorbell leaves the record in the ring; the kernel
            // validates command lengths against what it can consume (RE
            // §4.3) and reports the consumed count, so a stale record is
            // rejected there rather than executed twice.
            device.notify_commands(span as u32)?;
        }
        Ok(())
    }

    /// Push one rule down the command ring (`CMD_PUSH_RULE`, plan §5.4
    /// item 3): the kernel store installs it and matches below the
    /// service. Returns the encoded wire size (always
    /// [`flowlens_abi::RULE_SPEC_LEN`]) — a full kernel store drops the
    /// rule on its side (fail-open), so success here means "handed over",
    /// not "installed".
    pub fn push_rule(&self, rule: &flowlens_abi::RuleSpec) -> Result<usize, EngineError> {
        if !self.running {
            return Err(EngineError::NotRunning);
        }
        let wire = rule.encode();
        self.push_command(CMD_PUSH_RULE, &wire)?;
        Ok(wire.len())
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

/// Decode an [`EVT_PACKET`] payload through the shared wire codec:
/// [`PacketRecord`] metadata followed by `packet_len` frame bytes.
/// `None` for a torn record or an unknown direction — the caller drops it
/// and keeps reading (fail-open).
fn parse_packet_payload(payload: &[u8]) -> Option<RawPacket> {
    let (meta, frame) = PacketRecord::decode_prefix(payload)?;
    let direction = direction_from_wire(meta.direction)?;
    Some(RawPacket {
        timestamp_micros: meta.timestamp_micros,
        direction,
        data: frame.to_vec(),
    })
}

/// Encode an [`EVT_PACKET`] payload (the kernel producer's side; tests
/// play that role today) through the same wire codec.
#[cfg(test)]
fn encode_packet(timestamp_micros: i64, direction: u32, frame: &[u8]) -> Vec<u8> {
    let meta = PacketRecord {
        timestamp_micros,
        direction,
        packet_len: frame.len() as u32,
    };
    let mut out = Vec::with_capacity(PacketRecord::PREFIX_LEN + frame.len());
    out.extend_from_slice(&meta.encode());
    out.extend_from_slice(frame);
    out
}

/// Pop every available event record into `out` (up to `max`), decoding
/// `EVT_FLOW_ATTR` into `attrs` and skipping unknown kinds and torn
/// payloads — fail-open, cursor still advances.
fn drain_into(
    section: &Arc<Mutex<SharedSection>>,
    out: &mut Vec<RawPacket>,
    attrs: &mut Vec<FlowAttrRecord>,
    max: usize,
) {
    let mut guard = section.lock().unwrap_or_else(|e| e.into_inner());
    while out.len() < max {
        match guard.pop_event() {
            None => break,
            Some((record_type, _session_id, payload)) => {
                if record_type == EVT_FLOW_ATTR {
                    // M8 W2: attribution rides the same ring; decode or
                    // drop (torn payload), never block the packet path.
                    if let Some(record) = FlowAttrRecord::decode(&payload) {
                        if attrs.len() >= FLOW_ATTR_QUEUE_MAX {
                            attrs.remove(0); // shed the oldest, keep freshest
                        }
                        attrs.push(record);
                    }
                    continue;
                }
                if record_type != EVT_PACKET {
                    continue; // forward-compatible: unknown kinds are skipped
                }
                if let Some(packet) = parse_packet_payload(&payload) {
                    out.push(packet);
                }
            }
        }
    }
}

/// Pop at most one event record.
fn take_packet(
    section: &Arc<Mutex<SharedSection>>,
    attrs: &mut Vec<FlowAttrRecord>,
) -> Option<RawPacket> {
    let mut out = Vec::with_capacity(1);
    drain_into(section, &mut out, attrs, 1);
    out.pop()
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
        let _ = section; // bound check only; the push re-resolves it
        self.push_command(CMD_START_CAPTURE, &cmd.encode())?;
        self.running = true;
        Ok(())
    }

    fn stop(&mut self) -> Result<(), EngineError> {
        if !self.running {
            return Err(EngineError::NotRunning);
        }
        // If the stop command cannot be delivered, `running` stays true:
        // the kernel never heard it, and control state must not lie
        // (fail-open goes to the packet path, not to control state).
        self.push_command(CMD_STOP_CAPTURE, &[])?;
        self.running = false;
        Ok(())
    }

    fn is_running(&self) -> bool {
        self.running
    }

    fn drain_flow_attrs(&mut self) -> Vec<FlowAttrRecord> {
        std::mem::take(&mut self.flow_attrs)
    }

    fn recv_packet(&mut self, timeout: Duration) -> Result<Option<RawPacket>, EngineError> {
        if !self.running {
            return Err(EngineError::NotRunning);
        }
        let section = self.section()?.clone();
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(packet) = take_packet(&section, &mut self.flow_attrs) {
                return Ok(Some(packet));
            }
            if let Some(device) = &self.device {
                // Real device: sleep until the next cursor notification
                // (RE §4.2) instead of polling the ring.
                let remaining = deadline.saturating_duration_since(Instant::now());
                match device.read_cursor(remaining)? {
                    None => return Ok(None),
                    Some(_) => continue, // cursor advanced: look again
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
            drain_into(&section, &mut out, &mut self.flow_attrs, max);
            // Deliver as soon as anything arrived (the core loop absorbs
            // per-packet calls, same reasoning as the WinDivert backend);
            // an empty batch after the wait budget means "timed out".
            if !out.is_empty() || out.len() >= max || max == 0 || Instant::now() >= deadline {
                break;
            }
            if let Some(device) = &self.device {
                let remaining = deadline.saturating_duration_since(Instant::now());
                match device.read_cursor(remaining)? {
                    None => break,
                    Some(_) => continue,
                }
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        Ok(out)
    }

    fn send_packet(&self, bytes: &[u8]) -> Result<usize, EngineError> {
        if !self.running {
            return Err(EngineError::NotRunning);
        }
        self.push_command(CMD_INJECT, bytes)?;
        Ok(bytes.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flowlens_abi::CMD_STOP_CAPTURE;

    /// `EVT_FLOW_ATTR` records ride the same ring as packets: receiving
    /// collects them, [`Engine::drain_flow_attrs`] hands them over once
    /// (M8 W2 — the kernel callout's output must not be skipped).
    #[test]
    fn flow_attr_records_are_collected_and_drained_once() {
        let (mut engine, section) = bound(4096, 512);
        engine.start(&EngineConfig::default()).expect("start");

        let record = FlowAttrRecord {
            local_addr: 0x0100_007F,
            local_port: 51_201,
            _pad0: 0,
            remote_addr: 0x0B0A_020A,
            remote_port: 443,
            _pad1: 0,
            pid: 4242,
        };
        assert!(
            section
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .push_event(EVT_FLOW_ATTR, 0, &record.encode()),
            "ring has space"
        );

        // The receive path picks the record up even though no packet
        // arrives (the timeout path drains the ring on the way out).
        let _ = engine.recv_packet(Duration::from_millis(50));

        let drained = engine.drain_flow_attrs();
        assert_eq!(drained, vec![record], "decoded, not dropped");
        assert!(
            engine.drain_flow_attrs().is_empty(),
            "a drain hands the queue over exactly once"
        );
        engine.stop().expect("stop");
    }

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

    /// Without the driver loaded (the CI machine), `open_device` fails
    /// with `DeviceNotFound`; a dev box that ran the G0 load script
    /// simply succeeds instead — both are honest outcomes.
    #[test]
    fn open_device_reports_the_missing_driver() {
        let mut engine = WfpEngine::new();
        match engine.open_device() {
            Err(EngineError::DeviceNotFound(msg)) => {
                assert!(
                    msg.contains("flowlens-wfp") || msg.contains("device"),
                    "got {msg}"
                );
            }
            Ok(()) => {} // the M8 W1 driver is loaded on this machine
            Err(other) => panic!("expected DeviceNotFound, got {other:?}"),
        }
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
        let cmd = StartCaptureCmd::decode(&payload).expect("wire form decodes");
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
