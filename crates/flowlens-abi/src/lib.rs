//! FlowLens shared-memory ABI — the single source of truth for every byte that
//! crosses the kernel/service/client boundary (DEVELOPMENT_PLAN.md §9.2).
//!
//! Rules enforced here:
//! * `#[repr(C)]` with fixed-width integer fields only — no `usize`, no pointers.
//! * Sizes checked at compile time on **both** i686 and x86_64 (D2: 32/64-bit
//!   interop is mechanical, not a review discipline).
//! * `no_std` so the kernel workspace (workspace B) can depend on this crate
//!   without dragging in `std`.
//!
//! Deviation from the reverse-engineered reference driver (documented in
//! `docs/reverse-engineering/13-netfilter2-driver.md` §5.2): the reference packs
//! `{u32 type, u64 id, u32 len}` into 16 bytes, leaving the u64 unaligned. We
//! keep the 16-byte record header but reorder fields to `{u32, u32, u64}` so the
//! u64 is naturally aligned and the layout is sound to reference from Rust. The
//! framing stays self-describing; only the byte order inside the header differs,
//! and both ends are ours.

#![no_std]
#![forbid(unsafe_code)]

use core::mem::{align_of, size_of};

/// Wire ABI version. Bumped only on incompatible layout changes; clients whose
/// version differs are rejected with a version matrix so both sides can be
/// upgraded deliberately (DEVELOPMENT_PLAN.md §9.2).
pub const ABI_VERSION: u16 = 1;

/// Ring header magic: bytes `F L R G` in little-endian order.
pub const RING_MAGIC: u32 = 0x4752_4C46;

/// Ring kind: service → client event stream.
pub const RING_KIND_EVENTS: u32 = 0;
/// Ring kind: client → service command acknowledgements.
pub const RING_KIND_COMMANDS: u32 = 1;

/// Per-client ring header, mapped read-only into the client and read/write in
/// the service. Exactly 64 bytes so a header never straddles a cache line.
///
/// Cursors are accessed atomically by the two sides (`AtomicU64` on top of the
/// plain fields); the raw fields are plain `u64` here to keep this crate
/// `forbid(unsafe_code)` and trivially mappable.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RingHeader {
    /// [`RING_MAGIC`].
    pub magic: u32,
    /// [`ABI_VERSION`] at mapping time.
    pub abi_version: u16,
    /// `size_of::<RingHeader>()` as written; lets a newer service detect an
    /// older client that mapped a shorter header.
    pub header_size: u16,
    /// [`RING_KIND_EVENTS`] or [`RING_KIND_COMMANDS`].
    pub kind: u32,
    /// Reserved flags (0 for now).
    pub flags: u32,
    /// Payload capacity in bytes (header excluded).
    pub capacity: u64,
    /// Monotonic write cursor; written by the producer only.
    pub write_cursor: u64,
    /// Monotonic read cursor; written by the consumer only.
    pub read_cursor: u64,
    /// Records dropped because the ring was full (fail-open accounting).
    pub dropped_records: u64,
    /// Bytes dropped for the same reason.
    pub dropped_bytes: u64,
    /// Reserved for future use; must be zero.
    pub reserved: u64,
}

impl RingHeader {
    /// Build a zeroed header for a freshly mapped ring.
    pub const fn new(kind: u32, capacity: u64) -> Self {
        Self {
            magic: RING_MAGIC,
            abi_version: ABI_VERSION,
            header_size: size_of::<Self>() as u16,
            kind,
            flags: 0,
            capacity,
            write_cursor: 0,
            read_cursor: 0,
            dropped_records: 0,
            dropped_bytes: 0,
            reserved: 0,
        }
    }

    /// True when a peer mapping this header speaks the same ABI.
    pub const fn is_compatible(&self) -> bool {
        self.magic == RING_MAGIC
            && self.abi_version == ABI_VERSION
            && self.header_size as usize == size_of::<Self>()
    }
}

/// Header preceding every record in a ring: 16 bytes, u64 naturally aligned.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventRecordHeader {
    /// Producer-defined record type ([`EVT_PACKET`] on the event ring,
    /// [`CMD_*`] on the command ring).
    pub record_type: u32,
    /// Payload length in bytes; 0 is legal (header-only records).
    pub payload_len: u32,
    /// Session correlation id assigned by the service.
    pub session_id: u64,
}

impl EventRecordHeader {
    /// Total bytes a record occupies in the ring, header included.
    ///
    /// The payload is rounded up to a multiple of 8 so the **next** record
    /// header keeps its `u64 session_id` naturally aligned whatever the
    /// payload length was; `payload_len` still carries the true length, so
    /// a reader skips `span()` bytes but parses only `payload_len`.
    pub const fn span(&self) -> usize {
        record_span(self.payload_len) as usize
    }
}

/// Bytes a record with `payload_len` payload bytes occupies (`u64` wrapping
/// span), payload padded to 8-byte alignment — see [`EventRecordHeader::span`].
pub const fn record_span(payload_len: u32) -> u64 {
    let padded = (payload_len as u64 + 7) & !7;
    (size_of::<EventRecordHeader>() as u64).wrapping_add(padded)
}

// ---------------------------------------------------------------------------
// Dual-ring section schema (plan §9.2: event ring + command ring in one
// shared section, DEVELOPMENT_PLAN.md §5.4 data plane).
// ---------------------------------------------------------------------------

/// Event-ring record: a captured frame. The payload is a [`PacketRecord`]
/// followed by `packet_len` frame bytes.
pub const EVT_PACKET: u32 = 1;

/// Command-ring records (service → kernel): start/stop capture and frame
/// injection.
pub const CMD_START_CAPTURE: u32 = 1;
pub const CMD_STOP_CAPTURE: u32 = 2;
pub const CMD_INJECT: u32 = 3;

/// Wire value of `EngineConfig::mode` = `CaptureMode::HttpOnly`.
pub const MODE_HTTP_ONLY: u32 = 0;
/// Wire value of `EngineConfig::mode` = `CaptureMode::AllIp`.
pub const MODE_ALL_IP: u32 = 1;

/// Wire value of `EngineConfig::direction` = `Direction::Both`.
pub const DIR_BOTH: u32 = 0;
/// Wire value of `EngineConfig::direction` = `Direction::Inbound`.
pub const DIR_INBOUND: u32 = 1;
/// Wire value of `EngineConfig::direction` = `Direction::Outbound`.
pub const DIR_OUTBOUND: u32 = 2;

/// Largest filter expression pushed to the kernel, in bytes.
pub const FILTER_MAX: usize = 256;

/// Pairing descriptor for the dual-ring shared section: one descriptor at
/// the section start, then the event ring and the command ring it
/// describes. Both ends derive their offsets from this struct, so the
/// pairing itself is part of the ABI — neither side hard-codes where the
/// other ring lives.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SectionHeader {
    /// [`RING_MAGIC`].
    pub magic: u32,
    /// [`ABI_VERSION`] at mapping time.
    pub abi_version: u16,
    /// `size_of::<SectionHeader>()` as written.
    pub header_size: u16,
    /// Offset of the event ring's [`RingHeader`] from the section start.
    pub event_offset: u64,
    /// Payload capacity of the event ring.
    pub event_capacity: u64,
    /// Offset of the command ring's [`RingHeader`] from the section start.
    pub command_offset: u64,
    /// Payload capacity of the command ring.
    pub command_capacity: u64,
    /// Reserved flags (0 for now).
    pub flags: u32,
    /// Reserved for future use; must be zero.
    pub reserved: u32,
}

impl SectionHeader {
    /// Descriptor for a section whose event ring starts right after this
    /// header and whose command ring starts after the event ring, kept
    /// 8-byte aligned so the event ring's `RingHeader` stays aligned.
    pub const fn new(event_capacity: u64, command_capacity: u64) -> Self {
        let event_offset = size_of::<Self>() as u64;
        let event_end = event_offset + size_of::<RingHeader>() as u64 + event_capacity;
        Self {
            magic: RING_MAGIC,
            abi_version: ABI_VERSION,
            header_size: size_of::<Self>() as u16,
            event_offset,
            event_capacity,
            command_offset: (event_end + 7) & !7,
            command_capacity,
            flags: 0,
            reserved: 0,
        }
    }

    /// True when a peer reading this descriptor speaks the same ABI.
    pub const fn is_compatible(&self) -> bool {
        self.magic == RING_MAGIC
            && self.abi_version == ABI_VERSION
            && self.header_size as usize == size_of::<Self>()
    }

    /// Offset of the event ring's first record (its payload) from the
    /// section start.
    pub const fn event_payload_offset(&self) -> u64 {
        self.event_offset + size_of::<RingHeader>() as u64
    }

    /// Offset of the command ring's first record from the section start.
    pub const fn command_payload_offset(&self) -> u64 {
        self.command_offset + size_of::<RingHeader>() as u64
    }
}

/// Event-ring payload for [`EVT_PACKET`]: fixed metadata immediately
/// followed by `packet_len` captured frame bytes inside the same record.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PacketRecord {
    /// Arrival time, microseconds since Unix epoch (same meaning as
    /// `flowlens_capture::RawPacket::timestamp_micros`).
    pub timestamp_micros: i64,
    /// [`DIR_*`] value.
    pub direction: u32,
    /// Frame bytes that follow this struct; the record's `payload_len` is
    /// `size_of::<Self>() + packet_len` (padding per [`record_span`]).
    pub packet_len: u32,
}

/// Command-ring payload for [`CMD_START_CAPTURE`]: the capture request in
/// fixed-width form; the filter expression occupies the first `filter_len`
/// bytes of `filter`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StartCaptureCmd {
    /// [`MODE_*`] value.
    pub mode: u32,
    /// [`DIR_*`] value.
    pub direction: u32,
    /// Batch hint for the kernel producer.
    pub batch_size: u32,
    /// Valid prefix length of `filter`.
    pub filter_len: u32,
    /// Filter expression bytes (NUL-free; only `filter_len` count).
    pub filter: [u8; FILTER_MAX],
}

impl StartCaptureCmd {
    /// Build a command; `filter` is truncated at [`FILTER_MAX`] (callers
    /// reject longer expressions before reaching the wire).
    pub fn new(mode: u32, direction: u32, batch_size: u32, filter: &[u8]) -> Self {
        let filter_len = filter.len().min(FILTER_MAX) as u32;
        let mut cmd = Self {
            mode,
            direction,
            batch_size,
            filter_len,
            filter: [0; FILTER_MAX],
        };
        cmd.filter[..filter_len as usize].copy_from_slice(&filter[..filter_len as usize]);
        cmd
    }

    /// The valid prefix of `filter`.
    pub fn filter_bytes(&self) -> &[u8] {
        &self.filter[..self.filter_len as usize]
    }
}

// ---------------------------------------------------------------------------
// Wire codecs — the single encoding both ends compile, so the kernel's
// producer and the service's consumer can never drift (M8 W1).
// ---------------------------------------------------------------------------

impl PacketRecord {
    /// Wire size of the metadata prefix of an [`EVT_PACKET`] payload.
    pub const PREFIX_LEN: usize = core::mem::size_of::<Self>();

    /// Little-endian wire form of the metadata prefix (the frame bytes
    /// follow it in the same record payload).
    pub fn encode(&self) -> [u8; Self::PREFIX_LEN] {
        let mut out = [0u8; Self::PREFIX_LEN];
        out[0..8].copy_from_slice(&self.timestamp_micros.to_le_bytes());
        out[8..12].copy_from_slice(&self.direction.to_le_bytes());
        out[12..16].copy_from_slice(&self.packet_len.to_le_bytes());
        out
    }

    /// Split an [`EVT_PACKET`] payload into metadata and frame bytes.
    /// `None` on a torn payload or a `packet_len` that does not fit —
    /// the caller drops the record (fail-open), never guesses.
    pub fn decode_prefix(payload: &[u8]) -> Option<(Self, &[u8])> {
        if payload.len() < Self::PREFIX_LEN {
            return None;
        }
        let record = Self {
            timestamp_micros: i64::from_le_bytes(payload[0..8].try_into().ok()?),
            direction: u32::from_le_bytes(payload[8..12].try_into().ok()?),
            packet_len: u32::from_le_bytes(payload[12..16].try_into().ok()?),
        };
        let frame = payload.get(Self::PREFIX_LEN..Self::PREFIX_LEN + record.packet_len as usize)?;
        Some((record, frame))
    }
}

/// Wire size of an encoded [`StartCaptureCmd`].
pub const START_CAPTURE_CMD_LEN: usize = 16 + FILTER_MAX;

impl StartCaptureCmd {
    /// Little-endian wire form: four `u32` fields, then the fixed filter
    /// buffer (only `filter_len` bytes of it are meaningful).
    pub fn encode(&self) -> [u8; START_CAPTURE_CMD_LEN] {
        let mut out = [0u8; START_CAPTURE_CMD_LEN];
        out[0..4].copy_from_slice(&self.mode.to_le_bytes());
        out[4..8].copy_from_slice(&self.direction.to_le_bytes());
        out[8..12].copy_from_slice(&self.batch_size.to_le_bytes());
        out[12..16].copy_from_slice(&self.filter_len.to_le_bytes());
        out[16..].copy_from_slice(&self.filter);
        out
    }

    /// Decode the wire form; rejects torn buffers and a `filter_len` that
    /// runs past the payload (the caller drops the command instead of
    /// executing a truncated rule).
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < 16 {
            return None;
        }
        let filter_len = u32::from_le_bytes(bytes[12..16].try_into().ok()?) as usize;
        if filter_len > FILTER_MAX || bytes.len() < 16 + filter_len {
            return None;
        }
        let mut filter = [0u8; FILTER_MAX];
        filter[..filter_len].copy_from_slice(&bytes[16..16 + filter_len]);
        Some(Self {
            mode: u32::from_le_bytes(bytes[0..4].try_into().ok()?),
            direction: u32::from_le_bytes(bytes[4..8].try_into().ok()?),
            batch_size: u32::from_le_bytes(bytes[8..12].try_into().ok()?),
            filter_len: filter_len as u32,
            filter,
        })
    }
}

// ---------------------------------------------------------------------------
// Device contract: how the service opens the driver and maps the section
// (behavior contract only — numbers and names, no shared code, plan §1.4).
// ---------------------------------------------------------------------------

/// Win32 path of the FlowLens WFP device. The driver creates the matching
/// `\Device\` + `\DosDevices\` pair from [`DEVICE_NT_PATH`] /
/// [`DEVICE_DOS_LINK_PATH`]; all three stay in one place so the two ends
/// cannot disagree about the name.
pub const DEVICE_WIN32_PATH: &str = r"\\.\flowlens-wfp";
/// Kernel-mode device name the driver creates (`IoCreateDevice`).
pub const DEVICE_NT_PATH: &str = r"\Device\flowlens-wfp";
/// Symbolic link the driver creates (`IoCreateSymbolicLink`).
pub const DEVICE_DOS_LINK_PATH: &str = r"\DosDevices\flowlens-wfp";

/// Device type for our IOCTLs — the same device class as the interop
/// spec's device (§1.1/§3 of the RE contract; numbers only).
pub const FILE_DEVICE_FLOWLENS: u32 = 0x22;

/// `CTL_CODE(FILE_DEVICE_FLOWLENS, function, METHOD_BUFFERED, FILE_ANY_ACCESS)`:
/// `DeviceType << 16 | Access << 14 | Function << 2 | Method`, with access
/// and method both zero.
pub const fn ctl_code(function: u32) -> u32 {
    (FILE_DEVICE_FLOWLENS << 16) | (function << 2)
}

/// IOCTL: map the dual-ring section into the calling process. Buffered;
/// output is one [`SectionInfo`]. Uses the interop spec's mapping-call
/// function slot (RE §3.2: `0x220198`).
pub const IOCTL_GET_SECTION: u32 = ctl_code(0x66);

/// Output of [`IOCTL_GET_SECTION`]: where the section lives in the
/// *calling* process's address space (the driver maps the pages into the
/// client on this call, RE §5.1).
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SectionInfo {
    /// Base address of the dual-ring section in the caller.
    pub section_va: u64,
    /// Total size of the section in bytes.
    pub section_size: u64,
}

/// Default event-ring payload capacity: the interop spec's ring1 geometry
/// (RE §5.1: 6,553,600 bytes).
pub const EVENT_RING_SIZE: u64 = 0x64_0000;
/// Default command-ring payload capacity (RE §5.1: 262,144 bytes).
pub const COMMAND_RING_SIZE: u64 = 0x4_0000;

impl SectionHeader {
    /// Total section bytes this descriptor describes: descriptor +
    /// event ring + aligned command ring + command ring payload.
    pub const fn section_size(&self) -> u64 {
        self.command_offset + size_of::<RingHeader>() as u64 + self.command_capacity
    }
}

// Compile-time layout guarantees. These fire on both i686-pc-windows-msvc and
// x86_64-pc-windows-msvc, which is how D2 (32/64-bit interop) is enforced.
const _: () = assert!(size_of::<RingHeader>() == 64);
const _: () = assert!(align_of::<RingHeader>() == 8);
const _: () = assert!(size_of::<EventRecordHeader>() == 16);
const _: () = assert!(align_of::<EventRecordHeader>() == 8);
const _: () = assert!(size_of::<SectionHeader>() == 48);
const _: () = assert!(align_of::<SectionHeader>() == 8);
const _: () = assert!(size_of::<PacketRecord>() == 16);
const _: () = assert!(align_of::<PacketRecord>() == 8);
const _: () = assert!(size_of::<StartCaptureCmd>() == 272);
const _: () = assert!(align_of::<StartCaptureCmd>() == 4);
// Section layout math: descriptor -> event ring -> (aligned) command ring.
const _: () = assert!(SectionHeader::new(1 << 20, 4096).event_offset == 48);
const _: () = assert!(SectionHeader::new(1 << 20, 4096).command_offset == 48 + 64 + (1 << 20));
const _: () = assert!(SectionHeader::new(1, 1).command_offset % 8 == 0);
const _: () = assert!(size_of::<SectionInfo>() == 16);
const _: () = assert!(align_of::<SectionInfo>() == 8);
// The IOCTL code matches the interop spec's mapping-call slot: device
// 0x22, function 0x66, METHOD_BUFFERED (RE §3.2's0x220198).
const _: () = assert!(IOCTL_GET_SECTION == 0x22_0198);
// Default section geometry: descriptor + event ring + aligned command ring.
const _: () = assert!(
    SectionHeader::new(EVENT_RING_SIZE, COMMAND_RING_SIZE).section_size()
        == SectionHeader::new(EVENT_RING_SIZE, COMMAND_RING_SIZE).command_offset
            + 64
            + COMMAND_RING_SIZE
);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_is_self_describing_and_compatible() {
        let h = RingHeader::new(RING_KIND_EVENTS, 1 << 20);
        assert_eq!(h.header_size as usize, size_of::<RingHeader>());
        assert!(h.is_compatible());
    }

    #[test]
    fn version_mismatch_is_detected() {
        let mut h = RingHeader::new(RING_KIND_COMMANDS, 4096);
        h.abi_version = ABI_VERSION + 1;
        assert!(!h.is_compatible());
        h.abi_version = ABI_VERSION;
        h.magic = 0;
        assert!(!h.is_compatible());
    }

    #[test]
    fn record_span_matches_header_span() {
        let h = EventRecordHeader {
            record_type: 7,
            payload_len: 100,
            session_id: 42,
        };
        assert_eq!(h.span() as u64, record_span(100));
        assert_eq!(record_span(0), 16);
    }

    /// Records must keep the next header's `u64` 8-byte aligned whatever
    /// the payload length was — otherwise `session_id` lands unaligned on
    /// every record after an odd-sized one.
    #[test]
    fn record_spans_keep_eight_byte_alignment() {
        assert_eq!(record_span(0), 16);
        assert_eq!(record_span(1), 24); // padded
        assert_eq!(record_span(8), 24);
        assert_eq!(record_span(9), 32);
        let mut cursor = 0u64; // section payload starts 8-aligned (48 + 64)
        for len in [0u32, 1, 7, 8, 100, 13, 256] {
            cursor += record_span(len);
            assert_eq!(cursor % 8, 0, "cursor after a {len}-byte payload");
        }
    }

    /// The descriptor places both rings relative to itself, so the pairing
    /// survives any mapper that only knows the descriptor.
    #[test]
    fn section_header_pairs_both_rings() {
        let s = SectionHeader::new(4096, 512);
        assert!(s.is_compatible());
        assert_eq!(s.event_offset as usize, size_of::<SectionHeader>());
        assert_eq!(s.event_payload_offset(), s.event_offset + 64);
        assert_eq!(s.command_offset % 8, 0);
        assert_eq!(s.command_payload_offset(), s.command_offset + 64);
        assert!(s.command_offset >= s.event_payload_offset() + 4096);

        let mut bad = s;
        bad.abi_version = ABI_VERSION + 1;
        assert!(!bad.is_compatible());
        bad = s;
        bad.header_size = 0;
        assert!(!bad.is_compatible());
    }

    /// The start command carries the filter as a fixed-width prefix and
    /// never grows past the schema's limit.
    #[test]
    fn start_capture_cmd_carries_the_filter_prefix() {
        let cmd = StartCaptureCmd::new(MODE_ALL_IP, DIR_OUTBOUND, 256, b"tcp port 443");
        assert_eq!(cmd.mode, MODE_ALL_IP);
        assert_eq!(cmd.direction, DIR_OUTBOUND);
        assert_eq!(cmd.batch_size, 256);
        assert_eq!(cmd.filter_bytes(), b"tcp port 443");

        // no_std test target: a plain array, no `vec!`.
        let long = [b'x'; FILTER_MAX + 10];
        let truncated = StartCaptureCmd::new(MODE_HTTP_ONLY, DIR_BOTH, 64, &long);
        assert_eq!(truncated.filter_len as usize, FILTER_MAX);
        assert_eq!(truncated.filter_bytes().len(), FILTER_MAX);
    }

    /// One wire codec for both ends: a packet payload round-trips through
    /// [`PacketRecord::encode`] / [`PacketRecord::decode_prefix`] and torn
    /// payloads are rejected instead of guessed.
    #[test]
    fn packet_record_codec_roundtrips_and_rejects_torn_payloads() {
        let meta = PacketRecord {
            timestamp_micros: 1_234_567,
            direction: DIR_INBOUND,
            packet_len: 5,
        };
        let mut payload = [0u8; PacketRecord::PREFIX_LEN + 5];
        payload[..PacketRecord::PREFIX_LEN].copy_from_slice(&meta.encode());
        payload[PacketRecord::PREFIX_LEN..].copy_from_slice(b"hello");

        let (got, frame) = PacketRecord::decode_prefix(&payload).expect("decodes");
        assert_eq!(got, meta);
        assert_eq!(frame, b"hello");

        // The frame claims5 bytes but only4 are there: reject.
        assert!(PacketRecord::decode_prefix(&payload[..payload.len() - 1]).is_none());
        // Shorter than the metadata prefix: reject.
        assert!(PacketRecord::decode_prefix(&[0u8; 8]).is_none());
    }

    /// The start command round-trips; a `filter_len` that runs past the
    /// buffer is a torn command, never a truncated rule.
    #[test]
    fn start_capture_cmd_codec_roundtrips_and_rejects_torn_commands() {
        let cmd = StartCaptureCmd::new(MODE_HTTP_ONLY, DIR_BOTH, 256, b"udp port 53");
        let wire = cmd.encode();
        assert_eq!(wire.len(), START_CAPTURE_CMD_LEN);

        let back = StartCaptureCmd::decode(&wire).expect("decodes");
        assert_eq!(back.mode, cmd.mode);
        assert_eq!(back.direction, cmd.direction);
        assert_eq!(back.batch_size, cmd.batch_size);
        assert_eq!(back.filter_bytes(), b"udp port 53");

        let mut bad = wire;
        bad[12..16].copy_from_slice(&((FILTER_MAX as u32) + 1).to_le_bytes());
        assert!(StartCaptureCmd::decode(&bad).is_none());
        assert!(StartCaptureCmd::decode(&[0u8; 8]).is_none());
    }

    /// The three device names and the IOCTL are one contract: the service
    /// opens `\\.\X` exactly where the driver's `\DosDevices\X` symlink
    /// lands, and the mapping IOCTL keeps the spec's function slot.
    #[test]
    fn device_contract_names_and_ioctl_stay_consistent() {
        assert!(DEVICE_WIN32_PATH.starts_with(r"\\.\"));
        assert_eq!(
            &DEVICE_DOS_LINK_PATH[r"\DosDevices\".len()..],
            &DEVICE_WIN32_PATH[4..]
        );
        assert_eq!(
            &DEVICE_NT_PATH[r"\Device\".len()..],
            &DEVICE_WIN32_PATH[4..]
        );
        assert_eq!(IOCTL_GET_SECTION, 0x22_0198);
        assert_eq!(ctl_code(0x66), 0x22_0198);
    }
}
