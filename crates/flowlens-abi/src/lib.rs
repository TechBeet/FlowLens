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
    /// section start. Saturating for the same reason as
    /// [`Self::section_size`]: validation turns the saturation into a
    /// rejection instead of a panic.
    pub const fn event_payload_offset(&self) -> u64 {
        (self.event_offset).saturating_add(size_of::<RingHeader>() as u64)
    }

    /// Offset of the command ring's first record from the section start
    /// (saturating, see [`Self::event_payload_offset`]).
    pub const fn command_payload_offset(&self) -> u64 {
        self.command_offset
            .saturating_add(size_of::<RingHeader>() as u64)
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

/// Parts of the FlowLens callout key GUID (`guiddef.h` layout: `data1`
/// big-endian first, then `data2`/`data3`, then the8 raw bytes).
///
/// One key, two halves: the driver registers its classify function under
/// it with `FwpsCalloutRegister0`, and the service adds the matching
/// `FWPM_CALLOUT0` with `FwpmCalloutAdd0` (flowlens-capture `wfp_regs`).
/// A drift between the halves silently detaches every filter from the
/// callout, so both sides compile from this constant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GuidParts {
    /// First4 bytes of the GUID, host order.
    pub data1: u32,
    /// Next2 bytes, host order.
    pub data2: u16,
    /// Next2 bytes, host order.
    pub data3: u16,
    /// The remaining8 bytes, in GUID order.
    pub data4: [u8; 8],
}

/// The FlowLens attribution callout key (W2): `ALE_FLOW_ESTABLISHED`
/// classification is registered under exactly this GUID on both sides.
pub const FLOWLENS_CALLOUT_KEY: GuidParts = GuidParts {
    data1: 0x5a1c_9e07,
    data2: 0x4b3d,
    data3: 0x4f62,
    data4: [0x8a, 0x71, 0xc0, 0x3d, 0x9f, 0x2e, 0x6b, 0x14],
};

/// Packet-capture callout key, inbound direction (M8 P1: the WFP
/// backend's packet source). One key per direction because a
/// `FWPM_CALLOUT0` object is bound to a single layer — inbound and
/// outbound `IPPACKET_V4` each need their own object. Both sides
/// compile these (kernel `FwpsCalloutRegister0`, service
/// `FwpmCalloutAdd0`), same contract as [`FLOWLENS_CALLOUT_KEY`].
pub const FLOWLENS_PACKET_CALLOUT_KEY_INBOUND: GuidParts = GuidParts {
    data1: 0x5a1c_9e08,
    data2: 0x4b3d,
    data3: 0x4f62,
    data4: [0x8a, 0x71, 0xc0, 0x3d, 0x9f, 0x2e, 0x6b, 0x14],
};

/// Packet-capture callout key, outbound direction (see
/// [`FLOWLENS_PACKET_CALLOUT_KEY_INBOUND`]).
pub const FLOWLENS_PACKET_CALLOUT_KEY_OUTBOUND: GuidParts = GuidParts {
    data1: 0x5a1c_9e09,
    data2: 0x4b3d,
    data3: 0x4f62,
    data4: [0x8a, 0x71, 0xc0, 0x3d, 0x9f, 0x2e, 0x6b, 0x14],
};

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
    ///
    /// Saturating: a foreign descriptor with `command_offset` near
    /// `u64::MAX` must yield a huge (rejected) size, not a debug-build
    /// overflow panic — the W3 fuzz harness feeds descriptors raw.
    pub const fn section_size(&self) -> u64 {
        self.command_offset
            .saturating_add(size_of::<RingHeader>() as u64)
            .saturating_add(self.command_capacity)
    }
}

// ---------------------------------------------------------------------------
// W2 schema: ALE flow attribution (kernel -> service) and rule push-down
// (service -> kernel). Both are wire records on the dual rings above.
// ---------------------------------------------------------------------------

/// Event-ring record: ALE flow attribution — the M8 primary source for
/// process attribution once the WFP callout runs (plan §5.4 item 4; the
/// three-tier chain is flow context → ETW → table).
pub const EVT_FLOW_ATTR: u32 = 2;

/// Command-ring record: push a kernel-side rule (plan §5.4: protocol/
/// port/PID/path/SID matching below the service, RE §6.4 behavior).
pub const CMD_PUSH_RULE: u32 = 4;

/// Payload of [`EVT_FLOW_ATTR`]: the flow's endpoints plus the owning
/// process, as delivered by the `ALE_FLOW_ESTABLISHED` classify (fixed
/// values `IP_LOCAL_ADDRESS`/`IP_LOCAL_PORT`/`IP_REMOTE_ADDRESS`/
/// `IP_REMOTE_PORT` and the `processId` metadata field).
///
/// Addresses keep WFP's `UINT32` form (network-order bytes in a little-
/// endian word, the same convention as the MIB owner table) and ports
/// keep WFP's host-order `UINT16`; the user-mode side converts both.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlowAttrRecord {
    /// Local (side of the owning process) IPv4 address, WFP form.
    pub local_addr: u32,
    /// Local port, host order.
    pub local_port: u16,
    /// Padding for the following `u32` (must be zero).
    pub _pad0: u16,
    /// Remote IPv4 address, WFP form.
    pub remote_addr: u32,
    /// Remote port, host order.
    pub remote_port: u16,
    /// Padding for the following `u32` (must be zero).
    pub _pad1: u16,
    /// Owning process id (`FWPS_METADATA_FIELD_PROCESS_ID`).
    pub pid: u32,
}

impl FlowAttrRecord {
    /// Wire size of the fixed part (the record payload is exactly this).
    pub const LEN: usize = 20;

    /// Little-endian wire form.
    pub fn encode(&self) -> [u8; Self::LEN] {
        let mut out = [0u8; Self::LEN];
        out[0..4].copy_from_slice(&self.local_addr.to_le_bytes());
        out[4..6].copy_from_slice(&self.local_port.to_le_bytes());
        out[8..12].copy_from_slice(&self.remote_addr.to_le_bytes());
        out[12..14].copy_from_slice(&self.remote_port.to_le_bytes());
        out[16..20].copy_from_slice(&self.pid.to_le_bytes());
        out
    }

    /// Decode the wire form; `None` for a torn record (the caller drops
    /// it, fail-open — never guesses an owner).
    pub fn decode(payload: &[u8]) -> Option<Self> {
        if payload.len() < Self::LEN {
            return None;
        }
        Some(Self {
            local_addr: u32::from_le_bytes(payload[0..4].try_into().ok()?),
            local_port: u16::from_le_bytes(payload[4..6].try_into().ok()?),
            _pad0: 0,
            remote_addr: u32::from_le_bytes(payload[8..12].try_into().ok()?),
            remote_port: u16::from_le_bytes(payload[12..14].try_into().ok()?),
            _pad1: 0,
            pid: u32::from_le_bytes(payload[16..20].try_into().ok()?),
        })
    }
}

/// Ports outside any rule: the full range means "do not match this
/// field" (the encoder writes it for fields a rule does not care about).
pub const PORT_ANY_MIN: u16 = 0;
/// See [`PORT_ANY_MIN`].
pub const PORT_ANY_MAX: u16 = u16::MAX;
/// Protocol wildcard ([`RuleSpec::matches`]).
pub const PROTOCOL_ANY: u32 = 0;
/// Process wildcard ([`RuleSpec::matches`]).
pub const PID_ANY: u32 = 0;

/// Longest process-path suffix a rule can carry (bytes).
pub const RULE_PATH_MAX: usize = 256;
/// Longest SID (string form) a rule can carry (bytes).
pub const RULE_SID_MAX: usize = 128;

/// Payload of [`CMD_PUSH_RULE`]: fixed-width like every other wire
/// structure — the path and SID live in their own buffers with the valid
/// prefix lengths in `path_len`/`sid_len`.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleSpec {
    /// Service-assigned rule id (echoed in accounting/logs).
    pub rule_id: u32,
    /// [`PROTOCOL_ANY`] or an IP protocol number (6 = TCP, 17 = UDP).
    pub protocol: u32,
    /// Inclusive source-port range; the full range = any field value.
    pub sport_min: u16,
    /// See `sport_min`.
    pub sport_max: u16,
    /// Inclusive destination-port range; the full range = any.
    pub dport_min: u16,
    /// See `dport_min`.
    pub dport_max: u16,
    /// [`PID_ANY`] or the owning process id.
    pub pid: u32,
    /// Valid bytes of `path`.
    pub path_len: u16,
    /// Valid bytes of `sid`.
    pub sid_len: u16,
    /// Process-path suffix the flow's path must end with.
    pub path: [u8; RULE_PATH_MAX],
    /// User SID in string form (`S-1-5-...`), exact match.
    pub sid: [u8; RULE_SID_MAX],
}

/// Encoded size of a [`RuleSpec`] record payload.
pub const RULE_SPEC_LEN: usize = 24 + RULE_PATH_MAX + RULE_SID_MAX;

impl RuleSpec {
    /// A rule that matches every flow (every field wildcard) — also the
    /// zeroed state a fresh device extension starts from.
    pub const ANY: Self = Self {
        rule_id: 0,
        protocol: PROTOCOL_ANY,
        sport_min: PORT_ANY_MIN,
        sport_max: PORT_ANY_MAX,
        dport_min: PORT_ANY_MIN,
        dport_max: PORT_ANY_MAX,
        pid: PID_ANY,
        path_len: 0,
        sid_len: 0,
        path: [0; RULE_PATH_MAX],
        sid: [0; RULE_SID_MAX],
    };

    /// Little-endian wire form: fixed prefix, then the path buffer, then
    /// the SID buffer (always the full fixed size; validity is per length).
    pub fn encode(&self) -> [u8; RULE_SPEC_LEN] {
        let mut out = [0u8; RULE_SPEC_LEN];
        out[0..4].copy_from_slice(&self.rule_id.to_le_bytes());
        out[4..8].copy_from_slice(&self.protocol.to_le_bytes());
        out[8..10].copy_from_slice(&self.sport_min.to_le_bytes());
        out[10..12].copy_from_slice(&self.sport_max.to_le_bytes());
        out[12..14].copy_from_slice(&self.dport_min.to_le_bytes());
        out[14..16].copy_from_slice(&self.dport_max.to_le_bytes());
        out[16..20].copy_from_slice(&self.pid.to_le_bytes());
        out[20..22].copy_from_slice(&self.path_len.to_le_bytes());
        out[22..24].copy_from_slice(&self.sid_len.to_le_bytes());
        out[24..24 + RULE_PATH_MAX].copy_from_slice(&self.path);
        out[24 + RULE_PATH_MAX..].copy_from_slice(&self.sid);
        out
    }

    /// Decode the wire form; `None` when the buffer is torn or the
    /// declared lengths exceed their buffers (a truncated rule is never
    /// partially installed).
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        if bytes.len() < RULE_SPEC_LEN {
            return None;
        }
        let path_len = u16::from_le_bytes(bytes[20..22].try_into().ok()?) as usize;
        let sid_len = u16::from_le_bytes(bytes[22..24].try_into().ok()?) as usize;
        if path_len > RULE_PATH_MAX || sid_len > RULE_SID_MAX {
            return None;
        }
        let mut path = [0u8; RULE_PATH_MAX];
        path.copy_from_slice(&bytes[24..24 + RULE_PATH_MAX]);
        let mut sid = [0u8; RULE_SID_MAX];
        sid.copy_from_slice(&bytes[24 + RULE_PATH_MAX..24 + RULE_PATH_MAX + RULE_SID_MAX]);
        Some(Self {
            rule_id: u32::from_le_bytes(bytes[0..4].try_into().ok()?),
            protocol: u32::from_le_bytes(bytes[4..8].try_into().ok()?),
            sport_min: u16::from_le_bytes(bytes[8..10].try_into().ok()?),
            sport_max: u16::from_le_bytes(bytes[10..12].try_into().ok()?),
            dport_min: u16::from_le_bytes(bytes[12..14].try_into().ok()?),
            dport_max: u16::from_le_bytes(bytes[14..16].try_into().ok()?),
            pid: u32::from_le_bytes(bytes[16..20].try_into().ok()?),
            path_len: path_len as u16,
            sid_len: sid_len as u16,
            path,
            sid,
        })
    }
}

/// What the kernel matcher sees about one flow (plan §5.4 rule
/// push-down): enough to evaluate every [`RuleSpec`] field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowKey<'a> {
    /// IP protocol (6 = TCP, 17 = UDP).
    pub protocol: u32,
    /// Source port, host order.
    pub sport: u16,
    /// Destination port, host order.
    pub dport: u16,
    /// Owning process id.
    pub pid: u32,
    /// Process image path (None = unknown; a path rule then cannot match).
    pub path: Option<&'a [u8]>,
    /// User SID in string form (None = unknown).
    pub sid: Option<&'a [u8]>,
}

impl RuleSpec {
    /// The kernel-side predicate — the single definition both ends test
    /// against (plan §5.4: matching lives below the service, so the
    /// user-mode encoder and the kernel evaluator cannot drift).
    ///
    /// Semantics: a full port range, [`PROTOCOL_ANY`] or [`PID_ANY`]
    /// never constrain their field; `path` matches when the flow's path
    /// *ends with* the rule's path bytes (full path or basename rules
    /// both work); `sid` matches exactly.
    pub fn matches(&self, key: &FlowKey<'_>) -> bool {
        if self.protocol != PROTOCOL_ANY && self.protocol != key.protocol {
            return false;
        }
        if !(self.sport_min..=self.sport_max).contains(&key.sport) {
            return false;
        }
        if !(self.dport_min..=self.dport_max).contains(&key.dport) {
            return false;
        }
        if self.pid != PID_ANY && self.pid != key.pid {
            return false;
        }
        if self.path_len > 0 {
            let want = &self.path[..self.path_len as usize];
            match key.path {
                Some(path) if path.ends_with(want) => {}
                _ => return false,
            }
        }
        if self.sid_len > 0 {
            let want = &self.sid[..self.sid_len as usize];
            match key.sid {
                Some(sid) if sid == want => {}
                _ => return false,
            }
        }
        true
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
const _: () = assert!(size_of::<FlowAttrRecord>() == 20);
const _: () = assert!(align_of::<FlowAttrRecord>() == 4);
const _: () = assert!(size_of::<RuleSpec>() == RULE_SPEC_LEN);
const _: () = assert!(align_of::<RuleSpec>() == 4);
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

    /// The callout key is a cross-crate contract: the kernel's
    /// `FwpsCalloutRegister0` and the service's `FwpmCalloutAdd0` both
    /// compile from it (a drift would detach every filter silently).
    #[test]
    fn callout_key_is_a_stable_shared_contract() {
        let key = FLOWLENS_CALLOUT_KEY;
        assert_eq!(key.data1, 0x5a1c_9e07, "matches the registered key");
        assert_eq!(key.data2, 0x4b3d);
        assert_eq!(key.data3, 0x4f62);
        assert_ne!(key.data4, [0u8; 8], "not the zero GUID");
        assert_eq!(size_of::<GuidParts>(), 16, "GUID wire size");
    }

    /// The ALE attribution record round-trips and rejects torn payloads.
    #[test]
    fn flow_attr_record_roundtrips_and_rejects_torn_payloads() {
        let rec = FlowAttrRecord {
            local_addr: 0x0100_007F, //127.0.0.1 in WFP/MIB form
            local_port: 51_201,
            _pad0: 0,
            remote_addr: 0x0B0A_020A, //10.2.10.11
            remote_port: 443,
            _pad1: 0,
            pid: 4242,
        };
        let wire = rec.encode();
        assert_eq!(wire.len(), FlowAttrRecord::LEN);
        assert_eq!(FlowAttrRecord::decode(&wire), Some(rec));
        assert!(FlowAttrRecord::decode(&wire[..FlowAttrRecord::LEN - 1]).is_none());
        assert!(FlowAttrRecord::decode(&[0u8; 4]).is_none());
    }

    /// The push-down rule round-trips, and a torn length never yields a
    /// partially-valid rule.
    #[test]
    fn rule_spec_codec_roundtrips_and_rejects_torn_rules() {
        let mut rule = RuleSpec {
            rule_id: 7,
            protocol: 6,
            sport_min: PORT_ANY_MIN,
            sport_max: PORT_ANY_MAX,
            dport_min: 443,
            dport_max: 443,
            pid: 99,
            path_len: 0,
            sid_len: 0,
            path: [0; RULE_PATH_MAX],
            sid: [0; RULE_SID_MAX],
        };
        let wire = rule.encode();
        assert_eq!(wire.len(), RULE_SPEC_LEN);
        assert_eq!(RuleSpec::decode(&wire), Some(rule));

        // Declared path longer than the buffer: reject.
        rule.path_len = (RULE_PATH_MAX as u16) + 1;
        let wire = rule.encode();
        assert!(RuleSpec::decode(&wire).is_none());
        // Short buffer: reject.
        assert!(RuleSpec::decode(&wire[..RULE_SPEC_LEN - 1]).is_none());
    }

    /// The kernel predicate is the single definition of rule semantics:
    /// full ranges/`ANY` never constrain, path is a suffix match, SID is
    /// exact — this is what the user-mode encoder relies on.
    #[test]
    fn rule_semantics_match_the_usermode_intent() {
        let mut rule = RuleSpec {
            rule_id: 1,
            protocol: 6, // TCP only
            sport_min: PORT_ANY_MIN,
            sport_max: PORT_ANY_MAX,
            dport_min: 443,
            dport_max: 443,
            pid: PID_ANY,
            path_len: 0,
            sid_len: 0,
            path: [0; RULE_PATH_MAX],
            sid: [0; RULE_SID_MAX],
        };
        let tcp443 = FlowKey {
            protocol: 6,
            sport: 50_000,
            dport: 443,
            pid: 12,
            path: None,
            sid: None,
        };
        assert!(rule.matches(&tcp443), "tcp/443 matches");
        assert!(
            !rule.matches(&FlowKey {
                protocol: 17,
                ..tcp443
            }),
            "udp does not"
        );
        assert!(
            !rule.matches(&FlowKey {
                dport: 80,
                ..tcp443
            }),
            "other port does not"
        );
        assert!(
            rule.matches(&FlowKey { sport: 1, ..tcp443 }),
            "sport range is any"
        );

        // pid narrows when set.
        rule.pid = 42;
        assert!(rule.matches(&FlowKey { pid: 42, ..tcp443 }));
        assert!(!rule.matches(&FlowKey { pid: 43, ..tcp443 }));

        // Path is a suffix match (full path or basename rules both work).
        rule.path[..11].copy_from_slice(b"notepad.exe");
        rule.path_len = 11;
        rule.pid = PID_ANY;
        assert!(rule.matches(&FlowKey {
            path: Some(b"C:\\Windows\\notepad.exe"),
            ..tcp443
        }));
        assert!(!rule.matches(&FlowKey {
            path: Some(b"C:\\Windows\\system32\\cmd.exe"),
            ..tcp443
        }));
        assert!(
            !rule.matches(&FlowKey {
                path: None,
                ..tcp443
            }),
            "unknown path never matches"
        );

        // SID is exact.
        rule.path_len = 0;
        rule.sid[..10].copy_from_slice(b"S-1-5-21-1");
        rule.sid_len = 10;
        assert!(rule.matches(&FlowKey {
            sid: Some(b"S-1-5-21-1"),
            ..tcp443
        }));
        assert!(!rule.matches(&FlowKey {
            sid: Some(b"S-1-5-21-2"),
            ..tcp443
        }));
        assert!(
            !rule.matches(&FlowKey {
                sid: None,
                ..tcp443
            }),
            "unknown SID never matches"
        );
    }
}
