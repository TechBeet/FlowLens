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
    /// Producer-defined record type (see `flowlens-types::RecordKind`).
    pub record_type: u32,
    /// Payload length in bytes; 0 is legal (header-only records).
    pub payload_len: u32,
    /// Session correlation id assigned by the service.
    pub session_id: u64,
}

impl EventRecordHeader {
    /// Total bytes a record occupies in the ring, header included.
    pub const fn span(&self) -> usize {
        size_of::<Self>() + self.payload_len as usize
    }
}

/// Payload length for a record of `payload_len` bytes (`u64` wrapping span).
pub const fn record_span(payload_len: u32) -> u64 {
    (size_of::<EventRecordHeader>() as u64).wrapping_add(payload_len as u64)
}

// Compile-time layout guarantees. These fire on both i686-pc-windows-msvc and
// x86_64-pc-windows-msvc, which is how D2 (32/64-bit interop) is enforced.
const _: () = assert!(size_of::<RingHeader>() == 64);
const _: () = assert!(align_of::<RingHeader>() == 8);
const _: () = assert!(size_of::<EventRecordHeader>() == 16);
const _: () = assert!(align_of::<EventRecordHeader>() == 8);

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
}
