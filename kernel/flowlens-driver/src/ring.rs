//! Kernel-side event-ring producer (M8 W1 data-plane entry point).
//!
//! [`EventRing`] is the driver's view of the event ring inside the mapped
//! dual-ring section: it validates the mapped header once and then appends
//! records with the **same** cursor rules the user-mode engine consumes —
//! `flowlens_ring` is the single source both sides compile, and
//! `flowlens-abi` owns every byte of the layout. This module owns only
//! the unsafe boundary around the mapping.

use flowlens_abi::{EventRecordHeader, RING_KIND_EVENTS, RingHeader};

/// A validated view of the mapped event ring (header + payload region).
///
/// Split of duties matches [`RingHeader`]'s contract: the kernel writes
/// `write_cursor` (producer), the service writes `read_cursor`
/// (consumer); neither touches the other's field.
pub struct EventRing {
    header: *mut RingHeader,
    buffer: *mut u8,
    capacity: u64,
}

impl EventRing {
    /// Wrap a mapped event ring, validating the header the mapper claims
    /// to have placed there.
    ///
    /// # Safety
    /// - `header` must point at a live [`RingHeader`] inside the mapping,
    ///   and `buffer` at `capacity` contiguous bytes of that same mapping
    ///   (per [`flowlens_abi::SectionHeader`]'s offsets); both must stay
    ///   mapped for the lifetime of `Self`.
    /// - This ring is the only writer of the header's `write_cursor`; the
    ///   service only ever writes `read_cursor`.
    pub unsafe fn new(header: *mut RingHeader, buffer: *mut u8, capacity: u64) -> Option<Self> {
        if header.is_null() || buffer.is_null() || capacity == 0 {
            return None;
        }
        // SAFETY: caller guarantees `header` is a mapped RingHeader.
        let h = unsafe { &*header };
        if !h.is_compatible() || h.kind != RING_KIND_EVENTS || h.capacity != capacity {
            return None;
        }
        Some(Self {
            header,
            buffer,
            capacity,
        })
    }

    /// Append one event record (`record_type` + `session_id` + payload).
    ///
    /// Returns `false` when the record does not fit: `flowlens_ring::
    /// commit_record` has already bumped the drop counters (fail-open
    /// accounting, DEVELOPMENT_PLAN.md §3.3) and no cursor moved.
    pub fn try_push(&mut self, record_type: u32, session_id: u64, payload: &[u8]) -> bool {
        if payload.len() > u32::MAX as usize {
            return false;
        }
        let rec = EventRecordHeader {
            record_type,
            payload_len: payload.len() as u32,
            session_id,
        };
        // SAFETY: `new`'s invariants — header and buffer are mapped, and
        // this side exclusively owns the write cursor.
        unsafe {
            let h = &mut *self.header;
            if !flowlens_ring::commit_record(h, &rec) {
                return false;
            }
            let start = (h.write_cursor - rec.span() as u64) % self.capacity;
            let mut raw = [0u8; 16];
            raw[0..4].copy_from_slice(&rec.record_type.to_le_bytes());
            raw[4..8].copy_from_slice(&rec.payload_len.to_le_bytes());
            raw[8..16].copy_from_slice(&rec.session_id.to_le_bytes());
            write_wrapping(self.buffer, self.capacity, start, &raw);
            write_wrapping(
                self.buffer,
                self.capacity,
                (start + 16) % self.capacity,
                payload,
            );
            true
        }
    }
}

/// Copy `bytes` into the mapping at `offset`, splitting at the buffer end
/// (the modulo mapping layer of the ring design) — the kernel twin of the
/// user-mode helper in `flowlens-capture::ring`.
///
/// # Safety
/// `buffer` must reference at least `capacity` mapped bytes (from
/// [`EventRing::new`]).
unsafe fn write_wrapping(buffer: *mut u8, capacity: u64, offset: u64, bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    let cap = capacity as usize;
    let offset = (offset % capacity) as usize;
    let first = (cap - offset).min(bytes.len());
    // SAFETY: caller contract above; the two ranges are disjoint (split
    // at `first <= cap - offset`).
    unsafe {
        core::ptr::copy_nonoverlapping(bytes.as_ptr(), buffer.add(offset), first);
        if first < bytes.len() {
            core::ptr::copy_nonoverlapping(bytes.as_ptr().add(first), buffer, bytes.len() - first);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flowlens_abi::{EVT_PACKET, RING_KIND_COMMANDS, record_span};

    /// A Box-aligned header plus a heap buffer standing in for the
    /// mapping; all three values may move (the heap contents do not).
    fn mapped(capacity: u64) -> (Box<RingHeader>, Vec<u8>, EventRing) {
        let mut header = Box::new(RingHeader::new(RING_KIND_EVENTS, capacity));
        let mut buffer = vec![0u8; capacity as usize];
        let view = unsafe {
            EventRing::new(
                &mut *header as *mut RingHeader,
                buffer.as_mut_ptr(),
                capacity,
            )
        }
        .expect("a fresh header must validate");
        (header, buffer, view)
    }

    #[test]
    fn push_writes_bytes_and_moves_only_the_write_cursor() {
        let (header, buffer, mut ring) = mapped(64);
        assert!(ring.try_push(EVT_PACKET, 7, b"hello"));

        assert_eq!(header.write_cursor, record_span(5));
        assert_eq!(header.read_cursor, 0, "the consumer side is untouched");
        assert_eq!(header.dropped_records, 0);

        // Wire image:16-byte record header, then the payload.
        assert_eq!(
            u32::from_le_bytes(buffer[0..4].try_into().unwrap()),
            EVT_PACKET
        );
        assert_eq!(u32::from_le_bytes(buffer[4..8].try_into().unwrap()), 5);
        assert_eq!(u64::from_le_bytes(buffer[8..16].try_into().unwrap()), 7);
        assert_eq!(&buffer[16..21], b"hello");
    }

    #[test]
    fn overflow_is_dropped_and_accounted_not_corrupted() {
        let (header, _buffer, mut ring) = mapped(16);
        // span(8 payload) =24 >16 capacity.
        assert!(!ring.try_push(EVT_PACKET, 1, &[0u8; 8]));
        assert_eq!(header.write_cursor, 0, "no cursor moved");
        assert_eq!(header.dropped_records, 1);
        assert_eq!(header.dropped_bytes, 24);
        // A header-only record still fits the16-byte ring.
        assert!(ring.try_push(EVT_PACKET, 2, b""));
        assert_eq!(header.write_cursor, record_span(0));
    }

    #[test]
    fn writes_wrap_around_the_mapping_end() {
        let (mut header, buffer, mut ring) = mapped(64);
        let a = [0xAAu8; 16]; // span32
        let b = [0xBBu8; 16];
        let c = [0xCCu8; 16];
        assert!(ring.try_push(EVT_PACKET, 1, &a));
        assert!(ring.try_push(EVT_PACKET, 2, &b));
        // The service consumes one record (it owns read_cursor)...
        header.read_cursor += 32;
        // ...so the next record wraps to offset0 instead of overflowing.
        assert!(ring.try_push(EVT_PACKET, 3, &c));
        assert_eq!(header.write_cursor, 96);
        // The wrapped record's header landed at0..16, its payload at16..32.
        assert_eq!(
            u32::from_le_bytes(buffer[0..4].try_into().expect("4 bytes")),
            EVT_PACKET
        );
        assert_eq!(
            u32::from_le_bytes(buffer[4..8].try_into().expect("4 bytes")),
            16
        );
        assert_eq!(
            u64::from_le_bytes(buffer[8..16].try_into().expect("8 bytes")),
            3
        );
        assert_eq!(&buffer[16..32], &[0xCCu8; 16]);
        assert_eq!(header.dropped_records, 0);
    }

    #[test]
    fn a_foreign_or_mismatched_mapping_is_rejected() {
        // Wrong ring kind.
        let mut foreign = Box::new(RingHeader::new(RING_KIND_COMMANDS, 64));
        let mut buffer = vec![0u8; 64];
        let view =
            unsafe { EventRing::new(&mut *foreign as *mut RingHeader, buffer.as_mut_ptr(), 64) };
        assert!(view.is_none(), "a command ring is not an event ring");

        // Capacity that disagrees with the header.
        let mut header = Box::new(RingHeader::new(RING_KIND_EVENTS, 64));
        let view =
            unsafe { EventRing::new(&mut *header as *mut RingHeader, buffer.as_mut_ptr(), 128) };
        assert!(view.is_none(), "capacity must match the mapped header");

        // Null pointers are never a mapping.
        let mut header = Box::new(RingHeader::new(RING_KIND_EVENTS, 64));
        assert!(
            unsafe { EventRing::new(core::ptr::null_mut(), buffer.as_mut_ptr(), 64) }.is_none()
        );
        assert!(
            unsafe { EventRing::new(&mut *header as *mut RingHeader, core::ptr::null_mut(), 64) }
                .is_none()
        );
    }
}
