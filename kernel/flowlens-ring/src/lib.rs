//! Kernel-side ring bookkeeping (workspace B).
//!
//! M0 scope is deliberately minimal: prove that the kernel workspace and the
//! user-mode workspace share ONE ABI source (`flowlens-abi`) rather than
//! drifting copies, and provide the first pure cursor arithmetic that the
//! M8 WFP driver will use for its data plane.
//!
//! Everything here is `no_std` and const-friendly so it can move into the
//! driver crate unchanged.

#![no_std]
#![forbid(unsafe_code)]

use flowlens_abi::{EventRecordHeader, RingHeader};

/// Free space between consumer and producer, in bytes.
///
/// A record of `len` bytes fits iff `free_bytes(header) >=
/// EventRecordHeader.span()`-style total. Cursors are monotonically
/// increasing; the modulo mapping into the ring buffer is done by the
/// (future) mapping layer.
pub fn free_bytes(header: &RingHeader) -> u64 {
    header
        .capacity
        .saturating_sub(header.write_cursor - header.read_cursor)
}

/// Whether a record of `payload_len` fits without dropping.
pub fn fits(header: &RingHeader, payload_len: u32) -> bool {
    free_bytes(header) >= flowlens_abi::record_span(payload_len)
}

/// Account a record write: advance the write cursor, or — when the record
/// does not fit — bump the drop counters (fail-open accounting,
/// DEVELOPMENT_PLAN.md §3.3). Returns `false` when the record was dropped.
pub fn commit_record(header: &mut RingHeader, record: &EventRecordHeader) -> bool {
    let span = record.span() as u64;
    if span > free_bytes(header) {
        header.dropped_records = header.dropped_records.wrapping_add(1);
        header.dropped_bytes = header.dropped_bytes.wrapping_add(span);
        return false;
    }
    header.write_cursor = header.write_cursor.wrapping_add(span);
    true
}

/// Account a record read by the consumer.
pub fn consume_record(header: &mut RingHeader, record: &EventRecordHeader) {
    header.read_cursor = header.read_cursor.wrapping_add(record.span() as u64);
}

#[cfg(test)]
mod tests {
    use super::*;
    use flowlens_abi::{RingHeader, RING_KIND_EVENTS};

    fn header(capacity: u64) -> RingHeader {
        RingHeader::new(RING_KIND_EVENTS, capacity)
    }

    fn record(payload_len: u32) -> EventRecordHeader {
        EventRecordHeader {
            record_type: 2,
            payload_len,
            session_id: 7,
        }
    }

    #[test]
    fn commit_and_consume_roundtrip_cursor() {
        let mut h = header(128);
        let r = record(16); // 32-byte span
        assert!(commit_record(&mut h, &r));
        assert!(commit_record(&mut h, &r));
        assert_eq!(h.write_cursor, 64);
        consume_record(&mut h, &r);
        consume_record(&mut h, &r);
        assert_eq!(h.read_cursor, 64);
        assert_eq!(free_bytes(&h), 128);
        assert_eq!(h.dropped_records, 0);
    }

    #[test]
    fn overflow_drops_are_accounted_not_corrupted() {
        let mut h = header(16);
        let r = record(16); // 32-byte span never fits
        assert!(!commit_record(&mut h, &r));
        assert_eq!(h.write_cursor, 0);
        assert_eq!(h.dropped_records, 1);
        assert_eq!(h.dropped_bytes, 32);
        assert!(fits(&h, 0)); // header-only record still fits
    }

    #[test]
    fn exact_capacity_is_accepted() {
        let mut h = header(32);
        let r = record(16);
        assert!(commit_record(&mut h, &r));
        assert_eq!(free_bytes(&h), 0);
        assert!(!fits(&h, 0));
    }
}
