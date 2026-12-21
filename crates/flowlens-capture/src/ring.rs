//! User-mode half of the M8 dual-ring shared section (plan §9.2, §5.4).
//!
//! [`SharedSection`] owns the bytes of one event ring + one command ring
//! laid out per [`flowlens_abi::SectionHeader`]: the event ring carries
//! kernel → service records ([`flowlens_abi::EVT_PACKET`]), the command
//! ring carries service → kernel records ([`flowlens_abi::CMD_*`]).
//!
//! Until the W1 driver binds the real device mapping, tests use this type
//! as *both* sides — the test plays the kernel producer/consumer through
//! the same cursor rules ([`flowlens_ring`]) the driver's `ring` module
//! uses, so every cursor decision is exercised end to end without a
//! loaded driver. The wrap-around split copy here is exactly the
//! modulo-mapping layer the ring design defers to "the mapping layer".

use flowlens_abi::{
    EventRecordHeader, RingHeader, SectionHeader, RING_KIND_COMMANDS, RING_KIND_EVENTS,
};
use flowlens_ring::{commit_record, consume_record};

/// One event ring + one command ring + their pairing descriptor.
///
/// Both rings must be non-empty (records are written into their payload
/// buffers), which [`SharedSection::new`] enforces.
pub struct SharedSection {
    desc: SectionHeader,
    event: RingHeader,
    command: RingHeader,
    event_buf: Vec<u8>,
    command_buf: Vec<u8>,
}

impl SharedSection {
    /// Build a fresh section in process memory with both rings empty.
    ///
    /// # Panics
    /// When either capacity is zero — a ring that cannot hold a single
    /// record is a configuration bug, not a runtime condition.
    pub fn new(event_capacity: u64, command_capacity: u64) -> Self {
        assert!(
            event_capacity > 0 && command_capacity > 0,
            "ring capacity must be non-zero"
        );
        Self {
            desc: SectionHeader::new(event_capacity, command_capacity),
            event: RingHeader::new(RING_KIND_EVENTS, event_capacity),
            command: RingHeader::new(RING_KIND_COMMANDS, command_capacity),
            event_buf: vec![0u8; event_capacity as usize],
            command_buf: vec![0u8; command_capacity as usize],
        }
    }

    /// The pairing descriptor both ends derive their offsets from.
    pub fn descriptor(&self) -> &SectionHeader {
        &self.desc
    }

    /// Event-ring header (cursors and drop accounting; metrics/tests).
    pub fn event_header(&self) -> &RingHeader {
        &self.event
    }

    /// Command-ring header (cursors and drop accounting; metrics/tests).
    pub fn command_header(&self) -> &RingHeader {
        &self.command
    }

    /// Mutable event-ring header — test hook for corrupting a header to
    /// prove [`Self::is_valid`] rejects the mismatch.
    #[cfg(test)]
    pub(crate) fn event_header_mut(&mut self) -> &mut RingHeader {
        &mut self.event
    }

    /// Structural self-check: descriptor, both ring headers and their
    /// capacities/kinds agree. A mapped view produced by the W1 driver
    /// must satisfy this before either side writes a cursor.
    pub fn is_valid(&self) -> bool {
        self.desc.is_compatible()
            && self.event.is_compatible()
            && self.command.is_compatible()
            && self.event.kind == RING_KIND_EVENTS
            && self.command.kind == RING_KIND_COMMANDS
            && self.event.capacity == self.desc.event_capacity
            && self.command.capacity == self.desc.command_capacity
            && self.event_buf.len() as u64 == self.event.capacity
            && self.command_buf.len() as u64 == self.command.capacity
    }

    /// Append a record to the **event** ring (kernel → service). Returns
    /// `false` when it does not fit; the drop counters are then bumped by
    /// [`flowlens_ring::commit_record`] (fail-open accounting).
    pub fn push_event(&mut self, record_type: u32, session_id: u64, payload: &[u8]) -> bool {
        push_into(
            &mut self.event,
            &mut self.event_buf,
            record_type,
            session_id,
            payload,
        )
    }

    /// Pop the oldest event record (service side): `(record_type,
    /// session_id, payload)`; `None` when the ring is empty.
    pub fn pop_event(&mut self) -> Option<(u32, u64, Vec<u8>)> {
        pop_from(&mut self.event, &self.event_buf)
    }

    /// Append a record to the **command** ring (service → kernel); same
    /// drop semantics as [`Self::push_event`].
    pub fn push_command(&mut self, record_type: u32, session_id: u64, payload: &[u8]) -> bool {
        push_into(
            &mut self.command,
            &mut self.command_buf,
            record_type,
            session_id,
            payload,
        )
    }

    /// Pop the oldest command record (kernel side).
    pub fn pop_command(&mut self) -> Option<(u32, u64, Vec<u8>)> {
        pop_from(&mut self.command, &self.command_buf)
    }
}

/// Encode and append one record; the cursor moves only when it fits.
fn push_into(
    header: &mut RingHeader,
    buf: &mut [u8],
    record_type: u32,
    session_id: u64,
    payload: &[u8],
) -> bool {
    if payload.len() > u32::MAX as usize {
        return false;
    }
    let rec = EventRecordHeader {
        record_type,
        payload_len: payload.len() as u32,
        session_id,
    };
    if !commit_record(header, &rec) {
        return false;
    }
    let start = ((header.write_cursor - rec.span() as u64) % header.capacity) as usize;
    let mut raw = [0u8; 16];
    raw[0..4].copy_from_slice(&rec.record_type.to_le_bytes());
    raw[4..8].copy_from_slice(&rec.payload_len.to_le_bytes());
    raw[8..16].copy_from_slice(&rec.session_id.to_le_bytes());
    write_wrapping(buf, start, &raw);
    write_wrapping(buf, (start + 16) % buf.len(), payload);
    true
}

/// Parse and consume the oldest record; a torn/truncated record (cursors
/// disagree) yields `None` without moving the read cursor.
fn pop_from(header: &mut RingHeader, buf: &[u8]) -> Option<(u32, u64, Vec<u8>)> {
    if header.read_cursor >= header.write_cursor {
        return None;
    }
    let offset = (header.read_cursor % header.capacity) as usize;
    let raw = read_wrapping(buf, offset, 16);
    let record_type = u32::from_le_bytes(raw[0..4].try_into().expect("4 bytes"));
    let payload_len = u32::from_le_bytes(raw[4..8].try_into().expect("4 bytes"));
    let session_id = u64::from_le_bytes(raw[8..16].try_into().expect("8 bytes"));
    let rec = EventRecordHeader {
        record_type,
        payload_len,
        session_id,
    };
    if header.read_cursor + rec.span() as u64 > header.write_cursor {
        return None; // torn read: leave the cursor alone, caller sees empty
    }
    let payload = read_wrapping(buf, (offset + 16) % buf.len(), payload_len as usize);
    consume_record(header, &rec);
    Some((record_type, session_id, payload))
}

/// Copy `bytes` into the ring at `offset`, splitting at the buffer end
/// (the modulo mapping layer of the ring design).
fn write_wrapping(buf: &mut [u8], offset: usize, bytes: &[u8]) {
    if bytes.is_empty() {
        return;
    }
    let cap = buf.len();
    let offset = offset % cap;
    let first = (cap - offset).min(bytes.len());
    buf[offset..offset + first].copy_from_slice(&bytes[..first]);
    if first < bytes.len() {
        buf[..bytes.len() - first].copy_from_slice(&bytes[first..]);
    }
}

/// The inverse of [`write_wrapping`] for reads.
fn read_wrapping(buf: &[u8], offset: usize, len: usize) -> Vec<u8> {
    if len == 0 {
        return Vec::new();
    }
    let cap = buf.len();
    let offset = offset % cap;
    let first = (cap - offset).min(len);
    let mut out = Vec::with_capacity(len);
    out.extend_from_slice(&buf[offset..offset + first]);
    if first < len {
        out.extend_from_slice(&buf[..len - first]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use flowlens_abi::{record_span, EVT_PACKET, RING_MAGIC};

    #[test]
    fn section_layout_matches_the_descriptor() {
        let s = SharedSection::new(4096, 512);
        assert!(s.is_valid());
        let desc = s.descriptor();
        assert_eq!(desc.magic, RING_MAGIC);
        assert_eq!(desc.event_capacity, 4096);
        assert_eq!(desc.command_capacity, 512);
        assert_eq!(s.event_header().capacity, desc.event_capacity);
        assert_eq!(s.command_header().capacity, desc.command_capacity);
    }

    #[test]
    #[should_panic(expected = "ring capacity must be non-zero")]
    fn zero_capacity_is_a_configuration_bug() {
        // A ring that cannot hold one record is a configuration bug, not a
        // runtime condition — the constructor says so loudly.
        let _ = SharedSection::new(0, 4096);
    }

    #[test]
    fn event_records_roundtrip_in_order() {
        let mut s = SharedSection::new(4096, 512);
        assert!(s.push_event(EVT_PACKET, 7, b"first"));
        assert!(s.push_event(EVT_PACKET, 8, b"second"));
        assert_eq!(s.pop_event(), Some((EVT_PACKET, 7, b"first".to_vec())));
        assert_eq!(s.pop_event(), Some((EVT_PACKET, 8, b"second".to_vec())));
        assert_eq!(s.pop_event(), None);
        assert_eq!(s.event_header().dropped_records, 0);
    }

    #[test]
    fn records_that_do_not_fit_are_dropped_and_accounted() {
        // capacity16: only header-only records (span16) ever fit.
        let mut s = SharedSection::new(16, 16);
        assert!(s.push_event(EVT_PACKET, 1, b"")); // span16 fits exactly
        assert!(!s.push_event(EVT_PACKET, 2, b"x")); // span24 does not
        assert_eq!(s.event_header().dropped_records, 1);
        assert_eq!(s.event_header().dropped_bytes, 24);
        assert_eq!(s.pop_event(), Some((EVT_PACKET, 1, Vec::new())));
    }

    #[test]
    fn records_split_across_the_buffer_end() {
        // capacity64 with32-byte records: fill, consume one, push again —
        // the new record wraps around the modulo boundary.
        let mut s = SharedSection::new(64, 64);
        let a = vec![0xAA; 16]; // span32
        let b = vec![0xBB; 16];
        let c = vec![0xCC; 16];
        assert!(s.push_event(EVT_PACKET, 1, &a));
        assert!(s.push_event(EVT_PACKET, 2, &b));
        assert_eq!(s.pop_event(), Some((EVT_PACKET, 1, a.clone())));
        assert!(s.push_event(EVT_PACKET, 3, &c)); // wraps to offset0
        assert_eq!(s.pop_event(), Some((EVT_PACKET, 2, b)));
        assert_eq!(s.pop_event(), Some((EVT_PACKET, 3, c)));
        assert_eq!(s.pop_event(), None);
        assert_eq!(s.event_header().dropped_records, 0);
    }

    #[test]
    fn command_ring_is_independent_of_the_event_ring() {
        let mut s = SharedSection::new(4096, 4096);
        assert!(s.push_event(EVT_PACKET, 1, b"evt"));
        assert!(s.push_command(1, 0, b"cmd"));
        assert_eq!(s.pop_command(), Some((1, 0, b"cmd".to_vec())));
        assert_eq!(s.pop_event(), Some((EVT_PACKET, 1, b"evt".to_vec())));
    }

    #[test]
    fn record_span_padding_keeps_the_next_header_aligned() {
        // A7-byte payload occupies16 +8 =24 bytes, so the next record
        // starts8-aligned and its session_id stays aligned too.
        let mut s = SharedSection::new(4096, 64);
        assert!(s.push_event(EVT_PACKET, 9, &[1, 2, 3, 4, 5, 6, 7]));
        assert_eq!(s.event_header().write_cursor, record_span(7));
        assert_eq!(s.event_header().write_cursor % 8, 0);
        assert_eq!(s.pop_event().map(|(_, _, p)| p.len()), Some(7));
    }
}
