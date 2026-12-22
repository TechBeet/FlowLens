//! User-mode half of the M8 dual-ring shared section (plan 搂9.2, 搂5.4).
//!
//! [`SharedSection`] holds the pairing descriptor plus both rings 鈥?as an
//! **owned** in-process image (tests play the kernel side through it) or
//! as a **mapped** view of the section the driver's IOCTL hands out
//! (RE 搂5.1: the driver maps the pages into the calling process and
//! returns the address). Cursor rules come from [`flowlens_ring`] either
//! way, so the mock round-trip and the real device exercise the same
//! decisions; the wrap-around split copy here is the modulo-mapping layer
//! the ring design defers to "the mapping layer".

use flowlens_abi::{
    EventRecordHeader, RingHeader, SectionHeader, RING_KIND_COMMANDS, RING_KIND_EVENTS,
};
use flowlens_ring::{commit_record, consume_record};

/// Where a ring's payload bytes live.
enum Region {
    /// Owned image (the in-process mock).
    Owned(Vec<u8>),
    /// Driver-mapped pages: `base` points at `len` bytes of the section.
    Mapped { base: *mut u8, len: usize },
}

// SAFETY: `Mapped` points at process-wide mapped memory that outlives the
// section (the driver keeps the pages until CLEANUP), and every access
// goes through `&mut self`/the section mutex 鈥?no aliasing across threads.
unsafe impl Send for Region {}

impl Region {
    fn len(&self) -> usize {
        match self {
            Region::Owned(v) => v.len(),
            Region::Mapped { len, .. } => *len,
        }
    }

    /// Copy `len` bytes out at `offset`, splitting at the buffer end.
    fn read(&self, offset: usize, len: usize) -> Vec<u8> {
        if len == 0 {
            return Vec::new();
        }
        let cap = self.len();
        let offset = offset % cap;
        let first = (cap - offset).min(len);
        let mut out = Vec::with_capacity(len);
        unsafe {
            let base = match self {
                Region::Owned(v) => v.as_ptr(),
                Region::Mapped { base, .. } => *base,
            };
            out.extend_from_slice(std::slice::from_raw_parts(base.add(offset), first));
            if first < len {
                out.extend_from_slice(std::slice::from_raw_parts(base, len - first));
            }
        }
        out
    }

    /// Copy `bytes` in at `offset`, splitting at the buffer end.
    fn write(&mut self, offset: usize, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let cap = self.len();
        let offset = offset % cap;
        let first = (cap - offset).min(bytes.len());
        unsafe {
            let base = match self {
                Region::Owned(v) => v.as_mut_ptr(),
                Region::Mapped { base, .. } => *base,
            };
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), base.add(offset), first);
            if first < bytes.len() {
                std::ptr::copy_nonoverlapping(bytes.as_ptr().add(first), base, bytes.len() - first);
            }
        }
    }
}

/// A ring header either owned (mock) or pointed at (mapped).
enum HeaderSlot {
    Owned(RingHeader),
    Mapped(*mut RingHeader),
}

// SAFETY: same contract as `Region` 鈥?mapped headers are process-wide and
// accessed under the section's `&mut`/mutex discipline.
unsafe impl Send for HeaderSlot {}

impl HeaderSlot {
    fn get(&self) -> &RingHeader {
        match self {
            HeaderSlot::Owned(h) => h,
            // SAFETY: validated by `SharedSection::from_mapped` (alive,
            // 8-aligned, correct kind/capacity) for the section's life.
            HeaderSlot::Mapped(p) => unsafe { &**p },
        }
    }

    fn get_mut(&mut self) -> &mut RingHeader {
        match self {
            HeaderSlot::Owned(h) => h,
            // SAFETY: as above; `&mut self` excludes concurrent access.
            HeaderSlot::Mapped(p) => unsafe { &mut **p },
        }
    }
}

/// One event ring + one command ring + their pairing descriptor.
///
/// Both rings must be non-empty (records are written into their payload
/// buffers), which [`SharedSection::new`] enforces.
pub struct SharedSection {
    desc: SectionHeader,
    event: HeaderSlot,
    command: HeaderSlot,
    event_buf: Region,
    command_buf: Region,
}

impl SharedSection {
    /// Build a fresh **owned** section in process memory with both rings
    /// empty (the mock both sides' tests use).
    ///
    /// # Panics
    /// When either capacity is zero 鈥?a ring that cannot hold a single
    /// record is a configuration bug, not a runtime condition.
    pub fn new(event_capacity: u64, command_capacity: u64) -> Self {
        assert!(
            event_capacity > 0 && command_capacity > 0,
            "ring capacity must be non-zero"
        );
        Self {
            desc: SectionHeader::new(event_capacity, command_capacity),
            event: HeaderSlot::Owned(RingHeader::new(RING_KIND_EVENTS, event_capacity)),
            command: HeaderSlot::Owned(RingHeader::new(RING_KIND_COMMANDS, command_capacity)),
            event_buf: Region::Owned(vec![0u8; event_capacity as usize]),
            command_buf: Region::Owned(vec![0u8; command_capacity as usize]),
        }
    }

    /// Wrap the section the driver mapped into this process (IOCTL
    /// `IOCTL_GET_SECTION`, RE 搂5.1): the descriptor sits at `base`, both
    /// rings at the offsets it states. Every header is validated before
    /// any cursor is touched 鈥?a foreign or torn mapping is rejected.
    ///
    /// # Safety
    /// `base` must point at `size` bytes that stay mapped (and un-remapped
    /// by anyone else) for the lifetime of `Self`, and `size` must not
    /// exceed the real mapping.
    pub unsafe fn from_mapped(base: *mut u8, size: u64) -> Result<Self, String> {
        if base.is_null() {
            return Err("section pointer is null".into());
        }
        if size as usize >= core::mem::size_of::<SectionHeader>() {
            // SAFETY: caller guarantees `size` mapped bytes at `base`.
            let desc = unsafe { *(base as *const SectionHeader) };
            if !desc.is_compatible() {
                return Err(format!(
                    "section descriptor mismatch: magic {:#x}, abi {}, header {}",
                    desc.magic, desc.abi_version, desc.header_size
                ));
            }
            let total = desc.section_size();
            if total > size {
                return Err(format!(
                    "section truncated: {total} bytes needed, {size} available"
                ));
            }
            let event_offset = desc.event_offset as usize;
            let command_offset = desc.command_offset as usize;
            if event_offset % 8 != 0 || command_offset % 8 != 0 {
                return Err("ring headers are not 8-byte aligned".into());
            }
            // Layout containment, checked BEFORE any header is dereferenced:
            // descriptor 鈫?event ring 鈫?command ring, each inside the
            // section. Without this a foreign descriptor with a huge
            // `event_offset`/`event_capacity` but a small `total` passes
            // the truncation check above and then points the ring views
            // out of bounds (the W3 fuzz harness found exactly this).
            if desc.event_offset < core::mem::size_of::<SectionHeader>() as u64
                || desc.event_capacity == 0
                || desc.command_capacity == 0
                || desc
                    .event_payload_offset()
                    .saturating_add(desc.event_capacity)
                    > desc.command_offset
            {
                return Err("ring layout is not contained in the section".into());
            }
            // SAFETY: offsets validated above and inside `total <= size`.
            let event_header = unsafe { &*(base.add(event_offset) as *const RingHeader) };
            let command_header = unsafe { &*(base.add(command_offset) as *const RingHeader) };
            if !event_header.is_compatible()
                || event_header.kind != RING_KIND_EVENTS
                || event_header.capacity != desc.event_capacity
            {
                return Err("event ring header disagrees with the descriptor".into());
            }
            if !command_header.is_compatible()
                || command_header.kind != RING_KIND_COMMANDS
                || command_header.capacity != desc.command_capacity
            {
                return Err("command ring header disagrees with the descriptor".into());
            }
            // Cursor sanity before any record I/O: a self-produced ring
            // never has the consumer ahead of the producer or more
            // pending bytes than the capacity holds; a torn/corrupted
            // mapping claiming either is rejected here (fail-closed).
            for ring_header in [event_header, command_header] {
                let used = ring_header
                    .write_cursor
                    .wrapping_sub(ring_header.read_cursor);
                if ring_header.read_cursor > ring_header.write_cursor || used > ring_header.capacity
                {
                    return Err("ring cursors are inconsistent with the capacity".into());
                }
            }
            return Ok(Self {
                desc,
                event: HeaderSlot::Mapped(base.add(event_offset) as *mut RingHeader),
                command: HeaderSlot::Mapped(base.add(command_offset) as *mut RingHeader),
                event_buf: Region::Mapped {
                    base: unsafe { base.add(desc.event_payload_offset() as usize) },
                    len: desc.event_capacity as usize,
                },
                command_buf: Region::Mapped {
                    base: unsafe { base.add(desc.command_payload_offset() as usize) },
                    len: desc.command_capacity as usize,
                },
            });
        }
        Err("section too small to hold its descriptor".into())
    }

    /// The pairing descriptor both ends derive their offsets from.
    pub fn descriptor(&self) -> &SectionHeader {
        &self.desc
    }

    /// Event-ring header (cursors and drop accounting; metrics/tests).
    pub fn event_header(&self) -> &RingHeader {
        self.event.get()
    }

    /// Command-ring header (cursors and drop accounting; metrics/tests).
    pub fn command_header(&self) -> &RingHeader {
        self.command.get()
    }

    /// Mutable event-ring header 鈥?test hook for corrupting a header to
    /// prove [`Self::is_valid`] rejects the mismatch.
    #[cfg(test)]
    pub(crate) fn event_header_mut(&mut self) -> &mut RingHeader {
        self.event.get_mut()
    }

    /// Structural self-check: descriptor, both ring headers and their
    /// capacities/kinds agree with the regions they point at.
    pub fn is_valid(&self) -> bool {
        self.desc.is_compatible()
            && self.event.get().is_compatible()
            && self.command.get().is_compatible()
            && self.event.get().kind == RING_KIND_EVENTS
            && self.command.get().kind == RING_KIND_COMMANDS
            && self.event.get().capacity == self.desc.event_capacity
            && self.command.get().capacity == self.desc.command_capacity
            && self.event_buf.len() as u64 == self.event.get().capacity
            && self.command_buf.len() as u64 == self.command.get().capacity
    }

    /// Append a record to the **event** ring (kernel 鈫?service). Returns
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

    /// Append a record to the **command** ring (service 鈫?kernel); same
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
    header: &mut HeaderSlot,
    buf: &mut Region,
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
    let capacity = header.get().capacity;
    // The record starts where the producer cursor stood *before* the
    // commit: computing it as `write_cursor - span` after the fact
    // underflows when the cursor wraps past u64::MAX (fuzz-found).
    let start_cursor = header.get().write_cursor;
    if !commit_record(header.get_mut(), &rec) {
        return false;
    }
    let start = (start_cursor % capacity) as usize;
    let mut raw = [0u8; 16];
    raw[0..4].copy_from_slice(&rec.record_type.to_le_bytes());
    raw[4..8].copy_from_slice(&rec.payload_len.to_le_bytes());
    raw[8..16].copy_from_slice(&rec.session_id.to_le_bytes());
    buf.write(start, &raw);
    buf.write((start + 16) % buf.len(), payload);
    true
}

/// Parse and consume the oldest record; a torn/truncated record (cursors
/// disagree) yields `None` without moving the read cursor.
fn pop_from(header: &mut HeaderSlot, buf: &Region) -> Option<(u32, u64, Vec<u8>)> {
    let capacity = header.get().capacity;
    if capacity == 0 {
        return None; // defensive: `new` asserts and `from_mapped` rejects
    }
    if header.get().read_cursor >= header.get().write_cursor {
        return None;
    }
    let offset = (header.get().read_cursor % capacity) as usize;
    let raw = buf.read(offset, 16);
    let record_type = u32::from_le_bytes(raw[0..4].try_into().expect("4 bytes"));
    let payload_len = u32::from_le_bytes(raw[4..8].try_into().expect("4 bytes"));
    let session_id = u64::from_le_bytes(raw[8..16].try_into().expect("8 bytes"));
    let rec = EventRecordHeader {
        record_type,
        payload_len,
        session_id,
    };
    // `record_span` is u64 math (no u32 overflow on huge payload_len), and
    // a record can never claim more than the whole ring: a torn or
    // foreign header doing so is rejected **before** any allocation 鈥?    // otherwise `payload_len = u32::MAX` would ask for a 4GB Vec
    // (the W3 fuzz harness checks both).
    let span = flowlens_abi::record_span(rec.payload_len);
    let available = header
        .get()
        .write_cursor
        .wrapping_sub(header.get().read_cursor);
    if span > capacity || available < span {
        return None; // leave the cursor alone, caller sees empty
    }
    let payload = buf.read((offset + 16) % buf.len(), payload_len as usize);
    consume_record(header.get_mut(), &rec);
    Some((record_type, session_id, payload))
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
        // runtime condition 鈥?the constructor says so loudly.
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
        // capacity64 with32-byte records: fill, consume one, push again 鈥?        // the new record wraps around the modulo boundary.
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

    // ------------------------------------------------------ mapped section

    /// Build the exact byte image the driver's IOCTL hands out: descriptor
    /// first, both ring headers at its offsets, payload regions after.
    /// Backed by `Vec<u64>` so every offset keeps its8-byte alignment.
    fn mapped_image(event_capacity: u64, command_capacity: u64) -> (Vec<u64>, u64) {
        let desc = SectionHeader::new(event_capacity, command_capacity);
        let total = desc.section_size();
        let mut words = vec![0u64; (total as usize).div_ceil(8)];
        let base = words.as_mut_ptr() as *mut u8;
        unsafe {
            (base as *mut SectionHeader).write(desc);
            (base.add(desc.event_offset as usize) as *mut RingHeader)
                .write(RingHeader::new(RING_KIND_EVENTS, event_capacity));
            (base.add(desc.command_offset as usize) as *mut RingHeader)
                .write(RingHeader::new(RING_KIND_COMMANDS, command_capacity));
        }
        (words, total)
    }

    #[test]
    fn a_mapped_section_carries_records_like_the_owned_one() {
        let (mut words, total) = mapped_image(4096, 512);
        let base = words.as_mut_ptr() as *mut u8;
        let mut s = unsafe { SharedSection::from_mapped(base, total) }.expect("valid image");
        assert!(s.is_valid());
        assert_eq!(s.descriptor().event_capacity, 4096);

        // The consumer's cursors live in the mapped header 鈥?the kernel
        // side reads them from the same bytes (cursor-notify contract).
        assert!(s.push_event(EVT_PACKET, 3, b"mapped"));
        assert_eq!(s.event_header().write_cursor, record_span(6));
        assert_eq!(s.pop_event(), Some((EVT_PACKET, 3, b"mapped".to_vec())));
        assert_eq!(s.event_header().read_cursor, s.event_header().write_cursor);
    }

    #[test]
    fn a_torn_or_foreign_mapping_is_rejected_before_any_cursor() {
        // Null pointer.
        assert!(unsafe { SharedSection::from_mapped(std::ptr::null_mut(), 4096) }.is_err());

        // Truncated: the descriptor promises more than the mapping holds.
        let (mut words, total) = mapped_image(4096, 512);
        let base = words.as_mut_ptr() as *mut u8;
        assert!(unsafe { SharedSection::from_mapped(base, total - 1) }.is_err());

        // Foreign magic.
        let (mut words, total) = mapped_image(4096, 512);
        let base = words.as_mut_ptr() as *mut u8;
        unsafe { (base as *mut SectionHeader).as_mut().unwrap().magic = 0xDEAD_BEEF };
        assert!(unsafe { SharedSection::from_mapped(base, total) }.is_err());

        // The event ring claims a different capacity than the descriptor.
        let (mut words, total) = mapped_image(4096, 512);
        let base = words.as_mut_ptr() as *mut u8;
        let desc = SectionHeader::new(4096, 512);
        unsafe {
            (*(base.add(desc.event_offset as usize) as *mut RingHeader)).capacity = 123;
        }
        assert!(unsafe { SharedSection::from_mapped(base, total) }.is_err());
    }

    /// `from_mapped` must reject; returns the error message (the Ok
    /// type has no `Debug`, so `unwrap_err` cannot be used).
    fn reject(base: *mut u8, total: u64) -> String {
        match unsafe { SharedSection::from_mapped(base, total) } {
            Ok(_) => panic!("torn mapping must be rejected"),
            Err(err) => err,
        }
    }

    /// Build an image from an arbitrary (possibly malicious) descriptor:
    /// ring headers are only placed where the descriptor says they live
    /// and those offsets fit the buffer.
    fn image_with(desc: SectionHeader) -> (Vec<u64>, u64) {
        let total = desc.section_size();
        let mut words = vec![0u64; (total as usize).div_ceil(8)];
        let base = words.as_mut_ptr() as *mut u8;
        unsafe {
            (base as *mut SectionHeader).write(desc);
            if (desc.event_offset as usize) + core::mem::size_of::<RingHeader>() <= total as usize {
                (base.add(desc.event_offset as usize) as *mut RingHeader)
                    .write(RingHeader::new(RING_KIND_EVENTS, desc.event_capacity));
            }
            if (desc.command_offset as usize) + core::mem::size_of::<RingHeader>() <= total as usize
            {
                (base.add(desc.command_offset as usize) as *mut RingHeader)
                    .write(RingHeader::new(RING_KIND_COMMANDS, desc.command_capacity));
            }
        }
        (words, total)
    }

    /// Layout containment and cursor sanity (W3 fuzz hardening): a
    /// descriptor whose rings escape the section, collapse to zero or
    /// contradict the cursors is rejected **before** any header is
    /// dereferenced 鈥?the old code trusted `event_offset` blindly.
    #[test]
    fn a_layout_that_escapes_or_contradicts_the_section_is_rejected() {
        // event_offset far past the mapping while `total` stays small:
        // the old validation accepted this and then read out of bounds.
        let mut desc = SectionHeader::new(4096, 512);
        desc.event_offset = 1 << 40;
        let (mut words, total) = image_with(desc);
        let base = words.as_mut_ptr() as *mut u8;
        let err = reject(base, total);
        assert!(err.contains("not contained"), "unexpected error: {err}");

        // Zero-capacity ring: modulo arithmetic would divide by zero.
        let mut desc = SectionHeader::new(4096, 512);
        desc.event_capacity = 0;
        desc.command_offset = desc.event_payload_offset(); // keep layout sane-ish
        let (mut words, total) = image_with(desc);
        let base = words.as_mut_ptr() as *mut u8;
        let err = reject(base, total);
        assert!(err.contains("not contained"), "unexpected error: {err}");

        // Event payload overlapping the command ring header.
        let desc = SectionHeader {
            magic: flowlens_abi::RING_MAGIC,
            abi_version: flowlens_abi::ABI_VERSION,
            header_size: core::mem::size_of::<SectionHeader>() as u16,
            event_offset: core::mem::size_of::<SectionHeader>() as u64,
            event_capacity: 4096,
            command_offset: 104, // 8-aligned so the layout check is reached
            command_capacity: 512,
            flags: 0,
            reserved: 0,
        };
        let (mut words, total) = image_with(desc);
        let base = words.as_mut_ptr() as *mut u8;
        let err = reject(base, total);
        assert!(err.contains("not contained"), "unexpected error: {err}");

        // Consumer ahead of producer: a torn mapping, not a fresh ring.
        let (mut words, total) = mapped_image(4096, 512);
        let base = words.as_mut_ptr() as *mut u8;
        let desc = SectionHeader::new(4096, 512);
        unsafe {
            let h = &mut *(base.add(desc.event_offset as usize) as *mut RingHeader);
            h.read_cursor = 10;
            h.write_cursor = 0;
        }
        let err = reject(base, total);
        assert!(err.contains("cursors"), "unexpected error: {err}");

        // More pending bytes than the ring can hold: inconsistent too.
        let (mut words, total) = mapped_image(4096, 512);
        let base = words.as_mut_ptr() as *mut u8;
        let desc = SectionHeader::new(4096, 512);
        unsafe {
            let h = &mut *(base.add(desc.event_offset as usize) as *mut RingHeader);
            h.write_cursor = 100_000; // capacity is only4096
        }
        let err = reject(base, total);
        assert!(err.contains("cursors"), "unexpected error: {err}");
    }
}
