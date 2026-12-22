//! The mapped event ring as seen by the WFP classify path (M8 W2).
//!
//! `classifyFn` runs on the filter engine's threads with no IRP context,
//! so it cannot reach the device extension the IOCTLs use. The section
//! pointers therefore live in this module, **published** by
//! `IOCTL_GET_SECTION` and **revoked** by CLEANUP/unload — both under
//! the same spinlock the classify path takes, so a push can never hold
//! pointers into pages that are being freed, and two CPUs classifying
//! concurrently are serialized (the ring's `try_push` is single-writer).
//!
//! Everything here is lock-only, allocation-free and DISPATCH-safe.

use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicBool, Ordering};

use flowlens_abi::{EVT_FLOW_ATTR, EVT_PACKET, PacketRecord, RingHeader};

use crate::ring::EventRing;

/// Minimal test-and-set spinlock (classify runs at ≤DISPATCH, where
/// sleeping is illegal; no allocator, no poisoning).
pub(crate) struct SpinLock(AtomicBool);

/// RAII release for [`SpinLock::lock`].
pub(crate) struct SpinGuard<'a>(&'a SpinLock);

impl SpinLock {
    pub(crate) const fn new() -> Self {
        Self(AtomicBool::new(false))
    }

    pub(crate) fn lock(&self) -> SpinGuard<'_> {
        while self
            .0
            .compare_exchange_weak(false, true, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            // Spender's backoff: wait for the owner to release, then retry.
            while self.0.load(Ordering::Relaxed) {
                core::hint::spin_loop();
            }
        }
        SpinGuard(self)
    }

    fn release(&self) {
        self.0.store(false, Ordering::Release);
    }
}

impl Drop for SpinGuard<'_> {
    fn drop(&mut self) {
        self.0.release();
    }
}

/// Interior mutability behind [`EVENT_LOCK`] (every access is locked).
struct SyncUnsafeCell<T>(UnsafeCell<T>);

// SAFETY: all reads/writes of the wrapped value happen under EVENT_LOCK
// (see module docs); the lock provides the synchronization.
unsafe impl<T> Sync for SyncUnsafeCell<T> {}

/// Where the event ring lives while a client holds the section.
#[derive(Clone, Copy)]
struct EventView {
    header: *mut RingHeader,
    payload: *mut u8,
    capacity: u64,
}

static EVENT_LOCK: SpinLock = SpinLock::new();
static EVENT_VIEW: SyncUnsafeCell<Option<EventView>> = SyncUnsafeCell(UnsafeCell::new(None));
/// Mirror of the `CMD_START_CAPTURE`/`CMD_STOP_CAPTURE` intent: only a
/// running capture wants attribution events (plan W2 consumes the flag
/// the command path records).
static CAPTURING: AtomicBool = AtomicBool::new(false);

/// Publish the event ring after the IOCTL built the section.
///
/// Re-publishing (a second mapping) simply replaces the view under the
/// same lock.
pub(crate) fn publish(header: *mut RingHeader, payload: *mut u8, capacity: u64) {
    let _guard = EVENT_LOCK.lock();
    // SAFETY: write under EVENT_LOCK; the pointers come from the section
    // the caller just allocated and owns until `revoke`.
    unsafe {
        *EVENT_VIEW.0.get() = Some(EventView {
            header,
            payload,
            capacity,
        });
    }
}

/// Revoke the view **before** the pages are freed (CLEANUP / unload) and
/// stop attribution pushes with it.
pub(crate) fn revoke() {
    let _guard = EVENT_LOCK.lock();
    // SAFETY: write under EVENT_LOCK (see `publish`).
    unsafe {
        *EVENT_VIEW.0.get() = None;
    }
    CAPTURING.store(false, Ordering::Release);
}

/// Capture-armed mirror set by the command path (`CMD_START/STOP_CAPTURE`).
pub(crate) fn set_capturing(on: bool) {
    CAPTURING.store(on, Ordering::Release);
}

/// Best-effort `EVT_FLOW_ATTR` push from the classify path: no section,
/// capture not armed or ring full → drop (fail-open, plan §5.4); never
/// blocks and never panics.
pub(crate) fn push_flow_attr(payload: &[u8]) {
    if !CAPTURING.load(Ordering::Acquire) {
        return;
    }
    let _guard = EVENT_LOCK.lock();
    // SAFETY: read under EVENT_LOCK; only `publish`/`revoke` mutate it.
    let view = unsafe { &*EVENT_VIEW.0.get() };
    let Some(current) = view else {
        return;
    };
    // SAFETY: the pointers were published by the IOCTL that owns the
    // section and are revoked under this same lock before any free.
    let Some(mut ring) =
        (unsafe { EventRing::new(current.header, current.payload, current.capacity) })
    else {
        return; // header no longer agrees (torn mapping): fail open
    };
    let _pushed = ring.try_push(EVT_FLOW_ATTR, 0, payload);
}

/// Largest frame the packet path pushes (prefix + frame); bigger frames
/// are dropped by the copy core (fail-open — a truncated frame would
/// corrupt reassembly, a missing one is just a gap).
const MAX_FRAME: usize = 8192;
/// Frame scratch for [`push_packet`]: prefix + frame, filled under
/// `EVENT_LOCK` so concurrent classifies cannot interleave.
static FRAME_SCRATCH: SyncUnsafeCell<[u8; PacketRecord::PREFIX_LEN + MAX_FRAME]> =
    SyncUnsafeCell(UnsafeCell::new([0; PacketRecord::PREFIX_LEN + MAX_FRAME]));

/// Push one captured frame as `EVT_PACKET` (M8 P1: the WFP packet
/// source). `fill` copies the frame bytes into the scratch region and
/// returns their length; `None` (frame too big, MDL chain torn) drops
/// the record fail-open. The `PacketRecord` prefix is stamped here with
/// `timestamp0` — the core loop replaces it with wall-clock on receipt.
pub(crate) fn push_packet(direction: u32, fill: impl FnOnce(&mut [u8]) -> Option<usize>) {
    if !CAPTURING.load(Ordering::Acquire) {
        return;
    }
    let _guard = EVENT_LOCK.lock();
    // SAFETY: read under EVENT_LOCK; only `publish`/`revoke` mutate it.
    let view = unsafe { &*EVENT_VIEW.0.get() };
    let Some(current) = view else {
        return;
    };
    // SAFETY: the pointers were published by the IOCTL that owns the
    // section and are revoked under this same lock before any free.
    let Some(mut ring) =
        (unsafe { EventRing::new(current.header, current.payload, current.capacity) })
    else {
        return; // header no longer agrees (torn mapping): fail open
    };
    // SAFETY: static scratch, exclusively owned under EVENT_LOCK.
    let scratch = unsafe { &mut *FRAME_SCRATCH.0.get() };
    let (prefix, frame) = scratch.split_at_mut(PacketRecord::PREFIX_LEN);
    let Some(frame_len) = fill(frame) else {
        return;
    };
    if frame_len > frame.len() {
        return; // defensive: a buggy filler must not over-read
    }
    let record = PacketRecord {
        timestamp_micros: 0, // stamped by the core loop on receipt
        direction,
        packet_len: frame_len as u32,
    };
    prefix.copy_from_slice(&record.encode());
    let _pushed = ring.try_push(
        EVT_PACKET,
        0,
        &scratch[..PacketRecord::PREFIX_LEN + frame_len],
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use flowlens_abi::{FlowAttrRecord, RING_KIND_EVENTS, SectionHeader};

    /// A real in-process section image the view can point at.
    fn image() -> (Vec<u64>, *mut RingHeader, *mut u8, u64) {
        let desc = SectionHeader::new(1024, 256);
        let total = desc.section_size();
        let mut words = vec![0u64; (total as usize).div_ceil(8)];
        let base = words.as_mut_ptr() as *mut u8;
        let (header, payload);
        unsafe {
            (base as *mut SectionHeader).write(desc);
            (base.add(desc.event_offset as usize) as *mut RingHeader)
                .write(RingHeader::new(RING_KIND_EVENTS, desc.event_capacity));
            header = base.add(desc.event_offset as usize) as *mut RingHeader;
            payload = base.add(desc.event_payload_offset() as usize);
        }
        (words, header, payload, desc.event_capacity)
    }

    fn attr_payload() -> [u8; FlowAttrRecord::LEN] {
        FlowAttrRecord {
            local_addr: 1,
            local_port: 2,
            _pad0: 0,
            remote_addr: 3,
            remote_port: 4,
            _pad1: 0,
            pid: 99,
        }
        .encode()
    }

    #[test]
    fn pushes_only_while_capturing_and_a_section_is_published() {
        revoke(); // known state (tests share the statics)
        let payload = attr_payload();

        // No section: drop.
        set_capturing(true);
        push_flow_attr(&payload);

        let (_words, header, ring_payload, capacity) = image();
        publish(header, ring_payload, capacity);

        push_flow_attr(&payload);
        let view_header = unsafe { &*header };
        assert_eq!(
            view_header.write_cursor,
            flowlens_abi::record_span(FlowAttrRecord::LEN as u32),
            "one record landed while armed with a live section"
        );

        // Capture stopped: no further pushes.
        set_capturing(false);
        push_flow_attr(&payload);
        let view_header = unsafe { &*header };
        assert_eq!(
            view_header.write_cursor,
            flowlens_abi::record_span(FlowAttrRecord::LEN as u32)
        );

        // Revoked: pushing again is a no-op even if re-armed.
        revoke();
        set_capturing(true);
        push_flow_attr(&payload);
        let view_header = unsafe { &*header };
        assert_eq!(
            view_header.write_cursor,
            flowlens_abi::record_span(FlowAttrRecord::LEN as u32)
        );
        revoke();
    }

    #[test]
    fn spinlock_serializes_and_releases_on_panic_free_paths() {
        let lock = SpinLock::new();
        {
            let a = lock.lock();
            let _ = &a; // held
            drop(a);
        }
        // Re-acquire proves the guard released.
        let b = lock.lock();
        drop(b);
    }

    #[test]
    fn packet_frames_land_as_evt_packet_with_zero_timestamp() {
        revoke();
        let (_words, header, ring_payload, capacity) = image();
        publish(header, ring_payload, capacity);
        set_capturing(true);

        // A frame the filler manages to produce...
        push_packet(flowlens_abi::DIR_INBOUND, |frame| {
            frame[..4].copy_from_slice(b"ping");
            Some(4)
        });
        // ...and one it refuses (torn MDL chain): dropped, no cursor move.
        push_packet(flowlens_abi::DIR_INBOUND, |_frame| None);

        let header_view = unsafe { &*header };
        let payload_len = core::mem::size_of::<PacketRecord>() + 4;
        let span = flowlens_abi::record_span(payload_len as u32);
        assert_eq!(header_view.write_cursor, span, "exactly one record landed");

        // The bytes on the wire decode as an EVT_PACKET record whose
        // PacketRecord prefix carries the stamped zero timestamp, the
        // given direction and the frame behind it.
        // SAFETY: the ring payload is live (the test owns `words`) and
        // the record fits (`write_cursor` was just asserted).
        let bytes = unsafe { core::slice::from_raw_parts(ring_payload, (span as usize).min(64)) };
        let record_type = u32::from_le_bytes(bytes[0..4].try_into().expect("4"));
        let wire_len = u32::from_le_bytes(bytes[4..8].try_into().expect("4"));
        assert_eq!(record_type, flowlens_abi::EVT_PACKET);
        assert_eq!(wire_len as usize, payload_len, "prefix + frame");
        let (record, frame) =
            PacketRecord::decode_prefix(&bytes[16..16 + payload_len]).expect("decodes");
        assert_eq!(record.timestamp_micros, 0, "core stamps wall-clock later");
        assert_eq!(record.direction, flowlens_abi::DIR_INBOUND);
        assert_eq!(record.packet_len, 4);
        assert_eq!(frame, b"ping");
        revoke();
    }
}
