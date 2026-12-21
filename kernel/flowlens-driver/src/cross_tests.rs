//! Cross-side round trip: the **kernel producer view** (`EventRing`, this
//! crate) and the **user-mode consumer** (`WfpEngine`, flowlens-capture)
//! operating on ONE section image — the in-process half of gate G1's
//! "kernel/usermode round trip" (the loaded-driver half waits on the G0
//! load gate, docs/M8_PLAN.md §8).
//!
//! If either side ever drifts in its byte layout, cursor rule or header
//! validation, this test fails: the payload is encoded with the shared
//! `flowlens-abi` codec on one side and parsed back by the engine on the
//! other, over the exact bytes the IOCTL hands out.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use flowlens_abi::{
    CMD_INJECT, CMD_START_CAPTURE, DIR_INBOUND, EVT_PACKET, PacketRecord, RING_KIND_COMMANDS,
    RING_KIND_EVENTS, RingHeader, SectionHeader, StartCaptureCmd,
};
use flowlens_capture::{Direction, Engine, EngineConfig, SharedSection, WfpEngine};

use crate::ring::EventRing;

/// The exact image the driver's `IOCTL_GET_SECTION` produces: descriptor
/// first, both ring headers at its offsets, payload regions after.
/// Backed by `Vec<u64>` so every offset keeps its8-byte alignment.
fn mapped_image(event_capacity: u64, command_capacity: u64) -> (Vec<u64>, SectionHeader, u64) {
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
    (words, desc, total)
}

#[test]
fn kernel_producer_and_usermode_consumer_share_one_section() {
    const EVENT_CAPACITY: u64 = 4096;
    const COMMAND_CAPACITY: u64 = 512;
    let (mut words, desc, total) = mapped_image(EVENT_CAPACITY, COMMAND_CAPACITY);
    let base = words.as_mut_ptr() as *mut u8;

    // The user-mode side binds the very same bytes the IOCTL returns.
    let section = Arc::new(Mutex::new(
        unsafe { SharedSection::from_mapped(base, total) }.expect("valid image"),
    ));
    let mut engine = WfpEngine::new();
    engine.bind(Arc::clone(&section)).expect("bind validates");
    engine.start(&EngineConfig::default()).expect("start");

    // The kernel side consumes the start command out of ring2...
    let (kind, _sid, cmd_payload) = section
        .lock()
        .unwrap()
        .pop_command()
        .expect("the start command arrived");
    assert_eq!(kind, CMD_START_CAPTURE);
    assert!(
        StartCaptureCmd::decode(&cmd_payload).is_some(),
        "wire form decodes"
    );

    // ...and produces an event through the driver's own EventRing view.
    let meta = PacketRecord {
        timestamp_micros: 4_242,
        direction: DIR_INBOUND,
        packet_len: 4,
    };
    let mut payload = [0u8; PacketRecord::PREFIX_LEN + 4];
    payload[..PacketRecord::PREFIX_LEN].copy_from_slice(&meta.encode());
    payload[PacketRecord::PREFIX_LEN..].copy_from_slice(b"ping");
    let mut kernel_view = unsafe {
        EventRing::new(
            base.add(desc.event_offset as usize) as *mut RingHeader,
            base.add(desc.event_payload_offset() as usize),
            EVENT_CAPACITY,
        )
    }
    .expect("kernel view validates the same headers");
    assert!(kernel_view.try_push(EVT_PACKET, 7, &payload));

    // The user-mode engine reads those exact bytes back as a packet.
    let packet = engine
        .recv_packet(Duration::from_millis(500))
        .expect("poll")
        .expect("the packet crossed the boundary");
    assert_eq!(packet.timestamp_micros, 4_242);
    assert_eq!(packet.direction, Direction::Inbound);
    assert_eq!(packet.data, b"ping");

    // Cursor agreement: after the consumer drained the ring, the kernel
    // view observes read_cursor == write_cursor (the data half of the
    // cursor-notify contract, RE §4.2).
    let header = unsafe { &*(base.add(desc.event_offset as usize) as *const RingHeader) };
    assert!(header.write_cursor > 0, "the producer advanced");
    assert_eq!(header.read_cursor, header.write_cursor);

    // And the opposite direction: the engine's command bytes are readable
    // from the kernel's view of ring2.
    assert_eq!(engine.send_packet(b"frame-bytes").expect("inject"), 11);
    let (kind, _sid, cmd_payload) = section
        .lock()
        .unwrap()
        .pop_command()
        .expect("the inject command arrived");
    assert_eq!(kind, CMD_INJECT);
    assert_eq!(cmd_payload, b"frame-bytes");
}
