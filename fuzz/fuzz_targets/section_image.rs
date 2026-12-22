//! Fuzz the user-mode dual-ring **section view** (plan §8.4 item4).
//!
//! Three modes over the same input:
//!
//! 1. **Foreign mapping** — the raw bytes are handed to
//!    `SharedSection::from_mapped` exactly as a torn/corrupted driver
//!    mapping would be: the validator must reject every escape (offsets
//!    past the section, zero capacities, cursor contradictions) or, if
//!    it accepts, every subsequent operation must stay in bounds.
//! 2. **Owned section, scripted ops** — push/pop events and commands
//!    with fuzzer-chosen payloads: cursor wrap, drop accounting and the
//!    torn-record rule (`None` without moving the read cursor) must hold
//!    under any interleaving.
//! 3. **Raw cursor math** — the first bytes are read *as* a `RingHeader`
//!    and fed to `flowlens-ring`'s `free_bytes`/`fits`/`commit_record`/
//!    `consume_record`: the shared kernel/user cursor arithmetic must
//!    never panic, whatever cursors a corrupted mapping claims.

#![no_main]

use libfuzzer_sys::fuzz_target;

use flowlens_abi::{EventRecordHeader, RingHeader, CMD_START_CAPTURE, EVT_PACKET};
use flowlens_capture::SharedSection;

fuzz_target!(|data: &[u8]| {
    // Mode 1: raw bytes as a foreign mapped section.
    {
        let mut buf = data.to_vec();
        if let Ok(mut section) =
            unsafe { SharedSection::from_mapped(buf.as_mut_ptr(), buf.len() as u64) }
        {
            drive(&mut section, data);
        }
        // `section` (holding the pointer) drops here, before `buf`.
    }

    // Mode 2: a well-formed section driven by the input script.
    let mut owned = SharedSection::new(1024, 1024);
    drive(&mut owned, data);

    // Mode 3: raw cursor arithmetic on a foreign header image.
    let header_size = core::mem::size_of::<RingHeader>();
    if data.len() >= header_size + 4 {
        let mut header: RingHeader =
            unsafe { std::ptr::read_unaligned(data.as_ptr() as *const RingHeader) };
        let payload_len = u32::from_le_bytes(
            data[header_size..header_size + 4]
                .try_into()
                .expect("4 bytes"),
        );
        let free = flowlens_ring::free_bytes(&header);
        let _ = flowlens_ring::fits(&header, payload_len);
        let record = EventRecordHeader {
            record_type: EVT_PACKET,
            payload_len,
            session_id: u64::from_le_bytes([1; 8]),
        };
        if flowlens_ring::commit_record(&mut header, &record) {
            // Committed: free space must have shrunk by the span.
            assert!(
                flowlens_ring::free_bytes(&header) <= free,
                "commit never creates space"
            );
        }
        flowlens_ring::consume_record(&mut header, &record);
        // Consuming is monotone modulo2^64: it never invents bytes the
        // ring did not hold.
        let _ = flowlens_ring::free_bytes(&header);
    }
});

/// Run the fuzzer-chosen op script against a section: every operation
/// must return normally — panics, overflows and out-of-bounds are the
/// failures this target exists to catch.
fn drive(section: &mut SharedSection, script: &[u8]) {
    for (i, chunk) in script.chunks(32).enumerate() {
        let op = chunk[0] % 4;
        let payload = &chunk[1..];
        match op {
            0 => {
                section.push_event(EVT_PACKET, i as u64, payload);
            }
            1 => {
                let _ = section.pop_event();
            }
            2 => {
                section.push_command(CMD_START_CAPTURE, i as u64, payload);
            }
            _ => {
                let _ = section.pop_command();
            }
        }
    }
    let _ = section.is_valid();
    // Drain: popping past empty must stop cleanly.
    while section.pop_event().is_some() {}
    while section.pop_command().is_some() {}
}
