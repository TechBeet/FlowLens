//! `ALE_FLOW_ESTABLISHED` attribution classify (M8 W2 item 1, kernel
//! half): pull the flow's endpoints and owning PID out of the filter
//! engine's classify inputs.
//!
//! The struct layouts below are transcribed from the **public WDK
//! headers** (`fwpsk.h`, `fwpstypes.h` — clean-room rule plan §1.4) and
//! were ground-truthed by compiling `offsetof`/`sizeof` probes against
//! the very same headers on the build host:
//!
//! * `FWPS_INCOMING_VALUES0`  = `{ u16 layerId, u32 valueCount, ptr }`
//!   → 24 bytes, `incomingValue` at offset 8;
//! * `FWPS_INCOMING_VALUE0`   = `{ FWP_VALUE0 value }` → 16 bytes;
//! * `FWP_VALUE0`             = `{ FWP_DATA_TYPE type, union }` →
//!   16 bytes, `type` at 0 and the union (u32/ptr/u64) at 8;
//! * `FWPS_INCOMING_METADATA_VALUES0.processId` → **offset 64**
//!   (`u32 currentMetadataValues, u32 flags, u64 reserved,
//!   FWPS_DISCARD_METADATA0(16), u64 flowHandle, u32 ipHeaderSize,
//!   u32 transportHeaderSize, ptr processPath, u64 token, u64 processId`);
//! * field indices follow the `FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_*`
//!   enum order; the PID is valid only when the
//!   `FWPS_METADATA_FIELD_PROCESS_ID` (bit 5 = 32) flag is set.
//!
//! Every surprise yields `None` — attribution is fail-open: never guess
//! an owner, just drop the record (plan §5.4 item 5).

use flowlens_abi::FlowAttrRecord;

/// `FWPS_METADATA_FIELD_PROCESS_ID` from `FWPS_METADATA_FIELD0`
/// (`fwpsk.h`): bit 5 of `currentMetadataValues`.
const FWPS_METADATA_FIELD_PROCESS_ID: u32 = 32;
/// `FWP_UINT32` (`fwptypes.h` `FWP_DATA_TYPE`) — every field the record
/// reads must arrive as this type or the record is dropped.
const FWP_UINT32: i32 = 3;

// `FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_*` indices (fwpsk.h enum order:
// APP_ID=0, USER_ID=1, IP_LOCAL_ADDRESS=2, IP_LOCAL_ADDRESS_TYPE=3,
// IP_LOCAL_PORT=4, IP_PROTOCOL=5, IP_REMOTE_ADDRESS=6, IP_REMOTE_PORT=7).
const FIELD_LOCAL_ADDRESS: usize = 2;
const FIELD_LOCAL_PORT: usize = 4;
const FIELD_REMOTE_ADDRESS: usize = 6;
const FIELD_REMOTE_PORT: usize = 7;
/// Highest field index the record needs; `valueCount` must exceed it.
const FIELD_MAX: usize = FIELD_REMOTE_PORT;

/// `FWP_VALUE0` (`fwpstypes.h`): `type` at 0, union at 8, total 16 —
/// `repr(C)` inserts the4-byte pad exactly as the C compiler does.
#[repr(C)]
#[derive(Clone, Copy)]
struct FwpValue0 {
    r#type: i32,
    value: u64,
}

/// `FWPS_INCOMING_VALUE0` (`fwpstypes.h`).
#[repr(C)]
#[derive(Clone, Copy)]
struct FwpsIncomingValue0 {
    value: FwpValue0,
}

/// `FWPS_INCOMING_VALUES0` (`fwpstypes.h`).
#[repr(C)]
struct FwpsIncomingValues0 {
    layer_id: u16,
    value_count: u32,
    incoming_value: *const FwpsIncomingValue0,
}

/// The prefix of `FWPS_INCOMING_METADATA_VALUES0` (`fwpsk.h`) up to and
/// including `processId` — the only field this callout consumes. Field
/// sizes/order match the header; the `offset_of` assertions below pin
/// the layout so a header drift fails the build, not the runtime.
#[repr(C)]
struct FwpsIncomingMetadataValues0 {
    current_metadata_values: u32,
    flags: u32,
    reserved: u64,
    discard_metadata: [u8; 16],
    flow_handle: u64,
    ip_header_size: u32,
    transport_header_size: u32,
    process_path: *mut u8,
    token: u64,
    process_id: u64,
}

const _: () = {
    assert!(core::mem::offset_of!(FwpsIncomingMetadataValues0, process_id) == 64);
    assert!(core::mem::size_of::<FwpsIncomingValue0>() == 16);
    assert!(core::mem::offset_of!(FwpValue0, value) == 8);
    // { u16 layerId@0, u32 valueCount@4, ptr@8 } →16 bytes.
    assert!(core::mem::size_of::<FwpsIncomingValues0>() == 16);
};

/// Extract the attribution record from the classify inputs.
///
/// Returns `None` for every surprise: PID flag not set, `valueCount`
/// too small for the fields we need, a field arriving with the wrong
/// `FWP_DATA_TYPE`, a port above `u16::MAX`, or a PID that does not fit
/// `u32` — the caller drops the event instead of guessing an owner.
///
/// # Safety
/// `fixed` and `meta` must point at the `FWPS_INCOMING_VALUES0` /
/// `FWPS_INCOMING_METADATA_VALUES0` blocks the filter engine passed to
/// `classifyFn` for `ALE_FLOW_ESTABLISHED_V4`, and must stay valid for
/// the duration of this call (the engine guarantees both).
pub(crate) unsafe fn flow_attr_from_raw(
    fixed: *const u8,
    meta: *const u8,
) -> Option<FlowAttrRecord> {
    // SAFETY: caller contract — engine-owned, call-duration-valid blocks.
    let values = unsafe { &*(fixed as *const FwpsIncomingValues0) };
    // SAFETY: as above.
    let metadata = unsafe { &*(meta as *const FwpsIncomingMetadataValues0) };

    if metadata.current_metadata_values & FWPS_METADATA_FIELD_PROCESS_ID == 0 {
        return None; // no PID in this indication: nothing honest to report
    }
    if values.value_count as usize <= FIELD_MAX {
        return None; // schema shorter than the record needs (wrong layer?)
    }

    let field = |index: usize| -> Option<u32> {
        // SAFETY: `index <= FIELD_MAX < valueCount`, the engine allocates
        // `valueCount` contiguous16-byte `FWPS_INCOMING_VALUE0` slots, and
        // the base pointer is engine-owned for this call.
        let slot = unsafe {
            &*((values.incoming_value as *const u8)
                .add(index * core::mem::size_of::<FwpsIncomingValue0>())
                as *const FwpsIncomingValue0)
        };
        if slot.value.r#type != FWP_UINT32 {
            return None; // unexpected schema type: fail open
        }
        // Union member is stored little-endian at offset 8 (Windows is
        // LE-only), so the low32 bits are the field value.
        Some(slot.value.value as u32)
    };

    Some(FlowAttrRecord {
        local_addr: field(FIELD_LOCAL_ADDRESS)?,
        local_port: u16::try_from(field(FIELD_LOCAL_PORT)?).ok()?,
        _pad0: 0,
        remote_addr: field(FIELD_REMOTE_ADDRESS)?,
        remote_port: u16::try_from(field(FIELD_REMOTE_PORT)?).ok()?,
        _pad1: 0,
        pid: u32::try_from(metadata.process_id).ok()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a fake `FWPS_INCOMING_VALUES0` + array pair: a header block
    /// whose `incomingValue` pointer aims at a `count`-slot array with
    /// the given `(index, value)` pairs typed `FWP_UINT32`.
    fn fixed_values(count: usize, fields: &[(usize, u32)]) -> (Vec<u8>, Vec<u8>) {
        let mut array = vec![0u8; count * core::mem::size_of::<FwpsIncomingValue0>()];
        for (index, value) in fields {
            let base = index * core::mem::size_of::<FwpsIncomingValue0>();
            if base + core::mem::size_of::<FwpsIncomingValue0>() > array.len() {
                continue; // out-of-range fields are the caller's bug, skip
            }
            array[base..base + 4].copy_from_slice(&FWP_UINT32.to_le_bytes());
            array[base + 8..base + 12].copy_from_slice(&value.to_le_bytes());
        }
        let mut header = vec![0u8; core::mem::size_of::<FwpsIncomingValues0>()];
        header[0..2].copy_from_slice(&9u16.to_le_bytes()); // layerId (unused)
        header[4..8].copy_from_slice(&(count as u32).to_le_bytes());
        header[8..16].copy_from_slice(&(array.as_ptr() as u64).to_le_bytes());
        (header, array)
    }

    /// Fake metadata block: flag bit set (or not) + PID at offset 64.
    fn metadata(pid_flag: bool, pid: u64) -> Vec<u8> {
        let mut meta = vec![0u8; 72];
        if pid_flag {
            meta[0..4].copy_from_slice(&FWPS_METADATA_FIELD_PROCESS_ID.to_le_bytes());
        }
        meta[64..72].copy_from_slice(&pid.to_le_bytes());
        meta
    }

    fn required_fields() -> [(usize, u32); 4] {
        [
            (FIELD_LOCAL_ADDRESS, 0x0100_007F), // 127.0.0.1 in MIB/WFP form
            (FIELD_LOCAL_PORT, 51_201),
            (FIELD_REMOTE_ADDRESS, 0x0B0A_020A), // 10.2.10.11
            (FIELD_REMOTE_PORT, 443),
        ]
    }

    #[test]
    fn happy_path_extracts_endpoints_and_pid() {
        let (header, _array) = fixed_values(10, &required_fields());
        let meta = metadata(true, 4242);
        let rec = unsafe { flow_attr_from_raw(header.as_ptr(), meta.as_ptr()) }
            .expect("well-formed inputs produce a record");
        assert_eq!(rec.local_addr, 0x0100_007F);
        assert_eq!(rec.local_port, 51_201);
        assert_eq!(rec.remote_addr, 0x0B0A_020A);
        assert_eq!(rec.remote_port, 443);
        assert_eq!(rec.pid, 4242);
        assert_eq!(rec.encode().len(), FlowAttrRecord::LEN);
    }

    #[test]
    fn missing_pid_flag_drops_the_record() {
        let (header, _array) = fixed_values(10, &required_fields());
        let meta = metadata(false, 4242);
        assert!(unsafe { flow_attr_from_raw(header.as_ptr(), meta.as_ptr()) }.is_none());
    }

    #[test]
    fn short_value_schema_drops_the_record() {
        // valueCount =7: index 7 (REMOTE_PORT) would be out of bounds.
        let (header, _array) = fixed_values(7, &required_fields());
        let meta = metadata(true, 4242);
        assert!(unsafe { flow_attr_from_raw(header.as_ptr(), meta.as_ptr()) }.is_none());
    }

    #[test]
    fn wrong_field_type_drops_the_record() {
        let (mut header, mut array) = fixed_values(10, &required_fields());
        // Corrupt the LOCAL_PORT slot's type (FWP_UINT8 instead).
        let base = FIELD_LOCAL_PORT * core::mem::size_of::<FwpsIncomingValue0>();
        array[base..base + 4].copy_from_slice(&0i32.to_le_bytes());
        // Repair the pointer after mutating the array (it may have moved).
        header[8..16].copy_from_slice(&(array.as_ptr() as u64).to_le_bytes());
        let meta = metadata(true, 4242);
        assert!(unsafe { flow_attr_from_raw(header.as_ptr(), meta.as_ptr()) }.is_none());
    }

    #[test]
    fn oversized_port_or_pid_drops_the_record() {
        let (header, _array) = fixed_values(
            10,
            &[
                (FIELD_LOCAL_ADDRESS, 1),
                (FIELD_LOCAL_PORT, 70_000), // > u16::MAX
                (FIELD_REMOTE_ADDRESS, 2),
                (FIELD_REMOTE_PORT, 443),
            ],
        );
        let meta = metadata(true, 4242);
        assert!(unsafe { flow_attr_from_raw(header.as_ptr(), meta.as_ptr()) }.is_none());

        let (header, _array) = fixed_values(10, &required_fields());
        let meta = metadata(true, u64::from(u32::MAX) + 1); // PID does not fit u32
        assert!(unsafe { flow_attr_from_raw(header.as_ptr(), meta.as_ptr()) }.is_none());
    }
}
