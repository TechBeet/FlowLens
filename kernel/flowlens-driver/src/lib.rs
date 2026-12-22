//! FlowLens WFP callout driver (M8, wdk-rs route — R2 decision).
//!
//! Registers the FlowLens attribution callout with the Windows
//! Filtering Platform in [`driver_entry`] and unregisters it on unload.
//! Since M8 W2 the classify function is the real attribution half: it
//! extracts the flow's endpoints + owning PID from the engine's
//! `ALE_FLOW_ESTABLISHED` inputs (`classify`) and pushes them to the
//! service over the shared section (`event_view`), observe-only
//! (`FWP_ACTION_CONTINUE` — attribution never changes an outcome).
//!
//! The WFP surface used here (`FWPS_CALLOUT0`, `FWPS_CLASSIFY_OUT0`,
//! `FwpsCalloutRegister0`, ...) is declared from the **public** headers
//! `fwpsk.h` / `fwpstypes.h` / `fwptypes.h`: wdk-sys's `ApiSubset::Base`
//! covers `ntifs.h`/`ntddk.h` only and has no networking subset, so the
//! filter-engine registration calls are not generated for us. Clean-room
//! rule (plan §1.4): public WFP documentation only, no translated
//! pseudocode.

// The test target links std (which owns the panic lang item); only the
// real kernel image needs `wdk_panic`'s handler.
#![cfg_attr(not(test), no_std)]

#[cfg(not(test))]
extern crate wdk_panic;

/// ALE attribution classify: extracting endpoints + PID from the
/// engine's classify inputs (M8 W2 item 1, kernel half).
mod classify;
/// Cross-side round-trip test (kernel producer view × user-mode engine
/// over one section image); compiled only for `cargo test`.
#[cfg(test)]
mod cross_tests;
/// Device object + IRP dispatch (contract §4/§5: CREATE/READ/WRITE/
/// IOCTL/CLEANUP over the dual-ring section).
pub mod device;
/// The mapped event ring as seen by the classify path: publish/revoke
/// under a DISPATCH-safe spinlock (M8 W2).
mod event_view;
/// Pended cursor-read tracking for the READ dispatch (contract §4.2).
pub mod notify;
/// Packet source for the WFP backend (M8 P1): copying frames out of the
/// engine's `NET_BUFFER_LIST` at the `IPPACKET_V4` classify.
mod packet;
/// Kernel-side data-plane ring view (M8 W1 entry point): the producer half
/// of the dual-ring section, sharing `flowlens-ring` cursor rules with the
/// user-mode engine.
pub mod ring;
/// Push-down rule store (M8 W2): `CMD_PUSH_RULE` records evaluated below
/// the service with the shared `flowlens-abi` predicate.
pub mod rules;

use core::ffi::c_void;
use core::sync::atomic::{AtomicU32, Ordering};

use wdk_sys::{DRIVER_OBJECT, NTSTATUS, PCUNICODE_STRING, STATUS_SUCCESS};

/// Callout key of the hello-callout. The service registers the matching
/// `FwpmCalloutAdd0` entry under this same GUID (flowlens-capture
/// `wfp_regs`), and both halves compile from
/// `flowlens_abi::FLOWLENS_CALLOUT_KEY` so they cannot drift apart.
const CALLOUT_KEY: Guid = Guid {
    data1: flowlens_abi::FLOWLENS_CALLOUT_KEY.data1,
    data2: flowlens_abi::FLOWLENS_CALLOUT_KEY.data2,
    data3: flowlens_abi::FLOWLENS_CALLOUT_KEY.data3,
    data4: flowlens_abi::FLOWLENS_CALLOUT_KEY.data4,
};

/// `GUID` layout from `guiddef.h`: `data1..data4` in C order.
#[repr(C)]
struct Guid {
    data1: u32,
    data2: u16,
    data3: u16,
    data4: [u8; 8],
}

/// Packet-capture callout key, inbound (`IPPACKET_V4` layer).
const PACKET_IN_KEY: Guid = Guid {
    data1: flowlens_abi::FLOWLENS_PACKET_CALLOUT_KEY_INBOUND.data1,
    data2: flowlens_abi::FLOWLENS_PACKET_CALLOUT_KEY_INBOUND.data2,
    data3: flowlens_abi::FLOWLENS_PACKET_CALLOUT_KEY_INBOUND.data3,
    data4: flowlens_abi::FLOWLENS_PACKET_CALLOUT_KEY_INBOUND.data4,
};

/// Packet-capture callout key, outbound (`IPPACKET_V4` layer).
const PACKET_OUT_KEY: Guid = Guid {
    data1: flowlens_abi::FLOWLENS_PACKET_CALLOUT_KEY_OUTBOUND.data1,
    data2: flowlens_abi::FLOWLENS_PACKET_CALLOUT_KEY_OUTBOUND.data2,
    data3: flowlens_abi::FLOWLENS_PACKET_CALLOUT_KEY_OUTBOUND.data3,
    data4: flowlens_abi::FLOWLENS_PACKET_CALLOUT_KEY_OUTBOUND.data4,
};

/// `FWPS_CLASSIFY_OUT0` (`fwpstypes.h`): the classification result the
/// filter engine passes into `classifyFn` and reads back afterwards.
#[repr(C)]
struct FwpsClassifyOut0 {
    /// `FWP_ACTION_TYPE` (`typedef UINT32` in `fwptypes.h`).
    action_type: u32,
    out_context: u64,
    filter_id: u64,
    rights: u32,
    flags: u32,
    reserved: u32,
}

/// `FWPS_RIGHT_ACTION_WRITE` (`fwpstypes.h`): when set in `rights`, the
/// callout may write `action_type`.
const FWPS_RIGHT_ACTION_WRITE: u32 = 0x0000_0001;
/// `FWP_ACTION_CONTINUE` (`fwptypes.h`): `0x6 | FWP_ACTION_FLAG_NON_TERMINATING (0x2000)`
/// — pass the decision to the next filter, i.e. change nothing.
const FWP_ACTION_CONTINUE: u32 = 0x0000_2006;

/// `FWPS_CALLOUT_CLASSIFY_FN0` (`fwpsk.h`). The engine-owned pointed-to
/// structures stay opaque: the hello-callout only writes `classify_out`.
type ClassifyFn0 = extern "system" fn(
    in_fixed_values: *const c_void,
    in_meta_values: *const c_void,
    layer_data: *mut c_void,
    filter: *const c_void,
    flow_context: u64,
    classify_out: *mut FwpsClassifyOut0,
);

/// `FWPS_CALLOUT_NOTIFY_FN0` (`fwpsk.h`).
type NotifyFn0 = extern "system" fn(
    notify_type: u32,
    filter_key: *const Guid,
    filter: *const c_void,
) -> NTSTATUS;

/// `FWPS_CALLOUT_FLOW_DELETE_NOTIFY_FN0` (`fwpsk.h`).
type FlowDeleteFn0 = extern "system" fn(layer_id: u16, callout_id: u32, flow_context: u64);

/// `FWPS_CALLOUT0` (`fwpsk.h`): what `FwpsCalloutRegister0` consumes.
#[repr(C)]
struct FwpsCallout0 {
    callout_key: Guid,
    flags: u32,
    classify_fn: Option<ClassifyFn0>,
    notify_fn: Option<NotifyFn0>,
    flow_delete_fn: Option<FlowDeleteFn0>,
}

unsafe extern "system" {
    /// Registers `callout_info` with the filter engine and writes the
    /// runtime callout id (`fwpkclnt.lib`). The first argument associates
    /// the callout with a device object for IRP cleanup; the hello-callout
    /// queues no IRPs and passes null (fwpsk.h allows this).
    fn FwpsCalloutRegister0(
        callout: *mut c_void,
        callout_info: *const FwpsCallout0,
        callout_id: *mut u32,
    ) -> NTSTATUS;

    /// Unregisters the callout by the id `FwpsCalloutRegister0` returned.
    fn FwpsCalloutUnregisterById0(callout_id: u32) -> NTSTATUS;
}

/// Attribution classify: keep the engine's current decision (`CONTINUE`
/// — attribution never changes an outcome) and, while a capture is
/// armed, push the flow's endpoints + owning PID to the service as
/// `EVT_FLOW_ATTR` (M8 W2 item 1; every surprise in the parse is a
/// dropped record, never a guessed owner).
extern "system" fn attribution_classify(
    in_fixed_values: *const c_void,
    in_meta_values: *const c_void,
    _layer_data: *mut c_void,
    _filter: *const c_void,
    _flow_context: u64,
    classify_out: *mut FwpsClassifyOut0,
) {
    if classify_out.is_null() {
        return;
    }
    // SAFETY: the filter engine passes a valid `FWPS_CLASSIFY_OUT0` that
    // outlives this call; `rights` gates writes to `action_type`.
    unsafe {
        let out = &mut *classify_out;
        if out.rights & FWPS_RIGHT_ACTION_WRITE != 0 {
            out.action_type = FWP_ACTION_CONTINUE;
        }
    }
    if in_fixed_values.is_null() || in_meta_values.is_null() {
        return;
    }
    // SAFETY: both pointers are the engine-owned classify inputs for
    // this callout's layer and outlive the call (fwpsk.h contract);
    // `flow_attr_from_raw` re-validates everything it reads.
    let Some(record) = (unsafe {
        classify::flow_attr_from_raw(in_fixed_values as *const u8, in_meta_values as *const u8)
    }) else {
        return; // fail-open: drop, never guess
    };
    let payload = record.encode();
    event_view::push_flow_attr(&payload);
}

/// Packet capture classify, inbound (`INBOUND_IPPACKET_V4`): see
/// [`classify_packet`].
extern "system" fn packet_classify_in(
    _in_fixed_values: *const c_void,
    _in_meta_values: *const c_void,
    layer_data: *mut c_void,
    _filter: *const c_void,
    _flow_context: u64,
    classify_out: *mut FwpsClassifyOut0,
) {
    classify_packet(flowlens_abi::DIR_INBOUND, layer_data, classify_out);
}

/// Packet capture classify, outbound (`OUTBOUND_IPPACKET_V4`): see
/// [`classify_packet`].
extern "system" fn packet_classify_out(
    _in_fixed_values: *const c_void,
    _in_meta_values: *const c_void,
    layer_data: *mut c_void,
    _filter: *const c_void,
    _flow_context: u64,
    classify_out: *mut FwpsClassifyOut0,
) {
    classify_packet(flowlens_abi::DIR_OUTBOUND, layer_data, classify_out);
}

/// The WFP backend's packet source (M8 P1): keep the engine's decision
/// (`CONTINUE` — capture never changes an outcome), then push every
/// frame of the indication's `NET_BUFFER_LIST` to the service as
/// `EVT_PACKET`. Any surprise in one frame's copy drops that frame
/// (fail-open) and the walk continues with the next buffer.
fn classify_packet(direction: u32, layer_data: *mut c_void, classify_out: *mut FwpsClassifyOut0) {
    if !classify_out.is_null() {
        // SAFETY: engine-owned `FWPS_CLASSIFY_OUT0`, outliving the call;
        // `rights` gates writes to `action_type`.
        unsafe {
            let out = &mut *classify_out;
            if out.rights & FWPS_RIGHT_ACTION_WRITE != 0 {
                out.action_type = FWP_ACTION_CONTINUE;
            }
        }
    }
    if layer_data.is_null() {
        return;
    }
    // SAFETY: fwpsk.h — at the IPPACKET layers `layerData` is the
    // engine-owned `NET_BUFFER_LIST` for the duration of this call.
    unsafe {
        let mut current = (*(layer_data as *const packet::NetBufferList)).first_net_buffer;
        while !current.is_null() {
            let frame = current;
            // Walk the chain before pushing: the push borrows `frame`
            // only for the copy, but read `next` up front anyway.
            current = (*frame).next;
            event_view::push_packet(direction, |dst| packet::copy_frame(frame, dst));
        }
    }
}

/// Notification hook: acknowledge every filter-engine event.
extern "system" fn hello_notify(
    _notify_type: u32,
    _filter_key: *const Guid,
    _filter: *const c_void,
) -> NTSTATUS {
    STATUS_SUCCESS
}

/// Runtime id of the attribution callout; 0 until [`driver_entry`]
/// succeeds and again after unload unregisters it.
static CALLOUT_ID: AtomicU32 = AtomicU32::new(0);
/// Runtime ids of the two packet-capture callouts (M8 P1), same
/// lifecycle as [`CALLOUT_ID`].
static PACKET_IN_ID: AtomicU32 = AtomicU32::new(0);
static PACKET_OUT_ID: AtomicU32 = AtomicU32::new(0);

/// The attribution callout this driver registers with the filter
/// engine: `ALE_FLOW_ESTABLISHED` (the service adds the matching
/// `FWPM_CALLOUT0` + filter under the same key, flowlens-capture
/// `wfp_regs`).
static HELLO_CALLOUT: FwpsCallout0 = FwpsCallout0 {
    callout_key: CALLOUT_KEY,
    flags: 0,
    classify_fn: Some(attribution_classify),
    notify_fn: Some(hello_notify),
    flow_delete_fn: None,
};

/// Inbound packet-capture callout (`INBOUND_IPPACKET_V4`, M8 P1).
static PACKET_IN_CALLOUT: FwpsCallout0 = FwpsCallout0 {
    callout_key: PACKET_IN_KEY,
    flags: 0,
    classify_fn: Some(packet_classify_in),
    notify_fn: Some(hello_notify),
    flow_delete_fn: None,
};

/// Outbound packet-capture callout (`OUTBOUND_IPPACKET_V4`, M8 P1).
static PACKET_OUT_CALLOUT: FwpsCallout0 = FwpsCallout0 {
    callout_key: PACKET_OUT_KEY,
    flags: 0,
    classify_fn: Some(packet_classify_out),
    notify_fn: Some(hello_notify),
    flow_delete_fn: None,
};

/// Register every callout this driver owns; on failure the caller
/// unrolls what got registered (the loader skips `DriverUnload` when
/// `DriverEntry` fails, so the unwind is explicit).
fn register_all_callouts() -> NTSTATUS {
    let registrations: [(*const FwpsCallout0, &AtomicU32); 3] = [
        (&HELLO_CALLOUT, &CALLOUT_ID),
        (&PACKET_IN_CALLOUT, &PACKET_IN_ID),
        (&PACKET_OUT_CALLOUT, &PACKET_OUT_ID),
    ];
    for (info, id) in registrations {
        let mut callout_id: u32 = 0;
        // SAFETY: each `info` is a valid immutable `FWPS_CALLOUT0`
        // static; the engine copies it. A null device object is allowed
        // for callouts that queue no IRPs (fwpsk.h).
        let status = unsafe { FwpsCalloutRegister0(core::ptr::null_mut(), info, &mut callout_id) };
        if status < 0 {
            return status;
        }
        id.store(callout_id, Ordering::SeqCst);
    }
    STATUS_SUCCESS
}

/// Unregister every callout whose id is still held (idempotent: the
/// swap zeroes each slot exactly once).
fn unregister_all_callouts() {
    for id in [
        CALLOUT_ID.swap(0, Ordering::SeqCst),
        PACKET_IN_ID.swap(0, Ordering::SeqCst),
        PACKET_OUT_ID.swap(0, Ordering::SeqCst),
    ] {
        if id != 0 {
            let _ = unsafe { FwpsCalloutUnregisterById0(id) };
        }
    }
}

/// Driver entry point required by the Windows loader.
///
/// # Safety
/// The Windows loader calls this with a valid driver object and registry
/// path; the body dereferences both raw interfaces.
// SAFETY: "DriverEntry" is the required symbol name for Windows driver
// entry points. No other function in this compilation unit exports this
// name, preventing symbol conflicts. Gated off under `test` so a user-mode
// test binary never claims the symbol.
#[cfg_attr(not(test), unsafe(export_name = "DriverEntry"))]
pub unsafe extern "system" fn driver_entry(
    driver: &mut DRIVER_OBJECT,
    _registry_path: PCUNICODE_STRING,
) -> NTSTATUS {
    driver.DriverUnload = Some(driver_unload);

    // Register all three callouts (attribution + packet in/out). On
    // failure the loader will NOT call DriverUnload, so unroll here
    // rather than leaking the registrations that did land.
    let status = register_all_callouts();
    if status < 0 {
        unregister_all_callouts();
        return status;
    }

    // Device object + dispatch table (contract §1.1/§4).
    if let Err(status) = unsafe { device::install(driver) } {
        unregister_all_callouts();
        return status;
    }
    STATUS_SUCCESS
}

/// Unload: unregister the callout, then tear down the device (CLEANUP
/// frees the rings for a handle-backed stop; this covers driver unload).
extern "C" fn driver_unload(driver: *mut DRIVER_OBJECT) {
    // Unregister every callout first: `FwpsCalloutUnregisterById0`
    // waits out in-flight classifies, so nothing can be pushing when
    // the section goes away below (M8 P1: three callouts now).
    unregister_all_callouts();
    // SAFETY: the loader owns `driver` until this routine returns.
    unsafe { device::remove_all_devices(driver) };
}
