//! Device object + IRP dispatch (M8 W1; interop contract 搂4/搂5 鈥?//! behavior only, plan 搂1.4 clean-room rules).
//!
//! * **CREATE** 鈥?single client: a second open is
//!   `STATUS_INVALID_DEVICE_REQUEST` (contract 搂4.1).
//! * **READ** 鈥?pends (a fixed table under the cancel spin lock) and
//!   completes with the event ring's write cursor: one completed read =
//!   one new event (contract 搂4.2). Cancel completes `STATUS_CANCELLED`.
//! * **WRITE** 鈥?doorbell: the command bytes already live in the command
//!   ring; the write's first `u32` is their total length (contract 搂4.3).
//!   `Information` = consumed bytes, `0` for an invalid/unknown command.
//! * **IOCTL_GET_SECTION** 鈥?allocates the dual-ring section, maps it
//!   into the calling process and returns its address (contract 搂5.1).
//! * **CLEANUP/CLOSE** 鈥?cancels pended reads, frees the section, clears
//!   the client flag (contract 搂4.4).
//!
//! Every section/pending-list access runs under the *cancel spin lock* 鈥?//! the same lock the cancel routine is invoked with 鈥?so list, cancel and
//! section lifetime can never race each other, and no pool allocation is
//! needed anywhere on these paths.

use core::sync::atomic::{AtomicPtr, Ordering};

use flowlens_abi::{
    CMD_START_CAPTURE, CMD_STOP_CAPTURE, COMMAND_RING_SIZE, DEVICE_DOS_LINK_PATH, DEVICE_NT_PATH,
    EVENT_RING_SIZE, EventRecordHeader, FILE_DEVICE_FLOWLENS, IOCTL_GET_SECTION,
    RING_KIND_COMMANDS, RING_KIND_EVENTS, SectionHeader, SectionInfo,
};
use flowlens_ring::consume_record;
use wdk_sys::ntddk::{
    IoAcquireCancelSpinLock, IoCreateDevice, IoCreateSymbolicLink, IoDeleteDevice,
    IoDeleteSymbolicLink, IoFreeMdl, IoReleaseCancelSpinLock, IofCompleteRequest,
    MmAllocatePagesForMdl, MmFreePagesFromMdl, MmMapLockedPagesSpecifyCache, MmUnmapLockedPages,
    RtlInitUnicodeString,
};
use wdk_sys::{
    DO_DIRECT_IO, FILE_DEVICE_SECURE_OPEN, IRP_MJ_CLEANUP, IRP_MJ_CLOSE, IRP_MJ_CREATE,
    IRP_MJ_DEVICE_CONTROL, IRP_MJ_READ, IRP_MJ_WRITE, KIRQL, KPROCESSOR_MODE, MEMORY_CACHING_TYPE,
    NTSTATUS, PCWSTR, PDEVICE_OBJECT, PDRIVER_CANCEL, PDRIVER_OBJECT, PHYSICAL_ADDRESS, PVOID,
    STATUS_BUFFER_TOO_SMALL, STATUS_CANCELLED, STATUS_INSUFFICIENT_RESOURCES,
    STATUS_INVALID_DEVICE_REQUEST, STATUS_INVALID_PARAMETER, STATUS_PENDING, STATUS_SUCCESS, ULONG,
    UNICODE_STRING,
};

/// bindgen nests enum constants in underscore-prefixed modules; these
/// aliases carry the exact `wdm.h` types the FFI signatures expect.
const MM_CACHED: MEMORY_CACHING_TYPE = wdk_sys::_MEMORY_CACHING_TYPE::MmCached;
const KERNEL_MODE: KPROCESSOR_MODE = wdk_sys::_MODE::KernelMode as KPROCESSOR_MODE;
const USER_MODE: KPROCESSOR_MODE = wdk_sys::_MODE::UserMode as KPROCESSOR_MODE;
const NORMAL_PAGE_PRIORITY: ULONG = wdk_sys::_MM_PAGE_PRIORITY::NormalPagePriority as ULONG;

use crate::notify::PendingReads;

/// `MDL_MAPPED_TO_SYSTEM_VA` (wdm.h): the MDL already carries a system
/// address, so no second mapping is needed. `MdlFlags` is a `SHORT`.
const MDL_MAPPED_TO_SYSTEM_VA: i16 = 0x0001;

/// `SL_PENDING_RETURNED` (wdm.h): set by `IoMarkIrpPending` on the
/// current stack location so completion can see a STATUS_PENDING was
/// returned.
const SL_PENDING_RETURNED: u8 = 0x01;

/// `IoMarkIrpPending` is `FORCEINLINE` in wdm.h — not an ntoskrnl
/// export — so the header's body is reproduced here: mark the current
/// stack location with `SL_PENDING_RETURNED`.
///
/// # Safety
/// `irp` must be a live IRP with a valid current stack location.
unsafe fn mark_irp_pending(irp: wdk_sys::PIRP) {
    unsafe {
        let stack = current_stack(irp);
        (*stack).Control |= SL_PENDING_RETURNED;
    }
}

/// `IoSetCancelRoutine` is `FORCEINLINE` in wdm.h: an atomic swap of the
/// IRP's cancel routine returning the previous one. It never invokes the
/// routine itself — the I/O manager does that under the cancel spin lock
/// — which is exactly why the `Cancel` check after this call in
/// `dispatch_read` settles every cancellation race.
///
/// # Safety
/// `irp` must be a live IRP; callers hold the cancel spin lock.
unsafe fn set_cancel_routine(irp: wdk_sys::PIRP, routine: PDRIVER_CANCEL) -> PDRIVER_CANCEL {
    // The field is a nullable function pointer; the same interlocked
    // exchange wdm.h performs, through an atomic pointer view.
    let slot = unsafe { &*(&raw const (*irp).CancelRoutine as *const AtomicPtr<()>) };
    let raw = match routine {
        Some(func) => func as *const (),
        None => core::ptr::null(),
    };
    let previous = slot.swap(raw as *mut (), Ordering::SeqCst);
    // SAFETY: a nullable function pointer and a raw pointer are the same
    // size; a null bit pattern maps to `None` (niche representation).
    unsafe { core::mem::transmute::<*const (), PDRIVER_CANCEL>(previous) }
}

/// The kernel's view of the dual-ring section (contract 搂5.1): pages
/// allocated once, mapped kernel-side for the driver and user-side for
/// the client that issued `IOCTL_GET_SECTION`.
struct SectionAlloc {
    mdl: wdk_sys::PMDL,
    kernel_va: PVOID,
    user_va: PVOID,
    desc: SectionHeader,
}

impl SectionAlloc {
    /// Unmap both sides and free the pages + MDL (contract 搂4.4 order).
    ///
    /// # Safety
    /// The section must not be mapped or referenced anywhere else (the
    /// caller holds the cancel spin lock, which excludes every reader).
    unsafe fn free(self) {
        unsafe {
            MmUnmapLockedPages(self.user_va, self.mdl);
            MmUnmapLockedPages(self.kernel_va, self.mdl);
            MmFreePagesFromMdl(self.mdl);
            IoFreeMdl(self.mdl);
        }
    }
}

/// Per-device state hanging off `DEVICE_OBJECT->DeviceExtension`.
struct DeviceExtension {
    /// `None` until the first `IOCTL_GET_SECTION` allocates it.
    section: Option<SectionAlloc>,
    /// Pended cursor reads (always touched under the cancel spin lock).
    pending: PendingReads<wdk_sys::PIRP>,
    /// Single-client flag (contract 搂4.1).
    client_registered: bool,
    /// Capture armed flag: `CMD_START_CAPTURE`/`CMD_STOP_CAPTURE`
    /// (W1 records it; the WFP callout layer consumes it in W2).
    capturing: bool,
    /// Push-down rules from `CMD_PUSH_RULE` (W2 item 3): matched below
    /// the service so noise never reaches user mode. Zeroed extension =
    /// empty store.
    rules: crate::rules::RuleStore,
}

/// # Safety
/// `device` must be a live device object created by [`install`].
unsafe fn extension(device: PDEVICE_OBJECT) -> *mut DeviceExtension {
    unsafe { (*device).DeviceExtension as *mut DeviceExtension }
}

/// Complete an IRP with `status`/`Information` (contract 搂4: `Information`
/// is the byte count the READ/WRITE/IOCTL reports).
///
/// # Safety
/// `irp` must be a live IRP owned by the caller.
unsafe fn complete(irp: wdk_sys::PIRP, status: NTSTATUS, information: usize) {
    unsafe {
        (*irp).IoStatus.__bindgen_anon_1.Status = status;
        (*irp).IoStatus.Information = information as u64;
        IofCompleteRequest(irp, 0);
    }
}

/// The current IRP's stack location (wdk-sys does not generate
/// `IoGetCurrentIrpStackLocation`; the field path is the same structure).
///
/// # Safety
/// `irp` must be a live IRP.
unsafe fn current_stack(irp: wdk_sys::PIRP) -> *mut wdk_sys::IO_STACK_LOCATION {
    unsafe {
        (*irp)
            .Tail
            .Overlay
            .__bindgen_anon_2
            .__bindgen_anon_1
            .CurrentStackLocation
    }
}

/// System address of the buffer an IRP's MDL describes 鈥?the
/// `IoGetSystemAddressForMdlSafe` logic (reuse an existing mapping,
/// otherwise create one) without the macro.
///
/// # Safety
/// `mdl` must be a live MDL owned by `irp`.
pub(crate) unsafe fn system_address(mdl: wdk_sys::PMDL) -> Option<PVOID> {
    unsafe {
        if (*mdl).MdlFlags & MDL_MAPPED_TO_SYSTEM_VA != 0 {
            return Some((*mdl).MappedSystemVa);
        }
        let addr = MmMapLockedPagesSpecifyCache(
            mdl,
            KERNEL_MODE,
            MM_CACHED,
            core::ptr::null_mut(),
            0,
            NORMAL_PAGE_PRIORITY,
        );
        if addr.is_null() { None } else { Some(addr) }
    }
}

/// Write the event ring's current write cursor into a pended read's
/// buffer (contract 搂4.2: the first8 bytes of the user buffer).
///
/// # Safety
/// `irp` must be a live IRP with an MDL the caller validated.
unsafe fn write_cursor(irp: wdk_sys::PIRP, cursor: u64) -> bool {
    unsafe {
        let mdl = (*irp).MdlAddress;
        if mdl.is_null() {
            return false;
        }
        let Some(addr) = system_address(mdl) else {
            return false;
        };
        core::ptr::copy_nonoverlapping(cursor.to_le_bytes().as_ptr(), addr.cast::<u8>(), 8);
        true
    }
}

/// The event ring's write cursor, or0 when the section is not mapped
/// yet (a READ can only arrive after `IOCTL_GET_SECTION`, but be robust).
///
/// # Safety
/// The caller holds the cancel spin lock (section cannot be freed).
unsafe fn event_cursor(ext: *mut DeviceExtension) -> u64 {
    unsafe {
        match &(*ext).section {
            Some(sec) => {
                let header = sec.kernel_va as *const flowlens_abi::RingHeader;
                (*header).write_cursor
            }
            None => 0,
        }
    }
}

/// Create the device object + symbolic link and wire the dispatch table
/// (contract 搂1.1/搂4). Called once from `DriverEntry`; a failure leaves
/// nothing behind (the device is deleted before returning).
///
/// # Safety
/// `driver` must be the driver object being initialized.
pub(crate) unsafe fn install(driver: PDRIVER_OBJECT) -> Result<(), NTSTATUS> {
    let mut device_name_buf = [0u16; 32];
    let mut link_name_buf = [0u16; 32];
    let mut device_name = unsafe { nt_unicode(&mut device_name_buf, DEVICE_NT_PATH) };
    let mut device_object: PDEVICE_OBJECT = core::ptr::null_mut();

    let status = unsafe {
        IoCreateDevice(
            driver,
            core::mem::size_of::<DeviceExtension>() as u32,
            &mut device_name,
            FILE_DEVICE_FLOWLENS,
            FILE_DEVICE_SECURE_OPEN,
            0, // Exclusive = FALSE (contract 搂1.1)
            &mut device_object,
        )
    };
    if status < 0 {
        return Err(status);
    }

    // IoCreateDevice zeroes the extension; initialize explicitly so the
    // layout does not depend on that undocumented detail.
    unsafe {
        core::ptr::write_bytes(
            (*device_object).DeviceExtension as *mut DeviceExtension,
            0,
            1,
        );
    }

    let mut link_name = unsafe { nt_unicode(&mut link_name_buf, DEVICE_DOS_LINK_PATH) };
    let status = unsafe { IoCreateSymbolicLink(&mut link_name, &mut device_name) };
    if status < 0 {
        unsafe { IoDeleteDevice(device_object) };
        return Err(status);
    }

    // DO_DIRECT_IO: ReadFile/WriteFile carry MDLs (contract 搂1.1 step7).
    unsafe {
        (*device_object).Flags |= DO_DIRECT_IO;
    }

    unsafe {
        let major = &mut (*driver).MajorFunction;
        major[IRP_MJ_CREATE as usize] = Some(dispatch_create);
        major[IRP_MJ_CLOSE as usize] = Some(dispatch_close);
        major[IRP_MJ_CLEANUP as usize] = Some(dispatch_cleanup);
        major[IRP_MJ_READ as usize] = Some(dispatch_read);
        major[IRP_MJ_WRITE as usize] = Some(dispatch_write);
        major[IRP_MJ_DEVICE_CONTROL as usize] = Some(dispatch_device_control);
    }
    Ok(())
}

/// Remove every device this driver owns (called from `DriverUnload`).
///
/// # Safety
/// `driver` must be the unloading driver object; no IRP may be in flight.
pub(crate) unsafe fn remove_all_devices(driver: PDRIVER_OBJECT) {
    unsafe {
        let mut device = (*driver).DeviceObject;
        while !device.is_null() {
            let next = (*device).NextDevice;
            let ext = (*device).DeviceExtension as *mut DeviceExtension;
            if !ext.is_null() {
                // Same order as CLEANUP: revoke the classify view before
                // the section pages disappear (unload path).
                crate::event_view::revoke();
                if let Some(section) = (*ext).section.take() {
                    section.free();
                }
            }
            let mut link_buf = [0u16; 32];
            let mut link = nt_unicode(&mut link_buf, DEVICE_DOS_LINK_PATH);
            let _ = IoDeleteSymbolicLink(&mut link);
            IoDeleteDevice(device);
            device = next;
        }
    }
}

/// Fill `buf` with the UTF-16 form of `s` (NUL-terminated) and initialize
/// a `UNICODE_STRING` over it; `buf` must outlive the returned string.
///
/// # Safety
/// `buf` must have room for the string plus its terminator.
unsafe fn nt_unicode(buf: &mut [u16], s: &str) -> UNICODE_STRING {
    let mut len = 0usize;
    for unit in s.encode_utf16() {
        if len + 1 >= buf.len() {
            break;
        }
        buf[len] = unit;
        len += 1;
    }
    buf[len] = 0;
    let mut out: UNICODE_STRING = unsafe { core::mem::zeroed() };
    unsafe { RtlInitUnicodeString(&mut out, buf.as_ptr() as PCWSTR) };
    out
}

// ------------------------------------------------------------ dispatchers

unsafe extern "C" fn dispatch_create(device: PDEVICE_OBJECT, irp: wdk_sys::PIRP) -> NTSTATUS {
    let ext = unsafe { extension(device) };
    // Contract 搂4.1: single client; the flag lives under the cancel spin
    // lock so CREATE and CLEANUP can never disagree about it.
    let mut irql: KIRQL = 0;
    unsafe { IoAcquireCancelSpinLock(&mut irql) };
    let status = unsafe {
        if (*ext).client_registered {
            STATUS_INVALID_DEVICE_REQUEST
        } else {
            (*ext).client_registered = true;
            STATUS_SUCCESS
        }
    };
    unsafe { IoReleaseCancelSpinLock(irql) };
    unsafe { complete(irp, status, 0) };
    status
}

unsafe extern "C" fn dispatch_read(device: PDEVICE_OBJECT, irp: wdk_sys::PIRP) -> NTSTATUS {
    let ext = unsafe { extension(device) };
    let stack = unsafe { current_stack(irp) };

    // Contract 搂4.2: an MDL (DO_DIRECT_IO) and at least8 bytes out.
    let mdl = unsafe { (*irp).MdlAddress };
    if mdl.is_null() {
        unsafe { complete(irp, STATUS_INVALID_PARAMETER, 0) };
        return STATUS_INVALID_PARAMETER;
    }
    let length = unsafe { (*stack).Parameters.Read.Length };
    if (length as usize) < core::mem::size_of::<u64>() {
        unsafe { complete(irp, STATUS_BUFFER_TOO_SMALL, 0) };
        return STATUS_BUFFER_TOO_SMALL;
    }

    // One lock for cursor, list and cancel: the cancel routine is
    // invoked with this same lock held, so they cannot interleave.
    let mut irql: KIRQL = 0;
    unsafe { IoAcquireCancelSpinLock(&mut irql) };

    // Already canceled before we registered: nobody else owns it.
    if unsafe { (*irp).Cancel } != 0 {
        unsafe { IoReleaseCancelSpinLock(irql) };
        unsafe { complete(irp, STATUS_CANCELLED, 0) };
        return STATUS_CANCELLED;
    }

    let pended = unsafe { (*ext).pending.try_pend(irp) };
    match pended {
        Ok(()) => {
            unsafe {
                let _ = set_cancel_routine(irp, Some(cancel_read));
                if (*irp).Cancel != 0 {
                    // Canceled while registering: `remove` is the single
                    // ownership transfer 鈥?whoever completed it first
                    // (an inline cancel or the async cancel path) held
                    // the table lock too, so exactly one side completes.
                    let owned = (*ext).pending.remove(&irp).is_some();
                    IoReleaseCancelSpinLock(irql);
                    if owned {
                        complete(irp, STATUS_CANCELLED, 0);
                    }
                    return STATUS_CANCELLED;
                }
                // Still ours, and the lock excludes any completion until
                // we release it: mark pending, then hand the lock back.
                mark_irp_pending(irp);
                IoReleaseCancelSpinLock(irql);
            }
            STATUS_PENDING
        }
        Err(full) => {
            // Table full: complete immediately with the current cursor 鈥?            // a completed read still means "new data" (contract 搂4.2).
            let cursor = unsafe { event_cursor(ext) };
            unsafe { IoReleaseCancelSpinLock(irql) };
            let written = unsafe { write_cursor(full, cursor) };
            unsafe { complete(full, STATUS_SUCCESS, if written { 8 } else { 0 }) };
            STATUS_SUCCESS
        }
    }
}

/// Cancel routine: invoked by the I/O manager with the cancel spin lock
/// held (contract 搂4.2: cancel 鈫?`STATUS_CANCELLED`). Removal from the
/// pending table is the ownership transfer 鈥?`None` means the other path
/// (the registration-time check) already completed this IRP, and a
/// second completion would bugcheck.
unsafe extern "C" fn cancel_read(device: PDEVICE_OBJECT, irp: wdk_sys::PIRP) {
    let ext = unsafe { extension(device) };
    let removed = unsafe { (*ext).pending.remove(&irp) };
    if removed.is_some() {
        unsafe { complete(irp, STATUS_CANCELLED, 0) };
    }
}

unsafe extern "C" fn dispatch_write(device: PDEVICE_OBJECT, irp: wdk_sys::PIRP) -> NTSTATUS {
    let ext = unsafe { extension(device) };
    let stack = unsafe { current_stack(irp) };

    // Contract 搂4.3: MDL required, write length >=8 (first u32 = the
    // command total the user appended to the command ring).
    let mdl = unsafe { (*irp).MdlAddress };
    if mdl.is_null() {
        unsafe { complete(irp, STATUS_INVALID_PARAMETER, 0) };
        return STATUS_INVALID_PARAMETER;
    }
    let length = unsafe { (*stack).Parameters.Write.Length };
    if (length as usize) < core::mem::size_of::<u32>() {
        unsafe { complete(irp, STATUS_INSUFFICIENT_RESOURCES, 0) };
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    let Some(addr) = (unsafe { system_address(mdl) }) else {
        unsafe { complete(irp, STATUS_INSUFFICIENT_RESOURCES, 0) };
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let total = unsafe { core::ptr::read_unaligned(addr.cast::<u32>()) } as u64;

    // Section access under the cancel spin lock (excludes CLEANUP's
    // free); the user wrote the command bytes before ringing the bell,
    // so what we read here is already visible.
    let mut irql: KIRQL = 0;
    unsafe { IoAcquireCancelSpinLock(&mut irql) };
    let consumed = unsafe { execute_commands(ext, total) };
    unsafe { IoReleaseCancelSpinLock(irql) };
    unsafe { complete(irp, STATUS_SUCCESS, consumed as usize) };
    STATUS_SUCCESS
}

/// Consume up to `total` bytes of commands from the ring and apply them.
/// Returns the consumed byte count; `0` for an invalid length or an
/// unknown command (contract 搂4.3: `Information` = consumed, 0 = failure).
///
/// # Safety
/// The caller holds the cancel spin lock (the section cannot move).
unsafe fn execute_commands(ext: *mut DeviceExtension, total: u64) -> u64 {
    let Some(sec) = (unsafe { (*ext).section.as_ref() }) else {
        return 0;
    };
    let header = unsafe { &*(sec.kernel_va as *const flowlens_abi::RingHeader) };
    if total == 0 || header.read_cursor.saturating_add(total) > header.write_cursor {
        return 0; // the doorbell must not promise more than the ring holds
    }

    let payload_offset = flowlens_abi::SectionHeader::new(EVENT_RING_SIZE, COMMAND_RING_SIZE)
        .command_payload_offset();
    let capacity = header.capacity;
    let base = unsafe { (sec.kernel_va as *const u8).add(payload_offset as usize) };
    let mut consumed = 0u64;
    let header_mut = unsafe { &mut *(sec.kernel_va as *mut flowlens_abi::RingHeader) };
    // Fixed scratch (no allocator in the kernel path): a start command is
    // `16 + FILTER_MAX` bytes at most, so anything larger cannot be one.
    let mut payload_buf = [0u8; 512];

    while consumed < total {
        let offset = ((header_mut.read_cursor + consumed) % capacity) as usize;
        let mut raw = [0u8; 16];
        unsafe { read_wrapped_into(base, capacity as usize, offset, &mut raw) };
        let record_type = u32::from_le_bytes(raw[0..4].try_into().expect("4 bytes"));
        let payload_len = u32::from_le_bytes(raw[4..8].try_into().expect("4 bytes"));
        let record = EventRecordHeader {
            record_type,
            payload_len,
            session_id: u64::from_le_bytes(raw[8..16].try_into().expect("8 bytes")),
        };
        let span = record.span() as u64;
        if consumed + span > total {
            break; // the doorbell stopped mid-record: leave it for next time
        }

        let payload: &[u8] = if (payload_len as usize) <= payload_buf.len() {
            unsafe {
                read_wrapped_into(
                    base,
                    capacity as usize,
                    (offset + 16) % capacity as usize,
                    &mut payload_buf[..payload_len as usize],
                )
            };
            &payload_buf[..payload_len as usize]
        } else {
            &[] // not a start command (those fit the scratch); no need to read
        };

        let known = match record_type {
            CMD_START_CAPTURE => flowlens_abi::StartCaptureCmd::decode(payload).map(|cmd| {
                // W1 records the intent; the W2 classify path consumes
                // it through `event_view` (attribution pushes only while
                // a capture is armed).
                let _ = cmd;
                unsafe { (*ext).capturing = true };
                crate::event_view::set_capturing(true);
            }),
            CMD_STOP_CAPTURE => {
                unsafe { (*ext).capturing = false };
                crate::event_view::set_capturing(false);
                Some(())
            }
            flowlens_abi::CMD_INJECT => {
                // Injection lands with the W2 data plane; the command is
                // accounted for now so the ring never re-reads it.
                Some(())
            }
            flowlens_abi::CMD_PUSH_RULE => flowlens_abi::RuleSpec::decode(payload).map(|rule| {
                // W2 rule push-down: install below the service. `push`
                // counts its own drop when the store is full; the record
                // consumes either way so the ring never wedges.
                let _installed = unsafe { (*ext).rules.push(rule) };
            }),
            _ => None,
        };
        if known.is_none() {
            break; // unknown command: stop consuming (contract 搂4.3)
        }
        consume_record(header_mut, &record);
        consumed += span;
    }
    consumed
}

/// The wrap-aware read twin of the producer's write: `out.len()` bytes
/// from `offset` in a `capacity`-byte ring, split at the end (the modulo
/// mapping layer 鈥?same rule as `flowlens-capture::ring`).
///
/// # Safety
/// `base` must reference `capacity` mapped bytes (the section's payload
/// region) and `out` must not alias it.
unsafe fn read_wrapped_into(base: *const u8, capacity: usize, offset: usize, out: &mut [u8]) {
    let len = out.len();
    if len == 0 {
        return;
    }
    let offset = offset % capacity;
    let first = (capacity - offset).min(len);
    unsafe {
        core::ptr::copy_nonoverlapping(base.add(offset), out.as_mut_ptr(), first);
        if first < len {
            core::ptr::copy_nonoverlapping(base, out.as_mut_ptr().add(first), len - first);
        }
    }
}

unsafe extern "C" fn dispatch_device_control(
    device: PDEVICE_OBJECT,
    irp: wdk_sys::PIRP,
) -> NTSTATUS {
    let ext = unsafe { extension(device) };
    let stack = unsafe { current_stack(irp) };
    let params = unsafe { &(*stack).Parameters.DeviceIoControl };

    if params.IoControlCode != IOCTL_GET_SECTION {
        unsafe { complete(irp, STATUS_INVALID_DEVICE_REQUEST, 0) };
        return STATUS_INVALID_DEVICE_REQUEST;
    }
    if (params.OutputBufferLength as usize) < core::mem::size_of::<SectionInfo>() {
        unsafe { complete(irp, STATUS_BUFFER_TOO_SMALL, 0) };
        return STATUS_BUFFER_TOO_SMALL;
    }

    let mut irql: KIRQL = 0;
    unsafe { IoAcquireCancelSpinLock(&mut irql) };
    let result = unsafe { map_section_locked(ext) };
    unsafe { IoReleaseCancelSpinLock(irql) };

    let Some(info) = result else {
        unsafe { complete(irp, STATUS_INSUFFICIENT_RESOURCES, 0) };
        return STATUS_INSUFFICIENT_RESOURCES;
    };
    let buffer = unsafe { (*irp).AssociatedIrp.SystemBuffer };
    if buffer.is_null() {
        unsafe { complete(irp, STATUS_INVALID_PARAMETER, 0) };
        return STATUS_INVALID_PARAMETER;
    }
    unsafe {
        core::ptr::copy_nonoverlapping(
            &info as *const SectionInfo as *const u8,
            buffer.cast::<u8>(),
            core::mem::size_of::<SectionInfo>(),
        );
        complete(irp, STATUS_SUCCESS, core::mem::size_of::<SectionInfo>());
    }
    STATUS_SUCCESS
}

/// Allocate + map the dual-ring section once and answer with its address
/// (contract 搂5.1: pages mapped into the *calling* process).
///
/// # Safety
/// The caller holds the cancel spin lock.
unsafe fn map_section_locked(ext: *mut DeviceExtension) -> Option<SectionInfo> {
    if let Some(sec) = unsafe { (*ext).section.as_ref() } {
        // Same client reconnecting within one handle: reuse the mapping.
        return Some(SectionInfo {
            section_va: sec.user_va as usize as u64,
            section_size: sec.desc.section_size(),
        });
    }

    let desc = SectionHeader::new(EVENT_RING_SIZE, COMMAND_RING_SIZE);
    let size = desc.section_size();
    let mdl = unsafe {
        MmAllocatePagesForMdl(
            core::mem::zeroed(), // lowest acceptable address
            phys_max(),          // highest acceptable address
            core::mem::zeroed(), // no boundary requirement
            size,
        )
    };
    if mdl.is_null() {
        return None;
    }
    let kernel_va = unsafe {
        MmMapLockedPagesSpecifyCache(
            mdl,
            KERNEL_MODE,
            MM_CACHED,
            core::ptr::null_mut(),
            0,
            NORMAL_PAGE_PRIORITY,
        )
    };
    if kernel_va.is_null() {
        unsafe {
            MmFreePagesFromMdl(mdl);
            IoFreeMdl(mdl)
        };
        return None;
    }
    let user_va = unsafe {
        MmMapLockedPagesSpecifyCache(
            mdl,
            USER_MODE,
            MM_CACHED,
            core::ptr::null_mut(),
            0,
            NORMAL_PAGE_PRIORITY,
        )
    };
    if user_va.is_null() {
        unsafe {
            MmUnmapLockedPages(kernel_va, mdl);
            MmFreePagesFromMdl(mdl);
            IoFreeMdl(mdl);
        }
        return None;
    }

    // Lay out descriptor + both ring headers in the fresh (zeroed) pages
    // so both sides read one deterministic image.
    unsafe {
        core::ptr::write(kernel_va as *mut SectionHeader, desc);
        core::ptr::write(
            (kernel_va as *mut u8).add(desc.event_offset as usize) as *mut flowlens_abi::RingHeader,
            flowlens_abi::RingHeader::new(RING_KIND_EVENTS, EVENT_RING_SIZE),
        );
        core::ptr::write(
            (kernel_va as *mut u8).add(desc.command_offset as usize)
                as *mut flowlens_abi::RingHeader,
            flowlens_abi::RingHeader::new(RING_KIND_COMMANDS, COMMAND_RING_SIZE),
        );
    }

    let info = SectionInfo {
        section_va: user_va as usize as u64,
        section_size: desc.section_size(),
    };
    unsafe {
        (*ext).section = Some(SectionAlloc {
            mdl,
            kernel_va,
            user_va,
            desc,
        });
        // Publish the event ring to the classify path (M8 W2): it can
        // only push while this view is live, and CLEANUP revokes it
        // under the same lock before the pages are freed.
        if let Some(section) = &(*ext).section {
            crate::event_view::publish(
                (section.kernel_va as *mut u8).add(section.desc.event_offset as usize)
                    as *mut flowlens_abi::RingHeader,
                (section.kernel_va as *mut u8).add(section.desc.event_payload_offset() as usize),
                section.desc.event_capacity,
            );
        }
    }
    Some(info)
}

/// Highest acceptable physical address for the ring allocation
/// (`MAXULONG64`): `PHYSICAL_ADDRESS` is the `LARGE_INTEGER` union, whose
/// `QuadPart` spans the full range set to `-1`.
fn phys_max() -> PHYSICAL_ADDRESS {
    PHYSICAL_ADDRESS { QuadPart: -1 }
}

unsafe extern "C" fn dispatch_cleanup(device: PDEVICE_OBJECT, irp: wdk_sys::PIRP) -> NTSTATUS {
    let ext = unsafe { extension(device) };
    // Contract 搂4.4 (W1 subset): cancel every pended read, free the
    // section, clear the client flag 鈥?all under the cancel spin lock so
    // no dispatch can observe a half-torn-down state. Idempotent: CLOSE
    // runs this body again after CLEANUP and finds nothing left.
    let mut irql: KIRQL = 0;
    unsafe { IoAcquireCancelSpinLock(&mut irql) };
    unsafe {
        (*ext).pending.drain(|pended| {
            set_cancel_routine(pended, None);
            complete(pended, STATUS_CANCELLED, 0);
        });
        // Revoke the classify path's view BEFORE the pages go: the
        // spinlock in `event_view` orders this against an in-flight
        // `push_flow_attr` (it cannot hold pointers past our acquire).
        crate::event_view::revoke();
        if let Some(section) = (*ext).section.take() {
            section.free();
        }
        (*ext).client_registered = false;
        (*ext).capturing = false;
        IoReleaseCancelSpinLock(irql);
    }
    unsafe { complete(irp, STATUS_SUCCESS, 0) };
    STATUS_SUCCESS
}

unsafe extern "C" fn dispatch_close(device: PDEVICE_OBJECT, irp: wdk_sys::PIRP) -> NTSTATUS {
    // CLOSE follows CLEANUP for the same handle; the cleanup body is
    // idempotent, so running it twice is harmless.
    unsafe { dispatch_cleanup(device, irp) }
}
