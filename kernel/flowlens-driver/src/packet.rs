//! Packet source for the WFP backend (M8 P1): copying frames out of the
//! filter engine's `NET_BUFFER_LIST` at the `IPPACKET_V4` classify.
//!
//! Layouts are transcribed from the **public WDK headers** (`km/ndis/
//! nbl.h`, clean-room rule plan §1.4) and ground-truthed by compiling
//! `offsetof` probes against those very headers on the build host:
//!
//! * `NET_BUFFER_LIST` { `Next`@0, `FirstNetBuffer`@8 } — total240 bytes
//!   (the tail after the head we read is carried as opaque padding);
//! * `NET_BUFFER`      { `Next`@0, `CurrentMdl`@8, `CurrentMdlOffset`@16,
//!   `DataLength`@24 (low half of the `{ULONG|SIZE_T}` union), ... } —
//!   total176 bytes, every field we touch pinned by `offset_of!`;
//! * `MDL` comes from `wdk-sys` (`wdm.h`),48 bytes.
//!
//! The copy core takes the address resolver as a parameter: production
//! passes `device::system_address` (maps the MDL when the engine has
//! not), tests pass the pre-mapped address directly — which also keeps
//! the `ntoskrnl` mapping call out of the test binary's import table.

use core::ffi::c_void;

use wdk_sys::{MDL, PMDL};

/// `NET_BUFFER_LIST` (`km/ndis/nbl.h`): only the head is transcribed —
/// `Next` and `FirstNetBuffer` are the first two pointers in every
/// layout revision; the remaining224 bytes are opaque here.
#[repr(C)]
pub(crate) struct NetBufferList {
    pub next: *mut NetBufferList,
    pub first_net_buffer: *mut NetBuffer,
    _tail: [u8; 224],
}

/// `NET_BUFFER` (`km/ndis/nbl.h`), transcribed in full so the
/// `offset_of!` assertions pin the three fields the copy walks.
#[repr(C)]
pub(crate) struct NetBuffer {
    pub(crate) next: *mut NetBuffer,
    current_mdl: *mut MDL,
    current_mdl_offset: u32,
    /// Padding of the `{ULONG DataLength; SIZE_T}` union to8 bytes.
    _length_union_pad: u32,
    data_length: u32,
    _length_union_tail: u32,
    mdl_chain: *mut MDL,
    data_offset: u32,
    _pad: u32,
    checksum_bias: u16,
    reserved: u16,
    ndis_pool_handle: *mut c_void,
    ndis_reserved: [*mut c_void; 2],
    protocol_reserved: [*mut c_void; 6],
    miniport_reserved: [*mut c_void; 4],
    data_physical_address: i64,
    /// `NDIS_HANDLE` union gated by `NDIS_SUPPORT_NDIS620` (on in the
    /// probe build: size lands at176 with it).
    offload_union: *mut c_void,
}

const _: () = {
    assert!(core::mem::size_of::<NetBufferList>() == 240);
    assert!(core::mem::offset_of!(NetBuffer, current_mdl) == 8);
    assert!(core::mem::offset_of!(NetBuffer, current_mdl_offset) == 16);
    assert!(core::mem::offset_of!(NetBuffer, data_length) == 24);
    assert!(core::mem::size_of::<NetBuffer>() == 176);
    // wdk-sys keeps the C field names (`wdm.h`).
    assert!(core::mem::size_of::<MDL>() == 48);
    assert!(core::mem::offset_of!(MDL, Next) == 0);
    assert!(core::mem::offset_of!(MDL, ByteCount) == 40);
    assert!(core::mem::offset_of!(MDL, MappedSystemVa) == 24);
};

/// Copy one `NET_BUFFER`'s bytes into `dst`, walking its MDL chain.
///
/// Returns `None` (fail-open: the frame is dropped, never pushed
/// truncated) when the chain ends before `data_length` bytes, an address
/// cannot be resolved, an MDL disagrees with itself, or the frame does
/// not fit `dst`.
///
/// # Safety
/// `first_mdl`/the MDL chain must be valid for `data_length` bytes for
/// the duration of the call (the filter engine guarantees both for the
/// classify call).
pub(crate) unsafe fn copy_from_mdl_chain(
    first_mdl: *const MDL,
    data_offset: usize,
    data_length: usize,
    dst: &mut [u8],
    resolve: impl Fn(*const MDL) -> Option<*mut c_void>,
) -> Option<usize> {
    let mut remaining = data_length;
    let mut offset = data_offset;
    let mut mdl = first_mdl;
    let mut written = 0usize;
    while remaining > 0 {
        if mdl.is_null() || written >= dst.len() {
            return None; // chain ran dry or the frame exceeds the cap
        }
        let base = resolve(mdl)?;
        // SAFETY: caller contract — the chain describes `data_length`
        // valid bytes; `base` points at byte0 of this MDL's range.
        let byte_count = unsafe { (*mdl).ByteCount as usize };
        if offset > byte_count {
            return None; // torn MDL: first segment shorter than the offset
        }
        let available = byte_count - offset;
        let take = available.min(remaining).min(dst.len() - written);
        // SAFETY: `take <= available` keeps the source inside the MDL's
        // range and `take <= dst.len() - written` inside `dst`.
        unsafe {
            core::ptr::copy_nonoverlapping(
                (base as *const u8).add(offset),
                dst.as_mut_ptr().add(written),
                take,
            );
        }
        written += take;
        remaining -= take;
        offset = 0; // only the first MDL carries the data offset
        // SAFETY: caller contract (chain validity).
        mdl = unsafe { (*mdl).Next };
    }
    Some(written)
}

/// Production wrapper: resolve addresses with the device's MDL helper.
///
/// # Safety
/// As [`copy_from_mdl_chain`]; `net_buffer` must be a live engine-owned
/// buffer for this classify call.
pub(crate) unsafe fn copy_frame(net_buffer: *const NetBuffer, dst: &mut [u8]) -> Option<usize> {
    // SAFETY: caller contract — engine-owned buffer.
    let buffer = unsafe { &*net_buffer };
    // SAFETY: caller contract propagates from `copy_frame`'s own
    // precondition (engine-owned chain valid for the classify call).
    unsafe {
        copy_from_mdl_chain(
            buffer.current_mdl,
            buffer.current_mdl_offset as usize,
            buffer.data_length as usize,
            dst,
            |mdl| crate::device::system_address(mdl as PMDL),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wdk_sys::MDL_MAPPED_TO_SYSTEM_VA;

    /// A pre-mapped MDL over `bytes` (the test resolver below hands its
    /// address straight back, so no `ntoskrnl` mapping call is linked).
    fn mapped_mdl(bytes: &[u8]) -> MDL {
        let mut mdl: MDL = unsafe { core::mem::zeroed() };
        mdl.MappedSystemVa = bytes.as_ptr() as *mut _;
        mdl.ByteCount = bytes.len() as u32;
        mdl.MdlFlags = MDL_MAPPED_TO_SYSTEM_VA as i16; // CSHORT in wdm.h
        mdl
    }

    /// The production resolver's mapped branch, without the kernel call.
    fn pre_mapped(mdl: *const MDL) -> Option<*mut c_void> {
        // SAFETY: test-built MDL, live for the test.
        let mdl = unsafe { &*mdl };
        if (mdl.MdlFlags as u32) & MDL_MAPPED_TO_SYSTEM_VA != 0 {
            Some(mdl.MappedSystemVa)
        } else {
            None
        }
    }

    #[test]
    fn single_mdl_frame_copies_verbatim() {
        let bytes = b"hello frame";
        let mdl = mapped_mdl(bytes);
        let mut dst = [0u8; 64];
        // SAFETY: test-built MDL over a live buffer.
        let len = unsafe { copy_from_mdl_chain(&mdl, 0, bytes.len(), &mut dst, pre_mapped) }
            .expect("copy succeeds");
        assert_eq!(len, bytes.len());
        assert_eq!(&dst[..len], bytes);
    }

    #[test]
    fn data_offset_skips_into_the_first_mdl() {
        let bytes = b"XXXXpayloadYY";
        let mdl = mapped_mdl(bytes);
        let mut dst = [0u8; 64];
        // SAFETY: as above.
        let len = unsafe { copy_from_mdl_chain(&mdl, 4, 7, &mut dst, pre_mapped) }
            .expect("copy succeeds");
        assert_eq!(&dst[..len], b"payload");
    }

    #[test]
    fn chained_mdls_join_in_order() {
        let first = b"AAAA";
        let second = b"BBBBBB";
        let mut mdl1 = mapped_mdl(first);
        let mdl2 = mapped_mdl(second);
        mdl1.Next = &mdl2 as *const MDL as *mut MDL;
        let mut dst = [0u8; 64];
        // SAFETY: both MDLs live on this stack for the call.
        let len = unsafe {
            copy_from_mdl_chain(&mdl1, 0, first.len() + second.len(), &mut dst, pre_mapped)
        }
        .expect("copy succeeds");
        assert_eq!(&dst[..len], b"AAAABBBBBB");
        // ...and the chain carries a data offset only on its first link.
        let mut dst = [0u8; 64];
        // SAFETY: as above.
        let len = unsafe {
            copy_from_mdl_chain(
                &mdl1,
                2,
                first.len() + second.len() - 2,
                &mut dst,
                pre_mapped,
            )
        }
        .expect("copy succeeds");
        assert_eq!(&dst[..len], b"AABBBBBB");
    }

    #[test]
    fn torn_chains_and_oversized_frames_are_dropped() {
        // Chain dry before data_length: None (never a truncated push).
        let mdl = mapped_mdl(b"short");
        let mut dst = [0u8; 64];
        // SAFETY: test-built MDL.
        let result = unsafe { copy_from_mdl_chain(&mdl, 0, 999, &mut dst, pre_mapped) };
        assert!(result.is_none(), "short chain must drop");

        // Frame larger than the destination cap: None.
        let mdl = mapped_mdl(b"big-frame-bytes");
        // SAFETY: as above.
        let result = unsafe { copy_from_mdl_chain(&mdl, 0, 15, &mut dst[..4], pre_mapped) };
        assert!(result.is_none(), "oversized frame must drop");

        // Offset past the MDL's own byte count: None.
        // SAFETY: as above.
        let result = unsafe { copy_from_mdl_chain(&mdl, 99, 1, &mut dst, pre_mapped) };
        assert!(result.is_none(), "impossible offset must drop");

        // Unresolvable address: None.
        // SAFETY: as above.
        let result = unsafe { copy_from_mdl_chain(&mdl, 0, 4, &mut dst, |_m| None) };
        assert!(result.is_none(), "unmapped MDL must drop");
    }
}
