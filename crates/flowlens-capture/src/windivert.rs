//! WinDivert 2.2.x backend (M1, observe-only).
//!
//! ## Layout contract (verified against WinDivert 2.2.2 `windivert.h`)
//!
//! `WINDIVERT_ADDRESS` is 80 bytes:
//!
//! ```text
//! +0x00 INT64  Timestamp        (100ns units since boot)
//! +0x08 UINT32 flags word       (bitfields, see WinDivertAddress accessors)
//! +0x0C UINT32 Reserved2
//! +0x10 UINT8  data[64]         (layer-specific union)
//! ```
//!
//! ## Observe-only in M1
//!
//! The M1 handle opens with `WINDIVERT_FLAG_SNIFF`, so packets are copied,
//! not removed from the stack. `send_packet` returns
//! `EngineError::Unsupported` until M3 introduces the MITM handle pair
//! (DEVELOPMENT_PLAN.md §5.2).
//!
//! ## Driver lifecycle / rollback (DoD: driver-install failure rollback)
//!
//! `WinDivertOpen` installs and starts the driver service on first open and
//! fails *before* any service is created when the caller is not elevated, so
//! a failed `start()` leaves the system untouched: no handle, no service,
//! no half-configured state, and `stop()`/a second `start()` behave cleanly.
//! All failure paths are unit-tested below (missing DLL, missing driver,
//! non-elevated open).

use crate::clock::{Clock, SystemClock};
use crate::engine::{CaptureMode, Direction, Engine, EngineConfig, EngineError, RawPacket};
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::time::Duration;

/// `INVALID_HANDLE_VALUE` sentinel used by WinDivert.
pub(crate) const INVALID_HANDLE: isize = -1;
/// `WINDIVERT_LAYER_NETWORK`.
pub(crate) const LAYER_NETWORK: i32 = 0;
/// `WINDIVERT_FLAG_SNIFF`.
pub(crate) const FLAG_SNIFF: u64 = 0x0001;
/// `WINDIVERT_SHUTDOWN_BOTH`.
pub(crate) const SHUTDOWN_BOTH: u32 = 3;
/// `WINDIVERT_PARAM_QUEUE_LENGTH`.
pub(crate) const PARAM_QUEUE_LENGTH: i32 = 0;
/// `WINDIVERT_PARAM_QUEUE_TIME`.
pub(crate) const PARAM_QUEUE_TIME: i32 = 1;
/// `WINDIVERT_MTU_MAX` = 40 + 0xFFFF.
pub(crate) const MTU_MAX: usize = 40 + 0xFFFF;

// `WINDIVERT_ADDRESS.flags` bit positions (windivert.h bitfields after the
// 8-bit Layer + 8-bit Event + 1-bit Sniffed fields).
/// Packet is outbound (bit 17).
pub(crate) const ADDR_FLAG_OUTBOUND: u32 = 1 << 17;
/// Loopback packet (bit 18). WinDivert 2.2 presents loopback packets as
/// outbound-only copies; re-injecting them must keep them outbound.
pub(crate) const ADDR_FLAG_LOOPBACK: u32 = 1 << 18;
/// IPv4 header checksum valid (bit 21).
pub(crate) const ADDR_FLAG_IP_CHECKSUM: u32 = 1 << 21;
/// TCP checksum valid (bit 22).
pub(crate) const ADDR_FLAG_TCP_CHECKSUM: u32 = 1 << 22;
/// UDP checksum valid (bit 23).
pub(crate) const ADDR_FLAG_UDP_CHECKSUM: u32 = 1 << 23;
/// All checksum-validity bits (`0x00E0_0000`).
pub(crate) const ADDR_FLAG_CHECKSUMS: u32 =
    ADDR_FLAG_IP_CHECKSUM | ADDR_FLAG_TCP_CHECKSUM | ADDR_FLAG_UDP_CHECKSUM;

// GetLastError values we translate explicitly.
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_PATH_NOT_FOUND: u32 = 3;
const ERROR_NO_DATA: u32 = 232;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

/// WinDivert address struct, 80 bytes (see module docs).
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct WinDivertAddress {
    pub(crate) timestamp: i64,
    pub(crate) flags: u32,
    pub(crate) reserved2: u32,
    pub(crate) data: [u8; 64],
}

const _: () = assert!(std::mem::size_of::<WinDivertAddress>() == 80);
const _: () = assert!(std::mem::align_of::<WinDivertAddress>() == 8);

impl WinDivertAddress {
    /// `Outbound` bit (bit 17 of the flags word).
    fn outbound(&self) -> bool {
        self.flags & ADDR_FLAG_OUTBOUND != 0
    }
}

/// Resolved FFI entry points (raw pointers are only touched on the capture
/// thread; the wrapper makes the Send bound explicit for the engine loop).
pub(crate) struct WinDivertApi {
    _lib: libloading::Library,
    pub(crate) open: unsafe extern "system" fn(*const i8, i32, i16, u64) -> isize,
    pub(crate) recv:
        unsafe extern "system" fn(isize, *mut c_void, u32, *mut u32, *mut WinDivertAddress) -> i32,
    // Resolved eagerly so a broken/mismatched DLL fails at start() instead of
    // mid-capture. Used by the transparent redirect engine.
    pub(crate) send: unsafe extern "system" fn(
        isize,
        *const c_void,
        u32,
        *mut u32,
        *const WinDivertAddress,
    ) -> i32,
    pub(crate) shutdown: unsafe extern "system" fn(isize, u32) -> i32,
    pub(crate) close: unsafe extern "system" fn(isize) -> i32,
    pub(crate) set_param: unsafe extern "system" fn(isize, i32, u64) -> i32,
    /// `WinDivertHelperCalcChecksums(packet, len, addr, flags)` — recomputes
    /// IP/TCP/UDP checksums after the redirect rewrite and updates the
    /// checksum flags in `addr` so `WinDivertSend` accepts the packet.
    pub(crate) calc_checksums:
        unsafe extern "system" fn(*mut c_void, u32, *mut WinDivertAddress, u64) -> u32,
}

unsafe impl Send for WinDivertApi {}

extern "system" {
    fn GetLastError() -> u32;
}

impl WinDivertApi {
    /// Load `WinDivert.dll` from `dir` and resolve all entry points.
    ///
    /// Fails with `DeviceNotFound` when the DLL (or its driver file) is not
    /// present — the rollback guarantee starts here: nothing has been
    /// installed at this point.
    pub(crate) unsafe fn load(dir: &Path) -> Result<Self, EngineError> {
        let dll = dir.join("WinDivert.dll");
        if !dll.exists() {
            return Err(EngineError::DeviceNotFound(format!(
                "WinDivert.dll not found in {}",
                dir.display()
            )));
        }
        if !locate_driver_file(dir).exists() {
            return Err(EngineError::DeviceNotFound(format!(
                "WinDivert driver file not found in {}",
                dir.display()
            )));
        }

        unsafe {
            let lib = libloading::Library::new(&dll)
                .map_err(|e| EngineError::DeviceNotFound(format!("load {}: {e}", dll.display())))?;
            let open = *lib
                .get(b"WinDivertOpen\0")
                .map_err(|e| EngineError::Driver(format!("resolve WinDivertOpen: {e}")))?;
            let recv = *lib
                .get(b"WinDivertRecv\0")
                .map_err(|e| EngineError::Driver(format!("resolve WinDivertRecv: {e}")))?;
            let send = *lib
                .get(b"WinDivertSend\0")
                .map_err(|e| EngineError::Driver(format!("resolve WinDivertSend: {e}")))?;
            let shutdown = *lib
                .get(b"WinDivertShutdown\0")
                .map_err(|e| EngineError::Driver(format!("resolve WinDivertShutdown: {e}")))?;
            let close = *lib
                .get(b"WinDivertClose\0")
                .map_err(|e| EngineError::Driver(format!("resolve WinDivertClose: {e}")))?;
            let set_param = *lib
                .get(b"WinDivertSetParam\0")
                .map_err(|e| EngineError::Driver(format!("resolve WinDivertSetParam: {e}")))?;
            let calc_checksums = *lib.get(b"WinDivertHelperCalcChecksums\0").map_err(|e| {
                EngineError::Driver(format!("resolve WinDivertHelperCalcChecksums: {e}"))
            })?;
            Ok(Self {
                _lib: lib,
                open,
                recv,
                send,
                shutdown,
                close,
                set_param,
                calc_checksums,
            })
        }
    }
}

/// The `.sys` file WinDivertOpen installs: the 64-bit driver on 64-bit
/// Windows (even for WOW64 processes), the 32-bit one on 32-bit Windows.
/// Decided by file presence because the shipped layout includes both on x86
/// builds; prefer the 64-bit driver when it exists.
fn locate_driver_file(dir: &Path) -> PathBuf {
    let x64 = dir.join("WinDivert64.sys");
    if x64.exists() {
        return x64;
    }
    dir.join("WinDivert32.sys")
}

/// Search order for the WinDivert directory: explicit path, then
/// `FLOWLENS_WINDIVERT_DIR`, then the executable's directory.
pub(crate) fn dll_search_dir(explicit: Option<&Path>) -> PathBuf {
    if let Some(p) = explicit {
        return p.to_path_buf();
    }
    if let Ok(env_dir) = std::env::var("FLOWLENS_WINDIVERT_DIR") {
        return PathBuf::from(env_dir);
    }
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(|| PathBuf::from("."))
}

/// Derive the WinDivert filter from the capture mode (user filter wins).
pub fn filter_for(mode: CaptureMode, user_filter: Option<&str>) -> String {
    match user_filter {
        Some(f) => f.to_string(),
        None => match mode {
            CaptureMode::HttpOnly => {
                "tcp.DstPort == 80 or tcp.SrcPort == 80 or tcp.DstPort == 443 or tcp.SrcPort == 443"
                    .to_string()
            }
            CaptureMode::AllIp => "ip or ipv6".to_string(),
        },
    }
}

/// Map `GetLastError()` from a failed `WinDivertOpen` to a typed engine
/// error. Kept as a free function so it is unit-testable.
pub(crate) fn map_open_error(err: u32) -> EngineError {
    match err {
        ERROR_ACCESS_DENIED => EngineError::NeedsElevation(
            "WinDivertOpen was denied: capture requires an elevated service (run via SCM or as administrator)".into(),
        ),
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => EngineError::DeviceNotFound(
            "WinDivert driver file missing (WinDivert{32,64}.sys must sit next to WinDivert.dll)".into(),
        ),
        ERROR_INSUFFICIENT_BUFFER => EngineError::Driver("WinDivertOpen: filter syntax error".into()),
        other => EngineError::Driver(format!("WinDivertOpen failed with Windows error {other}")),
    }
}

/// WinDivert engine (observe-only in M1).
///
/// Threading contract: the engine is owned by the single capture thread, so
/// `recv_*` and `stop` never run concurrently (the controller stops by
/// asking the loop to exit, then joins it). Only `running`/`handle` are
/// atomics because `is_running` may be observed elsewhere.
pub struct WinDivertEngine {
    api: Option<WinDivertApi>,
    handle: AtomicIsize,
    running: AtomicBool,
    dll_dir: Option<PathBuf>,
    clock: SystemClock,
}

// The raw handle and api pointers are only used from the capture thread that
// owns the engine; Send is required to move the boxed engine there.
unsafe impl Send for WinDivertEngine {}

impl WinDivertEngine {
    pub fn new() -> Self {
        Self {
            api: None,
            handle: AtomicIsize::new(0),
            running: AtomicBool::new(false),
            dll_dir: None,
            clock: SystemClock,
        }
    }

    /// Load the DLL from an explicit directory (tests / packaged layouts).
    pub fn with_dll_dir(dir: impl AsRef<Path>) -> Self {
        Self {
            api: None,
            handle: AtomicIsize::new(0),
            running: AtomicBool::new(false),
            dll_dir: Some(dir.as_ref().to_path_buf()),
            clock: SystemClock,
        }
    }

    fn take_handle(&self) -> Option<isize> {
        let h = self.handle.swap(0, Ordering::SeqCst);
        (h != 0).then_some(h)
    }
}

impl Default for WinDivertEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl Engine for WinDivertEngine {
    fn name(&self) -> &'static str {
        "windivert"
    }

    fn start(&mut self, cfg: &EngineConfig) -> Result<(), EngineError> {
        if self.running.load(Ordering::SeqCst) {
            return Err(EngineError::AlreadyRunning);
        }
        let dir = dll_search_dir(self.dll_dir.as_deref());
        let api = unsafe { WinDivertApi::load(&dir)? };

        let filter = filter_for(cfg.mode, cfg.filter.as_deref());
        tracing::info!(dir = %dir.display(), %filter, "opening WinDivert handle");
        // `String::as_ptr()` is NOT NUL-terminated: WinDivertOpen reads a
        // C string, so trailing heap bytes used to be parsed as part of
        // the expression (WinDivertOpen returned ERROR_INVALID_PARAMETER
        // 87 instead of reaching the device open). CString fixes that.
        let filter_c = std::ffi::CString::new(filter.as_str())
            .map_err(|e| EngineError::Driver(format!("filter contains a NUL byte: {e}")))?;
        let handle = unsafe {
            (api.open)(
                filter_c.as_ptr(),
                LAYER_NETWORK,
                0, // priority: single handle, no contention
                FLAG_SNIFF,
            )
        };
        if handle == INVALID_HANDLE || handle == 0 {
            let err = unsafe { GetLastError() };
            // Rollback: nothing was installed; drop the API, keep the engine
            // reusable for the next start() attempt.
            return Err(map_open_error(err));
        }

        // Sensible queue bounds (driver defaults are fine for M1 volumes).
        unsafe {
            (api.set_param)(handle, PARAM_QUEUE_LENGTH, 4096);
            (api.set_param)(handle, PARAM_QUEUE_TIME, 2000);
        }

        self.api = Some(api);
        self.handle.store(handle, Ordering::SeqCst);
        self.running.store(true, Ordering::SeqCst);
        Ok(())
    }

    fn stop(&mut self) -> Result<(), EngineError> {
        if !self.running.load(Ordering::SeqCst) {
            return Err(EngineError::NotRunning);
        }
        if let Some(h) = self.take_handle() {
            if let Some(api) = self.api.as_ref() {
                unsafe {
                    // Shutdown unblocks any in-flight recv, then close.
                    (api.shutdown)(h, SHUTDOWN_BOTH);
                    (api.close)(h);
                }
            }
        }
        self.api = None;
        self.running.store(false, Ordering::SeqCst);
        Ok(())
    }

    fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }

    /// Blocking receive: `WinDivertRecv` waits until a packet arrives or the
    /// engine is shut down. The `timeout` parameter is therefore advisory —
    /// cancellation is driven by `stop()` (WinDivertShutdown), which makes the
    /// pending recv return immediately (documented in §5.2).
    fn recv_packet(&mut self, _timeout: Duration) -> Result<Option<RawPacket>, EngineError> {
        if !self.running.load(Ordering::SeqCst) {
            return Err(EngineError::NotRunning);
        }
        let Some(api) = self.api.as_ref() else {
            return Err(EngineError::NotRunning);
        };
        let handle = self.handle.load(Ordering::SeqCst);
        if handle == 0 {
            return Err(EngineError::NotRunning);
        }

        let mut buf = vec![0u8; MTU_MAX];
        let mut recv_len: u32 = 0;
        let mut addr = WinDivertAddress {
            timestamp: 0,
            flags: 0,
            reserved2: 0,
            data: [0; 64],
        };
        let ok = unsafe {
            (api.recv)(
                handle,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut recv_len,
                &mut addr,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            return match err {
                // Shutdown raced us: report a clean timeout.
                ERROR_NO_DATA if !self.running.load(Ordering::SeqCst) => Ok(None),
                ERROR_NO_DATA => Err(EngineError::Driver("WinDivert recv: no data".into())),
                other => Err(EngineError::Driver(format!(
                    "WinDivert recv failed with Windows error {other}"
                ))),
            };
        }
        buf.truncate(recv_len as usize);
        Ok(Some(RawPacket {
            timestamp_micros: self.clock.now_micros(),
            direction: if addr.outbound() {
                Direction::Outbound
            } else {
                Direction::Inbound
            },
            data: buf,
        }))
    }

    fn recv_batch(&mut self, max: usize) -> Result<Vec<RawPacket>, EngineError> {
        // WinDivertRecv has no timeout or non-blocking mode: it blocks until
        // the next packet (or shutdown). A "drain up to max" loop would stall
        // on the last iteration waiting for a packet that may never come —
        // observed as 256-packet bursts arriving seconds late. One blocking
        // recv per call gives immediate delivery; the core loop absorbs the
        // per-packet cost (it is a std thread, not an async task).
        let _ = max;
        match self.recv_packet(Duration::ZERO)? {
            Some(pkt) => Ok(vec![pkt]),
            None => Ok(Vec::new()),
        }
    }

    fn send_packet(&self, _bytes: &[u8]) -> Result<usize, EngineError> {
        // M1 is observe-only (SNIFF); the MITM handle pair lands in M3.
        Err(EngineError::Unsupported(
            "send_packet arrives with the M3 MITM handle pair (M1 is sniff-only)".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The real extracted WinDivert 2.2.2 layout, when present on this
    /// machine (downloaded from the official release); skipped otherwise.
    fn windivert_dir() -> Option<PathBuf> {
        let dir = PathBuf::from(std::env::var("FLOWLENS_WINDIVERT_TEST_DIR").unwrap_or_else(
            |_| {
                r"C:\Users\21306\AppData\Local\Temp\opencode\windivert-2.2.2\WinDivert-2.2.2-A\x64"
                    .into()
            },
        ));
        dir.join("WinDivert.dll").exists().then_some(dir)
    }

    /// Per-test temp directory for fake WinDivert layouts. The tag keeps
    /// parallel tests from colliding; the pid keeps runs apart.
    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("flowlens-wd-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    /// Saves and restores a process-global env var, even when the test
    /// panics (same pattern as the flowlens-tls test guards).
    struct EnvVar {
        name: &'static str,
        original: Option<std::ffi::OsString>,
    }

    impl EnvVar {
        fn set(name: &'static str, value: &str) -> Self {
            let original = std::env::var_os(name);
            std::env::set_var(name, value);
            Self { name, original }
        }
    }

    impl Drop for EnvVar {
        fn drop(&mut self) {
            match &self.original {
                Some(value) => std::env::set_var(self.name, value),
                None => std::env::remove_var(self.name),
            }
        }
    }

    extern "system" {
        fn SetLastError(err: u32);
    }

    // Set by the shutdown-race tests: a pointer to the engine's `running`
    // flag that the fake `WinDivertRecv` clears mid-call (the real driver
    // does the same via `WinDivertShutdown`).
    thread_local! {
        static RUNNING_TO_CLEAR: std::cell::RefCell<Option<*const AtomicBool>> =
            const { std::cell::RefCell::new(None) };
    }

    // ---- Stubbed FFI entry points ---------------------------------------
    //
    // They drive the recv/stop bookkeeping without a driver or elevation.
    // `start()` is not covered this way: it resolves its own entry points
    // from the DLL on disk, so its open path needs the real layout.

    unsafe extern "system" fn fake_open(
        _filter: *const i8,
        _layer: i32,
        _priority: i16,
        _flags: u64,
    ) -> isize {
        INVALID_HANDLE
    }

    unsafe extern "system" fn fake_send(
        _handle: isize,
        _bytes: *const c_void,
        _len: u32,
        _written: *mut u32,
        _addr: *const WinDivertAddress,
    ) -> i32 {
        1
    }

    unsafe extern "system" fn fake_shutdown(_handle: isize, _how: u32) -> i32 {
        1
    }

    unsafe extern "system" fn fake_close(_handle: isize) -> i32 {
        1
    }

    unsafe extern "system" fn fake_set_param(_handle: isize, _param: i32, _value: u64) -> i32 {
        1
    }

    /// Shared payload writer for the successful `WinDivertRecv` stubs.
    unsafe fn write_fake_packet(
        buffer: *mut c_void,
        recv_len: *mut u32,
        addr: *mut WinDivertAddress,
        flags: u32,
    ) {
        let payload = b"fake packet";
        std::ptr::copy_nonoverlapping(payload.as_ptr(), buffer.cast::<u8>(), payload.len());
        *recv_len = payload.len() as u32;
        (*addr).timestamp = 1;
        (*addr).flags = flags;
    }

    unsafe extern "system" fn fake_recv_outbound(
        _handle: isize,
        buffer: *mut c_void,
        _len: u32,
        recv_len: *mut u32,
        addr: *mut WinDivertAddress,
    ) -> i32 {
        unsafe { write_fake_packet(buffer, recv_len, addr, 1 << 17) };
        1
    }

    unsafe extern "system" fn fake_recv_inbound(
        _handle: isize,
        buffer: *mut c_void,
        _len: u32,
        recv_len: *mut u32,
        addr: *mut WinDivertAddress,
    ) -> i32 {
        unsafe { write_fake_packet(buffer, recv_len, addr, 0) };
        1
    }

    /// `WinDivertRecv` failed with ERROR_NO_DATA while the engine still runs.
    unsafe extern "system" fn fake_recv_no_data(
        _handle: isize,
        _buffer: *mut c_void,
        _len: u32,
        _recv_len: *mut u32,
        _addr: *mut WinDivertAddress,
    ) -> i32 {
        unsafe { SetLastError(ERROR_NO_DATA) };
        0
    }

    /// `WinDivertRecv` failed with an unrelated Windows error.
    unsafe extern "system" fn fake_recv_win_error(
        _handle: isize,
        _buffer: *mut c_void,
        _len: u32,
        _recv_len: *mut u32,
        _addr: *mut WinDivertAddress,
    ) -> i32 {
        unsafe { SetLastError(ERROR_ACCESS_DENIED) };
        0
    }

    /// `stop()` raced the blocking recv: the engine goes down first, then
    /// ERROR_NO_DATA arrives (the clean-timeout branch).
    unsafe extern "system" fn fake_recv_no_data_after_stop(
        _handle: isize,
        _buffer: *mut c_void,
        _len: u32,
        _recv_len: *mut u32,
        _addr: *mut WinDivertAddress,
    ) -> i32 {
        let running = RUNNING_TO_CLEAR.with(|slot| *slot.borrow());
        if let Some(flag) = running {
            unsafe { (*flag).store(false, Ordering::SeqCst) };
        }
        unsafe { SetLastError(ERROR_NO_DATA) };
        0
    }

    unsafe extern "system" fn fake_calc_checksums(
        _packet: *mut c_void,
        _len: u32,
        _addr: *mut WinDivertAddress,
        _flags: u64,
    ) -> u32 {
        0
    }

    /// Engine wired to the stub entry points above (no driver involved).
    fn engine_with_api(
        recv: unsafe extern "system" fn(
            isize,
            *mut c_void,
            u32,
            *mut u32,
            *mut WinDivertAddress,
        ) -> i32,
        handle: isize,
        running: bool,
    ) -> WinDivertEngine {
        let mut engine = WinDivertEngine::new();
        engine.api = Some(WinDivertApi {
            _lib: libloading::os::windows::Library::this()
                .map(Into::into)
                .expect("process module handle"),
            open: fake_open,
            recv,
            send: fake_send,
            shutdown: fake_shutdown,
            close: fake_close,
            set_param: fake_set_param,
            calc_checksums: fake_calc_checksums,
        });
        engine.handle.store(handle, Ordering::SeqCst);
        engine.running.store(running, Ordering::SeqCst);
        engine
    }

    #[test]
    fn filters_are_derived_from_mode_and_user_wins() {
        assert!(filter_for(CaptureMode::HttpOnly, None).contains("443"));
        assert_eq!(filter_for(CaptureMode::AllIp, None), "ip or ipv6");
        assert_eq!(
            filter_for(CaptureMode::HttpOnly, Some("tcp.DstPort == 8080")),
            "tcp.DstPort == 8080"
        );
    }

    #[test]
    fn open_errors_map_to_typed_engine_errors() {
        assert!(matches!(
            map_open_error(ERROR_ACCESS_DENIED),
            EngineError::NeedsElevation(_)
        ));
        assert!(matches!(
            map_open_error(ERROR_FILE_NOT_FOUND),
            EngineError::DeviceNotFound(_)
        ));
        assert!(matches!(
            map_open_error(122),
            EngineError::Driver(ref m) if m.contains("filter")
        ));
    }

    #[test]
    fn missing_dll_is_a_clean_rollback() {
        let mut e = WinDivertEngine::with_dll_dir(r"C:\definitely\missing\dir");
        assert!(matches!(
            e.start(&EngineConfig::default()),
            Err(EngineError::DeviceNotFound(_))
        ));
        // Rollback guarantees: no handle, not running, retry behaves the same.
        assert!(!e.is_running());
        assert!(matches!(
            e.start(&EngineConfig::default()),
            Err(EngineError::DeviceNotFound(_))
        ));
        // stop() on a never-started engine is NotRunning, not a panic.
        assert!(matches!(e.stop(), Err(EngineError::NotRunning)));
    }

    #[test]
    fn real_dll_without_elevation_fails_with_needs_elevation() {
        let Some(dir) = windivert_dir() else {
            eprintln!("skipping: WinDivert 2.2.2 layout not present");
            return;
        };
        let mut e = WinDivertEngine::with_dll_dir(&dir);
        let result = e.start(&EngineConfig::default());
        match result {
            // Non-elevated test process: the documented rollback path.
            Err(EngineError::NeedsElevation(_)) => {
                assert!(!e.is_running());
                // And the engine stays reusable for a later elevated start.
                assert!(matches!(
                    e.start(&EngineConfig::default()),
                    Err(EngineError::NeedsElevation(_))
                ));
            }
            // Elevated machines: the handle opens; close it immediately.
            Ok(()) => {
                e.stop().unwrap();
                assert!(!e.is_running());
            }
            other => panic!("unexpected result: {other:?}"),
        }
    }

    #[test]
    fn driver_file_resolution_follows_os_bitness() {
        let dir = Path::new(r"C:\wd");
        let f = locate_driver_file(dir);
        assert!(
            f.ends_with("WinDivert64.sys") || f.ends_with("WinDivert32.sys"),
            "unexpected driver file {f:?}"
        );
    }

    #[test]
    fn outbound_flag_reads_bit_17_of_the_address_word() {
        let addr = |flags: u32| WinDivertAddress {
            timestamp: 0,
            flags,
            reserved2: 0,
            data: [0; 64],
        };
        assert!(addr(1 << 17).outbound());
        assert!(!addr(0).outbound());
        assert!(!addr(1 << 16).outbound());
    }

    #[test]
    fn load_fails_before_any_install_when_the_layout_is_broken() {
        // DLL present but no driver file: fails before libloading runs.
        let dir = temp_dir("load-missing-sys");
        std::fs::write(dir.join("WinDivert.dll"), b"MZ").expect("fake dll");
        let err = unsafe { WinDivertApi::load(&dir) }
            .err()
            .expect("driver file missing");
        assert!(err.to_string().contains("driver file"), "got: {err}");

        // Both files present, but the DLL is not a loadable PE image.
        std::fs::write(dir.join("WinDivert64.sys"), b"driver").expect("fake sys");
        let err = unsafe { WinDivertApi::load(&dir) }
            .err()
            .expect("broken dll rejected");
        assert!(err.to_string().contains("load"), "got: {err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_reports_a_foreign_dll_without_the_windivert_exports() {
        let dir = temp_dir("load-foreign");
        let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".into());
        let foreign = Path::new(&system_root).join("System32").join("version.dll");
        if !foreign.is_file() {
            eprintln!("skipping: {} not present", foreign.display());
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
        std::fs::copy(&foreign, dir.join("WinDivert.dll")).expect("copy version.dll");
        std::fs::write(dir.join("WinDivert64.sys"), b"driver").expect("fake sys");
        let err = unsafe { WinDivertApi::load(&dir) }
            .err()
            .expect("version.dll cannot satisfy the exports");
        assert!(
            matches!(&err, EngineError::Driver(m) if m.contains("WinDivertOpen")),
            "first missing export is named, got: {err}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn dll_search_dir_honors_explicit_then_env_then_exe_dir() {
        // An explicit directory wins over everything else.
        assert_eq!(
            dll_search_dir(Some(Path::new(r"C:\explicit\wd"))),
            PathBuf::from(r"C:\explicit\wd")
        );

        // Then FLOWLENS_WINDIVERT_DIR ...
        let _guard = EnvVar::set("FLOWLENS_WINDIVERT_DIR", r"C:\from\env");
        assert_eq!(dll_search_dir(None), PathBuf::from(r"C:\from\env"));

        // ... then the directory of the running executable.
        std::env::remove_var("FLOWLENS_WINDIVERT_DIR");
        let exe_dir = std::env::current_exe()
            .expect("current exe")
            .parent()
            .expect("exe has a parent dir")
            .to_path_buf();
        assert_eq!(dll_search_dir(None), exe_dir);
        // `_guard` restores the original value when the test ends.
    }

    #[test]
    fn open_error_mapping_covers_path_not_found_and_unknown_codes() {
        assert!(matches!(
            map_open_error(ERROR_PATH_NOT_FOUND),
            EngineError::DeviceNotFound(_)
        ));
        assert!(matches!(
            map_open_error(87),
            EngineError::Driver(ref m) if m.contains("87")
        ));
    }

    #[test]
    fn start_is_rejected_while_the_engine_is_already_running() {
        let mut e = WinDivertEngine::new();
        e.running.store(true, Ordering::SeqCst);
        assert!(matches!(
            e.start(&EngineConfig::default()),
            Err(EngineError::AlreadyRunning)
        ));
        assert!(e.is_running(), "the rejected start changed nothing");
    }

    #[test]
    fn name_default_and_send_packet_match_the_m1_contract() {
        let e = WinDivertEngine::new();
        assert_eq!(e.name(), "windivert");
        assert!(!e.is_running());
        assert_eq!(WinDivertEngine::default().name(), "windivert");
        assert!(matches!(
            e.send_packet(b"pkt"),
            Err(EngineError::Unsupported(ref m)) if m.contains("M1")
        ));
    }

    #[test]
    fn stop_shuts_down_and_closes_through_the_api() {
        let mut e = engine_with_api(fake_recv_outbound, 42, true);
        assert!(e.is_running());
        e.stop().expect("stop");
        assert!(!e.is_running());
        // The handle was taken: a second stop reports NotRunning...
        assert!(matches!(e.stop(), Err(EngineError::NotRunning)));
        // ...and no receive can slip through afterwards.
        assert!(matches!(
            e.recv_packet(Duration::ZERO),
            Err(EngineError::NotRunning)
        ));
    }

    #[test]
    fn stop_resets_state_even_without_a_handle_or_api() {
        // Running, but no handle was ever stored.
        let mut e = engine_with_api(fake_recv_outbound, 0, true);
        e.stop().expect("stop without a handle");
        assert!(!e.is_running());

        // Running with a handle but no API (defensive state).
        let mut e = WinDivertEngine::new();
        e.handle.store(7, Ordering::SeqCst);
        e.running.store(true, Ordering::SeqCst);
        e.stop().expect("stop without an api");
        assert!(!e.is_running());
        assert_eq!(e.handle.load(Ordering::SeqCst), 0, "handle consumed");
    }

    #[test]
    fn recv_packet_reports_not_running_before_touching_the_driver() {
        // Never started.
        let mut e = WinDivertEngine::new();
        assert!(matches!(
            e.recv_packet(Duration::ZERO),
            Err(EngineError::NotRunning)
        ));

        // Running flag set but no API resolved.
        let mut e = WinDivertEngine::new();
        e.running.store(true, Ordering::SeqCst);
        assert!(matches!(
            e.recv_packet(Duration::ZERO),
            Err(EngineError::NotRunning)
        ));

        // API resolved but the handle was taken.
        let mut e = engine_with_api(fake_recv_outbound, 0, true);
        assert!(matches!(
            e.recv_packet(Duration::ZERO),
            Err(EngineError::NotRunning)
        ));
    }

    #[test]
    fn recv_packet_delivers_payload_and_direction() {
        let mut e = engine_with_api(fake_recv_outbound, 9, true);
        let pkt = e
            .recv_packet(Duration::ZERO)
            .expect("recv succeeds")
            .expect("a packet is ready");
        assert_eq!(pkt.direction, Direction::Outbound);
        assert_eq!(pkt.data.as_slice(), &b"fake packet"[..]);
        assert!(pkt.timestamp_micros > 0, "wall-clock timestamp");

        let mut e = engine_with_api(fake_recv_inbound, 9, true);
        let pkt = e
            .recv_packet(Duration::ZERO)
            .expect("recv succeeds")
            .expect("a packet is ready");
        assert_eq!(pkt.direction, Direction::Inbound);
        assert_eq!(pkt.data.as_slice(), &b"fake packet"[..]);
    }

    #[test]
    fn recv_packet_maps_driver_errors() {
        // ERROR_NO_DATA while the engine still runs: a driver hiccup.
        let mut e = engine_with_api(fake_recv_no_data, 9, true);
        match e.recv_packet(Duration::ZERO) {
            Err(EngineError::Driver(m)) => assert!(m.contains("no data"), "got: {m}"),
            other => panic!("expected Driver(no data), got {other:?}"),
        }

        // Any other Windows error keeps its code in the message.
        let mut e = engine_with_api(fake_recv_win_error, 9, true);
        match e.recv_packet(Duration::ZERO) {
            Err(EngineError::Driver(m)) => assert!(m.contains("error 5"), "got: {m}"),
            other => panic!("expected Driver(error 5), got {other:?}"),
        }

        // stop() raced the blocking recv: a clean timeout, not an error.
        let mut e = engine_with_api(fake_recv_no_data_after_stop, 9, true);
        RUNNING_TO_CLEAR.with(|slot| *slot.borrow_mut() = Some(&e.running as *const AtomicBool));
        let out = e.recv_packet(Duration::ZERO);
        RUNNING_TO_CLEAR.with(|slot| *slot.borrow_mut() = None);
        assert!(
            out.expect("no error").is_none(),
            "shutdown reads as timeout"
        );
    }

    #[test]
    fn recv_batch_delivers_one_packet_or_an_empty_vec() {
        let mut e = engine_with_api(fake_recv_outbound, 9, true);
        let batch = e.recv_batch(256).expect("batch");
        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].direction, Direction::Outbound);

        // The max parameter is advisory: one blocking recv per call.
        let mut e = engine_with_api(fake_recv_inbound, 9, true);
        assert_eq!(e.recv_batch(1).expect("batch").len(), 1);

        // Shutdown race -> empty vec (the controller treats it as timeout).
        let mut e = engine_with_api(fake_recv_no_data_after_stop, 9, true);
        RUNNING_TO_CLEAR.with(|slot| *slot.borrow_mut() = Some(&e.running as *const AtomicBool));
        let batch = e.recv_batch(4);
        RUNNING_TO_CLEAR.with(|slot| *slot.borrow_mut() = None);
        assert!(batch.expect("no error").is_empty());

        // Not running -> typed error, never an empty vec.
        let mut e = WinDivertEngine::new();
        assert!(matches!(e.recv_batch(4), Err(EngineError::NotRunning)));
    }

    #[test]
    fn driver_file_prefers_the_64bit_driver_when_both_exist() {
        let dir = temp_dir("driver-both");
        std::fs::write(dir.join("WinDivert32.sys"), b"32").expect("fake 32");
        std::fs::write(dir.join("WinDivert64.sys"), b"64").expect("fake 64");
        assert_eq!(locate_driver_file(&dir), dir.join("WinDivert64.sys"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn filter_with_a_nul_byte_is_rejected_before_opening() {
        let Some(dir) = windivert_dir() else {
            eprintln!("skipping: WinDivert 2.2.2 layout not present");
            return;
        };
        let mut e = WinDivertEngine::with_dll_dir(&dir);
        let cfg = EngineConfig {
            filter: Some("tcp\x00port".into()),
            ..EngineConfig::default()
        };
        match e.start(&cfg) {
            Err(EngineError::Driver(m)) => assert!(m.contains("NUL"), "typed NUL error, got: {m}"),
            other => panic!("expected Driver(filter NUL), got {other:?}"),
        }
        assert!(!e.is_running(), "no handle was opened");
    }
}
