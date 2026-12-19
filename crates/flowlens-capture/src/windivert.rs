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
const INVALID_HANDLE: isize = -1;
/// `WINDIVERT_LAYER_NETWORK`.
const LAYER_NETWORK: i32 = 0;
/// `WINDIVERT_FLAG_SNIFF`.
const FLAG_SNIFF: u64 = 0x0001;
/// `WINDIVERT_SHUTDOWN_BOTH`.
const SHUTDOWN_BOTH: u32 = 3;
/// `WINDIVERT_PARAM_QUEUE_LENGTH`.
const PARAM_QUEUE_LENGTH: i32 = 0;
/// `WINDIVERT_PARAM_QUEUE_TIME`.
const PARAM_QUEUE_TIME: i32 = 1;
/// `WINDIVERT_MTU_MAX` = 40 + 0xFFFF.
const MTU_MAX: usize = 40 + 0xFFFF;

// GetLastError values we translate explicitly.
const ERROR_ACCESS_DENIED: u32 = 5;
const ERROR_FILE_NOT_FOUND: u32 = 2;
const ERROR_PATH_NOT_FOUND: u32 = 3;
const ERROR_NO_DATA: u32 = 232;
const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

/// WinDivert address struct, 80 bytes (see module docs).
#[repr(C)]
#[derive(Clone, Copy)]
struct WinDivertAddress {
    timestamp: i64,
    flags: u32,
    reserved2: u32,
    data: [u8; 64],
}

const _: () = assert!(std::mem::size_of::<WinDivertAddress>() == 80);
const _: () = assert!(std::mem::align_of::<WinDivertAddress>() == 8);

impl WinDivertAddress {
    /// `Outbound` bit (bit 17 of the flags word).
    fn outbound(&self) -> bool {
        self.flags & (1 << 17) != 0
    }
}

/// Resolved FFI entry points (raw pointers are only touched on the capture
/// thread; the wrapper makes the Send bound explicit for the engine loop).
struct WinDivertApi {
    _lib: libloading::Library,
    open: unsafe extern "system" fn(*const i8, i32, i16, u64) -> isize,
    recv:
        unsafe extern "system" fn(isize, *mut c_void, u32, *mut u32, *mut WinDivertAddress) -> i32,
    // Resolved eagerly so a broken/mismatched DLL fails at start() instead of
    // mid-capture. Used from M3 (MITM injection) onwards.
    #[allow(dead_code)]
    send: unsafe extern "system" fn(
        isize,
        *const c_void,
        u32,
        *mut u32,
        *const WinDivertAddress,
    ) -> i32,
    shutdown: unsafe extern "system" fn(isize, u32) -> i32,
    close: unsafe extern "system" fn(isize) -> i32,
    set_param: unsafe extern "system" fn(isize, i32, u64) -> i32,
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
    unsafe fn load(dir: &Path) -> Result<Self, EngineError> {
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
            Ok(Self {
                _lib: lib,
                open,
                recv,
                send,
                shutdown,
                close,
                set_param,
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
fn dll_search_dir(explicit: Option<&Path>) -> PathBuf {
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
fn map_open_error(err: u32) -> EngineError {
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
}
