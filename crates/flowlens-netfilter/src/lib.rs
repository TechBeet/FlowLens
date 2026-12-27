//! User-mode client for the HDP `netfilter2.sys` WFP driver.
//!
//! Contract implemented from `docs/reverse-engineering/13-netfilter2-driver.md`:
//!
//! - §1.1  Device name = `\Device\CtrlSM` + service name  →  `\\.\CtrlSMFlowLensNf`
//! - §3.3  IOCTL `0x22019C`  version handshake (driver returns u32 = 2)
//! - §5.1  IOCTL `0x12C800`  establish shared-memory dual ring (32-byte output)
//! - §4.2  `ReadFile`(8B)   blocking event-notification channel → new write cursor
//! - §5.2  ring1 event records: 16-byte header `{u32 type, u64 id, u32 len}` + payload
//!
//! The driver is single-client (§4.1): a second `CreateFileW` while one is open
//! returns `STATUS_INVALID_DEVICE_REQUEST`. Closing the handle runs the full
//! teardown (§4.4) which releases both rings — so [`NetfilterClient`]'s `Drop`
//! is the only cleanup call we need.
//!
//! This crate is a *reference user-mode transport*. Event payload semantics
//! beyond the header (§5.2 type table) are surfaced as raw bytes plus a small
//! parser for the `type 2/3` stream-data chunk framing.

#![cfg(windows)]

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, FILE_SHARE_READ, FILE_SHARE_WRITE,
    OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::{
    CancelIoEx, DeviceIoControl, GetOverlappedResult, OVERLAPPED,
};
use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

/// IOCTL 0x22019C — protocol version query (§3.3). Driver always returns u32 = 2.
pub const IOCTL_NF_VERSION: u32 = 0x22019C;
/// IOCTL 0x12C800 — establish the shared-memory dual ring (§5.1).
pub const IOCTL_NF_SETUP_RINGS: u32 = 0x12C800;
/// IOCTL 0x2201BC — clear filter/rule list A (0x53 + 0x283 mixed list) (§3.1/§6).
pub const IOCTL_NF_CLEAR_RULES: u32 = 0x2201BC;
/// IOCTL 0x2201DC — append a 0x283-byte rule record to list A (§3.1/§6.4).
pub const IOCTL_NF_ADD_RULE: u32 = 0x2201DC;
/// IOCTL 0x2201C4 — clear list B (0x24A) and recompute protocol flags (§3.1/§6.2).
pub const IOCTL_NF_RECOMPUTE_FLAGS: u32 = 0x2201C4;

/// §7 WRITE command (ring2) — cmd 0x10: enable list B / stream capture.
///
/// This is the switch that tells the driver to start pushing `type 2/3`
/// TCP stream plaintext events via ring1 (§5.2). Issued through the ring2
/// WRITE channel (§4.3), not an IOCTL.
pub const CMD_LIST_B_ENABLE: u32 = 0x10;
/// §7 WRITE command (ring2) — cmd 0x11: disable list B / stream capture.
pub const CMD_LIST_B_DISABLE: u32 = 0x11;
/// §7 WRITE command — cmd 2: inject inbound (server → app) stream data.
/// Payload = raw bytes; `id` = stream id from the type 2/3 event header.
pub const CMD_INJECT_RECV: u32 = 2;
/// §7 WRITE command — cmd 3: inject outbound (app → server) stream data.
pub const CMD_INJECT_SEND: u32 = 3;
/// §7 WRITE command — cmd 6: pause event delivery for a flow.
pub const CMD_FLOW_PAUSE: u32 = 6;
/// §7 WRITE command — cmd 7: resume event delivery for a flow.
pub const CMD_FLOW_RESUME: u32 = 7;

/// 0x283 = 643 bytes — size of one rule record appended via [`IOCTL_NF_ADD_RULE`] (§6.4).
pub const RULE_RECORD_SIZE: usize = 0x283;
/// TCP protocol id in the rule's `+0x00` field (§6.4).
pub const RULE_PROTOCOL_TCP: u32 = 6;

/// Expected driver protocol version (§3.3: "本驱动恒返回 u32=2").
pub const DRIVER_VERSION: u32 = 2;

/// ring1 (event ring) size: 0x640000 = 6,291,456 B = 6.25 MB (§5.1).
pub const RING1_SIZE_EXPECTED: u64 = 0x640000;
/// ring2 (command ring) size: 0x40000 = 262,144 B = 256 KB (§5.1).
pub const RING2_SIZE_EXPECTED: u64 = 0x40000;

/// Default Win32 device path for the `FlowLensNf` service (§1.1).
pub const DEFAULT_DEVICE_PATH: &str = "\\\\.\\CtrlSMFlowLensNf";

/// 驱动服务名（§1.1：设备名 = `\Device\CtrlSM` + 服务名）。
///
/// `netfilter2.sys` 是 demand-start 驱动：设备对象只在该服务 RUNNING 时
/// 存在，最后一个客户端断开后驱动会自行卸载。因此每次连接前都要确保
/// 服务已启动，否则 `CreateFile` 必然 `ERROR_FILE_NOT_FOUND`。
pub const DRIVER_SERVICE_NAME: &str = "FlowLensNf";

/// 驱动服务未安装（机器上没有 netfilter2.sys 部署）——调用方应走回退
/// （WinDivert / 本地代理），而不是把这当作故障。
pub const ERROR_SERVICE_DOES_NOT_EXIST: u32 = 1060;
/// 服务已在启动/运行中（并发启动的良性竞态）。
pub const ERROR_SERVICE_ALREADY_RUNNING: u32 = 1056;

/// Win32 `ERROR_IO_PENDING` (997) — expected when an OVERLAPPED `ReadFile` is
/// queued but not yet completed. Defined locally to avoid pulling the
/// `Win32_System_IO` feature; value is fixed by the SDK.
const ERROR_IO_PENDING: u32 = 997;
/// `WaitForSingleObject` infinite timeout.
const INFINITE: u32 = 0xFFFF_FFFF;

/// Everything that can go wrong while talking to the driver.
#[derive(Debug, thiserror::Error)]
pub enum NfError {
    #[error("create file \"{path}\" failed: {os}")]
    Open { path: String, os: std::io::Error },
    #[error("ioctl 0x{code:08X} failed: {os}")]
    Ioctl { code: u32, os: std::io::Error },
    #[error("ioctl 0x{code:08X} short output: got {got} B, want {want} B")]
    ShortOutput { code: u32, got: u32, want: u32 },
    #[error("readfile failed: {0}")]
    Read(std::io::Error),
    #[error("readfile short: got {got} B, want {want} B")]
    ShortRead { got: u32, want: u32 },
    #[error("writefile (command notification) failed: {0}")]
    WriteFailed(std::io::Error),
    #[error("ring2 not set up (call setup_rings / connect first)")]
    Ring2NotSetUp,
    #[error("create event failed: {0}")]
    CreateEvent(std::io::Error),
    #[error("rings not set up (call setup_rings / connect first)")]
    RingsNotSetUp,
    #[error("bad ring layout: ring1 VA={ring1_va:#x} size={ring1_size:#x}")]
    BadRingLayout { ring1_va: usize, ring1_size: u64 },
    #[error("cursor moved backward: old={old}, new={new}")]
    CursorBackward { old: u64, new: u64 },
    #[error("driver version mismatch: got {got}, want {DRIVER_VERSION}")]
    VersionMismatch { got: u32 },
    #[error("driver service {service}: {message}")]
    DriverService { service: String, message: String },
}

/// A single event record drained from ring1 (§5.2).
///
/// The 16-byte header is split into its fields; `payload` holds `len` bytes
/// starting right after the header. Payload semantics per event type:
/// see [`NfEvent`] methods and the §5.2 type table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NfEvent {
    /// Event type tag (§5.2 table).
    pub type_: u32,
    /// Stream / connection id (from the kernel event object +0x18).
    pub id: u64,
    /// Payload length in bytes (header excluded).
    pub len: u32,
    /// Raw payload bytes (`len` of them).
    pub payload: Vec<u8>,
}

/// Which endpoint of a TCP connection a flow object represents (payload+8 of
/// the type 0/19 flow-context event; verified live: 2 = outbound socket that
/// initiated the connection, 1 = accepted/server socket).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlowRole {
    /// Accepted/server-side socket (`role == 1`).
    ServerSide,
    /// Outbound/client-side socket (`role == 2`).
    ClientSide,
}

/// Flow context decoded from a `type 0` / `type 19` event payload (67 B).
///
/// Layout (verified against live payloads + `sub_140008CB0` copy offsets):
/// `+0 u32 action, +4 u32 pid, +8 u8 role, +11 u16 family1, +13 u16 port1(BE),
/// +15 4B v4 addr1, +19 16B v6 addr1, +39 u16 family2, +41 u16 port2(BE),
/// +43 4B v4 addr2, +47 16B v6 addr2`.
///
/// For [`FlowRole::ClientSide`] endpoint 1 is the local (client) socket and
/// endpoint 2 the remote (server) socket; for [`FlowRole::ServerSide`]
/// endpoint 1 is the local listening/accepted socket and endpoint 2 the remote
/// client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FlowCtx {
    /// Owning process id of the flow's local socket.
    pub pid: u32,
    /// Client-side (outbound) or server-side (accepted) flow object.
    pub role: FlowRole,
    /// Local endpoint (endpoint 1).
    pub local: SocketAddr,
    /// Remote endpoint (endpoint 2).
    pub remote: SocketAddr,
}

impl FlowCtx {
    /// Decode a 67-byte type 0 / 19 payload. Returns `None` for any payload
    /// that does not carry two decodable endpoints.
    pub fn parse(payload: &[u8]) -> Option<Self> {
        if payload.len() < 67 {
            return None;
        }
        let pid = u32::from_le_bytes(payload[4..8].try_into().ok()?);
        let role = match payload[8] {
            1 => FlowRole::ServerSide,
            2 => FlowRole::ClientSide,
            _ => return None,
        };
        let local = decode_endpoint(payload, 11, 13, 15, 19)?;
        let remote = decode_endpoint(payload, 39, 41, 43, 47)?;
        Some(Self {
            pid,
            role,
            local,
            remote,
        })
    }
}

/// Decode one endpoint triple: `u16 family`, `u16 port (big-endian)`,
/// 4-byte IPv4 slot, 16-byte IPv6 slot.
fn decode_endpoint(
    payload: &[u8],
    family_off: usize,
    port_off: usize,
    v4_off: usize,
    v6_off: usize,
) -> Option<SocketAddr> {
    let family = u16::from_le_bytes(payload[family_off..family_off + 2].try_into().ok()?);
    let port = u16::from_be_bytes(payload[port_off..port_off + 2].try_into().ok()?);
    let ip = match family {
        2 => IpAddr::V4(Ipv4Addr::new(
            payload[v4_off],
            payload[v4_off + 1],
            payload[v4_off + 2],
            payload[v4_off + 3],
        )),
        23 => {
            let bytes: [u8; 16] = payload[v6_off..v6_off + 16].try_into().ok()?;
            IpAddr::V6(Ipv6Addr::from(bytes))
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

/// One stream-data chunk of a `type 2/3` event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamChunk {
    /// Direction-encoded chunk tag: `2` recv / `3` send.
    pub type_: u32,
    /// Stream id (same as the event header id).
    pub id: u64,
    /// Raw stream bytes copied by the driver (`FwpsCopyStreamDataToBuffer0`).
    pub data: Vec<u8>,
}

impl NfEvent {
    /// type 0 — flow context info (connection 5-tuple), len 67 (§5.2).
    pub const TYPE_FLOW_CTX: u32 = 0;
    /// type 19 — alternate flow context info, len 67 (§5.2).
    pub const TYPE_FLOW_CTX_ALT: u32 = 19;
    /// type 1 — flow close / statistics, len 16 (§5.2).
    pub const TYPE_FLOW_CLOSE: u32 = 1;
    /// type 2 — stream data received (§5.2).
    pub const TYPE_STREAM_RECV: u32 = 2;
    /// type 3 — stream data sent (§5.2).
    pub const TYPE_STREAM_SEND: u32 = 3;
    /// type 0x14 — connection established info (5-tuple + flags), len 66 (§5.2).
    pub const TYPE_CONN_ESTABLISHED: u32 = 0x14;

    /// True for the two stream-data directions (recv / send).
    pub fn is_stream_data(&self) -> bool {
        self.type_ == Self::TYPE_STREAM_RECV || self.type_ == Self::TYPE_STREAM_SEND
    }

    /// True for the flow-context 5-tuple events (type 0 / 19).
    pub fn is_flow_context(&self) -> bool {
        self.type_ == Self::TYPE_FLOW_CTX || self.type_ == Self::TYPE_FLOW_CTX_ALT
    }

    /// True for the connection-established event (type 0x14).
    pub fn is_conn_established(&self) -> bool {
        self.type_ == Self::TYPE_CONN_ESTABLISHED
    }

    /// Decode this event as a flow-context event (type 0 / 19); `None` for
    /// any other type or a malformed payload.
    pub fn flow_context(&self) -> Option<FlowCtx> {
        if !self.is_flow_context() {
            return None;
        }
        FlowCtx::parse(&self.payload)
    }

    /// View a `type 2/3` event as stream chunks.
    ///
    /// The driver's serializer (`sub_140006EB0`) writes one ring record per
    /// captured node: the 16-byte record header (already split into
    /// [`NfEvent::type_`]/[`NfEvent::id`]/[`NfEvent::len`]) is followed
    /// *directly* by the raw stream bytes — there is no extra framing. Large
    /// nodes are split by the driver into multiple records of ≤ 0x2000 B.
    ///
    /// Returns an empty vec for non-stream-data events.
    pub fn chunks(&self) -> Vec<StreamChunk> {
        if !self.is_stream_data() {
            return Vec::new();
        }
        vec![StreamChunk {
            type_: self.type_,
            id: self.id,
            data: self.payload.clone(),
        }]
    }
}

/// 用户配置路径部署 `FlowLensNf` 驱动服务的结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DriverDeploy {
    /// 服务不存在，已按配置路径创建。
    Created,
    /// 服务已存在但 ImagePath 与配置不同，已停止并更新。
    Updated,
    /// 服务已存在且路径一致，无需改动。
    Reused,
}

/// 读取以 NUL 结尾的宽字符串（`PWSTR`，可为 null）。
///
/// # Safety
/// `p` 必须指向以 NUL 结尾的 UTF-16 缓冲区或为 null。
unsafe fn wide_cstr(p: *mut u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0usize;
    while *p.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
}

/// 驱动服务 ImagePath 与用户配置路径是否指向同一文件
/// （大小写不敏感；Windows 路径语义）。
fn same_driver_path(current: &str, configured: &str) -> bool {
    let norm = |s: &str| -> String {
        s.trim()
            .trim_matches('"')
            .trim_end_matches('\\')
            .to_lowercase()
    };
    norm(current) == norm(configured)
}

/// User-mode client bound to the `FlowLensNf` driver device.
///
/// Lifecycle (matches §10 "FlowLens 影响" item 1):
/// `open → handshake → setup_rings → (wait_event + drain_events)* → Drop`.
/// A single `connect` convenience method runs the first three steps.
#[derive(Debug)]
pub struct NetfilterClient {
    handle: HANDLE,
    /// ring1 user VA (event ring; driver writes, we read) — §5.1.
    ring1_user_va: usize,
    ring1_size: u64,
    /// ring2 user VA (command ring; we write, driver reads) — §5.1.
    ring2_user_va: usize,
    ring2_size: u64,
    /// Last batch size returned by a `wait_event` call (§4.2).
    last_cursor: AtomicU64,
    /// Serializes ring2 command writes: the shared command buffer can only
    /// hold one command at a time, while injection may be called from
    /// several flow threads concurrently.
    write_lock: Mutex<()>,
}

impl NetfilterClient {
    /// 确保 `FlowLensNf` 驱动服务已启动（设备对象存在）。
    ///
    /// `netfilter2.sys` 是 demand-start 驱动，最后一个客户端断开后会自行
    /// 卸载，设备随之消失。连接前必须先启动服务，否则 `CreateFile` 必然
    /// `ERROR_FILE_NOT_FOUND`。错误分类：
    ///
    /// * 服务不存在（机器上没有 HDP 驱动部署）→ [`NfError::DriverService`]，
    ///   上层 Auto 链据此回退 WinDivert / 本地代理；
    /// * 权限不足 → 同上（`install` 会为普通用户授予该服务的启动权）；
    /// * 已 RUNNING → 直接返回 `Ok(())`。
    pub fn ensure_driver_service() -> Result<(), NfError> {
        use windows_sys::Win32::System::Services::{
            CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatus, StartServiceW,
            SC_MANAGER_CONNECT, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START,
            SERVICE_STATUS,
        };

        let service = DRIVER_SERVICE_NAME;
        let wide: Vec<u16> = service.encode_utf16().chain(Some(0)).collect();
        let fail = |message: String| NfError::DriverService {
            service: service.to_string(),
            message,
        };

        unsafe {
            let scm = OpenSCManagerW(
                std::ptr::null(),
                std::ptr::null(),
                SC_MANAGER_CONNECT,
            );
            if scm.is_null() {
                return Err(fail(format!(
                    "OpenSCManagerW: {}",
                    std::io::Error::last_os_error()
                )));
            }

            let handle = OpenServiceW(scm, wide.as_ptr(), SERVICE_START | SERVICE_QUERY_STATUS);
            if handle.is_null() {
                let os = std::io::Error::last_os_error();
                CloseServiceHandle(scm);
                return Err(fail(if os.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32)
                {
                    "not installed (no netfilter2.sys deployment on this machine)".to_string()
                } else {
                    format!("OpenServiceW: {os}")
                }));
            }

            let query = || -> Option<SERVICE_STATUS> {
                let mut s: SERVICE_STATUS = std::mem::zeroed();
                (QueryServiceStatus(handle, &mut s) != 0).then_some(s)
            };

            let mut current = match query() {
                Some(s) => s,
                None => {
                    let os = std::io::Error::last_os_error();
                    CloseServiceHandle(handle);
                    CloseServiceHandle(scm);
                    return Err(fail(format!("QueryServiceStatus: {os}")));
                }
            };
            if current.dwCurrentState != SERVICE_RUNNING {
                if StartServiceW(handle, 0, std::ptr::null()) == 0 {
                    let os = std::io::Error::last_os_error();
                    // 并发启动的良性竞态：另一个客户端刚把它拉起来。
                    if os.raw_os_error() != Some(ERROR_SERVICE_ALREADY_RUNNING as i32) {
                        CloseServiceHandle(handle);
                        CloseServiceHandle(scm);
                        return Err(fail(format!("StartServiceW: {os}")));
                    }
                }
                // 驱动加载通常远小于 1 s；3 s 上限足以区分“慢”与“失败”。
                for _ in 0..30 {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    match query() {
                        Some(s) => current = s,
                        None => break,
                    }
                    if current.dwCurrentState == SERVICE_RUNNING {
                        break;
                    }
                }
            }

            CloseServiceHandle(handle);
            CloseServiceHandle(scm);
            if current.dwCurrentState != SERVICE_RUNNING {
                return Err(fail(format!(
                    "start timeout: state={} (access denied or driver failed to load)",
                    current.dwCurrentState
                )));
            }
        }
        Ok(())
    }

    /// 按用户手动配置的 `netfilter2.sys` 路径部署 `FlowLensNf` 驱动服务。
    ///
    /// `netfilter2.sys` 是 HDP 的文件，**不随 FlowLens 分发**（版权）；
    /// 用户在设置中填写本机已有副本的完整路径后，由本函数创建（或更新
    /// 已有服务的 ImagePath）指向该文件的内核驱动服务。随后 [`Self::connect`]
    /// 内部的 [`Self::ensure_driver_service`] 会把它拉起。
    ///
    /// 错误分类：文件不存在 → [`NfError::DriverService`]（调用方回退）；
    /// SCM 权限不足 → 同上（服务进程以 LocalSystem 运行时正常有权限）。
    pub fn deploy_driver_service(sys_path: &str) -> Result<DriverDeploy, NfError> {
        use windows_sys::Win32::System::Services::{
            ChangeServiceConfigW, CloseServiceHandle, CreateServiceW, OpenSCManagerW,
            OpenServiceW, QueryServiceConfigW, QueryServiceStatus, SC_MANAGER_CONNECT,
            SC_MANAGER_CREATE_SERVICE, SERVICE_CHANGE_CONFIG, SERVICE_DEMAND_START,
            SERVICE_ERROR_NORMAL, SERVICE_KERNEL_DRIVER, SERVICE_NO_CHANGE, SERVICE_QUERY_CONFIG,
            SERVICE_QUERY_STATUS, SERVICE_START, SERVICE_STOP, SERVICE_STOPPED, SERVICE_STATUS,
        };

        if !std::path::Path::new(sys_path).is_file() {
            return Err(NfError::DriverService {
                service: DRIVER_SERVICE_NAME.to_string(),
                message: format!("driver file not found: {sys_path}"),
            });
        }

        let service = DRIVER_SERVICE_NAME;
        let w_service: Vec<u16> = service.encode_utf16().chain(Some(0)).collect();
        let w_path: Vec<u16> = sys_path.encode_utf16().chain(Some(0)).collect();
        let fail = |message: String| NfError::DriverService {
            service: service.to_string(),
            message,
        };
        const ACCESS: u32 = SERVICE_QUERY_CONFIG
            | SERVICE_CHANGE_CONFIG
            | SERVICE_START
            | SERVICE_STOP
            | SERVICE_QUERY_STATUS;

        unsafe {
            let scm = OpenSCManagerW(
                std::ptr::null(),
                std::ptr::null(),
                SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE,
            );
            if scm.is_null() {
                return Err(fail(format!(
                    "OpenSCManagerW: {}",
                    std::io::Error::last_os_error()
                )));
            }

            let handle = OpenServiceW(scm, w_service.as_ptr(), ACCESS);
            if handle.is_null() {
                let os = std::io::Error::last_os_error();
                if os.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) {
                    // 全新部署：创建指向用户配置路径的 demand-start 驱动服务。
                    let created = CreateServiceW(
                        scm,
                        w_service.as_ptr(),
                        w_service.as_ptr(),
                        ACCESS,
                        SERVICE_KERNEL_DRIVER,
                        SERVICE_DEMAND_START,
                        SERVICE_ERROR_NORMAL,
                        w_path.as_ptr(),
                        std::ptr::null(),
                        std::ptr::null_mut(),
                        std::ptr::null(),
                        std::ptr::null(),
                        std::ptr::null(),
                    );
                    if created.is_null() {
                        let e = std::io::Error::last_os_error();
                        CloseServiceHandle(scm);
                        return Err(fail(format!("CreateServiceW: {e}")));
                    }
                    CloseServiceHandle(created);
                    CloseServiceHandle(scm);
                    return Ok(DriverDeploy::Created);
                }
                CloseServiceHandle(scm);
                return Err(fail(format!("OpenServiceW: {os}")));
            }

            // 服务已存在：读当前 ImagePath，与配置一致则复用。
            let mut needed: u32 = 0;
            let _ = QueryServiceConfigW(handle, std::ptr::null_mut(), 0, &mut needed);
            let mut buf: Vec<u8> = vec![0u8; needed as usize];
            if QueryServiceConfigW(
                handle,
                buf.as_mut_ptr() as *mut windows_sys::Win32::System::Services::QUERY_SERVICE_CONFIGW,
                needed,
                &mut needed,
            ) == 0
            {
                let e = std::io::Error::last_os_error();
                CloseServiceHandle(handle);
                CloseServiceHandle(scm);
                return Err(fail(format!("QueryServiceConfigW: {e}")));
            }
            let cfg =
                &*(buf.as_ptr() as *const windows_sys::Win32::System::Services::QUERY_SERVICE_CONFIGW);
            let current = wide_cstr(cfg.lpBinaryPathName);
            if same_driver_path(&current, sys_path) {
                CloseServiceHandle(handle);
                CloseServiceHandle(scm);
                return Ok(DriverDeploy::Reused);
            }

            // ImagePath 变更：先停服务（驱动运行中不允许改二进制路径）。
            let mut st: SERVICE_STATUS = std::mem::zeroed();
            if QueryServiceStatus(handle, &mut st) != 0 && st.dwCurrentState != SERVICE_STOPPED {
                if windows_sys::Win32::System::Services::ControlService(
                    handle,
                    windows_sys::Win32::System::Services::SERVICE_CONTROL_STOP,
                    &mut st,
                ) == 0
                {
                    let e = std::io::Error::last_os_error();
                    CloseServiceHandle(handle);
                    CloseServiceHandle(scm);
                    return Err(fail(format!("ControlService(STOP): {e}")));
                }
                for _ in 0..30 {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    if QueryServiceStatus(handle, &mut st) == 0
                        || st.dwCurrentState == SERVICE_STOPPED
                    {
                        break;
                    }
                }
            }

            if ChangeServiceConfigW(
                handle,
                SERVICE_NO_CHANGE,
                SERVICE_NO_CHANGE,
                SERVICE_NO_CHANGE,
                w_path.as_ptr(),
                std::ptr::null(),
                std::ptr::null_mut(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
            ) == 0
            {
                let e = std::io::Error::last_os_error();
                CloseServiceHandle(handle);
                CloseServiceHandle(scm);
                return Err(fail(format!("ChangeServiceConfigW: {e}")));
            }
            CloseServiceHandle(handle);
            CloseServiceHandle(scm);
            Ok(DriverDeploy::Updated)
        }
    }

    /// Open the device by Win32 path (§1.1). Use [`DEFAULT_DEVICE_PATH`] for
    /// the standard `FlowLensNf` deployment.
    ///
    /// Fails with `ERROR_ACCESS_DENIED` if a client is already registered
    /// (§4.1 single-client model), or `ERROR_FILE_NOT_FOUND` if the service
    /// / device is not present.
    pub fn open(path: &str) -> Result<Self, NfError> {
        let wide: Vec<u16> = path.encode_utf16().chain(Some(0)).collect();
        let handle = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_READ | FILE_SHARE_WRITE,
                std::ptr::null_mut(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                std::ptr::null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE || handle.is_null() {
            return Err(NfError::Open {
                path: path.to_string(),
                os: std::io::Error::last_os_error(),
            });
        }
        Ok(Self {
            handle,
            ring1_user_va: 0,
            ring1_size: 0,
            ring2_user_va: 0,
            ring2_size: 0,
            last_cursor: AtomicU64::new(0),
            write_lock: Mutex::new(()),
        })
    }

    /// One-shot connect: open + version handshake + ring setup.
    /// Verifies the driver returns [`DRIVER_VERSION`] (§3.3).
    pub fn connect(path: &str) -> Result<Self, NfError> {
        Self::ensure_driver_service()?;
        let mut c = Self::open(path)?;
        let ver = c.handshake()?;
        if ver != DRIVER_VERSION {
            return Err(NfError::VersionMismatch { got: ver });
        }
        c.setup_rings()?;
        Ok(c)
    }

    /// Raw IOCTL helper. `in_buf = None` → no input buffer (§3.3 / §5.1).
    fn ioctl(&self, code: u32, in_buf: Option<&[u8]>, out_buf: &mut [u8]) -> Result<u32, NfError> {
        let mut bytes_returned = 0u32;
        let (in_ptr, in_len) = match in_buf {
            Some(b) => (b.as_ptr() as *mut core::ffi::c_void, b.len() as u32),
            None => (std::ptr::null_mut(), 0u32),
        };
        let ok = unsafe {
            DeviceIoControl(
                self.handle,
                code,
                in_ptr,
                in_len,
                out_buf.as_mut_ptr() as *mut core::ffi::c_void,
                out_buf.len() as u32,
                &mut bytes_returned,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(NfError::Ioctl {
                code,
                os: std::io::Error::last_os_error(),
            });
        }
        Ok(bytes_returned)
    }

    /// §3.3 — version handshake. Returns the driver's reported version.
    pub fn handshake(&self) -> Result<u32, NfError> {
        let mut out = [0u8; 4];
        let n = self.ioctl(IOCTL_NF_VERSION, None, &mut out)?;
        if n < 4 {
            return Err(NfError::ShortOutput {
                code: IOCTL_NF_VERSION,
                got: n,
                want: 4,
            });
        }
        Ok(u32::from_le_bytes(out))
    }

    /// §5.1 — establish the shared-memory dual ring. Populates the ring
    /// user VAs and sizes on self.
    pub fn setup_rings(&mut self) -> Result<(), NfError> {
        let mut out = [0u8; 32];
        let n = self.ioctl(IOCTL_NF_SETUP_RINGS, None, &mut out)?;
        if n < 32 {
            return Err(NfError::ShortOutput {
                code: IOCTL_NF_SETUP_RINGS,
                got: n,
                want: 32,
            });
        }
        self.ring1_user_va = u64::from_le_bytes(out[0..8].try_into().unwrap()) as usize;
        self.ring1_size = u64::from_le_bytes(out[8..16].try_into().unwrap());
        self.ring2_user_va = u64::from_le_bytes(out[16..24].try_into().unwrap()) as usize;
        self.ring2_size = u64::from_le_bytes(out[24..32].try_into().unwrap());
        if self.ring1_user_va == 0 || self.ring1_size == 0 {
            return Err(NfError::BadRingLayout {
                ring1_va: self.ring1_user_va,
                ring1_size: self.ring1_size,
            });
        }
        Ok(())
    }

    /// §6.5 / §6.2 — clear list B (0x24A connection records) and recompute the
    /// `dword_1400186D8` protocol flags from the current list A. Must run after
    /// every rule change (HTTPDebuggerSvc does this last).
    pub fn recompute_protocol_flags(&self) -> Result<(), NfError> {
        let mut out = [0u8; 0];
        self.ioctl(IOCTL_NF_RECOMPUTE_FLAGS, None, &mut out)?;
        Ok(())
    }

    /// §6.5 — clear filter/rule list A (0x53 TCP filters + 0x283 rules).
    pub fn clear_rules(&self) -> Result<(), NfError> {
        let mut out = [0u8; 0];
        self.ioctl(IOCTL_NF_CLEAR_RULES, None, &mut out)?;
        Ok(())
    }

    /// §6.4 — append a 0x283-byte catch-all TCP rule via IOCTL 0x2201DC.
    ///
    /// Every matcher field is 0 ("any") so the driver's TCP stream callout
    /// extracts plaintext for *all* TCP traffic (both directions, any PID,
    /// any port/address). The driver copies the whole 0x283 block into
    /// `entry+0x10`; `payload+0x53` is left as an empty wchar path (no SID
    /// parsing).
    pub fn add_catch_all_tcp_rule(&self) -> Result<(), NfError> {
        let mut rec = vec![0u8; RULE_RECORD_SIZE];
        // +0x00 u32 protocol = 6 (TCP).
        rec[0..4].copy_from_slice(&RULE_PROTOCOL_TCP.to_le_bytes());
        // +0x04 u32 PID = 0 (any).
        // +0x08 u8 direction = 0 (both directions).
        // +0x09 u16 local port = 0 (any).
        // +0x0B u16 remote port = 0 (any).
        // +0x0D u16 address family = 0 (any).
        // +0x0F 16B addr #1 = 0 (any).
        // +0x1F 16B addr #2 = 0 (any).
        // +0x4F u32 action（IDA 逆向确认：匹配器 sub_14000EA90 将该值原样
        // 写入会话对象 +100，各 callout 按位解释）：
        //   bit0 (1) = 阻断（flow-established 置 +243 跳过标志，TCP 不通）
        //   bit1 (2) = 捕获流数据（session+100 & 0x202 → 建立流上下文；
        //              stream callout 见 &2 才把明文入队为 type 2/3 事件）
        // 因此捕获全部 TCP 明文 = action 2。
        rec[0x4F..0x53].copy_from_slice(&2u32.to_le_bytes());
        // +0x25B..+0x265 port ranges = 0.
        // +0x53 wchar[] process path = empty (single NUL).
        rec[0x53] = 0;
        rec[0x54] = 0;
        let mut out = [0u8; 0];
        self.ioctl(IOCTL_NF_ADD_RULE, Some(&rec), &mut out)?;
        Ok(())
    }

    /// §6.5 — full enable-capture sequence:
    /// `clear_rules → add_catch_all_tcp_rule → recompute_protocol_flags`.
    ///
    /// Call once after `connect` to make the driver emit `type 2/3` stream
    /// plaintext events (§5.2). Idempotent-ish: it clears list A first, so
    /// calling it again just replaces the catch-all rule.
    pub fn enable_capture_all_tcp(&self) -> Result<(), NfError> {
        self.clear_rules()?;
        self.add_catch_all_tcp_rule()?;
        self.recompute_protocol_flags()?;
        Ok(())
    }

    /// §4.3 / §7 — send a command through the ring2 WRITE channel.
    ///
    /// Two steps:
    /// 1. Write the 16-byte header `{u32 cmd, u64 id, u32 len}` followed by
    ///    `payload` bytes into the ring2 user VA (shared memory the driver
    ///    reads via its kernel mapping `qword_1400182B8`).
    /// 2. `WriteFile` an 8-byte notification buffer whose first u32 =
    ///    `total_len` (= 16 + payload.len()) to wake the driver. The driver
    ///    validates `written_len < len@ring2+12 + 16` and dispatches `cmd`.
    ///
    /// Two protocol constraints honoured here (both required by §4.3, both
    /// discovered via error 87 / ERROR_INVALID_PARAMETER):
    /// - the device was opened `FILE_FLAG_OVERLAPPED`, so every `WriteFile`
    ///   must carry a valid OVERLAPPED + event (a null OVERLAPPED on an
    ///   overlapped handle is rejected by the I/O manager);
    /// - the driver's WRITE handler requires `OutputBufferLength ≥ 8`, so we
    ///   write 8 bytes (first u32 = total_len, second u32 = padding) rather
    ///   than the bare 4-byte `total_len`.
    pub fn write_command(&self, cmd: u32, id: u64, payload: &[u8]) -> Result<u32, NfError> {
        if self.ring2_user_va == 0 {
            return Err(NfError::Ring2NotSetUp);
        }
        let _guard = self.write_lock.lock().unwrap_or_else(|e| e.into_inner());
        let total_len: u32 = 16 + payload.len() as u32;
        // Guard: command must fit inside ring2 (0x40000 = 256KB).
        if total_len as u64 > self.ring2_size {
            return Err(NfError::BadRingLayout {
                ring1_va: self.ring1_user_va,
                ring1_size: self.ring2_size,
            });
        }
        // 1. Write header + payload into ring2 user VA (shared memory).
        unsafe {
            let base = self.ring2_user_va as *mut u8;
            // +0x00 u32 cmd
            std::ptr::copy_nonoverlapping(cmd.to_le_bytes().as_ptr(), base, 4);
            // +0x04 u64 id  (note: id is at +0x04, not +0x08)
            std::ptr::copy_nonoverlapping(id.to_le_bytes().as_ptr(), base.add(4), 8);
            // +0x0C u32 len  (payload length; next 4B are the header pad)
            std::ptr::copy_nonoverlapping(
                (payload.len() as u32).to_le_bytes().as_ptr(),
                base.add(12),
                4,
            );
            // +0x10 .. payload[len]
            if !payload.is_empty() {
                std::ptr::copy_nonoverlapping(payload.as_ptr(), base.add(16), payload.len());
            }
        }
        // 2. WriteFile 8B notification (first u32 = total_len) via OVERLAPPED.
        let notify: [u8; 8] = {
            let mut b = [0u8; 8];
            b[0..4].copy_from_slice(&total_len.to_le_bytes());
            b
        };
        let mut bytes_written: u32 = 0;
        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
        overlapped.hEvent =
            unsafe { CreateEventW(std::ptr::null_mut(), 1, 0, std::ptr::null()) };
        if overlapped.hEvent.is_null() {
            return Err(NfError::CreateEvent(std::io::Error::last_os_error()));
        }
        let ok = unsafe {
            WriteFile(
                self.handle,
                notify.as_ptr(),
                8,
                &mut bytes_written,
                &mut overlapped,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_IO_PENDING {
                unsafe { WaitForSingleObject(overlapped.hEvent, INFINITE) };
                let ok2 =
                    unsafe { GetOverlappedResult(self.handle, &mut overlapped, &mut bytes_written, 1) };
                unsafe { CloseHandle(overlapped.hEvent) };
                if ok2 == 0 {
                    return Err(NfError::WriteFailed(std::io::Error::last_os_error()));
                }
            } else {
                unsafe { CloseHandle(overlapped.hEvent) };
                return Err(NfError::WriteFailed(std::io::Error::last_os_error()));
            }
        } else {
            unsafe { CloseHandle(overlapped.hEvent) };
        }
        Ok(bytes_written)
    }

    /// §7 cmd 0x10 — enable list B (stream capture).
    ///
    /// The handler is `sub_14000DA20(ring2+0x10, 1)`: the first arg is the
    /// payload pointer (ring2+0x10), the second is the enable flag. We send a
    /// 4-byte payload `[1,0,0,0]` so the enable value is explicit rather than
    /// left as the zeroed ring2 memory.
    pub fn enable_stream_capture(&self) -> Result<(), NfError> {
        let enable: [u8; 4] = 1u32.to_le_bytes();
        self.write_command(CMD_LIST_B_ENABLE, 0, &enable)?;
        Ok(())
    }

    /// §7 cmd 0x11 — disable list B (stop stream capture).
    pub fn disable_stream_capture(&self) -> Result<(), NfError> {
        self.write_command(CMD_LIST_B_DISABLE, 0, &[])?;
        Ok(())
    }

    /// §7 cmd 2 — inject inbound stream data (server → app) into flow `id`.
    /// Must be called for every captured type 2 event, otherwise the app never
    /// receives the bytes (the driver absorbs them before reporting).
    pub fn inject_recv(&self, id: u64, data: &[u8]) -> Result<u32, NfError> {
        self.write_command(CMD_INJECT_RECV, id, data)
    }

    /// §7 cmd 3 — inject outbound stream data (app → server) into flow `id`.
    /// Must be called for every captured type 3 event.
    pub fn inject_send(&self, id: u64, data: &[u8]) -> Result<u32, NfError> {
        self.write_command(CMD_INJECT_SEND, id, data)
    }

    /// §7 cmd 6 — pause event delivery for a flow.
    pub fn pause_flow(&self, id: u64) -> Result<u32, NfError> {
        self.write_command(CMD_FLOW_PAUSE, id, &[])
    }

    /// §7 cmd 7 — resume event delivery for a flow (replays pending events).
    pub fn resume_flow(&self, id: u64) -> Result<u32, NfError> {
        self.write_command(CMD_FLOW_RESUME, id, &[])
    }

    /// §4.2 — block until the driver has pending events serialized into ring1,
    /// then return the number of bytes written at `ring1[0..n]` for this batch.
    ///
    /// The driver rewrites ring1 from offset 0 for every batch (serializer
    /// `sub_140007AA0` starts its cursor at 0 and returns the final offset,
    /// which `sub_14000ADA0` stores into the ReadFile output buffer). Parse
    /// that batch with [`drain_batch`](Self::drain_batch).
    ///
    /// Because the device was opened with `FILE_FLAG_OVERLAPPED`, we run the
    /// read on an OVERLAPPED + manual-reset event and wait on it.
    pub fn wait_event(&self) -> Result<u64, NfError> {
        let mut buf = [0u8; 8];
        let mut bytes_read = 0u32;
        let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
        overlapped.hEvent =
            unsafe { CreateEventW(std::ptr::null_mut(), 1, 0, std::ptr::null()) };
        if overlapped.hEvent.is_null() {
            return Err(NfError::CreateEvent(std::io::Error::last_os_error()));
        }
        let ok = unsafe {
            ReadFile(
                self.handle,
                buf.as_mut_ptr(),
                8,
                &mut bytes_read,
                &mut overlapped,
            )
        };
        if ok == 0 {
            let err = unsafe { GetLastError() };
            if err == ERROR_IO_PENDING {
                unsafe { WaitForSingleObject(overlapped.hEvent, INFINITE) };
                let ok2 = unsafe {
                    GetOverlappedResult(self.handle, &mut overlapped, &mut bytes_read, 1)
                };
                if ok2 == 0 {
                    unsafe { CloseHandle(overlapped.hEvent) };
                    return Err(NfError::Read(std::io::Error::last_os_error()));
                }
            } else {
                unsafe { CloseHandle(overlapped.hEvent) };
                return Err(NfError::Read(std::io::Error::last_os_error()));
            }
        }
        unsafe { CloseHandle(overlapped.hEvent) };
        if bytes_read < 8 {
            return Err(NfError::ShortRead {
                got: bytes_read,
                want: 8,
            });
        }
        let new_cursor = u64::from_le_bytes(buf);
        self.last_cursor.store(new_cursor, Ordering::Relaxed);
        Ok(new_cursor)
    }

    /// Cancel any pending `ReadFile` on the device (called on capture stop to
    /// unblock a thread parked in [`wait_event`](Self::wait_event)).
    pub fn cancel_pending_io(&self) {
        if !self.handle.is_null() {
            unsafe {
                CancelIoEx(self.handle, std::ptr::null());
            }
        }
    }

    /// §5.2 — parse ring1 over the half-open interval `[old_cursor, new_cursor)`.
    ///
    /// Iterates the 16-byte record header and copies each payload out. Stops at
    /// the first incomplete record (driver may have committed a partial event
    /// only on the next notification). The interval is clamped to `ring1_size`
    /// because the driver does not auto-wrap (§5.2: "剩余空间不足 →
    /// STATUS_NO_MEMORY").
    pub fn drain_events(&self, old_cursor: u64, new_cursor: u64) -> Result<Vec<NfEvent>, NfError> {
        if self.ring1_user_va == 0 {
            return Err(NfError::RingsNotSetUp);
        }
        let base = self.ring1_user_va as *const u8;
        let end = new_cursor.min(self.ring1_size);
        if old_cursor > end {
            return Err(NfError::CursorBackward {
                old: old_cursor,
                new: new_cursor,
            });
        }
        let mut cursor = old_cursor;
        let mut events = Vec::new();
        while cursor + 16 <= end {
            let p = unsafe { base.add(cursor as usize) };
            let type_ = unsafe { (p as *const u32).read_unaligned() };
            let id = unsafe { (p.add(4) as *const u64).read_unaligned() };
            let len = unsafe { (p.add(12) as *const u32).read_unaligned() };
            let record_end = cursor + 16 + len as u64;
            if record_end > end {
                break;
            }
            let payload = if len > 0 {
                unsafe { std::slice::from_raw_parts(p.add(16), len as usize) }.to_vec()
            } else {
                Vec::new()
            };
            events.push(NfEvent {
                type_,
                id,
                len,
                payload,
            });
            cursor = record_end;
        }
        Ok(events)
    }

    /// Parse the batch of `len` bytes the driver just wrote at `ring1[0..len]`
    /// (the value returned by [`wait_event`](Self::wait_event)).
    pub fn drain_batch(&self, len: u64) -> Result<Vec<NfEvent>, NfError> {
        self.drain_events(0, len)
    }

    /// ring1 user VA (event ring), exposed for diagnostics / integration.
    pub fn ring1_user_va(&self) -> usize {
        self.ring1_user_va
    }

    /// ring1 size in bytes (expected 0x640000).
    pub fn ring1_size(&self) -> u64 {
        self.ring1_size
    }

    /// ring2 user VA (command ring), exposed for command writes (§4.3/§7).
    pub fn ring2_user_va(&self) -> usize {
        self.ring2_user_va
    }

    /// ring2 size in bytes (expected 0x40000).
    pub fn ring2_size(&self) -> u64 {
        self.ring2_size
    }

    /// Last batch size observed via [`wait_event`](Self::wait_event).
    pub fn last_cursor(&self) -> u64 {
        self.last_cursor.load(Ordering::Relaxed)
    }
}

// The kernel handle and shared-memory ring pointers are valid across threads.
// Command writes are serialized by `write_lock`; `wait_event` may be called
// from one thread while other threads inject through `write_command`.
unsafe impl Send for NetfilterClient {}
unsafe impl Sync for NetfilterClient {}

impl Drop for NetfilterClient {
    /// §4.4 — closing the handle triggers the driver's full teardown
    /// (stop capture, destroy flow contexts, release both rings).
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe { CloseHandle(self.handle) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_payload_is_raw_data() {
        let ev = NfEvent {
            type_: NfEvent::TYPE_STREAM_RECV,
            id: 0xAA,
            len: 3,
            payload: b"abc".to_vec(),
        };
        assert!(ev.is_stream_data());
        let chunks = ev.chunks();
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].type_, 2);
        assert_eq!(chunks[0].id, 0xAA);
        assert_eq!(&chunks[0].data, b"abc");
    }

    #[test]
    fn non_stream_event_yields_no_chunks() {
        let ev = NfEvent {
            type_: NfEvent::TYPE_FLOW_CTX,
            id: 1,
            len: 0,
            payload: vec![],
        };
        assert!(!ev.is_stream_data());
        assert!(ev.chunks().is_empty());
    }

    #[test]
    fn empty_stream_event_yields_empty_chunk() {
        let ev = NfEvent {
            type_: NfEvent::TYPE_STREAM_SEND,
            id: 0xBB,
            len: 0,
            payload: vec![],
        };
        let chunks = ev.chunks();
        assert_eq!(chunks.len(), 1);
        assert!(chunks[0].data.is_empty());
    }

    #[test]
    fn flow_context_parses_observed_client_and_server_payloads() {
        // Live capture: curl (pid 29480) -> 127.0.0.1:7897, role 2.
        let client_hex = "0200000028730000020200020022257f000001000000000000000000000000000000000000000002001ed97f0000010000000000000000000000000000000000000000";
        let client: Vec<u8> = (0..client_hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&client_hex[i..i + 2], 16).unwrap())
            .collect();
        let ctx = FlowCtx::parse(&client).expect("client ctx");
        assert_eq!(ctx.pid, 29480);
        assert_eq!(ctx.role, FlowRole::ClientSide);
        assert_eq!(ctx.local, "127.0.0.1:8741".parse().unwrap());
        assert_eq!(ctx.remote, "127.0.0.1:7897".parse().unwrap());

        // Server-side flow object of the same loopback connection, role 1.
        let server_hex = "02000000c85f000001020002001ed97f0000010000000000000000000000000000000000000000020022257f0000010000000000000000000000000000000000000000";
        let server: Vec<u8> = (0..server_hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&server_hex[i..i + 2], 16).unwrap())
            .collect();
        let ctx = FlowCtx::parse(&server).expect("server ctx");
        assert_eq!(ctx.pid, 24520);
        assert_eq!(ctx.role, FlowRole::ServerSide);
        assert_eq!(ctx.local, "127.0.0.1:7897".parse().unwrap());
        assert_eq!(ctx.remote, "127.0.0.1:8741".parse().unwrap());
    }

    #[test]
    fn flow_context_parses_ipv6_payload() {
        let v6_hex = "02000000941e00000217001700222b00000000fe8000000000000073b62c2fce3f9f060000000017001f4000000000fe8000000000000073b62c2fce3f9f0600000000";
        let v6: Vec<u8> = (0..v6_hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&v6_hex[i..i + 2], 16).unwrap())
            .collect();
        let ctx = FlowCtx::parse(&v6).expect("v6 ctx");
        assert_eq!(ctx.role, FlowRole::ClientSide);
        assert_eq!(ctx.local.port(), 0x222b);
        assert_eq!(ctx.remote.port(), 0x1f40);
        assert!(ctx.local.is_ipv6() && ctx.remote.is_ipv6());
        assert_eq!(
            ctx.local.ip().to_string(),
            "fe80::73b6:2c2f:ce3f:9f06"
        );
    }

    #[test]
    fn flow_context_rejects_short_or_unknown_payloads() {
        assert!(FlowCtx::parse(&[0u8; 66]).is_none());
        let mut bad = [0u8; 67];
        bad[8] = 9; // unknown role
        assert!(FlowCtx::parse(&bad).is_none());
    }

    #[test]
    fn event_type_helpers_classify() {
        assert!(NfEvent {
            type_: 0x14,
            id: 0,
            len: 66,
            payload: vec![0u8; 66]
        }
        .is_conn_established());
        assert!(NfEvent {
            type_: 19,
            id: 0,
            len: 67,
            payload: vec![0u8; 67]
        }
        .is_flow_context());
    }
}
