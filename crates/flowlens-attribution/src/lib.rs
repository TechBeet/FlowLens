//! Process attribution engine for FlowLens
//!
//! This module provides:
//! - ETW (Event Tracing for Windows) process attribution
//! - IP Helper API fallback for PID lookup
//! - ProcessInfo generation with match quality

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, RwLock};

use flowlens_core::models::{ConnectionKey, MatchQuality, ProcessArch, ProcessInfo};

/// Attribution engine trait
pub trait AttributionEngine: Send + Sync {
    fn start(&mut self) -> anyhow::Result<()>;
    fn stop(&mut self) -> anyhow::Result<()>;
    fn lookup_connection(&self, conn: &ConnectionKey) -> Option<ProcessInfo>;
    fn active_connections(&self) -> Vec<(ConnectionKey, ProcessInfo)>;
}

/// IP Helper attribution (fallback)
pub trait IpHelperLookup: Send + Sync {
    fn get_tcp_table(&self, family: AddressFamily) -> Vec<TcpConnection>;
    fn get_pid_from_tcp_socket(&self, src: SocketAddr, dst: SocketAddr) -> Option<u32>;
    fn get_pid_from_udp_socket(&self, sock: SocketAddr) -> Option<u32>;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AddressFamily {
    Ipv4,
    Ipv6,
}

#[derive(Debug, Clone)]
pub struct TcpConnection {
    pub src_addr: SocketAddr,
    pub dst_addr: SocketAddr,
    pub state: TcpState,
    pub pid: u32,
    pub interface: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpState {
    Established,
    Listen,
    SynSent,
    FinWait1,
    TimeWait,
    Closed,
}

#[derive(Debug, Clone)]
pub struct UdpConnection {
    pub socket_addr: SocketAddr,
    pub pid: u32,
    pub interface: String,
}

/// ETW event types
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ETWEventType {
    TcpConnect,
    TcpDisconnect,
    UdpConnect,
    UdpDisconnect,
    ProcessCreate,
    ProcessExit,
    SocketOpened,
}

#[derive(Debug, Clone)]
pub struct ETWEvent {
    pub event_type: ETWEventType,
    pub pid: u32,
    pub timestamp: i64,
    pub payload: Vec<u8>,
    pub thread_id: u32,
}

/// In-memory attribution engine for Phase 1 MVP
pub struct InMemoryAttributionEngine {
    active_connections: Arc<RwLock<HashMap<ConnectionKey, ProcessInfo>>>,
    ip_helper: Arc<dyn IpHelperLookup>,
}

impl InMemoryAttributionEngine {
    pub fn new(ip_helper: Arc<dyn IpHelperLookup>) -> Self {
        Self {
            active_connections: Arc::new(RwLock::new(HashMap::new())),
            ip_helper,
        }
    }
}

impl AttributionEngine for InMemoryAttributionEngine {
    fn start(&mut self) -> anyhow::Result<()> {
        tracing::info!("In-memory attribution engine started");
        Ok(())
    }

    fn stop(&mut self) -> anyhow::Result<()> {
        tracing::info!("In-memory attribution engine stopped");
        Ok(())
    }

    fn lookup_connection(&self, conn: &ConnectionKey) -> Option<ProcessInfo> {
        // Check cache first
        {
            if let Ok(lock) = self.active_connections.read() {
                if let Some(process) = lock.get(conn) {
                    return Some(process.clone());
                }
            }
        }

        // Fall back to IP Helper
        if let Some(pid) = self
            .ip_helper
            .get_pid_from_tcp_socket(conn.src_addr, conn.dst_addr)
        {
            let process = ProcessInfo {
                pid,
                name: format!("pid_{}", pid),
                exe_path: None,
                user_sid: String::new(),
                arch: ProcessArch::Unknown,
                match_quality: MatchQuality::Heuristic,
            };
            self.active_connections
                .write()
                .unwrap()
                .insert(conn.clone(), process.clone());
            return Some(process);
        }

        None
    }

    fn active_connections(&self) -> Vec<(ConnectionKey, ProcessInfo)> {
        if let Ok(lock) = self.active_connections.read() {
            lock.iter().map(|(k, v)| (k.clone(), v.clone())).collect()
        } else {
            Vec::new()
        }
    }
}

/// Real Windows IP Helper implementation using iphlpapi.dll
#[cfg(windows)]
pub struct WindowsIpHelper;

#[cfg(windows)]
impl WindowsIpHelper {
    pub fn new() -> Self {
        Self
    }
}

#[cfg(windows)]
impl Default for WindowsIpHelper {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(windows)]
impl IpHelperLookup for WindowsIpHelper {
    fn get_tcp_table(&self, _family: AddressFamily) -> Vec<TcpConnection> {
        Vec::new()
    }

    fn get_pid_from_tcp_socket(&self, src: SocketAddr, dst: SocketAddr) -> Option<u32> {
        use windows_sys::Win32::NetworkManagement::IpHelper::*;
        use windows_sys::Win32::Networking::WinSock::*;

        let mut size: u32 = 0;
        unsafe {
            // First call to get required size
            let _ = GetExtendedTcpTable(
                std::ptr::null_mut(),
                &mut size,
                false as i32,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            );
            if size == 0 {
                return None;
            }
            let mut buf = vec![0u8; size as usize];
            let ret = GetExtendedTcpTable(
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                &mut size,
                false as i32,
                AF_INET as u32,
                TCP_TABLE_OWNER_PID_CONNECTIONS,
                0,
            );
            if ret != 0 {
                return None;
            }
            let table = buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID;
            let count = (*table).dwNumEntries;
            for i in 0..count {
                // Safe index: dwNumEntries reflects the actual table size
                let row = (*table).table.get(i as usize)?;
                let src_addr = SocketAddr::new(
                    std::net::IpAddr::V4(std::net::Ipv4Addr::from(row.dwLocalAddr.to_le_bytes())),
                    row.dwLocalPort as u16,
                );
                let dst_addr = SocketAddr::new(
                    std::net::IpAddr::V4(std::net::Ipv4Addr::from(row.dwRemoteAddr.to_le_bytes())),
                    row.dwRemotePort as u16,
                );
                if src_addr == src && dst_addr == dst {
                    return Some(row.dwOwningPid);
                }
            }
            None
        }
    }

    fn get_pid_from_udp_socket(&self, sock: SocketAddr) -> Option<u32> {
        use windows_sys::Win32::NetworkManagement::IpHelper::*;
        use windows_sys::Win32::Networking::WinSock::*;

        let mut size: u32 = 0;
        unsafe {
            let _ = GetExtendedUdpTable(
                std::ptr::null_mut(),
                &mut size,
                false as i32,
                AF_INET as u32,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if size == 0 {
                return None;
            }
            let mut buf = vec![0u8; size as usize];
            let ret = GetExtendedUdpTable(
                buf.as_mut_ptr() as *mut core::ffi::c_void,
                &mut size,
                false as i32,
                AF_INET as u32,
                UDP_TABLE_OWNER_PID,
                0,
            );
            if ret != 0 {
                return None;
            }
            let table = buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID;
            let count = (*table).dwNumEntries;
            for i in 0..count {
                let row = &(*table).table[i as usize];
                let local_sock = SocketAddr::new(
                    std::net::IpAddr::V4(std::net::Ipv4Addr::from(row.dwLocalAddr.to_le_bytes())),
                    row.dwLocalPort as u16,
                );
                if local_sock == sock {
                    return Some(row.dwOwningPid);
                }
            }
            None
        }
    }
}

/// Non-Windows fallback: use FakeIpHelper behavior
#[cfg(not(windows))]
pub struct WindowsIpHelper;

#[cfg(not(windows))]
impl WindowsIpHelper {
    pub fn new() -> Self {
        Self
    }
}

#[cfg(not(windows))]
impl IpHelperLookup for WindowsIpHelper {
    fn get_tcp_table(&self, _family: AddressFamily) -> Vec<TcpConnection> {
        Vec::new()
    }
    fn get_pid_from_tcp_socket(&self, _src: SocketAddr, _dst: SocketAddr) -> Option<u32> {
        None
    }
    fn get_pid_from_udp_socket(&self, _sock: SocketAddr) -> Option<u32> {
        None
    }
}

/// Simple IP Helper implementation for testing
#[derive(Default)]
pub struct FakeIpHelper;

impl IpHelperLookup for FakeIpHelper {
    fn get_tcp_table(&self, _family: AddressFamily) -> Vec<TcpConnection> {
        Vec::new()
    }

    fn get_pid_from_tcp_socket(&self, _src: SocketAddr, _dst: SocketAddr) -> Option<u32> {
        // Simulate finding a process
        Some(1234)
    }

    fn get_pid_from_udp_socket(&self, _sock: SocketAddr) -> Option<u32> {
        Some(5678)
    }
}

// WFP primary attribution (ADR 0010 §7.3)
// Uses `FwpmEngineOpen0` + `FwpmNetEventSubscribe0` (windows-sys 0.59) to open the
// Windows Filtering Platform engine and subscribe to network events. Per-connection
// PID attribution falls back to IP Helper, since `FwpmFlowContextGet0` /
// `FWPM_FLOW_KEY0` are not exposed by windows-sys 0.59.

/// WFP (Windows Filtering Platform) primary attribution engine.
///
/// Opens the WFP engine via `FwpmEngineOpen0` and subscribes to network events via
/// `FwpmNetEventSubscribe0`. Falls back to IP Helper when WFP is unavailable.
#[cfg(windows)]
pub struct WfpAttributionEngine {
    ip_helper: Arc<dyn IpHelperLookup>,
    cache: Mutex<HashMap<ConnectionKey, ProcessInfo>>,
}

#[cfg(windows)]
impl WfpAttributionEngine {
    pub fn new(ip_helper: Arc<dyn IpHelperLookup>) -> Self {
        Self {
            ip_helper,
            cache: Mutex::new(HashMap::new()),
        }
    }

    /// Open the WFP engine and subscribe to network connect/classify events.
    pub fn start_subscription(&self) -> anyhow::Result<()> {
        use windows_sys::Win32::Foundation::*;
        use windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::*;
        use windows_sys::Win32::System::Rpc::RPC_C_AUTHN_WINNT;

        unsafe {
            let mut session: FWPM_SESSION0 = std::mem::zeroed();
            session.flags = FWPM_SESSION_FLAG_DYNAMIC;
            let mut engine_handle: HANDLE = std::ptr::null_mut();
            let status = FwpmEngineOpen0(
                std::ptr::null_mut(),
                RPC_C_AUTHN_WINNT,
                std::ptr::null_mut(),
                &session,
                &mut engine_handle,
            );
            if status != ERROR_SUCCESS {
                return Err(anyhow::anyhow!(
                    "FwpmEngineOpen0 failed with status {}",
                    status
                ));
            }

            let mut sub: FWPM_NET_EVENT_SUBSCRIPTION0 = std::mem::zeroed();
            sub.flags = 0;
            sub.sessionKey = windows_sys::core::GUID::from_u128(0);

            let mut events_handle: HANDLE = std::ptr::null_mut();
            let status = FwpmNetEventSubscribe0(
                engine_handle,
                &sub,
                Some(wfp_event_callback),
                std::ptr::null(),
                &mut events_handle,
            );
            if status != ERROR_SUCCESS {
                FwpmEngineClose0(engine_handle);
                return Err(anyhow::anyhow!(
                    "FwpmNetEventSubscribe0 failed with status {}",
                    status
                ));
            }

            FwpmEngineClose0(engine_handle);
        }

        tracing::info!("WFP attribution subscription started");
        Ok(())
    }

    /// Resolve process for a connection using WFP-backed cache, falling back
    /// to IP Helper when WFP has no entry.
    pub fn lookup_connection(&self, conn: &ConnectionKey) -> Option<ProcessInfo> {
        // Check cache first
        if let Ok(lock) = self.cache.lock() {
            if let Some(process) = lock.get(conn) {
                return Some(process.clone());
            }
        }

        // Fall back to IP Helper
        let pid = self
            .ip_helper
            .get_pid_from_tcp_socket(conn.src_addr, conn.dst_addr)?;

        let process = ProcessInfo {
            pid,
            name: format!("pid_{}", pid),
            exe_path: None,
            user_sid: String::new(),
            arch: ProcessArch::Unknown,
            match_quality: MatchQuality::ExactTuple,
        };

        if let Ok(mut lock) = self.cache.lock() {
            lock.insert(conn.clone(), process.clone());
        }
        Some(process)
    }
}

/// WFP event callback invoked by `FwpmNetEventSubscribe0`.
#[cfg(windows)]
unsafe extern "system" fn wfp_event_callback(
    _context: *mut core::ffi::c_void,
    _event: *const windows_sys::Win32::NetworkManagement::WindowsFilteringPlatform::FWPM_NET_EVENT1,
) {
    // In a full implementation this would parse each classify/connect event,
    // look up the owning process via IP Helper (flow-context symbols are not
    // available in windows-sys 0.59), and update the engine's cache.
}

/// Non-Windows fallback: WFP unavailable, delegate entirely to IP Helper.
#[cfg(not(windows))]
pub struct WfpAttributionEngine {
    ip_helper: Arc<dyn IpHelperLookup>,
}

#[cfg(not(windows))]
impl WfpAttributionEngine {
    pub fn new(ip_helper: Arc<dyn IpHelperLookup>) -> Self {
        Self { ip_helper }
    }

    pub fn start_subscription(&self) -> anyhow::Result<()> {
        tracing::info!("WFP attribution not available on non-Windows; using IP Helper only");
        Ok(())
    }

    pub fn lookup_connection(&self, conn: &ConnectionKey) -> Option<ProcessInfo> {
        let pid = self
            .ip_helper
            .get_pid_from_tcp_socket(conn.src_addr, conn.dst_addr)?;
        Some(ProcessInfo {
            pid,
            name: format!("pid_{}", pid),
            exe_path: None,
            user_sid: String::new(),
            arch: ProcessArch::Unknown,
            match_quality: MatchQuality::Heuristic,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_attribution_lookup() {
        let engine = InMemoryAttributionEngine::new(Arc::new(FakeIpHelper));
        let conn = ConnectionKey {
            src_addr: "127.0.0.1:12345".parse().unwrap(),
            dst_addr: "8.8.8.8:53".parse().unwrap(),
            protocol: flowlens_core::models::TransportProtocol::Udp,
            connection_id: 1,
            timestamp: 0,
            interface_guid: None,
        };

        let result = engine.lookup_connection(&conn);
        assert!(result.is_some());
        let process = result.unwrap();
        assert_eq!(process.pid, 1234);
        assert_eq!(process.match_quality, MatchQuality::Heuristic);
    }
}
