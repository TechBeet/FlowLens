//! ETW attribution backfill (plan §5.4 item 1): the primary path is the
//! `Microsoft-Windows-Kernel-Network` provider's TCP connection events,
//! which carry the owning PID next to the socket's own endpoints; the
//! owner-PID table polling in [`crate::resolver`] stays as the fallback.
//!
//! Payload layout (MOF `TcpIp_TypeGroup2`, perfview
//! `kerneltraceeventparser.mof`; addresses and ports arrive in network
//! byte order):
//!
//! ```text
//! offset  size  field
//! 0       4     PID     owner of the socket
//! 4       4     size    0 on connect/accept
//! 8       4     daddr   remote address
//! 12      4     saddr   local address
//! 16      2     dport   remote port
//! 18      2     sport   local port
//! ```
//!
//! Two event IDs carry that layout: 12 (`Connect`, emitted for the
//! initiator) and 15 (`Accept`, emitted for the listener). Both are stored
//! with `local` = the PID's own socket, so matching prefers the
//! client-oriented row and falls back to the flipped one — exactly the
//! rule [`crate::find_pid`] applies to table rows.
//!
//! Starting a real-time session on a kernel provider needs administrative
//! rights. [`EtwSession::start`] returns the raw Win32 error when the host
//! refuses (typically `ERROR_ACCESS_DENIED`), and the resolver then keeps
//! working on table polling and says so once on stderr — never silently.

use std::collections::VecDeque;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use windows_sys::core::GUID;
use windows_sys::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
    CONTROLTRACE_HANDLE, ENABLE_TRACE_PARAMETERS, ENABLE_TRACE_PARAMETERS_VERSION,
    EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD, EVENT_TRACE_CONTROL_STOP,
    EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE,
    PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME, TRACE_LEVEL_INFORMATION,
    WNODE_FLAG_TRACED_GUID,
};

use crate::table::TcpConnection;

/// `Microsoft-Windows-Kernel-Network` provider GUID.
const KERNEL_NETWORK_PROVIDER: GUID = GUID::from_u128(0x7dd42a49_5329_4832_8dfd_43d979153a88);

/// TCPv4 "Connection attempted" — emitted for the *initiator* of a
/// connect(), so its row is already client-oriented.
pub const EVENT_TCPV4_CONNECT: u16 = 12;
/// TCPv4 "Connection established" — emitted for the *listener* side of
/// the handshake (MOF event name `Accept`).
pub const EVENT_TCPV4_ACCEPT: u16 = 15;

/// How long an ETW-observed connection stays matchable. Rows are only
/// needed between the handshake and the flow's first packet (the resolver
/// runs once per session open), so a minute is a generous bound that also
/// keeps port-reuse rows from lingering.
pub const ETW_ROW_TTL: Duration = Duration::from_secs(60);
/// Hard cap on stored rows: bounded even under a connection storm.
pub const ETW_ROW_MAX: usize = 4096;

/// Session-name uniqueness inside one process (several captures may each
/// start a session; a stale name from a dead process is stopped+retried).
static NEXT_SESSION: AtomicU64 = AtomicU64::new(0);

const ERROR_ALREADY_EXISTS: u32 = 183;
const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;

/// Why a session could not be started: the failing Win32 call plus its
/// raw error code. Printed verbatim in the resolver's one-line stderr
/// fallback, so a refusal is always attributable to a specific call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StartError {
    /// The failing call (`StartTraceW`, `EnableTraceEx2`, `OpenTraceW`, …).
    pub step: &'static str,
    /// Its raw Win32 error code.
    pub code: u32,
}

impl std::fmt::Display for StartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} failed with win32 {}", self.step, self.code)
    }
}

impl std::error::Error for StartError {}

/// Decode one Kernel-Network TCP payload into a connection row.
///
/// Two layouts exist in the wild: the current manifest order (`PID` first,
/// 28/44 bytes) and the legacy MOF `TcpIp_V0` order (`daddr` first, exactly
/// 20 bytes). Length picks between them; every row is validated (`PID` and
/// both ports non-zero) so a mis-parse yields `None`, never a fabricated
/// attribution (§5.4 item 5).
pub fn decode_connection_payload(payload: &[u8]) -> Option<TcpConnection> {
    if payload.len() < 20 {
        return None;
    }
    if payload.len() >= 24 {
        return decode_modern(payload);
    }
    // 20..23 bytes: the documented legacy size. Try the legacy order
    // first, then fall back in case a short modern payload ever appears.
    decode_legacy(payload).or_else(|| decode_modern(payload))
}

/// Manifest order: `PID, size, daddr, saddr, dport, sport, ...`.
fn decode_modern(p: &[u8]) -> Option<TcpConnection> {
    let pid = u32::from_le_bytes([p[0], p[1], p[2], p[3]]);
    let daddr = Ipv4Addr::from([p[8], p[9], p[10], p[11]]);
    let saddr = Ipv4Addr::from([p[12], p[13], p[14], p[15]]);
    let dport = u16::from_be_bytes([p[16], p[17]]);
    let sport = u16::from_be_bytes([p[18], p[19]]);
    row(pid, saddr, sport, daddr, dport)
}

/// Legacy MOF order: `daddr, saddr, dport, sport, size, PID`.
fn decode_legacy(p: &[u8]) -> Option<TcpConnection> {
    let daddr = Ipv4Addr::from([p[0], p[1], p[2], p[3]]);
    let saddr = Ipv4Addr::from([p[4], p[5], p[6], p[7]]);
    let dport = u16::from_be_bytes([p[8], p[9]]);
    let sport = u16::from_be_bytes([p[10], p[11]]);
    let pid = u32::from_le_bytes([p[16], p[17], p[18], p[19]]);
    row(pid, saddr, sport, daddr, dport)
}

/// Build a row oriented with `local` = the PID's own socket; `None` when
/// any field is missing rather than a best guess (§5.4 item 5).
fn row(
    pid: u32,
    local_ip: Ipv4Addr,
    local_port: u16,
    remote_ip: Ipv4Addr,
    remote_port: u16,
) -> Option<TcpConnection> {
    if pid == 0 || local_port == 0 || remote_port == 0 {
        return None;
    }
    Some(TcpConnection::new(
        SocketAddrV4::new(local_ip, local_port),
        SocketAddrV4::new(remote_ip, remote_port),
        pid,
    ))
}

/// Bounded, TTL'd store of ETW-observed connections, shared between the
/// trace thread (writer) and the resolver (reader).
#[derive(Debug)]
pub struct RowStore {
    rows: VecDeque<(TcpConnection, Instant)>,
    ttl: Duration,
    max: usize,
}

impl Default for RowStore {
    fn default() -> Self {
        Self::new()
    }
}

impl RowStore {
    pub fn new() -> Self {
        Self {
            rows: VecDeque::new(),
            ttl: ETW_ROW_TTL,
            max: ETW_ROW_MAX,
        }
    }

    /// Record an observed connection at `now` (evicting expired rows first;
    /// an exact repeat of the newest row only refreshes its timestamp).
    pub fn push(&mut self, conn: TcpConnection, now: Instant) {
        self.evict(now);
        if let Some(back) = self.rows.back_mut() {
            if back.0 == conn {
                back.1 = now;
                return;
            }
        }
        if self.rows.len() >= self.max {
            self.rows.pop_front();
        }
        self.rows.push_back((conn, now));
    }

    /// Match a flow against the stored rows using [`crate::find_pid`]'s
    /// rule: the row whose local end is the flow's client wins, the
    /// flipped row counts second, PID 0 never matches.
    pub fn find<C: Into<SocketAddr>, S: Into<SocketAddr>>(
        &mut self,
        client: C,
        server: S,
        now: Instant,
    ) -> Option<u32> {
        let client = client.into();
        let server = server.into();
        self.evict(now);
        self.rows
            .iter()
            .find(|(r, _)| r.local == client && r.remote == server)
            .or_else(|| {
                self.rows
                    .iter()
                    .find(|(r, _)| r.local == server && r.remote == client)
            })
            .map(|(r, _)| r.pid)
            .filter(|&pid| pid != 0)
    }

    /// Drop rows older than the TTL (front is oldest by insertion).
    fn evict(&mut self, now: Instant) {
        while let Some((_, seen)) = self.rows.front() {
            if now.saturating_duration_since(*seen) > self.ttl {
                self.rows.pop_front();
            } else {
                break;
            }
        }
    }

    /// Rows currently held (metrics/tests).
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Whether no connection is currently observed.
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Drop every observed row (capture restarts).
    pub fn clear(&mut self) {
        self.rows.clear();
    }
}

/// A live real-time ETW session on `Microsoft-Windows-Kernel-Network`.
///
/// [`EtwSession::start`] is the only constructor; on success a background
/// thread runs `ProcessTrace` and decodes connection events into the
/// shared [`RowStore`]. Dropping the session stops the trace and joins the
/// thread, so no callback can outlive the store.
pub struct EtwSession {
    /// Session name (unique per process); needed to stop by name if the
    /// handle-based stop ever fails.
    name: Vec<u16>,
    /// The `EVENT_TRACE_PROPERTIES` buffer used at start; reused to stop.
    props: Vec<u8>,
    handle: CONTROLTRACE_HANDLE,
    store: Arc<Mutex<RowStore>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl std::fmt::Debug for EtwSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The trace handle is a bare u64 wrapper without Debug; the row
        // count is the interesting state anyway.
        f.debug_struct("EtwSession")
            .field("rows", &self.row_count())
            .finish_non_exhaustive()
    }
}

impl EtwSession {
    /// Start a real-time session and subscribe to the connection events.
    ///
    /// `Err` names the failing call and its raw Win32 code — the usual one
    /// on a non-elevated host is `StartTraceW failed with win32 5`
    /// (`ERROR_ACCESS_DENIED`), which callers answer by staying on the
    /// owner-PID table path.
    pub fn start() -> Result<EtwSession, StartError> {
        let store = Arc::new(Mutex::new(RowStore::new()));
        let name = format!(
            "FlowLensKernelNet-{}-{}",
            std::process::id(),
            NEXT_SESSION.fetch_add(1, Ordering::Relaxed)
        );
        let name: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        let mut props = properties_buffer(&name);

        let mut handle = CONTROLTRACE_HANDLE::default();
        let mut rc = unsafe { StartTraceW(&mut handle, name.as_ptr(), props_ptr(&mut props)) };
        if rc == ERROR_ALREADY_EXISTS {
            // A stale session outlived its owner: stop it by name (handle
            // 0) and retry once.
            unsafe {
                ControlTraceW(
                    CONTROLTRACE_HANDLE::default(),
                    name.as_ptr(),
                    props_ptr(&mut props),
                    EVENT_TRACE_CONTROL_STOP,
                );
            }
            rc = unsafe { StartTraceW(&mut handle, name.as_ptr(), props_ptr(&mut props)) };
        }
        if rc != 0 {
            return Err(StartError {
                step: "StartTraceW",
                code: rc,
            });
        }

        // Subscribe: every keyword, informational level — connect/accept
        // events are not keyword-gated.
        let params = ENABLE_TRACE_PARAMETERS {
            Version: ENABLE_TRACE_PARAMETERS_VERSION,
            EnableProperty: 0,
            ControlFlags: 0,
            SourceId: GUID::from_u128(0),
            EnableFilterDesc: std::ptr::null_mut(),
            FilterDescCount: 0,
        };
        let rc = unsafe {
            EnableTraceEx2(
                handle,
                &KERNEL_NETWORK_PROVIDER,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                TRACE_LEVEL_INFORMATION as u8,
                u64::MAX,
                0,
                0,
                &params,
            )
        };
        if rc != 0 {
            stop_by_handle(handle, &mut props);
            return Err(StartError {
                step: "EnableTraceEx2",
                code: rc,
            });
        }

        // OpenTrace on this thread (so no event can be missed once start()
        // returns) but keep the logfile structure on the consumer thread's
        // stack: it holds raw pointers and must not be shared across
        // threads nor outlive `CloseTrace`. `LoggerName` must name the
        // session (docs: without it OpenTrace demands a log file name),
        // and the buffer must outlive OpenTrace — the thread owns both.
        let (tx, rx) = std::sync::mpsc::channel();
        let consumer = Arc::clone(&store);
        let mut thread_name = name.clone();
        let thread = std::thread::Builder::new()
            .name("flowlens-etw".into())
            .spawn(move || {
                let mut logfile: EVENT_TRACE_LOGFILEW = unsafe { std::mem::zeroed() };
                logfile.LoggerName = thread_name.as_mut_ptr();
                logfile.Anonymous1.ProcessTraceMode =
                    PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
                logfile.Anonymous2.EventRecordCallback = Some(on_event);
                logfile.Context = Arc::as_ptr(&consumer) as *mut std::ffi::c_void;
                let trace = unsafe { OpenTraceW(&mut logfile) };
                if trace.Value == u64::MAX {
                    let _ = tx.send(Err(unsafe {
                        windows_sys::Win32::Foundation::GetLastError()
                    }));
                    return;
                }
                let _ = tx.send(Ok(trace));
                unsafe {
                    let handles = [trace];
                    let _ = ProcessTrace(handles.as_ptr(), 1, std::ptr::null(), std::ptr::null());
                    let _ = CloseTrace(trace);
                }
                // `thread_name` and `consumer` (with the store pointer in
                // `logfile.Context`) are only dropped after CloseTrace.
            })
            .map_err(|_| StartError {
                step: "spawn consumer thread",
                code: ERROR_NOT_ENOUGH_MEMORY,
            })?;

        match rx.recv() {
            Ok(Ok(_trace)) => Ok(EtwSession {
                name,
                props,
                handle,
                store,
                thread: Some(thread),
            }),
            Ok(Err(code)) => {
                let _ = thread.join();
                stop_by_handle(handle, &mut props);
                Err(StartError {
                    step: "OpenTraceW",
                    code,
                })
            }
            Err(_) => {
                let _ = thread.join();
                stop_by_handle(handle, &mut props);
                Err(StartError {
                    step: "consumer thread channel",
                    code: ERROR_NOT_ENOUGH_MEMORY,
                })
            }
        }
    }

    /// Match a flow against the rows ETW has observed so far (expired rows
    /// are evicted on the way). `None` means "ETW has not seen it" — the
    /// caller falls back to the table path.
    pub fn find<C: Into<SocketAddr>, S: Into<SocketAddr>>(
        &self,
        client: C,
        server: S,
    ) -> Option<u32> {
        let mut store = self.store.lock().unwrap_or_else(|e| e.into_inner());
        store.find(client, server, Instant::now())
    }

    /// Rows currently held (metrics/tests).
    pub fn row_count(&self) -> usize {
        self.store.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Drop every observed row (capture restarts).
    pub fn clear_rows(&self) {
        self.store.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

impl Drop for EtwSession {
    fn drop(&mut self) {
        // Stopping the session unblocks ProcessTrace; joining afterwards
        // guarantees no callback runs once `store` starts dropping.
        // Handle-based stop first, then by name: a session must never
        // outlive its owner (the kernel keeps stopped-less sessions alive).
        if stop_by_handle(self.handle, &mut self.props) != 0 {
            unsafe {
                ControlTraceW(
                    CONTROLTRACE_HANDLE::default(),
                    self.name.as_ptr(),
                    props_ptr(&mut self.props),
                    EVENT_TRACE_CONTROL_STOP,
                );
            }
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Stop a session by handle; returns the raw Win32 code.
fn stop_by_handle(handle: CONTROLTRACE_HANDLE, props: &mut [u8]) -> u32 {
    unsafe {
        ControlTraceW(
            handle,
            std::ptr::null(),
            props.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES,
            EVENT_TRACE_CONTROL_STOP,
        )
    }
}

/// `ProcessTrace` callback: decode connection events into the shared store.
unsafe extern "system" fn on_event(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    let record = &*record;
    let id = record.EventHeader.EventDescriptor.Id;
    if id != EVENT_TCPV4_CONNECT && id != EVENT_TCPV4_ACCEPT {
        return;
    }
    let len = record.UserDataLength as usize;
    if len == 0 || record.UserData.is_null() {
        return;
    }
    let payload = std::slice::from_raw_parts(record.UserData.cast::<u8>(), len);
    let Some(conn) = decode_connection_payload(payload) else {
        return;
    };
    let store = record.UserContext.cast::<Mutex<RowStore>>();
    if store.is_null() {
        return;
    }
    (*store)
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push(conn, Instant::now());
}

/// Build the `EVENT_TRACE_PROPERTIES` buffer: the struct followed by the
/// null-terminated session name at `LoggerNameOffset`.
fn properties_buffer(name_utf16: &[u16]) -> Vec<u8> {
    let name_offset = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
    let mut buf = vec![0u8; name_offset + name_utf16.len() * 2];
    let props = unsafe { &mut *(buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES) };
    props.Wnode.BufferSize = buf.len() as u32;
    props.Wnode.ClientContext = 1; // QPC timestamps (what ProcessTrace expects)
    props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props.BufferSize = 64; // KB per in-memory buffer
                           // Real-time guidance: ~2 buffers per CPU, bounded either way.
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get() as u32)
        .unwrap_or(4);
    props.MinimumBuffers = cpus.saturating_mul(2).clamp(4, 64);
    props.MaximumBuffers = props.MinimumBuffers.saturating_mul(4).max(64);
    props.FlushTimer = 1; // deliver idle buffers within a second
    props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    props.LoggerNameOffset = name_offset as u32;
    unsafe {
        std::ptr::copy_nonoverlapping(
            name_utf16.as_ptr() as *const u8,
            buf.as_mut_ptr().add(name_offset),
            name_utf16.len() * 2,
        );
    }
    buf
}

fn props_ptr(props: &mut Vec<u8>) -> *mut EVENT_TRACE_PROPERTIES {
    props.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv4Addr, SocketAddrV4, TcpListener, TcpStream};
    use std::process;

    // ---------------------------------------------------------- decode

    /// Current manifest order (`TcpIp_TypeGroup2`, 44 bytes), values from
    /// a documented live-trace sample (detection.wiki event 15).
    fn modern_payload() -> Vec<u8> {
        let mut p = vec![0u8; 44];
        p[0..4].copy_from_slice(&4u32.to_le_bytes()); // PID
        p[4..8].copy_from_slice(&0u32.to_le_bytes()); // size (connect)
        p[8..12].copy_from_slice(&[10, 2, 10, 11]); // daddr 10.2.10.11
        p[12..16].copy_from_slice(&[10, 2, 10, 21]); // saddr 10.2.10.21
        p[16..18].copy_from_slice(&51_201u16.to_be_bytes()); // dport
        p[18..20].copy_from_slice(&5_985u16.to_be_bytes()); // sport
        p
    }

    #[test]
    fn decode_modern_payload_reads_network_order_endpoints() {
        let row = decode_connection_payload(&modern_payload()).expect("decodes");
        assert_eq!(row.pid, 4);
        // `local` is the PID's own socket (saddr:sport), `remote` the peer.
        assert_eq!(
            row.local,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 2, 10, 21), 5_985))
        );
        assert_eq!(
            row.remote,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(10, 2, 10, 11), 51_201))
        );
    }

    #[test]
    fn decode_legacy_v0_payload_swaps_the_field_order() {
        // MOF `TcpIp_V0_TypeGroup1`: daddr, saddr, dport, sport, size, PID.
        let mut p = vec![0u8; 20];
        p[0..4].copy_from_slice(&[192, 168, 1, 5]);
        p[4..8].copy_from_slice(&[192, 168, 1, 9]);
        p[8..10].copy_from_slice(&443u16.to_be_bytes());
        p[10..12].copy_from_slice(&50_000u16.to_be_bytes());
        p[12..16].copy_from_slice(&99u32.to_le_bytes()); // size
        p[16..20].copy_from_slice(&7u32.to_le_bytes()); // PID
        let row = decode_connection_payload(&p).expect("decodes");
        assert_eq!(row.pid, 7);
        assert_eq!(
            row.local,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 9), 50_000))
        );
        assert_eq!(
            row.remote,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 5), 443))
        );
    }

    #[test]
    fn decode_rejects_truncated_and_unattributable_payloads() {
        // Too short for either layout.
        assert!(decode_connection_payload(&[0u8; 19]).is_none());
        // PID 0 is never attribution (§5.4 item 5).
        let mut pid0 = modern_payload();
        pid0[0..4].copy_from_slice(&0u32.to_le_bytes());
        assert!(decode_connection_payload(&pid0).is_none());
        // A zero port means the layout did not match: reject, don't guess.
        let mut port0 = modern_payload();
        port0[18..20].copy_from_slice(&0u16.to_be_bytes());
        assert!(decode_connection_payload(&port0).is_none());
        // Garbage of a valid length still validates before producing a row.
        let mut legacy = vec![0u8; 20];
        legacy[0..4].copy_from_slice(&[1, 2, 3, 4]);
        legacy[4..8].copy_from_slice(&[5, 6, 7, 8]);
        assert!(decode_connection_payload(&legacy).is_none());
    }

    // ------------------------------------------------------- RowStore

    fn addr(port: u16) -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), port)
    }

    #[test]
    fn row_store_prefers_the_client_orientation_then_the_flipped_row() {
        let (client, server) = (addr(50_000), addr(443));
        let mut store = RowStore::new();
        let now = Instant::now();
        // Listener-side row seen first: the flipped rule must not win
        // over the client-oriented row that arrives afterwards.
        store.push(TcpConnection::new(server, client, 99), now);
        store.push(TcpConnection::new(client, server, 7), now);
        assert_eq!(store.find(client, server, now), Some(7));

        // Only the flipped row left: it still attributes honestly.
        let mut flipped = RowStore::new();
        flipped.push(TcpConnection::new(server, client, 99), now);
        assert_eq!(flipped.find(client, server, now), Some(99));

        // PID 0 rows never match.
        let mut zero = RowStore::new();
        zero.push(TcpConnection::new(client, server, 0), now);
        assert_eq!(zero.find(client, server, now), None);
    }

    #[test]
    fn row_store_expires_rows_and_is_bounded() {
        let (client, server) = (addr(50_000), addr(443));
        let mut store = RowStore::new();
        let now = Instant::now();
        store.push(TcpConnection::new(client, server, 7), now);
        assert_eq!(store.find(client, server, now + ETW_ROW_TTL), Some(7));
        assert_eq!(
            store.find(client, server, now + ETW_ROW_TTL + Duration::from_secs(1)),
            None,
            "rows outlive neither the TTL nor the flow they describe"
        );

        // Capacity: the oldest row goes first, the store never grows past
        // the cap (connection storms stay bounded).
        let mut store = RowStore::new();
        for port in 0..(ETW_ROW_MAX as u16 + 10) {
            store.push(
                TcpConnection::new(addr(1_000 + port), addr(80), port as u32 + 1),
                now,
            );
        }
        assert_eq!(store.len(), ETW_ROW_MAX);
        assert_eq!(
            store.find(addr(1_000), addr(80), now),
            None,
            "oldest evicted"
        );
        assert!(
            store
                .find(addr(1_000 + ETW_ROW_MAX as u16 + 9), addr(80), now)
                .is_some(),
            "newest kept"
        );

        // An exact repeat of the newest row refreshes instead of growing.
        let mut store = RowStore::new();
        let conn = TcpConnection::new(client, server, 7);
        store.push(conn.clone(), now);
        store.push(conn, now);
        assert_eq!(store.len(), 1);
        store.clear();
        assert_eq!(store.len(), 0);
    }

    // --------------------------------------------- real ETW session

    /// End-to-end: a session started here must observe a real loopback
    /// connect and name this process as its owner.
    ///
    /// Non-elevated hosts refuse to start a kernel-provider session; that
    /// is an environment gap, so the test skips loudly instead of failing
    /// (same pattern as the WinDivert layout test).
    #[test]
    fn etw_session_observes_real_loopback_connections() {
        let session = match EtwSession::start() {
            Ok(session) => session,
            Err(err) => {
                eprintln!(
                    "SKIPPED: ETW Kernel-Network session unavailable ({err}); needs an elevated host"
                );
                return;
            }
        };

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        listener.set_nonblocking(true).expect("nonblocking");
        let server = match listener.local_addr().expect("addr") {
            std::net::SocketAddr::V4(v4) => v4,
            std::net::SocketAddr::V6(_) => unreachable!("bound to v4"),
        };
        let client = TcpStream::connect(server).expect("connect");
        let local = match client.local_addr().expect("client addr") {
            std::net::SocketAddr::V4(v4) => v4,
            std::net::SocketAddr::V6(_) => unreachable!("connected to v4"),
        };

        let until = Instant::now() + Duration::from_secs(5);
        let mut attributed = None;
        while Instant::now() < until {
            if let Some(pid) = session.find(local, server) {
                attributed = Some(pid);
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let pid =
            attributed.unwrap_or_else(|| panic!("no ETW row for a loopback connect within 5s"));
        assert_eq!(pid, process::id(), "the initiator's own PID");
        assert!(session.row_count() >= 1, "the row is retained for matching");

        drop(client);
        drop(listener);
        // Dropping the session stops the trace and joins the consumer.
        drop(session);
    }

    /// Cross-process orientation: the spawned client's connect event (12,
    /// client-oriented row) must outrank this process's accept row (15) —
    /// otherwise an outbound flow would be attributed to the local
    /// listener instead of the initiator. Skips loudly without rights or
    /// without `curl`, like the accuracy harness in `resolver`.
    #[test]
    fn etw_names_the_initiating_process_not_the_local_listener() {
        let session = match EtwSession::start() {
            Ok(session) => session,
            Err(err) => {
                eprintln!(
                    "SKIPPED: ETW Kernel-Network session unavailable ({err}); needs an elevated host"
                );
                return;
            }
        };
        const X64_CURL: &str = r"C:\Windows\System32\curl.exe";
        if !std::path::Path::new(X64_CURL).exists() {
            eprintln!("skipping: {X64_CURL} missing on this host");
            return;
        }
        // Warm Defender's first-run scan: a fresh CI image can spend
        // longer than the accept window scanning a newly spawned binary.
        let _ = std::process::Command::new(X64_CURL)
            .arg("--version")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status();

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        listener.set_nonblocking(true).expect("nonblocking");
        let server = match listener.local_addr().expect("addr") {
            std::net::SocketAddr::V4(v4) => v4,
            std::net::SocketAddr::V6(_) => unreachable!("bound to v4"),
        };
        let url = format!("http://{server}/etw-orient");
        let mut child = std::process::Command::new(X64_CURL)
            .args(["--noproxy", "*", "--max-time", "30", "--silent", &url])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn curl");
        let truth = child.id();

        // Accept and hold the connection (the client waits for a reply),
        // which yields the client's endpoint. The window tolerates a cold
        // process launch on a loaded runner.
        let deadline = Instant::now() + Duration::from_secs(30);
        let mut peer: Option<SocketAddrV4> = None;
        let mut held: Option<TcpStream> = None;
        while peer.is_none() && Instant::now() < deadline {
            match listener.accept() {
                Ok((sock, addr)) => {
                    if held.is_none() {
                        held = Some(sock);
                    }
                    if let std::net::SocketAddr::V4(v4) = addr {
                        peer = Some(v4);
                    }
                }
                Err(_) => std::thread::sleep(Duration::from_millis(25)),
            }
        }
        let peer = peer.expect("curl connection accepted within 10s");

        let until = Instant::now() + Duration::from_secs(10);
        let mut attributed = None;
        while Instant::now() < until {
            if let Some(pid) = session.find(peer, server) {
                attributed = Some(pid);
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let pid =
            attributed.unwrap_or_else(|| panic!("no ETW row for the curl connect within 10s"));
        assert_eq!(
            pid, truth,
            "the initiating client's PID must win over the local listener's \
             (event 12 present and stored client-oriented)"
        );

        let _ = child.kill();
        let _ = child.wait();
        drop(held);
        drop(session);
    }
}
