//! Owner-PID TCP table: OS query plus the pure matching logic.

use std::net::{Ipv4Addr, SocketAddrV4};

use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, MIB_TCPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL,
};
use windows_sys::Win32::Networking::WinSock::AF_INET;

/// One row of the owner-PID TCP table, endpoints in host byte order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpConnection {
    pub local: SocketAddrV4,
    pub remote: SocketAddrV4,
    pub pid: u32,
}

impl TcpConnection {
    pub fn new(local: SocketAddrV4, remote: SocketAddrV4, pid: u32) -> Self {
        Self { local, remote, pid }
    }
}

/// Windows stores the port in network byte order inside the low half of a
/// little-endian DWORD; byte-swapping the low16 recovers the host value
/// (port80: DWORD `0x5000` -> `0x0050`).
fn port_from_dword(dw: u32) -> u16 {
    u16::from_be(dw as u16)
}

/// `dwLocalAddr` holds the four address bytes already in network order;
/// `to_be` reinterprets them so `Ipv4Addr::from` reconstructs the address
/// (127.0.0.1: DWORD `0x0100007F` -> `0x7F000001`).
///
/// `pub(crate)` because the ALE flow tier converts WFP's `UINT32`
/// addresses with the exact same rule (one definition for both sources).
pub(crate) fn addr_from_dword(dw: u32) -> Ipv4Addr {
    Ipv4Addr::from(dw.to_be())
}

/// Query the full owner-PID TCP table (`TCP_TABLE_OWNER_PID_ALL`).
///
/// Returns `Ok(rows)` on success; `Err` carries the raw `GetExtendedTcpTable`
/// error code. `ERROR_NO_DATA`/empty tables are an empty `Ok`.
pub fn query_owner_pid_table() -> Result<Vec<TcpConnection>, u32> {
    const ERROR_NO_DATA: u32 = 232;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

    let mut size: u32 = 0;
    // First call only measures the buffer.
    let rc = unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if rc != ERROR_INSUFFICIENT_BUFFER && rc != ERROR_NO_DATA && rc != 0 {
        return Err(rc);
    }
    if size == 0 {
        return Ok(Vec::new());
    }

    let mut buf = vec![0u8; size as usize];
    let rc = unsafe {
        GetExtendedTcpTable(
            buf.as_mut_ptr() as *mut _,
            &mut size,
            0,
            AF_INET as u32,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if rc != 0 {
        return Err(rc);
    }
    buf.truncate(size as usize);
    Ok(parse_owner_pid_table(&buf))
}

/// Interpret a raw `MIB_TCPTABLE_OWNER_PID` buffer as rows.
///
/// Layout: `DWORD dwNumEntries` followed by `dwNumEntries` C structs.
/// Split out from [`query_owner_pid_table`] so the decoding (including the
/// byte-order conversions) is unit-testable without the OS.
pub fn parse_owner_pid_table(buf: &[u8]) -> Vec<TcpConnection> {
    if buf.len() < 4 {
        return Vec::new();
    }
    let count = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_size = std::mem::size_of::<MIB_TCPROW_OWNER_PID>();
    let mut rows = Vec::with_capacity(count);
    for i in 0..count {
        let start = 4 + i * row_size;
        let end = start + row_size;
        if end > buf.len() {
            break;
        }
        let mut raw = [0u8; std::mem::size_of::<MIB_TCPROW_OWNER_PID>()];
        raw.copy_from_slice(&buf[start..end]);
        let row: MIB_TCPROW_OWNER_PID =
            unsafe { std::ptr::read_unaligned(raw.as_ptr() as *const _) };
        rows.push(TcpConnection {
            local: SocketAddrV4::new(
                addr_from_dword(row.dwLocalAddr),
                port_from_dword(row.dwLocalPort),
            ),
            remote: SocketAddrV4::new(
                addr_from_dword(row.dwRemoteAddr),
                port_from_dword(row.dwRemotePort),
            ),
            pid: row.dwOwningPid,
        });
    }
    rows
}

/// Strict client-side match: only the row whose *local* end is the flow's
/// client counts (no flipped fallback). Used by the local proxy capture,
/// where the flipped row is the proxy's own accepted socket.
pub fn find_pid_exact<T: std::borrow::Borrow<TcpConnection>>(
    rows: &[T],
    client: SocketAddrV4,
    server: SocketAddrV4,
) -> Option<u32> {
    rows.iter()
        .map(std::borrow::Borrow::borrow)
        .find(|r| r.local == client && r.remote == server)
        .map(|r| r.pid)
        .filter(|&pid| pid != 0)
}

/// Client-side match keyed only by the proxy's listening port. The accepted
/// socket's peer address is exact, but the proxy's own bound address may be
/// a wildcard (`0.0.0.0` / `::`) or a loopback alias, so comparing the
/// remote IP would miss legitimate rows.
pub fn find_pid_exact_port<T: std::borrow::Borrow<TcpConnection>>(
    rows: &[T],
    client: SocketAddrV4,
    server_port: u16,
) -> Option<u32> {
    rows.iter()
        .map(std::borrow::Borrow::borrow)
        .find(|r| r.local == client && r.remote.port() == server_port)
        .map(|r| r.pid)
        .filter(|&pid| pid != 0)
}

/// Match by the client's local endpoint only, ignoring the remote end.
/// Transparent WinDivert redirects rewrite packets after the client's TCP
/// stack created the socket, so its owner-table row still points at the
/// original server (`remote = server:443`) while the MITM sees the client
/// peer address. Only the client's own row has `local == client`.
pub fn find_pid_by_local<T: std::borrow::Borrow<TcpConnection>>(
    rows: &[T],
    client: SocketAddrV4,
) -> Option<u32> {
    rows.iter()
        .map(std::borrow::Borrow::borrow)
        .find(|r| r.local == client)
        .map(|r| r.pid)
        .filter(|&pid| pid != 0)
}

/// Match a flow's client-oriented endpoints against table rows.
///
/// The row whose *local* end is the flow's client wins (that row belongs to
/// the client process); only when it is missing (e.g. the peer side is what
/// the OS reports) does the flipped row count. PID0 rows never match.
///
/// Generic over anything borrowing a [`TcpConnection`] so the ALE
/// flow-context tier (rows carry a TTL beside the connection) reuses this
/// exact rule instead of a second copy of it.
pub fn find_pid<T: std::borrow::Borrow<TcpConnection>>(
    rows: &[T],
    client: SocketAddrV4,
    server: SocketAddrV4,
) -> Option<u32> {
    rows.iter()
        .map(std::borrow::Borrow::borrow)
        .find(|r| r.local == client && r.remote == server)
        .or_else(|| {
            rows.iter()
                .map(std::borrow::Borrow::borrow)
                .find(|r| r.local == server && r.remote == client)
        })
        .map(|r| r.pid)
        .filter(|&pid| pid != 0)
}
