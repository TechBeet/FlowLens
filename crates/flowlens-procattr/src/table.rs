//! Owner-PID TCP table: OS query plus the pure matching logic.

use std::net::SocketAddr;

// The OS-table query and the Windows MIB layout decoding are Windows-only;
// the matching logic below is pure and stays cross-platform.
#[cfg(windows)]
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
#[cfg(windows)]
use windows_sys::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
    MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
#[cfg(windows)]
use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

/// One row of the owner-PID TCP table (either address family), endpoints
/// in host byte order. V6 rows carry `scope_id`/`flowinfo` zeroed: both
/// sides of a match compare IP+port only, and a link-local peer's scope
/// index is not shared by the other endpoint's row anyway.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpConnection {
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub pid: u32,
}

impl TcpConnection {
    /// Generic over `Into<SocketAddr>` so the many IPv4 call sites keep
    /// passing `SocketAddrV4` unchanged while V6 rows construct directly.
    pub fn new<L: Into<SocketAddr>, R: Into<SocketAddr>>(local: L, remote: R, pid: u32) -> Self {
        Self {
            local: local.into(),
            remote: remote.into(),
            pid,
        }
    }
}

/// One row of the owner-PID UDP table (either address family): UDP sockets
/// have no remote endpoint, so only the bound local endpoint and PID exist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UdpConnection {
    pub local: SocketAddr,
    pub pid: u32,
}

impl UdpConnection {
    pub fn new<L: Into<SocketAddr>>(local: L, pid: u32) -> Self {
        Self {
            local: local.into(),
            pid,
        }
    }
}

/// Find the owning PID of the UDP socket bound to `client`'s local endpoint.
/// Exact `(ip, port)` match wins; a wildcard binding (`0.0.0.0:port` /
/// `[::]:port`) of the same address family and port is the fallback (UDP
/// sockets bound without a concrete local address). PID0 rows never match.
pub fn find_udp_pid_by_local<T: std::borrow::Borrow<UdpConnection>>(
    rows: &[T],
    client: SocketAddr,
) -> Option<u32> {
    let client = flowlens_types::normalize_client_addr(client);
    let exact = rows
        .iter()
        .map(std::borrow::Borrow::borrow)
        .find(|r| flowlens_types::normalize_client_addr(r.local) == client);
    let hit = exact.or_else(|| {
        rows.iter().map(std::borrow::Borrow::borrow).find(|r| {
            let local = flowlens_types::normalize_client_addr(r.local);
            local.port() == client.port()
                && local.ip().is_unspecified()
                && local.is_ipv4() == client.is_ipv4()
        })
    });
    hit.map(|r| r.pid).filter(|&pid| pid != 0)
}

/// Windows stores the port in network byte order inside the low half of a
/// little-endian DWORD; byte-swapping the low16 recovers the host value
/// (port80: DWORD `0x5000` -> `0x0050`).
#[cfg(windows)]
fn port_from_dword(dw: u32) -> u16 {
    u16::from_be(dw as u16)
}

/// `dwLocalAddr` holds the four address bytes already in network order;
/// `to_be` reinterprets them so `Ipv4Addr::from` reconstructs the address
/// (127.0.0.1: DWORD `0x0100007F` -> `0x7F000001`).
///
/// `pub(crate)` because the ALE flow tier converts WFP's `UINT32`
/// addresses with the exact same rule (one definition for both sources).
#[cfg(windows)]
pub(crate) fn addr_from_dword(dw: u32) -> Ipv4Addr {
    Ipv4Addr::from(dw.to_be())
}

/// Query one family of the owner-PID TCP table (`TCP_TABLE_OWNER_PID_ALL`).
///
/// Returns `Ok(rows)` on success; `Err` carries the raw `GetExtendedTcpTable`
/// error code. `ERROR_NO_DATA`/empty tables are an empty `Ok`.
#[cfg(windows)]
fn query_owner_table(
    family: u32,
    parse: fn(&[u8]) -> Vec<TcpConnection>,
) -> Result<Vec<TcpConnection>, u32> {
    const ERROR_NO_DATA: u32 = 232;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

    let mut size: u32 = 0;
    // First call only measures the buffer.
    let rc = unsafe {
        GetExtendedTcpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            family,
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
            family,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        )
    };
    if rc != 0 {
        return Err(rc);
    }
    buf.truncate(size as usize);
    Ok(parse(&buf))
}

/// IPv4 slice of the owner-PID table — see [`query_owner_table`].
#[cfg(windows)]
pub fn query_owner_pid_table() -> Result<Vec<TcpConnection>, u32> {
    query_owner_table(AF_INET as u32, parse_owner_pid_table)
}

/// IPv6 slice of the owner-PID table. The transparent MITM listener is
/// dual-stack, so V6 clients need their own family query; when this fails
/// V6 rows stay unattributed exactly as before (V4 rows are unaffected).
#[cfg(windows)]
pub fn query_owner_pid6_table() -> Result<Vec<TcpConnection>, u32> {
    query_owner_table(AF_INET6 as u32, parse_owner_pid6_table)
}

/// Interpret a raw `MIB_TCPTABLE_OWNER_PID` buffer as rows.
///
/// Layout: `DWORD dwNumEntries` followed by `dwNumEntries` C structs.
/// Split out from [`query_owner_pid_table`] so the decoding (including the
/// byte-order conversions) is unit-testable without the OS.
#[cfg(windows)]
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
            )
            .into(),
            remote: SocketAddrV4::new(
                addr_from_dword(row.dwRemoteAddr),
                port_from_dword(row.dwRemotePort),
            )
            .into(),
            pid: row.dwOwningPid,
        });
    }
    rows
}

/// Interpret a raw `MIB_TCP6TABLE_OWNER_PID` buffer as rows. Same shape as
/// [`parse_owner_pid_table`] over the V6 row layout (16-byte addresses +
/// scope ids); the scope ids are dropped so matching compares IP+port only.
#[cfg(windows)]
pub fn parse_owner_pid6_table(buf: &[u8]) -> Vec<TcpConnection> {
    if buf.len() < 4 {
        return Vec::new();
    }
    let count = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_size = std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>();
    let mut rows = Vec::with_capacity(count);
    for i in 0..count {
        let start = 4 + i * row_size;
        let end = start + row_size;
        if end > buf.len() {
            break;
        }
        let mut raw = [0u8; std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>()];
        raw.copy_from_slice(&buf[start..end]);
        let row: MIB_TCP6ROW_OWNER_PID =
            unsafe { std::ptr::read_unaligned(raw.as_ptr() as *const _) };
        rows.push(TcpConnection::new(
            SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(row.ucLocalAddr),
                port_from_dword(row.dwLocalPort),
                0,
                0,
            )),
            SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::from(row.ucRemoteAddr),
                port_from_dword(row.dwRemotePort),
                0,
                0,
            )),
            row.dwOwningPid,
        ));
    }
    rows
}

/// Query one family of the owner-PID UDP table (`UDP_TABLE_OWNER_PID`).
/// Mirror of [`query_owner_table`] for datagram sockets; `ERROR_NO_DATA` and
/// empty tables yield an empty `Ok`.
#[cfg(windows)]
fn query_udp_owner_table(
    family: u32,
    parse: fn(&[u8]) -> Vec<UdpConnection>,
) -> Result<Vec<UdpConnection>, u32> {
    const ERROR_NO_DATA: u32 = 232;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;

    let mut size: u32 = 0;
    let rc = unsafe {
        GetExtendedUdpTable(
            std::ptr::null_mut(),
            &mut size,
            0,
            family,
            UDP_TABLE_OWNER_PID,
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
        GetExtendedUdpTable(
            buf.as_mut_ptr() as *mut _,
            &mut size,
            0,
            family,
            UDP_TABLE_OWNER_PID,
            0,
        )
    };
    if rc != 0 {
        return Err(rc);
    }
    buf.truncate(size as usize);
    Ok(parse(&buf))
}

/// IPv4 slice of the owner-PID UDP table — see [`query_udp_owner_table`].
#[cfg(windows)]
pub fn query_owner_udp_pid_table() -> Result<Vec<UdpConnection>, u32> {
    query_udp_owner_table(AF_INET as u32, parse_owner_udp_pid_table)
}

/// IPv6 slice of the owner-PID UDP table.
#[cfg(windows)]
pub fn query_owner_udp6_pid_table() -> Result<Vec<UdpConnection>, u32> {
    query_udp_owner_table(AF_INET6 as u32, parse_owner_udp6_pid_table)
}

/// Interpret a raw `MIB_UDPTABLE_OWNER_PID` buffer as rows (layout:
/// `DWORD dwNumEntries` followed by `MIB_UDPROW_OWNER_PID` structs).
#[cfg(windows)]
pub fn parse_owner_udp_pid_table(buf: &[u8]) -> Vec<UdpConnection> {
    if buf.len() < 4 {
        return Vec::new();
    }
    let count = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_size = std::mem::size_of::<MIB_UDPROW_OWNER_PID>();
    let mut rows = Vec::with_capacity(count);
    for i in 0..count {
        let start = 4 + i * row_size;
        let end = start + row_size;
        if end > buf.len() {
            break;
        }
        let mut raw = [0u8; std::mem::size_of::<MIB_UDPROW_OWNER_PID>()];
        raw.copy_from_slice(&buf[start..end]);
        let row: MIB_UDPROW_OWNER_PID =
            unsafe { std::ptr::read_unaligned(raw.as_ptr() as *const _) };
        rows.push(UdpConnection {
            local: SocketAddrV4::new(
                addr_from_dword(row.dwLocalAddr),
                port_from_dword(row.dwLocalPort),
            )
            .into(),
            pid: row.dwOwningPid,
        });
    }
    rows
}

/// Interpret a raw `MIB_UDP6TABLE_OWNER_PID` buffer as rows; the local scope
/// id is dropped so matching compares normalized IP + port only.
#[cfg(windows)]
pub fn parse_owner_udp6_pid_table(buf: &[u8]) -> Vec<UdpConnection> {
    if buf.len() < 4 {
        return Vec::new();
    }
    let count = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]) as usize;
    let row_size = std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>();
    let mut rows = Vec::with_capacity(count);
    for i in 0..count {
        let start = 4 + i * row_size;
        let end = start + row_size;
        if end > buf.len() {
            break;
        }
        let mut raw = [0u8; std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>()];
        raw.copy_from_slice(&buf[start..end]);
        let row: MIB_UDP6ROW_OWNER_PID =
            unsafe { std::ptr::read_unaligned(raw.as_ptr() as *const _) };
        rows.push(UdpConnection::new(
            SocketAddrV6::new(
                Ipv6Addr::from(row.ucLocalAddr),
                port_from_dword(row.dwLocalPort),
                0,
                0,
            ),
            row.dwOwningPid,
        ));
    }
    rows
}

/// Strict client-side match: only the row whose *local* end is the flow's
/// client counts (no flipped fallback). Used by the local proxy capture,
/// where the flipped row is the proxy's own accepted socket.
pub fn find_pid_exact<T: std::borrow::Borrow<TcpConnection>>(
    rows: &[T],
    client: SocketAddr,
    server: SocketAddr,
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
    client: SocketAddr,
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
    client: SocketAddr,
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
pub fn find_pid<T: std::borrow::Borrow<TcpConnection>, C: Into<SocketAddr>, S: Into<SocketAddr>>(
    rows: &[T],
    client: C,
    server: S,
) -> Option<u32> {
    let client = client.into();
    let server = server.into();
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

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(windows))]
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
    #[cfg(windows)]
    use std::net::IpAddr;

    #[test]
    #[cfg(windows)]
    fn parse_owner_pid6_table_reads_rows_and_normalizes_endpoints() {
        // `DWORD dwNumEntries` followed by one MIB_TCP6ROW_OWNER_PID (56 B).
        let mut row = MIB_TCP6ROW_OWNER_PID {
            ucLocalAddr: [0u8; 16],
            dwLocalScopeId: 7,
            dwLocalPort: 0,
            ucRemoteAddr: [0u8; 16],
            dwRemoteScopeId: 3,
            dwRemotePort: 0,
            dwState: 2,
            dwOwningPid: 4242,
        };
        // Local `::ffff:192.0.2.10` port 51000, remote `2001:db8::1` port 443.
        row.ucLocalAddr[10..12].copy_from_slice(&[0xff, 0xff]);
        row.ucLocalAddr[12..].copy_from_slice(&[192, 0, 2, 10]);
        row.dwLocalPort = 51_000u16.to_be() as u32;
        row.ucRemoteAddr[..8].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0]);
        row.ucRemoteAddr[15] = 1;
        row.dwRemotePort = 443u16.to_be() as u32;

        let mut buf = 1u32.to_le_bytes().to_vec();
        let raw = unsafe {
            std::slice::from_raw_parts(
                &row as *const MIB_TCP6ROW_OWNER_PID as *const u8,
                std::mem::size_of::<MIB_TCP6ROW_OWNER_PID>(),
            )
        };
        buf.extend_from_slice(raw);

        let rows = parse_owner_pid6_table(&buf);
        assert_eq!(rows.len(), 1);
        // Scope ids are stripped: matching compares IP+port only.
        assert_eq!(
            rows[0].local,
            SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc000, 0x020a),
                51_000,
                0,
                0
            ))
        );
        assert_eq!(
            rows[0].remote,
            SocketAddr::V6(SocketAddrV6::new(
                Ipv6Addr::new(0x2001, 0x0db8, 0, 0, 0, 0, 0, 1),
                443,
                0,
                0
            ))
        );
        assert_eq!(rows[0].pid, 4242);
    }

    #[test]
    #[cfg(windows)]
    fn parse_owner_udp_tables_read_rows_and_find_by_local() {
        let mut row = MIB_UDPROW_OWNER_PID {
            dwLocalAddr: u32::from_be_bytes([127, 0, 0, 1]).swap_bytes(),
            dwLocalPort: 0,
            dwOwningPid: 4321,
        };
        row.dwLocalPort = 53_000u16.to_be() as u32;
        let mut buf = 1u32.to_le_bytes().to_vec();
        let raw = unsafe {
            std::slice::from_raw_parts(
                &row as *const MIB_UDPROW_OWNER_PID as *const u8,
                std::mem::size_of::<MIB_UDPROW_OWNER_PID>(),
            )
        };
        buf.extend_from_slice(raw);
        let rows = parse_owner_udp_pid_table(&buf);
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows[0].local,
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 53_000))
        );
        assert_eq!(rows[0].pid, 4321);
        assert_eq!(
            find_udp_pid_by_local(&rows, SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 53_000))),
            Some(4321)
        );
        assert_eq!(
            find_udp_pid_by_local(&rows, SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 53_001))),
            None
        );

        let mut row6 = MIB_UDP6ROW_OWNER_PID {
            ucLocalAddr: [0u8; 16],
            dwLocalScopeId: 3,
            dwLocalPort: 0,
            dwOwningPid: 8765,
        };
        row6.ucLocalAddr[..16].copy_from_slice(&Ipv6Addr::LOCALHOST.octets());
        row6.dwLocalPort = 53_001u16.to_be() as u32;
        let mut buf6 = 1u32.to_le_bytes().to_vec();
        let raw6 = unsafe {
            std::slice::from_raw_parts(
                &row6 as *const MIB_UDP6ROW_OWNER_PID as *const u8,
                std::mem::size_of::<MIB_UDP6ROW_OWNER_PID>(),
            )
        };
        buf6.extend_from_slice(raw6);
        let rows6 = parse_owner_udp6_pid_table(&buf6);
        assert_eq!(rows6.len(), 1);
        assert_eq!(rows6[0].pid, 8765);
        assert_eq!(rows6[0].local.ip(), IpAddr::V6(Ipv6Addr::LOCALHOST));
        assert_eq!(
            find_udp_pid_by_local(
                &rows6,
                SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 53_001, 0, 0))
            ),
            Some(8765)
        );
    }

    #[test]
    fn udp_wildcard_binding_matches_by_port_and_family() {
        let rows = vec![UdpConnection::new(
            SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 7897),
            99,
        )];
        let client = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7897));
        assert_eq!(find_udp_pid_by_local(&rows, client), Some(99));
        let other_port = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7898));
        assert_eq!(find_udp_pid_by_local(&rows, other_port), None);
        // Different address family must not match a V4 wildcard row.
        let v6 = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 7897, 0, 0));
        assert_eq!(find_udp_pid_by_local(&rows, v6), None);
        // PID0 rows never match.
        let pid0 = vec![UdpConnection::new(
            SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7897),
            0,
        )];
        assert_eq!(find_udp_pid_by_local(&pid0, client), None);
    }

    #[test]
    fn v4_rows_cross_match_only_their_own_family() {
        let rows = vec![TcpConnection::new(
            SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 51_000),
            SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 443),
            7,
        )];
        let client = SocketAddr::from(SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 51_000));
        // Same IP/port in V6 form must not match a V4 row (family differs).
        let v6_client = SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0xc000, 0x020a),
            51_000,
            0,
            0,
        ));
        assert_eq!(find_pid_by_local(&rows, client), Some(7));
        assert_eq!(find_pid_by_local(&rows, v6_client), None);
    }
}
