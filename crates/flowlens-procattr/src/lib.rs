//! Process attribution for captured flows (M3, `DEVELOPMENT_PLAN.md` §5.4).
//!
//! Two sources, one rule (plan §5.4):
//!
//! 1. **ETW `Microsoft-Windows-Kernel-Network` (primary)** — connection
//!    events (12 `Connect` / 15 `Accept`) carry the owning PID beside the
//!    socket's own endpoints (payload layout and session handling in the
//!    `etw` module). Started per resolver when [`ResolverConfig::etw`] is
//!    set; a host that refuses the session (no admin rights) falls back
//!    and says so once on stderr.
//! 2. **Owner-PID TCP table (fallback)** — every flow's client endpoint is
//!    matched against `GetExtendedTcpTable` rows, re-polled at most every
//!    [`DEFAULT_TABLE_POLL`] (250ms), with process details cached for
//!    [`DEFAULT_PROCESS_TTL`] (2s) and re-validated against the process
//!    creation FILETIME on every hit, so a recycled PID never serves
//!    another process's name (PID-reuse protection, §5.4 item 3).
//!
//! Attribution failures are honest: no row means [`Option::None`], never a
//! fabricated PID 0 (§5.4 item 5).
//!
//! Non-Windows builds get [`resolver_nonwindows`]: the same API backed by
//! seeded rows plus a portable process-detail query (Linux `/proc`, macOS
//! `current_exe` for self), with ETW and the owner-PID table unavailable.

#[cfg(windows)]
mod etw;
#[cfg(windows)]
mod resolver;
#[cfg(not(windows))]
mod resolver_nonwindows;
mod table;

#[cfg(windows)]
pub use etw::{
    decode_connection_payload, EtwSession, RowStore, StartError, ETW_ROW_MAX, ETW_ROW_TTL,
    EVENT_TCPV4_ACCEPT, EVENT_TCPV4_CONNECT,
};
#[cfg(windows)]
pub use resolver::{ProcResolver, ResolverConfig, DEFAULT_PROCESS_TTL, DEFAULT_TABLE_POLL};
#[cfg(not(windows))]
pub use resolver_nonwindows::{
    ProcResolver, ResolverConfig, DEFAULT_PROCESS_TTL, DEFAULT_TABLE_POLL,
};
#[cfg(windows)]
pub use table::{
    parse_owner_pid_table, parse_owner_pid6_table, parse_owner_udp6_pid_table,
    parse_owner_udp_pid_table, query_owner_pid_table, query_owner_pid6_table,
    query_owner_udp6_pid_table, query_owner_udp_pid_table,
};
pub use table::{find_pid, find_udp_pid_by_local, TcpConnection, UdpConnection};

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(windows)]
    use flowlens_types::events::MatchQuality;
    use std::net::{Ipv4Addr, SocketAddrV4};
    #[cfg(windows)]
    use std::net::{SocketAddr, TcpListener, TcpStream};
    #[cfg(windows)]
    use std::process;
    #[cfg(windows)]
    use std::time::Duration;

    /// A live loopback connection (kept open by the returned sockets) plus
    /// its client/server endpoints in client orientation.
    #[cfg(windows)]
    fn loopback_pair() -> (SocketAddrV4, SocketAddrV4, TcpListener, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let server = match listener.local_addr().expect("listener addr") {
            SocketAddr::V4(v4) => v4,
            SocketAddr::V6(_) => unreachable!("bound to v4"),
        };
        let client = TcpStream::connect(server).expect("connect");
        let local = match client.local_addr().expect("client addr") {
            SocketAddr::V4(v4) => v4,
            SocketAddr::V6(_) => unreachable!("connected to v4"),
        };
        (local, server, listener, client)
    }

    #[test]
    fn find_pid_prefers_the_client_orientation() {
        let client = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 50_000);
        let server = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 443);
        let rows = vec![
            // Server side of the same machine: must NOT win.
            TcpConnection::new(server, client, 11),
            TcpConnection::new(client, server, 42),
        ];
        assert_eq!(find_pid(&rows, client, server), Some(42));
    }

    #[test]
    fn find_pid_falls_back_to_the_flipped_row_and_requires_both_ends() {
        let a = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 1111);
        let b = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 2), 80);
        let rows = vec![TcpConnection::new(b, a, 7)];
        assert_eq!(find_pid(&rows, a, b), Some(7));

        let c = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 3), 9999);
        assert_eq!(find_pid(&rows, a, c), None);
        // A listener row (no remote peer) never matches a connected flow.
        let listener = vec![TcpConnection::new(
            a,
            SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0),
            9,
        )];
        assert_eq!(find_pid(&listener, a, b), None);
    }

    #[test]
    #[cfg(windows)]
    fn real_loopback_flow_resolves_to_this_process() {
        let (client, server, _listener, _socket) = loopback_pair();
        let mut resolver = ProcResolver::with_config(ResolverConfig {
            table_poll: Duration::ZERO,
            process_ttl: Duration::from_secs(60),
            ..ResolverConfig::default()
        });

        let info = resolver
            .resolve(client, server)
            .expect("loopback connection must be attributable");
        assert_eq!(info.pid, process::id(), "same process owns both ends");
        assert!(!info.name.is_empty(), "process name is queried");
        let exe = info.exe_path.as_deref().expect("image path queried");
        assert!(exe.to_ascii_lowercase().ends_with(".exe"), "exe: {exe}");
        assert_eq!(info.match_quality, MatchQuality::Exact);

        // Second hit is served from the cache (still re-validated).
        let again = resolver.resolve(client, server).expect("cached hit");
        assert_eq!(again.pid, info.pid);
        assert_eq!(again.match_quality, MatchQuality::Cached);
        assert_eq!(again.name, info.name);
    }

    #[test]
    fn resolver_returns_none_for_unknown_flows_and_pid_zero() {
        let mut resolver = ProcResolver::new();
        let a = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 1234);
        let b = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 2), 80);
        assert!(resolver.resolve(a, b).is_none());

        // PID0 rows are never reported as attribution.
        let rows = vec![TcpConnection::new(a, b, 0)];
        assert_eq!(find_pid(&rows, a, b), None);
    }

    #[test]
    #[cfg(windows)]
    fn table_poll_is_rate_limited() {
        let mut resolver = ProcResolver::with_config(ResolverConfig {
            table_poll: Duration::from_secs(3600),
            process_ttl: Duration::from_secs(60),
            ..ResolverConfig::default()
        });
        // The first resolve pulls the table; the second is served from the
        // cached rows within the poll window and must behave identically.
        let (client, server, _listener, _socket) = loopback_pair();
        let first = resolver.resolve(client, server);
        let second = resolver.resolve(client, server);
        assert_eq!(first.is_some(), second.is_some());
        assert!(first.is_some());
    }
}
