//! Non-Windows resolver: the same public API as the Windows
//! [`crate::resolver`] behind seeded rows plus a portable process-detail
//! query. ETW and the owner-PID TCP table have no portable equivalent, so
//! flow attribution here answers only from `seed_row` injections (tests,
//! backends that already know the PID from the kernel) — an honest `None`
//! otherwise (§5.4 item 5), never a fabricated PID.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use flowlens_types::events::{Arch, MatchQuality, ProcessInfo};

use crate::table::{
    find_pid, find_pid_by_local, find_pid_exact, find_pid_exact_port, find_udp_pid_by_local,
    TcpConnection, UdpConnection,
};

/// Kept for API parity with the Windows build (callers pass it through
/// [`ResolverConfig`]); there is no table to poll on this platform.
pub const DEFAULT_TABLE_POLL: Duration = Duration::from_millis(250);
/// Process-detail cache lifetime — same TTL semantics as the Windows build.
pub const DEFAULT_PROCESS_TTL: Duration = Duration::from_secs(2);

/// Tuning knobs; identical shape to the Windows `ResolverConfig` so shared
/// call sites compile unchanged. `etw` is accepted and reported `false`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolverConfig {
    pub table_poll: Duration,
    pub process_ttl: Duration,
    pub etw: bool,
}

impl Default for ResolverConfig {
    fn default() -> Self {
        Self {
            table_poll: DEFAULT_TABLE_POLL,
            process_ttl: DEFAULT_PROCESS_TTL,
            etw: false,
        }
    }
}

/// Cached process detail plus the instant it was fetched (TTL only — no
/// creation-time validation exists without a portable process handle).
#[derive(Debug, Clone)]
struct CachedProcess {
    info: ProcessInfo,
    fetched_at: Instant,
}

/// See the module docs; method-for-method parity with the Windows
/// resolver so cross-platform call sites share one type name.
#[derive(Debug)]
pub struct ProcResolver {
    config: ResolverConfig,
    rows: Vec<TcpConnection>,
    seeded: Vec<TcpConnection>,
    udp_seeded: Vec<UdpConnection>,
    processes: HashMap<u32, CachedProcess>,
}

impl Default for ProcResolver {
    fn default() -> Self {
        Self::with_config(ResolverConfig::default())
    }
}

impl ProcResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_config(config: ResolverConfig) -> Self {
        Self {
            config,
            rows: Vec::new(),
            seeded: Vec::new(),
            udp_seeded: Vec::new(),
            processes: HashMap::new(),
        }
    }

    /// Inject a row that answers attribution (tests; the only tier that
    /// exists on this platform).
    pub fn seed_row(&mut self, row: TcpConnection) {
        self.seeded.push(row);
    }

    /// Seed a UDP owner row (tests; no portable UDP owner table exists).
    pub fn seed_udp_row(&mut self, row: UdpConnection) {
        self.udp_seeded.push(row);
    }

    /// Attribute a flow (client-oriented endpoints) to its owning process
    /// from seeded rows; `None` when no row matches.
    pub fn resolve<C: Into<SocketAddr>, S: Into<SocketAddr>>(
        &mut self,
        client: C,
        server: S,
    ) -> Option<ProcessInfo> {
        let pid = find_pid(&self.seeded, client.into(), server.into())?;
        self.resolve_pid(pid)
    }

    /// Client-side-only match (no flipped fallback), same rule as the
    /// Windows `resolve_local`.
    pub fn resolve_local<C: Into<SocketAddr>, S: Into<SocketAddr>>(
        &mut self,
        client: C,
        server: S,
    ) -> Option<ProcessInfo> {
        let client = client.into();
        let server = server.into();
        let pid = find_pid_exact(&self.seeded, client, server)
            .or_else(|| find_pid_exact_port(&self.seeded, client, server.port()))
            .or_else(|| find_pid_by_local(&self.seeded, client))?;
        self.resolve_pid(pid)
    }

    /// UDP owner lookup parity with the Windows `resolve_local_udp`: only
    /// seeded rows can answer on this platform.
    pub fn resolve_local_udp(&mut self, client: SocketAddr) -> Option<ProcessInfo> {
        let pid = find_udp_pid_by_local(&self.udp_seeded, client)?;
        self.resolve_pid(pid)
    }

    /// Describe a process by PID (TTL-cached). Linux reads `/proc`; macOS
    /// can only describe the current process without extra crates, so any
    /// other PID is an honest `None`.
    pub fn resolve_pid(&mut self, pid: u32) -> Option<ProcessInfo> {
        if let Some(cached) = self.processes.get(&pid) {
            if cached.fetched_at.elapsed() <= self.config.process_ttl {
                let mut info = cached.info.clone();
                info.match_quality = MatchQuality::Cached;
                return Some(info);
            }
        }

        let info = fetch_process(pid)?;
        self.processes.insert(
            pid,
            CachedProcess {
                info: info.clone(),
                fetched_at: Instant::now(),
            },
        );
        if self.processes.len() > 512 {
            // Bounded even under pathological PID churn within one TTL.
            self.processes
                .retain(|_, c| c.fetched_at.elapsed() <= self.config.process_ttl);
        }
        Some(info)
    }

    /// Drop all cached state (capture restarts).
    pub fn clear(&mut self) {
        self.rows.clear();
        self.seeded.clear();
        self.udp_seeded.clear();
        self.processes.clear();
    }

    /// Rows currently held (test/metrics hook).
    pub fn cached_rows(&self) -> usize {
        self.rows.len()
    }

    /// No ETW on this platform.
    pub fn etw_enabled(&self) -> bool {
        false
    }

    /// No ETW on this platform.
    pub fn etw_rows(&self) -> usize {
        0
    }
}

/// Portable process detail: Linux via `/proc`, macOS only for `self`.
fn fetch_process(pid: u32) -> Option<ProcessInfo> {
    #[cfg(target_os = "linux")]
    {
        let name = std::fs::read_to_string(format!("/proc/{pid}/comm"))
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())?;
        let exe_path = std::fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .map(|p| p.to_string_lossy().into_owned());
        Some(ProcessInfo {
            pid,
            name,
            exe_path,
            user_sid: None,
            user_name: None,
            arch: Arch::Unknown,
            match_quality: MatchQuality::Exact,
        })
    }
    #[cfg(target_os = "macos")]
    {
        if pid != std::process::id() {
            return None;
        }
        let exe = std::env::current_exe().ok()?;
        let name = exe
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| format!("pid-{pid}"));
        Some(ProcessInfo {
            pid,
            name,
            exe_path: Some(exe.to_string_lossy().into_owned()),
            user_sid: None,
            user_name: None,
            arch: Arch::Unknown,
            match_quality: MatchQuality::Exact,
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = pid;
        None
    }
}
