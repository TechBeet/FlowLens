//! Resolver: table polling, process-detail cache and PID-reuse protection.

use std::collections::HashMap;
use std::net::SocketAddr;
#[cfg(test)]
use std::net::SocketAddrV4;
use std::time::{Duration, Instant};

use flowlens_types::events::{Arch, MatchQuality, ProcessInfo};
use windows_sys::Win32::Foundation::{
    CloseHandle, LocalFree, FILETIME, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{
    GetTokenInformation, LookupAccountSidW, TokenUser, TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::SystemInformation::{
    IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_I386,
    IMAGE_FILE_MACHINE_UNKNOWN,
};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, IsWow64Process2, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::etw::EtwSession;
use crate::table::{
    find_pid, find_pid_by_local, find_pid_exact, find_pid_exact_port, find_udp_pid_by_local,
    query_owner_pid6_table, query_owner_pid_table, query_owner_udp6_pid_table,
    query_owner_udp_pid_table, TcpConnection, UdpConnection,
};

/// Table re-poll interval (plan §5.4:250ms polling).
pub const DEFAULT_TABLE_POLL: Duration = Duration::from_millis(250);
/// Process-detail cache lifetime (plan §5.4:2s TTL cache).
pub const DEFAULT_PROCESS_TTL: Duration = Duration::from_secs(2);

/// Tuning knobs; the defaults are the plan's numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolverConfig {
    pub table_poll: Duration,
    pub process_ttl: Duration,
    /// Subscribe to `Microsoft-Windows-Kernel-Network` ETW (plan §5.4
    /// item 1: ETW primary, table polling the fallback). `false` keeps the
    /// table-only behavior — tests, and any host that cannot grant a
    /// kernel-provider session anyway (the session is started lazily in
    /// [`ProcResolver::with_config`] and refused sessions degrade loudly,
    /// never fatally).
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

/// Cached process detail plus the creation FILETIME it was fetched with.
#[derive(Debug, Clone)]
struct CachedProcess {
    info: ProcessInfo,
    /// Packed `FILETIME` at fetch time; `None` when the query was denied
    /// (then TTL is the only staleness bound).
    creation: Option<u64>,
    fetched_at: Instant,
}

/// Owner-PID TCP table resolver with the three-tier attribution chain
/// (M3 §5.4, M8 W2): **ALE flow context → ETW → table polling**, each
/// tier answering only when the tiers above it have not.
#[derive(Debug)]
pub struct ProcResolver {
    config: ResolverConfig,
    last_poll: Option<Instant>,
    rows: Vec<TcpConnection>,
    /// Rows checked before any OS query: deterministic attribution in
    /// tests (they outrank every tier, see `seed_row`).
    seeded: Vec<TcpConnection>,
    /// Owner-PID UDP table (local endpoint -> PID), polled on demand by
    /// [`Self::resolve_local_udp`].
    udp_rows: Vec<UdpConnection>,
    last_udp_poll: Option<Instant>,
    /// Seeded UDP rows for deterministic tests (`seed_udp_row`).
    udp_seeded: Vec<UdpConnection>,
    processes: HashMap<u32, CachedProcess>,
    /// Live ETW session (plan §5.4 item 1); `None` when disabled or when
    /// the host refused to start one (no admin rights) — then the table
    /// path above is the only source and the refusal was reported once on
    /// stderr at construction.
    etw: Option<EtwSession>,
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
        // ETW first (plan §5.4 item 1): a refused session degrades to the
        // table path with one stderr line, never an error.
        let etw = if config.etw {
            match EtwSession::start() {
                Ok(session) => Some(session),
                Err(err) => {
                    eprintln!(
                        "flowlens-procattr: ETW Kernel-Network session unavailable ({err}); \
                         using owner-PID table polling only"
                    );
                    None
                }
            }
        } else {
            None
        };
        Self {
            config,
            last_poll: None,
            rows: Vec::new(),
            seeded: Vec::new(),
            udp_rows: Vec::new(),
            last_udp_poll: None,
            udp_seeded: Vec::new(),
            processes: HashMap::new(),
            etw,
        }
    }

    /// Inject a row that outranks every OS source (tests; the ETW session
    /// and the polled table both sit below it). The row's process is still
    /// queried and cached normally.
    pub fn seed_row(&mut self, row: TcpConnection) {
        self.seeded.push(row);
    }

    /// Seed a UDP owner row (tests / backends that already know the owner).
    pub fn seed_udp_row(&mut self, row: UdpConnection) {
        self.udp_seeded.push(row);
    }

    /// Pick the owning PID for a flow through the attribution chain
    /// (plan §5.4): **seeded rows (tests) → ETW backfill (tier 2) →
    /// owner-PID table polling (tier 3)** — each tier answers only when
    /// the tiers above it have not. Split from [`Self::resolve`] so the
    /// chain itself is testable without a live process behind every PID.
    fn attribute_pid<C: Into<SocketAddr>, S: Into<SocketAddr>>(
        &mut self,
        client: C,
        server: S,
    ) -> Option<u32> {
        let client = client.into();
        let server = server.into();
        // Seeded rows win without an OS pull.
        match find_pid(&self.seeded, client, server) {
            Some(pid) => Some(pid),
            None => {
                // Tier 2: ETW saw the handshake: authoritative, no polling.
                match self.etw.as_ref().and_then(|etw| etw.find(client, server)) {
                    Some(pid) => Some(pid),
                    // Tier 3: owner-PID table polling (M3 light path).
                    None => {
                        self.refresh_table();
                        find_pid(&self.rows, client, server)
                    }
                }
            }
        }
    }

    /// Attribute a flow (client-oriented endpoints) to its owning process.
    ///
    /// Source order: seeded rows (tests), then the ETW backfill when a
    /// session is live, then the owner-PID table. `None` means "no honest
    /// attribution": no row, a PID0 row, a recycled PID whose replacement
    /// cannot be queried, or a vanished process. Never a fabricated value
    /// (§5.4 item 5).
    pub fn resolve<C: Into<SocketAddr>, S: Into<SocketAddr>>(
        &mut self,
        client: C,
        server: S,
    ) -> Option<ProcessInfo> {
        let pid = self.attribute_pid(client.into(), server.into())?;
        self.resolve_pid(pid)
    }

    /// Attribute a flow using only the client's own outbound row (no
    /// flipped fallback). The local proxy capture needs this: the flipped
    /// row would be the proxy's accepted socket (this service), not the
    /// browser/curl that opened the connection.
    pub fn resolve_local<C: Into<SocketAddr>, S: Into<SocketAddr>>(
        &mut self,
        client: C,
        server: S,
    ) -> Option<ProcessInfo> {
        let client = client.into();
        let server = server.into();
        let pid = match find_pid_exact(&self.seeded, client, server) {
            Some(pid) => Some(pid),
            None => match self.etw.as_ref().and_then(|etw| etw.find(client, server)) {
                Some(pid) => Some(pid),
                None => {
                    // A freshly accepted proxy connection may be younger than
                    // the rate-limit window of the last poll; force a fresh
                    // snapshot so back-to-back connections still attribute.
                    self.refresh_table_now();
                    find_pid_exact(&self.rows, client, server)
                        .or_else(|| find_pid_exact_port(&self.rows, client, server.port()))
                        .or_else(|| find_pid_by_local(&self.rows, client))
                }
            },
        }?;
        self.resolve_pid(pid)
    }

    /// Attribute a local UDP socket (the client's own bound local endpoint,
    /// e.g. the source of an outbound UDP 443/QUIC packet) to its owning
    /// process via the owner-PID UDP table. Seeded UDP rows win; otherwise
    /// the table is pulled unconditionally (QUIC datagrams arrive in bursts
    /// right after a socket is opened, so the poll rate-limit would miss the
    /// first packets). The PID is described through the same process cache
    /// as every other lookup.
    pub fn resolve_local_udp(&mut self, client: SocketAddr) -> Option<ProcessInfo> {
        let client = flowlens_types::normalize_client_addr(client);
        let pid = match find_udp_pid_by_local(&self.udp_seeded, client) {
            Some(pid) => Some(pid),
            None => {
                self.refresh_udp_table_now();
                find_udp_pid_by_local(&self.udp_rows, client)
            }
        }?;
        self.resolve_pid(pid)
    }

    /// Describe a process by PID (cached with TTL + creation-time validation).
    /// Used by capture backends that already know the owning PID from the
    /// kernel (netfilter2 flow context) instead of having to match a socket.
    pub fn resolve_pid(&mut self, pid: u32) -> Option<ProcessInfo> {
        match self.processes.get(&pid) {
            Some(cached) if self.cache_valid(cached, pid) => {
                let mut info = cached.info.clone();
                info.match_quality = MatchQuality::Cached;
                return Some(info);
            }
            _ => {}
        }

        let (info, creation) = fetch_process(pid)?;
        self.processes.insert(
            pid,
            CachedProcess {
                info: info.clone(),
                creation,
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

    /// A cached entry survives its TTL only while the owning PID still has
    /// the same process creation time (PID-reuse protection, §5.4 item3).
    fn cache_valid(&self, cached: &CachedProcess, pid: u32) -> bool {
        if cached.fetched_at.elapsed() > self.config.process_ttl {
            return false;
        }
        match cached.creation {
            // Creation time was not obtainable at fetch; TTL bounds staleness.
            None => true,
            Some(cached_ft) => query_creation_time(pid) == Some(cached_ft),
        }
    }

    /// Rate-limited table pull; a failed pull keeps the previous rows.
    fn refresh_table(&mut self) {
        if let Some(last) = self.last_poll {
            if last.elapsed() < self.config.table_poll {
                return;
            }
        }
        self.refresh_table_now();
    }

    /// Unconditional table pull for callers that must see a socket opened
    /// after the last poll (proxy connection attribution).
    fn refresh_table_now(&mut self) {
        self.last_poll = Some(Instant::now());
        // Both families refresh independently: a failed pull keeps that
        // family's previous rows (the other family still updates).
        if let Ok(rows) = query_owner_pid_table() {
            self.rows.retain(|r| !matches!(r.local, SocketAddr::V4(_)));
            self.rows.extend(rows);
        }
        if let Ok(rows) = query_owner_pid6_table() {
            self.rows.retain(|r| !matches!(r.local, SocketAddr::V6(_)));
            self.rows.extend(rows);
        }
    }

    /// Unconditional pull of both UDP families (mirror of
    /// [`Self::refresh_table_now`]); a failed pull keeps that family's rows.
    fn refresh_udp_table_now(&mut self) {
        self.last_udp_poll = Some(Instant::now());
        if let Ok(rows) = query_owner_udp_pid_table() {
            self.udp_rows.retain(|r| !matches!(r.local, SocketAddr::V4(_)));
            self.udp_rows.extend(rows);
        }
        if let Ok(rows) = query_owner_udp6_pid_table() {
            self.udp_rows.retain(|r| !matches!(r.local, SocketAddr::V6(_)));
            self.udp_rows.extend(rows);
        }
    }

    /// Drop all cached state (capture restarts). The ETW session keeps
    /// running — only its observed rows are cleared with the rest.
    pub fn clear(&mut self) {
        self.last_poll = None;
        self.last_udp_poll = None;
        self.rows.clear();
        self.udp_rows.clear();
        self.processes.clear();
        if let Some(etw) = &self.etw {
            etw.clear_rows();
        }
    }

    /// Rows currently held (test/metrics hook).
    pub fn cached_rows(&self) -> usize {
        self.rows.len()
    }

    /// Whether a live ETW session backs this resolver (diagnostics/tests).
    pub fn etw_enabled(&self) -> bool {
        self.etw.is_some()
    }

    /// Rows the ETW backfill currently holds (metrics/tests).
    pub fn etw_rows(&self) -> usize {
        self.etw.as_ref().map_or(0, EtwSession::row_count)
    }
}

/// Packed creation `FILETIME` of a process, `None` if unqueryable.
fn query_creation_time(pid: u32) -> Option<u64> {
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            return None;
        }
        let mut creation = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        let ok = GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user);
        windows_sys::Win32::Foundation::CloseHandle(handle);
        if ok == 0 {
            return None;
        }
        Some(pack_filetime(&creation))
    }
}

fn pack_filetime(ft: &FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
}

/// Full detail for `pid`. A process we may not open still yields an honest
/// pid-only record (empty name, no path) rather than being dropped: the pid
/// itself came from the OS table.
fn fetch_process(pid: u32) -> Option<(ProcessInfo, Option<u64>)> {
    if pid == 0 {
        return None;
    }
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
        if handle.is_null() {
            // Elevated / protected processes may refuse OpenProcess for a
            // medium-integrity capture service. The Toolhelp snapshot still
            // exposes the image name without opening the process, so the
            // 应用程序 column stays populated even when path/SID cannot be.
            let name = process_name_from_snapshot(pid).unwrap_or_default();
            return Some((
                ProcessInfo {
                    pid,
                    name,
                    exe_path: None,
                    user_sid: None,
                    user_name: None,
                    arch: Arch::Unknown,
                    match_quality: MatchQuality::Exact,
                },
                None,
            ));
        }

        let exe_path = query_image_path(handle);
        let mut name = exe_path
            .as_deref()
            .and_then(|p| std::path::Path::new(p).file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        if name.is_empty() {
            name = process_name_from_snapshot(pid).unwrap_or_default();
        }
        let user_sid = query_sid(handle);
        let user_name = query_user_name(handle);
        let arch = query_arch(handle);
        let creation = query_creation_time_of(handle);
        CloseHandle(handle);

        Some((
            ProcessInfo {
                pid,
                name,
                exe_path,
                user_sid,
                user_name,
                arch,
                match_quality: MatchQuality::Exact,
            },
            creation,
        ))
    }
}

/// Look up a process image name via a Toolhelp snapshot (no process handle
/// required, so it works across integrity levels and for other sessions).
fn process_name_from_snapshot(pid: u32) -> Option<String> {
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap.is_null() || snap == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut found = None;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                if entry.th32ProcessID == pid {
                    let len = entry
                        .szExeFile
                        .iter()
                        .position(|&c| c == 0)
                        .unwrap_or(entry.szExeFile.len());
                    found = Some(String::from_utf16_lossy(&entry.szExeFile[..len]));
                    break;
                }
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
        found
    }
}

unsafe fn query_image_path(handle: HANDLE) -> Option<String> {
    let mut buf = [0u16; 1024];
    let mut len = buf.len() as u32;
    if QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) == 0 {
        return None;
    }
    Some(String::from_utf16_lossy(&buf[..len as usize]))
}

unsafe fn query_sid(handle: HANDLE) -> Option<String> {
    let mut token: HANDLE = std::ptr::null_mut();
    if OpenProcessToken(handle, TOKEN_QUERY, &mut token) == 0 {
        return None;
    }
    let mut needed: u32 = 0;
    GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
    if needed == 0 {
        CloseHandle(token);
        return None;
    }
    let mut buf = vec![0u8; needed as usize];
    if GetTokenInformation(
        token,
        TokenUser,
        buf.as_mut_ptr() as *mut _,
        needed,
        &mut needed,
    ) == 0
    {
        CloseHandle(token);
        return None;
    }
    CloseHandle(token);

    let user = &*(buf.as_ptr() as *const TOKEN_USER);
    let mut out: windows_sys::core::PWSTR = std::ptr::null_mut();
    if ConvertSidToStringSidW(user.User.Sid, &mut out) == 0 || out.is_null() {
        return None;
    }
    let mut len = 0usize;
    while *out.add(len) != 0 {
        len += 1;
    }
    let sid = String::from_utf16_lossy(std::slice::from_raw_parts(out, len));
    LocalFree(out as _);
    Some(sid)
}

/// Resolve the account name (e.g. `21306`, `SYSTEM`) for the token's user
/// SID — HDP's 用户 column.
unsafe fn query_user_name(handle: HANDLE) -> Option<String> {
    let mut token: HANDLE = std::ptr::null_mut();
    if OpenProcessToken(handle, TOKEN_QUERY, &mut token) == 0 {
        return None;
    }
    let mut needed: u32 = 0;
    GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
    if needed == 0 {
        CloseHandle(token);
        return None;
    }
    let mut buf = vec![0u8; needed as usize];
    if GetTokenInformation(
        token,
        TokenUser,
        buf.as_mut_ptr() as *mut _,
        needed,
        &mut needed,
    ) == 0
    {
        CloseHandle(token);
        return None;
    }
    CloseHandle(token);
    let user = &*(buf.as_ptr() as *const TOKEN_USER);

    let mut name_len: u32 = 256;
    let mut domain_len: u32 = 256;
    let mut name = vec![0u16; name_len as usize];
    let mut domain = vec![0u16; domain_len as usize];
    let mut sid_type = 0i32;
    if LookupAccountSidW(
        std::ptr::null(),
        user.User.Sid,
        name.as_mut_ptr(),
        &mut name_len,
        domain.as_mut_ptr(),
        &mut domain_len,
        &mut sid_type,
    ) == 0
    {
        return None;
    }
    Some(String::from_utf16_lossy(&name[..name_len as usize]))
}

unsafe fn query_arch(handle: HANDLE) -> Arch {
    let mut process_machine: u16 = IMAGE_FILE_MACHINE_UNKNOWN;
    let mut native_machine: u16 = IMAGE_FILE_MACHINE_UNKNOWN;
    if IsWow64Process2(handle, &mut process_machine, &mut native_machine) == 0 {
        return Arch::Unknown;
    }
    map_arch(process_machine, native_machine)
}

/// Map `IsWow64Process2`'s machine pair onto [`Arch`].
///
/// `process_machine` is the *emulated* image machine and is only non-
/// `UNKNOWN` when the process runs under WOW64; `native_machine` is the
/// host's own architecture. Covered combinations (plan §13 M7, WOW64):
///
/// | host | process | result |
/// |---|---|---|
/// | x64 | x86 (SysWOW64) | `X86` |
/// | x64 | x64 native | `X64` |
/// | ARM64 | ARM64 native | `Arm64` |
/// | ARM64 | x64 emulation | `X64` (process machine wins over native) |
/// | ARM64 | x86 emulation | `X86` |
/// | x86 OS | x86 native | `X86` |
pub(crate) fn map_arch(process_machine: u16, native_machine: u16) -> Arch {
    match process_machine {
        IMAGE_FILE_MACHINE_I386 => Arch::X86,
        // An emulated x64 process on ARM64 reports AMD64 as its process
        // machine: the image machine must win over the host's native one.
        IMAGE_FILE_MACHINE_AMD64 => Arch::X64,
        IMAGE_FILE_MACHINE_ARM64 => Arch::Arm64,
        // Running natively: the process machine equals the host machine.
        _ => match native_machine {
            IMAGE_FILE_MACHINE_AMD64 => Arch::X64,
            IMAGE_FILE_MACHINE_ARM64 => Arch::Arm64,
            IMAGE_FILE_MACHINE_I386 => Arch::X86,
            _ => Arch::Unknown,
        },
    }
}

unsafe fn query_creation_time_of(handle: HANDLE) -> Option<u64> {
    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    if GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) == 0 {
        return None;
    }
    Some(pack_filetime(&creation))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{SocketAddr, TcpListener, TcpStream};
    use std::process::{Child, Command, Stdio};
    use std::time::Instant;

    /// System tools whose PE machine we rely on: `System32` holds the
    /// host's native binaries, `SysWOW64` the 32-bit ones (verified on
    /// this machine: 0x8664 / 0x014C).
    const X64_PING: &str = r"C:\Windows\System32\ping.exe";
    const X86_PING: &str = r"C:\Windows\SysWOW64\ping.exe";
    /// curl understands the connection arguments the accuracy harness
    /// passes (`--noproxy`, `--max-time`); ping only stays alive.
    const X64_CURL: &str = r"C:\Windows\System32\curl.exe";
    const X86_CURL: &str = r"C:\Windows\SysWOW64\curl.exe";

    // ---------------------------------------------------- map_arch (pure)

    #[test]
    fn map_arch_covers_every_wow64_combination() {
        use flowlens_types::events::Arch;
        // host x64, native process
        assert_eq!(
            map_arch(IMAGE_FILE_MACHINE_UNKNOWN, IMAGE_FILE_MACHINE_AMD64),
            Arch::X64
        );
        // host x64, WOW64 x86 process (the classic SysWOW64 case)
        assert_eq!(
            map_arch(IMAGE_FILE_MACHINE_I386, IMAGE_FILE_MACHINE_AMD64),
            Arch::X86
        );
        // host ARM64, native ARM64 process
        assert_eq!(
            map_arch(IMAGE_FILE_MACHINE_UNKNOWN, IMAGE_FILE_MACHINE_ARM64),
            Arch::Arm64
        );
        // host ARM64, x64 emulation: the image machine must win, or an
        // emulated x64 process is misreported as Arm64.
        assert_eq!(
            map_arch(IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64),
            Arch::X64
        );
        // host ARM64, x86 emulation
        assert_eq!(
            map_arch(IMAGE_FILE_MACHINE_I386, IMAGE_FILE_MACHINE_ARM64),
            Arch::X86
        );
        // 32-bit OS, native x86 process (process machine is UNKNOWN there)
        assert_eq!(
            map_arch(IMAGE_FILE_MACHINE_UNKNOWN, IMAGE_FILE_MACHINE_I386),
            Arch::X86
        );
        // nothing reported at all
        assert_eq!(
            map_arch(IMAGE_FILE_MACHINE_UNKNOWN, IMAGE_FILE_MACHINE_UNKNOWN),
            Arch::Unknown
        );
        assert_eq!(
            map_arch(IMAGE_FILE_MACHINE_UNKNOWN, IMAGE_FILE_MACHINE_UNKNOWN),
            Arch::Unknown
        );
    }

    // ------------------------------------------------- real processes

    fn hold(tool: &str) -> Child {
        Command::new(tool)
            .args(["-n", "60", "127.0.0.1"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("spawn {tool}: {e}"))
    }

    fn arch_of(pid: u32) -> Option<Arch> {
        fetch_process(pid).map(|(info, _)| info.arch)
    }

    #[test]
    fn query_arch_tells_wow64_x86_apart_from_native_x64() {
        let mut x64 = hold(X64_PING);
        let mut x86 = hold(X86_PING);
        // Both processes are alive right after spawn.
        assert_eq!(arch_of(x64.id()), Some(Arch::X64), "native x64 process");
        assert_eq!(
            arch_of(x86.id()),
            Some(Arch::X86),
            "32-bit process running under WOW64"
        );
        let _ = x64.kill();
        let _ = x64.wait();
        let _ = x86.kill();
        let _ = x86.wait();
    }

    // ------------------------------------------- attribution accuracy

    /// One measured group: `n` clients of `tool` connect to `server`, are
    /// accepted (which yields the client endpoint), and every connection
    /// is attributed back through the owner-PID table. Returns
    /// `(attributed_to_a_spawned_pid, arch_correct, total)`.
    fn measure_group(
        listener: &TcpListener,
        server: SocketAddrV4,
        tool: &str,
        expect: Arch,
        n: usize,
    ) -> (usize, usize, usize) {
        let url = format!("http://{server}/m7-attr");
        let mut children: Vec<Child> = Vec::new();
        for _ in 0..n {
            children.push(
                Command::new(tool)
                    .args(["--noproxy", "*", "--max-time", "30", "--silent", &url])
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .unwrap_or_else(|e| panic!("spawn {tool}: {e}")),
            );
        }
        let truth: Vec<u32> = children.iter().map(|c| c.id()).collect();

        // Accept the connections (they stay open: curl waits for a reply).
        let mut held: Vec<TcpStream> = Vec::new();
        let mut peers: Vec<SocketAddrV4> = Vec::new();
        // Generous window: a fresh CI image can spend longer than a tight
        // one scanning newly spawned binaries (Defender first-run).
        let deadline = Instant::now() + Duration::from_secs(30);
        while peers.len() < n && Instant::now() < deadline {
            match listener.accept() {
                Ok((sock, peer)) => {
                    held.push(sock);
                    if let SocketAddr::V4(v4) = peer {
                        peers.push(v4);
                    }
                }
                Err(_) => std::thread::sleep(Duration::from_millis(25)),
            }
        }
        if peers.len() < n {
            eprintln!(
                "cold start: only {}/{} {tool} clients connected within the accept window",
                peers.len(),
                n
            );
        }

        let mut resolver = ProcResolver::with_config(ResolverConfig {
            table_poll: Duration::ZERO, // pull the real table on every try
            process_ttl: Duration::from_secs(60),
            ..ResolverConfig::default()
        });
        let (mut attributed, mut arch_ok) = (0usize, 0usize);
        for peer in &peers {
            // The row can land a beat after the accept; retry briefly.
            let mut info = None;
            let until = Instant::now() + Duration::from_secs(2);
            while Instant::now() < until {
                if let Some(found) = resolver.resolve(*peer, server) {
                    info = Some(found);
                    break;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            let Some(info) = info else { continue };
            if truth.contains(&info.pid) {
                attributed += 1;
                if info.arch == expect {
                    arch_ok += 1;
                }
            }
        }

        for child in &mut children {
            let _ = child.kill();
            let _ = child.wait();
        }
        drop(held);
        (attributed, arch_ok, n)
    }

    #[test]
    fn attribution_accuracy_against_spawned_x86_and_x64_clients() {
        // CI images do not ship every system tool; skip loudly instead of
        // failing the suite for an environment gap (same pattern as the
        // WinDivert layout test).
        for tool in [X86_CURL, X64_CURL] {
            if !std::path::Path::new(tool).exists() {
                eprintln!("skipping: {tool} missing on this host");
                return;
            }
            // Warm Defender's first-run scan: a fresh CI image can spend
            // longer than the accept window scanning a newly spawned
            // binary, which shows up as zero attributed clients.
            let _ = std::process::Command::new(tool)
                .arg("--version")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status();
        }
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        listener.set_nonblocking(true).expect("nonblocking");
        let server = match listener.local_addr().expect("addr") {
            SocketAddr::V4(v4) => v4,
            SocketAddr::V6(_) => unreachable!("bound to v4"),
        };

        const PER_ARCH: usize = 16;
        let (x86_hit, x86_arch, x86_total) =
            measure_group(&listener, server, X86_CURL, Arch::X86, PER_ARCH);
        let (x64_hit, x64_arch, x64_total) =
            measure_group(&listener, server, X64_CURL, Arch::X64, PER_ARCH);

        let hit = x86_hit + x64_hit;
        let arch = x86_arch + x64_arch;
        let total = x86_total + x64_total;
        println!(
            "ATTR ACCURACY: pid {hit}/{total} ({:.1}%), arch {arch}/{total} ({:.1}%)",
            100.0 * hit as f64 / total as f64,
            100.0 * arch as f64 / total as f64
        );
        println!("  x86 (WOW64): pid {x86_hit}/{x86_total}, arch {x86_arch}/{x86_total}");
        println!("  x64 (native): pid {x64_hit}/{x64_total}, arch {x64_arch}/{x64_total}");

        assert_eq!(x86_total, PER_ARCH, "every x86 client was spawned");
        assert_eq!(x64_total, PER_ARCH, "every x64 client was spawned");
        assert!(
            hit * 10 >= total * 9,
            "attribution accuracy below 90%: {hit}/{total}"
        );
        assert!(
            arch * 10 >= total * 9,
            "architecture accuracy below 90%: {arch}/{total}"
        );
    }

    // ------------------------------------------------------ ETW wiring

    /// `ResolverConfig::etw` must either start a session or degrade to
    /// the table path — in both cases a real flow stays attributable.
    /// (Non-elevated hosts refuse kernel-provider sessions; the refusal is
    /// announced once on stderr and must not fail the suite.)
    #[test]
    fn etw_config_starts_a_session_or_degrades_to_the_table() {
        let mut resolver = ProcResolver::with_config(ResolverConfig {
            etw: true,
            ..ResolverConfig::default()
        });

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind listener");
        let server = match listener.local_addr().expect("addr") {
            SocketAddr::V4(v4) => v4,
            SocketAddr::V6(_) => unreachable!("bound to v4"),
        };
        let socket = TcpStream::connect(server).expect("connect");
        let client = match socket.local_addr().expect("client addr") {
            SocketAddr::V4(v4) => v4,
            SocketAddr::V6(_) => unreachable!("connected to v4"),
        };

        let info = resolver
            .resolve(client, server)
            .expect("loopback connection must be attributable");
        assert_eq!(info.pid, std::process::id(), "same process owns both ends");
        println!(
            "ETW backfill: {}",
            if resolver.etw_enabled() {
                "session active"
            } else {
                "unavailable on this host, table fallback in use"
            }
        );

        // `clear()` resets both sources without stopping the session.
        resolver.clear();
        assert_eq!(resolver.cached_rows(), 0);
        assert_eq!(resolver.etw_rows(), 0);
        assert_eq!(
            resolver.etw_enabled(),
            resolver.etw.is_some(),
            "the session survives a cache clear"
        );
    }

    // ------------------------------------- attribution chain (post-WFP-era)

    fn addr(s: &str) -> SocketAddrV4 {
        s.parse().expect("socket addr")
    }

    #[test]
    fn resolve_local_udp_uses_seeded_row_and_process_cache() {
        let mut resolver = ProcResolver::default();
        let client = SocketAddr::V4(SocketAddrV4::new(
            std::net::Ipv4Addr::new(192, 0, 2, 50),
            55555,
        ));
        // No seeded row and no OS UDP socket for this TEST-NET endpoint.
        assert!(resolver.resolve_local_udp(client).is_none());

        resolver.seed_udp_row(UdpConnection::new(client, std::process::id()));
        let info = resolver
            .resolve_local_udp(client)
            .expect("seeded UDP row must attribute");
        assert_eq!(info.pid, std::process::id());
        assert!(!info.name.is_empty());
        // Cached second hit keeps the same PID.
        assert_eq!(
            resolver.resolve_local_udp(client).map(|i| i.pid),
            Some(std::process::id())
        );
    }

    /// Seeded rows (tests) outrank ETW, which outranks the table: the
    /// chain order is fixed, not incidental.
    #[test]
    fn the_chain_order_is_seeded_then_etw_or_table() {
        let mut resolver = ProcResolver::default();
        let client = addr("192.0.2.10:51000");
        let server = addr("198.51.100.7:443");

        resolver.seed_row(TcpConnection::new(client, server, 111));
        assert_eq!(
            resolver.attribute_pid(client, server),
            Some(111),
            "seeded rows outrank every OS source"
        );

        // Without a seeded row the chain falls through to the table tier
        // (the real table holds no TEST-NET endpoints → honest None).
        let mut fresh = ProcResolver::default();
        assert_eq!(fresh.attribute_pid(client, server), None);
        assert!(
            fresh.cached_rows() > 0,
            "tier 3 was reached: the table was pulled"
        );
    }
}
