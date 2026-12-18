//! Resolver: table polling, process-detail cache and PID-reuse protection.

use std::collections::HashMap;
use std::net::SocketAddrV4;
use std::time::{Duration, Instant};

use flowlens_types::events::{Arch, MatchQuality, ProcessInfo};
use windows_sys::Win32::Foundation::{CloseHandle, LocalFree, FILETIME, HANDLE};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{GetTokenInformation, TokenUser, TOKEN_QUERY, TOKEN_USER};
use windows_sys::Win32::System::SystemInformation::{
    IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_I386,
    IMAGE_FILE_MACHINE_UNKNOWN,
};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, IsWow64Process2, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::table::{find_pid, query_owner_pid_table, TcpConnection};

/// Table re-poll interval (plan §5.4:250ms polling).
pub const DEFAULT_TABLE_POLL: Duration = Duration::from_millis(250);
/// Process-detail cache lifetime (plan §5.4:2s TTL cache).
pub const DEFAULT_PROCESS_TTL: Duration = Duration::from_secs(2);

/// Tuning knobs; the defaults are the plan's numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResolverConfig {
    pub table_poll: Duration,
    pub process_ttl: Duration,
}

impl Default for ResolverConfig {
    fn default() -> Self {
        Self {
            table_poll: DEFAULT_TABLE_POLL,
            process_ttl: DEFAULT_PROCESS_TTL,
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

/// Owner-PID TCP table resolver (the M3 "light path" of §5.4).
#[derive(Debug)]
pub struct ProcResolver {
    config: ResolverConfig,
    last_poll: Option<Instant>,
    rows: Vec<TcpConnection>,
    /// Rows checked before any OS query: deterministic attribution in
    /// tests, and the natural hook for a future ETW backfill.
    seeded: Vec<TcpConnection>,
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
            last_poll: None,
            rows: Vec::new(),
            seeded: Vec::new(),
            processes: HashMap::new(),
        }
    }

    /// Inject a row that outranks the polled table (tests; ETW backfill
    /// later). The row's process is still queried and cached normally.
    pub fn seed_row(&mut self, row: TcpConnection) {
        self.seeded.push(row);
    }

    /// Attribute a flow (client-oriented endpoints) to its owning process.
    ///
    /// `None` means "no honest attribution": no table row, a PID0 row, a
    /// recycled PID whose replacement cannot be queried, or a vanished
    /// process. Never a fabricated value (§5.4 item 5).
    pub fn resolve(&mut self, client: SocketAddrV4, server: SocketAddrV4) -> Option<ProcessInfo> {
        // Seeded rows (tests, future ETW backfill) win without an OS pull.
        let pid = match find_pid(&self.seeded, client, server) {
            Some(pid) => pid,
            None => {
                self.refresh_table();
                find_pid(&self.rows, client, server)?
            }
        };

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
        self.last_poll = Some(Instant::now());
        if let Ok(rows) = query_owner_pid_table() {
            self.rows = rows;
        }
    }

    /// Drop all cached state (capture restarts).
    pub fn clear(&mut self) {
        self.last_poll = None;
        self.rows.clear();
        self.processes.clear();
    }

    /// Rows currently held (test/metrics hook).
    pub fn cached_rows(&self) -> usize {
        self.rows.len()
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
            return Some((
                ProcessInfo {
                    pid,
                    name: String::new(),
                    exe_path: None,
                    user_sid: None,
                    arch: Arch::Unknown,
                    match_quality: MatchQuality::Exact,
                },
                None,
            ));
        }

        let exe_path = query_image_path(handle);
        let name = exe_path
            .as_deref()
            .and_then(|p| std::path::Path::new(p).file_name())
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let user_sid = query_sid(handle);
        let arch = query_arch(handle);
        let creation = query_creation_time_of(handle);
        CloseHandle(handle);

        Some((
            ProcessInfo {
                pid,
                name,
                exe_path,
                user_sid,
                arch,
                match_quality: MatchQuality::Exact,
            },
            creation,
        ))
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

unsafe fn query_arch(handle: HANDLE) -> Arch {
    let mut process_machine: u16 = IMAGE_FILE_MACHINE_UNKNOWN;
    let mut native_machine: u16 = IMAGE_FILE_MACHINE_UNKNOWN;
    if IsWow64Process2(handle, &mut process_machine, &mut native_machine) == 0 {
        return Arch::Unknown;
    }
    match process_machine {
        IMAGE_FILE_MACHINE_I386 => Arch::X86,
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
