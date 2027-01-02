//! Proxy-process exemption for the transparent redirect engine.
//!
//! Clash / mihomo / v2ray / sing-box / xray / hysteria / tuic run their own
//! outbound TLS tunnels to remote proxy servers. Without exemption our MITM
//! would intercept those tunnels, present a FlowLens-signed certificate the
//! proxy process does not trust, break the tunnel, and make arbitrary
//! websites unreachable. The redirect loop consults this module per SYN:
//! if the packet's owning process is a known proxy client, the packet is
//! reinjected unchanged (never redirected to the MITM).
//!
//! Process attribution is delegated to [`flowlens_procattr::ProcResolver`],
//! which already owns the owner-PID TCP table and ToolHelp image-name lookup.

use std::net::SocketAddr;
#[cfg(any(windows, test))]
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Mutex;

#[cfg(windows)]
use flowlens_procattr::ProcResolver;
use flowlens_types::CaptureConfig;

/// Process image names (lower-cased, file-name only) that must never be
/// redirected. Matching is case-insensitive and against the `.exe` stem.
pub const EXEMPT_NAMES: &[&str] = &[
    "verge-mihomo",
    "mihomo",
    "clash",
    "clash-verge",
    "clash-verge-service",
    "clash-verge-rev",
    "clash-nyanpasu",
    "clash-meta",
    "flclash",
    "nekoray",
    "nekobox",
    "karing",
    "hiddify",
    "proxifier",
    "v2ray",
    "v2rayn",
    "sing-box",
    "xray",
    "xray-core",
    "hysteria",
    "hysteria2",
    "tuic",
    "shadowrocket",
    "shadowsocks",
    "sslocal",
    "ssr",
    "trojan",
    "naive",
    "brook",
    "gost",
    "warp",
    "cloudflared",
    "wireguard",
    "openvpn",
    "tailscale",
];

/// Pure exemption-name rule shared by TCP and UDP attribution: a process is
/// exempt when it is FlowLens itself (own image stem) or a known proxy client.
#[cfg_attr(not(any(windows, test)), allow(dead_code))]
fn is_exempt_image_name(own_image: &str, name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    if !own_image.is_empty() && lower.contains(own_image) {
        return true;
    }
    EXEMPT_NAMES
        .iter()
        .any(|e| lower.starts_with(e) || lower.contains(e))
}

/// Stateful exemption cache: wraps a [`ProcResolver`] so the owner-PID table
/// and process-name lookups are shared across packets (rate-limited polling
/// is handled inside the resolver). Also holds the active capture whitelist
/// — an empty (passive) config means "do not intercept anything".
pub struct ProxyExemption {
    #[cfg(windows)]
    resolver: ProcResolver,
    /// Lower-cased file stem of this process (e.g. `flowlens-svc`): our own
    /// upstream dials are never redirected, even if one bypasses the
    /// source-port binding in `flowlens-tls::upstream`.
    #[cfg_attr(not(windows), allow(dead_code))]
    own_image: String,
    /// Active capture whitelist. Defaults to capturing *all* traffic
    /// (proxy processes still exempted) so the service immediately shows
    /// real network data on start. The UI can still push a narrower
    /// whitelist via [`Self::set_whitelist`].
    whitelist: Mutex<CaptureConfig>,
}

impl Default for ProxyExemption {
    fn default() -> Self {
        Self::new()
    }
}

impl ProxyExemption {
    pub fn new() -> Self {
        Self {
            #[cfg(windows)]
            resolver: ProcResolver::new(),
            own_image: std::env::current_exe()
                .ok()
                .and_then(|p| {
                    p.file_stem()
                        .map(|s| s.to_string_lossy().to_ascii_lowercase())
                })
                .unwrap_or_default(),
            whitelist: Mutex::new(CaptureConfig::default()),
        }
    }

    /// Replace the active capture whitelist (hot reload from the UI / IPC).
    pub fn set_whitelist(&self, cfg: CaptureConfig) {
        if let Ok(mut guard) = self.whitelist.lock() {
            *guard = cfg;
        }
    }

    /// Returns `true` when the outbound packet owned by `client` (the local
    /// source endpoint of the SYN) belongs to a proxy process that must be
    /// left untouched.
    pub fn is_exempt<C: Into<SocketAddr>>(&mut self, client: C) -> bool {
        let client = client.into();
        #[cfg(windows)]
        {
            // We only need the process name; the resolver's local match uses
            // the client's own outbound row (find_pid_by_local), so we pass
            // an empty remote — the local match ignores it.
            let server = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);
            match self.resolver.resolve_local(client, server) {
                Some(info) => is_exempt_image_name(&self.own_image, &info.name),
                None => false,
            }
        }
        #[cfg(not(windows))]
        {
            let _ = client;
            false
        }
    }

    /// Resolve the owner of a local UDP socket (the client's bound endpoint
    /// for an outbound UDP 443/QUIC packet). Returns `Some(true)` when the
    /// owning process is a proxy / FlowLens itself (must never be dropped),
    /// `Some(false)` when it is attributed to a regular process, and `None`
    /// when attribution is impossible (safety: never drop unattributed UDP).
    pub fn udp_exemption<C: Into<SocketAddr>>(&mut self, client: C) -> Option<bool> {
        let client = flowlens_types::normalize_client_addr(client.into());
        #[cfg(windows)]
        {
            let info = self.resolver.resolve_local_udp(client)?;
            Some(is_exempt_image_name(&self.own_image, &info.name))
        }
        #[cfg(not(windows))]
        {
            let _ = client;
            None
        }
    }

    /// Convenience wrapper around [`Self::udp_exemption`]: `true` only when
    /// the UDP socket owner was resolved *and* is exempt.
    pub fn is_exempt_udp<C: Into<SocketAddr>>(&mut self, client: C) -> bool {
        self.udp_exemption(client).unwrap_or(false)
    }

    /// Test hook: seed a TCP owner row into the resolver.
    #[cfg(all(test, windows))]
    pub(crate) fn seed_tcp_row(&mut self, client: SocketAddr, server: SocketAddr, pid: u32) {
        self.resolver
            .seed_row(flowlens_procattr::TcpConnection::new(client, server, pid));
    }

    /// Test hook: seed a UDP owner row into the resolver.
    #[cfg(all(test, windows))]
    pub(crate) fn seed_udp_row(&mut self, client: SocketAddr, pid: u32) {
        self.resolver
            .seed_udp_row(flowlens_procattr::UdpConnection::new(client, pid));
    }

    /// Decide whether the outbound SYN from `client` should be hijacked into
    /// the MITM listener.
    ///
    /// Order:
    /// 1. Known proxy processes (Clash/mihomo/v2ray/…) are *never* hijacked,
    ///    regardless of the whitelist (a hijacked tunnel = dead network).
    /// 2. A passive (empty) whitelist means "capture off" — everything passes
    ///    through unchanged. This is the default, zero-impact state.
    /// 3. Otherwise resolve the owning process image name and ask the
    ///    whitelist: only listed processes are hijacked; everything else is
    ///    reinjected untouched.
    ///
    /// When the owning process cannot be attributed (no OS TCP row, e.g. in
    /// unit tests or elevated/protected processes) we hand the resolver an
    /// empty image name: an `""` whitelist entry (used by tests) still
    /// matches it, while a specific real whitelist like `["chrome"]` does
    /// not — so unattributed traffic is never hijacked spuriously.
    pub fn should_intercept<C: Into<SocketAddr>>(&mut self, client: C) -> bool {
        let client = client.into();
        // Proxy tunnels always win: a MITM'd Clash/v2ray tunnel breaks the
        // user's entire network, whitelist or not.
        if self.is_exempt(client) {
            return false;
        }
        #[cfg(windows)]
        {
            let cfg = self
                .whitelist
                .lock()
                .ok()
                .map(|g| g.clone())
                .unwrap_or_else(CaptureConfig::passive);
            if cfg.is_passive() {
                return false;
            }
            // 全局捕获模式：除代理软件外全部劫持
            if cfg.is_capturing_all() {
                return true;
            }
            let server = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);
            let image_name = self
                .resolver
                .resolve_local(client, server)
                .map(|info| info.name)
                .unwrap_or_default();
            cfg.matches_process(&image_name)
        }
        #[cfg(not(windows))]
        {
            let _ = client;
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exempt_list_matches_common_proxies() {
        assert!(EXEMPT_NAMES.contains(&"mihomo"));
        assert!(EXEMPT_NAMES.contains(&"clash"));
        assert!(EXEMPT_NAMES.contains(&"v2ray"));
        assert!(EXEMPT_NAMES.contains(&"sing-box"));
        assert!(EXEMPT_NAMES.contains(&"tuic"));
    }

    #[test]
    fn client_sockaddr_key_is_canonical() {
        let c = SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 10), 51000);
        assert_eq!(c.ip(), &Ipv4Addr::new(192, 168, 1, 10));
        assert_eq!(c.port(), 51000);
    }

    #[test]
    fn exempt_names_include_extended_proxy_clients() {
        for name in [
            "clash-verge-rev",
            "clash-nyanpasu",
            "flclash",
            "nekoray",
            "nekobox",
            "karing",
            "hiddify",
            "proxifier",
        ] {
            assert!(EXEMPT_NAMES.contains(&name), "missing exempt name {name}");
        }
    }

    #[test]
    fn image_name_rule_matches_proxies_and_own_process_only() {
        assert!(is_exempt_image_name("flowlens-svc", "VERGE-MIHOMO.EXE"));
        assert!(is_exempt_image_name("flowlens-svc", "clash-verge-rev.exe"));
        assert!(is_exempt_image_name("flowlens-svc", "nekobox.exe"));
        assert!(is_exempt_image_name("flowlens-svc", "flowlens-svc.exe"));
        assert!(!is_exempt_image_name("flowlens-svc", "chrome.exe"));
        assert!(!is_exempt_image_name("flowlens-svc", ""));
        // An empty own image never matches every process.
        assert!(!is_exempt_image_name("", "chrome.exe"));
    }

    #[test]
    fn whitelist_hot_update_and_passive_gate_should_intercept() {
        let mut exempt = ProxyExemption::new();
        exempt.set_whitelist(CaptureConfig::passive());
        let client = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 51000);
        assert!(!exempt.should_intercept(client), "passive captures nothing");

        exempt.set_whitelist(CaptureConfig {
            capture_all: false,
            process_whitelist: vec!["chrome".into()],
            ..Default::default()
        });
        // An unattributed endpoint has an empty image name: a specific
        // whitelist must not hijack it.
        assert!(!exempt.should_intercept(client));

        exempt.set_whitelist(CaptureConfig {
            capture_all: false,
            process_whitelist: vec!["".into()],
            ..Default::default()
        });
        #[cfg(windows)]
        assert!(exempt.should_intercept(client), "\"\" whitelist matches all");
        #[cfg(not(windows))]
        assert!(!exempt.should_intercept(client));
    }

    #[test]
    #[cfg(windows)]
    fn exemption_overrides_global_capture_for_self_and_proxy_rows() {
        let mut exempt = ProxyExemption::new();
        exempt.set_whitelist(CaptureConfig::default());
        let client = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 11), 51001);
        let server = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);
        // A row owned by this very process resolves to the own image stem,
        // which is always exempt even under global capture.
        exempt.seed_tcp_row(client.into(), server.into(), std::process::id());
        assert!(exempt.is_exempt(client));
        assert!(!exempt.should_intercept(client));
    }

    #[test]
    #[cfg(windows)]
    fn udp_exemption_tri_state_and_whitelist_independence() {
        let mut exempt = ProxyExemption::new();
        let client = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 12), 51002);
        // Unattributed TEST-NET endpoint: None (never drop unattributed UDP).
        assert_eq!(exempt.udp_exemption(client), None);
        assert!(!exempt.is_exempt_udp(client));

        // Own process owns the UDP socket: resolved and exempt.
        exempt.seed_udp_row(client.into(), std::process::id());
        assert_eq!(exempt.udp_exemption(client), Some(true));
        assert!(exempt.is_exempt_udp(client));

        // A non-proxy process (Windows System, PID 4) resolves as non-exempt.
        let other = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 13), 51003);
        exempt.seed_udp_row(other.into(), 4);
        assert_eq!(exempt.udp_exemption(other), Some(false));
        assert!(!exempt.is_exempt_udp(other));

        // Exemption is independent of the capture whitelist.
        exempt.set_whitelist(CaptureConfig::passive());
        assert_eq!(exempt.udp_exemption(client), Some(true));
        assert_eq!(exempt.udp_exemption(other), Some(false));
    }
}
