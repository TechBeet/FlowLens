//! Serde DTOs shared by every FlowLens client (UI / CLI / MCP bridge) and the
//! service. Wire formats are JSON on the named-pipe control plane.

pub mod capture_config;
pub mod detail;
pub mod error;
pub mod events;
pub mod rpc;
pub mod status;

pub use capture_config::CaptureConfig;

/// Control-surface ABI version reported by `get_status` (kept from the
/// removed `flowlens-abi` crate so the wire value never drifts).
pub const ABI_VERSION: u16 = 1;

/// MITM upstream source-port segment (`18100..=18199`). The WinDivert
/// redirect engine leaves packets whose *source* port is inside this range
/// untouched, so every upstream dial the service makes on behalf of an
/// intercepted flow must bind within it — otherwise the service's own
/// connections are redirected back into its own MITM listener and a
/// capture self-loop forms. Shared here so the redirect side (filter +
/// rewrite) and the dial side cannot drift apart.
pub const UPSTREAM_SOURCE_PORTS: (u16, u16) = (18100, 18199);

/// Shared flow-origin map: client `SocketAddr` -> original server
/// `SocketAddr`. The WinDivert redirect layer inserts an entry when a new
/// intercepted flow is redirected to the local MITM listener; the MITM
/// listens layer reads it to dial the original upstream `IP:port` instead of
/// guessing `SNI:443`. Entries are removed when the flow closes (FIN/RST) or
/// expires.
pub type FlowOrigins = std::sync::Arc<
    std::sync::Mutex<std::collections::HashMap<std::net::SocketAddr, std::net::SocketAddr>>,
>;

/// A fresh, empty [`FlowOrigins`] map (TUN and non-redirect paths).
pub fn empty_origins() -> FlowOrigins {
    std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()))
}

/// Canonicalize a client endpoint for lookups shared between the redirect
/// layer and the MITM listener: IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`)
/// collapse to IPv4 and the IPv6 scope/flowinfo fields are stripped so the
/// same client yields the same key regardless of which side observed it.
pub fn normalize_client_addr(addr: std::net::SocketAddr) -> std::net::SocketAddr {
    match addr {
        std::net::SocketAddr::V4(_) => addr,
        std::net::SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => std::net::SocketAddr::V4(std::net::SocketAddrV4::new(v4, v6.port())),
            None => std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
                *v6.ip(),
                v6.port(),
                0,
                0,
            )),
        },
    }
}

/// Well-known control-plane method names (JSON-RPC 2.0, DEVELOPMENT_PLAN.md
/// §9.1). Kept as constants so service and clients cannot drift apart.
pub mod methods {
    /// Liveness probe: `{} -> {"pong": true, "now_micros": i64}`.
    pub const PING: &str = "ping";
    /// Service/engine status: `{} -> ServiceStatus`.
    pub const GET_STATUS: &str = "get_status";
    /// Clean shutdown request: `{} -> {"accepted": true}`. M0-only escape
    /// hatch for the console-run service; the SCM path arrives in M1.
    pub const SHUTDOWN: &str = "shutdown";

    /// Start capture: `{mode?, device?, filter?, script?} -> {engine}`.
    pub const CAPTURE_START: &str = "capture_start";
    /// Stop capture: `{} -> {stopped: bool}`.
    pub const CAPTURE_STOP: &str = "capture_stop";
    /// Capture counters: `{} -> CaptureStats`.
    pub const GET_STATS: &str = "get_stats";
    /// Subscribe to the live event stream: `{} -> {"subscribed": true}`.
    /// Events then arrive as notifications with method [`EVENT_NOTIFICATION`].
    pub const SUBSCRIBE: &str = "subscribe";
    /// Server → client notification method carrying a `TrafficEvent`.
    pub const EVENT_NOTIFICATION: &str = "traffic-event";
    /// List correlated sessions: `{offset?, limit?, host?, method?, status?}`
    /// `-> SessionPage` (newest session first, M2 in-memory implementation).
    pub const LIST_SESSIONS: &str = "list_sessions";
    /// Page one slice of an offloaded body (M4 BlobRef): `{store_id,
    /// offset, len, page_offset?, page_len?}` -> `{data_hex, page_offset,
    /// page_len, total_len}`.
    pub const BLOB_READ: &str = "blob_read";
    /// Full detail of one session (M5 plan §6.3): `{session_id}` ->
    /// `SessionDetail` (summary + process + every transaction with the
    /// 23-field model, headers, bodies and replay history).
    pub const GET_SESSION_DETAIL: &str = "get_session_detail";

    // ---------------- M6: rules / BREAK / replay ----------------
    /// List rules with hit counters: `{} -> {rules, filtered_count,
    /// profile, profiles}`.
    pub const RULES_LIST: &str = "rules_list";
    /// Add a rule (id assigned by the engine): `{rule} -> {rule}`.
    pub const RULES_ADD: &str = "rules_add";
    /// Replace a rule by id (hot reload): `{rule} -> {updated}`.
    pub const RULES_UPDATE: &str = "rules_update";
    /// Remove a rule by id: `{id} -> {removed}`.
    pub const RULES_REMOVE: &str = "rules_remove";
    /// Enable/disable a rule by id: `{id, enabled} -> {updated}`.
    pub const RULES_SET_ENABLED: &str = "rules_set_enabled";
    /// Rule profiles: `{} -> {profiles, current}`.
    pub const RULES_PROFILES_LIST: &str = "rules_profiles_list";
    /// Switch the active rule profile: `{name} -> {profiles, current}`.
    pub const RULES_PROFILES_SELECT: &str = "rules_profiles_select";
    /// Create an empty profile and make it current: `{name} -> {profiles,
    /// current}`.
    pub const RULES_PROFILES_CREATE: &str = "rules_profiles_create";
    /// Rename a profile: `{from, to} -> {profiles, current}`.
    pub const RULES_PROFILES_RENAME: &str = "rules_profiles_rename";
    /// Delete a profile (the last one cannot be removed): `{name} ->
    /// {profiles, current}`.
    pub const RULES_PROFILES_DELETE: &str = "rules_profiles_delete";
    /// Export every profile: `{} -> {version, current, profiles}`.
    pub const RULES_EXPORT: &str = "rules_export";
    /// Replace every profile from an exported payload: `{data} -> {profiles,
    /// current}`.
    pub const RULES_IMPORT: &str = "rules_import";
    /// BREAK: pause the event stream (rows hold): `{} -> {paused, held}`.
    pub const CAPTURE_PAUSE: &str = "capture_pause";
    /// Resume the stream and flush held rows: `{} -> {flushed}`.
    pub const CAPTURE_RESUME: &str = "capture_resume";
    /// Replay transactions (plan §10 单/批量/延迟): `{ids, delay_ms?,
    /// edits?, timeout_ms?} -> {accepted}`; results arrive as events and
    /// as `replay_history` entries on the source rows.
    pub const REPLAY_START: &str = "replay_start";

    // ---------------- local proxy fallback ----------------
    /// Local MITM proxy state: `{} -> {running, listen, ca_pem_path, ca_pem,
    /// ca_status}`. The CA is generated on first call when absent.
    pub const PROXY_STATUS: &str = "proxy_status";
    /// Trust the local CA: `{scope?} -> {status, store}`.
    pub const CA_INSTALL: &str = "ca_install";
    /// Remove the local CA from the trust stores: `{scope?} -> {removed, status}`.
    pub const CA_UNINSTALL: &str = "ca_uninstall";

    // ---------------- desktop shell lifecycle lease ----------------
    /// GUI lease: `{pid} -> {attached, ui_count}`. The service watches the
    /// registered process and shuts itself down when the last GUI exits —
    /// also when the GUI crashes — so backend and shell share one lifetime.
    pub const UI_ATTACH: &str = "ui_attach";
    /// Drop the lease early: `{pid} -> {detached, ui_count}`. Used by the
    /// shell's exit hook for a prompt shutdown before the process ends.
    pub const UI_DETACH: &str = "ui_detach";

    // ---------------- MCP endpoint status ----------------
    /// Live MCP status: `{} -> {enabled, clients, http, text}` — `clients`
    /// counts running `flowlens-mcp-bridge` processes (real client presence,
    /// not a stub), `text` is the localized status line for dialogs.
    pub const MCP_STATUS: &str = "mcp_status";
    /// Enable/disable the MCP tool surface: `{enabled} -> {enabled}`.
    /// Disabled = `tools/list` answers empty and `tools/call` is refused.
    pub const MCP_SET_ENABLED: &str = "mcp_set_enabled";

    // ---------------- capture diagnostics ----------------
    /// Capture completeness diagnostics: `{} -> {capture_config,
    /// capture_stats, exempt_names, engine, running}`. Local read-only.
    pub const DIAGNOSTICS: &str = "diagnostics";
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};

    #[test]
    fn normalize_client_addr_collapses_mapped_v6_and_strips_scope() {
        let v4 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 1), 51000));
        assert_eq!(normalize_client_addr(v4), v4);

        let mapped = SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001),
            51000,
            7,
            9,
        ));
        assert_eq!(normalize_client_addr(mapped), v4);

        let v6 = SocketAddr::V6(SocketAddrV6::new(
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
            443,
            5,
            123,
        ));
        let normalized = normalize_client_addr(v6);
        assert_eq!(
            normalized,
            SocketAddr::new(
                IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
                443
            )
        );
    }

    #[test]
    fn empty_origins_is_an_empty_shared_map() {
        let origins = empty_origins();
        assert!(origins.lock().unwrap().is_empty());
        let client = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345);
        let server = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443);
        origins.lock().unwrap().insert(client, server);
        let clone = origins.clone();
        assert_eq!(clone.lock().unwrap().get(&client), Some(&server));
    }
}
