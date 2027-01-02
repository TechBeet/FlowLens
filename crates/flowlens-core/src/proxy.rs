//! MITM proxy capture helpers (used by the netfilter capture path):
//! CA lifecycle helpers and the conversion from decrypted proxy
//! transactions to the shared [`TrafficEvent`] model.
//!
//! The proxy itself lives in `flowlens-tls`; this module only prepares the
//! CA/policy/settings and maps [`flowlens_tls::HttpTransaction`] into the
//! 23-field HTTP event so every table column (duration, size, speed, IP,
//! process, user, …) is populated exactly like the packet path.

use std::net::{SocketAddr, SocketAddrV4, SocketAddrV6};
use std::path::PathBuf;
use std::sync::Arc;

use flowlens_capture::Clock;
use flowlens_tls::{
    CaKeyAlgorithm, CertificateAuthority, DomainPolicy, HttpTransaction, ServerConfigCache,
};
use flowlens_types::events::{
    Arch, ContentBlock, EventDirection, EventMeta, HdpDetail, HdpTimings, HttpDetail, HttpEvent,
    HttpProtocol, NetEndpoint, ProcessInfo, TlsEvent, TlsHandshakeKind, TxScalars,
};
use flowlens_types::status::EngineKind;

/// Listen address + CA location for one proxy capture.
#[derive(Debug, Clone)]
pub struct ProxyCaptureConfig {
    pub listen: SocketAddr,
}

impl Default for ProxyCaptureConfig {
    fn default() -> Self {
        let listen = std::env::var("FLOWLENS_PROXY_LISTEN")
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 18080)));
        Self { listen }
    }
}

/// What the control plane reports after a proxy capture started.
#[derive(Debug, Clone)]
pub struct ProxyInfo {
    pub listen: SocketAddr,
    pub ca_pem_path: PathBuf,
}

/// Where the local proxy CA lives: `%ProgramData%\FlowLens\ca`, overridable
/// through `FLOWLENS_CA_DIR`.
///
/// 必须是单一固定路径——服务（LocalSystem）与 GUI（用户）进程都要解析到
/// 同一目录。若按 `LOCALAPPDATA` 分叉，MITM 签发用一张 CA、信任安装用
/// 另一张，所有客户端握手失败、流量全部直通（历史 bug：根存储残留两张
/// 死证书）。
pub fn proxy_ca_dir() -> PathBuf {
    if let Ok(value) = std::env::var("FLOWLENS_CA_DIR") {
        if !value.trim().is_empty() {
            return PathBuf::from(value);
        }
    }
    flowlens_tls::default_ca_dir()
}

/// Load the persisted local CA, generating and saving it on first use.
/// Also exports `flowlens-ca.pem` beside it for manual trust install.
pub fn ensure_proxy_ca() -> Result<(Arc<CertificateAuthority>, PathBuf), String> {
    let dir = proxy_ca_dir();
    let ca = match flowlens_tls::load_ca(&dir) {
        Ok(ca) => ca,
        Err(_) => {
            let ca = CertificateAuthority::generate("FlowLens Local CA", CaKeyAlgorithm::Rsa2048)
                .map_err(|e| format!("generate CA: {e}"))?;
            flowlens_tls::save_ca(&dir, &ca, CaKeyAlgorithm::Rsa2048)
                .map_err(|e| format!("save CA to {}: {e}", dir.display()))?;
            ca
        }
    };
    let pem_path = dir.join("flowlens-ca.pem");
    ca.export_pem(&pem_path)
        .map_err(|e| format!("export CA PEM: {e}"))?;
    Ok((Arc::new(ca), pem_path))
}

/// Default intercept-all policy used by the proxy capture mode.
pub fn proxy_policy() -> DomainPolicy {
    DomainPolicy::intercept_all()
}

/// Fresh per-SNI config cache for one proxy capture.
pub fn proxy_server_cache() -> Arc<std::sync::Mutex<ServerConfigCache>> {
    Arc::new(std::sync::Mutex::new(ServerConfigCache::default()))
}

/// A failed/undecrypted HTTPS attempt (HDP shows these as `isError` rows
/// plus the "HTTPS ... was not decrypted" banner).
pub fn http_error_event(
    sni: Option<String>,
    error: String,
    kind: EngineKind,
    process: Option<ProcessInfo>,
) -> HttpEvent {
    let now = flowlens_capture::SystemClock.now_micros();
    let host = sni.clone();
    let application = process
        .as_ref()
        .map(|p| {
            let arch = match p.arch {
                Arch::X86 => " x86",
                Arch::X64 => " x64",
                Arch::Arm64 => " arm64",
                Arch::Unknown => "",
            };
            format!("{}{arch}", p.name)
        })
        .unwrap_or_default();
    let user = process.as_ref().and_then(|p| {
        p.user_name.clone().or_else(|| {
            p.user_sid
                .as_deref()
                .and_then(|sid| sid.rsplit('-').next())
                .map(str::to_string)
        })
    });
    let hdp = HdpDetail {
        server_name: host.clone().unwrap_or_default(),
        application,
        user: user.clone().unwrap_or_default(),
        is_error: true,
        error: Some(error.clone()),
        ..Default::default()
    };
    let scalars = TxScalars {
        status_line: String::new(),
        user,
        ip_addr: String::new(),
        is_64bit: false,
        is_client: true,
        timings: "0:0:0:0:0:0".into(),
        request_raw_size: 0,
        request_unzip_size: 0,
        response_raw_size: 0,
        response_unzip_size: 0,
        protocol_version: 0,
        connection_id: 0,
        stream_id: 0,
        negotiated_alpn: None,
        is_grpc: false,
        grpc_service: None,
        grpc_method: None,
        grpc_status: None,
        grpc_message: None,
        grpc_encoding: None,
        grpc_accept_encoding: None,
        request_message_count: 0,
        response_message_count: 0,
    };
    let mut meta = EventMeta::new(None, now, EventDirection::Outbound);
    meta.process = process;
    HttpEvent {
        meta,
        host,
        method: String::new(),
        path: String::new(),
        status: None,
        content_type: None,
        request_bytes: 0,
        response_bytes: 0,
        duration_micros: None,
        detail: Some(HttpDetail {
            request_headers: Vec::new(),
            response_headers: Vec::new(),
            request_body: None,
            response_body: None,
            request_body_ref: None,
            response_body_ref: None,
            request_truncated: false,
            response_truncated: false,
            hdp: Some(hdp),
        }),
        protocol: HttpProtocol::Http1,
        stream_id: None,
        tx: Some(scalars),
        replayed_from: None,
        mocked: false,
        engine: kind,
    }
}

/// Build the `HttpEvent` for one decrypted proxy transaction.
pub fn http_event_from_proxy(
    tx: &HttpTransaction,
    session_id: u64,
    process: Option<ProcessInfo>,
    engine: EngineKind,
    now_micros: i64,
) -> HttpEvent {
    let host = tx.host.clone().or_else(|| tx.sni.clone());
    let content_type = tx
        .response_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("content-type"))
        .map(|(_, v)| v.clone());
    let server_ip = tx.server.map(|s| s.ip().to_string()).unwrap_or_default();
    let status = tx.status;
    let duration_micros = tx.duration_micros;
    let recv_ms = duration_micros.unwrap_or(0).max(0) as u64 / 1000;
    let proto_num = match tx.extras.protocol_version {
        10 | 11 | 20 => tx.extras.protocol_version,
        _ => 11,
    };
    let version_text = match proto_num {
        20 => "HTTP/2",
        10 => "HTTP/1.0",
        _ => "HTTP/1.1",
    };
    let timestamp = if tx.timestamp_micros > 0 {
        tx.timestamp_micros
    } else {
        now_micros
    };
    let end = timestamp.saturating_add(duration_micros.unwrap_or(0).max(0));
    let timings_detail = if tx.extras.timings != HdpTimings::default() {
        tx.extras.timings
    } else {
        HdpTimings {
            con_start: 0,
            con_end: 0,
            send_start: timestamp,
            send_end: timestamp,
            recv_start: if duration_micros.is_some() {
                timestamp
            } else {
                0
            },
            recv_end: if duration_micros.is_some() { end } else { 0 },
        }
    };
    let timings = format!("0:0:0:0:0:{recv_ms}");
    let status_line = match status {
        Some(code) => format!("{version_text} {code}"),
        None => String::new(),
    };

    let user = process.as_ref().and_then(|p| {
        p.user_name.clone().or_else(|| {
            p.user_sid
                .as_deref()
                .and_then(|sid| sid.rsplit('-').next())
                .map(str::to_string)
        })
    });
    let application = process
        .as_ref()
        .map(|p| {
            let arch = match p.arch {
                Arch::X86 => " x86",
                Arch::X64 => " x64",
                Arch::Arm64 => " arm64",
                Arch::Unknown => "",
            };
            format!("{}{arch}", p.name)
        })
        .unwrap_or_default();
    let server_addr = tx
        .server
        .map(|s| s.to_string())
        .unwrap_or_else(|| server_ip.clone());
    let (url_path, extra_info) = match tx.path.split_once('?') {
        Some((p, q)) => (p.to_string(), format!("?{q}")),
        None => (tx.path.clone(), String::new()),
    };
    let legacy_extras = tx.extras.protocol_version == 0;
    let req_content_raw = if legacy_extras {
        tx.request_unzip_size
    } else {
        tx.extras.request_content_raw_size
    };
    let resp_content_raw = if legacy_extras {
        tx.response_unzip_size
    } else {
        tx.extras.response_content_raw_size
    };
    let content_size = req_content_raw + resp_content_raw;
    let total_size = tx.request_bytes + tx.response_bytes;
    let mut request_content = tx.extras.request_content.clone();
    if request_content.is_empty() {
        if let Some(body) = &tx.request_body {
            if !body.is_empty() {
                request_content.push(ContentBlock {
                    content: body.clone(),
                    is_text: true,
                    payload_decoded: true,
                    timing_micros: timestamp,
                    ..Default::default()
                });
            }
        }
    }
    let mut response_content = tx.extras.response_content.clone();
    if response_content.is_empty() {
        if let Some(body) = &tx.response_body {
            if !body.is_empty() {
                response_content.push(ContentBlock {
                    content: body.clone(),
                    is_text: true,
                    payload_decoded: true,
                    timing_micros: end,
                    ..Default::default()
                });
            }
        }
    }
    let is_grpc = tx.extras.is_grpc;
    let (grpc_service, grpc_method) = if is_grpc {
        flowlens_parse::split_grpc_path(&tx.path)
    } else {
        (None, None)
    };
    let grpc_status = tx
        .response_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("grpc-status"))
        .map(|(_, v)| v.clone());
    let grpc_message = tx
        .response_headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case("grpc-message"))
        .map(|(_, v)| v.clone());
    let hdp = HdpDetail {
        request_header_raw: tx.extras.request_header_raw.clone(),
        response_header_raw: tx.extras.response_header_raw.clone(),
        request_metadata_raw: tx.extras.request_metadata_raw.clone(),
        response_metadata_raw: tx.extras.response_metadata_raw.clone(),
        request_content_type: tx.extras.request_content_type.clone(),
        response_content_type: tx.extras.response_content_type.clone(),
        request_content,
        response_content,
        request_web_socket_bytes_on_wire: tx.extras.request_web_socket_bytes_on_wire,
        response_web_socket_bytes_on_wire: tx.extras.response_web_socket_bytes_on_wire,
        sse_events: tx.extras.sse_events.clone(),
        sse_total_events: tx.extras.sse_total_events,
        sse_captured_bytes: tx.extras.sse_captured_bytes,
        sse_last_event_id: tx.extras.sse_last_event_id.clone(),
        sse_completion_reason: tx.extras.sse_completion_reason.clone(),
        sse_ended_cleanly: tx.extras.sse_ended_cleanly,
        sse_was_truncated: tx.extras.sse_was_truncated,
        sse_summary_received: tx.extras.sse_summary_received,
        sse_final_response_state_received: tx.extras.sse_final_response_state_received,
        is_websocket: tx.extras.is_websocket,
        is_sse: tx.extras.is_sse,
        is_grpc,
        content_size,
        total_size,
        total_sent_size: tx.request_bytes,
        total_recv_size: tx.response_bytes,
        timings: timings_detail,
        server_addr,
        server_name: host.clone().unwrap_or_default(),
        url_path,
        extra_info,
        status_code: status.map(|c| c.to_string()).unwrap_or_default(),
        version: if status.is_some() || tx.method.is_empty() {
            version_text.to_string()
        } else {
            String::new()
        },
        application,
        user: user.clone().unwrap_or_default(),
        // 红色只留给真实错误（连接失败/握手失败，走 error_event 路径）与
        // 5xx（UI 层判定）。尚无响应的行——进行中、或被旁路的未解密连接——
        // 保持中性显示，与 HDP 的 "—" 风格一致，不再整片飘红。
        is_error: tx.extras.error.is_some(),
        error: tx.extras.error.clone(),
    };

    let scalars = TxScalars {
        status_line,
        user,
        ip_addr: server_ip,
        is_64bit: matches!(
            process.as_ref().map(|p| p.arch),
            Some(Arch::X64 | Arch::Arm64)
        ),
        is_client: true,
        timings,
        request_raw_size: tx.request_bytes,
        request_unzip_size: tx.request_unzip_size,
        response_raw_size: tx.response_bytes,
        response_unzip_size: tx.response_unzip_size,
        protocol_version: proto_num,
        connection_id: session_id,
        stream_id: tx.extras.stream_id,
        negotiated_alpn: Some(if proto_num == 20 {
            "h2".to_string()
        } else {
            "http/1.1".to_string()
        }),
        is_grpc,
        grpc_service,
        grpc_method,
        grpc_status,
        grpc_message,
        grpc_encoding: None,
        grpc_accept_encoding: None,
        request_message_count: tx.extras.request_content.len() as u32,
        response_message_count: tx.extras.response_content.len() as u32,
    };
    let mut meta = EventMeta::new(Some(session_id), timestamp, EventDirection::Outbound);
    meta.process = process;
    HttpEvent {
        meta,
        host,
        method: tx.method.clone(),
        path: tx.path.clone(),
        status,
        content_type,
        request_bytes: tx.request_bytes,
        response_bytes: tx.response_bytes,
        duration_micros,
        detail: Some(HttpDetail {
            request_headers: tx.request_headers.clone(),
            response_headers: tx.response_headers.clone(),
            request_body: tx.request_body.clone(),
            response_body: tx.response_body.clone(),
            request_body_ref: None,
            response_body_ref: None,
            request_truncated: false,
            response_truncated: false,
            hdp: Some(hdp),
        }),
        protocol: if proto_num == 20 {
            HttpProtocol::Http2
        } else {
            HttpProtocol::Http1
        },
        stream_id: if tx.extras.stream_id > 0 {
            Some(tx.extras.stream_id)
        } else {
            None
        },
        tx: Some(scalars),
        replayed_from: None,
        mocked: false,
        engine,
    }
}

/// The TLS row emitted when the proxy handles an HTTPS connection: it
/// feeds the UI's TLS-host set so `https://` URLs render with the right
/// scheme (and shows the SNI in the table). `decrypted` distinguishes a
/// real MITM interception from a passthrough relay (HDP lists both; the
/// passthrough ones simply stay undecrypted).
pub fn tls_event_for_proxy(
    sni: Option<String>,
    process: Option<ProcessInfo>,
    timestamp_micros: i64,
    engine: EngineKind,
    decrypted: bool,
) -> TlsEvent {
    let mut meta = EventMeta::new(None, timestamp_micros, EventDirection::Outbound);
    meta.process = process;
    TlsEvent {
        meta,
        handshake: TlsHandshakeKind::ClientHello,
        sni,
        alpn: Some("http/1.1".into()),
        cipher: None,
        version: None,
        decrypted,
        engine,
    }
}

/// SocketAddr -> wire endpoint.
pub fn endpoint_of(addr: SocketAddr) -> NetEndpoint {
    NetEndpoint {
        ip: addr.ip(),
        port: addr.port(),
    }
}

/// Resolve the client process of a local proxy connection from the
/// owner-PID table (the browser/curl connecting to the proxy port).
///
/// The transparent WinDivert mode binds the MITM listener on the
/// IPv6-unspecified address (`[::]:18080`, dual-stack), so `accept()`
/// reports an IPv4 client as a V4-mapped IPv6 peer (`::ffff:a.b.c.d`)
/// while the owner table stores it in the V4 family — it is mapped back
/// here. A genuine V6 client passes through as V6 (scope/flowinfo
/// stripped; table rows compare IP+port only) against the AF_INET6 tier.
pub fn resolve_proxy_process(
    resolver: &mut flowlens_procattr::ProcResolver,
    client: Option<SocketAddr>,
    listen: SocketAddr,
) -> Option<ProcessInfo> {
    let client = client?;
    let client = match client {
        SocketAddr::V4(_) => client,
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddr::V4(SocketAddrV4::new(v4, v6.port())),
            None => SocketAddr::V6(SocketAddrV6::new(*v6.ip(), v6.port(), 0, 0)),
        },
    };
    // The server side stays in V4 form (a V6 wildcard listen normalizes to
    // `0.0.0.0:<port>`): the exact-port and client-local tiers key on the
    // port or the client alone, and V4 proxy-mode rows compare directly.
    let server = match listen {
        SocketAddr::V4(_) => listen,
        SocketAddr::V6(v6) => SocketAddr::V4(SocketAddrV4::new(
            std::net::Ipv4Addr::UNSPECIFIED,
            v6.port(),
        )),
    };
    resolver.resolve_local(client, server)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_tx() -> HttpTransaction {
        HttpTransaction {
            sni: Some("api.example.com".into()),
            method: "GET".into(),
            path: "/v1/items".into(),
            host: Some("api.example.com".into()),
            status: Some(200),
            request_headers: vec![("host".into(), "api.example.com".into())],
            response_headers: vec![("content-type".into(), "application/json".into())],
            request_body: None,
            response_body: Some("{\"ok\":true}".into()),
            client: Some("127.0.0.1:51000".parse().unwrap()),
            server: Some("93.184.216.34:443".parse().unwrap()),
            timestamp_micros: 1_000,
            duration_micros: Some(2_500),
            request_bytes: 100,
            response_bytes: 300,
            request_unzip_size: 100,
            response_unzip_size: 300,
            extras: flowlens_tls::TxExtras::default(),
        }
    }

    #[test]
    fn proxy_transaction_maps_to_a_full_http_event() {
        let tx = sample_tx();
        let ev = http_event_from_proxy(
            &tx,
            7,
            Some(ProcessInfo {
                pid: 42,
                name: "curl.exe".into(),
                exe_path: None,
                user_sid: Some("S-1-5-21-1-2-3-1001".into()),
                user_name: Some("21306".into()),
                arch: Arch::X64,
                match_quality: flowlens_types::events::MatchQuality::Exact,
            }),
            EngineKind::WinDivert,
            9_999,
        );
        assert_eq!(ev.host.as_deref(), Some("api.example.com"));
        assert_eq!(ev.status, Some(200));
        assert_eq!(ev.content_type.as_deref(), Some("application/json"));
        assert_eq!(ev.request_bytes, 100);
        assert_eq!(ev.response_bytes, 300);
        assert_eq!(ev.duration_micros, Some(2_500));
        assert_eq!(ev.engine, EngineKind::WinDivert);
        let tx_scalars = ev.tx.expect("scalars");
        assert_eq!(tx_scalars.ip_addr, "93.184.216.34");
        assert_eq!(tx_scalars.user.as_deref(), Some("21306"));
        assert!(tx_scalars.is_64bit);
        assert_eq!(tx_scalars.timings, "0:0:0:0:0:2");
        let detail = ev.detail.expect("detail");
        assert_eq!(detail.request_headers.len(), 1);
        assert_eq!(detail.response_body.as_deref(), Some("{\"ok\":true}"));
        let hdp = detail.hdp.expect("hdp extras");
        assert_eq!(hdp.server_addr, "93.184.216.34:443");
        assert_eq!(hdp.server_name, "api.example.com");
        assert_eq!(hdp.url_path, "/v1/items");
        assert_eq!(hdp.extra_info, "");
        assert_eq!(hdp.status_code, "200");
        assert_eq!(hdp.version, "HTTP/1.1");
        assert_eq!(hdp.application, "curl.exe x64");
        assert_eq!(hdp.user, "21306");
        assert_eq!(hdp.content_size, 400);
        assert_eq!(hdp.total_size, 400);
        assert_eq!(hdp.response_content.len(), 1);
    }

    /// The transparent WinDivert mode binds the MITM listener on
    /// `[::]:18080` (dual-stack), so `accept()` reports an IPv4 client as
    /// a V4-mapped IPv6 peer (`::ffff:a.b.c.d`); the owner-table tiers
    /// are V4. Both sides must normalize instead of short-circuiting to
    /// `None` — that regression left application and user empty on every
    /// transparent-mode event.
    #[test]
    fn transparent_v6_listener_still_attributes_the_client() {
        let mut resolver = flowlens_procattr::ProcResolver::default();
        let mapped: std::net::Ipv6Addr = "::ffff:192.0.2.10".parse().expect("v4-mapped");
        let client = SocketAddr::new(std::net::IpAddr::V6(mapped), 51000);
        let proxy_side = std::net::SocketAddrV4::new(std::net::Ipv4Addr::UNSPECIFIED, 18080);
        resolver.seed_row(flowlens_procattr::TcpConnection::new(
            std::net::SocketAddrV4::new(std::net::Ipv4Addr::new(192, 0, 2, 10), 51000),
            proxy_side,
            std::process::id(),
        ));
        let listen: SocketAddr = "[::]:18080".parse().expect("v6 listen");
        let process = resolve_proxy_process(&mut resolver, Some(client), listen);
        assert!(
            process.is_some(),
            "V4-mapped client on a V6-unspecified listen must reach the owner table"
        );
    }

    /// A genuine (non-mapped) V6 client must not short-circuit before the
    /// owner-table lookup: it flows through as V6 against the AF_INET6
    /// table tier (regression guard for the IPv6 attribution gap).
    #[test]
    fn genuine_v6_client_reaches_the_owner_table_lookup() {
        let mut resolver = flowlens_procattr::ProcResolver::default();
        let client: SocketAddr = "[2001:db8::5]:51000".parse().expect("v6 client");
        let listen: SocketAddr = "[::]:18080".parse().expect("v6 listen");
        resolver.seed_row(flowlens_procattr::TcpConnection::new(
            client,
            SocketAddrV4::new(std::net::Ipv4Addr::UNSPECIFIED, 18080),
            std::process::id(),
        ));
        let process = resolve_proxy_process(&mut resolver, Some(client), listen);
        assert!(
            process.is_some(),
            "V6 client must attribute through the owner-table tiers"
        );
    }

    #[test]
    fn http_error_event_is_a_grey_undecrypted_error_row() {
        let ev = http_error_event(
            Some("localhost".into()),
            "client handshake: bad cert".into(),
            EngineKind::WinDivert,
            Some(ProcessInfo {
                pid: 7,
                name: "curl.exe".into(),
                exe_path: None,
                user_sid: Some("S-1-5-21-1-2-3-1001".into()),
                user_name: Some("21306".into()),
                arch: Arch::X64,
                match_quality: flowlens_types::events::MatchQuality::Exact,
            }),
        );
        assert_eq!(ev.host.as_deref(), Some("localhost"));
        assert_eq!(ev.engine, EngineKind::WinDivert);
        assert_eq!(ev.request_bytes, 0);
        assert_eq!(ev.response_bytes, 0);
        assert_eq!(ev.meta.session_id, None, "the pump assigns the session id");
        let detail = ev.detail.expect("detail");
        let hdp = detail.hdp.expect("hdp extras");
        assert!(hdp.is_error);
        assert_eq!(hdp.error.as_deref(), Some("client handshake: bad cert"));
        assert_eq!(hdp.server_name, "localhost");
        assert_eq!(hdp.application, "curl.exe x64");
    }

    #[test]
    fn tls_event_marks_the_sni_as_decrypted() {
        let ev = tls_event_for_proxy(
            Some("api.example.com".into()),
            None,
            5,
            EngineKind::WinDivert,
            true,
        );
        assert_eq!(ev.sni.as_deref(), Some("api.example.com"));
        assert!(ev.decrypted);
        let relay = tls_event_for_proxy(
            Some("api.example.com".into()),
            None,
            6,
            EngineKind::WinDivert,
            false,
        );
        assert!(!relay.decrypted, "passthrough rows stay undecrypted");
    }
}
