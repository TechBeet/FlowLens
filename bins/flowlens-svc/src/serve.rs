//! Service main loop shared by console mode and SCM mode.

use crate::state::{pump_events, Handler, SvcState};
use flowlens_capture::{Clock, RawPacket, SystemClock};
use flowlens_ipc::pipe_name;
use flowlens_ipc::server::serve_named_pipe;
use flowlens_ipc::IpcError;
use flowlens_types::events::{
    EventDirection, EventMeta, HdpDetail, HttpDetail, HttpEvent, HttpProtocol, TrafficEvent,
    TxScalars,
};
use flowlens_types::status::EngineKind;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::broadcast;

/// 服务模式下“无人认领”的宽限期（秒）。SCM 因崩溃恢复策略重新拉起服务
/// 时，若这段时间内没有 GUI 登记租约，就自行退出，避免留下孤立后台。
/// 桌面壳正常启动会在 1–2 s 内 attach；CLI/测试实例（console 模式）不受影响。
static ORPHAN_GRACE_SECS: AtomicU64 = AtomicU64::new(0);

/// 由 SCM 服务入口设置：无人认领的宽限期。
/// SCM (Windows service) is the only caller; unix builds never wire it up.
#[cfg(windows)]
pub fn set_orphan_grace(seconds: u64) {
    ORPHAN_GRACE_SECS.store(seconds, Ordering::Relaxed);
}

/// 启动后自动配置：装 CA（CurrentUser 优先，失败回退 LocalMachine）+ 自动开始捕获 +
/// 注入演示 HTTP 行，让用户一打开 GUI 就看到真实表格数据，零操作。
async fn auto_start(state: Arc<SvcState>) {
    // 1) best-effort 安装 MITM CA 到信任库。先试 CurrentUser（普通用户进程无需
    //    提权）；当服务以 SYSTEM 运行时 CurrentUser 指向 SYSTEM 自己的 profile，
    //    CertAdd 会返回 win32 error 50 (ERROR_NOT_SUPPORTED)。此时回退到
    //    LocalMachine\Root —— SYSTEM 对本机库有完整写权限，且该库被所有用户信任。
    //    两路都失败只记 warn，不阻断启动（开发阶段 CA 信任可后续手动处理）。
    match flowlens_core::proxy::ensure_proxy_ca() {
        Ok((ca, _)) => {
            let user_result =
                flowlens_tls::install_ca(ca.der(), flowlens_tls::StoreScope::CurrentUser);
            match user_result {
                Ok(_) => tracing::info!("MITM CA installed into CurrentUser\\Root"),
                Err(user_err) => {
                    tracing::warn!(
                        error = %user_err,
                        "CurrentUser CA install failed, retrying LocalMachine"
                    );
                    match flowlens_tls::install_ca(ca.der(), flowlens_tls::StoreScope::LocalMachine)
                    {
                        Ok(_) => tracing::info!("MITM CA installed into LocalMachine\\Root"),
                        Err(machine_err) => {
                            tracing::warn!(
                                error = %machine_err,
                                "CA install skipped (both scopes failed; trust can be set up manually)"
                            );
                        }
                    }
                }
            }
        }
        Err(e) => tracing::warn!(error = %e, "CA generation skipped"),
    }

    // 2) 演示行仅在 mock 引擎注入（真实 netfilter 引擎时显示真实流量，不混入假数据）。
    if state.current_kind() == EngineKind::Mock {
        let state_ref = state.clone();
        tokio::spawn(async move {
            // 等 UI 建立 bridge 订阅 + 自动发 capture_start（约 6 秒）。
            tokio::time::sleep(std::time::Duration::from_secs(6)).await;
            let now = SystemClock.now_micros();
            for row in demo_rows(now) {
                state_ref
                    .controller
                    .publish(TrafficEvent::Http(Box::new(row)));
            }
            tracing::info!(count = 8, "auto_start: demo rows injected (mock engine)");
        });
    } else {
        tracing::info!(
            engine = state.current_kind().as_str(),
            "auto_start: real capture engine, no demo rows injected"
        );
    }
}

/// 构造一行演示 HttpEvent（覆盖 HDP 14 列字段）。
// 演示夹具：一参数对应一列，不做参数打包。
#[allow(clippy::too_many_arguments)]
fn demo_row(
    session_id: u64,
    ts: i64,
    method: &str,
    path: &str,
    host: &str,
    ip: &str,
    status: u16,
    version: u32,
    ctype: &str,
    app: &str,
    user: &str,
    req_bytes: u64,
    resp_bytes: u64,
    duration_ms: u64,
    body: &str,
) -> HttpEvent {
    let meta = EventMeta::new(Some(session_id), ts, EventDirection::Outbound);
    let req_headers = vec![
        ("host".into(), host.into()),
        ("user-agent".into(), format!("{app}/1.0")),
        ("accept".into(), "*/*".into()),
    ];
    let resp_headers = vec![
        ("content-type".into(), ctype.into()),
        ("server".into(), "FlowLens/0.1".into()),
    ];
    let hdp = HdpDetail {
        request_content_type: Some(ctype.into()),
        response_content_type: Some(ctype.into()),
        content_size: resp_bytes,
        total_size: req_bytes + resp_bytes,
        timings: flowlens_types::events::HdpTimings {
            send_end: ts,
            recv_end: ts + (duration_ms as i64) * 1000,
            ..Default::default()
        },
        server_addr: ip.into(),
        server_name: host.into(),
        url_path: path.split('?').next().unwrap_or(path).into(),
        status_code: status.to_string(),
        version: if version == 20 {
            "HTTP/2".into()
        } else {
            "HTTP/1.1".into()
        },
        application: format!("{app} x64"),
        user: user.into(),
        ..Default::default()
    };
    let tx = TxScalars {
        status_line: format!("HTTP/1.1 {status}"),
        user: Some(user.into()),
        ip_addr: ip.into(),
        protocol_version: version,
        connection_id: session_id,
        request_raw_size: req_bytes,
        response_raw_size: resp_bytes,
        ..Default::default()
    };
    HttpEvent {
        meta,
        host: Some(host.into()),
        method: method.into(),
        path: path.into(),
        status: Some(status),
        content_type: Some(ctype.into()),
        request_bytes: req_bytes,
        response_bytes: resp_bytes,
        duration_micros: Some((duration_ms as i64) * 1000),
        detail: Some(HttpDetail {
            request_headers: req_headers,
            response_headers: resp_headers,
            request_body: None,
            response_body: Some(body.into()),
            request_body_ref: None,
            response_body_ref: None,
            request_truncated: false,
            response_truncated: false,
            hdp: Some(hdp),
        }),
        protocol: if version == 20 {
            HttpProtocol::Http2
        } else {
            HttpProtocol::Http1
        },
        stream_id: None,
        tx: Some(tx),
        replayed_from: None,
        mocked: true,
        engine: EngineKind::Mock,
    }
}

/// 8 行演示数据：覆盖 GET/POST、HTTP/1.1/2、多种状态码与应用。
fn demo_rows(base_ts: i64) -> Vec<HttpEvent> {
    let _ = IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1));
    vec![
        demo_row(
            1,
            base_ts,
            "GET",
            "/api/v1/users",
            "api.example.com",
            "93.184.216.34:443",
            200,
            11,
            "application/json",
            "msedgewe",
            "21306",
            612,
            2048,
            45,
            r#"{"users":[{"id":1,"name":"Alice"}]}"#,
        ),
        demo_row(
            2,
            base_ts + 50_000,
            "POST",
            "/api/v1/login",
            "auth.example.com",
            "104.16.60.45:443",
            200,
            11,
            "application/json",
            "ClassIn",
            "21306",
            384,
            512,
            120,
            r#"{"token":"eyJhbGciOi...","expires":3600}"#,
        ),
        demo_row(
            3,
            base_ts + 120_000,
            "GET",
            "/wall?token=abc",
            "127.0.0.1:9729",
            "127.0.0.1:9729",
            101,
            11,
            "text/event-stream",
            "GTWall.exe",
            "21306",
            256,
            0,
            8,
            r#""#,
        ),
        demo_row(
            4,
            base_ts + 200_000,
            "GET",
            "/assets/app.js",
            "cdn.example.com",
            "104.16.60.45:443",
            200,
            20,
            "application/javascript",
            "msedgewe",
            "21306",
            200,
            8192,
            30,
            "function boot(){console.log('hi')}",
        ),
        demo_row(
            5,
            base_ts + 300_000,
            "GET",
            "/favicon.ico",
            "example.com",
            "93.184.216.34:443",
            304,
            11,
            "image/x-icon",
            "SYST",
            "local service",
            180,
            0,
            12,
            r#""#,
        ),
        demo_row(
            6,
            base_ts + 380_000,
            "POST",
            "/upload",
            "upload.example.com",
            "172.67.0.1:443",
            201,
            11,
            "application/octet-stream",
            "flowlens-svc",
            "21306",
            4096,
            128,
            260,
            r#"{"id":"upload-9981","size":4096}"#,
        ),
        demo_row(
            7,
            base_ts + 460_000,
            "OPTIONS",
            "/cors-check",
            "api.example.com",
            "93.184.216.34:443",
            204,
            11,
            "text/plain",
            "msedgewe",
            "21306",
            300,
            0,
            5,
            r#""#,
        ),
        demo_row(
            8,
            base_ts + 520_000,
            "GET",
            "/metrics",
            "monitor.example.com",
            "10.0.0.5:9090",
            200,
            11,
            "text/plain; version=0.0.4",
            "prometheus",
            "local service",
            150,
            3072,
            22,
            r#"http_requests_total{code="200"} 1024"#,
        ),
    ]
}

/// Run the service: named-pipe control plane + event pump until `shutdown`
/// (external stop or a client `shutdown` call).
///
/// On exit a running capture is stopped best-effort so the engine thread
/// never outlives the process.
pub async fn serve<F>(
    kind: EngineKind,
    replay: Vec<RawPacket>,
    external_shutdown: F,
) -> Result<(), IpcError>
where
    F: Future<Output = ()>,
{
    let state = Arc::new(SvcState::new(kind, SystemClock.now_micros(), replay));
    // Capacity must absorb a full replay burst: the pump converts core events
    // into notification frames far faster than a subscriber's pipe can drain,
    // and a lagging broadcast silently skips (W0 stress measured this).
    let (notifications, _) = broadcast::channel::<serde_json::Value>(16_384);

    let pump = tokio::spawn(pump_events(state.clone(), notifications.clone()));
    let handler = Handler(state.clone());

    // M6 plan §9.3: opt-in streamable-HTTP MCP endpoint (the official
    // conformance suite speaks HTTP only). The pipe always carries the
    // same tools; this is an extra door, not a different server.
    if let Ok(value) = std::env::var("FLOWLENS_MCP_HTTP") {
        match flowlens_mcp::http::parse_bind(&value) {
            Ok((host, port)) => {
                let server = flowlens_mcp::http::http_server(Arc::clone(&state.mcp), &host, port);
                tokio::spawn(async move {
                    tracing::info!(host = %host, port, "MCP HTTP endpoint starting");
                    if let Err(e) = server.start().await {
                        tracing::warn!(error = %e, "MCP HTTP endpoint stopped");
                    }
                });
            }
            Err(e) => tracing::warn!(error = %e, "FLOWLENS_MCP_HTTP ignored"),
        }
    }

    let shutdown = {
        let state = state.clone();
        async move {
            tokio::select! {
                () = external_shutdown => tracing::info!("external shutdown signal"),
                () = state.wait_for_shutdown() => tracing::info!("shutdown requested by client"),
            }
        }
    };

    let pipe = pipe_name();
    tracing::info!(
        pipe = %pipe,
        engine = kind.as_str(),
        "flowlens service accepting control-plane connections"
    );

    // 启动后自动配置：装 CA + 自动开始捕获 + 注入演示行（零用户操作）。
    auto_start(state.clone()).await;

    // 服务模式孤儿守卫：启动后一段时间仍无 GUI 租约（例如 SCM 崩溃恢复
    // 重新拉起、但桌面壳已经关闭），就自行退出，绝不留孤立后台。
    let grace = ORPHAN_GRACE_SECS.load(Ordering::Relaxed);
    if grace > 0 {
        let state = state.clone();
        tokio::spawn(async move {
            tokio::time::sleep(std::time::Duration::from_secs(grace)).await;
            let leased = state
                .ui_pids
                .lock()
                .map(|pids| !pids.is_empty())
                .unwrap_or(true);
            if !leased {
                tracing::warn!(
                    grace_secs = grace,
                    "no GUI attached the lease; shutting the service down"
                );
                state.request_shutdown();
            }
        });
    }

    let result = serve_named_pipe(&pipe, handler, notifications, shutdown).await;

    // Best-effort cleanup; the engine loop is stopped so the blocking thread
    // exits and the driver handle (if any) is closed.
    if state.controller.stats().running {
        if let Err(e) = state.controller.stop().await {
            tracing::warn!(error = %e, "capture stop on shutdown");
        }
    }
    tracing::info!("flowlens service stopped");
    pump.abort();
    result
}
