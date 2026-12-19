//! Service main loop shared by console mode and SCM mode.

use crate::state::{pump_events, Handler, SvcState};
use flowlens_capture::{Clock, RawPacket, SystemClock};
use flowlens_ipc::server::serve_named_pipe;
use flowlens_ipc::IpcError;
use flowlens_ipc::PIPE_NAME;
use flowlens_types::status::EngineKind;
use std::future::Future;
use std::sync::Arc;
use tokio::sync::broadcast;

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

    tracing::info!(
        pipe = PIPE_NAME,
        engine = kind.as_str(),
        "flowlens service accepting control-plane connections"
    );
    let result = serve_named_pipe(PIPE_NAME, handler, notifications, shutdown).await;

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
