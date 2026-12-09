//! `flowlens-mcp-server` — named-pipe MCP server binary.
//!
//! Equivalent to the UI-side `CMcpUiService` pipe listener
//! (reverse-engineering §1.1 / §11.1): binds `\\.\pipe\HttpDebuggerMcp`
//! and serves `McpServer` per client connection.
//!
//! Single-instance enforcement uses `Local\HttpDebuggerSingleInstance`
//! (§1.1 / §11.1).

use std::sync::Arc;

use flowlens_core::event_bus::BroadcastEventBus;
use flowlens_core::session_store::RingStore;
use flowlens_engine::session_aggregator::SessionAggregator;
use flowlens_mcp::named_pipe::{single_instance::SingleInstanceGuard, PipeListener};
use flowlens_mcp::server::McpServer;
use flowlens_mcp::DEFAULT_PIPE_NAME;

#[tokio::main]
async fn main() -> std::io::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    // Single-instance mutex (§11.1: Local\HttpDebuggerSingleInstance).
    let _guard = match SingleInstanceGuard::acquire()? {
        Some(g) => g,
        None => {
            tracing::error!("another FlowLens MCP server instance is already running");
            std::process::exit(1);
        }
    };

    // Shared session store + aggregator backing all tools.
    let store = Arc::new(RingStore::new(10_000));
    let bus = Arc::new(BroadcastEventBus::new(256));
    let aggregator = Arc::new(SessionAggregator::new(store, bus));
    let tls = Arc::new(flowlens_tls::InMemoryTlsEngine::new());
    let server = Arc::new(McpServer::new(aggregator, tls, None));

    let pipe_name =
        std::env::var("FLOWLENS_MCP_PIPE").unwrap_or_else(|_| DEFAULT_PIPE_NAME.to_string());
    tracing::info!("FlowLens MCP server listening on {}", pipe_name);

    let listener = PipeListener::bind(&pipe_name)?;
    flowlens_mcp::named_pipe::serve_loop(listener, move |pipe| {
        let server = server.clone();
        async move {
            server.serve_connection(pipe).await;
        }
    })
    .await;

    Ok(())
}
