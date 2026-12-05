//! `flowlens-mcp-bridge` — stdio ↔ named-pipe MCP bridge.
//!
//! Equivalent to `HTTPDebuggerMcp.exe` (reverse-engineering §11):
//! spawned by the UI/daemon as `flowlens-mcp-bridge -- \\.\pipe\HttpDebuggerMcp`
//! (or `--<path>`), it forwards MCP stdio frames to the pipe.
//!
//! Test injection: set `HTTPDEBUGGER_MCP_TEST_ENDPOINT=host:port` to
//! override the pipe with a TCP endpoint (reverse-engineering §11.1).

use flowlens_mcp::bridge::{run, BridgeConfig};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let args: Vec<String> = std::env::args().skip(1).collect();
    let config = BridgeConfig::from_args_and_env(args);
    run(config).await
}
