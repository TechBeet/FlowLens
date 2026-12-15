//! FlowLens service — M0 skeleton.
//!
//! M0 scope (DEVELOPMENT_PLAN.md §13):
//! * console-run service (SCM install/start lands in M1),
//! * JSON-RPC control plane over the named pipe,
//! * deterministic MockEngine wired behind the `Engine` trait,
//! * structured tracing with an env filter.
//!
//! The capture pipeline (WinDivert engine, reassembly, MITM) arrives in
//! M1–M3; this binary is the stable skeleton those milestones grow into.

use flowlens_capture::{create_engine, Clock, Engine, SystemClock};
use flowlens_ipc::server::{serve_named_pipe, RpcHandler};
use flowlens_ipc::PIPE_NAME;
use flowlens_types::rpc::{RpcErrorBody, RpcErrorCode};
use flowlens_types::status::{EngineKind, ServiceStatus};
use flowlens_types::{abi, methods};
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::sync::{Mutex, Notify};
use tracing_subscriber::EnvFilter;

/// Shared service state handed to every connection handler.
pub struct SvcState {
    engine: Mutex<Box<dyn Engine>>,
    kind: EngineKind,
    started_at_micros: i64,
    shutdown: Notify,
}

impl SvcState {
    pub fn new(kind: EngineKind, started_at_micros: i64) -> Result<Arc<Self>, String> {
        let engine = create_engine(kind, None).map_err(|e| e.to_string())?;
        Ok(Arc::new(Self {
            engine: Mutex::new(engine),
            kind,
            started_at_micros,
            shutdown: Notify::new(),
        }))
    }

    /// Resolve when a client (or Ctrl+C) requests shutdown.
    pub async fn wait_for_shutdown(&self) {
        self.shutdown.notified().await;
    }

    pub async fn request_shutdown(&self) {
        self.shutdown.notify_waiters();
    }
}

/// Cloneable handler wrapper. A newtype is required because `RpcHandler` lives
/// in `flowlens-ipc` and the orphan rule forbids `impl RpcHandler for
/// Arc<SvcState>` in this crate.
#[derive(Clone)]
pub struct Handler(Arc<SvcState>);

impl Handler {
    pub fn new(state: Arc<SvcState>) -> Self {
        Self(state)
    }
}

impl RpcHandler for Handler {
    async fn handle(&self, method: &str, _params: Option<Value>) -> Result<Value, RpcErrorBody> {
        match method {
            methods::PING => Ok(json!({
                "pong": true,
                "now_micros": SystemClock.now_micros(),
            })),
            methods::GET_STATUS => {
                let engine = self.0.engine.lock().await;
                let status = ServiceStatus {
                    version: env!("CARGO_PKG_VERSION").to_string(),
                    abi_version: abi::ABI_VERSION,
                    engine: self.0.kind,
                    running: engine.is_running(),
                    started_at_micros: self.0.started_at_micros,
                };
                serde_json::to_value(status)
                    .map_err(|e| RpcErrorBody::new(RpcErrorCode::INTERNAL_ERROR, e.to_string()))
            }
            methods::SHUTDOWN => {
                self.0.request_shutdown().await;
                Ok(json!({"accepted": true}))
            }
            other => Err(RpcErrorBody::method_not_found(other)),
        }
    }
}

/// Parse `--engine <kind>` (default `mock`); unknown engines are rejected
/// loudly rather than silently falling back.
fn parse_engine_kind(args: &[String]) -> Result<EngineKind, String> {
    let mut iter = args.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--engine" => {
                let value = iter.next().ok_or("--engine requires a value")?;
                return match value.as_str() {
                    "mock" => Ok(EngineKind::Mock),
                    "windivert" => Ok(EngineKind::WinDivert),
                    "wfp" => Ok(EngineKind::Wfp),
                    other => Err(format!("unknown engine: {other}")),
                };
            }
            "--console" | "--self-test" => {}
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    Ok(EngineKind::Mock)
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("flowlens_svc=info,flowlens_ipc=info,info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .try_init();
}

#[tokio::main]
async fn main() -> std::process::ExitCode {
    init_tracing();
    let args: Vec<String> = std::env::args().skip(1).collect();

    let kind = match parse_engine_kind(&args) {
        Ok(k) => k,
        Err(e) => {
            eprintln!("flowlens-svc: {e}");
            eprintln!("usage: flowlens-svc [--console] [--engine mock|windivert|wfp]");
            return std::process::ExitCode::from(2);
        }
    };

    let now = SystemClock.now_micros();
    let state = match SvcState::new(kind, now) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("flowlens-svc: cannot create {kind:?} engine: {e}");
            return std::process::ExitCode::FAILURE;
        }
    };

    tracing::info!(
        pipe = PIPE_NAME,
        engine = kind.as_str(),
        abi = abi::ABI_VERSION,
        version = env!("CARGO_PKG_VERSION"),
        "flowlens service starting (M0 skeleton: console mode)"
    );

    let shutdown_state = state.clone();
    let shutdown = async move {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                tracing::info!("ctrl-c received, shutting down");
            }
            _ = shutdown_state.wait_for_shutdown() => {
                tracing::info!("shutdown requested by client");
            }
        }
    };

    if let Err(e) = serve_named_pipe(PIPE_NAME, Handler::new(state), shutdown).await {
        tracing::error!(error = %e, "control plane failed");
        return std::process::ExitCode::FAILURE;
    }
    tracing::info!("flowlens service stopped");
    std::process::ExitCode::SUCCESS
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn engine_kind_parsing_is_strict() {
        assert_eq!(parse_engine_kind(&[]).unwrap(), EngineKind::Mock);
        assert_eq!(
            parse_engine_kind(&["--console".into(), "--engine".into(), "wfp".into()]).unwrap(),
            EngineKind::Wfp
        );
        assert!(parse_engine_kind(&["--engine".into()]).is_err());
        assert!(parse_engine_kind(&["--engine".into(), "nope".into()]).is_err());
        assert!(parse_engine_kind(&["--bogus".into()]).is_err());
    }

    #[tokio::test]
    async fn status_and_ping_dispatch() {
        let handler = Handler::new(SvcState::new(EngineKind::Mock, 1_000).unwrap());
        let pong = handler.handle(methods::PING, None).await.unwrap();
        assert_eq!(pong["pong"], json!(true));

        let status: ServiceStatus =
            serde_json::from_value(handler.handle(methods::GET_STATUS, None).await.unwrap())
                .unwrap();
        assert_eq!(status.engine, EngineKind::Mock);
        assert_eq!(status.abi_version, abi::ABI_VERSION);
        assert!(!status.running);

        assert!(handler.handle("nope", None).await.is_err());
    }

    #[tokio::test]
    async fn shutdown_notifies_waiters() {
        let state = SvcState::new(EngineKind::Mock, 0).unwrap();
        let waiter = tokio::spawn({
            let state = state.clone();
            async move { state.wait_for_shutdown().await }
        });
        tokio::task::yield_now().await;
        state.request_shutdown().await;
        waiter.await.unwrap();
    }
}
