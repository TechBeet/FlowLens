//! Named-pipe transport for the MCP server and Engine process (Windows).
//!
//! HTTPDebuggerPro uses `\\.\pipe\HttpDebuggerMcp` for MCP communication
//! (reverse-engineering §1.1) and a `Local\HttpDebuggerSingleInstance`
//! mutex to enforce a single instance (§11). This module wraps
//! `tokio::net::windows::named_pipe` and provides:
//!
//! - [`NamedPipeServer::serve`] — accept loop that hands each client
//!   connection to the downstream handler.
//! - [`create_single_instance_mutex`] — creates the single-instance mutex
//!   on Windows (no-op elsewhere).
//!
//! On non-Windows platforms the pipe name is still reported but no
//! listener can be created.

use std::io;
use std::sync::Arc;

#[cfg(not(windows))]
use tracing::warn;
#[cfg(windows)]
use tracing::{error, info};

/// Default pipe name used by the HTTPDebuggerPro contract.
pub const DEFAULT_PIPE_NAME: &str = r"\\.\pipe\HttpDebuggerMcp";

/// Single-instance mutex name (reverse-engineering §11).
pub const SINGLE_INSTANCE_MUTEX: &str = r"Local\HttpDebuggerSingleInstance";

/// Named-pipe server descriptor.
#[derive(Debug, Clone)]
pub struct NamedPipeServer {
    pipe_name: String,
}

impl NamedPipeServer {
    /// Create a new named-pipe server descriptor with the given pipe name.
    pub fn new(pipe_name: &str) -> Self {
        Self {
            pipe_name: pipe_name.to_string(),
        }
    }

    /// Create with the default HTTPDebuggerPro pipe name.
    pub fn with_default_name() -> Self {
        Self::new(DEFAULT_PIPE_NAME)
    }

    /// The pipe name this server listens on.
    pub fn pipe_name(&self) -> &str {
        &self.pipe_name
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use tokio::net::windows::named_pipe::{NamedPipeServer as TokioPipe, ServerOptions};
    use tokio::sync::Mutex;

    /// A listening named pipe that accepts one client at a time and
    /// hands it to the downstream handler.
    pub struct PipeListener {
        pipe_name: String,
        pending: Arc<Mutex<Option<TokioPipe>>>,
    }

    impl PipeListener {
        /// Bind the pipe name and return a listener. The first pipe
        /// instance is created eagerly so a client can connect before
        /// `accept` is called.
        pub fn bind(pipe_name: &str) -> io::Result<Self> {
            let pipe = create_pipe(pipe_name)?;
            Ok(Self {
                pipe_name: pipe_name.to_string(),
                pending: Arc::new(Mutex::new(Some(pipe))),
            })
        }

        /// Accept the next client connection. Blocks until a client
        /// connects to the pending instance, then creates a fresh
        /// instance for the next accept.
        pub async fn accept(&self) -> io::Result<TokioPipe> {
            let pipe = {
                let mut guard = self.pending.lock().await;
                guard
                    .take()
                    .expect("accept called twice without pending pipe")
            };
            // Wait for client on the pre-created instance.
            pipe.connect().await?;
            // Create the next instance eagerly so a second client can
            // queue while we serve the first.
            let next = create_pipe(&self.pipe_name)?;
            *self.pending.lock().await = Some(next);
            Ok(pipe)
        }
    }

    fn create_pipe(pipe_name: &str) -> io::Result<TokioPipe> {
        ServerOptions::new()
            .reject_remote_clients(true)
            .create(pipe_name)
    }

    /// Run the accept loop: for each client, spawn `serve_connection`.
    pub async fn serve_loop<F, Fut>(listener: PipeListener, serve: F)
    where
        F: Fn(TokioPipe) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let pipe_name = listener.pipe_name.clone();
        let serve = Arc::new(serve);
        loop {
            match listener.accept().await {
                Ok(pipe) => {
                    let serve = serve.clone();
                    let pname = pipe_name.clone();
                    tokio::spawn(async move {
                        info!("MCP client connected on {}", pname);
                        serve(pipe).await;
                        info!("MCP client disconnected");
                    });
                }
                Err(e) => {
                    error!("named pipe accept failed: {}", e);
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            }
        }
    }

    /// Probe whether a client is already listening on the pipe.
    pub(crate) fn _probe_client(pipe_name: &str) -> bool {
        tokio::net::windows::named_pipe::ClientOptions::new()
            .open(pipe_name)
            .is_ok()
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;

    pub struct PipeListener;

    impl PipeListener {
        pub fn bind(_pipe_name: &str) -> io::Result<Self> {
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "named pipes are only supported on Windows",
            ))
        }
    }

    pub async fn serve_loop<S, F, Fut>(_listener: PipeListener, _serve: F)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
        F: Fn(S) -> Fut + Send + Sync + 'static,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        warn!("named pipe serving is unavailable on this platform");
    }

    pub(crate) fn _probe_client(_pipe_name: &str) -> bool {
        false
    }
}

pub use imp::{serve_loop, PipeListener};
