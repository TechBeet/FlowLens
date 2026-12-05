//! stdio ↔ named-pipe bridge (`HTTPDebuggerMcp.exe` equivalent).
//!
//! Reverse-engineering §11: `HTTPDebuggerMcp.exe` is spawned with
//! `args = "--" + pipe path` and forwards MCP stdio frames to the
//! `\\.\pipe\HttpDebuggerMcp` listener owned by the UI/daemon.
//!
//! The bridge is intentionally dumb: it copies bytes both ways between
//! the child's stdin/stdout and the pipe. Framing (newline-delimited
//! JSON-RPC) is preserved because the copy is byte-transparent.
//!
//! `HTTPDEBUGGER_MCP_TEST_ENDPOINT` (§11.1, read at `0xad2b94`) injects an
//! alternate endpoint for tests; when set it is treated as a
//! `host:port` TCP address instead of the Windows named pipe.

use std::io;

use tracing::{error, info};

/// Environment variable used for test endpoint injection (reverse-engineering §11.1).
pub const TEST_ENDPOINT_ENV: &str = "HTTPDEBUGGER_MCP_TEST_ENDPOINT";

/// Bridge configuration.
#[derive(Debug, Clone)]
pub struct BridgeConfig {
    /// Named pipe to connect to (ignored when `test_endpoint` is set).
    pub pipe_path: String,
    /// Optional `host:port` TCP endpoint overriding the pipe (tests only).
    pub test_endpoint: Option<String>,
}

impl BridgeConfig {
    /// Build a config from the reverse-engineered defaults: the pipe path
    /// is `--<path>` from the process args, and the test endpoint comes
    /// from `HTTPDEBUGGER_MCP_TEST_ENDPOINT`.
    pub fn from_args_and_env(args: impl IntoIterator<Item = String>) -> Self {
        let pipe_path = parse_pipe_arg(args)
            .unwrap_or_else(|| crate::named_pipe::DEFAULT_PIPE_NAME.to_string());
        let test_endpoint = std::env::var(TEST_ENDPOINT_ENV)
            .ok()
            .filter(|s| !s.is_empty());
        Self {
            pipe_path,
            test_endpoint,
        }
    }

    /// Parse `args = "--" + pipe path` (reverse-engineering §11.1).
    pub fn from_args(args: impl IntoIterator<Item = String>) -> Self {
        Self {
            pipe_path: parse_pipe_arg(args)
                .unwrap_or_else(|| crate::named_pipe::DEFAULT_PIPE_NAME.to_string()),
            test_endpoint: None,
        }
    }
}

/// Parse the bridge pipe path from args. The contract is `"--" + path`;
/// we accept both `["--", path]` and a single `"--<path>"` token.
fn parse_pipe_arg(args: impl IntoIterator<Item = String>) -> Option<String> {
    let mut args = args.into_iter();
    while let Some(arg) = args.next() {
        if arg == "--" {
            return args.next();
        }
        if let Some(rest) = arg.strip_prefix("--") {
            if !rest.is_empty() {
                return Some(rest.to_string());
            }
        }
    }
    None
}

/// Run the bridge: connect to the endpoint, then pump bytes between
/// stdio and the endpoint until either side closes.
#[cfg(windows)]
pub async fn run(config: BridgeConfig) -> io::Result<()> {
    if let Some(endpoint) = &config.test_endpoint {
        info!("bridge using test endpoint {}", endpoint);
        let stream = tokio::net::TcpStream::connect(endpoint).await?;
        return pump(stream).await;
    }

    info!("bridge connecting to {}", config.pipe_path);
    let stream = tokio::net::windows::named_pipe::ClientOptions::new().open(&config.pipe_path)?;
    pump(stream).await
}

/// Run the bridge on non-Windows platforms (TCP test endpoint only).
#[cfg(not(windows))]
pub async fn run(config: BridgeConfig) -> io::Result<()> {
    match &config.test_endpoint {
        Some(endpoint) => {
            info!("bridge using test endpoint {}", endpoint);
            let stream = tokio::net::TcpStream::connect(endpoint).await?;
            pump(stream).await
        }
        None => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "named-pipe bridge is only supported on Windows; set HTTPDEBUGGER_MCP_TEST_ENDPOINT",
        )),
    }
}

/// Bidirectionally copy between this process's stdio and `stream`.
async fn pump<S>(stream: S) -> io::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let (mut pipe_read, mut pipe_write) = tokio::io::split(stream);
    let mut stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();

    let to_pipe = async {
        let mut buf = vec![0u8; 8192];
        loop {
            let n = stdin.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            pipe_write.write_all(&buf[..n]).await?;
            pipe_write.flush().await?;
        }
        pipe_write.shutdown().await?;
        Ok::<(), io::Error>(())
    };

    let from_pipe = async {
        let mut buf = vec![0u8; 8192];
        loop {
            let n = pipe_read.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            stdout.write_all(&buf[..n]).await?;
            stdout.flush().await?;
        }
        stdout.shutdown().await?;
        Ok::<(), io::Error>(())
    };

    tokio::select! {
        r = to_pipe => {
            if let Err(e) = r { error!("stdio→pipe copy failed: {}", e); return Err(e); }
        }
        r = from_pipe => {
            if let Err(e) = r { error!("pipe→stdio copy failed: {}", e); return Err(e); }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_pipe_arg_two_tokens() {
        let args = vec!["--".to_string(), r"\\.\pipe\Test".to_string()];
        assert_eq!(parse_pipe_arg(args).as_deref(), Some(r"\\.\pipe\Test"));
    }

    #[test]
    fn test_parse_pipe_arg_joined() {
        let args = vec![r"--\\.\pipe\Test".to_string()];
        assert_eq!(parse_pipe_arg(args).as_deref(), Some(r"\\.\pipe\Test"));
    }

    #[test]
    fn test_parse_pipe_arg_missing() {
        let args: Vec<String> = vec!["foo".to_string()];
        assert_eq!(parse_pipe_arg(args), None);
    }

    #[test]
    fn test_config_from_args_default() {
        let cfg = BridgeConfig::from_args(Vec::<String>::new());
        assert_eq!(cfg.pipe_path, crate::named_pipe::DEFAULT_PIPE_NAME);
        assert!(cfg.test_endpoint.is_none());
    }
}
