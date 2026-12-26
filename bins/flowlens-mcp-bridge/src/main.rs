//! FlowLens MCP bridge (plan §9.3): a pure **stdio ↔ named-pipe byte
//! relay**, nothing more — the MCP protocol itself is served by the
//! service (`flowlens_mcp::pipe`), which is exactly the original
//! topology proven by `docs/reverse-engineering/mcp-bridge.md`:
//!
//! * connect: `\\.\pipe\flowlens`, `ERROR_PIPE_BUSY` waits up to 2 s
//!   and retries once (RE §3);
//! * failure: classify, print the RE §4.2 diagnostic block on stderr,
//!   read the client's first line (250 ms, 1 MB cap), and answer with
//!   the RE §4.3 JSON-RPC error envelope on stdout (RE §4);
//! * relay: two directions, 16 KB buffers, first side to finish wins
//!   (RE §5); EOF/broken pipe exits 0, anything else exits 1 with
//!   `The FlowLens MCP relay ended unexpectedly.` (RE §5/§6).
//!
//! stdout carries JSON-RPC only; every diagnostic goes to stderr.

#[cfg(windows)]
mod relay {
    use std::io::ErrorKind;
    use std::time::Duration;

    use serde_json::{json, Value};
    use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

    /// Relay buffer, both directions (RE §6).
    const RELAY_BUFFER: usize = 16 * 1024;
    /// `WaitNamedPipeA(pipe, 2000)` then one retry (RE §3).
    const BUSY_WAIT: Duration = Duration::from_millis(2000);
    /// First-line read budget on the failure path (RE §6).
    const FIRST_LINE_TIMEOUT: Duration = Duration::from_millis(250);
    /// First-line cap (RE §6: 1 MB).
    const FIRST_LINE_MAX: usize = 1024 * 1024;

    /// Failure categories, mirroring the original's vocabulary (RE §4.1).
    /// FlowLens has no `mcp_disabled` state: the service answers the MCP
    /// envelope whenever the bridge can reach its pipe, so the "default
    /// off" of §9.3 is the bridge itself.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Category {
        ApplicationNotRunning,
        PipeBusy,
        PipeUnavailable,
    }

    impl Category {
        fn as_str(self) -> &'static str {
            match self {
                Self::ApplicationNotRunning => "application_not_running",
                Self::PipeBusy => "pipe_busy",
                Self::PipeUnavailable => "pipe_unavailable",
            }
        }
    }

    fn classify(err: &std::io::Error) -> Category {
        match err.raw_os_error() {
            // ERROR_FILE_NOT_FOUND / ERROR_PATH_NOT_FOUND: no service.
            Some(2) | Some(3) => Category::ApplicationNotRunning,
            // ERROR_PIPE_BUSY / ERROR_SEM_TIMEOUT (RE §6 normalizes 121).
            Some(231) | Some(121) => Category::PipeBusy,
            // ERROR_ACCESS_DENIED: wrong account for the service pipe.
            Some(5) => Category::PipeUnavailable,
            _ => Category::PipeUnavailable,
        }
    }

    /// `(cause, nextAction)` wording (RE §4.1).
    fn wording(category: Category) -> (&'static str, &'static str) {
        match category {
            Category::ApplicationNotRunning => (
                "FlowLens is not running.",
                "Start the FlowLens service and retry.",
            ),
            Category::PipeBusy => (
                "All FlowLens MCP connections are in use.",
                "Close another MCP client or wait for a connection, then retry.",
            ),
            Category::PipeUnavailable => (
                "The MCP bridge cannot access FlowLens's local pipe.",
                "Run the MCP host under the same Windows account as the FlowLens service, then retry.",
            ),
        }
    }

    /// The failure path's first-line verdict (RE §4.3 validation).
    #[derive(Debug, PartialEq, Eq)]
    enum FirstLine {
        /// Valid JSON-RPC request: carry its id into the error envelope.
        Valid(Value),
        /// Not JSON at all: `-32700 Parse error`.
        ParseError,
        /// JSON but not a request: `-32600 Invalid Request`.
        InvalidRequest,
        /// Nothing arrived in the 250 ms budget: answer with a null id.
        TimedOut,
    }

    fn classify_first_line(line: &str) -> FirstLine {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            return FirstLine::TimedOut;
        }
        match serde_json::from_str::<Value>(trimmed) {
            Err(_) => FirstLine::ParseError,
            Ok(v) => {
                if v.get("jsonrpc").and_then(Value::as_str) == Some("2.0")
                    && v.get("method").is_some()
                {
                    FirstLine::Valid(v.get("id").cloned().unwrap_or(Value::Null))
                } else {
                    FirstLine::InvalidRequest
                }
            }
        }
    }

    /// Is this the clean end of a relay (EOF or a dead peer)?
    fn clean_break(err: &std::io::Error) -> bool {
        // ERROR_BROKEN_PIPE (109), ERROR_HANDLE_EOF (38), ERROR_NO_DATA (232).
        if matches!(err.raw_os_error(), Some(109 | 38 | 232)) {
            return true;
        }
        matches!(
            err.kind(),
            ErrorKind::BrokenPipe
                | ErrorKind::ConnectionReset
                | ErrorKind::NotConnected
                | ErrorKind::UnexpectedEof
        )
    }

    /// Open the service pipe: busy waits 2 s and retries once (RE §3).
    /// `ClientOptions::open` is synchronous (it issues `CreateFileA`).
    async fn connect() -> std::io::Result<tokio::net::windows::named_pipe::NamedPipeClient> {
        use tokio::net::windows::named_pipe::ClientOptions;
        let pipe = flowlens_ipc::pipe_name();
        open_with_busy_retry(BUSY_WAIT, || ClientOptions::new().open(&pipe))
        .await
    }

    /// The `ERROR_PIPE_BUSY` / `ERROR_SEM_TIMEOUT` wait-and-retry policy
    /// (RE §3), factored out so the "sleep once, then try again" shape
    /// is testable without a genuinely contended pipe.
    async fn open_with_busy_retry<T>(
        wait: Duration,
        open: impl Fn() -> std::io::Result<T>,
    ) -> std::io::Result<T> {
        match open() {
            Ok(client) => Ok(client),
            Err(err) if matches!(err.raw_os_error(), Some(231 | 121)) => {
                tokio::time::sleep(wait).await;
                open()
            }
            Err(err) => Err(err),
        }
    }

    /// Read the client's first line within the failure-path budget.
    async fn first_line() -> String {
        let read = async {
            let mut stdin = tokio::io::stdin();
            let mut buf: Vec<u8> = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = match stdin.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() >= FIRST_LINE_MAX || buf.contains(&b'\n') {
                    break;
                }
            }
            String::from_utf8_lossy(&buf).into_owned()
        };
        tokio::time::timeout(FIRST_LINE_TIMEOUT, read)
            .await
            .unwrap_or_default()
    }

    /// Print the RE §4.2 diagnostic block, then answer the client with
    /// the RE §4.3 error envelope (stdout stays JSON-RPC only).
    async fn report_unavailable(err: &std::io::Error) {
        let category = classify(err);
        let (cause, next_action) = wording(category);
        let win32 = err.raw_os_error().unwrap_or(0);
        eprint!(
            "{cause}\nCategory: {}\nWindows error: {win32}\nNext action: {next_action}\n",
            category.as_str()
        );

        let verdict = classify_first_line(&first_line().await);
        let (id, error) = match verdict {
            FirstLine::Valid(id) => (id, unavailable_error(category, cause, next_action, win32)),
            FirstLine::ParseError => (
                Value::Null,
                json!({ "code": -32700, "message": "Parse error" }),
            ),
            FirstLine::InvalidRequest => (
                Value::Null,
                json!({ "code": -32600, "message": "Invalid Request" }),
            ),
            FirstLine::TimedOut => (
                Value::Null,
                unavailable_error(category, cause, next_action, win32),
            ),
        };
        let envelope = json!({ "jsonrpc": "2.0", "id": id, "error": error });
        let mut stdout = tokio::io::stdout();
        let _ = stdout.write_all(format!("{envelope}\n").as_bytes()).await;
        let _ = stdout.flush().await;
    }

    fn unavailable_error(category: Category, cause: &str, next_action: &str, win32: i32) -> Value {
        json!({
            "code": -32000,
            "message": "FlowLens MCP server is unavailable",
            "data": {
                "category": category.as_str(),
                "cause": cause,
                "nextAction": next_action,
                "win32Error": win32,
            }
        })
    }

    /// Copy one direction until EOF, flushing per read so a slow peer
    /// sees whole frames (the relay never interprets them).
    async fn pump<R, W>(mut reader: R, mut writer: W) -> std::io::Result<()>
    where
        R: AsyncRead + Unpin,
        W: AsyncWrite + Unpin,
    {
        let mut buf = vec![0u8; RELAY_BUFFER];
        loop {
            let n = reader.read(&mut buf).await?;
            if n == 0 {
                return Ok(()); // EOF: the peer closed its side
            }
            writer.write_all(&buf[..n]).await?;
            writer.flush().await?;
        }
    }

    /// Relay both directions; the first side to finish decides the exit
    /// code (RE §5).
    async fn relay(
        stream: tokio::net::windows::named_pipe::NamedPipeClient,
    ) -> std::process::ExitCode {
        use std::process::ExitCode;

        let (pipe_read, pipe_wr) = tokio::io::split(stream);
        let up = pump(tokio::io::stdin(), pipe_wr);
        let down = pump(pipe_read, tokio::io::stdout());
        tokio::pin!(up);
        tokio::pin!(down);

        let outcome = tokio::select! {
            biased;
            result = &mut up => result,
            result = &mut down => result,
        };
        match outcome {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) if clean_break(&err) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("The FlowLens MCP relay ended unexpectedly: {err}");
                ExitCode::FAILURE
            }
        }
    }

    pub async fn run() -> std::process::ExitCode {
        match connect().await {
            Ok(stream) => relay(stream).await,
            Err(err) => {
                report_unavailable(&err).await;
                std::process::ExitCode::FAILURE
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use serde_json::Value;

        #[test]
        fn first_line_verdicts_match_the_original_validation() {
            assert_eq!(
                classify_first_line(r#"{"jsonrpc":"2.0","id":1,"method":"initialize"}"#),
                FirstLine::Valid(json!(1))
            );
            assert_eq!(
                classify_first_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#),
                FirstLine::Valid(Value::Null)
            );
            assert_eq!(classify_first_line("{not json}"), FirstLine::ParseError);
            assert_eq!(
                classify_first_line(r#"{"jsonrpc":"1.0","id":1}"#),
                FirstLine::InvalidRequest
            );
            assert_eq!(
                classify_first_line(r#"{"id":1,"method":"x"}"#),
                FirstLine::InvalidRequest,
                "jsonrpc field is mandatory"
            );
            assert_eq!(classify_first_line("   "), FirstLine::TimedOut);
        }

        #[test]
        fn diagnostics_classify_by_win32_code() {
            let err = |code: i32| std::io::Error::from_raw_os_error(code);
            assert_eq!(classify(&err(2)), Category::ApplicationNotRunning);
            assert_eq!(classify(&err(3)), Category::ApplicationNotRunning);
            assert_eq!(classify(&err(231)), Category::PipeBusy);
            assert_eq!(classify(&err(121)), Category::PipeBusy);
            assert_eq!(classify(&err(5)), Category::PipeUnavailable);
            assert_eq!(classify(&err(42)), Category::PipeUnavailable);
            for category in [
                Category::ApplicationNotRunning,
                Category::PipeBusy,
                Category::PipeUnavailable,
            ] {
                let (cause, next) = wording(category);
                assert!(!cause.is_empty() && !next.is_empty());
            }
        }

        #[test]
        fn clean_break_covers_eof_and_dead_peer() {
            let err = |code: i32| std::io::Error::from_raw_os_error(code);
            assert!(clean_break(&err(109)));
            assert!(clean_break(&err(38)));
            assert!(clean_break(&err(232)));
            assert!(!clean_break(&err(5)));
        }

        /// The diagnostic block prints the category verbatim, so every
        /// name must match the original's vocabulary.
        #[test]
        fn category_names_match_the_original_vocabulary() {
            assert_eq!(
                Category::ApplicationNotRunning.as_str(),
                "application_not_running"
            );
            assert_eq!(Category::PipeBusy.as_str(), "pipe_busy");
            assert_eq!(Category::PipeUnavailable.as_str(), "pipe_unavailable");
        }

        /// A busy pipe is the one failure the bridge waits out: the
        /// opener runs once, sleeps through `ERROR_PIPE_BUSY`, then runs
        /// again. Any other failure is handed straight back.
        #[tokio::test]
        async fn a_busy_open_waits_once_and_retries() {
            let attempts = std::cell::Cell::new(0);
            let busy_then_done = || -> std::io::Result<usize> {
                attempts.set(attempts.get() + 1);
                if attempts.get() == 1 {
                    Err(std::io::Error::from_raw_os_error(231))
                } else {
                    Ok(attempts.get())
                }
            };
            let done = open_with_busy_retry(Duration::ZERO, busy_then_done)
                .await
                .expect("the retry succeeds");
            assert_eq!(done, 2, "exactly one retry after the busy wait");

            // A non-busy failure is never retried.
            let attempts = std::cell::Cell::new(0);
            let absent = || -> std::io::Result<usize> {
                attempts.set(attempts.get() + 1);
                Err(std::io::Error::from_raw_os_error(2))
            };
            let err = open_with_busy_retry(Duration::ZERO, absent)
                .await
                .expect_err("no service");
            assert_eq!(attempts.get(), 1, "a missing pipe fails immediately");
            assert_eq!(err.raw_os_error(), Some(2));
        }
    }
}

#[cfg(windows)]
fn main() -> std::process::ExitCode {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            eprintln!("flowlens-mcp-bridge: cannot build runtime: {err}");
            return std::process::ExitCode::FAILURE;
        }
    };
    runtime.block_on(relay::run())
}

/// The bridge relays to a Windows named pipe; there is nothing to do
/// elsewhere (the workspace still cross-checks other targets).
#[cfg(not(windows))]
fn main() -> std::process::ExitCode {
    eprintln!("flowlens-mcp-bridge: Windows named pipe relay only");
    std::process::ExitCode::FAILURE
}
