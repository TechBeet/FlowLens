//! The bridge's success path (plan §9.3, RE `mcp-bridge.md` §5).
//!
//! With a service listening on `\\.\pipe\flowlens` the relay copies
//! bytes in both directions through 16 KB buffers, and the first side
//! to finish decides the exit code. Both exits are covered here: the
//! client's EOF (a clean end, exit 0) and an out-of-band sever, which
//! RE §6 reports on stderr and answers with exit 1.
#![cfg(windows)]

use std::io::{Read, Write};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};

/// The service pipe the bridge connects to by construction.
const PIPE: &str = r"\\.\pipe\flowlens";
/// Every step of the relay is bounded so a stalled bridge fails the
/// test instead of hanging it.
const STEP_TIMEOUT: Duration = Duration::from_secs(5);

/// Is a FlowLens service already holding the pipe? If so there is no
/// room for this test's stand-in server.
fn pipe_present() -> bool {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(PIPE)
        .is_ok()
}

/// Start one bridge with piped stdio, exactly as an MCP host would.
fn spawn_bridge() -> Child {
    Command::new(env!("CARGO_BIN_EXE_flowlens-mcp-bridge"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the bridge")
}

/// Wait for the bridge's very first `CreateFileA` to land on the
/// stand-in pipe, which is created before the bridge starts.
async fn accept_bridge(server: &mut NamedPipeServer) {
    tokio::time::timeout(STEP_TIMEOUT, server.connect())
        .await
        .expect("the bridge connects within the budget")
        .expect("the bridge's connection completes");
}

/// One request/response across the relay: the client's bytes reach the
/// stand-in service and its reply is queued back. The handles return so
/// each phase decides how the relay is allowed to end.
async fn round_trip(
    server: &mut NamedPipeServer,
    child: &mut Child,
) -> (std::process::ChildStdin, std::process::ChildStdout) {
    let mut stdin = child.stdin.take().expect("stdin handle");
    stdin.write_all(b"ping\n").expect("write to the bridge");
    stdin.flush().expect("flush the bridge");

    let mut buf = [0u8; 64];
    let n = tokio::time::timeout(STEP_TIMEOUT, server.read(&mut buf))
        .await
        .expect("the relay forwards the client's bytes")
        .expect("read the pipe");
    assert_eq!(&buf[..n], b"ping\n", "bytes arrive verbatim");

    server.write_all(b"pong\n").await.expect("write the reply");
    server.flush().await.expect("flush the reply");

    let stdout = child.stdout.take().expect("stdout handle");
    (stdin, stdout)
}

/// Read what the bridge has flushed so far, on a watcher thread so a
/// wedged relay fails the test instead of hanging it.
fn read_some(mut stdout: std::process::ChildStdout) -> Vec<u8> {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut buf = [0u8; 64];
        let n = stdout.read(&mut buf).expect("read the bridge stdout");
        let _ = tx.send(buf[..n].to_vec());
    });
    rx.recv_timeout(STEP_TIMEOUT)
        .expect("the bridge relays the service's reply")
}

/// Wait for the bridge to exit, killing it if the relay wedges.
fn wait_bounded(child: &mut Child) -> std::process::ExitStatus {
    let deadline = Instant::now() + STEP_TIMEOUT;
    loop {
        if let Some(status) = child.try_wait().expect("poll the bridge") {
            return status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            let mut stderr_text = String::new();
            if let Some(mut stderr) = child.stderr.take() {
                let _ = stderr.read_to_string(&mut stderr_text);
            }
            panic!("the relay did not end within the budget; stderr: {stderr_text}");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn bytes_relay_both_ways_and_the_first_side_to_finish_decides() {
    if pipe_present() {
        eprintln!("skipping: a flowlens service already owns the pipe");
        return;
    }

    // Phase 1: a full round trip, then the client's EOF is the clean
    // end that decides the exit code (RE §5).
    {
        let mut server = ServerOptions::new()
            .create(PIPE)
            .expect("create the stand-in service pipe");
        let mut child = spawn_bridge();
        accept_bridge(&mut server).await;

        let (stdin, stdout) = round_trip(&mut server, &mut child).await;
        assert_eq!(read_some(stdout), b"pong\n", "the reply arrives verbatim");
        drop(stdin);

        let out = child.wait_with_output().expect("bridge output");
        assert_eq!(
            out.status.code(),
            Some(0),
            "a client EOF exits 0 (stderr: {})",
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains("ended unexpectedly"),
            "no failure diagnostic on the clean path: {stderr}"
        );
    }

    // Phase 2: the service severs the connection out of band. That is
    // not one of RE §5's clean ends (EOF / broken pipe / dead handle),
    // so the relay must report it on stderr and exit 1 (RE §6).
    {
        let mut server = ServerOptions::new()
            .create(PIPE)
            .expect("re-create the stand-in service pipe");
        let mut child = spawn_bridge();
        accept_bridge(&mut server).await;

        let (stdin, stdout) = round_trip(&mut server, &mut child).await;
        assert_eq!(read_some(stdout), b"pong\n", "the reply arrives verbatim");

        server.disconnect().expect("sever the service side");
        drop(server);

        // The diagnostic lands on stderr while the process is still
        // alive (tokio's stdin reader keeps the runtime up until our
        // end closes), so it doubles as the "the relay has decided"
        // signal that makes the exit code assertion race-free. The
        // watcher keeps draining until EOF so the bridge never writes
        // into a broken stderr.
        let (tx, rx) = std::sync::mpsc::channel();
        let mut stderr = child.stderr.take().expect("stderr handle");
        let watcher = std::thread::spawn(move || loop {
            let mut buf = [0u8; 512];
            match stderr.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx
                        .send(String::from_utf8_lossy(&buf[..n]).into_owned())
                        .is_err()
                    {
                        break;
                    }
                }
            }
        });
        let mut diagnostic = rx
            .recv_timeout(STEP_TIMEOUT)
            .expect("the relay reports the severed peer");

        drop(stdin);
        let status = wait_bounded(&mut child);
        while let Ok(chunk) = rx.recv_timeout(STEP_TIMEOUT) {
            diagnostic.push_str(&chunk);
        }
        let _ = watcher.join();

        assert!(
            diagnostic.contains("ended unexpectedly"),
            "the failure diagnostic: {diagnostic}"
        );
        assert_eq!(
            status.code(),
            Some(1),
            "an unclean peer exit is a failure (RE §6); stderr: {diagnostic}"
        );
    }
}
