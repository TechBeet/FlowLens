//! The bridge's failure path (plan §9.3, RE `mcp-bridge.md` §4).
//!
//! With no service listening on `\\.\pipe\flowlens` the relay must:
//! classify the Win32 error, print the diagnostic block on **stderr**,
//! and answer the client's first line with the JSON-RPC error envelope
//! on **stdout** (never a bare panic or silence), exiting1.

use std::io::Write;
use std::process::{Command, Stdio};

/// Is a FlowLens service already holding the pipe? If so the relay takes
/// the success path and this test has nothing to assert.
fn pipe_present() -> bool {
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(r"\\.\pipe\flowlens")
        .is_ok()
}

#[test]
fn absent_service_answers_with_the_classified_envelope() {
    if pipe_present() {
        eprintln!("skipping: a flowlens service already owns the pipe");
        return;
    }

    let mut child = Command::new(env!("CARGO_BIN_EXE_flowlens-mcp-bridge"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the bridge");

    // One well-formed request, then EOF: the bridge reads the first line
    // (RE §4.3) and answers it instead of waiting forever.
    let mut stdin = child.stdin.take().expect("stdin handle");
    stdin
        .write_all(br#"{"jsonrpc":"2.0","id":7,"method":"initialize","params":{}}"#)
        .expect("write request");
    stdin.write_all(b"\n").expect("write newline");
    drop(stdin);

    let out = child.wait_with_output().expect("bridge output");
    assert_eq!(
        out.status.code(),
        Some(1),
        "an unavailable service exits1 (stderr: {})",
        String::from_utf8_lossy(&out.stderr)
    );

    // stderr carries the human diagnostic (RE §4.2).
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("Category: application_not_running"),
        "classified diagnostic expected, got: {stderr}"
    );
    assert!(
        stderr.contains("Next action:"),
        "actionable hint expected: {stderr}"
    );

    // stdout carries exactly one JSON-RPC envelope with the request id
    // echoed back (RE §4.3).
    let stdout = String::from_utf8_lossy(&out.stdout);
    let envelope: serde_json::Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("one envelope: {e} in {stdout}"));
    assert_eq!(envelope["jsonrpc"], "2.0");
    assert_eq!(envelope["id"], 7, "the client's id is preserved");
    assert_eq!(envelope["error"]["code"], -32000);
    let data = &envelope["error"]["data"];
    assert_eq!(data["category"], "application_not_running");
    assert!(
        data["nextAction"]
            .as_str()
            .map(|s| !s.is_empty())
            .unwrap_or(false),
        "nextAction must be actionable: {data}"
    );
    assert!(
        data["win32Error"].is_number(),
        "the Win32 code is reported: {data}"
    );
}

#[test]
fn a_malformed_first_line_still_gets_a_jsonrpc_answer() {
    if pipe_present() {
        eprintln!("skipping: a flowlens service already owns the pipe");
        return;
    }

    let mut child = Command::new(env!("CARGO_BIN_EXE_flowlens-mcp-bridge"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn the bridge");
    let mut stdin = child.stdin.take().expect("stdin handle");
    stdin.write_all(b"{not json}\n").expect("write garbage");
    drop(stdin);

    let out = child.wait_with_output().expect("bridge output");
    assert_eq!(out.status.code(), Some(1));
    let stdout = String::from_utf8_lossy(&out.stdout);
    let envelope: serde_json::Value = serde_json::from_str(stdout.trim())
        .unwrap_or_else(|e| panic!("parse error envelope: {e} in {stdout}"));
    assert_eq!(
        envelope["error"]["code"], -32700,
        "parse error, got {envelope}"
    );
}
