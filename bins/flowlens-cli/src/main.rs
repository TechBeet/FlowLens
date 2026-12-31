//! FlowLens CLI — M1: control-plane client with a live JSONL event stream.
//!
//! * `ping`, `status` — liveness / status (M0).
//! * `capture [--mode http_only|all_ip] [--script <jsonl>] [--limit <n>]`
//!   subscribe, start capture, print every `traffic-event` as one JSON line
//!   on stdout, exit on `capture-stopped` / Ctrl-C / `--limit`.
//! * `start`, `stop`, `stats` — one-shot capture control without streaming.
//! * `doctor [--out <path>]` — sanitized diagnostic export (P5-2).

mod doctor;

use flowlens_ipc::client::Incoming;
use flowlens_ipc::{connect, pipe_name};
use flowlens_types::methods;
use serde_json::{json, Value};
use std::process::ExitCode;
use std::time::Duration;

const USAGE: &str = "\
usage: flowlens-cli ping | status | stats
       flowlens-cli start [--mode http_only|all_ip] [--engine auto|netfilter|mock|tun]
       flowlens-cli stop
       flowlens-cli sessions
       flowlens-cli proxy-status
       flowlens-cli ca-install [--scope user|machine]
       flowlens-cli ca-uninstall [--scope user|machine]
       flowlens-cli doctor [--out <path>]
       flowlens-cli capture [--mode http_only|all_ip] [--engine auto|netfilter|mock|tun]
                            [--script <jsonl>] [--limit <n>]";

const CALL_TIMEOUT: Duration = Duration::from_secs(5);

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some(command) = args.first().cloned() else {
        eprintln!("flowlens-cli: missing command\n{USAGE}");
        return ExitCode::from(2);
    };
    let rest = &args[1..];

    let result = match command.as_str() {
        "ping" | "status" | "stats" | "start" | "stop" | "sessions" | "proxy-status"
        | "ca-install" | "ca-uninstall" => run_simple(&command, rest).await,
        "capture" => run_capture(rest).await,
        "doctor" => doctor::run(rest).await,
        "-h" | "--help" | "help" => {
            println!("{USAGE}");
            return ExitCode::SUCCESS;
        }
        other => {
            eprintln!("flowlens-cli: unknown command: {other}\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("flowlens-cli: {command} failed: {e}");
            ExitCode::FAILURE
        }
    }
}

/// One-shot commands: call a method, pretty-print the result.
async fn run_simple(command: &str, rest: &[String]) -> Result<(), String> {
    let pipe = pipe_name();
    let mut client = connect(&pipe).map_err(|e| format!("connect {pipe} failed: {e}"))?;
    let (method, params) = match command {
        "ping" => (methods::PING, None),
        "status" => (methods::GET_STATUS, None),
        "stats" => (methods::GET_STATS, None),
        "start" => (methods::CAPTURE_START, start_params(rest)?),
        "stop" => (methods::CAPTURE_STOP, None),
        "sessions" => (methods::LIST_SESSIONS, None),
        "proxy-status" => (methods::PROXY_STATUS, None),
        "ca-install" => (methods::CA_INSTALL, scope_params(rest)?),
        "ca-uninstall" => (methods::CA_UNINSTALL, scope_params(rest)?),
        other => return Err(format!("unhandled command {other}")),
    };
    let value = tokio::time::timeout(CALL_TIMEOUT, client.call(method, params))
        .await
        .map_err(|_| format!("timed out calling {method}"))?
        .map_err(|e| e.to_string())?;
    println!(
        "{}",
        serde_json::to_string_pretty(&value).unwrap_or_default()
    );
    Ok(())
}

fn scope_params(rest: &[String]) -> Result<Option<Value>, String> {
    let mut scope = "user";
    let mut iter = rest.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--scope" => {
                scope = iter.next().ok_or("--scope requires a value")?;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    match scope {
        "user" | "machine" => Ok(Some(json!({ "scope": scope }))),
        other => Err(format!("unknown scope {other:?} (user|machine)")),
    }
}

fn start_params(rest: &[String]) -> Result<Option<Value>, String> {
    let mut mode = "http_only";
    let mut engine: Option<String> = None;
    let mut iter = rest.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--mode" => {
                mode = iter.next().ok_or("--mode requires a value")?;
            }
            "--engine" => {
                engine = Some(iter.next().ok_or("--engine requires a value")?.to_string());
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    if mode != "http_only" && mode != "all_ip" {
        return Err(format!("unknown mode {mode:?} (http_only|all_ip)"));
    }
    let mut params = json!({ "mode": mode });
    if let Some(engine) = engine {
        match engine.as_str() {
            "auto" | "netfilter" | "mock" | "tun" => params["engine"] = json!(engine),
            other => {
                return Err(format!(
                    "unknown engine {other:?} (auto|netfilter|mock|tun)"
                ))
            }
        }
    }
    Ok(Some(params))
}

async fn run_capture(rest: &[String]) -> Result<(), String> {
    let mut mode = "http_only".to_string();
    let mut engine: Option<String> = None;
    let mut script: Option<String> = None;
    let mut limit: Option<u64> = None;
    let mut iter = rest.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--mode" => {
                mode = iter.next().ok_or("--mode requires a value")?.to_string();
            }
            "--engine" => {
                engine = Some(iter.next().ok_or("--engine requires a value")?.to_string());
            }
            "--script" => {
                let path = iter.next().ok_or("--script requires a path")?;
                script =
                    Some(std::fs::read_to_string(path).map_err(|e| format!("read {path}: {e}"))?);
            }
            "--limit" => {
                let value = iter.next().ok_or("--limit requires a number")?;
                limit = Some(
                    value
                        .parse()
                        .map_err(|_| format!("invalid --limit {value:?}"))?,
                );
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    if mode != "http_only" && mode != "all_ip" {
        return Err(format!("unknown mode {mode:?} (http_only|all_ip)"));
    }

    let pipe = pipe_name();
    let mut client = connect(&pipe).map_err(|e| format!("connect {pipe} failed: {e}"))?;

    // Subscribe first so no early event is missed, then start the capture.
    let sub = tokio::time::timeout(CALL_TIMEOUT, client.call(methods::SUBSCRIBE, None))
        .await
        .map_err(|_| "timed out calling subscribe".to_string())?
        .map_err(|e| e.to_string())?;
    if sub.get("subscribed") != Some(&json!(true)) {
        return Err(format!("unexpected subscribe reply: {sub}"));
    }

    let mut params = json!({ "mode": mode });
    if let Some(engine) = engine {
        match engine.as_str() {
            "auto" | "netfilter" | "mock" | "tun" => params["engine"] = json!(engine),
            other => {
                return Err(format!(
                    "unknown engine {other:?} (auto|netfilter|mock|tun)"
                ))
            }
        }
    }
    if let Some(text) = script {
        params["script"] = Value::String(text);
    }
    let started = tokio::time::timeout(
        CALL_TIMEOUT,
        client.call(methods::CAPTURE_START, Some(params)),
    )
    .await
    .map_err(|_| "timed out calling capture_start".to_string())?
    .map_err(|e| format!("capture_start rejected: {e}"))?;
    eprintln!(
        "# capture started: {}",
        serde_json::to_string(&started).unwrap_or_default()
    );

    let mut seen: u64 = 0;
    enum Step {
        Interrupted,
        Message(Option<Incoming>),
    }
    loop {
        // The ctrl_c handler runs only after the read future is dropped, so
        // `client` is free for use inside the match arms below.
        let step = tokio::select! {
            _ = tokio::signal::ctrl_c() => Step::Interrupted,
            message = client.read_incoming() => {
                Step::Message(message.map_err(|e| e.to_string())?)
            }
        };

        match step {
            Step::Interrupted => {
                let _ = client.call(methods::CAPTURE_STOP, None).await;
                eprintln!("# interrupted, stopped capture");
                break;
            }
            Step::Message(Some(Incoming::Notification { method, params })) => {
                match method.as_str() {
                    methods::EVENT_NOTIFICATION => {
                        println!("{}", serde_json::to_string(&params).unwrap_or_default());
                        seen += 1;
                        if limit == Some(seen) {
                            eprintln!("# limit of {seen} event(s) reached, stopping capture");
                            let _ = client.call(methods::CAPTURE_STOP, None).await;
                            // Keep draining until `capture-stopped` arrives.
                        }
                    }
                    "capture-stopped" => break,
                    "events-lagged" => {
                        eprintln!(
                            "# warning: event subscriber lagged, {} event(s) skipped",
                            params.map(|p| p["skipped"].to_string()).unwrap_or_default()
                        );
                    }
                    other => eprintln!("# unhandled notification: {other}"),
                }
            }
            // Reply to capture_stop; nothing to print.
            Step::Message(Some(Incoming::Response(_))) => {}
            // Service closed the pipe.
            Step::Message(None) => break,
        }
    }

    eprintln!("# {seen} event(s) received");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usage_lists_all_commands() {
        assert!(USAGE.contains("capture"));
        assert!(USAGE.contains("stats"));
        assert!(USAGE.contains("doctor"));
    }

    #[test]
    fn start_params_reject_unknown_input() {
        assert!(start_params(&["--mode".into(), "all_ip".into()]).is_ok());
        assert_eq!(
            start_params(&["--mode".into(), "all_ip".into()])
                .unwrap()
                .unwrap()["mode"],
            json!("all_ip")
        );
        assert!(start_params(&["--mode".into(), "sideways".into()]).is_err());
        assert!(start_params(&["--mode".into()]).is_err());
        assert!(start_params(&["--bogus".into()]).is_err());
        assert_eq!(
            start_params(&[]).unwrap().unwrap()["mode"],
            json!("http_only")
        );
    }
}
