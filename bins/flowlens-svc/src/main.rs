//! FlowLens capture service (M1).
//!
//! Modes:
//! * `--console [--engine auto|windivert|tun|mock] [--replay <file>]`
//!   Run in the foreground with the control plane on the named pipe
//!   (no SCM; WinDivert transparent capture still needs admin rights).
//! * `--run-as-service [--engine …]` — SCM entry point (used by the
//!   installed service; blocks in the service dispatcher).
//! * `install|uninstall|start|stop|query` — SCM lifecycle management
//!   (administrator rights required for everything except `query`).
//!
//! The capture pipeline (WinDivert transparent capture on Windows, replay
//! input for deterministic E2E runs) is wired here; TCP reassembly and MITM
//! are part of the core pipeline.

mod replay;
mod serve;
mod state;
#[cfg(windows)]
mod winsvc;

use flowlens_capture::{Clock, RawPacket, SystemClock};
use flowlens_types::status::EngineKind;
use std::path::PathBuf;
use std::process::ExitCode;
use tracing_subscriber::EnvFilter;

const USAGE: &str = "\
usage: flowlens-svc --console [--engine auto|windivert|tun|mock] [--replay <jsonl>]
       flowlens-svc --run-as-service [--engine auto|windivert|tun|mock]
       flowlens-svc install [--engine auto|windivert|tun|mock] [--exe <path>]
       flowlens-svc uninstall | start | stop | query";
// `auto` (default): resolve to the platform default backend (WinDivert on
// Windows, gVisor/TUN on Linux/macOS).

#[derive(Debug, Clone, PartialEq, Eq)]
enum Command {
    Console {
        engine: EngineKind,
        replay: Option<PathBuf>,
    },
    RunAsService {
        engine: EngineKind,
    },
    Install {
        engine: EngineKind,
        exe: Option<PathBuf>,
    },
    Uninstall,
    Start,
    Stop,
    Query,
}

/// Parse argv into a command. Strict: unknown flags are errors, and an
/// engine name must be one of the known engines.
fn parse_command(args: &[String]) -> Result<Command, String> {
    let mut iter = args.iter().peekable();
    // The default backend preference is `auto` (resolves to the platform
    // default) — never a fixed guess.
    let mut engine = EngineKind::Auto;
    let mut replay: Option<PathBuf> = None;
    let mut exe: Option<PathBuf> = None;
    let mut mode: Option<&str> = None;

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--console" | "--run-as-service" | "install" | "uninstall" | "start" | "stop"
            | "query" => {
                if mode.is_some() {
                    return Err(format!("unexpected second mode argument {arg:?}"));
                }
                mode = Some(arg.as_str());
            }
            "--engine" => {
                let value = iter.next().ok_or("--engine requires a value")?;
                engine = EngineKind::from_name(value)
                    .ok_or_else(|| format!("unknown engine: {value}"))?;
            }
            "--replay" => {
                let value = iter.next().ok_or("--replay requires a path")?;
                replay = Some(PathBuf::from(value));
            }
            "--exe" => {
                let value = iter.next().ok_or("--exe requires a path")?;
                exe = Some(PathBuf::from(value));
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }

    match mode {
        Some("--console") => Ok(Command::Console { engine, replay }),
        Some("--run-as-service") => Ok(Command::RunAsService { engine }),
        Some("install") => Ok(Command::Install { engine, exe }),
        Some("uninstall") => Ok(Command::Uninstall),
        Some("start") => Ok(Command::Start),
        Some("stop") => Ok(Command::Stop),
        Some("query") => Ok(Command::Query),
        Some(other) => Err(format!("unsupported mode {other}")),
        None => Err("no mode given".into()),
    }
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| EnvFilter::new("flowlens_svc=info,flowlens_ipc=info,info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .try_init();
}

/// Load a JSONL replay script; errors carry the file path.
fn load_replay(path: &PathBuf) -> Result<Vec<RawPacket>, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("read replay {}: {e}", path.display()))?;
    replay::parse_script(&text).map_err(|e| format!("replay {}: {e}", path.display()))
}

fn main() -> ExitCode {
    init_tracing();
    let args: Vec<String> = std::env::args().skip(1).collect();

    let command = match parse_command(&args) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("flowlens-svc: {e}\n{USAGE}");
            return ExitCode::from(2);
        }
    };

    match command {
        Command::Console { engine, replay } => {
            let replay = match replay {
                Some(path) => match load_replay(&path) {
                    Ok(p) => p,
                    Err(e) => {
                        eprintln!("flowlens-svc: {e}");
                        return ExitCode::from(2);
                    }
                },
                None => Vec::new(),
            };
            run_console(engine, replay)
        }
        Command::RunAsService { engine } => run_as_service(engine),
        Command::Install { engine, exe } => scm(|_| winsvc_install(engine, exe)),
        Command::Uninstall => scm(|_| {
            #[cfg(windows)]
            {
                winsvc::uninstall()
            }
            #[cfg(not(windows))]
            {
                Err("service control is Windows-only".to_string())
            }
        }),
        Command::Start => scm(|_| {
            #[cfg(windows)]
            {
                winsvc::start()
            }
            #[cfg(not(windows))]
            {
                Err("service control is Windows-only".to_string())
            }
        }),
        Command::Stop => scm(|_| {
            #[cfg(windows)]
            {
                winsvc::stop()
            }
            #[cfg(not(windows))]
            {
                Err("service control is Windows-only".to_string())
            }
        }),
        Command::Query => {
            #[cfg(windows)]
            {
                match winsvc::query() {
                    Ok(s) => {
                        println!("{s}");
                        ExitCode::SUCCESS
                    }
                    Err(e) => {
                        eprintln!("flowlens-svc: {e}");
                        ExitCode::FAILURE
                    }
                }
            }
            #[cfg(not(windows))]
            {
                eprintln!("flowlens-svc: service control is Windows-only");
                ExitCode::FAILURE
            }
        }
    }
}

fn scm(f: impl FnOnce(()) -> Result<(), String>) -> ExitCode {
    match f(()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("flowlens-svc: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(windows)]
fn winsvc_install(engine: EngineKind, exe: Option<PathBuf>) -> Result<(), String> {
    let path = winsvc::install(engine, exe)?;
    println!("installed {} -> {}", winsvc::SERVICE_NAME, path.display());
    Ok(())
}

#[cfg(not(windows))]
fn winsvc_install(_engine: EngineKind, _exe: Option<PathBuf>) -> Result<(), String> {
    Err("service control is Windows-only".to_string())
}

fn run_as_service(engine: EngineKind) -> ExitCode {
    #[cfg(windows)]
    {
        tracing::info!(engine = engine.as_str(), "service dispatcher starting");
        match winsvc::run_as_service() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("flowlens-svc: {e}");
                ExitCode::FAILURE
            }
        }
    }
    #[cfg(not(windows))]
    {
        let _ = engine;
        eprintln!("flowlens-svc: --run-as-service is Windows-only");
        ExitCode::FAILURE
    }
}

fn run_console(engine: EngineKind, replay: Vec<RawPacket>) -> ExitCode {
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("flowlens-svc: cannot build tokio runtime: {e}");
            return ExitCode::FAILURE;
        }
    };

    let started = SystemClock.now_micros();
    tracing::info!(
        engine = engine.as_str(),
        replay_packets = replay.len(),
        started_at_micros = started,
        version = env!("CARGO_PKG_VERSION"),
        abi = flowlens_types::ABI_VERSION,
        "flowlens service starting (console mode)"
    );

    let external = async {
        if let Err(e) = tokio::signal::ctrl_c().await {
            tracing::warn!(error = %e, "ctrl-c handler unavailable");
            std::future::pending::<()>().await;
        }
    };

    match runtime.block_on(serve::serve(engine, replay, external)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("flowlens-svc: control plane failed: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn console_mode_defaults_to_auto() {
        // The default preference resolves to the platform backend; it is
        // never a hardcoded backend.
        assert_eq!(
            parse_command(&args(&["--console"])).unwrap(),
            Command::Console {
                engine: EngineKind::Auto,
                replay: None
            }
        );
        assert_eq!(
            parse_command(&args(&["--console", "--engine", "auto"])).unwrap(),
            Command::Console {
                engine: EngineKind::Auto,
                replay: None
            }
        );
    }

    #[test]
    fn console_mode_accepts_engine_and_replay() {
        assert_eq!(
            parse_command(&args(&[
                "--console",
                "--engine",
                "windivert",
                "--replay",
                r"C:\tmp\demo.jsonl"
            ]))
            .unwrap(),
            Command::Console {
                engine: EngineKind::WinDivert,
                replay: Some(PathBuf::from(r"C:\tmp\demo.jsonl")),
            }
        );
    }

    #[test]
    fn service_and_scm_modes_parse() {
        assert_eq!(
            parse_command(&args(&["--run-as-service", "--engine", "windivert"])).unwrap(),
            Command::RunAsService {
                engine: EngineKind::WinDivert
            }
        );
        assert_eq!(
            parse_command(&args(&["install", "--engine", "mock"])).unwrap(),
            Command::Install {
                engine: EngineKind::Mock,
                exe: None
            }
        );
        assert_eq!(
            parse_command(&args(&["uninstall"])).unwrap(),
            Command::Uninstall
        );
        assert_eq!(parse_command(&args(&["start"])).unwrap(), Command::Start);
        assert_eq!(parse_command(&args(&["stop"])).unwrap(), Command::Stop);
        assert_eq!(parse_command(&args(&["query"])).unwrap(), Command::Query);
    }

    #[test]
    fn bad_arguments_are_rejected() {
        assert!(parse_command(&[]).is_err());
        assert!(parse_command(&args(&["--engine", "mock"])).is_err()); // no mode
        assert!(parse_command(&args(&["--console", "--engine"])).is_err());
        assert!(parse_command(&args(&["--console", "--engine", "nope"])).is_err());
        // Removed engines are rejected outright.
        assert!(parse_command(&args(&["--console", "--engine", "netfilter"])).is_err());
        assert!(parse_command(&args(&["--console", "--engine", "proxy"])).is_err());
        assert!(parse_command(&args(&["--console", "--bogus"])).is_err());
        assert!(parse_command(&args(&["--console", "install"])).is_err());
    }
}
