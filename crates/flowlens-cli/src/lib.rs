//! FlowLens CLI - Command line interface

use clap::{Parser, Subcommand};
use std::path::PathBuf;

#[derive(Parser, Debug)]
#[command(name = "flowlens")]
#[command(about = "A Windows native proxyless HTTP/HTTPS packet capture tool")]
pub struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    /// Start capture with UI
    Start {
        /// Name of the capture session
        #[arg(short, long, default_value = "FlowLens")]
        name: String,
        /// Use GUI mode instead of TUI
        #[arg(short, long)]
        gui: bool,
        /// Force mock mode (skip admin check, useful for testing GUI without Npcap/admin)
        #[arg(long)]
        mock: bool,
        /// Print status report and exit
        #[arg(long, default_value = "false")]
        status: bool,
        /// Print last 20 events and exit
        #[arg(long, default_value = "false")]
        events: bool,
        /// Print active filters and exit
        #[arg(long, default_value = "false")]
        filters: bool,
    },
    /// Stop a running capture
    Stop {
        #[arg(short, long, default_value = "FlowLens")]
        name: String,
    },
    /// Capture traffic with filters
    Capture {
        /// Filter by PID
        #[arg(long)]
        pid: Option<u32>,
        /// Filter by hostname
        #[arg(long)]
        host: Option<String>,
        /// MCP server port
        #[arg(short, long, default_value = "5000")]
        port: u16,
        /// Capture duration in seconds (0 = run until Ctrl+C)
        #[arg(long, default_value = "0")]
        duration: u64,
        /// SQLite database file to persist sessions into
        #[arg(long, default_value = "flowlens.db")]
        db: PathBuf,
        /// Force mock mode (skip Npcap/admin, useful for testing)
        #[arg(long)]
        mock: bool,
        /// Print each captured event to stdout
        #[arg(long)]
        verbose: bool,
    },
    /// Export captured sessions
    Export {
        /// Export format: har or saz
        #[arg(long, default_value = "har")]
        format: String,
        /// SQL-like query filter
        #[arg(long)]
        query: Option<String>,
        /// Output file path
        #[arg(long, default_value = "output.har")]
        out: PathBuf,
    },
    /// Cleanup system (uninstall CA, driver)
    Cleanup,
    /// Show version
    Version,
    /// Replay requests from a captured session to a target URL
    Replay {
        /// Session ID to replay
        #[arg(short, long)]
        session_id: u64,
        /// Override base URL for replay destination
        #[arg(long)]
        base_url: Option<String>,
    },
    /// Diff two capture sessions
    Diff {
        /// First session ID
        id_a: u64,
        /// Second session ID
        id_b: u64,
    },
}

/// Check if running as administrator using Windows TokenElevation API
pub fn is_admin() -> bool {
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::HANDLE;
        use windows_sys::Win32::Security::TOKEN_ELEVATION;
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

        unsafe {
            let mut token_handle: HANDLE = std::mem::zeroed();
            if OpenProcessToken(
                GetCurrentProcess(),
                0x0008, // TOKEN_QUERY
                &mut token_handle,
            ) == 0
            {
                return false;
            }

            let mut elevation: TOKEN_ELEVATION = std::mem::zeroed();
            let mut return_len: u32 = 0;

            let success = windows_sys::Win32::Security::GetTokenInformation(
                token_handle,
                20, // TokenElevation
                &mut elevation as *mut _ as *mut _,
                std::mem::size_of::<TOKEN_ELEVATION>() as u32,
                &mut return_len,
            );

            // Close the token handle
            windows_sys::Win32::Foundation::CloseHandle(token_handle);

            success != 0 && elevation.TokenIsElevated != 0
        }
    }
    #[cfg(not(windows))]
    {
        // On non-Windows, check uid == 0 (root)
        cfg_if::cfg_if! {
            if #[cfg(unix)] {
                unsafe { libc::getuid() == 0 }
            } else {
                false
            }
        }
    }
}

/// Ensure we have admin privileges
pub fn ensure_admin() -> anyhow::Result<()> {
    if !is_admin() {
        anyhow::bail!(
            "FlowLens requires administrator privileges.\n\
             Please run as Administrator or use the portable self-elevating launcher."
        );
    }
    Ok(())
}

/// Dispatch a parsed CLI command. Currently implements `Replay`; other commands
/// are handled by the root binary (attic/src/main.rs) in the full application.
pub async fn run(command: Commands) -> anyhow::Result<()> {
    match command {
        Commands::Replay {
            session_id,
            base_url,
        } => {
            use flowlens_core::event_bus::BroadcastEventBus;
            use flowlens_core::session_store::RingStore;
            use flowlens_engine::session_aggregator::SessionAggregator;
            use flowlens_replay::{ReplayConfig, ReplayEngine};
            use flowlens_tls::InMemoryTlsEngine;
            use std::sync::Arc;

            // Build a minimal engine for replay. In the full app this would
            // share the live aggregator; for the CLI we create a fresh one.
            let store = Arc::new(RingStore::new(10_000));
            let bus = Arc::new(BroadcastEventBus::new(256));
            let aggregator = Arc::new(SessionAggregator::new(store, bus));
            let tls = Arc::new(InMemoryTlsEngine::new());
            let engine = ReplayEngine::new(ReplayConfig::default(), aggregator, tls);

            let result = engine
                .replay_session(session_id, base_url.as_deref(), &[], true)
                .await?;

            println!("{}", serde_json::to_string_pretty(&result)?);
            Ok(())
        }
        _ => {
            anyhow::bail!(
                "command not implemented in flowlens-cli run(); use the full FlowLens binary"
            );
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cli_parse_help() {
        let cli = Cli::try_parse_from(["flowlens", "--help"]);
        assert!(cli.is_err()); // --help causes exit
    }

    #[test]
    fn test_is_admin_detection() {
        let is_admin = is_admin();
        println!("Running as admin: {}", is_admin);
        // Just verify it returns a boolean, don't assert specific value
        // since it depends on how the test is run
        let _ = is_admin;
    }
}
