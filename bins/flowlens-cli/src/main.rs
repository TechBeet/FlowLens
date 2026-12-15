//! FlowLens CLI — M0 subset: talk to the running service over the control
//! plane (`ping`, `status`). Capture control commands arrive in M1+.

use flowlens_ipc::{connect, PIPE_NAME};
use std::process::ExitCode;

const USAGE: &str = "usage: flowlens-cli [ping|status]";

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let command = args.first().map(String::as_str).unwrap_or("status");

    let result = match command {
        "ping" | "status" => run(command).await,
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
        Ok(json) => {
            println!(
                "{}",
                serde_json::to_string_pretty(&json).unwrap_or_default()
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("flowlens-cli: {command} failed: {e}");
            ExitCode::FAILURE
        }
    }
}

async fn run(command: &str) -> Result<serde_json::Value, String> {
    let mut client = connect(PIPE_NAME).map_err(|e| e.to_string())?;

    let method = if command == "ping" {
        flowlens_types::methods::PING
    } else {
        flowlens_types::methods::GET_STATUS
    };

    tokio::time::timeout(std::time::Duration::from_secs(5), client.call(method, None))
        .await
        .map_err(|_| format!("timed out talking to {PIPE_NAME} (is the service running?)"))?
        .map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    #[test]
    fn usage_is_printable() {
        assert!(super::USAGE.contains("ping"));
    }
}
