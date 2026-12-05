#![allow(clippy::all)]

use clap::Parser;
use flowlens_cli::Cli;
use flowlens_cli::run;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();
    run(cli.command).await
}
