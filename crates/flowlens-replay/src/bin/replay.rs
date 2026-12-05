//! FlowLens Replay CLI binary.
//!
//! Usage:
//!   flowlens-replay --session-id <ID> [--base-url <URL>] [--rules <JSON>]

use std::sync::Arc;

use flowlens_core::event_bus::BroadcastEventBus;
use flowlens_core::rewrite::RewriteRule;
use flowlens_core::session_store::RingStore;
use flowlens_engine::session_aggregator::SessionAggregator;
use flowlens_replay::{ReplayConfig, ReplayEngine};
use flowlens_tls::InMemoryTlsEngine;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    let mut session_id: Option<u64> = None;
    let mut base_url: Option<String> = None;
    let mut rules_json: Option<String> = None;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--session-id" | "-s" => {
                i += 1;
                session_id = args.get(i).and_then(|s| s.parse().ok());
            }
            "--base-url" | "-b" => {
                i += 1;
                base_url = args.get(i).cloned();
            }
            "--rules" | "-r" => {
                i += 1;
                rules_json = args.get(i).cloned();
            }
            "--help" | "-h" => {
                println!(
                    "Usage: flowlens-replay --session-id <ID> [--base-url <URL>] [--rules <JSON>]"
                );
                return Ok(());
            }
            other => {
                eprintln!("Unknown argument: {other}");
                return Ok(());
            }
        }
        i += 1;
    }

    let session_id = session_id.ok_or_else(|| anyhow::anyhow!("--session-id is required"))?;

    let rules: Vec<RewriteRule> = match rules_json {
        Some(json) => serde_json::from_str(&json)?,
        None => Vec::new(),
    };

    // Build a minimal engine for replay.
    let store = Arc::new(RingStore::new(100));
    let bus = Arc::new(BroadcastEventBus::new(16));
    let aggregator = Arc::new(SessionAggregator::new(store, bus));
    let tls = Arc::new(InMemoryTlsEngine::new());
    let engine = ReplayEngine::new(ReplayConfig::default(), aggregator, tls);

    let result = engine
        .replay_session(session_id, base_url.as_deref(), &rules, true)
        .await?;

    println!("{}", serde_json::to_string_pretty(&result)?);
    Ok(())
}
