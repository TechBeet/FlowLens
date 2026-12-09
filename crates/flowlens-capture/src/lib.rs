//! WinDivert capture engine for FlowLens
//!
//! Provides transparent (no-proxy) HTTPS interception via WinDivert WFP layer.
//! This is the ONLY capture backend in FlowLens. No Npcap, no mock, no WFP driver.

#[cfg(feature = "windivert")]
pub mod redirect;
#[cfg(feature = "windivert")]
pub mod windivert;

#[cfg(feature = "windivert")]
pub use redirect::{rewrite_packet, spawn_redirect, FlowTable, RedirectEngine, RedirectHandle};
#[cfg(feature = "windivert")]
pub use windivert::{
    create_all_ip_engine, create_https_engine, extract_connection_info_from, parse_ipv4,
    spawn_capture, WinDivertEngine, WinDivertFlags, DEFAULT_HTTPS_FILTER,
};

#[cfg(feature = "windivert")]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(feature = "windivert")]
use std::sync::Arc;

#[cfg(feature = "windivert")]
use flowlens_core::event_bus::EventBus;
#[cfg(feature = "windivert")]
use flowlens_core::models::TrafficEvent;
#[cfg(feature = "windivert")]
use tracing::{info, warn};

/// Lightweight handle to control a running capture loop.
#[cfg(feature = "windivert")]
#[derive(Debug, Clone)]
pub struct CaptureHandle {
    running: Arc<AtomicBool>,
}

#[cfg(feature = "windivert")]
impl CaptureHandle {
    /// Stop the capture loop gracefully.
    pub fn stop(&self) {
        self.running.store(false, Ordering::SeqCst);
    }

    /// Check if the capture loop is still running.
    pub fn is_running(&self) -> bool {
        self.running.load(Ordering::SeqCst)
    }
}

/// Start a capture loop that publishes `ConnectionEstablished` events onto the bus.
///
/// Returns a `CaptureHandle` to stop the loop. The loop runs on a background thread.
/// This is the production entry point for real WinDivert capture. It requires
/// the `windivert` feature and administrator privileges.
#[cfg(feature = "windivert")]
pub fn start_capture(filter: &str, bus: Arc<dyn EventBus>) -> anyhow::Result<CaptureHandle> {
    let engine = WinDivertEngine::new(filter, 0, WinDivertFlags::default())?;
    engine.start()?;
    let running = engine.running();
    let handle = CaptureHandle {
        running: running.clone(),
    };
    std::thread::spawn(move || {
        let mut buffer = [0u8; 64 * 2048];
        let mut id_counter: u64 = 0;
        while running.load(Ordering::SeqCst) {
            match engine.recv_batch(&mut buffer, 64, 100) {
                Ok(packets) => {
                    for packet in packets {
                        if let Some(conn) = extract_connection_info_from(&packet, id_counter) {
                            let _ = bus.publish(TrafficEvent::ConnectionEstablished {
                                conn,
                                process: flowlens_core::models::ProcessInfo {
                                    pid: 0,
                                    name: "unknown".to_string(),
                                    exe_path: None,
                                    user_sid: String::new(),
                                    arch: flowlens_core::models::ProcessArch::Unknown,
                                    match_quality: flowlens_core::models::MatchQuality::Unspecified,
                                },
                            });
                            id_counter += 1;
                        }
                        if let Err(e) = engine.send_packet(&packet) {
                            tracing::warn!(err = ?e, "WinDivert re-inject failed");
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(err = ?e, "WinDivert recv error");
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
            }
        }
        tracing::info!("WinDivert capture loop exited");
    });
    Ok(handle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg(feature = "windivert")]
    fn test_default_filter_contains_port_443() {
        assert!(DEFAULT_HTTPS_FILTER.contains("tcp.DstPort == 443"));
        assert!(DEFAULT_HTTPS_FILTER.contains("outbound"));
    }
}
