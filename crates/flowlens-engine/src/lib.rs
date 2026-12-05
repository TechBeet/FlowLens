//! Unified capture → MITM → parse → session pipeline for FlowLens.
//!
//! This crate composes:
//! - `flowlens-capture` (WinDivert transparent capture)
//! - `flowlens-tls` (MITM TLS termination, cert issuance, policy)
//! - `flowlens-protocol` (HTTP/1.1, HTTP/2, WebSocket, SSE, gRPC parsing)
//! - `flowlens-attribution` (IP Helper process attribution)
//! - `flowlens-core` (models, event bus, session store)
//!
//! The public API is the `Engine` struct which wires everything together.
//! The `Engine` trait (in `engine_trait.rs`) abstracts WinDivert / Npcap / Mock
//! capture backends.

pub mod engine_trait;
pub mod mitm_listener;
pub mod session_aggregator;

pub use engine_trait::{create_all_ip_engine, create_https_engine, create_mock_engine};
pub use engine_trait::{
    CaptureMode, Engine as CaptureEngine, EngineConfig, EngineError, RawPacket,
};

use std::net::SocketAddr;
use std::sync::Arc;

use anyhow::Result;
use flowlens_attribution::{AttributionEngine, InMemoryAttributionEngine, WindowsIpHelper};
use flowlens_core::{
    event_bus::BroadcastEventBus,
    session_store::{RingStore, SessionStore},
    EventBus,
};
use flowlens_tls::{DomainPolicy, InMemoryTlsEngine, MitmProxy};

#[cfg(feature = "windivert")]
use flowlens_capture::{start_capture, CaptureHandle, DEFAULT_HTTPS_FILTER};

use crate::mitm_listener::{MitmConfig, MitmHandle, MitmListener};
use crate::session_aggregator::SessionAggregator;

/// Main engine handle controlling capture, MITM, and session storage.
///
/// Wraps a `Box<dyn CaptureEngine>` trait object (WinDivert / Npcap / Mock)
/// plus the shared core components (event bus, session store, aggregator,
/// TLS engine, domain policy, attribution).
pub struct Engine {
    config: EngineConfig,
    capture: Box<dyn CaptureEngine>,
    bus: Arc<BroadcastEventBus>,
    store: Arc<RingStore>,
    aggregator: Arc<SessionAggregator>,
    tls_engine: Arc<InMemoryTlsEngine>,
    policy: Arc<DomainPolicy>,
    attribution: Arc<dyn AttributionEngine>,
    mitm_handle: Option<MitmHandle>,
    #[cfg(feature = "windivert")]
    capture_handle: Option<CaptureHandle>,
}

impl Engine {
    /// Create a new engine with the given configuration.
    pub fn new(config: EngineConfig) -> Result<Self> {
        let bus = Arc::new(BroadcastEventBus::new(config.bus_capacity));
        let store = Arc::new(RingStore::new(config.max_sessions));
        let aggregator = Arc::new(SessionAggregator::new(store.clone(), bus.clone()));
        let tls_engine = Arc::new(InMemoryTlsEngine::new());
        let policy = Arc::new(DomainPolicy::new());
        let attribution: Arc<dyn AttributionEngine> = Arc::new(InMemoryAttributionEngine::new(
            Arc::new(WindowsIpHelper::new()),
        ));

        // Default capture engine is Mock (no driver needed).
        let capture: Box<dyn CaptureEngine> = engine_trait::create_mock_engine(Vec::new());

        Ok(Self {
            config,
            capture,
            bus,
            store,
            aggregator,
            tls_engine,
            policy,
            attribution,
            mitm_handle: None,
            #[cfg(feature = "windivert")]
            capture_handle: None,
        })
    }

    /// Get the event bus for live subscription.
    pub fn event_bus(&self) -> Arc<dyn EventBus> {
        self.bus.clone()
    }

    /// Get the session store for querying persisted sessions.
    pub fn session_store(&self) -> Arc<dyn SessionStore> {
        self.store.clone()
    }

    /// Get the session aggregator for in-memory session access.
    pub fn session_aggregator(&self) -> Arc<SessionAggregator> {
        self.aggregator.clone()
    }

    /// Get the TLS engine for CA management and cert issuance.
    pub fn tls_engine(&self) -> Arc<dyn MitmProxy> {
        self.tls_engine.clone()
    }

    /// Get the domain decryption policy (mutable for runtime rule updates).
    pub fn domain_policy(&self) -> Arc<DomainPolicy> {
        self.policy.clone()
    }

    /// Get the attribution engine for process lookup.
    pub fn attribution_engine(&self) -> Arc<dyn AttributionEngine> {
        self.attribution.clone()
    }

    /// Initialize the CA (generate or load root CA cert/key).
    /// Call this before starting MITM or capture.
    pub fn init_ca(&self, cn: &str) -> Result<flowlens_tls::CaInfo> {
        Ok(self.tls_engine.setup_ca(cn)?)
    }

    /// Start the MITM listener on the configured bind address.
    pub async fn start_mitm(&mut self) -> Result<()> {
        let config = MitmConfig {
            bind_addr: self.config.mitm_bind_addr,
            upstream_timeout: self.config.upstream_timeout,
            enable_h2: false,
            rewrite_rules: std::sync::Arc::new(Vec::new()),
            auto_respond_rules: std::sync::Arc::new(Vec::new()),
        };

        let listener = MitmListener::new(
            config,
            self.tls_engine.clone(),
            self.policy.clone(),
            self.aggregator.clone(),
            self.attribution.clone(),
        );

        let handle = listener.run().await?;
        self.mitm_handle = Some(handle);
        Ok(())
    }

    /// Stop the MITM listener.
    pub fn stop_mitm(&mut self) {
        if let Some(h) = self.mitm_handle.take() {
            h.stop();
        }
    }

    /// Start WinDivert transparent capture (requires `windivert` feature + admin).
    #[cfg(feature = "windivert")]
    pub fn start_capture(&mut self) -> Result<()> {
        let handle = start_capture(&self.config.windivert_filter, self.bus.clone())?;
        self.capture_handle = Some(handle);
        Ok(())
    }

    /// Stop WinDivert capture.
    #[cfg(feature = "windivert")]
    pub fn stop_capture(&mut self) {
        if let Some(h) = self.capture_handle.take() {
            h.stop();
        }
    }

    /// Start both MITM listener and WinDivert capture.
    #[cfg(feature = "windivert")]
    pub async fn start_all(&mut self) -> Result<()> {
        self.start_mitm().await?;
        self.start_capture()?;
        Ok(())
    }

    /// Stop both MITM and capture.
    #[cfg(feature = "windivert")]
    pub fn stop_all(&mut self) {
        self.stop_mitm();
        self.stop_capture();
    }

    /// Check if MITM listener is running.
    pub fn is_mitm_running(&self) -> bool {
        self.mitm_handle
            .as_ref()
            .map(|h| h.is_running())
            .unwrap_or(false)
    }

    /// Check if WinDivert capture is running.
    #[cfg(feature = "windivert")]
    pub fn is_capture_running(&self) -> bool {
        self.capture_handle
            .as_ref()
            .map(|h| h.is_running())
            .unwrap_or(false)
    }

    /// Get the MITM listener local address (after start).
    pub fn mitm_local_addr(&self) -> Option<SocketAddr> {
        self.mitm_handle.as_ref().map(|h| h.local_addr)
    }

    /// Flush all in-memory sessions to the backing store.
    pub fn flush_sessions(&self) -> Result<()> {
        self.aggregator.flush().map_err(Into::into)
    }

    /// Get count of active in-memory sessions.
    pub fn active_session_count(&self) -> usize {
        self.aggregator.active_count()
    }

    /// Get the name of the active capture engine.
    pub fn capture_engine_name(&self) -> &'static str {
        self.capture.name()
    }

    /// Swap the capture engine backend (e.g. from Mock to WinDivert).
    pub fn set_capture_engine(&mut self, engine: Box<dyn CaptureEngine>) {
        self.capture = engine;
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        self.stop_mitm();
        #[cfg(feature = "windivert")]
        self.stop_capture();
    }
}

/// Quick self-test that runs without admin/network.
/// Creates an engine, initializes CA, starts MITM on a random port,
/// and verifies the pipeline compiles and starts.
#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn test_engine_selftest() {
        let config = EngineConfig {
            #[cfg(feature = "windivert")]
            windivert_filter: DEFAULT_HTTPS_FILTER.to_string(),
            mitm_bind_addr: "127.0.0.1:0".parse().unwrap(), // OS assigns port
            upstream_timeout: Duration::from_secs(5),
            max_sessions: 100,
            bus_capacity: 16,
        };

        let mut engine = Engine::new(config).unwrap();

        // Initialize CA (ephemeral, not persisted)
        let ca = engine.init_ca("FlowLens SelfTest CA").unwrap();
        assert!(!ca.certificate_pem.is_empty());
        assert!(!ca.private_key.der.is_empty());

        // Start MITM
        engine.start_mitm().await.unwrap();
        assert!(engine.is_mitm_running());
        let addr = engine.mitm_local_addr().unwrap();
        assert_ne!(addr.port(), 0);
        println!("MITM listening on {}", addr);

        // Stop
        engine.stop_mitm();
        assert!(!engine.is_mitm_running());

        // Flush sessions (should be empty)
        engine.flush_sessions().unwrap();
        assert_eq!(engine.active_session_count(), 0);
    }

    #[test]
    fn test_engine_config_default() {
        let config = EngineConfig::default();
        assert_eq!(config.mitm_bind_addr.port(), 18080);
        assert_eq!(config.max_sessions, 10_000);
    }

    #[test]
    fn test_mock_engine_recv() {
        let _bus = Arc::new(BroadcastEventBus::new(16));
        let pkt = RawPacket {
            src_addr: "127.0.0.1:12345".parse().unwrap(),
            dst_addr: "93.184.216.34:80".parse().unwrap(),
            payload: b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".to_vec(),
            timestamp_micros: 1_000_000_000,
            header_len: 20,
            interface_guid: None,
        };
        let mut mock = engine_trait::create_mock_engine(vec![pkt.clone()]);
        assert!(!mock.is_running());
        mock.start(&EngineConfig::default()).unwrap();
        assert!(mock.is_running());

        let recv = mock.recv_packet(Duration::from_millis(10)).unwrap();
        assert_eq!(recv.unwrap(), pkt);
        assert_eq!(mock.recv_packet(Duration::from_millis(10)).unwrap(), None);

        mock.stop().unwrap();
        assert!(!mock.is_running());
    }

    #[test]
    fn test_mock_engine_send() {
        let _bus = Arc::new(BroadcastEventBus::new(16));
        let mut mock = crate::engine_trait::MockEngine::new(_bus, Vec::new());
        let bytes = b"test payload";
        let n = mock.send_packet(bytes, None).unwrap();
        assert_eq!(n, bytes.len());
        assert_eq!(mock.sent_packets(), &[bytes.to_vec()]);
    }
}
