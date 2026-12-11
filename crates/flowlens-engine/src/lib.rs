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
use std::sync::{Arc, RwLock};

use anyhow::Result;
use flowlens_attribution::{AttributionEngine, InMemoryAttributionEngine, WindowsIpHelper};
use flowlens_core::{
    event_bus::BroadcastEventBus,
    session_store::SessionStore,
    EventBus,
};
use flowlens_core::rewrite::{AutoRespondRule, RewriteRule};
use flowlens_tls::{DomainPolicy, DomainPolicyAccess, InMemoryTlsEngine, MitmProxy};

#[cfg(feature = "windivert")]
use flowlens_capture::{spawn_redirect, RedirectEngine, DEFAULT_HTTPS_FILTER};

use crate::mitm_listener::{MitmConfig, MitmHandle, MitmListener};
use crate::session_aggregator::SessionAggregator;

/// Wrapper that makes `Arc<RwLock<DomainPolicy>>` usable as `Arc<dyn DomainPolicyAccess>`.
/// Reads the current policy under a read-lock on each `decrypt_enabled` call so
/// UI edits to the shared `DomainPolicy` take effect on live traffic (task 3).
#[derive(Clone)]
pub struct SharedPolicyAccess {
    inner: Arc<RwLock<DomainPolicy>>,
}

impl SharedPolicyAccess {
    pub fn new(inner: Arc<RwLock<DomainPolicy>>) -> Self {
        Self { inner }
    }
}

impl flowlens_tls::DomainPolicyAccess for SharedPolicyAccess {
    fn decrypt_enabled(&self, host: &str) -> bool {
        let guard = self.inner.read().unwrap_or_else(|p| p.into_inner());
        guard.decrypt_enabled(host)
    }
}

impl Default for SharedPolicyAccess {
    fn default() -> Self {
        Self::new(Arc::new(RwLock::new(DomainPolicy::new())))
    }
}

/// Main engine handle controlling capture, MITM, and session storage.
///
/// Wraps a `Box<dyn CaptureEngine>` trait object (WinDivert / Npcap / Mock)
/// plus the shared core components (event bus, session store, aggregator,
/// TLS engine, domain policy, attribution).
pub struct Engine {
    config: EngineConfig,
    capture: Box<dyn CaptureEngine>,
    bus: Arc<BroadcastEventBus>,
    store: Arc<dyn SessionStore>,
    aggregator: Arc<SessionAggregator>,
    tls_engine: Arc<InMemoryTlsEngine>,
    /// Shared with the UI so rule edits take effect on live traffic (task 3).
    policy: Arc<RwLock<DomainPolicy>>,
    /// Shared rewrite rules for live traffic (task 3).
    rewrite_rules: Arc<RwLock<Vec<RewriteRule>>>,
    /// Shared auto-respond rules for live traffic (task 3).
    auto_respond_rules: Arc<RwLock<Vec<AutoRespondRule>>>,
    attribution: Arc<dyn AttributionEngine>,
    mitm_handle: Option<MitmHandle>,
    #[cfg(feature = "windivert")]
    redirect_handle: Option<flowlens_capture::RedirectHandle>,
}

impl Engine {
    /// Create a new engine with the given configuration.
    pub fn new(config: EngineConfig) -> Result<Self> {
        let bus = Arc::new(BroadcastEventBus::new(config.bus_capacity));

        // Persistent store: HybridStore (RingStore hot + DiskStore replay) when
        // `persist_path` is set; otherwise in-memory RingStore only.
        let store: Arc<dyn SessionStore> = match &config.persist_path {
            Some(dir) => {
                let secs = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs())
                    .unwrap_or(0);
                let run_id = format!("flowlens_{secs}");
                let disk = Arc::new(flowlens_core::session_store::DiskStore::new(dir, run_id)?);
                Arc::new(flowlens_core::session_store::HybridStore::new(
                    Arc::new(flowlens_core::session_store::RingStore::new(config.max_sessions)),
                    disk,
                ))
            }
            None => Arc::new(flowlens_core::session_store::RingStore::new(config.max_sessions)),
        };

        let aggregator = Arc::new(SessionAggregator::new(store.clone(), bus.clone()));
        let tls_engine = Arc::new(InMemoryTlsEngine::new());
        let policy = Arc::new(RwLock::new(DomainPolicy::new()));
        let rewrite_rules = Arc::new(RwLock::new(Vec::new()));
        let auto_respond_rules = Arc::new(RwLock::new(Vec::new()));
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
            rewrite_rules,
            auto_respond_rules,
            attribution,
            mitm_handle: None,
            #[cfg(feature = "windivert")]
            redirect_handle: None,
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

    /// Get the concrete CA engine for inspecting the in-memory root CA.
    ///
    /// Task 2.1: exposes the CA so UI commands (`check_ca_status`, `get_ca_pem`,
    /// `generate_ca`) can read the actual CA state instead of a stale
    /// standalone engine.
    pub fn ca_engine(&self) -> Arc<InMemoryTlsEngine> {
        self.tls_engine.clone()
    }

    /// Whether a root CA has been generated in this engine.
    pub fn has_ca(&self) -> bool {
        self.tls_engine.ca_pem().is_some()
    }

    /// Get the domain decryption policy (mutable for runtime rule updates).
    /// Returns the shared `Arc<RwLock<DomainPolicy>>` so UI edits take effect
    /// on live traffic (task 3).
    pub fn domain_policy(&self) -> Arc<RwLock<DomainPolicy>> {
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
            enable_h2: true,
            rewrite_rules: self.rewrite_rules.clone(),
            auto_respond_rules: self.auto_respond_rules.clone(),
        };

        let policy_access: Arc<dyn DomainPolicyAccess> =
            Arc::new(SharedPolicyAccess::new(self.policy.clone()));

        let listener = MitmListener::new(
            config,
            self.tls_engine.clone(),
            policy_access,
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

    /// Start WinDivert transparent redirect (requires `windivert` feature + admin).
    ///
    /// Outbound TCP/443 packets are rewritten to the local MITM listener and
    /// responses are rewritten back, so HTTPS flows through the MITM without
    /// any system proxy configuration.
    #[cfg(feature = "windivert")]
    pub fn start_capture(&mut self) -> Result<()> {
        let mitm_port = self.config.mitm_bind_addr.port();
        let redirect_engine = RedirectEngine::new(mitm_port)?;
        redirect_engine.start()?;
        // The spawned loop takes ownership of `redirect_engine`; the returned
        // handle shares its `running` flag so we can stop the loop later.
        let handle = spawn_redirect(redirect_engine)?;
        self.redirect_handle = Some(handle);
        Ok(())
    }

    /// Stop WinDivert redirect.
    #[cfg(feature = "windivert")]
    pub fn stop_capture(&mut self) {
        if let Some(h) = self.redirect_handle.take() {
            h.stop();
        }
    }

    /// Start both MITM listener and WinDivert redirect.
    #[cfg(feature = "windivert")]
    pub async fn start_all(&mut self) -> Result<()> {
        self.start_mitm().await?;
        self.start_capture()?;
        Ok(())
    }

    /// Stop both MITM and redirect.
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
        self.redirect_handle
            .as_ref()
            .map(|h| h.is_running())
            .unwrap_or(false)
    }

    /// Get the MITM listener local address (after start).
    pub fn mitm_local_addr(&self) -> Option<SocketAddr> {
        self.mitm_handle.as_ref().map(|h| h.local_addr)
    }

    /// Replace the domain decryption policy with an externally owned handle.
    ///
    /// The UI keeps the authoritative policy in `AppState`; injecting that same
    /// `Arc` here means the MITM listener consults the *live* policy, so
    /// domain rules edited in the UI take effect on the next request without
    /// restarting capture (spec 1.C "rules hot-reload"). Must be called before
    /// [`Engine::start_mitm`].
    pub fn set_shared_policy(&mut self, policy: Arc<RwLock<DomainPolicy>>) {
        self.policy = policy;
    }

    /// The current domain decryption policy handle (shared with the owner).
    pub fn shared_policy(&self) -> Arc<RwLock<DomainPolicy>> {
        self.policy.clone()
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
            persist_path: None,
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
