use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use flowlens_core::event_bus::BroadcastEventBus;

#[cfg(feature = "windivert")]
use flowlens_capture::{start_capture, CaptureHandle, DEFAULT_HTTPS_FILTER};

/// MITM upstream source-port segment. The MITM listener binds its upstream
/// connects to this segment so the WinDivert redirect filter can exclude them
/// and avoid redirecting our own upstream traffic back into the listener.
pub const UPSTREAM_SRC_PORT_START: u16 = 18100;
pub const UPSTREAM_SRC_PORT_END: u16 = 18199;

/// Engine configuration.
#[derive(Debug, Clone)]
pub struct EngineConfig {
    /// WinDivert filter string (only used when `windivert` feature enabled).
    #[cfg(feature = "windivert")]
    pub windivert_filter: String,
    /// MITM listener bind address (default: 0.0.0.0:18080, all interfaces so
    /// WinDivert-redirected packets arriving at the NIC IP reach the listener).
    pub mitm_bind_addr: SocketAddr,
    /// Upstream connect timeout for MITM.
    pub upstream_timeout: Duration,
    /// Maximum number of sessions to keep in memory (RingStore capacity).
    pub max_sessions: usize,
    /// Event bus channel capacity.
    pub bus_capacity: usize,
    /// Optional directory for persistent session storage (JSONL + index).
    /// If None, only in-memory RingStore is used.
    pub persist_path: Option<std::path::PathBuf>,
}

impl Default for EngineConfig {
    fn default() -> Self {
        Self {
            #[cfg(feature = "windivert")]
            windivert_filter: DEFAULT_HTTPS_FILTER.to_string(),
            mitm_bind_addr: "0.0.0.0:18080".parse().unwrap(),
            upstream_timeout: Duration::from_secs(10),
            max_sessions: 10_000,
            bus_capacity: 256,
            persist_path: None,
        }
    }
}

/// Raw packet received from capture engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawPacket {
    pub src_addr: SocketAddr,
    pub dst_addr: SocketAddr,
    pub payload: Vec<u8>,
    pub timestamp_micros: i64,
    pub header_len: usize,
    pub interface_guid: Option<String>,
}

/// Engine error types.
#[derive(Debug, thiserror::Error)]
pub enum EngineError {
    #[error("Engine not installed")]
    NotInstalled,
    #[error("Needs elevation (run as administrator)")]
    NeedsElevation,
    #[error("Device not found: {0}")]
    DeviceNotFound(String),
    #[error("Already running")]
    AlreadyRunning,
    #[error("Not running")]
    NotRunning,
    #[error("Backpressure: queue full")]
    Backpressure,
    #[error(transparent)]
    Other(#[from] anyhow::Error),
}

/// Capture engine trait - abstracts WinDivert, Npcap, and Mock implementations.
pub trait Engine: Send + 'static {
    fn name(&self) -> &'static str;
    fn start(&mut self, cfg: &EngineConfig) -> Result<(), EngineError>;
    fn stop(&mut self) -> Result<(), EngineError>;
    fn is_running(&self) -> bool;

    fn recv_packet(&mut self, timeout: Duration) -> Result<Option<RawPacket>, EngineError>;
    fn recv_batch(&mut self, max: usize) -> Result<Vec<RawPacket>, EngineError>;

    fn send_packet(&mut self, bytes: &[u8], addr: Option<SocketAddr>)
        -> Result<usize, EngineError>;
}

/// WinDivert engine implementation.
#[cfg(feature = "windivert")]
pub struct WinDivertEngine {
    bus: Arc<BroadcastEventBus>,
    #[cfg(feature = "windivert")]
    capture_handle: Option<CaptureHandle>,
}

#[cfg(feature = "windivert")]
impl WinDivertEngine {
    pub fn new(bus: Arc<BroadcastEventBus>) -> Self {
        Self {
            bus,
            #[cfg(feature = "windivert")]
            capture_handle: None,
        }
    }
}

#[cfg(feature = "windivert")]
impl Engine for WinDivertEngine {
    fn name(&self) -> &'static str {
        "WinDivertEngine"
    }

    fn start(&mut self, cfg: &EngineConfig) -> Result<(), EngineError> {
        if self.capture_handle.is_some() {
            return Err(EngineError::AlreadyRunning);
        }

        let handle = start_capture(&cfg.windivert_filter, self.bus.clone())?;
        self.capture_handle = Some(handle);
        Ok(())
    }

    fn stop(&mut self) -> Result<(), EngineError> {
        if let Some(h) = self.capture_handle.take() {
            h.stop();
        }
        Ok(())
    }

    fn is_running(&self) -> bool {
        self.capture_handle.is_some()
    }

    fn recv_packet(&mut self, _timeout: Duration) -> Result<Option<RawPacket>, EngineError> {
        // WinDivert engine uses event bus for packets, not polling
        Ok(None)
    }

    fn recv_batch(&mut self, _max: usize) -> Result<Vec<RawPacket>, EngineError> {
        // WinDivert engine uses event bus for packets, not polling
        Ok(vec![])
    }

    fn send_packet(
        &mut self,
        bytes: &[u8],
        _addr: Option<SocketAddr>,
    ) -> Result<usize, EngineError> {
        // WinDivert send is handled by the capture handle internally
        Ok(bytes.len())
    }
}

/// Npcap engine implementation.
#[cfg(feature = "npcap")]
pub struct NpcapEngine {
    bus: Arc<BroadcastEventBus>,
    #[cfg(feature = "npcap")]
    capture_handle: Option<CaptureHandle>,
    mitm_handle: Option<MitmHandle>,
}

#[cfg(feature = "npcap")]
impl NpcapEngine {
    pub fn new(bus: Arc<BroadcastEventBus>) -> Self {
        Self {
            bus,
            #[cfg(feature = "npcap")]
            capture_handle: None,
            mitm_handle: None,
        }
    }
}

#[cfg(feature = "npcap")]
impl Engine for NpcapEngine {
    fn name(&self) -> &'static str {
        "NpcapEngine"
    }

    fn start(&mut self, cfg: &EngineConfig) -> Result<(), EngineError> {
        if self.capture_handle.is_some() {
            return Err(EngineError::AlreadyRunning);
        }

        let handle = start_capture(&cfg.windivert_filter, self.bus.clone())?;
        self.capture_handle = Some(handle);
        Ok(())
    }

    fn stop(&mut self) -> Result<(), EngineError> {
        if let Some(h) = self.capture_handle.take() {
            h.stop();
        }
        Ok(())
    }

    fn is_running(&self) -> bool {
        self.capture_handle.is_some()
    }

    fn recv_packet(&mut self, _timeout: Duration) -> Result<Option<RawPacket>, EngineError> {
        // Npcap engine uses event bus for packets, not polling
        Ok(None)
    }

    fn recv_batch(&mut self, _max: usize) -> Result<Vec<RawPacket>, EngineError> {
        // Npcap engine uses event bus for packets, not polling
        Ok(vec![])
    }

    fn send_packet(
        &mut self,
        bytes: &[u8],
        _addr: Option<SocketAddr>,
    ) -> Result<usize, EngineError> {
        // Npcap send is handled by the capture handle internally
        Ok(bytes.len())
    }
}

/// Mock engine for testing.
#[allow(dead_code)]
pub struct MockEngine {
    bus: Arc<BroadcastEventBus>,
    packets: Vec<RawPacket>,
    sent_packets: Vec<Vec<u8>>,
    running: bool,
}

impl MockEngine {
    pub fn new(bus: Arc<BroadcastEventBus>, packets: Vec<RawPacket>) -> Self {
        Self {
            bus,
            packets,
            sent_packets: Vec::new(),
            running: false,
        }
    }

    pub fn sent_packets(&self) -> &[Vec<u8>] {
        &self.sent_packets
    }
}

impl Engine for MockEngine {
    fn name(&self) -> &'static str {
        "MockEngine"
    }

    fn start(&mut self, _cfg: &EngineConfig) -> Result<(), EngineError> {
        if self.running {
            return Err(EngineError::AlreadyRunning);
        }
        self.running = true;
        Ok(())
    }

    fn stop(&mut self) -> Result<(), EngineError> {
        if !self.running {
            return Err(EngineError::NotRunning);
        }
        self.running = false;
        Ok(())
    }

    fn is_running(&self) -> bool {
        self.running
    }

    fn recv_packet(&mut self, _timeout: Duration) -> Result<Option<RawPacket>, EngineError> {
        if self.packets.is_empty() {
            return Ok(None);
        }
        Ok(Some(self.packets.remove(0)))
    }

    fn recv_batch(&mut self, max: usize) -> Result<Vec<RawPacket>, EngineError> {
        let mut batch = Vec::new();
        for _ in 0..max {
            if let Some(pkt) = self.packets.pop() {
                batch.push(pkt);
            } else {
                break;
            }
        }
        Ok(batch)
    }

    fn send_packet(
        &mut self,
        bytes: &[u8],
        _addr: Option<SocketAddr>,
    ) -> Result<usize, EngineError> {
        self.sent_packets.push(bytes.to_vec());
        Ok(bytes.len())
    }
}

/// Engine factories.
pub fn create_https_engine(
    _mode: CaptureMode,
    _device: Option<&str>,
) -> Result<Box<dyn Engine>, EngineError> {
    #[cfg(feature = "windivert")]
    {
        let bus = Arc::new(BroadcastEventBus::new(256));
        Ok(Box::new(WinDivertEngine::new(bus)))
    }

    #[cfg(not(feature = "windivert"))]
    {
        Err(EngineError::NotInstalled)
    }
}

pub fn create_all_ip_engine(_device: Option<&str>) -> Result<Box<dyn Engine>, EngineError> {
    #[cfg(feature = "windivert")]
    {
        let bus = Arc::new(BroadcastEventBus::new(256));
        Ok(Box::new(WinDivertEngine::new(bus)))
    }

    #[cfg(not(feature = "windivert"))]
    {
        Err(EngineError::NotInstalled)
    }
}

#[cfg(feature = "npcap")]
pub fn create_npcap_engine(device: &str) -> Result<Box<dyn Engine>, EngineError> {
    let bus = Arc::new(BroadcastEventBus::new(256));
    Ok(Box::new(NpcapEngine::new(bus)))
}

#[cfg(not(feature = "npcap"))]
pub fn create_npcap_engine(_device: &str) -> Result<Box<dyn Engine>, EngineError> {
    Err(EngineError::NotInstalled)
}

pub fn create_mock_engine(packets: Vec<RawPacket>) -> Box<dyn Engine> {
    let bus = Arc::new(BroadcastEventBus::new(256));
    Box::new(MockEngine::new(bus, packets))
}

#[cfg(any(test, feature = "mock"))]
pub fn create_mock_engine_from_script(_script: Script) -> Box<dyn Engine> {
    let bus = Arc::new(BroadcastEventBus::new(256));
    Box::new(MockEngine::new(bus, Vec::new()))
}

/// Capture modes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureMode {
    HttpOnly,
    AllIp,
}

/// Script for MockEngine (for testing).
#[cfg(any(test, feature = "mock"))]
pub struct Script {
    pub packets: Vec<RawPacket>,
    pub delays: Vec<Duration>,
    pub drops: Vec<usize>,
}
