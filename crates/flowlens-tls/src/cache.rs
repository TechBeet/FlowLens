//! Per-SNI `rustls::ServerConfig` cache with an LRU bound of256
//! (plan §7.2: "per-SNI ServerConfig LRU(256)").

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;

use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::ServerConfig;

use crate::ca::{CertificateAuthority, LeafCertificate};
use crate::error::TlsResult;

/// Maximum number of cached per-SNI configurations.
pub const SERVER_CONFIG_CACHE_CAP: usize = 256;

/// ALPN list offered to intercepted clients when the client's own offer is
/// unknown; the upstream connection always mirrors the real client offer
/// (plan §7.3 "ALPN 镜像").
const DEFAULT_ALPN: &[&[u8]] = &[b"h2", b"http/1.1"];

/// LRU cache of ready-to-use server configurations keyed by SNI.
#[derive(Debug)]
pub struct ServerConfigCache {
    entries: HashMap<String, Arc<ServerConfig>>,
    order: VecDeque<String>,
    cap: usize,
}

impl Default for ServerConfigCache {
    fn default() -> Self {
        Self::new(SERVER_CONFIG_CACHE_CAP)
    }
}

impl ServerConfigCache {
    pub fn new(cap: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            cap: cap.max(1),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The configuration for `sni`, issuing a leaf on first use.
    pub fn server_config_for_sni(
        &mut self,
        ca: &CertificateAuthority,
        sni: &str,
    ) -> TlsResult<Arc<ServerConfig>> {
        let key = sni.to_ascii_lowercase();
        if let Some(hit) = self.entries.get(&key) {
            // Refresh recency.
            if let Some(pos) = self.order.iter().position(|k| *k == key) {
                self.order.remove(pos);
            }
            self.order.push_back(key);
            return Ok(Arc::clone(hit));
        }

        let leaf = ca.issue_leaf(&key)?;
        let config = build_server_config(&leaf)?;
        self.entries.insert(key.clone(), Arc::clone(&config));
        self.order.push_back(key);
        while self.entries.len() > self.cap {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            } else {
                break;
            }
        }
        Ok(config)
    }
}

fn build_server_config(leaf: &LeafCertificate) -> TlsResult<Arc<ServerConfig>> {
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.key_pkcs8()));
    let cert = rustls::pki_types::CertificateDer::from(leaf.cert_der().to_vec());
    let mut config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)?;
    config.alpn_protocols = DEFAULT_ALPN.iter().map(|p| p.to_vec()).collect();
    Ok(Arc::new(config))
}
