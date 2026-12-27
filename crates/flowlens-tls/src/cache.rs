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

/// ALPN list offered to intercepted clients. The bridge parses HTTP/1.x,
/// so the interception path pins both sides to `http/1.1` (an h2 client
/// would otherwise negotiate h2 and its streams would be invisible).
const DEFAULT_ALPN: &[&[u8]] = &[b"http/1.1"];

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

    /// The HTTP/1.1-only configuration for `sni`, issuing a leaf on first use.
    pub fn server_config_for_sni(
        &mut self,
        ca: &CertificateAuthority,
        sni: &str,
    ) -> TlsResult<Arc<ServerConfig>> {
        self.server_config_for_sni_alpn(ca, sni, DEFAULT_ALPN)
    }

    /// The configuration for `sni` advertising exactly `alpn` (e.g.
    /// `["h2", "http/1.1"]` when the origin negotiated h2), issuing a leaf
    /// on first use. Cached per (SNI, ALPN) pair.
    pub fn server_config_for_sni_alpn(
        &mut self,
        ca: &CertificateAuthority,
        sni: &str,
        alpn: &[&[u8]],
    ) -> TlsResult<Arc<ServerConfig>> {
        let sni_key = sni.to_ascii_lowercase();
        let alpn_key: String = alpn
            .iter()
            .map(|p| String::from_utf8_lossy(p).into_owned())
            .collect::<Vec<_>>()
            .join(",");
        let key = format!("{sni_key}|{alpn_key}");
        if let Some(hit) = self.entries.get(&key) {
            // Refresh recency.
            if let Some(pos) = self.order.iter().position(|k| *k == key) {
                self.order.remove(pos);
            }
            self.order.push_back(key);
            return Ok(Arc::clone(hit));
        }

        let leaf = ca.issue_leaf(&sni_key)?;
        let config = build_server_config(&leaf, ca.der(), alpn)?;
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

    /// The configuration for a bare-IP target (no SNI), issuing a leaf whose
    /// SAN is `IpAddress`. Keyed by `"ip:<addr>"` so it shares the LRU with
    /// per-SNI configs. See [`CertificateAuthority::issue_leaf_for_ip`].
    pub fn server_config_for_ip(
        &mut self,
        ca: &CertificateAuthority,
        ip: &std::net::IpAddr,
        alpn: &[&[u8]],
    ) -> TlsResult<Arc<ServerConfig>> {
        let alpn_key: String = alpn
            .iter()
            .map(|p| String::from_utf8_lossy(p).into_owned())
            .collect::<Vec<_>>()
            .join(",");
        let key = format!("ip:{ip}|{alpn_key}");
        if let Some(hit) = self.entries.get(&key) {
            if let Some(pos) = self.order.iter().position(|k| *k == key) {
                self.order.remove(pos);
            }
            self.order.push_back(key);
            return Ok(Arc::clone(hit));
        }

        let leaf = ca.issue_leaf_for_ip(ip)?;
        let config = build_server_config(&leaf, ca.der(), alpn)?;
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

fn build_server_config(
    leaf: &LeafCertificate,
    ca_der: &[u8],
    alpn: &[&[u8]],
) -> TlsResult<Arc<ServerConfig>> {
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf.key_pkcs8()));
    // TLS 证书链：叶子在前，签发 CA 在后。只发叶子会让客户端找不到
    // 签发者而无法建立信任链（一律拒绝握手）。
    let leaf_cert = rustls::pki_types::CertificateDer::from(leaf.cert_der().to_vec());
    let ca_cert = rustls::pki_types::CertificateDer::from(ca_der.to_vec());
    let mut config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(vec![leaf_cert, ca_cert], key)?;
    config.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    Ok(Arc::new(config))
}
