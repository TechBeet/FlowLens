//! FlowLens TLS: SNI peek, decrypt policy, local CA and the MITM data
//! plane (M3, `DEVELOPMENT_PLAN.md` §7 and ADR 0004).
//!
//! Components:
//! - [`sni`]: non-consuming ClientHello peek (SNI + ALPN extraction),
//! - [`policy`]: per-host decrypt policy (ordered, first match wins),
//! - [`ca`]: local root CA lifecycle and per-SNI leaf issuance,
//! - [`cert_store`]: Windows trust-store install/uninstall/status
//!   (the three-state `CaStatus` of the M3 DoD),
//! - `relay`/`bridge`/`mitm`: the interception data plane (byte-transparent
//!   passthrough, the rustls double bridge, and the CONNECT proxy that
//!   ties them together).
//!
//! Hard promises (plan §7.1): the system proxy is never touched, and
//! decryption only happens for hosts the [`DomainPolicy`] explicitly
//! selects — everything else is a transparent relay.

mod bridge;
mod ca;
mod cache;
#[cfg(windows)]
mod cert_store;
#[cfg(not(windows))]
mod cert_store_nonwindows;
mod error;
mod h2_client;
mod key_store;
mod mitm;
mod nss;
mod policy;
mod record;
mod relay;
mod sni;
mod upstream;
mod ws_rewrite;

pub use bridge::{intercept, BridgeOutcome, HttpTransaction, TxExtras};
pub use ca::{CaKeyAlgorithm, CertificateAuthority, LeafCertificate};
pub use cache::{ServerConfigCache, SERVER_CONFIG_CACHE_CAP};
#[cfg(windows)]
pub use cert_store::{check_ca_status, install_ca, uninstall_ca, CaStatus, StoreScope};
#[cfg(not(windows))]
pub use cert_store_nonwindows::{check_ca_status, install_ca, uninstall_ca, CaStatus, StoreScope};
pub use error::{TlsError, TlsResult};
pub use h2_client::{h2_exchange, h2_exchange_blocking, H2Error, H2Response};
pub use key_store::{
    default_ca_dir, load_ca, protect_key, save_ca, unprotect_key, CA_ALG_FILE, CA_CERT_FILE,
    CA_KEY_FILE,
};
pub use mitm::{MitmEvent, MitmProxy, MitmSettings};
pub use nss::{
    find_certutil, firefox_profiles, nss_install, nss_status, nss_uninstall, with_nss, CA_NICKNAME,
    CA_TRUST_FLAGS,
};
pub use policy::{DomainPolicy, DomainRule, SniDecision};
pub use record::{peek_handshake_facts, FactsPeek, TlsHandshakeFacts};
pub use relay::{connect_tls, relay, relay_duplex, relay_peeked, Prefixed, TransferStats};
pub use sni::{extract_sni, peek_client_hello, ClientHelloInfo, HelloPeek, PEEK_LIMIT};
pub use upstream::{connect_upstream, connect_upstream_async};
pub use ws_rewrite::{WsRewrite, WsRewriter};

/// Upstream trust anchors: the machine's native roots (the same set curl
/// uses), loaded through `rustls-native-certs`. Shared by the MITM proxy
/// capture path and the runnable example.
pub fn native_roots() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    let loaded = rustls_native_certs::load_native_certs();
    let _ = roots.add_parsable_certificates(loaded.certs);
    roots
}
