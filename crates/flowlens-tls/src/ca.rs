//! Local root CA and per-SNI leaf issuance (plan §7.2, ADR 0004).

use rcgen::{
    BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
    KeyUsagePurpose, SerialNumber, SignatureAlgorithm, PKCS_ECDSA_P256_SHA256, PKCS_RSA_SHA256,
};
use time::{Duration as TimeDuration, OffsetDateTime};

use crate::error::{TlsError, TlsResult};

/// CA key algorithm (plan §7.2: RSA-2048 default, EC P-256 optional).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CaKeyAlgorithm {
    #[default]
    Rsa2048,
    EcdsaP256,
}

impl CaKeyAlgorithm {
    fn signature_algorithm(&self) -> &'static SignatureAlgorithm {
        match self {
            Self::Rsa2048 => &PKCS_RSA_SHA256,
            Self::EcdsaP256 => &PKCS_ECDSA_P256_SHA256,
        }
    }
}

/// Leaf validity window:397 days (plan §7.2), with one day of clock-skew
/// tolerance backwards.
const LEAF_VALIDITY_DAYS: i64 = 397;
/// CA validity: ten years from issuance.
const CA_VALIDITY_DAYS: i64 = 3650;

/// The local root CA: one key + one self-signed certificate.
#[derive(Debug)]
pub struct CertificateAuthority {
    key: KeyPair,
    cert_pem: String,
    cert_der: Vec<u8>,
}

impl CertificateAuthority {
    /// Generate a fresh self-signed CA (first use, or `generate_ca`).
    pub fn generate(common_name: &str, alg: CaKeyAlgorithm) -> Result<Self, TlsError> {
        let mut params = CertificateParams::default();
        params
            .distinguished_name
            .push(DnType::CommonName, common_name);
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        let now = OffsetDateTime::now_utc();
        params.not_before = now - TimeDuration::days(1);
        params.not_after = now + TimeDuration::days(CA_VALIDITY_DAYS);

        let key = KeyPair::generate_for(alg.signature_algorithm())?;
        let cert = params.self_signed(&key)?;
        let cert_pem = cert.pem();
        let cert_der = cert.der().to_vec();
        Ok(Self {
            key,
            cert_pem,
            cert_der,
        })
    }

    /// Reload a persisted CA from its PKCS#8 key + PEM certificate
    /// (the store keeps the key DPAPI-protected, plan §7.2). `alg` must be
    /// the algorithm the key was generated with.
    pub fn from_parts(
        key_pkcs8: &[u8],
        cert_pem: &str,
        alg: CaKeyAlgorithm,
    ) -> Result<Self, TlsError> {
        let key_der = rustls::pki_types::PrivatePkcs8KeyDer::from(key_pkcs8.to_vec());
        let key = KeyPair::from_pkcs8_der_and_sign_algo(&key_der, alg.signature_algorithm())?;
        let cert_pem = cert_pem.to_string();
        // Parses the PEM blocks; constructing an issuer also proves the
        // certificate side of the pair is coherent.
        let cert_der = pem_to_der(&cert_pem)?;
        Issuer::from_ca_cert_pem(&cert_pem, &key)?;
        Ok(Self {
            key,
            cert_pem,
            cert_der,
        })
    }

    /// CA certificate in PEM (export / trust-install input).
    pub fn pem(&self) -> &str {
        &self.cert_pem
    }

    /// CA certificate DER (thumbprint, trust-store install).
    pub fn der(&self) -> &[u8] {
        &self.cert_der
    }

    /// Export the CA certificate as PEM for the manual-install path
    /// (plan §7.2: 导出 PEM 手动路径).
    pub fn export_pem(&self, path: &std::path::Path) -> TlsResult<()> {
        std::fs::write(path, &self.cert_pem)
            .map_err(|e| TlsError::Pem(format!("write {}: {e}", path.display())))?;
        Ok(())
    }

    /// ASCII QR of the CA PEM for out-of-band install (plan §7.2:
    /// 导出 QR 手动路径) — scan or render on another device, then import
    /// the PEM into that machine's trust store.
    pub fn export_qr(&self) -> TlsResult<String> {
        let code = qrcode::QrCode::with_error_correction_level(
            self.cert_pem.as_bytes(),
            qrcode::EcLevel::L,
        )
        .map_err(|e| TlsError::Pem(format!("qr encode: {e}")))?;
        Ok(code.render::<qrcode::render::unicode::Dense1x2>().build())
    }

    /// The CA private key as PKCS#8 for at-rest protection (DPAPI).
    pub fn key_pkcs8(&self) -> Vec<u8> {
        self.key.serialize_der()
    }

    /// Issue a leaf certificate for `sni`: SAN = SNI, ECDSA P-256, a
    /// random20-byte serial number and a397-day window (plan §7.2).
    pub fn issue_leaf(&self, sni: &str) -> Result<LeafCertificate, TlsError> {
        let sni = sni.trim().trim_end_matches('.').to_ascii_lowercase();
        if sni.is_empty() {
            return Err(TlsError::EmptySni);
        }

        let mut params = CertificateParams::new(vec![sni.clone()])?;
        params
            .distinguished_name
            .push(DnType::CommonName, sni.clone());
        params.serial_number = Some(SerialNumber::from(random_bytes(20)));
        let now = OffsetDateTime::now_utc();
        params.not_before = now - TimeDuration::days(1);
        params.not_after = now + TimeDuration::days(LEAF_VALIDITY_DAYS);
        params.insert_extended_key_usage(ExtendedKeyUsagePurpose::ServerAuth);
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];

        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let issuer = Issuer::from_ca_cert_pem(&self.cert_pem, &self.key)?;
        let cert = params.signed_by(&key, &issuer)?;

        Ok(LeafCertificate {
            cert_der: cert.der().to_vec(),
            cert_pem: cert.pem(),
            key,
        })
    }

    /// 为裸 IP 直连签发叶子证书：SAN 用 `IpAddress`（不是 DNS）。
    ///
    /// 客户端对 `https://1.2.3.4` 这类 IP 字面量 URL 不会带 SNI（Chromium
    /// 常规行为），MITM 走 [crate::mitm] 的"无 SNI"分支。若此时仍直通，
    /// 这些连接（如 ClassIn 课程回放服务器）的 HTTPS 全部不可见。用 IP SAN
    /// 签发叶子后，客户端对 IP 的证书校验会命中该 SAN 而通过。
    pub fn issue_leaf_for_ip(&self, ip: &std::net::IpAddr) -> Result<LeafCertificate, TlsError> {
        use rcgen::SanType;
        let san = match ip {
            std::net::IpAddr::V4(v4) => SanType::IpAddress(std::net::IpAddr::V4(*v4)),
            std::net::IpAddr::V6(v6) => SanType::IpAddress(std::net::IpAddr::V6(*v6)),
        };

        let mut params = CertificateParams::default();
        params.subject_alt_names = vec![san];
        params
            .distinguished_name
            .push(DnType::CommonName, ip.to_string());
        params.serial_number = Some(SerialNumber::from(random_bytes(20)));
        let now = OffsetDateTime::now_utc();
        params.not_before = now - TimeDuration::days(1);
        params.not_after = now + TimeDuration::days(LEAF_VALIDITY_DAYS);
        params.insert_extended_key_usage(ExtendedKeyUsagePurpose::ServerAuth);
        params.key_usages = vec![
            KeyUsagePurpose::DigitalSignature,
            KeyUsagePurpose::KeyEncipherment,
        ];

        let key = KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256)?;
        let issuer = Issuer::from_ca_cert_pem(&self.cert_pem, &self.key)?;
        let cert = params.signed_by(&key, &issuer)?;

        Ok(LeafCertificate {
            cert_der: cert.der().to_vec(),
            cert_pem: cert.pem(),
            key,
        })
    }
}

/// One issued per-host leaf (kept alongside its key for rustls).
#[derive(Debug)]
pub struct LeafCertificate {
    cert_der: Vec<u8>,
    cert_pem: String,
    key: KeyPair,
}

impl LeafCertificate {
    pub fn cert_der(&self) -> &[u8] {
        &self.cert_der
    }

    pub fn cert_pem(&self) -> &str {
        &self.cert_pem
    }

    /// Leaf private key as PKCS#8 (what `rustls` wants).
    pub fn key_pkcs8(&self) -> Vec<u8> {
        self.key.serialize_der()
    }
}

fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    // `getrandom` failing means the OS CSPRNG is unavailable; a zero
    // serial would be worse than an error, so panic loudly instead.
    getrandom::getrandom(&mut buf).expect("os csprng unavailable");
    buf
}

fn pem_to_der(pem: &str) -> Result<Vec<u8>, TlsError> {
    use rustls::pki_types::{pem::PemObject, CertificateDer};

    let mut der = Vec::new();
    for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
        let cert = cert.map_err(|e| TlsError::Pem(e.to_string()))?;
        der.extend_from_slice(&cert);
    }
    if der.is_empty() {
        return Err(TlsError::Ca("pem contains no certificate".into()));
    }
    Ok(der)
}
