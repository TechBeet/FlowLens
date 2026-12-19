//! Error surface for `flowlens-tls`.

#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    #[error("certificate generation: {0}")]
    Rcgen(#[from] rcgen::Error),

    #[error("pem processing: {0}")]
    Pem(String),

    #[error("sni must not be empty")]
    EmptySni,

    #[error("ca: {0}")]
    Ca(String),

    #[error("trust store: {0}")]
    Store(String),

    #[error("tls handshake: {0}")]
    Handshake(String),

    #[error("tls: {0}")]
    Rustls(#[from] rustls::Error),

    #[error("io: {0}")]
    Io(#[from] std::io::Error),

    #[error("proxy: {0}")]
    Proxy(String),
}

pub type TlsResult<T> = Result<T, TlsError>;
