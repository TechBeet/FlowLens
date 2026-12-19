//! Error surface for `flowlens-store`.

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),

    #[error("io: {0}")]
    Io(#[from] std::io::Error),

    #[error("json: {0}")]
    Json(#[from] serde_json::Error),

    #[error("har: {0}")]
    Har(String),

    #[error("blob: {0}")]
    Blob(String),
}

pub type StoreResult<T> = Result<T, StoreError>;
