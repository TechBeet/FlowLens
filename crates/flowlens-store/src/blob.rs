//! Blob offload for bodies that do not ride the event ring (plan §9.2/§10:
//! ">1MB 不走环，环内传 BlobRef{store_id, offset, len}"，按需分页拉取).
//!
//! Layout: `<root>/<yyyy-mm-dd>/bodies.bin` — one append-only log per
//! day, records as `[u64 len][bytes]`. A `BlobRef` addresses
//! `{store_id = days-since-epoch, offset = record start, len = payload}`;
//! readers validate the length prefix so a torn tail from a crash fails
//! loudly instead of returning garbage.

use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use flowlens_types::events::BlobRef;
use time::OffsetDateTime;

use crate::error::{StoreError, StoreResult};

/// Append-only blob log rooted at `root`, one file per UTC day.
#[derive(Debug, Clone)]
pub struct BlobStore {
    root: PathBuf,
}

impl BlobStore {
    /// Open (creating if needed) the blob root.
    pub fn new(root: impl Into<PathBuf>) -> StoreResult<Self> {
        let root = root.into();
        std::fs::create_dir_all(&root)?;
        Ok(Self { root })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Append `bytes`, returning the reference that addresses them.
    pub fn write(&self, bytes: &[u8]) -> StoreResult<BlobRef> {
        let now = OffsetDateTime::now_utc();
        let (path, store_id) = self.day_file(now)?;
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)?;
        let offset = file.metadata()?.len();
        file.write_all(&(bytes.len() as u64).to_le_bytes())?;
        file.write_all(bytes)?;
        file.flush()?;
        Ok(BlobRef {
            store_id,
            offset,
            len: bytes.len() as u64,
        })
    }

    /// Read `len` bytes starting `page_offset` into the referenced payload
    /// (the control-plane paged fetch of plan §9.2).
    pub fn read(&self, blob: &BlobRef, page_offset: u64, page_len: u64) -> StoreResult<Vec<u8>> {
        if page_offset >= blob.len {
            return Ok(Vec::new());
        }
        let take = page_len.min(blob.len - page_offset);
        let (path, _) = self.day_file_id(blob.store_id)?;
        let mut file = std::fs::File::open(&path)?;

        // Skip to the record's length prefix and validate it.
        file.seek(SeekFrom::Start(blob.offset))?;
        let mut head = [0u8; 8];
        file.read_exact(&mut head)?;
        let record_len = u64::from_le_bytes(head);
        if record_len != blob.len {
            return Err(StoreError::Blob(format!(
                "record length mismatch at offset {}: header says {record_len}, ref says {}",
                blob.offset, blob.len
            )));
        }
        // Skip to the requested page inside the payload.
        file.seek(SeekFrom::Current(page_offset as i64))?;
        let mut out = vec![0u8; take as usize];
        file.read_exact(&mut out)?;
        Ok(out)
    }

    /// The whole referenced payload (small-blob convenience).
    pub fn read_all(&self, blob: &BlobRef) -> StoreResult<Vec<u8>> {
        self.read(blob, 0, blob.len)
    }

    /// Retention by day count (plan §10 保留策略按天数): delete day
    /// directories older than `keep_days`. Returns directories removed.
    pub fn prune_older_than(&self, keep_days: u32) -> StoreResult<usize> {
        let cutoff = OffsetDateTime::now_utc() - time::Duration::days(keep_days as i64);
        let cutoff_day = day_key(cutoff);
        let mut removed = 0;
        let entries = match std::fs::read_dir(&self.root) {
            Ok(e) => e,
            Err(_) => return Ok(0),
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            // Directory names sort lexicographically like dates (yyyy-mm-dd).
            if name.len() == 10
                && name.as_ref() < cutoff_day.as_str()
                && entry.path().is_dir()
                && std::fs::remove_dir_all(entry.path()).is_ok()
            {
                removed += 1;
            }
        }
        Ok(removed)
    }

    fn day_file(&self, at: OffsetDateTime) -> StoreResult<(PathBuf, u64)> {
        let day = day_key(at);
        let dir = self.root.join(&day);
        std::fs::create_dir_all(&dir)?;
        Ok((dir.join("bodies.bin"), days_since_epoch(at)))
    }

    fn day_file_id(&self, store_id: u64) -> StoreResult<(PathBuf, u64)> {
        let day = epoch_day(store_id)?;
        let dir = self.root.join(day);
        Ok((dir.join("bodies.bin"), store_id))
    }
}

fn day_key(at: OffsetDateTime) -> String {
    format!("{:04}-{:02}-{:02}", at.year(), at.month() as u8, at.day())
}

/// Days since1970-01-01 — the stable `store_id` of a day file.
fn days_since_epoch(at: OffsetDateTime) -> u64 {
    at.unix_timestamp().div_euclid(86_400) as u64
}

fn epoch_day(days: u64) -> StoreResult<String> {
    let ts = (days as i64)
        .checked_mul(86_400)
        .ok_or_else(|| StoreError::Blob(format!("store_id {days} out of range")))?;
    let at = OffsetDateTime::from_unix_timestamp(ts)
        .map_err(|e| StoreError::Blob(format!("store_id {days}: {e}")))?;
    Ok(day_key(at))
}

impl StoreError {
    /// Re-exported for callers matching on time conversion failures.
    pub fn blob(msg: impl Into<String>) -> Self {
        StoreError::Blob(msg.into())
    }
}
