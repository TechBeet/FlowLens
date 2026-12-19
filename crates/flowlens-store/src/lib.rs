//! Session storage for the traffic table (M2/W4): the [`SessionStore`]
//! contract plus the bounded in-memory [`RingStore`].
//!
//! The trait is the seam M4 plugs `DiskStore`/`SqliteStore` into; this
//! crate ships the in-memory implementation the M2 table needs:
//!
//! - hard row capacity (10k default, 5k on 32-bit targets per R5),
//! - overflow evicts the oldest inserted row and reports it to the caller,
//! - `list` implements the `list_sessions` contract: newest session id
//!   first, case-insensitive host/method filters, status code-or-class
//!   filter, offset/limit pagination with an unpaginated `total`.
//!
//! Nothing here touches the network or the filesystem: the crate is
//! platform-independent (`DEVELOPMENT_PLAN.md` §4).

mod blob;
mod error;
mod har;
mod ring;
mod sqlite;

pub use blob::BlobStore;
pub use error::{StoreError, StoreResult};
pub use har::{export_har, export_har_doc, import_har, HarDoc, HarEntry};
pub use ring::{default_capacity, RingStore, DEFAULT_CAPACITY_32, DEFAULT_CAPACITY_64};
pub use sqlite::SqliteStore;

use flowlens_types::events::{SessionFilter, SessionPage, SessionSummary};

/// Storage contract for session rows.
///
/// Implementations are expected to be bounded: [`RingStore`] enforces a
/// hard capacity by evicting the oldest inserted row first.
pub trait SessionStore {
    /// Insert a row, or replace it in place when `session_id` is already
    /// retained (a replacement neither reorders nor evicts). When a *new*
    /// row would exceed capacity, the oldest inserted row is evicted first
    /// and returned so callers can surface the drop; otherwise `None`.
    fn upsert(&mut self, row: SessionSummary) -> Option<SessionSummary>;

    /// The retained row with this id, if any.
    ///
    /// Owned (not borrowed) so backends that keep rows outside the process
    /// — SQLite in M4 — can implement the same contract.
    fn get(&self, session_id: u64) -> Option<SessionSummary>;

    /// Remove and return a row (retention sweeps; M4 policies). `None` if
    /// the id is not retained.
    fn remove(&mut self, session_id: u64) -> Option<SessionSummary>;

    /// One page of rows matching `filter`, newest session id first, with
    /// `total` counting matches before pagination — the same contract as
    /// `SessionTable::list` and the `list_sessions` RPC.
    fn list(&self, filter: &SessionFilter) -> SessionPage;

    /// Number of currently retained rows.
    fn len(&self) -> usize;

    /// Whether no rows are retained.
    fn is_empty(&self) -> bool;

    /// Hard row capacity (never zero, even when constructed with 0).
    fn capacity(&self) -> usize;

    /// Rows evicted by capacity overflow since construction.
    fn dropped(&self) -> u64;
}
