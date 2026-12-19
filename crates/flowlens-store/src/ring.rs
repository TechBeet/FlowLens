//! Bounded in-memory ring of session rows.

use std::collections::hash_map::Entry;
use std::collections::{HashMap, VecDeque};

use flowlens_types::events::{SessionFilter, SessionPage, SessionSummary};

use crate::SessionStore;

/// Row budget on 64-bit targets (plan §4 default).
pub const DEFAULT_CAPACITY_64: usize = 10_000;
/// Row budget on 32-bit targets: x86 keeps a lower cap so the service's
/// peak footprint stays inside the address-space budget (R5).
pub const DEFAULT_CAPACITY_32: usize = 5_000;

/// Capacity chosen for the compiled target width.
pub fn default_capacity() -> usize {
    if cfg!(target_pointer_width = "32") {
        DEFAULT_CAPACITY_32
    } else {
        DEFAULT_CAPACITY_64
    }
}

/// Fixed-budget session ring: `O(1)` upsert/get, FIFO eviction of the
/// oldest inserted row on overflow, filtered pagination on read.
///
/// Invariants:
/// - `rows.len() <= capacity` at all times;
/// - `order` holds exactly the ids in `rows`, oldest insertion first, so
///   eviction order is stable across wraps;
/// - replacing an existing id updates the row in place (order untouched).
#[derive(Debug, Clone)]
pub struct RingStore {
    rows: HashMap<u64, SessionSummary>,
    /// Insertion order, oldest first — the eviction order.
    order: VecDeque<u64>,
    capacity: usize,
    dropped: u64,
}

impl RingStore {
    /// A ring holding at most `capacity` rows. `capacity == 0` is raised to
    /// 1 so the store is never accidentally write-only.
    pub fn new(capacity: usize) -> Self {
        Self {
            rows: HashMap::new(),
            order: VecDeque::new(),
            capacity: capacity.max(1),
            dropped: 0,
        }
    }

    /// A ring with the target-width default budget (10k / 5k on x86).
    pub fn with_default_capacity() -> Self {
        Self::new(default_capacity())
    }
}

impl Default for RingStore {
    fn default() -> Self {
        Self::with_default_capacity()
    }
}

impl SessionStore for RingStore {
    fn upsert(&mut self, row: SessionSummary) -> Option<SessionSummary> {
        let id = row.session_id;
        if let Entry::Occupied(mut existing) = self.rows.entry(id) {
            // In-place replace: neither reorders nor evicts.
            existing.insert(row);
            return None;
        }
        let mut evicted = None;
        if self.rows.len() >= self.capacity {
            // Evict the oldest inserted row; `order` mirrors `rows`, so the
            // popped id is always present.
            if let Some(oldest) = self.order.pop_front() {
                if let Some(old) = self.rows.remove(&oldest) {
                    self.dropped += 1;
                    evicted = Some(old);
                }
            }
        }
        self.rows.insert(id, row);
        self.order.push_back(id);
        evicted
    }

    fn get(&self, session_id: u64) -> Option<SessionSummary> {
        self.rows.get(&session_id).cloned()
    }

    fn remove(&mut self, session_id: u64) -> Option<SessionSummary> {
        let row = self.rows.remove(&session_id)?;
        // Removals are rare (retention sweeps), so the linear purge of the
        // order deque keeps the two structures exact without an index.
        if let Some(pos) = self.order.iter().position(|&id| id == session_id) {
            self.order.remove(pos);
        }
        Some(row)
    }

    fn list(&self, filter: &SessionFilter) -> SessionPage {
        let filter = filter.clone().clamped();
        let host = filter.host.as_ref().map(|h| h.to_lowercase());
        let method = filter.method.as_ref().map(|m| m.to_lowercase());

        let mut matching: Vec<&SessionSummary> = self
            .rows
            .values()
            .filter(|s| {
                if let Some(host) = &host {
                    match &s.host {
                        Some(actual) if actual.to_lowercase().contains(host) => {}
                        _ => return false,
                    }
                }
                if let Some(method) = &method {
                    match &s.method {
                        Some(actual) if actual.to_lowercase() == *method => {}
                        _ => return false,
                    }
                }
                if let Some(status) = filter.status {
                    match s.status {
                        Some(actual) if status.matches(actual) => {}
                        _ => return false,
                    }
                }
                true
            })
            .collect();
        // Newest session first — same display order as the BTreeMap-backed
        // `SessionTable::list` (ids are monotonic, this is stable).
        matching.sort_by_key(|s| std::cmp::Reverse(s.session_id));

        let total = matching.len();
        let sessions = matching
            .into_iter()
            .skip(filter.offset)
            .take(filter.limit)
            .cloned()
            .collect();
        SessionPage {
            sessions,
            total,
            offset: filter.offset,
            limit: filter.limit,
        }
    }

    fn len(&self) -> usize {
        self.rows.len()
    }

    fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    fn capacity(&self) -> usize {
        self.capacity
    }

    fn dropped(&self) -> u64 {
        self.dropped
    }
}
