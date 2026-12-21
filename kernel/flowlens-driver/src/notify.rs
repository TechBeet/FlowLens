//! Pended cursor reads (M8 W1; interop contract §4.2: a READ pends, one
//! completed read = one event was serialized into the ring, and the
//! completion carries the event ring's write cursor).
//!
//! The state machine is allocation-free and IRP-agnostic — generic over
//! the token — so the exact logic that runs under the cancel spin lock
//! in [`crate::device`] is unit-tested here without a loaded driver.
//! Tokens are `PIRP`s in production and plain integers in tests.

/// Maximum simultaneously pended reads. The contract is single-client
/// (RE §4.1) and the service issues one outstanding read per wait, so a
/// fixed table bounds it without any pool allocation.
pub const MAX_PENDING_READS: usize = 8;

/// FIFO table of reads waiting for the next event cursor. Every access
/// happens under the cancel spin lock (the same lock the cancel routine
/// runs under), so list and cancel cannot deadlock against each other.
pub struct PendingReads<T> {
    slots: [Option<T>; MAX_PENDING_READS],
}

impl<T: Copy> PendingReads<T> {
    pub fn new() -> Self {
        Self {
            slots: [None; MAX_PENDING_READS],
        }
    }

    /// Pend a read. `Ok(())` = stored, the caller returns
    /// STATUS_PENDING; `Err(token)` = table full — the token comes back
    /// so the caller completes it immediately with the current cursor
    /// (a completed read still means "new data" to the contract).
    pub fn try_pend(&mut self, token: T) -> Result<(), T> {
        for slot in self.slots.iter_mut() {
            if slot.is_none() {
                *slot = Some(token);
                return Ok(());
            }
        }
        Err(token)
    }

    /// Hand every pended read to `f` in FIFO order (the event-arrival
    /// path): `f` completes each token with the new cursor.
    pub fn drain(&mut self, mut f: impl FnMut(T)) {
        for slot in self.slots.iter_mut() {
            if let Some(token) = slot.take() {
                f(token);
            }
        }
    }

    /// Remove one pended read (the cancel/cleanup path); `None` when the
    /// token is not pended (already completed or never pended).
    pub fn remove(&mut self, token: &T) -> Option<T>
    where
        T: PartialEq,
    {
        for slot in self.slots.iter_mut() {
            if slot.as_ref() == Some(token) {
                return slot.take();
            }
        }
        None
    }

    pub fn len(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl<T: Copy> Default for PendingReads<T> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pended_reads_complete_in_fifo_order() {
        let mut pending: PendingReads<u64> = PendingReads::new();
        assert!(pending.is_empty());
        assert!(pending.try_pend(10).is_ok());
        assert!(pending.try_pend(11).is_ok());
        assert_eq!(pending.len(), 2);

        let mut completed = Vec::new();
        pending.drain(|token| completed.push(token));
        assert_eq!(completed, vec![10, 11], "FIFO, no reordering");
        assert!(pending.is_empty());
        // Draining twice completes nothing the second time.
        let mut again = Vec::new();
        pending.drain(|token| again.push(token));
        assert!(again.is_empty());
    }

    #[test]
    fn a_full_table_rejects_instead_of_dropping() {
        let mut pending: PendingReads<u64> = PendingReads::new();
        for token in 0..MAX_PENDING_READS as u64 {
            assert!(pending.try_pend(token).is_ok());
        }
        // Full: the token comes back so the caller can complete it
        // immediately with the current cursor — never silently lost.
        assert_eq!(pending.try_pend(99), Err(99));
        assert_eq!(pending.len(), MAX_PENDING_READS);
    }

    #[test]
    fn cancel_removes_exactly_the_target_read() {
        let mut pending: PendingReads<u64> = PendingReads::new();
        assert!(pending.try_pend(10).is_ok());
        assert!(pending.try_pend(11).is_ok());
        assert_eq!(pending.remove(&10), Some(10));
        assert_eq!(pending.remove(&10), None, "already gone");
        assert_eq!(pending.remove(&42), None, "never pended");
        let mut rest = Vec::new();
        pending.drain(|token| rest.push(token));
        assert_eq!(rest, vec![11], "the other read is untouched");
    }
}
