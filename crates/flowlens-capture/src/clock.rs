//! Time source abstraction so engine logic is testable without sleeping
//! (DEVELOPMENT_PLAN.md §1.4: determinism by construction).

use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

/// Monotonic-ish clock in microseconds since the Unix epoch.
pub trait Clock: Send + Sync + 'static {
    fn now_micros(&self) -> i64;
}

/// Production clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_micros(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_micros() as i64)
            .unwrap_or(0)
    }
}

/// Deterministic clock for tests: time only moves when the test says so.
#[derive(Debug, Default)]
pub struct ManualClock {
    now: AtomicI64,
}

impl ManualClock {
    pub fn new(start_micros: i64) -> Self {
        Self {
            now: AtomicI64::new(start_micros),
        }
    }

    /// Advance by `delta` microseconds and return the new time.
    pub fn advance(&self, delta: i64) -> i64 {
        self.now.fetch_add(delta, Ordering::SeqCst) + delta
    }

    pub fn set(&self, value: i64) {
        self.now.store(value, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_micros(&self) -> i64 {
        self.now.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_clock_is_controllable() {
        let c = ManualClock::new(1_000);
        assert_eq!(c.now_micros(), 1_000);
        assert_eq!(c.advance(500), 1_500);
        assert_eq!(c.now_micros(), 1_500);
    }

    #[test]
    fn system_clock_moves_forward() {
        let c = SystemClock;
        let a = c.now_micros();
        assert!(a > 0);
        assert!(c.now_micros() >= a);
    }
}
