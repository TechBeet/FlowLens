//! Kernel-side rule store (M8 W2 item 3, plan §5.4 rule push-down).
//!
//! The service pushes [`RuleSpec`]s down the command ring
//! (`CMD_PUSH_RULE`); they are matched **below** the service so capture
//! noise never crosses the user-mode boundary for flows no rule cares
//! about. Evaluation reuses `flowlens_abi::RuleSpec::matches` — the
//! single predicate both ends compile — and the cross-side test in
//! `cross_tests` proves a wire-round-tripped rule yields the same
//! verdicts as the user-mode evaluation (gate G2: "下推命中与用户态判定
//! 一致", docs/M8_PLAN.md).
//!
//! No allocator: a fixed array in the device extension, first match wins.

use flowlens_abi::{FlowKey, RuleSpec};

/// Fixed rule capacity. `RuleSpec` is 408 bytes, so this bounds the
/// device extension at ~6.6KB of nonpaged pool — cheap next to the
/// dual-ring section, and enough for every per-app/per-port rule the
/// service realistically pushes.
pub const RULE_MAX: usize = 16;

/// Push-down rules held for one device. A zeroed instance (what
/// `IoCreateDevice` gives us) is a valid empty store: `count == 0`.
#[derive(Debug)]
pub struct RuleStore {
    /// Slots `0..count` hold installed rules; the tail is dead space.
    rules: [RuleSpec; RULE_MAX],
    count: u32,
    /// Rules refused because the store was full (fail-open: existing
    /// rules keep matching, the new one is honestly dropped).
    dropped: u32,
}

impl RuleStore {
    /// An explicit empty store (tests; the dispatch path relies on the
    /// zeroed extension instead).
    pub const fn empty() -> Self {
        Self {
            rules: [RuleSpec::ANY; RULE_MAX],
            count: 0,
            dropped: 0,
        }
    }

    /// Install one decoded rule; `false` when the store is full (the
    /// caller then counts the drop and keeps the ring moving).
    pub fn push(&mut self, rule: RuleSpec) -> bool {
        if self.count as usize >= RULE_MAX {
            self.dropped = self.dropped.saturating_add(1);
            return false;
        }
        self.rules[self.count as usize] = rule;
        self.count += 1;
        true
    }

    /// First matching rule's id — the push-down verdict for one flow
    /// (plan §5.4: first match wins, same as the service's evaluation
    /// order).
    pub fn decide(&self, key: &FlowKey<'_>) -> Option<u32> {
        self.rules[..self.count as usize]
            .iter()
            .find(|rule| rule.matches(key))
            .map(|rule| rule.rule_id)
    }

    /// Installed rule count (diagnostics/tests).
    pub fn len(&self) -> usize {
        self.count as usize
    }

    /// Whether no rules are installed (`len` clippy pair).
    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Rules refused for lack of space (diagnostics/tests).
    pub fn dropped(&self) -> u32 {
        self.dropped
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flowlens_abi::{PID_ANY, PORT_ANY_MAX, PORT_ANY_MIN, RULE_PATH_MAX, RULE_SID_MAX};

    fn base_rule(rule_id: u32) -> RuleSpec {
        RuleSpec {
            rule_id,
            protocol: 6,
            sport_min: PORT_ANY_MIN,
            sport_max: PORT_ANY_MAX,
            dport_min: 443,
            dport_max: 443,
            pid: PID_ANY,
            path_len: 0,
            sid_len: 0,
            path: [0; RULE_PATH_MAX],
            sid: [0; RULE_SID_MAX],
        }
    }

    fn key() -> FlowKey<'static> {
        FlowKey {
            protocol: 6,
            sport: 50_000,
            dport: 443,
            pid: 7,
            path: None,
            sid: None,
        }
    }

    #[test]
    fn zeroed_store_is_empty_and_decides_nothing() {
        let store = RuleStore::empty();
        assert!(store.is_empty());
        assert_eq!(store.decide(&key()), None);
        assert_eq!(store.dropped(), 0);
    }

    #[test]
    fn first_matching_rule_wins_by_install_order() {
        let mut store = RuleStore::empty();
        assert!(store.push(base_rule(10)));
        assert!(store.push(base_rule(20)));
        assert_eq!(store.len(), 2);
        assert_eq!(store.decide(&key()), Some(10), "install order = priority");
        // A non-matching flow falls through every rule.
        let miss = FlowKey { dport: 80, ..key() };
        assert_eq!(store.decide(&miss), None);
    }

    #[test]
    fn full_store_drops_honestly_and_keeps_existing_rules() {
        let mut store = RuleStore::empty();
        for i in 0..RULE_MAX {
            assert!(store.push(base_rule(i as u32)), "slot {i} free");
        }
        assert!(!store.push(base_rule(999)), "store full");
        assert_eq!(store.len(), RULE_MAX);
        assert_eq!(store.dropped(), 1);
        assert_eq!(store.decide(&key()), Some(0), "installed rules survive");
    }
}
