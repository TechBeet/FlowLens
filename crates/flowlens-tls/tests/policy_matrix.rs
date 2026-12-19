//! Decrypt-policy matrix (plan §8.2: 规则匹配 proptest ≥200 cases).
//!
//! First-match precedence, wildcard single-label semantics, case
//! insensitivity and the fail-safe default.

use flowlens_tls::{DomainPolicy, DomainRule, SniDecision};
use proptest::prelude::*;

fn policy(rules: &[(&str, bool)]) -> DomainPolicy {
    DomainPolicy::new(
        rules
            .iter()
            .map(|(spec, decrypt)| DomainRule::parse(spec, *decrypt))
            .collect(),
    )
}

#[test]
fn first_matching_rule_wins() {
    // Two rules that both match the same host: the earlier decides.
    let p = policy(&[("x.test", false), ("x.test", true)]);
    assert!(!p.should_decrypt("x.test"), "first match wins");

    // Later rules only ever apply where earlier ones miss.
    let p = policy(&[("a.test", true), ("*.b.test", false)]);
    assert!(p.should_decrypt("a.test"));
    assert!(
        !p.should_decrypt("z.b.test"),
        "second rule scopes to its own domain"
    );
    assert!(
        !p.should_decrypt("other.test"),
        "no rule -> fail-safe passthrough"
    );
}

#[test]
fn wildcard_covers_exactly_one_label() {
    let p = policy(&[("*.example.com", true)]);
    assert!(p.should_decrypt("a.example.com"));
    assert!(p.should_decrypt("A.Example.COM"), "case-insensitive");
    assert!(!p.should_decrypt("example.com"), "apex is not covered");
    assert!(!p.should_decrypt("a.b.example.com"), "two labels are not");
    assert!(!p.should_decrypt("notexample.com"), "suffix must align");
    assert!(
        !p.should_decrypt("example.com.evil.test"),
        "suffix spoofing"
    );
}

#[test]
fn no_rule_means_passthrough() {
    let p = DomainPolicy::passthrough_all();
    assert!(!p.should_decrypt("anything.example"));
    assert_eq!(
        p.classify(Some("anything.example")),
        SniDecision::Passthrough
    );
    assert_eq!(p.classify(None), SniDecision::Passthrough);
}

#[test]
fn missing_sni_is_always_passthrough_even_with_decrypt_rules() {
    let p = policy(&[("example.com", true)]);
    assert_eq!(p.classify(None), SniDecision::Passthrough);
}

#[test]
fn add_remove_toggle_follow_the_contract() {
    let mut p = DomainPolicy::passthrough_all();
    assert!(p.add_is_insert(DomainRule::exact("a.test", false)));
    assert!(p.toggle("a.test"));
    assert!(p.should_decrypt("a.test"));
    assert!(p.toggle("a.test"));
    assert!(!p.should_decrypt("a.test"));
    assert_eq!(p.remove("a.test"), 1);
    assert_eq!(p.remove("a.test"), 0, "second remove is a no-op");
    assert!(p.rules().is_empty());
}

trait AddIsInsert {
    fn add_is_insert(&mut self, rule: DomainRule) -> bool;
}

impl AddIsInsert for DomainPolicy {
    fn add_is_insert(&mut self, rule: DomainRule) -> bool {
        let before = self.rules().len();
        self.add(rule);
        self.rules().len() == before + 1
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// `should_decrypt` agrees with `classify` for every host.
    #[test]
    fn classify_agrees_with_should_decrypt(
        spec in "[a-z0-9.-]{1,40}",
        host in "[a-z0-9.-]{1,40}",
        decrypt in any::<bool>(),
    ) {
        let p = policy(&[(spec.as_str(), decrypt)]);
        prop_assert_eq!(
            p.classify(Some(&host)),
            if p.should_decrypt(&host) { SniDecision::Intercept } else { SniDecision::Passthrough }
        );
    }

    /// An exact rule only ever matches its own host (case-insensitively).
    #[test]
    fn exact_rule_scope(
        spec in "[a-z0-9.-]{1,30}",
        host in "[a-z0-9.-]{1,30}",
        decrypt in any::<bool>(),
    ) {
        let p = policy(&[(spec.as_str(), decrypt)]);
        let matched = p.should_decrypt(&host);
        prop_assert_eq!(matched, spec.eq_ignore_ascii_case(&host));
    }

    /// The fail-safe: with no rules nothing decrypts, whatever the host.
    #[test]
    fn empty_policy_never_decrypts(host in "[a-z0-9.-]{0,60}") {
        let p = DomainPolicy::passthrough_all();
        prop_assert!(!p.should_decrypt(&host));
        prop_assert_eq!(p.classify(Some(&host)), SniDecision::Passthrough);
    }

    /// A wildcard never decrypts the apex it stems from.
    #[test]
    fn wildcard_never_matches_the_apex(spec in "[a-z0-9.-]{1,30}") {
        let rule = format!("*.{spec}");
        let p = policy(&[(rule.as_str(), true)]);
        prop_assert!(!p.should_decrypt(&spec), "apex must not match");
        prop_assert!(p.should_decrypt(&format!("x.{spec}")), "one label must match");
        prop_assert!(!p.should_decrypt(&format!("x.y.{spec}")), "two labels must not");
    }

    /// Adding a decrypt rule then removing every trace restores the
    /// fail-safe default.
    #[test]
    fn add_then_remove_restores_passthrough(spec in "[a-z0-9.-]{1,30}") {
        let mut p = DomainPolicy::passthrough_all();
        p.add(DomainRule::parse(&spec, true));
        prop_assert!(p.should_decrypt(&spec));
        prop_assert_eq!(p.remove(&spec), 1);
        prop_assert!(!p.should_decrypt(&spec));
        prop_assert!(p.rules().is_empty());
    }
}
