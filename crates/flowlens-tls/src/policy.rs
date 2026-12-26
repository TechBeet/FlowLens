//! Per-host decrypt policy (ADR 0004 `DomainPolicy`).

/// What the interceptor does with one connection, per SNI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SniDecision {
    /// Terminate TLS with a per-host leaf and forward in the clear.
    Intercept,
    /// Byte-transparent relay; the flow is reported `decrypted = false`.
    Passthrough,
}

/// One ordered rule. `wildcard` matches single-label subdomains
/// (`*.example.com` covers `a.example.com` but neither `example.com` nor
/// `a.b.example.com`), per ADR 0004.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DomainRule {
    pub domain: String,
    pub decrypt: bool,
    pub wildcard: bool,
}

impl DomainRule {
    pub fn exact(domain: impl Into<String>, decrypt: bool) -> Self {
        Self {
            domain: domain.into().to_ascii_lowercase(),
            decrypt,
            wildcard: false,
        }
    }

    pub fn wildcard(domain: impl Into<String>, decrypt: bool) -> Self {
        Self {
            domain: domain.into().to_ascii_lowercase(),
            decrypt,
            wildcard: true,
        }
    }

    /// Parse `example.com` or `*.example.com` (leading `*.` sets wildcard).
    pub fn parse(spec: &str, decrypt: bool) -> Self {
        let spec = spec.trim().to_ascii_lowercase();
        if let Some(rest) = spec.strip_prefix("*.") {
            Self::wildcard(rest, decrypt)
        } else {
            Self::exact(spec, decrypt)
        }
    }

    fn matches(&self, sni: &str) -> bool {
        let sni = sni.to_ascii_lowercase();
        if self.wildcard {
            // Empty domain = catch-all (local proxy capture).
            if self.domain.is_empty() {
                return true;
            }
            // Exactly one extra label: `a.example.com` matches, `example.com`
            // and `a.b.example.com` do not (ADR 0004 single-label semantics).
            match sni.strip_suffix(&self.domain) {
                Some(prefix) => match prefix.strip_suffix('.') {
                    Some(label) => !label.is_empty() && !label.contains('.'),
                    None => false,
                },
                None => false,
            }
        } else {
            sni == self.domain
        }
    }
}

/// Ordered rules; **first match wins** (ADR 0004 / plan §7.1 item3).
///
/// Fail-safe default: no matching rule means [`SniDecision::Passthrough`]
/// — unknown or SNI-less hosts are never decrypted.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DomainPolicy {
    rules: Vec<DomainRule>,
}

impl DomainPolicy {
    pub fn new(rules: Vec<DomainRule>) -> Self {
        Self { rules }
    }

    /// The fail-safe policy: decrypt nothing.
    pub fn passthrough_all() -> Self {
        Self::default()
    }

    /// Decrypt every TLS host (the local proxy capture mode): a single
    /// catch-all rule that matches any SNI.
    pub fn intercept_all() -> Self {
        Self {
            rules: vec![DomainRule {
                domain: String::new(),
                decrypt: true,
                wildcard: true,
            }],
        }
    }

    pub fn rules(&self) -> &[DomainRule] {
        &self.rules
    }

    /// Append a rule (later rules only matter when earlier ones miss).
    pub fn add(&mut self, rule: DomainRule) {
        self.rules.push(rule);
    }

    /// Remove every rule for `domain` (exact or wildcard); returns how many.
    pub fn remove(&mut self, domain: &str) -> usize {
        let domain = domain.to_ascii_lowercase();
        let before = self.rules.len();
        self.rules.retain(|r| r.domain != domain);
        before - self.rules.len()
    }

    /// Flip `decrypt` on the first rule for `domain`; false if absent.
    pub fn toggle(&mut self, domain: &str) -> bool {
        let domain = domain.to_ascii_lowercase();
        for rule in &mut self.rules {
            if rule.domain == domain {
                rule.decrypt = !rule.decrypt;
                return true;
            }
        }
        false
    }

    /// First matching rule decides; no match (or no SNI) is passthrough.
    pub fn should_decrypt(&self, sni: &str) -> bool {
        self.rules
            .iter()
            .find(|r| r.matches(sni))
            .map(|r| r.decrypt)
            .unwrap_or(false)
    }

    /// ADR 0004 `MitmSession.classify`.
    pub fn classify(&self, sni: Option<&str>) -> SniDecision {
        match sni {
            Some(sni) if self.should_decrypt(sni) => SniDecision::Intercept,
            _ => SniDecision::Passthrough,
        }
    }
}
