//! Capture whitelist configuration: which apps/domains get MITM-decrypted.
//!
//! Default (empty whitelist) = zero impact: all traffic passes through unchanged.
//! Only processes/domains the user explicitly selects are intercepted.

use serde::{Deserialize, Serialize};

/// Whitelist of process image names and/or domains to intercept.
/// Default = capture all traffic (proxy software still exempted).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CaptureConfig {
    /// Process image names (lowercase .exe stems) to intercept. e.g. ["msedgewe", "chrome"]
    #[serde(default)]
    pub process_whitelist: Vec<String>,
    /// Domains to intercept (SNI substring match). e.g. ["api.example.com", "*.google.com"]
    #[serde(default)]
    pub domain_whitelist: Vec<String>,
    /// When true, whitelist semantics invert: these are BLOCKED from interception.
    /// (HDP's "过滤掉" menu)
    #[serde(default)]
    pub blacklist_mode: bool,
    /// 全局捕获：true = 劫持所有应用（代理软件仍豁免）。
    /// 与 whitelist 互斥：capture_all=true 时忽略 whitelist。
    #[serde(default = "default_capture_all")]
    pub capture_all: bool,
}

fn default_capture_all() -> bool {
    true
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            process_whitelist: Vec::new(),
            domain_whitelist: Vec::new(),
            blacklist_mode: false,
            capture_all: true,
        }
    }
}

impl CaptureConfig {
    /// Empty config = passive, never intercept anything.
    pub fn passive() -> Self {
        Self {
            process_whitelist: Vec::new(),
            domain_whitelist: Vec::new(),
            blacklist_mode: false,
            capture_all: false,
        }
    }

    /// Returns true when this config would intercept no traffic at all.
    pub fn is_passive(&self) -> bool {
        self.process_whitelist.is_empty() && self.domain_whitelist.is_empty() && !self.capture_all
    }

    /// 全局捕获模式：true = 劫持所有应用（代理软件仍豁免）。
    pub fn is_capturing_all(&self) -> bool {
        self.capture_all
    }

    /// Check if a process image name matches the whitelist.
    pub fn matches_process(&self, image_name: &str) -> bool {
        if self.capture_all {
            return true;
        }
        if self.is_passive() {
            return false;
        }
        let lower = image_name.to_ascii_lowercase();
        let hit = self
            .process_whitelist
            .iter()
            .any(|w| lower == w.to_ascii_lowercase() || lower.contains(w));
        if self.blacklist_mode {
            !hit
        } else {
            hit
        }
    }

    /// Check if an SNI domain matches the whitelist (substring / wildcard).
    pub fn matches_domain(&self, sni: &str) -> bool {
        if self.capture_all {
            return true;
        }
        if self.is_passive() {
            return false;
        }
        let lower = sni.to_ascii_lowercase();
        let hit = self.domain_whitelist.iter().any(|w| {
            let wl = w.to_ascii_lowercase();
            if let Some(rest) = wl.strip_prefix("*.") {
                lower.ends_with(rest) || lower == rest
            } else {
                lower.contains(&wl)
            }
        });
        if self.blacklist_mode {
            !hit
        } else {
            hit
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_captures_all() {
        assert!(CaptureConfig::default().is_capturing_all());
        assert!(CaptureConfig::default().matches_process("chrome.exe"));
        assert!(CaptureConfig::default().matches_domain("example.com"));
    }

    #[test]
    fn passive_config_intercepts_nothing() {
        assert!(CaptureConfig::passive().is_passive());
        assert!(!CaptureConfig::passive().matches_process("chrome.exe"));
        assert!(!CaptureConfig::passive().matches_domain("example.com"));
    }

    #[test]
    fn whitelist_matches_process() {
        let cfg = CaptureConfig {
            process_whitelist: vec!["chrome".into(), "msedge".into()],
            capture_all: false,
            ..Default::default()
        };
        assert!(cfg.matches_process("chrome.exe"));
        assert!(cfg.matches_process("msedgewe.exe"));
        assert!(!cfg.matches_process("classin.exe"));
    }

    #[test]
    fn whitelist_matches_domain_wildcard() {
        let cfg = CaptureConfig {
            domain_whitelist: vec!["*.google.com".into(), "api.example.com".into()],
            capture_all: false,
            ..Default::default()
        };
        assert!(cfg.matches_domain("www.google.com"));
        assert!(cfg.matches_domain("api.example.com"));
        assert!(!cfg.matches_domain("evil.com"));
    }

    #[test]
    fn blacklist_mode_inverts() {
        let cfg = CaptureConfig {
            process_whitelist: vec!["classin".into()],
            blacklist_mode: true,
            capture_all: false,
            ..Default::default()
        };
        assert!(!cfg.matches_process("classin.exe"));
        assert!(cfg.matches_process("chrome.exe"));
    }

    #[test]
    fn capture_all_ignores_whitelist() {
        let cfg = CaptureConfig {
            capture_all: true,
            process_whitelist: vec!["chrome".into()],
            ..Default::default()
        };
        assert!(!cfg.is_passive());
        assert!(cfg.is_capturing_all());
        assert!(cfg.matches_process("anything.exe"));
        assert!(cfg.matches_domain("anywhere.com"));
    }
}
