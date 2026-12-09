//! Fiddler AutoResponder rule importer for FlowLens.
//!
//! Parses Fiddler Classic / Fiddler Everywhere AutoResponder rule files
//! (`.farx` XML or plain-text rule lists) into FlowLens `AutoRespondRule`s.
//!
//! Supported actions:
//! - `200`, `404`, `500`, etc. (status code with optional `:body`)
//! - `*drop` (simulated by `drop_connection: true`)
//! - `*reset` (simulated by `drop_connection: true`)
//! - `*delay:N` (simulated by `delay_ms: N`)
//!
//! Supported match syntax:
//! - String literals (case-insensitive substring match)
//! - `EXACT:...` (case-sensitive exact match)
//! - `regex:...` (regular expression, optional `(?i)` flag)
//! - `NOT:...` (negated substring match)
//! - `*` (match all)

use anyhow::{Context, Result};
use flowlens_core::rewrite::AutoRespondRule;
use std::path::Path;

/// Fiddler AutoResponder rule importer.
pub struct FiddlerRuleImporter;

impl FiddlerRuleImporter {
    pub fn new() -> Self {
        Self
    }

    /// Import rules from a file. Auto-detects between .farx XML and plain text.
    pub fn import(&self, path: &Path) -> Result<Vec<AutoRespondRule>> {
        let content = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read Fiddler rules file: {}", path.display()))?;

        // Detect format: .farx files start with XML declaration or <AutoResponder
        let is_xml = content.trim_start().starts_with('<');
        if is_xml {
            self.parse_farx(&content)
        } else {
            self.parse_text(&content)
        }
    }

    /// Parse .farx XML format (Fiddler Classic / Fiddler Everywhere).
    ///
    /// The `.farx` schema (Fiddler AutoResponder XML) uses an
    /// `<AutoResponder>` root with zero or more `<AutoResponderRule>`
    /// children. Each rule carries the match condition in `Match`, the
    /// action in `Action`, and boolean flags (`Enabled`, `IgnoreCase`).
    ///
    /// A lightweight regex-based extraction is used here because `.farx`
    /// rules are simple flat elements; this avoids pulling in a full XML
    /// pull-parser for a single rule type.
    fn parse_farx(&self, content: &str) -> Result<Vec<AutoRespondRule>> {
        let mut rules = Vec::new();

        // Match each <AutoResponderRule ... /> or <AutoResponderRule ...>
        // opening tag and capture its attribute string.
        let tag_re =
            regex::Regex::new(r"<AutoResponderRule\b([^>]*?)(?:/>|>)")
                .map_err(|e| anyhow::anyhow!("invalid .farx XML: {}", e))?;

        for cap in tag_re.captures_iter(content) {
            let attrs = cap.get(1).map(|m| m.as_str()).unwrap_or("");
            let rule = self.parse_farx_rule_attrs(attrs, rules.len() as u64);
            if let Some(rule) = rule {
                rules.push(rule);
            }
        }

        Ok(rules)
    }

    /// Parse the attribute string of a single `<AutoResponderRule>` element.
    fn parse_farx_rule_attrs(&self, attrs: &str, id: u64) -> Option<AutoRespondRule> {
        let mut match_part = String::new();
        let mut action_part = String::new();
        let mut enabled = true;

        for attr_cap in ATTR_RE.get_or_init(|| {
            regex::Regex::new(r#"(?i)([A-Za-z_]+)\s*=\s*(?:"([^"]*)"|'([^']*)')"#).unwrap()
        }).captures_iter(attrs) {
            let name = attr_cap.get(1).map(|m| m.as_str()).unwrap_or("");
            let value = attr_cap.get(2).map(|m| m.as_str()).unwrap_or("");
            match name {
                "Match" => match_part = unescape_xml(value),
                "Action" => action_part = unescape_xml(value),
                "Enabled" => enabled = value.eq_ignore_ascii_case("true"),
                _ => {}
            }
        }

        if match_part.is_empty() {
            return None;
        }

        let mut rule = AutoRespondRule {
            id,
            enabled,
            ..AutoRespondRule::default()
        };

        // Apply the match part using the same grammar as the plain-text
        // parser (`EXACT:`, `regex:`, `NOT:`, `*`, literal).
        if match_part.eq("*") || match_part.eq_ignore_ascii_case("*") {
            // Match all - keep filters empty.
        } else if let Some(rest) = match_part.strip_prefix("EXACT:") {
            rule.host_filter = rest.to_string();
            rule.path_filter = rest.to_string();
        } else if match_part
            .to_ascii_lowercase()
            .starts_with("regex:")
        {
            rule.path_filter = match_part[6..].trim().to_string();
        } else if match_part.to_ascii_lowercase().starts_with("not:") {
            rule.path_filter = match_part[4..].trim().to_string();
        } else {
            // String literal - case-insensitive substring match.
            rule.host_filter = match_part.clone();
            rule.path_filter = match_part.clone();
        }

        self.parse_action(rule, &action_part)
    }

    /// Parse plain-text Fiddler rules (one rule per line).
    pub fn parse_text(&self, content: &str) -> Result<Vec<AutoRespondRule>> {
        let mut rules = Vec::new();
        let mut id = 0u64;

        for line in content.lines() {
            let line = line.trim();
            // Skip empty lines, comments, and section markers
            if line.is_empty() || line.starts_with('#') || line.starts_with("###") {
                continue;
            }
            // Skip Fiddler directive lines
            if line.starts_with("REGEX,STR") || line.starts_with("IF") {
                continue;
            }

            // Parse "match > action" format
            if let Some((match_part, action_part)) = line.split_once('>') {
                let match_part = match_part.trim();
                let action_part = action_part.trim();
                if let Some(rule) = self.parse_rule(match_part, action_part, id) {
                    rules.push(rule);
                    id += 1;
                }
            }
        }
        Ok(rules)
    }

    /// Parse a single rule line into an `AutoRespondRule`.
    fn parse_rule(
        &self,
        match_part: &str,
        action_part: &str,
        id: u64,
    ) -> Option<AutoRespondRule> {
        let mut rule = AutoRespondRule::default();
        rule.id = id;

        // Parse match part
        if match_part.eq_ignore_ascii_case("*") {
            // Match all - keep host_filter and path_filter empty
        } else if let Some(rest) = match_part.strip_prefix("EXACT:") {
            rule.host_filter = rest.to_string();
            rule.path_filter = rest.to_string();
        } else if match_part.to_ascii_lowercase().starts_with("regex:") {
            let pattern = match_part[6..].trim();
            rule.path_filter = pattern.to_string();
        } else if match_part.to_ascii_lowercase().starts_with("not:") {
            rule.path_filter = match_part[4..].trim().to_string();
        } else {
            // String literal - case-insensitive substring match
            rule.host_filter = match_part.to_string();
            rule.path_filter = match_part.to_string();
        }

        // Parse action part
        self.parse_action(rule, action_part)
    }

    fn parse_action(&self, mut rule: AutoRespondRule, action: &str) -> Option<AutoRespondRule> {
        let action = action.trim();

        if action.eq_ignore_ascii_case("*drop") || action.eq_ignore_ascii_case("*reset") {
            rule.drop_connection = true;
            return Some(rule);
        }

        if let Some(delay) = action
            .to_ascii_lowercase()
            .strip_prefix("*delay:")
            .and_then(|d| d.trim().parse::<u64>().ok())
        {
            rule.delay_ms = delay;
            return Some(rule);
        }

        // Status code with optional body: "200:body" or just "200"
        let (status_str, body) = action
            .split_once(':')
            .map(|(s, b)| (s.trim(), b.to_string()))
            .unwrap_or((action, String::new()));

        rule.status_code = status_str
            .parse::<u16>()
            .ok()
            .unwrap_or(200);
        rule.status_text = status_text_for(rule.status_code).to_string();
        rule.body = body.into_bytes();
        if rule.body.is_empty() {
            rule.body = b"OK".to_vec();
        }
        rule.content_type = "text/plain".to_string();

        Some(rule)
    }
}

/// Map a status code to its standard reason phrase.
fn status_text_for(code: u16) -> &'static str {
    match code {
        100 => "Continue",
        101 => "Switching Protocols",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        407 => "Proxy Authentication Required",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        418 => "I'm a teapot",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Unknown",
    }
}

/// Regex matching a single XML attribute `name="value"` or `name='value'`.
static ATTR_RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();

/// Unescape a small set of XML entities (`&quot;`, `&amp;`, `&lt;`, `&gt;`,
/// `&apos;`) used inside `.farx` attribute values.
fn unescape_xml(value: &str) -> String {
    value
        .replace("&quot;", "\"")
        .replace("&amp;", "&")
        .replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&apos;", "'")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn farx_sample() -> &'static str {
        r#"<?xml version="1.0" encoding="utf-8"?>
<AutoResponder Enabled="true">
  <AutoResponderRule Match="REGEX:^https?://api\.example\.com/.*" Action="200:{&quot;ok&quot;:true}" Enabled="true" />
  <AutoResponderRule Match="EXACT:api.example.com/status" Action="404:Not found" Enabled="false" />
  <AutoResponderRule Match="*" Action="*drop" Enabled="true" />
</AutoResponder>"#
    }

    #[test]
    fn test_parse_farx_rules() {
        let importer = FiddlerRuleImporter::new();
        let rules = importer.parse_farx(farx_sample()).unwrap();
        assert_eq!(rules.len(), 3);

        // Rule 0: regex match -> 200 with JSON body
        assert_eq!(rules[0].status_code, 200);
        assert_eq!(rules[0].body, b"{\"ok\":true}".to_vec());
        assert!(rules[0].enabled);

        // Rule 1: exact match -> 404
        assert_eq!(rules[1].status_code, 404);
        assert!(!rules[1].enabled);

        // Rule 2: match-all -> *drop
        assert!(rules[2].drop_connection);
        assert!(rules[2].enabled);
    }

    #[test]
    fn test_parse_farx_plain_literal() {
        let importer = FiddlerRuleImporter::new();
        let content = r#"<AutoResponder><AutoResponderRule Match="api.example.com/users" Action="200:OK" /></AutoResponder>"#;
        let rules = importer.parse_farx(content).unwrap();
        assert_eq!(rules.len(), 1);
        assert_eq!(rules[0].host_filter, "api.example.com/users");
        assert_eq!(rules[0].path_filter, "api.example.com/users");
        assert_eq!(rules[0].status_code, 200);
    }

    #[test]
    fn test_parse_farx_empty() {
        let importer = FiddlerRuleImporter::new();
        let rules = importer.parse_farx("<AutoResponder></AutoResponder>").unwrap();
        assert!(rules.is_empty());
    }

    #[test]
    fn test_parse_text_rules() {
        let importer = FiddlerRuleImporter::new();
        let content = r#"###
#region Example rules
Regex:^https://api\.example\.com/.* > 200:{"ok":true}
EXACT:api.example.com/status > 404:Not found
* > *drop
"#;
        let rules = importer.parse_text(content).unwrap();
        assert_eq!(rules.len(), 3);
        assert_eq!(rules[0].status_code, 200);
        assert_eq!(rules[0].body, b"{\"ok\":true}".to_vec());
        assert_eq!(rules[1].status_code, 404);
        assert!(rules[2].drop_connection);
    }

    #[test]
    fn test_parse_action_drop() {
        let importer = FiddlerRuleImporter::new();
        let mut rule = AutoRespondRule::default();
        rule.id = 0;
        rule = importer.parse_action(rule, "*drop").unwrap();
        assert!(rule.drop_connection);
    }

    #[test]
    fn test_parse_action_delay() {
        let importer = FiddlerRuleImporter::new();
        let mut rule = AutoRespondRule::default();
        rule.id = 0;
        rule = importer.parse_action(rule, "*delay:5000").unwrap();
        assert_eq!(rule.delay_ms, 5000);
    }

    #[test]
    fn test_parse_action_status_with_body() {
        let importer = FiddlerRuleImporter::new();
        let mut rule = AutoRespondRule::default();
        rule.id = 0;
        rule = importer.parse_action(rule, "500:Internal error").unwrap();
        assert_eq!(rule.status_code, 500);
        assert_eq!(rule.body, b"Internal error".to_vec());
        assert_eq!(rule.status_text, "Internal Server Error");
    }

    #[test]
    fn test_parse_action_status_without_body() {
        let importer = FiddlerRuleImporter::new();
        let mut rule = AutoRespondRule::default();
        rule.id = 0;
        rule = importer.parse_action(rule, "204").unwrap();
        assert_eq!(rule.status_code, 204);
        assert_eq!(rule.status_text, "No Content");
        assert_eq!(rule.body, b"OK".to_vec());
    }

    #[test]
    fn test_parse_text_empty() {
        let importer = FiddlerRuleImporter::new();
        let rules = importer.parse_text("").unwrap();
        assert!(rules.is_empty());
    }
}
