//! Default header redaction (plan §9.3: 默认脱敏 Cookie / Authorization /
//! Set-Cookie / token 字段 → `[REDACTED]`).
//!
//! Redaction applies to every MCP surface that echoes request headers
//! (`get_transaction`, `search_transactions`, `export_as_curl`) — the
//! values never leave the service un-masked. Bodies are **not** redacted
//! (the plan scopes redaction to header fields; bodies are already
//! gated by capture authorization).

/// The mask written over sensitive values.
pub const REDACTED: &str = "[REDACTED]";

/// Exact header names that are always sensitive (case-insensitive).
const SENSITIVE_EXACT: &[&str] = &["cookie", "authorization", "set-cookie"];

/// Substring rule: any header whose name contains `token` (case-
/// insensitive) is sensitive — `x-csrf-token`, `Token`, `auth-token`
/// all match (plan: "token 字段").
const SENSITIVE_CONTAINS: &str = "token";

/// Whether a header *name* is sensitive under the default policy.
pub fn is_sensitive(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    SENSITIVE_EXACT.contains(&lower.as_str()) || lower.contains(SENSITIVE_CONTAINS)
}

/// Apply the default redaction policy to one header list.
pub fn redact_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| {
            let masked = if is_sensitive(name) {
                REDACTED.to_string()
            } else {
                value.clone()
            };
            (name.clone(), masked)
        })
        .collect()
}

/// Redact a single value when its key is sensitive (curl `-H` emission).
pub fn redact_pair(name: &str, value: &str) -> String {
    if is_sensitive(name) {
        REDACTED.to_string()
    } else {
        value.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pair(name: &str, value: &str) -> (String, String) {
        (name.into(), value.into())
    }

    #[test]
    fn the_default_policy_masks_each_named_rule() {
        // Cookie / Authorization / Set-Cookie — exact, any case.
        assert!(is_sensitive("Cookie"));
        assert!(is_sensitive("cookie"));
        assert!(is_sensitive("AUTHORIZATION"));
        assert!(is_sensitive("Set-Cookie"));
        assert!(is_sensitive("set-cookie"));
        // token substring — any name containing it.
        assert!(is_sensitive("x-csrf-token"));
        assert!(is_sensitive("Token"));
        assert!(is_sensitive("X-Auth-Token"));
        assert!(is_sensitive("refresh_token"));
    }

    #[test]
    fn ordinary_headers_pass_through_unchanged() {
        for name in [
            "host",
            "content-type",
            "content-length",
            "user-agent",
            "accept",
            "x-request-id",
            "authorization-state", // contains "auth" but not "token"
            "cookie-policy",       // contains "cookie" but is not Cookie
        ] {
            assert!(!is_sensitive(name), "{name} must not be masked");
        }
    }

    #[test]
    fn redact_headers_masks_values_and_keeps_order() {
        let headers = vec![
            pair("host", "api.test"),
            pair("Cookie", "session=abc"),
            pair("content-type", "application/json"),
            pair("Authorization", "Bearer xyz"),
            pair("x-csrf-token", "t0k3n"),
            pair("Set-Cookie", "a=b"),
            pair("x-trace", "plain"),
        ];
        let out = redact_headers(&headers);
        assert_eq!(out.len(), headers.len(), "no header is dropped");
        assert_eq!(out[0], headers[0], "ordinary header untouched");
        assert_eq!(out[1].1, REDACTED);
        assert_eq!(out[2].1, "application/json");
        assert_eq!(out[3].1, REDACTED);
        assert_eq!(out[4].1, REDACTED);
        assert_eq!(out[5].1, REDACTED);
        assert_eq!(out[6].1, "plain");
        // The original value never appears anywhere in the output.
        let flat = out
            .iter()
            .map(|(_, v)| v.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(!flat.contains("session=abc"));
        assert!(!flat.contains("Bearer xyz"));
        assert!(!flat.contains("t0k3n"));
    }

    #[test]
    fn redact_pair_matches_the_header_rule() {
        assert_eq!(redact_pair("authorization", "secret"), REDACTED);
        assert_eq!(redact_pair("X-Token", "secret"), REDACTED);
        assert_eq!(redact_pair("accept", "*/*"), "*/*");
    }

    #[test]
    fn empty_list_stays_empty() {
        assert!(redact_headers(&[]).is_empty());
    }
}
