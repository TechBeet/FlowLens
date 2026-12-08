//! Privacy redaction helpers for FlowLens.
//!
//! Redacts sensitive header values and query parameters before sessions are
//! stored or displayed, mitigating credential leakage (Authorization, Cookie,
//! Set-Cookie, API keys, passwords, tokens).

/// Headers whose values should always be redacted.
const SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "proxy-authorization",
];

/// Query parameter keys whose values should always be redacted.
const SENSITIVE_PARAMS: &[&str] = &[
    "token",
    "access_token",
    "refresh_token",
    "api_key",
    "apikey",
    "password",
    "passwd",
    "secret",
    "key",
    "session",
    "sessionid",
    "session_id",
];

const REDACTED: &str = "[REDACTED]";

/// Returns `true` if `name` (case-insensitive) is a sensitive header.
pub fn is_sensitive_header(name: &str) -> bool {
    SENSITIVE_HEADERS
        .iter()
        .any(|&s| s.eq_ignore_ascii_case(name))
}

/// Returns `true` if `key` (case-insensitive) is a sensitive query param.
pub fn is_sensitive_param(key: &str) -> bool {
    SENSITIVE_PARAMS
        .iter()
        .any(|&s| s.eq_ignore_ascii_case(key))
}

/// Redact sensitive header values in a `(name, value)` list.
pub fn redact_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    headers
        .iter()
        .map(|(name, value)| {
            if is_sensitive_header(name) {
                (name.clone(), REDACTED.to_string())
            } else {
                (name.clone(), value.clone())
            }
        })
        .collect()
}

/// Redact sensitive query parameter values in a query string.
pub fn redact_query(query: &str) -> String {
    if query.is_empty() {
        return query.to_string();
    }
    let mut out = String::with_capacity(query.len());
    for (i, part) in query.split('&').enumerate() {
        if i > 0 {
            out.push('&');
        }
        if let Some((k, v)) = part.split_once('=') {
            if is_sensitive_param(k) {
                out.push_str(k);
                out.push('=');
                out.push_str(REDACTED);
            } else {
                out.push_str(part);
            }
        } else {
            out.push_str(part);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_redact_headers_authorization() {
        let headers = vec![
            ("Authorization".to_string(), "Bearer secret123".to_string()),
            ("Content-Type".to_string(), "application/json".to_string()),
        ];
        let redacted = redact_headers(&headers);
        let map: std::collections::HashMap<_, _> = redacted.into_iter().collect();
        assert_eq!(map.get("Authorization"), Some(&"[REDACTED]".to_string()));
        assert_eq!(map.get("Content-Type"), Some(&"application/json".to_string()));
    }

    #[test]
    fn test_redact_headers_cookie_case_insensitive() {
        let headers = vec![("COOKIE".to_string(), "sid=abc".to_string())];
        let redacted = redact_headers(&headers);
        let map: std::collections::HashMap<_, _> = redacted.into_iter().collect();
        assert_eq!(map.get("COOKIE"), Some(&"[REDACTED]".to_string()));
    }

    #[test]
    fn test_redact_query() {
        let q = "foo=bar&access_token=tok123&password=pwd&name=alice";
        let r = redact_query(q);
        assert!(r.contains("foo=bar"));
        assert!(r.contains("access_token=[REDACTED]"));
        assert!(r.contains("password=[REDACTED]"));
        assert!(r.contains("name=alice"));
        assert!(!r.contains("tok123"));
        assert!(!r.contains("pwd"));
    }

    #[test]
    fn test_redact_query_empty() {
        assert_eq!(redact_query(""), "");
    }

    #[test]
    fn test_is_sensitive_header() {
        assert!(is_sensitive_header("authorization"));
        assert!(is_sensitive_header("AUTHORIZATION"));
        assert!(!is_sensitive_header("content-type"));
    }

    #[test]
    fn test_is_sensitive_param() {
        assert!(is_sensitive_param("token"));
        assert!(is_sensitive_param("PASSWORD"));
        assert!(!is_sensitive_param("name"));
    }
}
