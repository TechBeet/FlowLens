//! Fiddler Classic rule import: parse CustomRules.js and convert to FlowLens filter/rewrite rules.
//!
//! Fiddler rules are stored in JavaScript files with `static function` definitions.
//! This module parses the most common rule patterns and converts them to FlowLens rules.

use serde_json::{json, Value};
use std::collections::HashMap;

/// Parse a Fiddler CustomRules.js file and extract filter/rewrite rules.
pub fn parse_fiddler_rules(content: &str) -> Result<Value, String> {
    let mut filter_rules: Vec<Value> = Vec::new();
    let mut rewrite_rules: Vec<Value> = Vec::new();
    let mut auto_respond_rules: Vec<Value> = Vec::new();

    // Parse OnBeforeRequest rules
    if let Some(on_before) = extract_function_body(content, "OnBeforeRequest") {
        parse_on_before_request(
            &on_before,
            &mut filter_rules,
            &mut rewrite_rules,
            &mut auto_respond_rules,
        );
    }

    // Parse OnBeforeResponse rules
    if let Some(on_after) = extract_function_body(content, "OnBeforeResponse") {
        parse_on_before_response(&on_after, &mut filter_rules, &mut rewrite_rules);
    }

    // Parse m_ScriptableRules (static boolean flags)
    if let Some(rules) = extract_scriptable_rules(content) {
        for (key, value) in rules {
            if key.contains("Filters") && value {
                filter_rules.push(json!({
                    "name": format!("Fiddler: {}", key),
                    "target": "Request",
                    "enabled": true,
                    "action": "Block",
                }));
            }
        }
    }

    Ok(json!({
        "filter_rules": filter_rules,
        "rewrite_rules": rewrite_rules,
        "auto_respond_rules": auto_respond_rules,
        "total": filter_rules.len() + rewrite_rules.len() + auto_respond_rules.len(),
    }))
}

/// Extract the body of a named function from JavaScript source.
fn extract_function_body(content: &str, func_name: &str) -> Option<String> {
    let pattern = format!("{}(oSession", func_name);
    let start = content.find(&pattern)?;
    let brace_start = content[start..].find('{')? + start;
    let mut depth = 0;
    let mut end = brace_start;

    for (i, ch) in content[brace_start..].chars().enumerate() {
        if ch == '{' {
            depth += 1;
        }
        if ch == '}' {
            depth -= 1;
            if depth == 0 {
                end = brace_start + i;
                break;
            }
        }
    }

    Some(content[brace_start + 1..end].to_string())
}

/// Extract m_ScriptableRules from the file.
fn extract_scriptable_rules(content: &str) -> Option<HashMap<String, bool>> {
    let start = content.find("m_ScriptableRules")?;
    let section = &content[start..];
    let brace_start = section.find('{')? + start;
    let mut depth = 0;
    let mut end = brace_start;

    for (i, ch) in content[brace_start..].chars().enumerate() {
        if ch == '{' {
            depth += 1;
        }
        if ch == '}' {
            depth -= 1;
            if depth == 0 {
                end = brace_start + i;
                break;
            }
        }
    }

    let body = &content[brace_start + 1..end];
    let mut rules = HashMap::new();

    for line in body.lines() {
        let line = line.trim().trim_end_matches(',');
        // Parse { "key", true } or { "key", false } format
        if let Some(rest) = line.strip_prefix('{') {
            let rest = rest.trim_end_matches('}').trim();
            if let Some((key_part, value_part)) = rest.split_once(',') {
                let key = key_part
                    .trim()
                    .trim_matches('"')
                    .trim_matches('\'')
                    .to_string();
                let value = value_part.trim() == "true";
                rules.insert(key, value);
            }
        }
    }

    Some(rules)
}

/// Parse OnBeforeRequest function body for common patterns.
fn parse_on_before_request(
    body: &str,
    _filter_rules: &mut Vec<Value>,
    rewrite_rules: &mut Vec<Value>,
    auto_respond_rules: &mut Vec<Value>,
) {
    // Pattern: if (oSession.host == "example.com") { oSession.oRequest["X-Custom"] = "..."; }
    // Pattern: if (oSession.host == "example.com") { oSession.utilCreateResponseAndBypassServer(); }
    // Pattern: if (oSession.host == "example.com") { oSession["x-override-host"] = "..."; }

    let lines: Vec<&str> = body.lines().collect();
    let mut i = 0;

    while i < lines.len() {
        let line = lines[i].trim();

        // Detect if (oSession.host == "xxx") or if (oSession.fullUrl.Contains("xxx"))
        if let Some(condition) = parse_host_condition(line) {
            // Collect the block — handle both "if (...) {" and "if (...)\n{"
            let mut block = String::new();
            let brace_on_same_line = line.contains('{');
            i += 1;
            if !brace_on_same_line && i < lines.len() && lines[i].trim().starts_with('{') {
                i += 1;
            }
            let mut depth = if brace_on_same_line { 1 } else { 0 };
            while i < lines.len() {
                for ch in lines[i].chars() {
                    if ch == '{' {
                        depth += 1;
                    }
                    if ch == '}' {
                        depth -= 1;
                    }
                }
                block.push_str(lines[i]);
                block.push('\n');
                if depth == 0 {
                    i += 1;
                    break;
                }
                i += 1;
            }

            // Parse the block contents
            if block.contains("utilCreateResponseAndBypassServer") {
                auto_respond_rules.push(json!({
                    "name": format!("Fiddler Auto-Respond: {}", condition.host),
                    "enabled": true,
                    "host_filter": condition.host,
                    "status_code": 200,
                    "body": "",
                    "content_type": "text/plain",
                }));
            } else if block.contains("oSession[oRequest") || block.contains("oSession.oRequest") {
                // Header modification
                if let Some(header) = extract_header_modification(&block) {
                    rewrite_rules.push(json!({
                        "name": format!("Fiddler Rewrite: {} -> {}", condition.host, header.name),
                        "enabled": true,
                        "target": "Request",
                        "host_filter": condition.host,
                        "operation": "SetHeader",
                        "header_name": header.name,
                        "header_value": header.value,
                    }));
                }
            } else if block.contains("oSession.utilSetRequestBody") {
                rewrite_rules.push(json!({
                    "name": format!("Fiddler Rewrite Body: {}", condition.host),
                    "enabled": true,
                    "target": "Request",
                    "host_filter": condition.host,
                    "operation": "SetBody",
                }));
            } else if block.contains("x-override-host") {
                rewrite_rules.push(json!({
                    "name": format!("Fiddler Host Override: {}", condition.host),
                    "enabled": true,
                    "target": "Request",
                    "host_filter": condition.host,
                    "operation": "SetHost",
                }));
            } else if block.contains("x-override-hostport") {
                rewrite_rules.push(json!({
                    "name": format!("Fiddler HostPort Override: {}", condition.host),
                    "enabled": true,
                    "target": "Request",
                    "host_filter": condition.host,
                    "operation": "SetHostPort",
                }));
            } else if block.contains("x-override-useragent") {
                rewrite_rules.push(json!({
                    "name": format!("Fiddler UA Override: {}", condition.host),
                    "enabled": true,
                    "target": "Request",
                    "host_filter": condition.host,
                    "operation": "SetUserAgent",
                }));
            }
        }

        i += 1;
    }
}

/// Parse OnBeforeResponse function body.
fn parse_on_before_response(
    body: &str,
    _filter_rules: &mut Vec<Value>,
    rewrite_rules: &mut Vec<Value>,
) {
    // Similar patterns for response manipulation
    let lines: Vec<&str> = body.lines().collect();
    let mut i = 0;

    while i < lines.len() {
        let line = lines[i].trim();

        if let Some(condition) = parse_host_condition(line) {
            let mut block = String::new();
            i += 1;
            if i < lines.len() && lines[i].trim().starts_with('{') {
                let mut depth = 0;
                while i < lines.len() {
                    for ch in lines[i].chars() {
                        if ch == '{' {
                            depth += 1;
                        }
                        if ch == '}' {
                            depth -= 1;
                        }
                    }
                    block.push_str(lines[i]);
                    block.push('\n');
                    if depth == 0 {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
            }

            if block.contains("oSession.oResponse") {
                if let Some(header) = extract_header_modification(&block) {
                    rewrite_rules.push(json!({
                        "name": format!("Fiddler Response Rewrite: {} -> {}", condition.host, header.name),
                        "enabled": true,
                        "target": "Response",
                        "host_filter": condition.host,
                        "operation": "SetHeader",
                        "header_name": header.name,
                        "header_value": header.value,
                    }));
                }
            }
        }

        i += 1;
    }
}

struct HostCondition {
    host: String,
}

fn parse_host_condition(line: &str) -> Option<HostCondition> {
    // Match: if (oSession.host == "example.com")
    if let Some(start) = line.find("oSession.host == ") {
        let rest = &line[start + 17..];
        if let Some(host) = extract_string_literal(rest) {
            return Some(HostCondition { host });
        }
    }

    // Match: if (oSession.fullUrl.Contains("example"))
    if let Some(start) = line.find("oSession.fullUrl.Contains(") {
        let rest = &line[start + 26..];
        if let Some(host) = extract_string_literal(rest) {
            return Some(HostCondition { host });
        }
    }

    None
}

fn extract_string_literal(s: &str) -> Option<String> {
    let s = s.trim();
    if let Some(stripped) = s.strip_prefix('"') {
        if let Some(end) = stripped.find('"') {
            return Some(stripped[..end].to_string());
        }
    }
    if let Some(stripped) = s.strip_prefix('\'') {
        if let Some(end) = stripped.find('\'') {
            return Some(stripped[..end].to_string());
        }
    }
    None
}

struct HeaderMod {
    name: String,
    value: String,
}

fn extract_header_modification(block: &str) -> Option<HeaderMod> {
    // Match: oSession.oRequest["X-Custom"] = "value";
    if let Some(start) = block.find("oSession.oRequest[") {
        let rest = &block[start + 18..];
        if let Some(name) = extract_string_literal(rest) {
            if let Some(eq_pos) = rest.find('=') {
                let value_rest = &rest[eq_pos + 1..];
                if let Some(value) = extract_string_literal(value_rest.trim()) {
                    return Some(HeaderMod { name, value });
                }
            }
        }
    }

    // Match: oSession.oResponse["X-Custom"] = "value";
    if let Some(start) = block.find("oSession.oResponse[") {
        let rest = &block[start + 19..];
        if let Some(name) = extract_string_literal(rest) {
            if let Some(eq_pos) = rest.find('=') {
                let value_rest = &rest[eq_pos + 1..];
                if let Some(value) = extract_string_literal(value_rest.trim()) {
                    return Some(HeaderMod { name, value });
                }
            }
        }
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_simple_on_before_request() {
        let content = r#"
        static function OnBeforeRequest(oSession: Session) {
            if (oSession.host == "example.com") {
                oSession.oRequest["X-Custom"] = "test";
            }
        }
        "#;
        let result = parse_fiddler_rules(content).unwrap();
        assert!(!result["rewrite_rules"].as_array().unwrap().is_empty());
    }

    #[test]
    fn test_parse_auto_respond() {
        let content = r#"
        static function OnBeforeRequest(oSession: Session) {
            if (oSession.host == "mock.example.com") {
                oSession.utilCreateResponseAndBypassServer();
            }
        }
        "#;
        let result = parse_fiddler_rules(content).unwrap();
        assert!(!result["auto_respond_rules"].as_array().unwrap().is_empty());
    }

    #[test]
    fn test_parse_scriptable_rules() {
        let content = r#"
        public static RulesOption[] m_ScriptableRules = {
            { "Filters\\Enable Filters", true },
            { "Filters\\Use Conditional Rules", false },
        };
        "#;
        let result = parse_fiddler_rules(content).unwrap();
        assert!(!result["filter_rules"].as_array().unwrap().is_empty());
    }

    #[test]
    fn test_parse_empty_file() {
        let content = "";
        let result = parse_fiddler_rules(content).unwrap();
        assert_eq!(result["total"], 0);
    }

    #[test]
    fn test_parse_full_url_contains() {
        let content = r#"
        static function OnBeforeRequest(oSession: Session) {
            if (oSession.fullUrl.Contains("api.example.com")) {
                oSession.oRequest["X-API-Key"] = "secret";
            }
        }
        "#;
        let result = parse_fiddler_rules(content).unwrap();
        assert!(!result["rewrite_rules"].as_array().unwrap().is_empty());
    }
}
