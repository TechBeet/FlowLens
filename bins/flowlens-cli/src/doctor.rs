//! `flowlens-cli doctor` — one-shot sanitized diagnostic export (P5-2).
//!
//! Collects version/ABI, engine & run state, driver/service status, CA
//! state and path, proxy listen state, system info and the errors seen
//! while collecting — then writes one pretty JSON file (default:
//! `Downloads/flowlens-doctor-<epoch>.json`, same convention as the GUI
//! exports; `--out <path>` overrides).
//!
//! **No request/response data ever enters the report**: headers, bodies,
//! cookies, tokens and passwords are excluded by construction (the report
//! only carries status/RPC text), and every free-form string — notably
//! `recent_errors` — additionally passes through [`redact`], which masks
//! sensitive header lines, `key=value` secrets and `Bearer` tokens. The
//! unit tests assert the masking even when the log text literally
//! contains `Cookie:` / `Authorization:` (spec complete-optional-scope).

use flowlens_ipc::{connect, pipe_name};
use flowlens_types::methods;
use serde_json::{json, Value};
use std::path::PathBuf;
use std::time::Duration;

const CALL_TIMEOUT: Duration = Duration::from_secs(5);

/// Header names whose value is masked wholesale (case-insensitive, the
/// name may arrive JSON-quoted in log lines).
const SENSITIVE_HEADERS: &[&str] = &[
    "cookie",
    "set-cookie",
    "authorization",
    "proxy-authorization",
    "x-api-key",
];

/// `key=value` / `key: value` keys whose value is masked (the value runs
/// until `&`, `;`, whitespace or a quote).
const SENSITIVE_KEYS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "token",
    "access_token",
    "refresh_token",
    "secret",
    "api_key",
    "apikey",
    "session",
    "sessionid",
    "auth",
    "sid",
];

/// Mask every secret-shaped span of `text`, line by line.
///
/// Three layers: header lines (`Cookie: …`), JSON-quoted names
/// (`"Cookie": "…"`), and inline `key=value` / `Bearer …` spans. Safe to
/// run repeatedly (the output contains no secret-shaped patterns left).
pub fn redact(text: &str) -> String {
    text.split('\n')
        .map(|line| match line.strip_suffix('\r') {
            // Keep the original line ending so ordinary text round-trips
            // byte-for-byte (`lines()` would eat the `\r`).
            Some(body) => format!("{}\r", redact_line(body)),
            None => redact_line(line),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

fn redact_line(line: &str) -> String {
    // Layer 1: `Name: value` (optionally JSON-quoted name) at line start.
    let head = line.trim_start();
    if let Some(idx) = head.find(':') {
        let name = head[..idx].trim().trim_matches('"');
        if SENSITIVE_HEADERS
            .iter()
            .any(|h| name.eq_ignore_ascii_case(h))
        {
            let indent = &line[..line.len() - head.len()];
            let raw_name = head[..idx].trim_end();
            return format!("{indent}{raw_name}: <redacted>");
        }
    }
    // Layers 2+3: inline key=value spans and bare Bearer tokens.
    redact_inline(line)
}

/// Replace the value of every sensitive `key=` span and every
/// `Bearer <token>` span. Positions come from an ASCII-lowercased copy
/// (same byte length as the original), and replacements run back to front
/// so earlier positions stay valid.
fn redact_inline(line: &str) -> String {
    let lower = line.to_ascii_lowercase();
    let bytes = lower.as_bytes();
    let mut spans: Vec<(usize, usize)> = Vec::new();

    let scan = |needle: &str, spans: &mut Vec<(usize, usize)>| {
        let mut from = 0usize;
        while let Some(rel) = lower[from..].find(needle) {
            let start = from + rel;
            let boundary_ok = start == 0 || !bytes[start - 1].is_ascii_alphanumeric();
            if boundary_ok {
                let value_start = start + needle.len();
                let value_end = lower[value_start..]
                    .find(|c| ['&', ';', ' ', '\t', '"', '\'', '\r'].contains(&c))
                    .map(|i| value_start + i)
                    .unwrap_or(lower.len());
                if value_end > value_start {
                    spans.push((value_start, value_end));
                }
            }
            from = start + needle.len().max(1);
        }
    };

    for key in SENSITIVE_KEYS {
        scan(&format!("{key}="), &mut spans);
    }
    // `Bearer <token>` (also catches `bearer:` style after key scan).
    scan("bearer ", &mut spans);

    if spans.is_empty() {
        return line.to_string();
    }
    spans.sort_by_key(|(s, _)| *s);
    let mut merged: Vec<(usize, usize)> = Vec::with_capacity(spans.len());
    for (start, end) in spans {
        match merged.last_mut() {
            Some(last) if start < last.1 => last.1 = last.1.max(end),
            _ => merged.push((start, end)),
        }
    }

    let mut out = line.to_string();
    for (start, end) in merged.into_iter().rev() {
        out.replace_range(start..end, "<redacted>");
    }
    out
}

/// Default export location: `<home>/Downloads/flowlens-doctor-<epoch>.json`
/// (the GUI exports default to Downloads too; plan/M9 导出可找到性).
fn default_out_path() -> PathBuf {
    let epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let home = std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(PathBuf::from));
    let base = home.unwrap_or_else(std::env::temp_dir);
    base.join("Downloads")
        .join(format!("flowlens-doctor-{epoch}.json"))
}

/// `PROXY_STATUS` carries the full CA PEM for the GUI's install button —
/// a certificate is public data, but it has no business in a diagnostic
/// file and it dwarfs everything else, so it is dropped.
fn sanitize_proxy(mut value: Value) -> Value {
    if let Some(object) = value.as_object_mut() {
        object.remove("ca_pem");
    }
    value
}

/// CA directory listing: file names, sizes and mtimes only — never
/// contents. Mirrors `flowlens-tls::key_store::default_ca_dir` (kept
/// dependency-free on purpose; that function stays authoritative).
fn ca_dir_listing() -> Value {
    #[cfg(windows)]
    let dir = {
        let base = std::env::var("ProgramData").unwrap_or_else(|_| "C:\\ProgramData".into());
        PathBuf::from(base).join("FlowLens").join("ca")
    };
    #[cfg(not(windows))]
    let dir = PathBuf::from("/var/lib/FlowLens/ca");

    let mut files = Vec::new();
    if let Ok(entries) = std::fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let meta = entry.metadata().ok();
            files.push(json!({
                "name": entry.file_name().to_string_lossy(),
                "bytes": meta.as_ref().map(|m| m.len()),
            }));
        }
    }
    json!({ "path": dir.to_string_lossy(), "exists": dir.exists(), "files": files })
}

/// Windows service/driver state via `sc query` (informational; a missing
/// service is reported by sc's own exit text, not treated as an error).
#[cfg(windows)]
fn sc_query(name: &str) -> Value {
    match std::process::Command::new("sc")
        .args(["query", name])
        .output()
    {
        Ok(out) => {
            let text = String::from_utf8_lossy(&out.stdout);
            // Only the STATE line travels: sc's full output is verbose and
            // carries nothing else useful here.
            let state = text
                .lines()
                .find(|l| l.contains("STATE"))
                .map(str::trim)
                .unwrap_or("unknown");
            json!({ "service": name, "state": state, "exit_code": out.status.code() })
        }
        Err(e) => json!({ "service": name, "error": redact(&e.to_string()) }),
    }
}

#[cfg(not(windows))]
fn sc_query(_name: &str) -> Value {
    Value::Null
}

/// Parse `reg query` stdout for the Internet Settings key into the three
/// proxy-related values (never written back — read-only detection).
///
/// Lines have the shape `<name> <REG_TYPE> <data>` (the key path header
/// line carries no type and is ignored). Missing or unparseable values are
/// reported as JSON `null` rather than omitted so the report shape is
/// stable.
fn parse_reg_query_proxy(text: &str) -> Value {
    let mut proxy_enable: Option<u64> = None;
    let mut proxy_server: Option<String> = None;
    let mut auto_config_url: Option<String> = None;

    for line in text.lines() {
        let line = line.trim_start_matches('\u{feff}').trim();
        let tokens: Vec<&str> = line.split_whitespace().collect();
        // name + value type; the data is whatever follows the type token
        // (REG_SZ values may contain spaces).
        if tokens.len() < 2 {
            continue;
        }
        let name = tokens[0];
        let data = tokens[2..].join(" ");
        if name.eq_ignore_ascii_case("ProxyEnable") {
            let raw = data.trim();
            let parsed = raw
                .strip_prefix("0x")
                .or_else(|| raw.strip_prefix("0X"))
                .map(|hex| u64::from_str_radix(hex, 16).ok())
                .unwrap_or_else(|| raw.parse::<u64>().ok());
            if let Some(value) = parsed {
                proxy_enable = Some(value);
            }
        } else if name.eq_ignore_ascii_case("ProxyServer") {
            if !data.is_empty() {
                proxy_server = Some(data);
            }
        } else if name.eq_ignore_ascii_case("AutoConfigURL") {
            if !data.is_empty() {
                auto_config_url = Some(data);
            }
        }
    }

    json!({
        "proxy_enable": proxy_enable,
        "proxy_server": proxy_server,
        "auto_config_url": auto_config_url,
    })
}

/// Read-only snapshot of the Windows per-user (WinINET) system proxy
/// settings via `reg query`; `Null` on non-Windows. FlowLens never writes
/// these values — this is purely diagnostic.
#[cfg(windows)]
fn system_proxy_snapshot() -> Value {
    match std::process::Command::new("reg")
        .args([
            "query",
            r"HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings",
        ])
        .output()
    {
        Ok(out) => parse_reg_query_proxy(&String::from_utf8_lossy(&out.stdout)),
        Err(_) => Value::Null,
    }
}

#[cfg(not(windows))]
fn system_proxy_snapshot() -> Value {
    Value::Null
}

/// Parse `doctor [--out <path>]` and write the report; prints the output
/// path on success.
pub async fn run(rest: &[String]) -> Result<(), String> {
    let mut out_path: Option<PathBuf> = None;
    let mut iter = rest.iter();
    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "--out" => {
                out_path = Some(PathBuf::from(iter.next().ok_or("--out requires a path")?));
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    let out_path = out_path.unwrap_or_else(default_out_path);

    let mut errors: Vec<String> = Vec::new();
    let mut report = json!({
        "report": "flowlens-doctor",
        "generated_at_micros": std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_micros() as i64)
            .unwrap_or(0),
        "cli_version": env!("CARGO_PKG_VERSION"),
        "abi_version": flowlens_types::ABI_VERSION,
        "schema_version": flowlens_types::events::EVENT_SCHEMA_VERSION,
        "platform": {
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "cpu_count": std::thread::available_parallelism().ok().map(|n| n.get()),
        },
        "ca_dir": ca_dir_listing(),
    });

    // Control plane: reachability first, then status/proxy/stats/mcp.
    let pipe = pipe_name();
    match connect(&pipe) {
        Ok(mut client) => {
            report["service_pipe"] = json!("reachable");
            match tokio::time::timeout(CALL_TIMEOUT, client.call(methods::GET_STATUS, None)).await {
                Ok(Ok(value)) => report["service_status"] = value,
                Ok(Err(e)) => errors.push(format!("get_status: {e}")),
                Err(_) => errors.push(format!("timed out calling {}", methods::GET_STATUS)),
            }
            match tokio::time::timeout(CALL_TIMEOUT, client.call(methods::PROXY_STATUS, None)).await
            {
                Ok(Ok(value)) => report["proxy"] = sanitize_proxy(value),
                Ok(Err(e)) => errors.push(format!("proxy_status: {e}")),
                Err(_) => errors.push(format!("timed out calling {}", methods::PROXY_STATUS)),
            }
            match tokio::time::timeout(CALL_TIMEOUT, client.call(methods::GET_STATS, None)).await {
                Ok(Ok(value)) => report["capture_stats"] = value,
                Ok(Err(e)) => errors.push(format!("get_stats: {e}")),
                Err(_) => errors.push(format!("timed out calling {}", methods::GET_STATS)),
            }
            match tokio::time::timeout(CALL_TIMEOUT, client.call(methods::MCP_STATUS, None)).await {
                Ok(Ok(value)) => report["mcp"] = value,
                Ok(Err(e)) => errors.push(format!("mcp_status: {e}")),
                Err(_) => errors.push(format!("timed out calling {}", methods::MCP_STATUS)),
            }
            // Capture-completeness diagnostics: capture_config (ports /
            // loopback / QUIC), capture_stats (event kinds, drops, lag,
            // QUIC counters) and exempt_names, carried verbatim.
            match tokio::time::timeout(CALL_TIMEOUT, client.call(methods::DIAGNOSTICS, None)).await
            {
                Ok(Ok(value)) => report["diagnostics"] = value,
                Ok(Err(e)) => errors.push(format!("diagnostics: {e}")),
                Err(_) => errors.push(format!("timed out calling {}", methods::DIAGNOSTICS)),
            }
        }
        Err(e) => {
            report["service_pipe"] = json!("unreachable");
            errors.push(format!("connect {pipe}: {e}"));
        }
    }

    // Service / kernel-driver state (Windows SCM; Null elsewhere).
    report["scm"] = json!({
        "flowlens_svc": sc_query("FlowLensSvc"),
        "windivert": sc_query("WinDivert"),
        "flowlens_nf": sc_query("FlowLensNf"),
    });

    // Read-only snapshot of the Windows system proxy (Null elsewhere) so a
    // missing local-proxy capture path is visible in the report.
    report["system_proxy"] = system_proxy_snapshot();

    // Every free-form string that could ever echo a log line goes through
    // redact() before it reaches the file.
    report["recent_errors"] = errors.iter().map(|e| redact(e)).collect::<Vec<_>>().into();

    let text =
        serde_json::to_string_pretty(&report).map_err(|e| format!("serialize report: {e}"))?;
    if let Some(dir) = out_path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("create {}: {e}", dir.display()))?;
    }
    std::fs::write(&out_path, &text).map_err(|e| format!("write {}: {e}", out_path.display()))?;
    println!("{}", out_path.display());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Spec scenario: even when the log literally carries `Cookie:` /
    /// `Authorization:` lines, the exported text must not.
    #[test]
    fn redact_masks_cookie_and_authorization_headers() {
        let log = "GET /x HTTP/1.1\r\n\
                   Host: example.test\r\n\
                   Cookie: session=supersecretvalue\r\n\
                   Authorization: Bearer tok-abc123\r\n\
                   Accept: */*";
        let out = redact(log);
        assert!(!out.contains("supersecretvalue"), "cookie leaked: {out}");
        assert!(!out.contains("tok-abc123"), "bearer leaked: {out}");
        assert!(out.contains("Cookie: <redacted>"), "{out}");
        assert!(out.contains("Authorization: <redacted>"), "{out}");
        assert!(
            out.contains("Host: example.test"),
            "plain header kept: {out}"
        );
        assert!(out.contains("Accept: */*"), "plain header kept: {out}");
    }

    #[test]
    fn redact_masks_inline_secrets_and_json_quoted_headers() {
        let line = r#"{"Set-Cookie": "sid=xyz", "note": "password=hunter2 token=zz"}"#;
        let out = redact(line);
        assert!(!out.contains("xyz"), "{out}");
        assert!(!out.contains("hunter2"), "{out}");
        assert!(!out.contains("zz"), "{out}");
        assert!(out.contains("<redacted>"), "{out}");
        assert!(out.contains("\"note\""), "keys stay: {out}");
    }

    #[test]
    fn redact_is_stable_on_ordinary_text() {
        let text = "engine=windivert running=true\r\nplain line";
        assert_eq!(redact(text), text);
    }

    #[test]
    fn proxy_report_never_carries_the_ca_pem() {
        let raw = json!({
            "running": true,
            "listen": "0.0.0.0:18080",
            "ca_pem_path": "C:\\ProgramData\\FlowLens\\ca\\ca.pem",
            "ca_pem": "-----BEGIN CERTIFICATE-----\nMIIC...\n-----END CERTIFICATE-----",
            "ca_status": "installed_user"
        });
        let clean = sanitize_proxy(raw);
        assert!(clean.get("ca_pem").is_none(), "ca_pem must be dropped");
        assert_eq!(clean["listen"], "0.0.0.0:18080");
        assert_eq!(clean["ca_status"], "installed_user");
    }

    #[test]
    fn default_out_path_lands_in_downloads() {
        let path = default_out_path();
        let text = path.to_string_lossy();
        assert!(text.contains("Downloads"), "{text}");
        assert!(text.contains("flowlens-doctor-"), "{text}");
        assert!(text.ends_with(".json"), "{text}");
    }

    #[test]
    fn recent_errors_are_redacted_before_serializing() {
        let errors = [
            "proxy_status: upstream said Cookie: auth=leak".to_string(),
            "connect failed: Authorization: Bearer topsecret".to_string(),
        ];
        let report = json!({
            "recent_errors": errors.iter().map(|e| redact(e)).collect::<Vec<_>>()
        });
        let text = serde_json::to_string(&report).unwrap();
        assert!(!text.contains("leak"), "{text}");
        assert!(!text.contains("topsecret"), "{text}");
    }

    #[test]
    fn parse_reg_query_proxy_reads_enable_server_and_pac() {
        let sample = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\r\n\
                      \x20   ProxyEnable    REG_DWORD    0x1\r\n\
                      \x20   ProxyServer    REG_SZ    127.0.0.1:7897\r\n\
                      \x20   AutoConfigURL    REG_SZ    http://127.0.0.1:7890/pac\r\n\
                      \x20   ProxyOverride    REG_SZ    <local>\r\n";
        let parsed = parse_reg_query_proxy(sample);
        assert_eq!(parsed["proxy_enable"], json!(1));
        assert_eq!(parsed["proxy_server"], json!("127.0.0.1:7897"));
        assert_eq!(parsed["auto_config_url"], json!("http://127.0.0.1:7890/pac"));
    }

    #[test]
    fn parse_reg_query_proxy_missing_values_are_null() {
        let sample = "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings\r\n\
                      \x20   ProxyEnable    REG_DWORD    0x0\r\n";
        let parsed = parse_reg_query_proxy(sample);
        assert_eq!(parsed["proxy_enable"], json!(0));
        assert!(parsed["proxy_server"].is_null(), "{parsed}");
        assert!(parsed["auto_config_url"].is_null(), "{parsed}");

        let empty = parse_reg_query_proxy("");
        assert!(empty["proxy_enable"].is_null(), "{empty}");
        assert!(empty["proxy_server"].is_null(), "{empty}");
        assert!(empty["auto_config_url"].is_null(), "{empty}");
    }

    /// A diagnostics section plus error text must stay self-describing for
    /// capture completeness while never echoing secrets from log lines.
    #[test]
    fn diagnostics_report_keeps_capture_fields_and_redacts_secrets() {
        let diagnostics = json!({
            "capture_config": { "ports": [80, 443], "capture_loopback": true, "block_quic": true },
            "capture_stats": {
                "dropped_events": 3,
                "quic_blocked": 7,
                "quic_skipped": 0,
                "lag_skipped": 1,
                "events_by_kind": { "http": 10, "ws": 2 }
            },
            "exempt_names": ["clash-verge.exe", "verge-mihomo.exe"],
            "engine": "windivert",
            "running": true
        });
        let errors = ["diagnostics: upstream said Cookie: sid=leak".to_string()];
        let report = json!({
            "diagnostics": diagnostics,
            "system_proxy": {
                "proxy_enable": 1,
                "proxy_server": "127.0.0.1:7897",
                "auto_config_url": null
            },
            "recent_errors": errors.iter().map(|e| redact(e)).collect::<Vec<_>>()
        });
        let text = serde_json::to_string(&report).unwrap();
        assert!(!text.contains("sid=leak"), "{text}");
        assert!(text.contains("dropped_events"), "{text}");
        assert!(text.contains("quic_blocked"), "{text}");
        assert!(text.contains("exempt_names"), "{text}");
        assert!(text.contains("capture_loopback"), "{text}");
        assert!(text.contains("127.0.0.1:7897"), "{text}");
    }
}
