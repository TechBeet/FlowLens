//! Shell-side security policy helpers (align-hdp-parity Task 9 / S1–S3, D1–D3).
//!
//! Pure validation logic shared by the Tauri commands in `main.rs`: file
//! extension whitelists, read/write size caps, path-traversal rejection, the
//! `svc_call` method whitelist and the external-URL allowlist. Kept free of
//! Tauri/Windows types so it compiles (and is unit-tested) everywhere.

use std::path::{Component, Path, PathBuf};

/// Read-side size cap: 64 MB (sessions, HAR, settings, SAZ archives).
pub const MAX_READ_BYTES: u64 = 64 * 1024 * 1024;
/// Write-side size cap: 256 MB (exported content / HAR / xlsx payloads).
pub const MAX_WRITE_BYTES: u64 = 256 * 1024 * 1024;

/// `read_file` (session load / settings import / auto-responder body file):
/// `.json`, `.har`, `.txt` plus web body files (`.html`, `.htm`, `.xml`,
/// `.css`, `.js`).
pub const READ_FILE_EXTS: &[&str] = &["json", "har", "txt", "html", "htm", "xml", "css", "js"];
/// `har_import`: HAR documents (`.har`; `.json` tolerated for renamed HARs).
pub const HAR_IMPORT_EXTS: &[&str] = &["har", "json"];
/// `import_saz`: Fiddler session archives only.
pub const IMPORT_SAZ_EXTS: &[&str] = &["saz"];
/// `save_content` (content / table / session / settings saves).
pub const SAVE_CONTENT_EXTS: &[&str] = &["json", "txt", "har", "xml", "tsv"];
/// `har_export` explicit target path.
pub const HAR_EXPORT_EXTS: &[&str] = &["har"];
/// `export_xlsx` explicit target path.
pub const XLSX_EXPORT_EXTS: &[&str] = &["xlsx"];

/// Methods the webview may invoke through `svc_call`. Everything else —
/// notably `shutdown`, `ui_attach`, `ui_detach`, `subscribe` and any future
/// control-plane RPC — is rejected in the shell before touching the pipe.
pub const ALLOWED_SVC_METHODS: &[&str] = &[
    "ping",
    "get_status",
    "capture_start",
    "capture_stop",
    "capture_pause",
    "capture_resume",
    "get_stats",
    "diagnostics",
    "list_sessions",
    "get_session_detail",
    "blob_read",
    "rules_list",
    "rules_add",
    "rules_update",
    "rules_remove",
    "rules_set_enabled",
    "rules_profiles_list",
    "rules_profiles_select",
    "rules_profiles_create",
    "rules_profiles_rename",
    "rules_profiles_delete",
    "rules_export",
    "rules_import",
    "replay_start",
    "proxy_status",
    "ca_install",
    "ca_uninstall",
    "mcp_status",
    "mcp_set_enabled",
    "tools/list",
    "tools/call",
];

/// Prefix allowlist for `open_external` (system-menu website / feedback links).
pub const ALLOWED_EXTERNAL_URL_PREFIX: &str = "https://github.com/TechBeet/FlowLens";

/// Characters allowed in an external URL (after the prefix check): ASCII
/// alphanumerics plus a small URL punctuation set. Deliberately excludes
/// whitespace, control chars and shell metacharacters (`& | < > ^ % ! ; '" `
/// `$`) because the Windows launcher passes the URL through `cmd /C start`.
fn is_safe_url_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.' | '~' | '?' | '#' | '=' | '+' | ':')
}

fn allowed_list(allowed_exts: &[&str]) -> String {
    allowed_exts
        .iter()
        .map(|e| format!(".{e}"))
        .collect::<Vec<_>>()
        .join("/")
}

fn format_limit(bytes: u64) -> String {
    if bytes >= 1024 * 1024 && bytes % (1024 * 1024) == 0 {
        format!("{} MB", bytes / (1024 * 1024))
    } else if bytes >= 1024 && bytes % 1024 == 0 {
        format!("{} KB", bytes / 1024)
    } else {
        format!("{bytes} bytes")
    }
}

/// `%USERPROFILE%\Downloads` (falls back to `<temp>\Downloads`): the fixed
/// destination for `save_content` and default export paths.
pub fn downloads_dir() -> PathBuf {
    std::env::var_os("USERPROFILE")
        .map(PathBuf::from)
        .unwrap_or_else(std::env::temp_dir)
        .join("Downloads")
}

/// Current UNIX time in seconds, used for timestamped default file names.
pub fn unix_stamp() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Case-insensitive extension whitelist check.
pub fn check_extension(path: &Path, allowed_exts: &[&str]) -> Result<String, String> {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    match ext {
        Some(ext) if allowed_exts.iter().any(|a| a.eq_ignore_ascii_case(&ext)) => Ok(ext),
        Some(ext) => Err(format!(
            "extension not allowed: `.{}` (allowed: {})",
            ext,
            allowed_list(allowed_exts)
        )),
        None => Err(format!(
            "extension not allowed: missing file extension (allowed: {})",
            allowed_list(allowed_exts)
        )),
    }
}

/// Shared path rules: non-empty, no NUL/control chars, absolute, no `..`.
fn check_common_path(raw: &str) -> Result<PathBuf, String> {
    if raw.contains('\0') {
        return Err("invalid path: contains NUL byte".into());
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("invalid path: empty path".into());
    }
    if trimmed.chars().any(|c| c.is_control()) {
        return Err("invalid path: contains control characters".into());
    }
    let path = PathBuf::from(trimmed);
    if !path.is_absolute() {
        return Err(format!(
            "invalid path: `{trimmed}` must be an absolute path"
        ));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(format!(
                "invalid path: `{trimmed}` contains a `..` traversal component"
            ));
        }
    }
    Ok(path)
}

fn has_windows_illegal_chars(path: &Path) -> bool {
    path.to_string_lossy()
        .chars()
        .any(|c| matches!(c, '<' | '>' | '"' | '|' | '?' | '*'))
}

/// Validate a read-side path (syntax + extension whitelist; no IO).
pub fn validate_read_path(path: &str, allowed_exts: &[&str]) -> Result<PathBuf, String> {
    let p = check_common_path(path)?;
    check_extension(&p, allowed_exts)?;
    Ok(p)
}

/// Validate an existing readable file: path syntax, extension whitelist and
/// the metadata size cap.
pub fn validate_existing_file(
    path: &str,
    allowed_exts: &[&str],
    max_bytes: u64,
) -> Result<PathBuf, String> {
    let p = validate_read_path(path, allowed_exts)?;
    let meta = std::fs::metadata(&p).map_err(|e| format!("read {}: {e}", p.display()))?;
    if !meta.is_file() {
        return Err(format!("invalid path: `{}` is not a file", p.display()));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "file too large: `{}` is {} bytes, over the {} limit",
            p.display(),
            meta.len(),
            format_limit(max_bytes)
        ));
    }
    Ok(p)
}

/// Validate a user-supplied absolute write path: no traversal, no NUL/control
/// or Windows-illegal characters, extension in `allowed_exts`.
pub fn validate_write_path(path: &str, allowed_exts: &[&str]) -> Result<PathBuf, String> {
    let p = check_common_path(path)?;
    if has_windows_illegal_chars(&p) {
        return Err(format!(
            "invalid path: `{}` contains illegal characters",
            p.display()
        ));
    }
    check_extension(&p, allowed_exts)?;
    Ok(p)
}

/// Sanitize the `save_content` file name: only a plain basename is accepted
/// (no path separators, drive/stream colons, `..`, NUL/control or
/// Windows-illegal chars) and the extension must be in [`SAVE_CONTENT_EXTS`].
/// An empty name falls back to `flowlens-content.txt`.
pub fn sanitize_save_filename(filename: &str) -> Result<String, String> {
    if filename.contains('\0') {
        return Err("invalid filename: contains NUL byte".into());
    }
    let raw = filename.trim();
    let raw = if raw.is_empty() {
        "flowlens-content.txt"
    } else {
        raw
    };
    if raw.contains("..") {
        return Err(format!("invalid filename: `{raw}` contains `..`"));
    }
    if raw.contains('/') || raw.contains('\\') || raw.contains(':') {
        return Err(format!(
            "invalid filename: `{raw}` must be a plain file name (no path separators)"
        ));
    }
    if raw
        .chars()
        .any(|c| c.is_control() || matches!(c, '<' | '>' | '"' | '|' | '?' | '*'))
    {
        return Err(format!(
            "invalid filename: `{raw}` contains illegal characters"
        ));
    }
    check_extension(Path::new(raw), SAVE_CONTENT_EXTS)?;
    Ok(raw.to_string())
}

/// `svc_call` whitelist check.
pub fn check_svc_method(method: &str) -> Result<(), String> {
    if ALLOWED_SVC_METHODS.contains(&method) {
        Ok(())
    } else {
        Err(format!("method '{method}' is not allowed from the UI"))
    }
}

/// `open_external` allowlist: only `https://github.com/TechBeet/FlowLens`
/// (exactly or with a `/path`, `?query` or `#fragment` suffix) is accepted.
/// Rejects other schemes (`javascript:`, `file:`, `http:`...), other hosts,
/// look-alike repos, `..` and shell/control metacharacters.
pub fn validate_external_url(url: &str) -> Result<String, String> {
    if url.is_empty() {
        return Err("invalid external url: empty url".into());
    }
    if !url.starts_with(ALLOWED_EXTERNAL_URL_PREFIX) {
        return Err(format!(
            "external url not allowed: only `{ALLOWED_EXTERNAL_URL_PREFIX}` links may be opened"
        ));
    }
    let rest = &url[ALLOWED_EXTERNAL_URL_PREFIX.len()..];
    if !(rest.is_empty()
        || rest.starts_with('/')
        || rest.starts_with('?')
        || rest.starts_with('#'))
    {
        return Err(format!(
            "external url not allowed: `{url}` is not under `{ALLOWED_EXTERNAL_URL_PREFIX}`"
        ));
    }
    if rest.contains("..") {
        return Err(format!("external url not allowed: `{url}` contains `..`"));
    }
    if !url.chars().all(is_safe_url_char) {
        return Err(format!(
            "external url not allowed: `{url}` contains unsafe characters"
        ));
    }
    Ok(url.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    static TEMP_SEQ: AtomicU32 = AtomicU32::new(0);

    fn temp_file(name: &str, bytes: &[u8]) -> PathBuf {
        let seq = TEMP_SEQ.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "flowlens-ui-sec-test-{}-{seq}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        let path = dir.join(name);
        std::fs::write(&path, bytes).expect("write temp file");
        path
    }

    fn abs(name: &str) -> String {
        std::env::temp_dir().join(name).display().to_string()
    }

    // ---- read-side extension whitelists -----------------------------------

    #[test]
    fn read_file_allows_documents_and_web_bodies_case_insensitive() {
        for name in [
            "session.json",
            "capture.HAR",
            "settings.Txt",
            "page.html",
            "redirect.HTM",
            "feed.xml",
            "site.css",
            "app.JS",
        ] {
            let p = abs(name);
            assert!(validate_read_path(&p, READ_FILE_EXTS).is_ok(), "allowed: {name}");
        }
        for name in ["dump.exe", "archive.saz", "notes.md", "noext"] {
            let p = abs(name);
            assert!(validate_read_path(&p, READ_FILE_EXTS).is_err(), "rejected: {name}");
        }
    }

    #[test]
    fn har_import_whitelist() {
        assert!(validate_read_path(&abs("a.har"), HAR_IMPORT_EXTS).is_ok());
        assert!(validate_read_path(&abs("a.json"), HAR_IMPORT_EXTS).is_ok());
        assert!(validate_read_path(&abs("a.txt"), HAR_IMPORT_EXTS).is_err());
        assert!(validate_read_path(&abs("a.saz"), HAR_IMPORT_EXTS).is_err());
    }

    #[test]
    fn import_saz_only_allows_saz() {
        assert!(validate_read_path(&abs("session.SAZ"), IMPORT_SAZ_EXTS).is_ok());
        let err = validate_read_path(&abs("session.zip"), IMPORT_SAZ_EXTS).unwrap_err();
        assert!(err.contains("extension not allowed"), "{err}");
    }

    #[test]
    fn extension_error_names_reason() {
        let err = validate_read_path(&abs("payload.exe"), READ_FILE_EXTS).unwrap_err();
        assert!(err.contains("extension not allowed"), "{err}");
        assert!(err.contains(".exe"), "{err}");
        let err = validate_read_path(&abs("noext"), READ_FILE_EXTS).unwrap_err();
        assert!(err.contains("extension not allowed"), "{err}");
    }

    // ---- path traversal / absolute / NUL / empty --------------------------

    #[test]
    fn rejects_empty_relative_nul_and_traversal() {
        assert!(validate_read_path("", READ_FILE_EXTS).is_err());
        assert!(validate_read_path("   ", READ_FILE_EXTS).is_err());
        assert!(validate_read_path("session.json", READ_FILE_EXTS).is_err());
        assert!(validate_read_path("..\\session.json", READ_FILE_EXTS).is_err());
        let nul = format!("{}{}", abs("session.json"), '\0');
        assert!(validate_read_path(&nul, READ_FILE_EXTS).is_err());
        let traversal = std::env::temp_dir()
            .join("sub")
            .join("..")
            .join("session.json")
            .display()
            .to_string();
        let err = validate_read_path(&traversal, READ_FILE_EXTS).unwrap_err();
        assert!(err.contains(".."), "{err}");
    }

    #[test]
    fn write_path_requires_absolute_whitelisted_ext_and_no_traversal() {
        let ok = abs("out.har");
        assert!(validate_write_path(&ok, HAR_EXPORT_EXTS).is_ok());
        assert!(validate_write_path(&abs("out.HAR"), HAR_EXPORT_EXTS).is_ok());
        assert!(validate_write_path("out.har", HAR_EXPORT_EXTS).is_err());
        assert!(validate_write_path(&abs("out.xlsx"), HAR_EXPORT_EXTS).is_err());
        let traversal = std::env::temp_dir()
            .join("a")
            .join("..")
            .join("out.har")
            .display()
            .to_string();
        assert!(validate_write_path(&traversal, HAR_EXPORT_EXTS).is_err());
        let with_illegal = abs("out*.har");
        assert!(validate_write_path(&with_illegal, HAR_EXPORT_EXTS).is_err());
    }

    // ---- size cap ---------------------------------------------------------

    #[test]
    fn existing_file_size_cap_enforced() {
        let path = temp_file("sample.json", b"hello world");
        let text = path.display().to_string();
        assert!(validate_existing_file(&text, READ_FILE_EXTS, MAX_READ_BYTES).is_ok());
        let err = validate_existing_file(&text, READ_FILE_EXTS, 4).unwrap_err();
        assert!(err.contains("file too large"), "{err}");
        // Wrong extension is rejected before any IO.
        assert!(validate_existing_file(&text, IMPORT_SAZ_EXTS, MAX_READ_BYTES).is_err());
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn existing_file_rejects_missing_and_directories() {
        let missing = abs("flowlens-ui-does-not-exist-12345.json");
        let err = validate_existing_file(&missing, READ_FILE_EXTS, MAX_READ_BYTES).unwrap_err();
        assert!(err.contains("read "), "{err}");
        let dir = std::env::temp_dir();
        let dir_json = format!("{}\\", dir.display());
        assert!(validate_existing_file(&dir_json, READ_FILE_EXTS, MAX_READ_BYTES).is_err());
    }

    // ---- save_content filename --------------------------------------------

    #[test]
    fn save_filename_strips_accepts_plain_whitelisted_names() {
        for name in [
            "flowlens-export.json",
            "flowlens-session.json",
            "flowlens-settings.json",
            "flowlens-headers-123.txt",
            "table.TSV",
            "capture.har",
            "data.xml",
        ] {
            assert_eq!(sanitize_save_filename(name).unwrap(), name);
        }
        // Empty name falls back to the default.
        assert_eq!(
            sanitize_save_filename("  ").unwrap(),
            "flowlens-content.txt"
        );
    }

    #[test]
    fn save_filename_rejects_separators_traversal_nul_and_bad_ext() {
        for name in [
            "../evil.json",
            "..\\evil.json",
            "sub/dir/file.txt",
            "C:\\Users\\x\\file.json",
            "file\0.json",
            "..",
            "evil.exe",
            "noext",
            "bad*.json",
            "bad:stream.json",
        ] {
            assert!(
                sanitize_save_filename(name).is_err(),
                "should reject: {name:?}"
            );
        }
    }

    #[test]
    fn downloads_dir_ends_with_downloads() {
        assert!(downloads_dir().ends_with("Downloads"));
        assert!(downloads_dir().is_absolute() || !downloads_dir().as_os_str().is_empty());
    }

    // ---- svc_call whitelist -----------------------------------------------

    #[test]
    fn svc_whitelist_accepts_ui_methods() {
        for method in [
            "ping",
            "get_status",
            "capture_start",
            "capture_stop",
            "capture_pause",
            "capture_resume",
            "get_stats",
            "list_sessions",
            "get_session_detail",
            "diagnostics",
            "blob_read",
            "rules_list",
            "rules_add",
            "rules_update",
            "rules_remove",
            "rules_set_enabled",
            "rules_profiles_list",
            "rules_profiles_select",
            "rules_profiles_create",
            "rules_profiles_rename",
            "rules_profiles_delete",
            "rules_export",
            "rules_import",
            "replay_start",
            "proxy_status",
            "ca_install",
            "ca_uninstall",
            "mcp_status",
            "mcp_set_enabled",
            "tools/list",
            "tools/call",
        ] {
            assert!(check_svc_method(method).is_ok(), "allowed: {method}");
        }
    }

    #[test]
    fn svc_whitelist_rejects_control_plane_methods() {
        for method in [
            "shutdown",
            "ui_attach",
            "ui_detach",
            "subscribe",
            "engine_restart",
            "",
            "ping ",
            "PING",
        ] {
            let err = check_svc_method(method).unwrap_err();
            assert!(err.contains("is not allowed from the UI"), "{method}: {err}");
        }
    }

    // ---- open_external URL allowlist --------------------------------------

    #[test]
    fn external_url_allows_project_links() {
        for url in [
            "https://github.com/TechBeet/FlowLens",
            "https://github.com/TechBeet/FlowLens/issues",
            "https://github.com/TechBeet/FlowLens/issues/new?title=bug",
            "https://github.com/TechBeet/FlowLens#readme",
        ] {
            assert_eq!(validate_external_url(url).unwrap(), url);
        }
    }

    #[test]
    fn external_url_rejects_other_schemes_hosts_and_injection() {
        for url in [
            "",
            "javascript:alert(1)",
            "file:///C:/Windows/System32/calc.exe",
            "http://github.com/TechBeet/FlowLens",
            "https://evil.example.com/TechBeet/FlowLens",
            "https://github.com/evil/FlowLens",
            "https://github.com/TechBeet/FlowLens-evil",
            "https://github.com/TechBeet/FlowLens@evil.com",
            "https://github.com/TechBeet/FlowLens/../../evil",
            "https://github.com/TechBeet/FlowLens?x=1&calc",
            "https://github.com/TechBeet/FlowLens\" & calc & \"",
            "https://github.com/TechBeet/FlowLens/ issues",
            "https://github.com/TechBeet/FlowLens/%2e%2e/",
            " https://github.com/TechBeet/FlowLens\n",
        ] {
            assert!(
                validate_external_url(url).is_err(),
                "should reject: {url:?}"
            );
        }
        let err = validate_external_url("javascript:alert(1)").unwrap_err();
        assert!(err.contains("not allowed"), "{err}");
    }
}
