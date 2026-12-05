//! Platform-aware path provider for application data persistence (P1-4 / ADR 0005).
//!
//! Migrates theme, shortcuts, and other UI state from a temp directory to a
//! stable per-user application data directory so settings survive reboots and
//! temp cleanup.

use std::path::PathBuf;

/// Provides platform-appropriate directories for application data.
pub trait PathProvider: Send + Sync {
    /// Root directory for FlowLens application data (e.g. settings, caches).
    fn app_data_dir(&self) -> PathBuf;

    /// Directory for user settings files (theme, shortcuts).
    fn settings_dir(&self) -> PathBuf {
        self.app_data_dir().join("settings")
    }

    /// Path to the settings JSON file.
    fn settings_file(&self) -> PathBuf {
        self.settings_dir().join("settings.json")
    }

    /// Directory for log files.
    fn log_dir(&self) -> PathBuf {
        self.app_data_dir().join("logs")
    }
}

/// Default platform-aware implementation.
///
/// - Windows: `%APPDATA%\FlowLens`
/// - macOS: `~/Library/Application Support/FlowLens`
/// - Linux: `~/.local/share/FlowLens` (respects `XDG_DATA_HOME`)
#[derive(Debug, Clone)]
pub struct DefaultPathProvider;

impl PathProvider for DefaultPathProvider {
    fn app_data_dir(&self) -> PathBuf {
        if let Some(dir) = dirs_data_dir() {
            return dir.join("FlowLens");
        }
        // Fallback to temp if no home directory is available.
        std::env::temp_dir().join("FlowLens")
    }
}

/// Resolve the platform data directory without external crates.
fn dirs_data_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        std::env::var_os("APPDATA").map(PathBuf::from)
    }
    #[cfg(target_os = "macos")]
    {
        let home = std::env::var_os("HOME")?;
        Some(
            PathBuf::from(home)
                .join("Library")
                .join("Application Support"),
        )
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        if let Some(xdg) = std::env::var_os("XDG_DATA_HOME") {
            return Some(PathBuf::from(xdg));
        }
        let home = std::env::var_os("HOME")?;
        Some(PathBuf::from(home).join(".local").join("share"))
    }
    #[cfg(not(any(windows, target_os = "macos", unix)))]
    {
        None
    }
}

/// Ensure a directory exists, creating it (and parents) if needed.
pub fn ensure_dir(path: &std::path::Path) -> std::io::Result<()> {
    if !path.exists() {
        std::fs::create_dir_all(path)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_default_provider_returns_flowlens_subdir() {
        let p = DefaultPathProvider;
        let dir = p.app_data_dir();
        assert!(dir.ends_with("FlowLens"));
    }

    #[test]
    fn test_settings_file_under_settings_dir() {
        let p = DefaultPathProvider;
        let file = p.settings_file();
        assert!(file.ends_with("settings.json"));
        assert!(file.starts_with(p.settings_dir()));
    }

    #[test]
    fn test_ensure_dir_creates_nested() {
        let base = std::env::temp_dir().join("flowlens_path_provider_test");
        let nested = base.join("a").join("b");
        ensure_dir(&nested).unwrap();
        assert!(nested.exists());
        let _ = std::fs::remove_dir_all(&base);
    }
}
