//! Resolved service configuration.
//!
//! [`CliOptions`] is what the user typed; [`ServiceConfig`] is what the runtime
//! actually needs, with defaults filled in and values validated once at start-up so
//! the hot path never has to check them again.

use std::path::{Path, PathBuf};

use crate::cli::CliOptions;

/// Quarantine sub-directory used below the BlackWall data directory.
pub const QUARANTINE_SUBDIR: &str = "Quarantine";
/// Protected-folder placeholder used when the service runs under Session 0.
pub const PROTECTED_SUBDIR: &str = "Protected";
/// File that holds the user's "false positive" allowlist decisions.
pub const ALLOWLIST_FILE: &str = "allowlist.json";
/// Sub-directory that holds the threat-intelligence database.
pub const INTEL_SUBDIR: &str = "intel";

/// Fully resolved runtime configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceConfig {
    /// Directories to protect.
    pub watch_dirs: Vec<PathBuf>,
    /// Quarantine root for dumps and incident reports.
    pub quarantine_root: PathBuf,
    /// Persistent allowlist file ("false positive" decisions).
    pub allowlist_path: PathBuf,
    /// Directory holding `blackwall_intel.db`.
    pub intel_dir: PathBuf,
    /// Deploy the canonical decoys at start-up.
    pub deploy_canaries: bool,
    /// Stop after this many seconds.
    pub max_seconds: Option<u64>,
    /// Event poll interval.
    pub tick_ms: u64,
    /// Per-process dump cap in bytes.
    pub max_dump_bytes: u64,
    /// Log every event.
    pub verbose: bool,
}

impl ServiceConfig {
    /// Fills in defaults and validates paths.
    ///
    /// Returns a message suitable for the log when the configuration is unusable, so
    /// the service exits with a clear reason instead of silently protecting nothing.
    pub fn from_cli(options: &CliOptions) -> Result<Self, String> {
        if options.watch_dirs.is_empty() {
            return Err("at least one --watch-dir is required".to_string());
        }

        let mut watch_dirs = Vec::with_capacity(options.watch_dirs.len());
        for dir in &options.watch_dirs {
            if !dir.exists() {
                return Err(format!("watch directory does not exist: {}", dir.display()));
            }
            if !dir.is_dir() {
                return Err(format!("watch path is not a directory: {}", dir.display()));
            }
            watch_dirs.push(dir.clone());
        }

        Ok(Self {
            watch_dirs,
            quarantine_root: options
                .quarantine_dir
                .clone()
                .unwrap_or_else(default_quarantine_root),
            allowlist_path: options
                .allowlist_file
                .clone()
                .unwrap_or_else(default_allowlist_path),
            intel_dir: options.intel_dir.clone().unwrap_or_else(default_intel_dir),
            deploy_canaries: options.deploy_canaries,
            max_seconds: options.max_seconds,
            tick_ms: options.tick_ms.max(1),
            max_dump_bytes: options.max_dump_mb.saturating_mul(1024 * 1024),
            verbose: options.verbose,
        })
    }

    /// Quarantine root used by the runtime.
    pub fn quarantine(&self) -> &Path {
        &self.quarantine_root
    }
}

/// `%ProgramData%\BlackWall\Quarantine` on Windows, a temp directory elsewhere.
pub fn default_quarantine_root() -> PathBuf {
    if let Some(program_data) = std::env::var_os("ProgramData") {
        return PathBuf::from(program_data)
            .join("BlackWall")
            .join(QUARANTINE_SUBDIR);
    }
    std::env::temp_dir()
        .join("BlackWall")
        .join(QUARANTINE_SUBDIR)
}

/// `%ProgramData%\BlackWall\Protected` (Session 0 fallback watch folder).
pub fn default_protected_root() -> PathBuf {
    if let Some(program_data) = std::env::var_os("ProgramData") {
        return PathBuf::from(program_data)
            .join("BlackWall")
            .join(PROTECTED_SUBDIR);
    }
    std::env::temp_dir()
        .join("BlackWall")
        .join(PROTECTED_SUBDIR)
}

/// `%ProgramData%\BlackWall\intel` on Windows, a temp directory elsewhere.
pub fn default_intel_dir() -> PathBuf {
    if let Some(program_data) = std::env::var_os("ProgramData") {
        return PathBuf::from(program_data)
            .join("BlackWall")
            .join(INTEL_SUBDIR);
    }
    std::env::temp_dir().join("BlackWall").join(INTEL_SUBDIR)
}

/// `%ProgramData%\BlackWall\allowlist.json` on Windows, a temp path elsewhere.
pub fn default_allowlist_path() -> PathBuf {
    if let Some(program_data) = std::env::var_os("ProgramData") {
        return PathBuf::from(program_data)
            .join("BlackWall")
            .join(ALLOWLIST_FILE);
    }
    std::env::temp_dir().join("BlackWall").join(ALLOWLIST_FILE)
}

/// Directories the service watches when the SCM starts it without arguments.
///
/// The installer (Phase 2) will hand the real per-user folders to the service; until
/// then the service protects its own ProgramData folder so a clean install still has a
/// working watch set. This is recorded as a Phase 1 limitation in `docs/PROGRESS.md`.
pub fn default_watch_dirs() -> Vec<PathBuf> {
    vec![default_protected_root()]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bw_svc_cfg_{}_{}_{}",
            std::process::id(),
            name,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    fn base_options(dir: &Path) -> CliOptions {
        CliOptions {
            console: true,
            watch_dirs: vec![dir.to_path_buf()],
            ..CliOptions::default()
        }
    }

    #[test]
    fn watch_dir_is_required() {
        let options = CliOptions {
            console: true,
            ..CliOptions::default()
        };
        let err = ServiceConfig::from_cli(&options).expect_err("must fail");
        assert!(err.contains("--watch-dir"), "{err}");
    }

    #[test]
    fn missing_and_non_directory_watch_paths_are_rejected() {
        let options = CliOptions {
            console: true,
            watch_dirs: vec![PathBuf::from("Z:\\definitely-not-here\\bw")],
            ..CliOptions::default()
        };
        assert!(ServiceConfig::from_cli(&options).is_err());

        let dir = temp_dir("filecase");
        let file = dir.join("plain.txt");
        std::fs::write(&file, b"x").expect("file");
        let options = CliOptions {
            console: true,
            watch_dirs: vec![file],
            ..CliOptions::default()
        };
        assert!(ServiceConfig::from_cli(&options).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn defaults_are_filled_in() {
        let dir = temp_dir("defaults");
        let config = ServiceConfig::from_cli(&base_options(&dir)).expect("config");
        assert_eq!(config.watch_dirs, vec![dir.clone()]);
        assert!(config.deploy_canaries);
        assert_eq!(config.tick_ms, 50);
        assert_eq!(config.max_dump_bytes, 128 * 1024 * 1024);
        assert!(config.quarantine_root.ends_with("Quarantine"));
        assert!(config.allowlist_path.ends_with("allowlist.json"));
        assert!(config.intel_dir.ends_with("intel"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn explicit_values_win() {
        let dir = temp_dir("explicit");
        let mut options = base_options(&dir);
        options.quarantine_dir = Some(dir.join("quarantine"));
        options.allowlist_file = Some(dir.join("allow.json"));
        options.intel_dir = Some(dir.join("intel"));
        options.max_dump_mb = 4;
        options.max_seconds = Some(9);
        options.tick_ms = 10;
        options.deploy_canaries = false;

        let config = ServiceConfig::from_cli(&options).expect("config");
        assert_eq!(config.quarantine_root, dir.join("quarantine"));
        assert_eq!(config.allowlist_path, dir.join("allow.json"));
        assert_eq!(config.intel_dir, dir.join("intel"));
        assert_eq!(config.max_dump_bytes, 4 * 1024 * 1024);
        assert_eq!(config.max_seconds, Some(9));
        assert_eq!(config.tick_ms, 10);
        assert!(!config.deploy_canaries);
        std::fs::remove_dir_all(&dir).ok();
    }
}
