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
/// Sub-directory that holds decoy watchdog executables and their registry.
pub const WATCHDOG_SUBDIR: &str = "watchdogs";
/// Sub-directory that holds the service log(s).
pub const LOG_SUBDIR: &str = "logs";
/// File name of the service log inside [`LOG_SUBDIR`].
///
/// Named after the binary rather than `svc.log` because a data folder can outlive a rename
/// of the product layout, and a support engineer who is handed the folder should be able to
/// tell which program wrote a file from its name alone.
pub const SERVICE_LOG_FILE: &str = "blackwall-svc.log";
/// Sub-directory (beside the quarantine root) the test harness writes kill reports into.
pub const WATCHDOG_REPORT_SUBDIR: &str = "watchdog-attempts";

/// Fully resolved runtime configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceConfig {
    /// Directories to protect.
    pub watch_dirs: Vec<PathBuf>,
    /// PIDs that must never be suspended (test harness only).
    pub protected_pids: Vec<u32>,
    /// Quarantine root for dumps and incident reports.
    pub quarantine_root: PathBuf,
    /// Persistent allowlist file ("false positive" decisions).
    pub allowlist_path: PathBuf,
    /// Directory holding `blackwall_intel.db`.
    pub intel_dir: PathBuf,
    /// Directory holding decoy executables and `registry.json`.
    pub watchdog_dir: PathBuf,
    /// Keep decoy watchdogs alive and watch them.
    pub watchdog: bool,
    /// Number of decoys to keep alive (1..=4).
    pub watchdog_count: u32,
    /// Test harness only: where to read simulated kill attempts from.
    pub watchdog_report_dir: Option<PathBuf>,
    /// Consume kernel ETW telemetry.
    pub etw: bool,
    /// Connect to the `blackwall_flt.sys` minifilter port when the driver is loaded.
    pub flt: bool,
    /// Hash and scan every started binary.
    pub scan_process_starts: bool,
    /// This process is itself a decoy watchdog (`--decoy`).
    pub decoy: bool,
    /// Ordinal of this decoy.
    pub decoy_id: u32,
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
            protected_pids: options.protect_pids.clone(),
            quarantine_root: options
                .quarantine_dir
                .clone()
                .unwrap_or_else(default_quarantine_root),
            allowlist_path: options
                .allowlist_file
                .clone()
                .unwrap_or_else(default_allowlist_path),
            intel_dir: options.intel_dir.clone().unwrap_or_else(default_intel_dir),
            watchdog_dir: default_watchdog_dir(
                &options
                    .quarantine_dir
                    .clone()
                    .unwrap_or_else(default_quarantine_root),
            ),
            watchdog: options.watchdog && !options.decoy,
            watchdog_count: options.watchdog_count.clamp(1, crate::watchdog::MAX_DECOYS),
            watchdog_report_dir: options.watchdog_report_dir.clone(),
            etw: options.etw,
            flt: options.flt,
            scan_process_starts: options.scan_process_starts,
            decoy: options.decoy,
            decoy_id: options.decoy_id.max(1),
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

    /// Configuration for a one-shot maintenance run (`--prune-only`, `--unisolate`, `--doctor`).
    ///
    /// These modes do not protect a folder, so they must not require `--watch-dir`; every
    /// path is taken from the options with the same defaults the service would use, which is
    /// what makes "--prune-only" point at the real data directory when the user runs it
    /// without arguments.
    pub fn for_maintenance(options: &CliOptions) -> Self {
        let quarantine_root = quarantine_root_from(options);
        Self {
            watch_dirs: options.watch_dirs.clone(),
            protected_pids: options.protect_pids.clone(),
            watchdog_dir: default_watchdog_dir(&quarantine_root),
            quarantine_root,
            allowlist_path: options
                .allowlist_file
                .clone()
                .unwrap_or_else(default_allowlist_path),
            intel_dir: options.intel_dir.clone().unwrap_or_else(default_intel_dir),
            watchdog: false,
            watchdog_count: 1,
            watchdog_report_dir: options.watchdog_report_dir.clone(),
            etw: options.etw,
            flt: options.flt,
            scan_process_starts: options.scan_process_starts,
            decoy: false,
            decoy_id: 1,
            deploy_canaries: false,
            max_seconds: None,
            tick_ms: options.tick_ms.max(1),
            max_dump_bytes: options.max_dump_mb.saturating_mul(1024 * 1024),
            verbose: options.verbose,
        }
    }
}

/// Quarantine root for `options`: the explicit folder, or the installed one.
pub fn quarantine_root_from(options: &CliOptions) -> PathBuf {
    options
        .quarantine_dir
        .clone()
        .unwrap_or_else(default_quarantine_root)
}

/// `%ProgramData%\BlackWall` — the folder the service owns.
///
/// Derived from the intel directory the same way the support bundle and the doctor derive it
/// (`<intel>\..`), so a run with `--intel-dir D:\bw\intel` keeps its log, its allowlist and
/// its quarantine under `D:\bw` instead of scattering them into `%ProgramData%`.
pub fn data_dir_from(options: &CliOptions) -> PathBuf {
    let intel_dir = options.intel_dir.clone().unwrap_or_else(default_intel_dir);
    intel_dir
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| intel_dir.clone())
}

/// `<data dir>\logs\blackwall-svc.log` — the log an installed service writes without flags.
///
/// Before hardening wave 9 an SCM-started service had no log file at all: the installer did
/// not pass `--log-file`, the logger then wrote to stdout (a black hole in Session 0), and
/// `--support-bundle` could only report the log as `missing`. The one artifact a support
/// engineer asks for first was the one artifact the product never produced.
pub fn default_service_log_path(data_dir: &Path) -> PathBuf {
    data_dir.join(LOG_SUBDIR).join(SERVICE_LOG_FILE)
}

/// The log file this run writes, when it writes one.
///
/// Resolution order is deliberate and shared by every caller (the service loop, `--doctor`,
/// `--support-bundle`, `--prune-only`):
///
/// 1. `--log-file <PATH>` — an explicit instruction, always obeyed.
/// 2. `--no-log-file` — an explicit "do not write one"; the console is the only sink.
/// 3. otherwise [`default_service_log_path`] under the run's own data directory, so the
///    default is testable and a test that points `--intel-dir` at a temp folder does not
///    write into `%ProgramData%`.
///
/// Nobody derives this a second way: two answers to "where is the log" is how the bundle
/// and the service disagree and the user is told their log is missing while it is growing.
pub fn effective_log_file(options: &CliOptions) -> Option<PathBuf> {
    if let Some(path) = &options.log_file {
        return Some(path.clone());
    }
    if options.no_log_file {
        return None;
    }
    Some(default_service_log_path(&data_dir_from(options)))
}

/// `%ProgramData%\BlackWall\watchdogs` on Windows, a temp directory elsewhere.
pub fn default_watchdog_dir(quarantine_root: &Path) -> PathBuf {
    // Inside the quarantine root: already ACL-restricted to SYSTEM/Administrators, on a
    // predictable path the simulator and the smoke script can read.
    quarantine_root.join(WATCHDOG_SUBDIR)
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

/// File in the data folder that names extra folders to keep decoys in.
pub const DECOY_DIRS_FILE: &str = "decoy_dirs.json";
/// Upper bound on extra decoy folders (each one is inspected every five seconds).
pub const MAX_EXTRA_DECOY_DIRS: usize = 16;

/// Extra decoy folders from `<data dir>\decoy_dirs.json` and what was wrong with the rest.
///
/// `{"dirs": ["C:\\Users\\me\\Documents"]}`. These folders get decoys and the decoy
/// self-heal, nothing else: a touched decoy is caught by name through ETW wherever it lies,
/// while the mass-write scoring of a watched folder would freeze compilers and archivers
/// working in a user's own documents. The data folder is writable by administrators only,
/// so the list is as trusted as the allowlist beside it.
pub fn extra_decoy_dirs(data_dir: &Path) -> (Vec<PathBuf>, Vec<String>) {
    let path = data_dir.join(DECOY_DIRS_FILE);
    match std::fs::read_to_string(&path) {
        Ok(text) => parse_decoy_dirs(&text),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (Vec::new(), Vec::new()),
        Err(error) => (
            Vec::new(),
            vec![format!("{} cannot be read: {error}", path.display())],
        ),
    }
}

fn parse_decoy_dirs(text: &str) -> (Vec<PathBuf>, Vec<String>) {
    let mut dirs = Vec::new();
    let mut problems = Vec::new();
    let value: serde_json::Value = match serde_json::from_str(text.trim_start_matches('\u{feff}')) {
        Ok(value) => value,
        Err(error) => {
            return (
                dirs,
                vec![format!("{DECOY_DIRS_FILE} is not JSON: {error}")],
            )
        }
    };
    let Some(entries) = value.get("dirs").and_then(|dirs| dirs.as_array()) else {
        return (
            dirs,
            vec![format!("{DECOY_DIRS_FILE} has no \"dirs\" array")],
        );
    };
    for entry in entries {
        let Some(text) = entry.as_str() else {
            problems.push(format!("not a string: {entry}"));
            continue;
        };
        let dir = PathBuf::from(text);
        if dirs.len() >= MAX_EXTRA_DECOY_DIRS {
            problems.push(format!(
                "more than {MAX_EXTRA_DECOY_DIRS} folders: {text} ignored"
            ));
        } else if !dir.is_absolute() || !dir.is_dir() {
            problems.push(format!("not an existing absolute folder: {text}"));
        } else if !dirs.contains(&dir) {
            dirs.push(dir);
        }
    }
    (dirs, problems)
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
    fn extra_decoy_dirs_keep_existing_absolute_folders_and_report_the_rest() {
        let dir = temp_dir("decoy_dirs");
        let json = serde_json::json!({
            "dirs": [dir.display().to_string(), dir.display().to_string(), "relative", 7]
        })
        .to_string();
        let (dirs, problems) = parse_decoy_dirs(&format!("\u{feff}{json}"));
        assert_eq!(dirs, vec![dir.clone()], "{problems:?}");
        assert_eq!(problems.len(), 2, "{problems:?}");

        let many: Vec<String> = (0..=MAX_EXTRA_DECOY_DIRS)
            .map(|index| {
                let sub = dir.join(index.to_string());
                std::fs::create_dir_all(&sub).expect("sub");
                sub.display().to_string()
            })
            .collect();
        let (dirs, problems) = parse_decoy_dirs(&serde_json::json!({ "dirs": many }).to_string());
        assert_eq!(dirs.len(), MAX_EXTRA_DECOY_DIRS);
        assert_eq!(problems.len(), 1);

        assert_eq!(parse_decoy_dirs("{").0, Vec::<PathBuf>::new());
        assert_eq!(parse_decoy_dirs("{}").1.len(), 1);
        assert!(extra_decoy_dirs(&dir.join("absent")).1.is_empty());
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
        assert!(config.etw, "ETW is on by default (Phase 2)");
        assert!(config.watchdog, "the decoy watchdog is on by default");
        assert_eq!(config.watchdog_count, 1);
        assert!(!config.decoy);
        assert!(config.watchdog_report_dir.is_none());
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

    #[test]
    fn maintenance_mode_needs_no_watch_directory() {
        let options = CliOptions {
            prune_only: true,
            quarantine_dir: Some(PathBuf::from("/tmp/bwq")),
            ..CliOptions::default()
        };
        let config = ServiceConfig::for_maintenance(&options);
        assert!(config.watch_dirs.is_empty());
        assert_eq!(config.quarantine_root, PathBuf::from("/tmp/bwq"));
        assert_eq!(
            config.watchdog_dir,
            PathBuf::from("/tmp/bwq").join(WATCHDOG_SUBDIR)
        );
        assert!(!config.watchdog, "a maintenance run keeps no decoys");
        assert_eq!(quarantine_root_from(&options), PathBuf::from("/tmp/bwq"));
    }

    // ---------------------------------------------------------------- default log file

    #[test]
    fn a_service_started_without_flags_logs_under_its_data_directory() {
        // The SCM starts the service with no arguments. Before wave 9 that meant no log at
        // all; the default has to follow `--intel-dir` so a test (or a second data folder)
        // keeps its log where its data is.
        let dir = temp_dir("default_log");
        let mut options = base_options(&dir);
        options.intel_dir = Some(dir.join("data").join("intel"));

        let log = effective_log_file(&options).expect("a default log path");
        assert_eq!(log, dir.join("data").join("logs").join("blackwall-svc.log"));
        assert_eq!(data_dir_from(&options), dir.join("data"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_explicit_log_file_wins_and_no_log_file_silences_the_default() {
        let dir = temp_dir("log_override");
        let mut options = base_options(&dir);
        options.intel_dir = Some(dir.join("intel"));
        options.log_file = Some(dir.join("custom.log"));
        assert_eq!(effective_log_file(&options), Some(dir.join("custom.log")));

        // Both given: the file the user named is the one that is written.
        options.no_log_file = true;
        assert_eq!(
            effective_log_file(&options),
            Some(dir.join("custom.log")),
            "an explicit --log-file still wins over --no-log-file"
        );

        let quiet = CliOptions {
            no_log_file: true,
            ..base_options(&dir)
        };
        assert_eq!(effective_log_file(&quiet), None);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_default_log_name_is_the_binary_name() {
        let log = default_service_log_path(Path::new("C:\\ProgramData\\BlackWall"));
        assert_eq!(
            log,
            PathBuf::from("C:\\ProgramData\\BlackWall")
                .join(LOG_SUBDIR)
                .join(SERVICE_LOG_FILE)
        );
        assert_eq!(SERVICE_LOG_FILE, "blackwall-svc.log");
    }

    #[test]
    fn the_watchdog_directory_lives_beside_the_quarantine_root() {
        let dir = temp_dir("watchdog_dir");
        let mut options = base_options(&dir);
        options.quarantine_dir = Some(dir.join("BlackWall").join("Quarantine"));
        let config = ServiceConfig::from_cli(&options).expect("config");
        assert_eq!(
            config.watchdog_dir,
            dir.join("BlackWall").join("Quarantine").join("watchdogs"),
            "decoy binaries live inside the (ACL-restricted) quarantine folder"
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}
