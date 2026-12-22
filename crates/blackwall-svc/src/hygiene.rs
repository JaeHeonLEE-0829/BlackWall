//! Disk hygiene glue: free space, retention runs and the log rotation policy.
//!
//! The decisions live in [`blackwall_core::retention`] (pure, unit tested on Linux); this
//! module only reads the real paths out of [`ServiceConfig`], asks the OS how much room is
//! left, and writes the log lines. Keeping the split means the age/count/byte rules are
//! proven without a Windows host, and this file stays small enough to review by eye.

use std::path::{Path, PathBuf};

use blackwall_core::retention::{self, ApplyReport, PrunePlan, QuotaSummary, RetentionPolicy, MIB};
use blackwall_core::robust;

use crate::config::ServiceConfig;
use crate::logging::Logger;

/// Quarantine sub-folder that holds decoy executables: never pruned by retention.
pub const WATCHDOG_SUBDIR: &str = "watchdogs";
/// Quarantine sub-folder the test harness writes kill reports into: never pruned.
pub const WATCHDOG_REPORT_SUBDIR: &str = "watchdog-attempts";

/// Free bytes on the volume that holds `path`, when the platform can report it.
#[cfg(windows)]
pub fn free_space_bytes(path: &Path) -> Option<u64> {
    use std::os::windows::ffi::OsStrExt;

    use windows::core::PCWSTR;
    use windows::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    // A file that does not exist yet (a log that is about to be created) still has a
    // volume: walk up until a path the API accepts is found.
    let mut candidate = Some(path.to_path_buf());
    while let Some(current) = candidate {
        let mut wide: Vec<u16> = current.as_os_str().encode_wide().collect();
        wide.push(0);
        let mut free: u64 = 0;
        // SAFETY: NUL-terminated path and a valid out-parameter; Windows only reads them.
        let result =
            unsafe { GetDiskFreeSpaceExW(PCWSTR(wide.as_ptr()), Some(&mut free), None, None) };
        if result.is_ok() {
            // `free` is "available to the caller", which already accounts for quotas.
            return Some(free);
        }
        candidate = current.parent().map(Path::to_path_buf);
    }
    None
}

/// Free bytes: unknown on platforms without the call (the Linux tests).
#[cfg(not(windows))]
pub fn free_space_bytes(_path: &Path) -> Option<u64> {
    None
}

/// The retention budget this build applies.
pub fn policy() -> RetentionPolicy {
    RetentionPolicy::default()
}

/// Quarantine sub-directories that retention must never touch.
pub fn is_protected_entry(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == WATCHDOG_SUBDIR
        || lower == WATCHDOG_REPORT_SUBDIR
        || lower == crate::isolation::STATE_SUBDIR
        || lower == "recovered"
}

/// Incident folders under the quarantine root (each is `<epoch-ms>-<pid>`).
///
/// Only directories are candidates, and the two long-lived sub-folders are skipped: deleting
/// the decoy binaries or the isolation marker would be a self-inflicted wound.
pub fn incident_entries(config: &ServiceConfig) -> Vec<retention::Entry> {
    let root = &config.quarantine_root;
    let Ok(dir) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    for item in dir.flatten() {
        let name = item.file_name().to_string_lossy().to_string();
        if is_protected_entry(&name) {
            continue;
        }
        let path = item.path();
        // A link is not an incident folder: `retention::Entry::read` refuses it, and the
        // refusal is the point — a prune must not walk (or delete) through a doorway in the
        // quarantine root (hardening wave 7).
        let is_dir = item.file_type().map(|kind| kind.is_dir()).unwrap_or(false);
        if !is_dir {
            continue;
        }
        if let Ok(entry) = retention::Entry::read(path) {
            entries.push(entry);
        }
    }
    entries.sort_by_key(|entry| std::cmp::Reverse(entry.modified_ms));
    entries
}

/// `*.corrupt-*` backups the doctor left behind.
///
/// The doctor renames a damaged database beside itself (`intel\blackwall_intel.db.corrupt-…`,
/// with its `-wal`/`-shm` companions) and a damaged `allowlist.json` beside the data root, so
/// both folders are scanned. Nothing else is considered.
pub fn backup_entries(config: &ServiceConfig) -> Vec<retention::Entry> {
    let mut folders = vec![data_root(config), config.intel_dir.clone()];
    folders.sort();
    folders.dedup();

    let mut entries = Vec::new();
    for folder in folders {
        let Ok(dir) = std::fs::read_dir(&folder) else {
            continue;
        };
        for item in dir.flatten() {
            let name = item.file_name().to_string_lossy().to_string();
            if !retention::is_corrupt_backup(&name) {
                continue;
            }
            if let Ok(entry) = retention::Entry::read(item.path()) {
                entries.push(entry);
            }
        }
    }
    entries.sort_by_key(|entry| std::cmp::Reverse(entry.modified_ms));
    entries
}

/// `%ProgramData%\BlackWall` — the parent of the quarantine root and of `state`.
pub fn data_root(config: &ServiceConfig) -> PathBuf {
    config
        .quarantine_root
        .parent()
        .map(Path::to_path_buf)
        .unwrap_or_else(|| config.quarantine_root.clone())
}

/// Total bytes of the log files this service can rotate (`svc.log`, `svc.log.1`, …).
pub fn log_bytes(log_file: Option<&Path>) -> u64 {
    let Some(log_file) = log_file else {
        return 0;
    };
    let mut total = std::fs::metadata(log_file)
        .map(|meta| meta.len())
        .unwrap_or(0);
    for slot in 1..=8 {
        let path = retention::slot_path(log_file, slot);
        total = total.saturating_add(std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0));
    }
    total
}

/// Recovery output (`%LOCALAPPDATA%\BlackWall\Recovered` or the incident-folder mirror).
pub fn recovered_bytes(config: &ServiceConfig) -> u64 {
    let candidates = [
        config.quarantine_root.join("Recovered"),
        config.quarantine_root.join("recovered"),
    ];
    candidates
        .iter()
        .filter(|path| path.is_dir())
        .map(|path| retention::directory_size(path))
        .max()
        .unwrap_or(0)
}

/// Current usage of the data directory, for the log and `--doctor`.
pub fn quota_summary(config: &ServiceConfig, log_file: Option<&Path>) -> QuotaSummary {
    let incidents = incident_entries(config);
    let backups = backup_entries(config);
    QuotaSummary {
        incidents: incidents.len(),
        incident_bytes: incidents.iter().map(|entry| entry.bytes).sum::<u64>(),
        log_bytes: log_bytes(log_file),
        backups: backups.len(),
        recovered_bytes: recovered_bytes(config),
        free_bytes: free_space_bytes(&config.quarantine_root),
    }
}

/// Plans and applies the prune for one data directory.
///
/// `active_incident` is the folder the caller is writing right now (never removed) and
/// `log_file` is rotated first, because a log that keeps growing must be bounded even when
/// there is no incident to prune.
pub fn run(
    config: &ServiceConfig,
    log_file: Option<&Path>,
    active_incident: Option<&Path>,
    now_ms: u64,
    logger: &Logger,
) -> ApplyReport {
    run_with(config, log_file, active_incident, now_ms, logger, &policy())
}

/// The retention pass with an explicit policy (tests, and a future settings screen).
pub fn run_with(
    config: &ServiceConfig,
    log_file: Option<&Path>,
    active_incident: Option<&Path>,
    now_ms: u64,
    logger: &Logger,
    policy: &RetentionPolicy,
) -> ApplyReport {
    run_with_cancel(
        config,
        log_file,
        active_incident,
        now_ms,
        logger,
        policy,
        &|| false,
    )
}

/// The same pass, **interruptible** (hardening wave 15).
///
/// The service performs this pass inside its detection loop, and a `sc stop` that arrives in the
/// middle of it must not wait for a quarantine folder with ten thousand incidents. `cancel` is
/// consulted between folders and between phases; whatever was already removed stays removed and
/// the report says the pass was cut short.
pub fn run_interruptible(
    config: &ServiceConfig,
    log_file: Option<&Path>,
    active_incident: Option<&Path>,
    now_ms: u64,
    logger: &Logger,
    cancel: &dyn Fn() -> bool,
) -> ApplyReport {
    run_with_cancel(
        config,
        log_file,
        active_incident,
        now_ms,
        logger,
        &policy(),
        cancel,
    )
}

/// [`run_with`] with a cancellation check.
pub fn run_with_cancel(
    config: &ServiceConfig,
    log_file: Option<&Path>,
    active_incident: Option<&Path>,
    now_ms: u64,
    logger: &Logger,
    policy: &RetentionPolicy,
    cancel: &dyn Fn() -> bool,
) -> ApplyReport {
    let policy = policy.clone();
    let mut report = ApplyReport::default();
    // A stop that is already in flight must not begin a cleanup at all.
    if cancel() {
        report.interrupted = true;
        return report;
    }

    if let Some(log_file) = log_file {
        match retention::rotate_log(log_file, policy.log_max_bytes, policy.log_keep) {
            Ok(outcome) if outcome.rotated => {
                // The open handle followed the rename; point the logger back at the path.
                logger.reopen();
                logger.info(
                    "log_rotated",
                    &[
                        ("file", log_file.display().to_string()),
                        ("bytes", outcome.bytes.to_string()),
                        ("dropped", outcome.removed.len().to_string()),
                    ],
                );
            }
            // Not rotated here, but `--prune-only` in another process may have renamed it.
            Ok(_) => logger.reopen(),
            Err(err) => logger.warn(
                "log_rotate_failed",
                &[
                    ("file", log_file.display().to_string()),
                    ("detail", robust::describe_io_error(&err)),
                ],
            ),
        }
    }

    let incidents = incident_entries(config);
    let plan: PrunePlan = retention::plan_incidents(&incidents, now_ms, &policy, active_incident);
    let applied = retention::apply_cancellable(&plan, cancel);
    if applied.interrupted {
        logger.info(
            "retention_stopped",
            &[
                ("phase", "incidents".to_string()),
                ("removed", applied.removed.to_string()),
                ("reason", "shutdown".to_string()),
            ],
        );
    }
    if applied.removed > 0 || !applied.errors.is_empty() {
        logger.info(
            "retention_incidents",
            &[
                ("summary", applied.summary()),
                ("kept", plan.kept.to_string()),
            ],
        );
    }
    for error in &applied.errors {
        logger.warn("retention_error", &[("detail", error.clone())]);
    }
    report.merge(applied);

    let backups = backup_entries(config);
    let backup_plan = retention::plan_backups(&backups, now_ms, &policy);
    let applied = retention::apply_cancellable(&backup_plan, cancel);
    if applied.interrupted {
        logger.info(
            "retention_stopped",
            &[
                ("phase", "backups".to_string()),
                ("removed", applied.removed.to_string()),
                ("reason", "shutdown".to_string()),
            ],
        );
    }
    if applied.removed > 0 || !applied.errors.is_empty() {
        logger.info(
            "retention_backups",
            &[
                ("summary", applied.summary()),
                ("kept", backup_plan.kept.to_string()),
            ],
        );
    }
    for error in &applied.errors {
        logger.warn("retention_error", &[("detail", error.clone())]);
    }
    report.merge(applied);

    report
}

/// Dump cap that fits on the volume, with the reason logged once.
pub fn dump_cap(requested: u64, target_dir: &Path, logger: &Logger) -> u64 {
    let policy = policy();
    let allowance = retention::dump_allowance(
        requested,
        free_space_bytes(target_dir),
        policy.disk_reserve_bytes,
    );
    if let Some(note) = allowance.note {
        logger.warn(
            "dump_cap_reduced",
            &[
                ("requested_mb", (requested / MIB).to_string()),
                ("cap_mb", (allowance.cap / MIB).to_string()),
                ("skip", allowance.skip.to_string()),
                ("reason", note.to_string()),
            ],
        );
    }
    allowance.cap
}

/// `--prune-only`: run one retention pass, report it, exit.
///
/// The same pass the service performs at start-up, exposed so a user (or the smoke test) can
/// see what would be removed, and so an over-full quarantine can be cleaned without starting
/// protection. A pass with errors exits 1: something is still there that should not be.
pub fn run_prune_only(options: &crate::cli::CliOptions) -> u8 {
    let config = ServiceConfig::for_maintenance(options);
    let logger = Logger::stdout(options.verbose);
    let now = retention::now_ms();
    // The same resolution the service uses, so `--prune-only` rotates the log the service is
    // actually writing (the default under `<data>\logs` when no --log-file was given).
    let log_file = crate::config::effective_log_file(options);
    let report = run(&config, log_file.as_deref(), None, now, &logger);
    let summary = quota_summary(&config, log_file.as_deref());

    if options.json {
        let document = serde_json::json!({
            "schema_version": 1,
            "command": "prune-only",
            "quarantine_root": config.quarantine_root.display().to_string(),
            "removed": report.removed,
            "bytes_freed": report.bytes_freed,
            "errors": report.errors,
            "quota": {
                "incidents": summary.incidents,
                "incident_bytes": summary.incident_bytes,
                "log_bytes": summary.log_bytes,
                "backups": summary.backups,
                "recovered_bytes": summary.recovered_bytes,
                "free_bytes": summary.free_bytes,
            },
        });
        match serde_json::to_string_pretty(&document) {
            Ok(text) => println!("{text}"),
            Err(err) => {
                eprintln!("[prune] cannot serialise the report: {err}");
                return 1;
            }
        }
    } else {
        println!(
            "[prune] quarantine={} removed={} bytes_freed={} errors={}",
            config.quarantine_root.display(),
            report.removed,
            report.bytes_freed,
            report.errors.len()
        );
        println!("[prune] quota {}", summary.describe(&policy()));
        for error in &report.errors {
            println!("[prune]   ERROR {error}");
        }
    }

    if report.errors.is_empty() {
        0
    } else {
        1
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::CliOptions;

    fn config(name: &str) -> (ServiceConfig, PathBuf) {
        let root = std::env::temp_dir().join(format!(
            "bw_hygiene_{}_{}_{}",
            std::process::id(),
            name,
            retention::now_ms()
        ));
        std::fs::create_dir_all(root.join("Quarantine")).expect("dir");
        let options = CliOptions {
            console: true,
            watch_dirs: vec![root.clone()],
            quarantine_dir: Some(root.join("Quarantine")),
            ..CliOptions::default()
        };
        (ServiceConfig::from_cli(&options).expect("config"), root)
    }

    #[test]
    fn a_cleanup_that_is_cancelled_removes_nothing_and_reports_it() {
        // Hardening wave 15: the pass runs inside the detection loop, so the SCM's stop flag has
        // to be able to end it. A cancel that is already set must not delete a single folder —
        // the point is the next pass, after the restart, doing the work.
        let (config, root) = config("cancel");
        let quarantine = &config.quarantine_root;
        let first = quarantine.join("1700000000000-7");
        let second = quarantine.join("1700000000001-8");
        for folder in [&first, &second] {
            std::fs::create_dir_all(folder).expect("incident");
            std::fs::write(folder.join("incident.json"), b"{ }").expect("file");
        }

        // A policy that wants both folders gone regardless of age, so the test proves the
        // cancellation rather than the age rule.
        let policy = RetentionPolicy {
            incident_min_keep: 0,
            incident_max_dirs: 0,
            incident_max_age_days: u64::MAX,
            backup_keep: 0,
            backup_max_age_days: u64::MAX,
            grace_ms: 0,
            ..retention_policy()
        };
        let logger = Logger::stdout(false);

        let report = run_with_cancel(
            &config,
            None,
            None,
            retention::now_ms(),
            &logger,
            &policy,
            &|| true,
        );
        assert!(report.interrupted, "{report:?}");
        assert_eq!(report.removed, 0);
        assert!(
            first.exists(),
            "a cancelled pass must not remove an incident"
        );
        assert!(second.exists());

        // Cancelled after the first folder: exactly one removal, and the report says it stopped.
        // The counter counts *calls*: the pass asks once before it starts and once per folder, so
        // the second answer is the one that lands after the first removal.
        let seen = std::sync::atomic::AtomicUsize::new(0);
        let report = run_with_cancel(
            &config,
            None,
            None,
            retention::now_ms(),
            &logger,
            &policy,
            &|| seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= 2,
        );
        assert!(report.interrupted, "{report:?}");
        assert_eq!(report.removed, 1, "{report:?}");
        assert!(
            !first.exists() ^ !second.exists(),
            "one folder stays for the next pass"
        );

        // Without a cancel the same policy removes the rest: the cancel is what stopped it.
        let report = run_with_cancel(
            &config,
            None,
            None,
            retention::now_ms(),
            &logger,
            &policy,
            &|| false,
        );
        assert!(!report.interrupted);
        assert!(!first.exists() && !second.exists(), "{report:?}");
        std::fs::remove_dir_all(&root).ok();
    }

    fn retention_policy() -> RetentionPolicy {
        policy()
    }

    #[test]
    fn the_long_lived_folders_are_never_pruned() {
        for name in [
            "watchdogs",
            "watchdog-attempts",
            "state",
            "Recovered",
            "RECOVERED",
        ] {
            assert!(is_protected_entry(name), "{name} must be protected");
        }
        assert!(!is_protected_entry("1765000000000-4242"));
    }

    #[test]
    fn incident_entries_skip_files_and_protected_folders() {
        let (config, root) = config("entries");
        let quarantine = &config.quarantine_root;
        std::fs::create_dir_all(quarantine.join("1765000000000-1")).expect("incident");
        std::fs::write(
            quarantine.join("1765000000000-1").join("incident.json"),
            b"{}",
        )
        .expect("file");
        std::fs::create_dir_all(quarantine.join("watchdogs")).expect("watchdogs");
        std::fs::write(quarantine.join("stray.txt"), b"x").expect("stray");

        let entries = incident_entries(&config);
        assert_eq!(entries.len(), 1, "{entries:?}");
        assert!(entries[0]
            .path
            .to_string_lossy()
            .contains("1765000000000-1"));
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn backup_entries_are_found_beside_the_database() {
        let (config, root) = config("backups");
        let data = data_root(&config);
        std::fs::create_dir_all(&data).expect("data");
        std::fs::write(data.join("blackwall_intel.db.corrupt-1765000000000"), b"x").expect("a");
        std::fs::write(data.join("allowlist.json"), b"{}").expect("b");
        let entries = backup_entries(&config);
        assert_eq!(entries.len(), 1, "{entries:?}");
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_retention_run_removes_only_what_the_policy_allows() {
        let (config, root) = config("run");
        let quarantine = &config.quarantine_root;
        // Six ancient incident folders, each with an incident.json.
        for i in 1..=6 {
            let dir = quarantine.join(format!("160000000000{i}-{i}"));
            std::fs::create_dir_all(&dir).expect("incident");
            std::fs::write(dir.join("incident.json"), b"{}").expect("file");
            std::fs::write(dir.join("key_candidates.json"), b"{}").expect("file");
        }
        let logger = Logger::stdout(false);
        // A five-folder budget with six folders present: exactly one goes. The grace window
        // is switched off because these folders were created a millisecond ago.
        let policy = RetentionPolicy {
            grace_ms: 0,
            incident_max_dirs: 5,
            ..policy()
        };
        let report = run_with(&config, None, None, retention::now_ms(), &logger, &policy);
        assert_eq!(report.removed, 1, "{report:?}");
        assert_eq!(incident_entries(&config).len(), 5);
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn the_active_incident_is_kept_even_when_it_is_the_oldest() {
        let (config, root) = config("active");
        let quarantine = &config.quarantine_root;
        let mut created = Vec::new();
        // Seven folders against a five-folder budget: one goes, and it must never be the
        // folder the service is writing into.
        for i in 1..=7 {
            let dir = quarantine.join(format!("160000000000{i}-{i}"));
            std::fs::create_dir_all(&dir).expect("incident");
            std::fs::write(dir.join("incident.json"), b"{}").expect("file");
            created.push(dir);
        }
        let logger = Logger::stdout(false);
        let active = created[0].clone();
        let policy = RetentionPolicy {
            grace_ms: 0,
            incident_max_dirs: 5,
            ..policy()
        };
        let report = run_with(
            &config,
            None,
            Some(&active),
            retention::now_ms(),
            &logger,
            &policy,
        );
        assert_eq!(report.removed, 1);
        assert!(active.is_dir(), "the folder being written must survive");
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn the_quota_summary_describes_the_data_directory() {
        let (config, root) = config("summary");
        std::fs::create_dir_all(config.quarantine_root.join("1765000000000-1")).expect("incident");
        let summary = quota_summary(&config, None);
        assert_eq!(summary.incidents, 1);
        assert!(!summary.over_quota(&policy()));
        let text = summary.describe(&policy());
        assert!(text.contains("incidents=1/"), "{text}");
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn free_space_is_reported_on_windows_only() {
        let probe = free_space_bytes(&std::env::temp_dir());
        if cfg!(windows) {
            assert!(
                probe.unwrap_or(0) > 0,
                "a real volume must report free bytes"
            );
        } else {
            assert!(probe.is_none());
        }
    }
}
