//! What the service checks **before** it claims to protect anything.
//!
//! `--doctor` answers "is this installation healthy?" when a human asks. This module asks
//! the same question at every start, because the moment the service begins its loop is the
//! moment its answers matter: a data folder the service cannot write to, a log file opened
//! by another program, a state folder that is read-only after a restore — all of them used
//! to be either silent or fatal.
//!
//! Two rules:
//!
//! * **A finding is a `WARN` with a remedy, never an exit.** A protection service that
//!   refuses to start because its log file is locked is a protection service that leaves the
//!   PC unprotected; the SCM would restart it into the same failure (a crash loop). Every
//!   check here therefore returns something the caller *reports* and works around.
//! * **The workaround is named.** "Cannot write to X" is useless; "the quarantine folder is
//!   read-only, so incidents are written to the folder the service could create; fix the ACL
//!   on %ProgramData%\BlackWall to restore them" is actionable.

use std::path::{Path, PathBuf};

use blackwall_core::robust;

use crate::config::ServiceConfig;
use crate::logging::Logger;

/// One thing that is not as it should be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// Stable identifier used in the log line (`data_dir_readonly`, `log_unwritable`, …).
    pub id: &'static str,
    /// What was measured.
    pub detail: String,
    /// What the user can do about it.
    pub remediation: String,
}

impl Finding {
    fn new(id: &'static str, detail: impl Into<String>, remediation: impl Into<String>) -> Self {
        Self {
            id,
            detail: detail.into(),
            remediation: remediation.into(),
        }
    }
}

/// `Ok(())` when a file can be created and removed in `dir`.
///
/// Creating the directory first is part of the check: the service is allowed to create its
/// own folders, and "it did not exist" is not a permission problem. The probe file carries
/// the PID so two concurrent checks cannot delete each other's probe.
pub fn probe_writable(dir: &Path) -> Result<(), String> {
    if let Err(err) = std::fs::create_dir_all(dir) {
        return Err(format!(
            "cannot create {}: {}",
            dir.display(),
            describe(&err)
        ));
    }
    let probe = dir.join(format!(".blackwall-write-probe-{}", std::process::id()));
    match std::fs::write(&probe, b"probe") {
        Ok(()) => {
            let _ = std::fs::remove_file(&probe);
            Ok(())
        }
        Err(err) => Err(format!(
            "cannot write to {}: {}",
            dir.display(),
            describe(&err)
        )),
    }
}

/// `true` when `path` exists and can be opened for appending (the log file case).
pub fn probe_append(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            probe_writable(parent)?;
        }
    }
    match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        Ok(_) => Ok(()),
        Err(err) => Err(format!(
            "cannot open {}: {}",
            path.display(),
            describe(&err)
        )),
    }
}

fn describe(err: &std::io::Error) -> String {
    robust::describe_io_error(err)
}

/// Every startup check, in the order the service needs them.
pub fn check(config: &ServiceConfig, log_file: Option<&Path>) -> Vec<Finding> {
    let mut findings = Vec::new();

    // 1. Quarantine root: without it there is no dump, no incident.json and no recovery.
    if let Err(detail) = probe_writable(&config.quarantine_root) {
        findings.push(Finding::new(
            "data_dir_readonly",
            format!("the quarantine folder is not writable: {detail}"),
            r"grant Full control on %ProgramData%\BlackWall to SYSTEM and Administrators, or reinstall BlackWall",
        ));
    }

    // 2. State folder: the isolation marker and the single-instance lock live here. Losing
    //    write access is survivable (no marker, no guard) but must be visible, because both
    //    are safety nets.
    let state = crate::isolation::state_dir(&config.quarantine_root);
    if let Err(detail) = probe_writable(&state) {
        findings.push(Finding::new(
            "state_dir_readonly",
            format!("the state folder is not writable: {detail}"),
            "host isolation still works but its marker and the duplicate-instance guard are disabled until the folder is writable",
        ));
    }

    // 3. Intel database folder: a failure here degrades to the in-memory store (KH-024).
    if let Err(detail) = probe_writable(&config.intel_dir) {
        findings.push(Finding::new(
            "intel_dir_readonly",
            format!("the threat-intel folder is not writable: {detail}"),
            "detection continues from the in-memory IOC set; fix the ACL to keep the feed across restarts",
        ));
    }

    // 4. Allowlist parent: the user's "false positive" decisions are persisted here.
    if let Some(parent) = config.allowlist_path.parent() {
        if let Err(detail) = probe_writable(parent) {
            findings.push(Finding::new(
                "allowlist_unwritable",
                format!("the allowlist folder is not writable: {detail}"),
                "allowlist decisions last only for this session; fix the ACL on the data folder",
            ));
        }
    }

    // 5. The log file itself: the caller falls back to stdout, which is a black hole under
    //    the SCM, so this one is reported loudly.
    if let Some(log_file) = log_file {
        if let Err(detail) = probe_append(log_file) {
            findings.push(Finding::new(
                "log_unwritable",
                format!("the log file cannot be written: {detail}"),
                "--log-file unavailable: events go to the console only; close the program holding the file or point --log-file elsewhere",
            ));
        }
    }

    findings
}

/// Writes one `WARN` line per finding, with the remedy attached.
pub fn report(logger: &Logger, findings: &[Finding]) {
    for finding in findings {
        logger.warn(
            finding.id,
            &[
                ("detail", finding.detail.clone()),
                ("remediation", finding.remediation.clone()),
            ],
        );
    }
}

/// Dump cap that still fits on the volume holding `target_dir`.
pub fn dump_cap(target_dir: &Path, requested: u64, logger: &Logger) -> u64 {
    crate::hygiene::dump_cap(requested, target_dir, logger)
}

/// Convenience for callers that only need the paths: the folders this service writes to.
pub fn writable_folders(config: &ServiceConfig) -> Vec<PathBuf> {
    vec![
        config.quarantine_root.clone(),
        crate::isolation::state_dir(&config.quarantine_root),
        config.intel_dir.clone(),
        config.watchdog_dir.clone(),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::CliOptions;

    fn config(name: &str) -> (ServiceConfig, PathBuf) {
        let root = std::env::temp_dir().join(format!(
            "bw_preflight_{}_{}_{}",
            std::process::id(),
            name,
            blackwall_core::retention::now_ms()
        ));
        std::fs::create_dir_all(root.join("Quarantine")).expect("dir");
        // Every folder the checks probe is inside the temporary root. Leaving them at their
        // defaults would make these tests depend on the *machine*: `intel_dir` defaults to
        // `%ProgramData%\BlackWall\intel`, and a runner where that folder exists with the
        // installer's ACL (Users read-only, wave 12) turns "a healthy folder" into a real
        // finding — which is exactly what one Windows CI run reported (hardening wave 13).
        let options = CliOptions {
            console: true,
            watch_dirs: vec![root.clone()],
            quarantine_dir: Some(root.join("Quarantine")),
            intel_dir: Some(root.join("intel")),
            allowlist_file: Some(root.join("allowlist.json")),
            ..CliOptions::default()
        };
        (ServiceConfig::from_cli(&options).expect("config"), root)
    }

    #[test]
    fn a_healthy_data_folder_produces_no_findings() {
        let (config, root) = config("healthy");
        let log = root.join("svc.log");
        let findings = check(&config, Some(&log));
        assert!(findings.is_empty(), "{findings:?}");
        assert!(log.is_file(), "the probe must leave the log file behind");
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn an_unwritable_quarantine_folder_is_reported_with_a_remedy() {
        let (mut config, root) = config("readonly");
        // A *file* where the quarantine root should be: creating it as a directory fails.
        let blocker = root.join("blocker");
        std::fs::write(&blocker, b"x").expect("blocker");
        config.quarantine_root = blocker.join("Quarantine");
        let findings = check(&config, None);
        let finding = findings
            .iter()
            .find(|finding| finding.id == "data_dir_readonly")
            .expect("a finding");
        assert!(finding.remediation.contains("ProgramData"), "{finding:?}");
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_missing_quarantine_folder_is_created_instead_of_reported() {
        let (mut config, root) = config("missing");
        config.quarantine_root = root.join("NewQuarantine");
        let findings = check(&config, None);
        assert!(config.quarantine_root.is_dir(), "the service may create it");
        assert!(
            findings
                .iter()
                .all(|finding| finding.id != "data_dir_readonly"),
            "{findings:?}"
        );
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn an_unwritable_log_file_is_a_finding_not_a_failure() {
        let (config, root) = config("logfile");
        // A directory where the log file should be: opening it for append must fail.
        let log = root.join("svc.log");
        std::fs::create_dir_all(&log).expect("dir");
        let findings = check(&config, Some(&log));
        assert!(
            findings
                .iter()
                .any(|finding| finding.id == "log_unwritable"),
            "{findings:?}"
        );
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn the_writable_folders_are_the_ones_the_service_uses() {
        let (config, root) = config("folders");
        let folders = writable_folders(&config);
        assert!(folders.contains(&config.quarantine_root));
        assert!(folders.iter().any(|path| path.ends_with("state")));
        std::fs::remove_dir_all(&root).ok();
    }
}
