//! `blackwall-svc --support-bundle <DIR>` — one folder that says what this machine thinks.
//!
//! A user who reports a problem cannot send a support engineer a running service, a
//! `%ProgramData%` tree or a series of screenshots. They can send a folder. This module
//! builds that folder from the same answers the tray and the doctor already use:
//!
//! | file | what it holds | where it comes from |
//! | :--- | :--- | :--- |
//! | `manifest.json` | schema, when, host, every file with its SHA-256, what was refused and why | this run |
//! | `doctor.json` | the seventeen checks, **with repair switched off** | [`crate::doctor::check_all`] |
//! | `service-recovery.json` | the SCM ladder BlackWall asks for, and what the SCM holds now | [`crate::scm_hardening`] |
//! | `logs/<name>` | the last [`MAX_LOG_LINES`] lines of the service log(s) | the log file, tailed |
//! | `logs/highlights.json` | **count and newest line** of every diagnostic marker in the *whole* log (wave 16) | the log file, scanned |
//! | `rules-rollback.json` | the last rule-bundle rollback record | `<intel>\rules\rollback.json` |
//! | `rules-applied.json` | the audit of the rule bundle that is running | `<intel>\rules\applied.json` |
//! | `intel-state.json` | whether intel is **degraded**, its marker, and the IOC database's size (wave 16) | `<intel>\intel_degraded.json`, `<intel>\*.db` |
//! | `crash-state.json` | the crash ledger (unclean exits, loop detection) (wave 16) | `<data>\crash_state.json` |
//! | `host-isolation.json` | a host that was left isolated, and why (wave 16) | `<quarantine>\state\host_isolation.json` |
//! | `recover-checkpoint.json` | a resume checkpoint that exists, when a folder was named (wave 16) | `--recover-checkpoint DIR` |
//! | `incidents.json` | the newest incidents: who was frozen, the score breakdown, the key **count** | `<quarantine>\<epoch>_<pid>\incident.json` |
//! | `allowlist.json` | the user's allowlist as metadata (path, digest, date) | `allowlist.json` |
//! | `allowlist-tamper.json` | the edits of that file this service did not make (wave 19) | `allowlist_tamper.json` |
//! | `ipc-lanes.json` | who answered each IPC lane and whether the answer came, per cycle (wave 20) | `<data>\ipc-lanes.json` |
//!
//! Four rules make the folder safe to hand over:
//!
//! 1. **No key material.** `key_candidates.json` is never copied and the memory dump
//!    (`fast_rw_dump.bin`) never is either; every `key_hex`, `auth_key`, `password` and
//!    `token` field found in a copied JSON document is replaced by [`REDACTED`] and counted.
//!    A recovered AES key is the one thing a support bundle must not carry (KH-092).
//! 2. **No links followed.** Every read goes through [`read_regular`], which refuses a
//!    symbolic link, junction or mount point — the same rule the recovery scan follows
//!    (KH-087) — and the refusal is listed in the manifest instead of being silent.
//! 3. **Nothing is repaired.** The doctor runs with `repair = false`, so exporting a bundle
//!    cannot rename a corrupt database or re-create a decoy. (The doctor's writability probe
//!    may create the data folder when it is missing, which is the question that check asks.)
//!    A bundle describes; it does not fix.
//! 4. **Bounded.** Logs are tailed to a byte cap and a line cap, every copied document is
//!    capped at [`MAX_DOCUMENT_BYTES`] (a state file larger than that is a symptom, and the
//!    manifest says so instead of loading it), at most [`MAX_INCIDENTS`] incidents are
//!    summarised, and no directory is walked recursively.
//!
//! Hardening wave 16 added the last five files and the log index, because wave 15 gave the
//! service a set of states that only exist in a log line or a marker file: a degraded intel
//! store, a collapsed IPC silence budget, an evicted silent peer, a reconnect penalty, and a
//! shutdown that ran out of budget. A bundle that carried only the log tail could miss all of
//! them (400 lines of an incident scroll a marker away in seconds), which is exactly the
//! question the user is asked to send the bundle for.

use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::{json, Value};

use blackwall_core::links;

use crate::cli::CliOptions;
use crate::config;
use crate::doctor::{self, DoctorEnv};
use crate::scm_hardening;

/// Version of `manifest.json` and of the bundle layout.
///
/// * `1` — doctor, SCM recovery, logs, rollback record, incidents, allowlist.
/// * `2` — adds `intel-state.json`, `crash-state.json`, `host-isolation.json`,
///   `recover-checkpoint.json`, `rules-applied.json` and `logs/highlights.json` (wave 16), so a
///   reader can tell a bundle that says "no degraded marker" from one that never looked.
/// * `3` — adds `ipc-lanes.json` (wave 20): who answered each IPC lane, and whether the answer
///   came, over the last cycles the service audited. Without it a bundle cannot explain "the
///   tray could not reach the service" on a machine where the live pipe now looks fine.
pub const BUNDLE_SCHEMA_VERSION: u32 = 3;
/// Folder name prefix; the rest is a UTC `YYYYMMDD-HHMMSS` stamp.
pub const BUNDLE_PREFIX: &str = "blackwall-support-";
/// The file that explains the rest of the folder.
pub const MANIFEST_FILE: &str = "manifest.json";
/// Doctor report inside the bundle.
pub const DOCTOR_FILE: &str = "doctor.json";
/// SCM recovery report inside the bundle.
pub const SERVICE_RECOVERY_FILE: &str = "service-recovery.json";
/// Sub-folder holding the tailed logs.
pub const LOGS_SUBDIR: &str = "logs";
/// Incident summaries inside the bundle.
pub const INCIDENTS_FILE: &str = "incidents.json";
/// Copy of the allowlist metadata.
pub const ALLOWLIST_FILE: &str = "allowlist.json";
/// The unauthorized edits recorded beside the allowlist (`allowlist_tamper.json`).
pub const ALLOWLIST_TAMPER_FILE: &str = "allowlist-tamper.json";
/// Copy of the rule-bundle rollback record.
pub const ROLLBACK_FILE: &str = "rules-rollback.json";
/// Copy of the rule bundle that is actually running (`rules/applied.json`).
pub const RULES_APPLIED_FILE: &str = "rules-applied.json";
/// Whether the intel store is degraded, plus the marker that says why.
pub const INTEL_STATE_FILE: &str = "intel-state.json";
/// Copy of the crash ledger (`crash_state.json`).
pub const CRASH_STATE_FILE: &str = "crash-state.json";
/// Copy of the host-isolation marker (`host_isolation.json`).
pub const ISOLATION_FILE: &str = "host-isolation.json";
/// Copy of a resume checkpoint, when the user named its folder.
pub const RECOVER_CHECKPOINT_FILE: &str = "recover-checkpoint.json";
/// Index of the diagnostic markers found in the whole log, not just its tail.
pub const LOG_HIGHLIGHTS_FILE: &str = "logs/highlights.json";
/// The service's own audit of both IPC lanes (`ipc-lanes.json`).
pub const IPC_LANES_FILE: &str = "ipc-lanes.json";
/// Placeholder written over any secret-looking field.
pub const REDACTED: &str = "**redacted**";
/// Upper bound on the bytes read from one log file.
pub const MAX_LOG_BYTES: u64 = 512 * 1024;
/// Upper bound on the lines kept from one log file.
pub const MAX_LOG_LINES: usize = 400;
/// Upper bound on the bytes scanned for [`DIAGNOSTIC_MARKERS`] in one log file.
///
/// The service log rotates at 8 MiB, so one full file is always inside this cap: the index
/// describes the log the service is writing, not a fraction of it. It is a cap rather than a
/// promise because a hand-copied file can be any size.
pub const MAX_LOG_SCAN_BYTES: u64 = 8 * 1024 * 1024;
/// How much of the newest marker line is kept (a log line can be a path dump).
pub const MAX_HIGHLIGHT_LINE_CHARS: usize = 300;
/// Upper bound on one copied diagnostic document.
///
/// The files this covers are a few hundred bytes each (`crash_state.json`, a degraded marker,
/// an allowlist). Four MiB is generous for all of them together and stops a corrupt or hostile
/// file from being loaded into the service's memory just because a user asked for a bundle.
pub const MAX_DOCUMENT_BYTES: u64 = 4 * 1024 * 1024;
/// How many bundles may share one second before the name gets a suffix.
pub const MAX_BUNDLES_PER_STAMP: u32 = 100;
/// How many incidents are summarised (newest first).
pub const MAX_INCIDENTS: usize = 5;
/// Log message names the index counts.
///
/// Two kinds of entry live here, and both are plain substrings of a log line:
///
/// * the **message names** of the states that only exist as a log line or a marker (an evicted
///   silent peer, a degraded intel store, a shutdown that ran out of budget), and
/// * **flag fragments** that split one message into the two things an operator needs to tell
///   apart (`pressure=true` is a flood; the same eviction without it is one slow client).
///
/// The list is data, not behaviour: adding a name here changes the index and nothing else, and
/// a name that never appears is reported with `count=0` instead of being left out — "this log
/// has no shutdown_join_timeout" is an answer, and a missing row is not.
pub const DIAGNOSTIC_MARKERS: &[&str] = &[
    "ipc_server_started",
    "ipc_control_lane_started",
    "ipc_lane_failed",
    "ipc_over_capacity",
    "ipc_concurrency_peak",
    "ipc_idle_budget",
    "ipc_silent_evicted",
    "pressure=true",
    "ipc_reconnect_penalty",
    "ipc_frame_rejected",
    "intel_degraded",
    "intel_db_recovered",
    "shutdown_join_timeout",
    "steps=",
    "crash_loop",
    "decoy_healed",
    // Hardening wave 19: a decoy that was on disk but could not do its job (read-only, empty)
    // and was put right. `decoy_healed` says "a missing decoy is back"; this says "an existing
    // decoy was not working", which is the quieter and more interesting of the two.
    "decoy_repaired",
    "allowlist_hash_mismatch",
    // Hardening wave 17: the running service adopting an edit somebody else made to
    // `allowlist.json`. A bundle that cannot show this cannot explain why a program the user
    // removed kept bypassing (or stopped bypassing) without a restart.
    "allowlist_reloaded",
    "allowlist_reload_failed",
    // Hardening wave 19: an edit of `allowlist.json` that this service did not make. A
    // changed digest is how a replaced binary inherits a decision given to another one, and an
    // added entry without a digest skips the detector — both are one line in the log and a
    // record beside the allowlist.
    "allowlist_external_tamper",
    // Hardening wave 21: an `allowlist.json` too large to read, moved aside by the write that
    // would otherwise have replaced it. One line, once — and the file it names is what a
    // support engineer has to look at, so the line has to be in the index and not only in a
    // rotating tail.
    "allowlist_oversize_preserved",
    // Hardening wave 21: the scorer's ten-second window was measured across a clock that moved
    // backwards, and the events ahead of it were dropped. Without this line the only trace of
    // the cause would be a freeze that keeps happening after the user resumes a program.
    "scorer_clock_rewind",
    // Hardening wave 18: who holds the pipe names. A tray that "cannot reach the service" is
    // answered by these three, and the 400-line tail is exactly what a flood of them pushes
    // out — the index is where they survive.
    "ipc_pipe_squatted",
    "ipc_pipe_dual_service",
    "ipc_pipe_holder_unknown",
    "ipc_status_trimmed",
    // Hardening wave 20: the runtime audit of both lanes. `ipc_pipe_squatted` appears here a
    // second time in its runtime form (`detected=runtime`), and the four lane states are the
    // ones that leave no other trace: a name nobody serves, a lane that accepts and says
    // nothing, an answer nobody could attribute, and the recovery back to this product.
    "ipc_lane_audit",
    "ipc_lane_vacant",
    "ipc_lane_unresponsive",
    "ipc_lane_unverified",
    "ipc_lane_busy",
    "ipc_lane_recovered",
    // Hardening wave 21: the audit record itself was unreadable and was moved aside before the
    // next cycle wrote a fresh one. Without this line the only evidence that a record ever
    // held a sighting would be the `.corrupt-*` file nobody looks for.
    "ipc_lanes_record_preserved",
    // Hardening wave 22: the crash ledger this start could not use (too large, or not a ledger)
    // was kept beside the new one. `crash_state_unreadable` says the history started over;
    // this says the bytes that survived, and where.
    "crash_state_preserved",
    // Hardening wave 22: the watcher lost the folder it was reading. `ReadDirectoryChangesW`
    // ends a call **successfully** with zero bytes when its buffer overflows, and fails when
    // the folder is gone; both used to be a silent 50 ms sleep, so canary watching could stop
    // for the life of the process with nothing in any log to say it had. These three lines are
    // the only trace: changed-events lost, the folder lost, and the folder back.
    "watch_overflow",
    "watch_lost",
    "watch_rearm_failed",
    "watch_rearmed",
];
/// Field names whose string values are never exported.
///
/// `key_hex` is the recovered AES key; the rest are credentials a future feature might add.
/// Matching is exact and case-insensitive on purpose: a heuristic that redacts anything
/// containing "key" would redact `key_scan`, `key_candidates` and the whole point of the
/// report.
pub const SECRET_FIELDS: &[&str] = &[
    "key_hex",
    "auth_key",
    "authkey",
    "password",
    "passphrase",
    "token",
    "secret",
    "private_key",
];

/// Everything the bundle is built from, resolved once so tests can point it anywhere.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SupportSources {
    /// Parent folder; the bundle is created inside it as `<prefix><stamp>`.
    pub output_dir: PathBuf,
    /// Host platform (`windows`, `linux`, ...).
    pub platform: String,
    /// Whether this process is elevated.
    pub elevated: bool,
    /// `%ProgramData%\BlackWall`.
    pub data_dir: PathBuf,
    /// `%ProgramData%\BlackWall\intel`.
    pub intel_dir: PathBuf,
    /// `%ProgramData%\BlackWall\Quarantine`.
    pub quarantine_root: PathBuf,
    /// `allowlist.json`.
    pub allowlist_file: PathBuf,
    /// Log files to try, most specific first (`--log-file`, its rotated slot, the default).
    pub log_files: Vec<PathBuf>,
    /// The doctor environment (already forced to `repair = false`).
    pub doctor: DoctorEnv,
    /// Service name whose recovery ladder is reported.
    pub service_name: String,
    /// `<data>\crash_state.json` — the crash ledger (wave 16).
    pub crash_state: PathBuf,
    /// `<quarantine>\state\host_isolation.json` — a host that was left isolated (wave 16).
    pub isolation_state: PathBuf,
    /// `<intel>\rules\applied.json` — the rule bundle that is running (wave 16).
    pub rules_applied: PathBuf,
    /// `--recover-checkpoint DIR`: the resume checkpoint file, when a folder was named.
    ///
    /// `None` is not "missing": it means the user did not say which folder they resumed into,
    /// and the bundle says so in `not_applicable` instead of guessing a path.
    pub recover_checkpoint: Option<PathBuf>,
}

impl SupportSources {
    /// Resolves every path from the same configuration the service uses.
    ///
    /// `--support-bundle` is the only extra input: everything else comes from the existing
    /// options, so a bundle taken from a service started with a custom data folder describes
    /// that folder rather than the default one.
    pub fn from_cli(options: &CliOptions, output_dir: PathBuf) -> Self {
        let mut doctor = DoctorEnv::from_cli(options);
        // Rule 3: a bundle never repairs. `--doctor` defaults to repair, and inheriting that
        // default here would make "export a support bundle" a write operation.
        doctor.repair = false;
        let intel_dir = options
            .intel_dir
            .clone()
            .unwrap_or_else(config::default_intel_dir);
        let data_dir = config::data_dir_from(options);
        let quarantine_root = options
            .quarantine_dir
            .clone()
            .unwrap_or_else(config::default_quarantine_root);

        let mut log_files: Vec<PathBuf> = Vec::new();
        // The file the service writes now (`--log-file`, or the default under `<data>\logs`),
        // its rotated slot, and then the names older installs used — an upgrade must not make
        // yesterday's log invisible. `--no-log-file` silences the *service*, not the export:
        // a bundle still reports what is on disk (wave 9).
        let effective = config::effective_log_file(options);
        let default_log = config::default_service_log_path(&data_dir);
        for log in effective.into_iter().chain(std::iter::once(default_log)) {
            if !log_files.iter().any(|known| known == &log) {
                log_files.push(log.clone());
                log_files.push(blackwall_core::retention::slot_path(&log, 1));
            }
        }
        if options.log_file.is_none() {
            // Names a pre-wave-9 installation (or a hand-written SCM command line) may have
            // used. Reported as `missing` rather than silently ignored.
            log_files.push(data_dir.join("svc.log"));
            log_files.push(data_dir.join("logs").join("svc.log"));
            log_files.push(data_dir.join("svc.log.1"));
        }
        dedupe_paths(&mut log_files);

        let quarantine_state_dir = crate::isolation::state_dir(&quarantine_root);
        Self {
            output_dir,
            platform: std::env::consts::OS.to_string(),
            elevated: crate::authz::process_is_elevated(),
            crash_state: blackwall_core::crash::path_in(&data_dir),
            isolation_state: quarantine_state_dir.join(crate::isolation::STATE_FILE),
            rules_applied: intel_dir
                .join(blackwall_intel::RULES_SUBDIR)
                .join(blackwall_intel::updater::APPLIED_FILE),
            recover_checkpoint: options
                .recover_checkpoint
                .as_ref()
                .map(|dir| dir.join(blackwall_core::recover::CHECKPOINT_FILE)),
            data_dir,
            quarantine_root,
            allowlist_file: options
                .allowlist_file
                .clone()
                .unwrap_or_else(config::default_allowlist_path),
            log_files,
            doctor,
            intel_dir,
            service_name: default_service_name(),
        }
    }
}

fn default_service_name() -> String {
    #[cfg(windows)]
    {
        crate::service::SERVICE_NAME.to_string()
    }
    #[cfg(not(windows))]
    {
        "BlackWall".to_string()
    }
}

fn dedupe_paths(paths: &mut Vec<PathBuf>) {
    let mut seen: Vec<String> = Vec::new();
    paths.retain(|path| {
        let key = path.to_string_lossy().to_ascii_lowercase();
        if seen.contains(&key) {
            false
        } else {
            seen.push(key);
            true
        }
    });
}

/// One file the bundle holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BundleFile {
    /// Path inside the bundle (`doctor.json`, `logs/svc.log`).
    pub name: String,
    /// Bytes written.
    pub bytes: u64,
    /// SHA-256 of the bytes written, so a support engineer can check nothing was edited.
    pub sha256: String,
    /// Where the content came from on this machine.
    pub source: String,
    /// Secret fields replaced while copying.
    pub redacted: u32,
    /// Anything the reader should know about this file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Result of one export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BundleReport {
    /// Schema version of the manifest and layout.
    pub schema_version: u32,
    /// Bundle folder that was created.
    pub directory: String,
    /// `manifest.json` inside it.
    pub manifest: String,
    /// When it was produced (Unix epoch milliseconds).
    pub generated_at_ms: u64,
    /// Host platform.
    pub platform: String,
    /// Whether the export ran elevated.
    pub elevated: bool,
    /// Files written, in write order.
    pub files: Vec<BundleFile>,
    /// Secret fields replaced across all copied documents.
    pub redacted: u32,
    /// Paths that were refused because they are links (never followed).
    pub skipped_links: Vec<String>,
    /// Paths that did not exist, so the reader knows what is missing rather than wrong.
    pub missing: Vec<String>,
    /// Files this export deliberately did not collect, and why.
    ///
    /// A bundle that silently omits something is worse than one that names it: the reader
    /// cannot tell "there was nothing to collect" from "this version never looked" (wave 16).
    pub not_applicable: Vec<String>,
    /// Problems that did not stop the export.
    pub warnings: Vec<String>,
}

impl BundleReport {
    /// The one line a user reads (`지원 번들: … (파일 7개, 키 0건 노출)`).
    pub fn summary(&self) -> String {
        format!(
            "지원 번들 {} — 파일 {}개 · 비밀값 마스킹 {}건 · 링크 건너뜀 {}개",
            self.directory,
            self.files.len(),
            self.redacted,
            self.skipped_links.len()
        )
    }
}

/// Builds one bundle and returns what it wrote.
///
/// The order is deliberate: `manifest.json` is written **last**, and every entry in it names
/// the digest of a file that already exists. A half-written bundle then has no manifest, which
/// is the honest description of a half-written bundle.
pub fn collect(sources: &SupportSources, now_ms: u64) -> Result<BundleReport, String> {
    let directory = unique_bundle_directory(&sources.output_dir, now_ms)?;
    std::fs::create_dir_all(directory.join(LOGS_SUBDIR))
        .map_err(|err| format!("{}: {err}", directory.display()))?;

    let mut report = BundleReport {
        schema_version: BUNDLE_SCHEMA_VERSION,
        directory: directory.display().to_string(),
        manifest: directory.join(MANIFEST_FILE).display().to_string(),
        generated_at_ms: now_ms,
        platform: sources.platform.clone(),
        elevated: sources.elevated,
        files: Vec::new(),
        redacted: 0,
        skipped_links: Vec::new(),
        missing: Vec::new(),
        not_applicable: Vec::new(),
        warnings: Vec::new(),
    };

    // 1. Doctor, with repair off (rule 3).
    let doctor_report = doctor::check_all(&sources.doctor);
    match serde_json::to_value(&doctor_report) {
        Ok(mut value) => {
            let redacted = redact_secrets(&mut value);
            write_document(
                &directory,
                DOCTOR_FILE,
                &value,
                &sources.data_dir.display().to_string(),
                redacted,
                Some("repair=off — nothing is repaired or renamed by this export".to_string()),
                &mut report,
            )?;
        }
        Err(err) => report.warnings.push(format!("doctor: {err}")),
    }

    // 2. What the SCM holds versus what BlackWall asks for.
    let recovery = service_recovery_document(&sources.service_name);
    write_document(
        &directory,
        SERVICE_RECOVERY_FILE,
        &recovery,
        "scm",
        0,
        None,
        &mut report,
    )?;

    // 3. Logs, tailed, and an index of the markers the tail may have scrolled past.
    for log in &sources.log_files {
        collect_log(log, &directory, &mut report);
    }
    collect_log_highlights(&sources.log_files, &directory, &mut report);
    if report
        .files
        .iter()
        .all(|file| !file.name.starts_with(LOGS_SUBDIR) || file.name == LOG_HIGHLIGHTS_FILE)
    {
        report.warnings.push(format!(
            "no service log was found — looked for {}; the service writes {} by default \
             (rotated to `.1` at 8 MiB). A log appears after the service has run at least once.",
            sources
                .log_files
                .iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>()
                .join(", "),
            config::default_service_log_path(&sources.data_dir).display()
        ));
    }

    // 4. The rule bundle's last rollback record.
    let rollback_path = blackwall_intel::updater::rollback_file_for(
        &sources.intel_dir.join(blackwall_intel::RULES_SUBDIR),
    );
    collect_json_copy(
        &rollback_path,
        &directory,
        ROLLBACK_FILE,
        "intel rules rollback record",
        &mut report,
    );

    // 5. The newest incidents, summarised (never the dump, never the keys).
    let incidents = collect_incidents(&sources.quarantine_root, &mut report);
    match serde_json::to_value(&incidents) {
        Ok(mut value) => {
            let redacted = redact_secrets(&mut value);
            write_document(
                &directory,
                INCIDENTS_FILE,
                &value,
                &sources.quarantine_root.display().to_string(),
                redacted,
                Some(format!(
                    "summaries only: at most {MAX_INCIDENTS} incidents, key counts and key hex are never copied"
                )),
                &mut report,
            )?;
        }
        Err(err) => report.warnings.push(format!("incidents: {err}")),
    }

    // 6b. Edits of `allowlist.json` which this service did not make (wave 19). A missing
    //     record is listed under `missing` — "nothing was recorded" and "the record was not
    //     there" are two answers (KH-128).
    collect_json_copy(
        &crate::allowlist::tamper_path(&sources.allowlist_file),
        &directory,
        ALLOWLIST_TAMPER_FILE,
        "unauthorized allowlist edits",
        &mut report,
    );

    // 6c. The service's own IPC lane audit (wave 20). The doctor report above reads it too,
    //     but the raw record carries the cycles, the served counts and the last stranger —
    //     the three things a reader needs when the live probe now looks clean.
    collect_json_copy(
        &crate::pipe_audit::path_in(&sources.data_dir),
        &directory,
        IPC_LANES_FILE,
        "IPC lane audit record",
        &mut report,
    );

    // 6. The allowlist as metadata.
    let allowlist = collect_allowlist(&sources.allowlist_file, &mut report);
    if let Some(document) = allowlist {
        write_document(
            &directory,
            ALLOWLIST_FILE,
            &document,
            &sources.allowlist_file.display().to_string(),
            0,
            Some("metadata only: path, digest and date of each decision".to_string()),
            &mut report,
        )?;
    }

    // 7. The rule bundle that is running (wave 16). The rollback record above says a bundle
    //    was rejected; this says which one is in force — two different questions.
    collect_json_copy(
        &sources.rules_applied,
        &directory,
        RULES_APPLIED_FILE,
        "rule bundle application record",
        &mut report,
    );

    // 8. Whether intel is degraded, and the marker that says why (wave 16).
    //
    //    Written even when there is no marker: `degraded: false` is the answer to "is this
    //    machine protecting without its IOC store?", and a file that only exists in the bad
    //    case cannot give it.
    let intel_state = intel_state_document(sources);
    write_document(
        &directory,
        INTEL_STATE_FILE,
        &intel_state,
        &sources.intel_dir.display().to_string(),
        0,
        Some(
            "degraded=true means the service is protecting without its IOC store; the marker \
             beside it says which failure caused it"
                .to_string(),
        ),
        &mut report,
    )?;

    // 9. The crash ledger: "protection keeps dying" versus "protection stopped" (wave 16).
    collect_json_copy(
        &sources.crash_state,
        &directory,
        CRASH_STATE_FILE,
        "crash ledger",
        &mut report,
    );

    // 10. A host that is still isolated. The user's report is usually "the internet is gone",
    //     and this file is the difference between a firewall problem and BlackWall's own filter.
    collect_json_copy(
        &sources.isolation_state,
        &directory,
        ISOLATION_FILE,
        "host isolation marker",
        &mut report,
    );

    // 11. A resume checkpoint, only when the user named its folder: a checkpoint is written to
    //     the folder the user chose, so there is no default to guess (wave 16).
    match &sources.recover_checkpoint {
        Some(path) => collect_json_copy(
            path,
            &directory,
            RECOVER_CHECKPOINT_FILE,
            "recovery resume checkpoint",
            &mut report,
        ),
        None => report.not_applicable.push(format!(
            "{RECOVER_CHECKPOINT_FILE}: no folder was named (a resume checkpoint lives in the \
             folder the user resumed into, so pass `--recover-checkpoint DIR` to include it)"
        )),
    }

    // 12. The manifest, last, describing everything above.
    let manifest = manifest_document(sources, &report);
    let path = directory.join(MANIFEST_FILE);
    let bytes =
        serde_json::to_vec_pretty(&manifest).map_err(|err| format!("{}: {err}", path.display()))?;
    std::fs::write(&path, &bytes).map_err(|err| format!("{}: {err}", path.display()))?;

    Ok(report)
}

/// The manifest: what this folder is, and every file in it by digest.
fn manifest_document(sources: &SupportSources, report: &BundleReport) -> Value {
    json!({
        "schema_version": BUNDLE_SCHEMA_VERSION,
        "kind": "blackwall-support-bundle",
        "generated_at_ms": report.generated_at_ms,
        "platform": report.platform,
        "elevated": report.elevated,
        "data_dir": sources.data_dir.display().to_string(),
        "intel_dir": sources.intel_dir.display().to_string(),
        "quarantine_root": sources.quarantine_root.display().to_string(),
        "allowlist_file": sources.allowlist_file.display().to_string(),
        "service": sources.service_name,
        "files": &report.files,
        "redacted_fields": report.redacted,
        "redaction": format!(
            "fields named {SECRET_FIELDS:?} are replaced by {REDACTED}; \
             key_candidates.json and fast_rw_dump.bin are never copied"
        ),
        "skipped_links": report.skipped_links,
        "missing": report.missing,
        "not_applicable": report.not_applicable,
        "warnings": report.warnings,
        "collected_with": "blackwall-svc --support-bundle",
    })
}

/// The folder one export writes into.
///
/// The name is a UTC second, so two exports started in the same second — a user double-clicking,
/// or a script that exports while the tray also does — would otherwise land in the same folder
/// and mix two bundles' files under one manifest. A taken name gets `-2`, `-3`, … and an existing
/// folder is never reused: a support bundle is evidence, and evidence is never merged.
pub fn unique_bundle_directory(output_dir: &Path, now_ms: u64) -> Result<PathBuf, String> {
    let stamp = stamp_utc(now_ms);
    let first = output_dir.join(format!("{BUNDLE_PREFIX}{stamp}"));
    if !first.exists() {
        return Ok(first);
    }
    for index in 2..=MAX_BUNDLES_PER_STAMP {
        let candidate = output_dir.join(format!("{BUNDLE_PREFIX}{stamp}-{index}"));
        if !candidate.exists() {
            return Ok(candidate);
        }
    }
    Err(format!(
        "{}: {MAX_BUNDLES_PER_STAMP} bundles already exist for {stamp}; \
         nothing was overwritten — move or delete the old ones and try again",
        output_dir.display()
    ))
}

/// Whether the intel store is degraded, with the marker that says why (wave 16).
///
/// Two answers in one document, because the question a support engineer asks is "is this machine
/// still detecting with its IOC store?" and the file that answers it only exists when the answer
/// is *no*. The marker itself is copied verbatim (redacted like every other document) so the
/// failure reason, its detail and its timestamp travel with the bundle.
fn intel_state_document(sources: &SupportSources) -> Value {
    let marker_path = crate::intel::degraded_marker_path(&sources.intel_dir);
    let marker_text = read_regular_limited(&marker_path, MAX_DOCUMENT_BYTES);
    let marker = match marker_text {
        Ok(Some((_, truncated))) if truncated => json!({
            "present": true,
            "path": marker_path.display().to_string(),
            "error": format!("the marker is larger than {MAX_DOCUMENT_BYTES} bytes"),
        }),
        Ok(Some((bytes, _))) => {
            let text = blackwall_core::robust::decode_artifact(&bytes);
            match serde_json::from_str::<Value>(&text.text) {
                Ok(mut value) => {
                    let redacted = redact_secrets(&mut value);
                    json!({
                        "present": true,
                        "path": marker_path.display().to_string(),
                        "document": value,
                        "redacted_fields": redacted,
                    })
                }
                Err(err) => json!({
                    "present": true,
                    "path": marker_path.display().to_string(),
                    "error": format!("the marker is not valid JSON ({err})"),
                }),
            }
        }
        Ok(None) => json!({ "present": false }),
        Err(reason) => json!({ "present": true, "error": reason }),
    };

    let database_path = sources.intel_dir.join(blackwall_intel::DB_FILE_NAME);
    let database = match std::fs::metadata(&database_path) {
        Ok(metadata) if metadata.is_file() => json!({
            "path": database_path.display().to_string(),
            "present": true,
            "bytes": metadata.len(),
        }),
        Ok(_) => json!({
            "path": database_path.display().to_string(),
            "present": false,
            "note": "a link or folder is where the database belongs, not a file",
        }),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => json!({
            "path": database_path.display().to_string(),
            "present": false,
            "note": "absent: the service is running with an in-memory store or has not started",
        }),
        Err(err) => json!({
            "path": database_path.display().to_string(),
            "present": false,
            "error": err.to_string(),
        }),
    };

    let degraded = marker
        .get("present")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    json!({
        "intel_dir": sources.intel_dir.display().to_string(),
        "degraded": degraded,
        "degraded_marker": marker,
        "database": database,
        "rules_applied": sources.rules_applied.display().to_string(),
        "note": "degraded=true means canaries and entropy still protect while IOC lookups do not",
    })
}

/// One marker's tally across a log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogHighlight {
    /// The substring that was counted.
    pub marker: String,
    /// How many lines contained it.
    pub count: u64,
    /// The newest matching line, trimmed to [`MAX_HIGHLIGHT_LINE_CHARS`] characters.
    pub last_line: Option<String>,
    /// 1-based line number of the newest match.
    pub last_line_number: u64,
}

impl LogHighlight {
    /// The document shape the bundle writes.
    fn to_json(&self) -> Value {
        json!({
            "marker": self.marker,
            "count": self.count,
            "last_line_number": self.last_line_number,
            "last_line": self.last_line,
        })
    }
}

/// Counts every [`DIAGNOSTIC_MARKERS`] entry in `bytes`.
///
/// Pure over its input so the index is tested without a service: the interesting cases are a
/// marker that only appears *before* the log tail, a marker that never appears (which must be
/// reported as `count=0`, not omitted), and a line that carries two markers (`pressure=true`
/// belongs to the `ipc_silent_evicted` line it was written on).
pub fn scan_highlights(bytes: &[u8]) -> Vec<LogHighlight> {
    let text = String::from_utf8_lossy(bytes);
    let mut highlights: Vec<LogHighlight> = DIAGNOSTIC_MARKERS
        .iter()
        .map(|marker| LogHighlight {
            marker: (*marker).to_string(),
            count: 0,
            last_line: None,
            last_line_number: 0,
        })
        .collect();

    for (index, line) in text.lines().enumerate() {
        for highlight in highlights.iter_mut() {
            if line.contains(highlight.marker.as_str()) {
                highlight.count += 1;
                highlight.last_line_number = index as u64 + 1;
                highlight.last_line = Some(trim_chars(line, MAX_HIGHLIGHT_LINE_CHARS));
            }
        }
    }
    highlights
}

/// The first `limit` characters of `text`, with a marker when something was cut.
fn trim_chars(text: &str, limit: usize) -> String {
    let trimmed = text.trim();
    if trimmed.chars().count() <= limit {
        return trimmed.to_string();
    }
    let mut out: String = trimmed.chars().take(limit).collect();
    out.push('\u{2026}');
    out
}

/// Writes `logs/highlights.json`: what the *whole* log says about the states wave 15 and 16 added.
///
/// The tailed log in the same folder answers "what was happening at the end"; this index answers
/// "did it ever happen", which a 400-line tail cannot: an incident writes a hundred lines a
/// second, so the one `intel_degraded` line from start-up is long gone by the time the user is
/// asked for a bundle.
fn collect_log_highlights(log_files: &[PathBuf], directory: &Path, report: &mut BundleReport) {
    let mut scanned: Vec<Value> = Vec::new();
    // One tally per marker across every log file: a rotated pair is one history.
    let mut totals: Vec<LogHighlight> = DIAGNOSTIC_MARKERS
        .iter()
        .map(|marker| LogHighlight {
            marker: (*marker).to_string(),
            count: 0,
            last_line: None,
            last_line_number: 0,
        })
        .collect();

    for log in log_files {
        let bytes = match read_regular_limited(log, MAX_LOG_SCAN_BYTES) {
            Ok(Some((bytes, truncated))) => {
                scanned.push(json!({
                    "path": log.display().to_string(),
                    "bytes": bytes.len(),
                    "truncated": truncated,
                }));
                bytes
            }
            Ok(None) => continue,
            Err(reason) => {
                report
                    .warnings
                    .push(format!("{reason} — the log index skipped this file"));
                continue;
            }
        };

        for (total, found) in totals.iter_mut().zip(scan_highlights(&bytes)) {
            total.count += found.count;
            if found.last_line.is_some() {
                total.last_line = found.last_line;
                total.last_line_number = found.last_line_number;
            }
        }
    }

    let document = json!({
        "note": "counts over the whole log, not the tail: a marker that never appeared is reported with count=0",
        "markers_total": DIAGNOSTIC_MARKERS.len(),
        "markers_present": totals.iter().filter(|entry| entry.count > 0).count(),
        "logs_scanned": scanned,
        "markers": totals.iter().map(LogHighlight::to_json).collect::<Vec<_>>(),
    });
    if let Err(err) = write_document(
        directory,
        LOG_HIGHLIGHTS_FILE,
        &document,
        "service log(s)",
        0,
        Some("an index of the diagnostic markers, so a short tail cannot hide one".to_string()),
        report,
    ) {
        report.warnings.push(err);
    }
}

/// Reads `path` only when it is a plain file, refusing to load more than `limit` bytes.
///
/// `Ok(Some((bytes, truncated)))`: `truncated` is true when the file was larger than the cap and
/// the first `limit` bytes are what came back. The caller decides whether a truncated document is
/// usable; nothing here allocates the file's real size, which is the point — a 2 GiB file at
/// `<data>\crash_state.json` must not be loaded to find out that it is not a crash ledger.
pub fn read_regular_limited(path: &Path, limit: u64) -> Result<Option<(Vec<u8>, bool)>, String> {
    let metadata = match std::fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(format!("{}: {err}", path.display())),
    };
    // A link's metadata is the link's own; `read_regular` is what refuses to follow one.
    if metadata.is_dir() {
        return Err(format!("{}: is a folder, not a file", path.display()));
    }
    let truncated = metadata.len() > limit;
    let bytes = match read_regular(path)? {
        Some(bytes) => bytes,
        None => return Ok(None),
    };
    if truncated {
        Ok(Some((bytes[..limit as usize].to_vec(), true)))
    } else {
        Ok(Some((bytes, false)))
    }
}

fn write_document(
    directory: &Path,
    name: &str,
    value: &Value,
    source: &str,
    redacted: u32,
    note: Option<String>,
    report: &mut BundleReport,
) -> Result<(), String> {
    let path = directory.join(name);
    let bytes =
        serde_json::to_vec_pretty(value).map_err(|err| format!("{}: {err}", path.display()))?;
    std::fs::write(&path, &bytes).map_err(|err| format!("{}: {err}", path.display()))?;
    report.files.push(BundleFile {
        name: name.to_string(),
        bytes: bytes.len() as u64,
        sha256: sha256_hex(&bytes),
        source: source.to_string(),
        redacted,
        note,
    });
    report.redacted = report.redacted.saturating_add(redacted);
    Ok(())
}

/// Replaces every secret-looking string with [`REDACTED`], returning how many were replaced.
/// Recursive over objects and arrays so a nested `candidates[].key_hex` is caught. The field
/// name decides, not the shape of the value: a hex string is indistinguishable from a digest,
/// and redacting digests would make the bundle useless for the question it exists to answer.
pub fn redact_secrets(value: &mut Value) -> u32 {
    match value {
        Value::Object(map) => {
            let mut count = 0;
            for (key, entry) in map.iter_mut() {
                let lower = key.to_ascii_lowercase();
                if SECRET_FIELDS.contains(&lower.as_str()) && !entry.is_null() {
                    *entry = Value::String(REDACTED.to_string());
                    count += 1;
                } else {
                    count += redact_secrets(entry);
                }
            }
            count
        }
        Value::Array(items) => items.iter_mut().map(redact_secrets).sum(),
        _ => 0,
    }
}

/// Reads `path` only when it is a plain file (never a link), as bytes.
///
/// Returns `Ok(None)` when the path does not exist and `Err(reason)` when it is a link or
/// unreadable; the caller records both in the manifest.
pub fn read_regular(path: &Path) -> Result<Option<Vec<u8>>, String> {
    match links::link_at(path) {
        Ok(Some(kind)) => Err(links::not_followed_warning(path, kind)),
        Ok(None) => match std::fs::read(path) {
            Ok(bytes) => Ok(Some(bytes)),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(err) => Err(format!("{}: {err}", path.display())),
        },
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(format!("{}: {err}", path.display())),
    }
}

fn collect_log(log: &Path, directory: &Path, report: &mut BundleReport) {
    let bytes = match read_regular(log) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            report.missing.push(log.display().to_string());
            return;
        }
        Err(reason) => {
            // A link where a log should be is refused, not followed (rule 2).
            report.skipped_links.push(reason.clone());
            report.warnings.push(reason);
            return;
        }
    };

    let tail = tail_lines(&bytes, MAX_LOG_BYTES, MAX_LOG_LINES);
    let name = format!(
        "{LOGS_SUBDIR}/{}",
        log.file_name()
            .map(|name| name.to_string_lossy().to_string())
            .unwrap_or_else(|| "svc.log".to_string())
    );
    let path = directory.join(&name);
    if let Some(parent) = path.parent() {
        if std::fs::create_dir_all(parent).is_err() {
            report
                .warnings
                .push(format!("{}: cannot be created", parent.display()));
            return;
        }
    }
    let text = String::from_utf8_lossy(&tail).into_owned();
    let truncated = tail.len() < bytes.len();
    if std::fs::write(&path, text.as_bytes()).is_err() {
        report
            .warnings
            .push(format!("{}: cannot be written", path.display()));
        return;
    }
    report.files.push(BundleFile {
        name,
        bytes: text.len() as u64,
        sha256: sha256_hex(text.as_bytes()),
        source: log.display().to_string(),
        redacted: 0,
        note: if truncated {
            Some(format!(
                "tailed: the last {MAX_LOG_LINES} lines / {MAX_LOG_BYTES} bytes of {} bytes",
                bytes.len()
            ))
        } else {
            None
        },
    });
}

/// The last `max_lines` lines of `bytes`, never reading more than `max_bytes` from the end.
///
/// When the budget starts the slice in the middle of a file, the first line is a fragment and is
/// dropped: a bundle whose log begins with `...monitor probe ...` looks like a corrupt file to the
/// person reading it, and every whole line is still there (wave 16).
fn tail_lines(bytes: &[u8], max_bytes: u64, max_lines: usize) -> Vec<u8> {
    let mut start = bytes.len().saturating_sub(max_bytes as usize);
    // Never start in the middle of a UTF-8 sequence: the tail is text, not a byte stream.
    while start < bytes.len() && start > 0 && (bytes[start] & 0xC0) == 0x80 {
        start += 1;
    }
    let mut slice = &bytes[start..];
    if start > 0 {
        match slice.iter().position(|byte| *byte == b'\n') {
            Some(offset) => slice = &slice[offset + 1..],
            // One line longer than the whole budget: half a line is not a log.
            None => slice = &[],
        }
    }
    let mut lines: Vec<&[u8]> = slice.split(|byte| *byte == b'\n').collect();
    // A file that ends with a newline splits into a trailing empty element. Count it as the
    // newline it is, not as one of the `max_lines` lines, or "the last 400 lines" would be 399.
    let ends_with_newline = matches!(lines.last(), Some(last) if last.is_empty());
    if ends_with_newline {
        lines.pop();
    }
    if lines.len() > max_lines {
        lines = lines.split_off(lines.len() - max_lines);
    }
    let mut out = Vec::new();
    for (index, line) in lines.iter().enumerate() {
        if index > 0 {
            out.push(b'\n');
        }
        out.extend_from_slice(line);
    }
    if ends_with_newline && !lines.is_empty() {
        out.push(b'\n');
    }
    out
}

fn collect_json_copy(
    source: &Path,
    directory: &Path,
    name: &str,
    label: &str,
    report: &mut BundleReport,
) {
    let (bytes, truncated) = match read_regular_limited(source, MAX_DOCUMENT_BYTES) {
        Ok(Some(found)) => found,
        Ok(None) => {
            report.missing.push(source.display().to_string());
            return;
        }
        Err(reason) => {
            report.skipped_links.push(reason.clone());
            report.warnings.push(reason);
            return;
        }
    };
    if truncated {
        // Not copied and not loaded whole: a diagnostic file this large is itself the finding,
        // and a truncated JSON document would only add a second, fake error to the report.
        report.warnings.push(format!(
            "{}: {label} is larger than {MAX_DOCUMENT_BYTES} bytes, so it was not copied — a \
             state file this size is a symptom worth reporting as it is",
            source.display()
        ));
        return;
    }
    // Read through the tolerant reader the service uses, so a BOM or UTF-16 record is
    // described instead of copied as undecodable bytes (KH-055).
    let text = blackwall_core::robust::decode_artifact(&bytes);
    let mut value: Value = match serde_json::from_str(&text.text) {
        Ok(value) => value,
        Err(err) => {
            report.warnings.push(format!(
                "{}: {label} is not valid JSON ({err})",
                source.display()
            ));
            return;
        }
    };
    let redacted = redact_secrets(&mut value);
    if let Err(err) = write_document(
        directory,
        name,
        &value,
        &source.display().to_string(),
        redacted,
        Some(label.to_string()),
        report,
    ) {
        report.warnings.push(err);
    }
}

/// One incident, as much as a support engineer needs and nothing that decrypts anything.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IncidentSummaryEntry {
    /// Quarantine folder name (`<epoch_ms>_<pid>`).
    pub directory: String,
    /// Frozen process id.
    pub pid: u64,
    /// Executable path.
    pub image_path: String,
    /// Score that triggered the response.
    pub score: u64,
    /// Severity string.
    pub severity: String,
    /// Detection time (Unix epoch milliseconds).
    pub detected_at_ms: u64,
    /// Whether the tree was suspended.
    pub frozen: bool,
    /// How many processes were suspended.
    pub suspended: u64,
    /// Always false for this product; carried so the reader sees it.
    pub terminated: bool,
    /// Response latency in milliseconds (the whole responder, dump included).
    pub latency_ms: u64,
    /// Detection → freeze latency in milliseconds (`NtSuspendProcess` completed).
    ///
    /// The TDD's `< 150 ms`, and the number a support engineer reads first (issue #17):
    /// `latency_ms` above it is the dump, not a slow freeze. `0` in reports written before the
    /// field existed.
    #[serde(default)]
    pub freeze_latency_ms: u64,
    /// Signal codes that contributed.
    pub signals: Vec<String>,
    /// Recovered candidate **count** — never the keys.
    pub key_candidates: u64,
    /// Why the score justified the freeze, when the service recorded it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub score_breakdown: Option<Value>,
    /// Errors the response recorded.
    pub errors: Vec<String>,
}

fn collect_incidents(
    quarantine_root: &Path,
    report: &mut BundleReport,
) -> Vec<IncidentSummaryEntry> {
    let entries = match std::fs::read_dir(quarantine_root) {
        Ok(entries) => entries,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            report.missing.push(quarantine_root.display().to_string());
            return Vec::new();
        }
        Err(err) => {
            report
                .warnings
                .push(format!("{}: {err}", quarantine_root.display()));
            return Vec::new();
        }
    };

    let mut summaries = Vec::new();
    for entry in entries.flatten() {
        // One level only: an incident is a plain folder, and a walk would follow a link out
        // of the quarantine root.
        let file_type = match entry.file_type() {
            Ok(file_type) => file_type,
            Err(err) => {
                report
                    .warnings
                    .push(format!("{}: {err}", entry.path().display()));
                continue;
            }
        };
        if file_type.is_symlink() {
            // A link is never walked into; it is named in the manifest so the reader knows the
            // quarantine folder contained one (rule 2).
            let path = entry.path();
            report.skipped_links.push(
                links::link_at(&path)
                    .ok()
                    .flatten()
                    .map(|kind| links::not_followed_warning(&path, kind))
                    .unwrap_or_else(|| format!("{}: a link is not followed", path.display())),
            );
            continue;
        }
        if !file_type.is_dir() {
            continue;
        }
        let incident_path = entry.path().join(crate::artifacts::INCIDENT_FILE);
        let bytes = match read_regular(&incident_path) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => continue,
            Err(reason) => {
                report.skipped_links.push(reason.clone());
                continue;
            }
        };
        let text = blackwall_core::robust::decode_artifact(&bytes);
        let document: Value = match serde_json::from_str(&text.text) {
            Ok(document) => document,
            Err(err) => {
                report.warnings.push(format!(
                    "{}: incident.json is not valid JSON ({err})",
                    incident_path.display()
                ));
                continue;
            }
        };
        summaries.push(incident_summary(
            &entry.file_name().to_string_lossy(),
            &document,
        ));
    }

    // Newest first: the folder name starts with the detection time in milliseconds.
    summaries.sort_by(|a, b| b.directory.cmp(&a.directory));
    summaries.truncate(MAX_INCIDENTS);
    summaries
}

fn incident_summary(directory: &str, document: &Value) -> IncidentSummaryEntry {
    let number = |key: &str| document.get(key).and_then(Value::as_u64).unwrap_or(0);
    let text = |key: &str| {
        document
            .get(key)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    };
    let signals = document
        .get("signals")
        .and_then(Value::as_array)
        .map(|signals| {
            signals
                .iter()
                .filter_map(|signal| signal.get("code").and_then(Value::as_str))
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let key_candidates = document
        .get("key_scan")
        .and_then(|scan| scan.get("candidate_count"))
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let mut breakdown = document.get("score_breakdown").cloned();
    if let Some(value) = breakdown.as_mut() {
        redact_secrets(value);
    }
    IncidentSummaryEntry {
        directory: directory.to_string(),
        pid: number("pid"),
        image_path: text("image_path"),
        score: number("score"),
        severity: text("severity"),
        detected_at_ms: number("detected_at_ms"),
        frozen: document
            .get("frozen")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        suspended: document
            .get("suspended_pids")
            .and_then(Value::as_array)
            .map(|pids| pids.len() as u64)
            .unwrap_or(0),
        terminated: document
            .get("terminated")
            .and_then(Value::as_bool)
            .unwrap_or(false),
        latency_ms: number("latency_ms"),
        freeze_latency_ms: number("freeze_latency_ms"),
        signals,
        key_candidates,
        score_breakdown: breakdown,
        errors: document
            .get("errors")
            .and_then(Value::as_array)
            .map(|errors| {
                errors
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default(),
    }
}

fn collect_allowlist(path: &Path, report: &mut BundleReport) -> Option<Value> {
    let bytes = match read_regular(path) {
        Ok(Some(bytes)) => bytes,
        Ok(None) => {
            report.missing.push(path.display().to_string());
            return None;
        }
        Err(reason) => {
            report.skipped_links.push(reason.clone());
            report.warnings.push(reason);
            return None;
        }
    };
    let store = crate::allowlist::AllowlistStore::load(Some(path.to_path_buf()));
    if let Some(error) = store.load_error() {
        report.warnings.push(format!(
            "{}: {error} (the original is not modified)",
            path.display()
        ));
    }
    let entries: Vec<Value> = store
        .entries()
        .into_iter()
        .map(|entry| {
            json!({
                "image_path": entry.image_path,
                "sha256": entry.sha256,
                "added_at_ms": entry.added_at_ms,
                "note": entry.note,
            })
        })
        .collect();
    let count = entries.len();
    // The count is what makes an empty list meaningful: "no decisions" and "unreadable file"
    // must not look the same in a support bundle.
    Some(json!({
        "allowlist_file": path.display().to_string(),
        "bytes": bytes.len(),
        "entries": entries,
        "entries_count": count,
        "load_error": store.load_error(),
        "parse_note": if count == 0 && !bytes.is_empty() {
            "the file has content but no entry could be read (see load_error and --doctor)"
        } else {
            "read through the same tolerant parser the service uses"
        },
    }))
}

fn service_recovery_document(service_name: &str) -> Value {
    let plan = scm_hardening::RecoveryPlan::blackwall();
    let (status, detail, observed) = match scm_hardening::query(service_name) {
        scm_hardening::RecoveryQuery::Configured(observed) => {
            if observed.matches(&plan) {
                (
                    "verified",
                    "the SCM holds the five-step ladder".to_string(),
                    Some(observed),
                )
            } else {
                (
                    "mismatch",
                    format!(
                        "the SCM holds a weaker configuration ({}); --doctor --repair re-applies it",
                        observed.difference(&plan)
                    ),
                    Some(observed),
                )
            }
        }
        scm_hardening::RecoveryQuery::NotInstalled => (
            "not_installed",
            "no BlackWall service is registered on this host".to_string(),
            None,
        ),
        scm_hardening::RecoveryQuery::Unreadable(reason) => (
            "unreadable",
            format!("the service exists but its failure actions could not be read: {reason}"),
            None,
        ),
        scm_hardening::RecoveryQuery::WindowsOnly => (
            "windows_only",
            "the SCM exists only on Windows".to_string(),
            None,
        ),
    };
    let planned: Vec<Value> = plan
        .ladder
        .iter()
        .map(|(action, seconds)| {
            json!({
                "action": action.name(),
                "delay_ms": seconds.saturating_mul(1_000),
            })
        })
        .collect();
    let seen = observed.map(|observed| {
        json!({
            "actions": observed.actions(),
            "delays_ms": observed
                .ladder
                .iter()
                .map(|(_, seconds)| seconds.saturating_mul(1_000))
                .collect::<Vec<_>>(),
            "reset_period_secs": observed.reset_period_secs,
            "non_crash_failures": observed.fail_on_nonzero_exit,
            "ladder": observed.ladder_text(),
        })
    });
    json!({
        "service": service_name,
        "status": status,
        "detail": detail,
        "expected": {
            "actions": planned,
            "reset_period_secs": plan.reset_period_secs,
            "fail_on_non_zero_exit": plan.fail_on_nonzero_exit,
            "ladder": plan.ladder_text(),
            "command": plan.sc_command(service_name),
        },
        "observed": seen,
    })
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

/// `20261213-095500` for a Unix epoch millisecond stamp, in UTC.
///
/// UTC because a file name must not depend on the host's time zone (KH-050), and because two
/// bundles taken from two machines must sort in the order they were taken.
pub fn stamp_utc(now_ms: u64) -> String {
    let seconds = (now_ms / 1_000) as i64;
    let days = seconds.div_euclid(86_400);
    let time = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    let hour = time / 3_600;
    let minute = (time % 3_600) / 60;
    let second = time % 60;
    format!("{year:04}{month:02}{day:02}-{hour:02}{minute:02}{second:02}")
}

/// Howard Hinnant's `civil_from_days`, without a calendar crate.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    (year, month as u32, day as u32)
}

/// `--support-bundle <DIR>` entry point: builds the bundle and prints one document.
pub fn run(options: &CliOptions, output_dir: &Path) -> u8 {
    let sources = SupportSources::from_cli(options, output_dir.to_path_buf());
    match collect(&sources, now_ms()) {
        Ok(report) => {
            if options.json {
                match serde_json::to_string_pretty(&report) {
                    Ok(text) => println!("{text}"),
                    Err(err) => {
                        eprintln!("[support-bundle] cannot serialise the report: {err}");
                        return crate::recover_cli::EXIT_USAGE;
                    }
                }
            } else {
                println!("support_bundle status=ok directory={}", report.directory);
                println!("manifest={}", report.manifest);
                println!(
                    "files={} redacted={} skipped_links={} missing={}",
                    report.files.len(),
                    report.redacted,
                    report.skipped_links.len(),
                    report.missing.len()
                );
                for file in &report.files {
                    println!(
                        "file name={} bytes={} sha256={} source={}",
                        file.name, file.bytes, file.sha256, file.source
                    );
                }
                for link in &report.skipped_links {
                    println!("skipped_link={link}");
                }
                for note in &report.not_applicable {
                    println!("not_collected={note}");
                }
                for warning in &report.warnings {
                    println!("warning={warning}");
                }
                println!("{}", report.summary());
            }
            0
        }
        Err(reason) => {
            if options.json {
                let document = json!({
                    "schema_version": BUNDLE_SCHEMA_VERSION,
                    "status": "failed",
                    "error": reason,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&document).unwrap_or_default()
                );
            } else {
                eprintln!("support_bundle status=failed error={reason}");
            }
            crate::recover_cli::EXIT_USAGE
        }
    }
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::time::{SystemTime, UNIX_EPOCH};

    const PLANTED_KEY: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";
    const OUTSIDE_SECRET: &str = "outside-the-bundle-secret-value";

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bw_support_{}_{}_{}",
            std::process::id(),
            name,
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    /// A data folder that looks like an installed machine, with one incident, one allowlist
    /// decision, one log, one rule rollback record and one planted AES key.
    fn fixture(name: &str) -> (SupportSources, PathBuf) {
        let root = temp_dir(name);
        let data = root.join("data");
        let intel = data.join("intel");
        let rules = intel.join(blackwall_intel::RULES_SUBDIR);
        let watch = data.join("Protected");
        let quarantine = data.join("Quarantine");
        let fonts = root.join("fonts");
        let driver = root.join("driver");
        for dir in [&intel, &rules, &watch, &quarantine, &fonts, &driver] {
            std::fs::create_dir_all(dir).expect("dir");
        }
        crate::canary_deploy::deploy_canaries(&watch);
        std::fs::write(fonts.join("malgun.ttf"), b"font-stub").expect("font");

        // One incident: incident.json with a score breakdown, plus the files a bundle must
        // never copy.
        let incident = quarantine.join("1765000000000_4242");
        std::fs::create_dir_all(&incident).expect("incident");
        std::fs::write(
            incident.join("incident.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "schema_version": 1,
                "event_id": "1765000000000-4242",
                "pid": 4242,
                "group_id": 4242,
                "image_path": "C:\\Users\\me\\Documents\\sim.exe",
                "score": 100,
                "severity": "critical",
                "signals": [{"code": "canary_modify", "weight": 100, "occurrences": 1, "first_seen_ms": 1}],
                "detected_at_ms": 1_765_000_000_000u64,
                "generated_at_ms": 1_765_000_000_100u64,
                "frozen": true,
                "suspended_pids": [4242],
                "terminated": false,
                "latency_ms": 12,
                "quarantine_dir": incident.display().to_string(),
                "key_scan": {"path": "key_candidates.json", "candidate_count": 2, "truncated": false},
                "score_breakdown": {
                    "total": 100,
                    "critical_threshold": 100,
                    "decisive": ["canary_modify"],
                    "lines": [{"code": "canary_modify", "label": "카나리(미끼 문서) 변조", "weight": 100, "occurrences": 1, "points": 100}],
                    "facts": {"canary_hit": true, "trigger": "canary_file", "rename_burst": 0, "mass_modify": false,
                              "entropy_spike": false, "intel_match": false, "watchdog_kill": false,
                              "recovery_disable": false, "c2_attempt": false, "authenticode": "unsigned",
                              "exclusion": "not_excluded", "allowlist": "not_listed"},
                    "note": "점수 100 (임계값 100) — 카나리(미끼 문서) 변조 +100",
                    "key_hex": "this must not survive"
                },
                "response_steps": ["suspend:4242:ok"],
                "errors": []
            }))
            .expect("incident json"),
        )
        .expect("incident");
        std::fs::write(
            incident.join("key_candidates.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "schema_version": 1,
                "pid": 4242,
                "dump_path": "fast_rw_dump.bin",
                "dump_bytes": 4096,
                "scanned_at_ms": 1,
                "candidate_count": 1,
                "truncated": false,
                "candidates": [{"offset": 1024, "variant": "AES-256", "key_len": 32, "schedule_len": 240, "key_hex": PLANTED_KEY}]
            }))
            .expect("keys json"),
        )
        .expect("keys");
        std::fs::write(incident.join("fast_rw_dump.bin"), b"RAW-PROCESS-MEMORY").expect("dump");

        // The rule rollback record, with a field a future release might call a secret.
        std::fs::write(
            intel.join("rollback.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "at_ms": 1,
                "from": "active",
                "to": "last_good",
                "reason": "bundle did not load",
                "key_hex": PLANTED_KEY
            }))
            .expect("rollback json"),
        )
        .expect("rollback");

        // One allowlist decision.
        std::fs::write(
            data.join("allowlist.json"),
            serde_json::to_vec_pretty(&serde_json::json!({
                "version": 1,
                "entries": [{
                    "image_path": "C:\\Program Files\\Backup\\agent.exe",
                    "sha256": "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899",
                    "note": "false positive",
                    "added_at_ms": 1765000000000u64
                }]
            }))
            .expect("allowlist json"),
        )
        .expect("allowlist");

        // A service log with more lines than the cap, and the wave-15/16 markers **before** the
        // tail: a real log is the same way — a start-up marker is written once and then buried
        // under a hundred lines a second, which is why the bundle carries an index (wave 16).
        let log = data.join("svc.log");
        let mut text = String::new();
        text.push_str("[svc] t=0.010s level=info msg=\"ipc_server_started\" lane=main pipe=main instances=8\n");
        text.push_str(
            "[svc] t=0.011s level=info msg=\"ipc_control_lane_started\" lane=control instances=4\n",
        );
        text.push_str("[svc] t=0.400s level=warn msg=\"ipc_silent_evicted\" budget_ms=300 pressure=true active=6 lane=main pid=88 offences=2\n");
        text.push_str("[svc] t=0.700s level=warn msg=\"ipc_silent_evicted\" budget_ms=75 pressure=true active=7 lane=main pid=88 offences=3\n");
        text.push_str("[svc] t=1.200s level=error msg=\"intel_degraded\" reason=corrupt detail=\"not a database\"\n");
        text.push_str("[svc] t=2.000s level=error msg=\"shutdown_join_timeout\" reason=stop flush=\"steps=3/7 complete=false\"\n");
        for index in 0..(MAX_LOG_LINES + 50) {
            text.push_str(&format!("[svc] t={index}ms level=info msg=\"ready\"\n"));
        }
        std::fs::write(&log, text).expect("log");

        // The state files wave 16 added to the bundle.
        std::fs::write(intel.join(blackwall_intel::DB_FILE_NAME), vec![0u8; 4096])
            .expect("intel db");
        std::fs::write(
            crate::intel::degraded_marker_path(&intel),
            serde_json::to_vec_pretty(&serde_json::json!({
                "schema_version": 1,
                "reason": "corrupt",
                "detail": "file is not a database",
                "since_ms": 1_765_000_000_000u64,
                "source": "open"
            }))
            .expect("degraded marker"),
        )
        .expect("degraded marker");
        std::fs::write(
            rules.join(blackwall_intel::updater::APPLIED_FILE),
            serde_json::to_vec_pretty(&serde_json::json!({
                "at_ms": 1,
                "bundle": "blackwall-rules-2026-12-14",
                "rules": 12,
                "sha256": "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899"
            }))
            .expect("applied"),
        )
        .expect("applied");
        std::fs::write(
            blackwall_core::crash::path_in(&data),
            serde_json::to_vec_pretty(&serde_json::json!({
                "schema_version": 1,
                "unclean_exits": 2,
                "last_start_ms": 1_765_000_000_000u64,
                "consecutive_without_clean_exit": 1
            }))
            .expect("crash ledger"),
        )
        .expect("crash ledger");
        let isolation_dir = crate::isolation::state_dir(&quarantine);
        std::fs::create_dir_all(&isolation_dir).expect("isolation dir");
        std::fs::write(
            isolation_dir.join(crate::isolation::STATE_FILE),
            serde_json::to_vec_pretty(&serde_json::json!({
                "schema_version": 1,
                "active": true,
                "engaged_at_ms": 1_765_000_000_000u64,
                "reason": "ransomware detected",
                "source": "tray",
                "filter_count": 9,
                "service_pid": 4242
            }))
            .expect("isolation marker"),
        )
        .expect("isolation marker");

        let mut doctor = DoctorEnv {
            platform: std::env::consts::OS.to_string(),
            elevated: false,
            service_state: crate::doctor::ServiceState::NotEvaluated,
            data_dir: data.clone(),
            intel_db: intel.join(blackwall_intel::DB_FILE_NAME),
            rules_root: rules.clone(),
            allowlist_file: data.join("allowlist.json"),
            decoy_registry: data.join("watchdogs").join("registry.json"),
            fonts_dir: fonts,
            driver_dir: driver,
            watch_dirs: vec![watch],
            quarantine_root: quarantine.clone(),
            crash_state: blackwall_core::crash::path_in(&data),
            log_file: Some(log.clone()),
            repair: false,
            test_exfil_loopback_port: None,
        };
        doctor.repair = false;

        let sources = SupportSources {
            output_dir: root.join("out"),
            platform: std::env::consts::OS.to_string(),
            elevated: false,
            data_dir: data.clone(),
            intel_dir: intel,
            quarantine_root: quarantine,
            allowlist_file: data.join("allowlist.json"),
            log_files: vec![log],
            doctor,
            service_name: "BlackWall".to_string(),
            crash_state: blackwall_core::crash::path_in(&data),
            isolation_state: crate::isolation::state_dir(&data.join("Quarantine"))
                .join(crate::isolation::STATE_FILE),
            rules_applied: rules.join(blackwall_intel::updater::APPLIED_FILE),
            recover_checkpoint: None,
        };
        (sources, root)
    }

    fn read_bundle_text(directory: &Path, name: &str) -> String {
        std::fs::read_to_string(directory.join(name)).expect(name)
    }

    fn walk_text(directory: &Path) -> String {
        let mut text = String::new();
        for entry in std::fs::read_dir(directory).expect("bundle").flatten() {
            let path = entry.path();
            if path.is_dir() {
                text.push_str(&walk_text(&path));
            } else if let Ok(content) = std::fs::read_to_string(&path) {
                text.push_str(&content);
            }
        }
        text
    }

    #[test]
    fn a_bundle_redacts_the_aes_key_and_never_copies_the_dump() {
        let (sources, root) = fixture("redaction");
        let report = collect(&sources, 1_765_000_000_000).expect("bundle");
        let directory = PathBuf::from(&report.directory);

        assert!(directory.join(MANIFEST_FILE).is_file());
        assert_eq!(report.schema_version, BUNDLE_SCHEMA_VERSION);
        assert!(report.redacted >= 1, "the planted key_hex was replaced");
        assert!(
            report.files.iter().any(|file| file.name == DOCTOR_FILE),
            "{:?}",
            report.files
        );

        // Nothing in the folder carries the key or the raw memory.
        let text = walk_text(&directory);
        assert!(!text.contains(PLANTED_KEY), "the AES key must not travel");
        assert!(
            !text.contains("RAW-PROCESS-MEMORY"),
            "the dump must not travel"
        );
        assert!(
            !directory.join("key_candidates.json").exists(),
            "key candidates are never copied"
        );
        assert!(
            !directory.join("fast_rw_dump.bin").exists(),
            "the memory dump is never copied"
        );

        // The rollback record is present but redacted.
        let rollback = read_bundle_text(&directory, ROLLBACK_FILE);
        assert!(rollback.contains(REDACTED), "{rollback}");
        assert!(rollback.contains("bundle did not load"));

        // The incident summary keeps the facts a support engineer needs and the key *count*.
        let incidents: serde_json::Value =
            serde_json::from_str(&read_bundle_text(&directory, INCIDENTS_FILE)).expect("json");
        assert_eq!(incidents[0]["pid"], 4242);
        assert_eq!(incidents[0]["key_candidates"], 2);
        assert_eq!(incidents[0]["signals"][0], "canary_modify");
        assert_eq!(incidents[0]["score_breakdown"]["facts"]["canary_hit"], true);
        assert_eq!(incidents[0]["score_breakdown"]["key_hex"], REDACTED);

        // The manifest lists every file with a digest and says the manifest itself is last.
        let manifest: serde_json::Value =
            serde_json::from_str(&read_bundle_text(&directory, MANIFEST_FILE)).expect("manifest");
        assert_eq!(manifest["kind"], "blackwall-support-bundle");
        assert!(manifest["files"].as_array().expect("files").len() >= 5);
        assert!(manifest["redaction"]
            .as_str()
            .unwrap_or_default()
            .contains("key_hex"));
        for file in manifest["files"].as_array().expect("files") {
            let name = file["name"].as_str().expect("name");
            assert!(
                directory.join(name).is_file(),
                "{name} is listed but missing"
            );
            assert_eq!(file["sha256"].as_str().expect("digest").len(), 64);
        }

        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn the_doctor_inside_the_bundle_repaired_nothing() {
        let (sources, root) = fixture("norepair");
        // A corrupt allowlist: `--doctor` would normally rename it aside.
        std::fs::write(
            sources.allowlist_file.clone(),
            b"{\"version\": 1, \"entries\": [",
        )
        .expect("corrupt");
        let report = collect(&sources, 1_765_000_000_000).expect("bundle");
        let directory = PathBuf::from(&report.directory);

        let doctor: serde_json::Value =
            serde_json::from_str(&read_bundle_text(&directory, DOCTOR_FILE)).expect("json");
        assert_eq!(doctor["checks"].as_array().expect("checks").len(), 17);
        assert_eq!(doctor["fixed"], 0, "a bundle repairs nothing");
        for check in doctor["checks"].as_array().expect("checks") {
            assert!(check.get("action").is_none(), "{check}");
            assert!(check.get("fixed").is_none(), "{check}");
        }
        // The corrupt file is still there, byte for byte, and no backup was made.
        assert_eq!(
            std::fs::read(&sources.allowlist_file).expect("unchanged"),
            b"{\"version\": 1, \"entries\": ["
        );
        let backups: Vec<PathBuf> = std::fs::read_dir(sources.data_dir.clone())
            .expect("data dir")
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| {
                path.file_name()
                    .map(|name| name.to_string_lossy().contains(".corrupt-"))
                    .unwrap_or(false)
            })
            .collect();
        assert!(backups.is_empty(), "{backups:?}");

        // The allowlist copy reports the damaged file instead of pretending it is empty.
        let allowlist: serde_json::Value =
            serde_json::from_str(&read_bundle_text(&directory, ALLOWLIST_FILE)).expect("json");
        assert_eq!(allowlist["entries_count"], 0);
        assert!(
            allowlist["parse_note"]
                .as_str()
                .unwrap_or_default()
                .contains("has content"),
            "{allowlist}"
        );

        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_log_is_tailed_and_a_missing_log_is_reported() {
        let (mut sources, root) = fixture("tail");
        let report = collect(&sources, 1_765_000_000_000).expect("bundle");
        let directory = PathBuf::from(&report.directory);

        let log_file = report
            .files
            .iter()
            .find(|file| file.name.starts_with(LOGS_SUBDIR))
            .expect("a log was collected");
        assert!(
            log_file.note.as_deref().unwrap_or("").contains("tailed"),
            "{log_file:?}"
        );
        let text = read_bundle_text(&directory, &log_file.name);
        assert!(
            text.lines().count() <= MAX_LOG_LINES + 1,
            "{}",
            text.lines().count()
        );
        assert!(text.ends_with("ready\"\n") || text.ends_with("ready\""));

        // A second export with no log candidates says so, and still produces a bundle.
        sources.log_files = vec![root.join("nothing-here.log")];
        let report = collect(&sources, 1_765_000_001_000).expect("bundle");
        assert!(report
            .warnings
            .iter()
            .any(|warning| warning.contains("no service log was found")));
        assert!(report
            .missing
            .iter()
            .any(|path| path.ends_with("nothing-here.log")));

        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn the_bundle_looks_where_the_service_writes_its_default_log() {
        // Wave 9: an installed service writes `<data>\logs\blackwall-svc.log` without any
        // flags. The bundle must look there *first*, so the export a user is asked for
        // contains the log that exists instead of a `missing` entry for a name nobody uses.
        let root = temp_dir("default_log_sources");
        let intel = root.join("data").join("intel");
        let protected = root.join("data").join("Protected");
        let quarantine = root.join("data").join("Quarantine");
        for dir in [&intel, &protected, &quarantine] {
            std::fs::create_dir_all(dir).expect("dir");
        }
        let options = CliOptions {
            intel_dir: Some(intel.clone()),
            quarantine_dir: Some(quarantine),
            watch_dirs: vec![protected],
            ..CliOptions::default()
        };
        let sources = SupportSources::from_cli(&options, root.join("out"));
        let expected = crate::config::default_service_log_path(&root.join("data"));
        assert_eq!(
            sources.log_files.first(),
            Some(&expected),
            "the default log is the first candidate: {:?}",
            sources.log_files
        );
        assert!(sources
            .log_files
            .iter()
            .any(|path| *path == blackwall_core::retention::slot_path(&expected, 1)));

        std::fs::create_dir_all(expected.parent().expect("logs dir")).expect("logs");
        std::fs::write(
            &expected,
            "[svc] t=0.120s level=info msg=\"ready\" watch_dirs=1\n",
        )
        .expect("log");

        let report = collect(&sources, 1_765_000_000_000).expect("bundle");
        let directory = PathBuf::from(&report.directory);
        let text = read_bundle_text(&directory, "logs/blackwall-svc.log");
        assert!(text.contains("msg=\"ready\""), "{text}");
        assert!(
            report
                .missing
                .iter()
                .all(|path| !path.ends_with("blackwall-svc.log")),
            "a log that exists is not reported missing: {:?}",
            report.missing
        );
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn an_explicit_log_file_is_still_the_first_candidate() {
        let root = temp_dir("explicit_log_sources");
        let intel = root.join("data").join("intel");
        std::fs::create_dir_all(&intel).expect("intel");
        let custom = root.join("elsewhere").join("custom.log");
        let options = CliOptions {
            intel_dir: Some(intel),
            log_file: Some(custom.clone()),
            watch_dirs: vec![root.join("Protected")],
            quarantine_dir: Some(root.join("Quarantine")),
            ..CliOptions::default()
        };
        let sources = SupportSources::from_cli(&options, root.join("out"));
        assert_eq!(sources.log_files.first(), Some(&custom));
        assert!(
            sources
                .log_files
                .iter()
                .any(|path| *path == crate::config::default_service_log_path(&root.join("data"))),
            "the default log is still tried after the explicit one: {:?}",
            sources.log_files
        );
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_link_where_a_file_belongs_is_refused_not_followed() {
        #[cfg(unix)]
        {
            let (sources, root) = fixture("links");
            let outside = root.join("outside-secret.txt");
            std::fs::write(&outside, OUTSIDE_SECRET).expect("outside");
            // A log and a rollback record that are links to a file outside the bundle.
            let log = sources.data_dir.join("svc.log");
            std::fs::remove_file(&log).expect("remove log");
            std::os::unix::fs::symlink(&outside, &log).expect("link log");
            let rollback = blackwall_intel::updater::rollback_file_for(
                &sources.intel_dir.join(blackwall_intel::RULES_SUBDIR),
            );
            std::fs::remove_file(&rollback).expect("remove rollback");
            std::os::unix::fs::symlink(&outside, &rollback).expect("link rollback");

            let report = collect(&sources, 1_765_000_000_000).expect("bundle");
            let directory = PathBuf::from(&report.directory);
            assert_eq!(
                report.skipped_links.len(),
                2,
                "both links are refused: {:?}",
                report.skipped_links
            );
            let text = walk_text(&directory);
            assert!(
                !text.contains(OUTSIDE_SECRET),
                "a link's target must never be read into a bundle"
            );
            assert!(!directory.join(ROLLBACK_FILE).exists());
            std::fs::remove_dir_all(&root).ok();
        }
    }

    #[test]
    fn an_incident_folder_that_is_a_link_is_not_walked_into() {
        #[cfg(unix)]
        {
            let (sources, root) = fixture("incident_link");
            let outside_dir = root.join("outside-incident");
            std::fs::create_dir_all(&outside_dir).expect("outside");
            std::fs::write(
                outside_dir.join("incident.json"),
                format!("{{\"pid\": 1, \"image_path\": \"{OUTSIDE_SECRET}\"}}"),
            )
            .expect("outside incident");
            let link = sources.quarantine_root.join("9999999999999_1");
            std::os::unix::fs::symlink(&outside_dir, &link).expect("link");

            let report = collect(&sources, 1_765_000_000_000).expect("bundle");
            let directory = PathBuf::from(&report.directory);
            let text = walk_text(&directory);
            assert!(!text.contains(OUTSIDE_SECRET));
            assert!(report
                .skipped_links
                .iter()
                .any(|path| path.contains("9999999999999_1")));
            std::fs::remove_dir_all(&root).ok();
        }
    }

    #[test]
    fn only_the_newest_incidents_are_summarised() {
        let (sources, root) = fixture("newest");
        for index in 0..(MAX_INCIDENTS + 3) {
            let dir = sources
                .quarantine_root
                .join(format!("17650000000{index:02}_7{index}"));
            std::fs::create_dir_all(&dir).expect("dir");
            std::fs::write(
                dir.join("incident.json"),
                format!(
                    "{{\"pid\": {}, \"image_path\": \"x.exe\", \"score\": 100, \"severity\": \"critical\", \"detected_at_ms\": {}}}",
                    70 + index,
                    1_765_000_000_000u64 + index as u64
                ),
            )
            .expect("incident");
        }
        let report = collect(&sources, 1_765_000_000_500).expect("bundle");
        let directory = PathBuf::from(&report.directory);
        let incidents: serde_json::Value =
            serde_json::from_str(&read_bundle_text(&directory, INCIDENTS_FILE)).expect("json");
        let entries = incidents.as_array().expect("array");
        assert_eq!(entries.len(), MAX_INCIDENTS);
        assert_eq!(entries[0]["pid"], 70 + MAX_INCIDENTS as u64 + 2);
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn the_stamp_is_utc_so_two_machines_sort_together() {
        assert_eq!(stamp_utc(0), "19700101-000000");
        assert_eq!(stamp_utc(1_765_000_000_000), "20251206-054640");
        assert!(stamp_utc(1_765_000_000_000) < stamp_utc(1_765_000_001_000));
    }

    #[test]
    fn a_hangul_folder_with_a_space_is_just_a_path() {
        // `C:\\Users\\이재헌\\AppData\\Local\\Temp\\한글 경로 테스트`: the worst case for
        // anything that quotes a path, and the normal case for this user (hardening wave 8).
        let (sources, root) = fixture("한글 경로 테스트");
        assert!(
            root.to_string_lossy().contains("한글 경로 테스트"),
            "{}",
            root.display()
        );
        let report = collect(&sources, 1_765_000_000_000).expect("bundle");
        let directory = PathBuf::from(&report.directory);
        assert!(directory.is_dir(), "{}", directory.display());
        assert!(directory.join(MANIFEST_FILE).is_file());
        let text = read_bundle_text(&directory, INCIDENTS_FILE);
        assert!(text.contains("canary_modify"), "{text}");
        assert!(
            !report
                .warnings
                .iter()
                .any(|warning| warning.contains("cannot be written")),
            "{:?}",
            report.warnings
        );
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn from_cli_never_arms_the_doctor_repair() {
        let options = CliOptions::default();
        let sources =
            SupportSources::from_cli(&options, std::env::temp_dir().join("bw_support_out"));
        assert!(!sources.doctor.repair, "exporting must not repair anything");
        assert!(!sources.log_files.is_empty());
    }

    #[test]
    fn redaction_is_recursive_and_only_touches_secret_fields() {
        let mut value = serde_json::json!({
            "key_hex": "aa",
            "key_scan": {"candidate_count": 2, "key_hex": "bb"},
            "candidates": [{"Key_Hex": "cc"}, {"note": "keys are not copied"}, {"auth_key": "dd"}],
            "token": null
        });
        assert_eq!(redact_secrets(&mut value), 4);
        assert_eq!(value["key_hex"], REDACTED);
        assert_eq!(value["key_scan"]["key_hex"], REDACTED);
        assert_eq!(value["candidates"][0]["Key_Hex"], REDACTED);
        assert_eq!(value["key_scan"]["candidate_count"], 2);
        assert_eq!(value["candidates"][2]["auth_key"], REDACTED);
        assert!(value["token"].is_null(), "a null secret stays null");
        assert_eq!(value["candidates"][1]["note"], "keys are not copied");
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 16: the states that only exist in a marker file or a log line
    // -----------------------------------------------------------------------------------

    fn bundle_names(report: &BundleReport) -> Vec<String> {
        report.files.iter().map(|file| file.name.clone()).collect()
    }

    #[test]
    fn a_bundle_carries_the_state_files_wave_15_and_16_added() {
        let (sources, root) = fixture("wave16_state");
        let report = collect(&sources, 1_765_000_000_000).expect("bundle");
        let directory = PathBuf::from(&report.directory);
        let names = bundle_names(&report);

        for expected in [
            INTEL_STATE_FILE,
            CRASH_STATE_FILE,
            ISOLATION_FILE,
            RULES_APPLIED_FILE,
            LOG_HIGHLIGHTS_FILE,
        ] {
            assert!(
                names.iter().any(|name| name == expected),
                "{expected} is missing from {names:?}"
            );
            assert!(directory.join(expected).is_file(), "{expected}");
        }

        // The intel answer is in both directions: degraded, and the marker that says why.
        let intel: serde_json::Value =
            serde_json::from_str(&read_bundle_text(&directory, INTEL_STATE_FILE)).expect("json");
        assert_eq!(intel["degraded"], true);
        assert_eq!(intel["degraded_marker"]["document"]["reason"], "corrupt");
        assert_eq!(intel["database"]["present"], true);
        assert_eq!(intel["database"]["bytes"], 4096);

        // A host left isolated is the file that explains "the internet is gone".
        let isolation: serde_json::Value =
            serde_json::from_str(&read_bundle_text(&directory, ISOLATION_FILE)).expect("json");
        assert_eq!(isolation["active"], true);
        assert_eq!(isolation["reason"], "ransomware detected");

        // The crash ledger and the applied rule bundle travel as documents.
        let crash: serde_json::Value =
            serde_json::from_str(&read_bundle_text(&directory, CRASH_STATE_FILE)).expect("json");
        assert_eq!(crash["unclean_exits"], 2);
        let applied: serde_json::Value =
            serde_json::from_str(&read_bundle_text(&directory, RULES_APPLIED_FILE)).expect("json");
        assert_eq!(applied["rules"], 12);

        // The manifest describes all five, with digests that match the files on disk.
        let manifest: serde_json::Value =
            serde_json::from_str(&read_bundle_text(&directory, MANIFEST_FILE)).expect("manifest");
        assert_eq!(manifest["schema_version"], BUNDLE_SCHEMA_VERSION);
        for file in manifest["files"].as_array().expect("files") {
            let name = file["name"].as_str().expect("name");
            assert!(
                directory.join(name).is_file(),
                "{name} is listed but missing"
            );
        }

        // A checkpoint nobody named a folder for is *said*, not silently omitted.
        assert_eq!(
            report.not_applicable.len(),
            1,
            "{:?}",
            report.not_applicable
        );
        assert!(report.not_applicable[0].contains(RECOVER_CHECKPOINT_FILE));
        assert!(report.not_applicable[0].contains("--recover-checkpoint"));
        assert_eq!(manifest["not_applicable"][0], report.not_applicable[0]);

        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn the_log_index_finds_a_marker_that_the_tailed_log_has_scrolled_past() {
        let (sources, root) = fixture("wave16_highlights");
        let report = collect(&sources, 1_765_000_000_000).expect("bundle");
        let directory = PathBuf::from(&report.directory);

        // The tail is the last 400 lines of a 450-line log: the markers at the top are gone.
        let tail_name = report
            .files
            .iter()
            .find(|file| file.name.starts_with("logs/") && file.name != LOG_HIGHLIGHTS_FILE)
            .expect("a log was tailed")
            .name
            .clone();
        let tail = read_bundle_text(&directory, &tail_name);
        assert!(!tail.contains("shutdown_join_timeout"), "{tail}");
        assert!(!tail.contains("intel_degraded"), "{tail}");

        let highlights: serde_json::Value =
            serde_json::from_str(&read_bundle_text(&directory, LOG_HIGHLIGHTS_FILE)).expect("json");
        let marker = |name: &str| -> serde_json::Value {
            highlights["markers"]
                .as_array()
                .expect("markers")
                .iter()
                .find(|entry| entry["marker"] == name)
                .unwrap_or_else(|| panic!("{name} is not in the index"))
                .clone()
        };

        assert_eq!(marker("ipc_silent_evicted")["count"], 2);
        assert_eq!(marker("pressure=true")["count"], 2);
        assert_eq!(marker("intel_degraded")["count"], 1);
        assert_eq!(marker("shutdown_join_timeout")["count"], 1);
        assert_eq!(marker("ipc_control_lane_started")["count"], 1);
        // A marker that never appeared is reported with count=0, not left out: "this log has
        // no reconnect penalty" is an answer, and a missing row is not.
        assert_eq!(marker("ipc_reconnect_penalty")["count"], 0);
        assert!(marker("ipc_reconnect_penalty")["last_line"].is_null());
        assert_eq!(
            highlights["markers"].as_array().expect("markers").len(),
            DIAGNOSTIC_MARKERS.len()
        );
        assert!(highlights["markers_present"].as_u64().unwrap_or(0) >= 5);
        assert_eq!(highlights["logs_scanned"][0]["truncated"], false);

        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_checkpoint_is_collected_when_its_folder_is_named() {
        let (mut sources, root) = fixture("wave16_checkpoint");
        let folder = root.join("restore");
        std::fs::create_dir_all(&folder).expect("folder");
        let checkpoint = folder.join(blackwall_core::recover::CHECKPOINT_FILE);
        std::fs::write(
            &checkpoint,
            serde_json::to_vec_pretty(&serde_json::json!({
                "schema_version": 1,
                "scanned": 120,
                "applied": 40,
                "skipped": 0
            }))
            .expect("checkpoint"),
        )
        .expect("checkpoint");

        sources.recover_checkpoint = Some(checkpoint.clone());
        let report = collect(&sources, 1_765_000_000_000).expect("bundle");
        let directory = PathBuf::from(&report.directory);
        assert!(
            report.not_applicable.is_empty(),
            "{:?}",
            report.not_applicable
        );
        let checkpoint_doc: serde_json::Value =
            serde_json::from_str(&read_bundle_text(&directory, RECOVER_CHECKPOINT_FILE))
                .expect("json");
        assert_eq!(checkpoint_doc["applied"], 40);

        // A folder was named but the checkpoint is not there: that is `missing`, not a silent
        // omission and not a failure of the export.
        sources.recover_checkpoint = Some(folder.join("never-written.json"));
        let report = collect(&sources, 1_765_000_001_000).expect("bundle");
        assert!(report
            .missing
            .iter()
            .any(|path| path.ends_with("never-written.json")));

        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn an_oversized_state_file_is_named_and_not_loaded() {
        // A 2 GiB `crash_state.json` is not a crash ledger, and loading it to find that out is
        // the outage the bundle exists to diagnose (wave 16).
        let (sources, root) = fixture("wave16_oversize");
        let path = sources.crash_state.clone();
        let oversized = vec![b'x'; (MAX_DOCUMENT_BYTES + 16) as usize];
        std::fs::write(&path, &oversized).expect("oversized ledger");

        let report = collect(&sources, 1_765_000_000_000).expect("bundle");
        let directory = PathBuf::from(&report.directory);
        assert!(!directory.join(CRASH_STATE_FILE).exists());
        assert!(
            report
                .warnings
                .iter()
                .any(|warning| warning.contains("larger than") && warning.contains("crash_state")),
            "{:?}",
            report.warnings
        );
        // The rest of the bundle is still built: one oversized file is not a failed export.
        assert!(directory.join(MANIFEST_FILE).is_file());
        assert!(directory.join(DOCTOR_FILE).is_file());

        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn two_bundles_in_the_same_second_do_not_share_a_folder() {
        // The folder name is a UTC second. A user double-clicking `--support-bundle` (or a
        // script exporting while the tray does) must get two folders, never one folder with
        // two runs' files under one manifest.
        let (sources, root) = fixture("wave16_collision");
        let first = collect(&sources, 1_765_000_000_000).expect("first");
        let second = collect(&sources, 1_765_000_000_000).expect("second");
        assert_ne!(first.directory, second.directory);
        assert!(second.directory.ends_with("-2"), "{}", second.directory);

        let first_dir = PathBuf::from(&first.directory);
        let second_dir = PathBuf::from(&second.directory);
        for (report, directory) in [(&first, &first_dir), (&second, &second_dir)] {
            let manifest: serde_json::Value = serde_json::from_str(
                &std::fs::read_to_string(directory.join(MANIFEST_FILE)).expect("manifest"),
            )
            .expect("manifest json");
            let listed = manifest["files"].as_array().expect("files").len();
            assert_eq!(listed, report.files.len());
            assert_eq!(
                manifest["files"].as_array().expect("files")[0]["name"],
                DOCTOR_FILE
            );
        }
        // Both bundles describe the same machine, and neither run's manifest lists the other's
        // files: a shared folder would show up as a doubled file list.
        assert_eq!(first.files.len(), second.files.len());
        let mut first_names = bundle_names(&first);
        let mut second_names = bundle_names(&second);
        first_names.sort();
        second_names.sort();
        assert_eq!(first_names, second_names);
        assert_eq!(first.generated_at_ms, second.generated_at_ms);

        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_tail_that_starts_in_the_middle_of_a_line_drops_the_fragment() {
        let bytes = b"first-line\nsecond-line\nthird-line\n";
        // Everything: unchanged, no fragment to drop.
        assert_eq!(tail_lines(bytes, 1_024, 100), bytes.to_vec());
        // A budget that cuts inside `first-line`: the fragment goes, both whole lines stay.
        assert_eq!(
            tail_lines(bytes, 25, 100),
            b"second-line\nthird-line\n".to_vec()
        );
        // One line longer than the whole budget: half a line is not a log line.
        let one_long = b"x".repeat(200);
        assert!(tail_lines(&one_long, 50, 100).is_empty());
        // A line budget still applies to a tail that starts on a line boundary.
        assert_eq!(
            tail_lines(bytes, 1_024, 2),
            b"second-line\nthird-line\n".to_vec()
        );
    }

    #[test]
    fn the_marker_index_is_a_pure_function_of_the_log_bytes() {
        let log = b"a msg=\"ipc_idle_budget\" budget_ms=300\nb\nc msg=\"ipc_idle_budget\" budget_ms=75 pressure=true\n";
        let highlights = scan_highlights(log);
        let find = |name: &str| highlights.iter().find(|entry| entry.marker == name);
        let budget = find("ipc_idle_budget").expect("ipc_idle_budget");
        assert_eq!(budget.count, 2);
        assert_eq!(budget.last_line_number, 3);
        assert!(budget
            .last_line
            .as_deref()
            .unwrap_or("")
            .contains("budget_ms=75"));
        let pressure = find("pressure=true").expect("pressure=true");
        assert_eq!(pressure.count, 1, "the flag is counted where it appears");
        assert_eq!(
            scan_highlights(b"")
                .iter()
                .map(|entry| entry.count)
                .sum::<u64>(),
            0
        );
        // Nothing is cut to make a count: a whole line is kept, up to the documented cap.
        let long_log = format!(
            "msg=\"intel_degraded\" {}\n",
            "y".repeat(MAX_HIGHLIGHT_LINE_CHARS * 2)
        );
        let found = scan_highlights(long_log.as_bytes());
        let entry = found
            .iter()
            .find(|entry| entry.marker == "intel_degraded")
            .expect("intel_degraded");
        let kept = entry.last_line.clone().expect("a line was kept");
        assert_eq!(kept.chars().count(), MAX_HIGHLIGHT_LINE_CHARS + 1, "{kept}");
        assert!(kept.ends_with('\u{2026}'));
    }
}
