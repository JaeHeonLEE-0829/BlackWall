//! `blackwall-svc --support-bundle <DIR>` — one folder that says what this machine thinks.
//!
//! A user who reports a problem cannot send a support engineer a running service, a
//! `%ProgramData%` tree or a series of screenshots. They can send a folder. This module
//! builds that folder from the same answers the tray and the doctor already use:
//!
//! | file | what it holds | where it comes from |
//! | :--- | :--- | :--- |
//! | `manifest.json` | schema, when, host, every file with its SHA-256, what was refused and why | this run |
//! | `doctor.json` | the twelve checks, **with repair switched off** | [`crate::doctor::check_all`] |
//! | `service-recovery.json` | the SCM ladder BlackWall asks for, and what the SCM holds now | [`crate::scm_hardening`] |
//! | `logs/<name>` | the last [`MAX_LOG_LINES`] lines of the service log(s) | the log file, tailed |
//! | `rules-rollback.json` | the last rule-bundle rollback record | `<intel>\rules\rollback.json` |
//! | `incidents.json` | the newest incidents: who was frozen, the score breakdown, the key **count** | `<quarantine>\<epoch>_<pid>\incident.json` |
//! | `allowlist.json` | the user's allowlist as metadata (path, digest, date) | `allowlist.json` |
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
//! 4. **Bounded.** Logs are tailed to a byte cap and a line cap, at most
//!    [`MAX_INCIDENTS`] incidents are summarised, and no directory is walked recursively.

use std::path::{Path, PathBuf};

use serde::Serialize;
use serde_json::{json, Value};

use blackwall_core::links;

use crate::cli::CliOptions;
use crate::config;
use crate::doctor::{self, DoctorEnv};
use crate::scm_hardening;

/// Version of `manifest.json` and of the bundle layout.
pub const BUNDLE_SCHEMA_VERSION: u32 = 1;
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
/// Copy of the rule-bundle rollback record.
pub const ROLLBACK_FILE: &str = "rules-rollback.json";
/// Placeholder written over any secret-looking field.
pub const REDACTED: &str = "**redacted**";
/// Upper bound on the bytes read from one log file.
pub const MAX_LOG_BYTES: u64 = 512 * 1024;
/// Upper bound on the lines kept from one log file.
pub const MAX_LOG_LINES: usize = 400;
/// How many incidents are summarised (newest first).
pub const MAX_INCIDENTS: usize = 5;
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

        Self {
            output_dir,
            platform: std::env::consts::OS.to_string(),
            elevated: crate::authz::process_is_elevated(),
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
    let stamp = stamp_utc(now_ms);
    let directory = sources.output_dir.join(format!("{BUNDLE_PREFIX}{stamp}"));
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

    // 3. Logs, tailed.
    for log in &sources.log_files {
        collect_log(log, &directory, &mut report);
    }
    if report
        .files
        .iter()
        .all(|file| !file.name.starts_with(LOGS_SUBDIR))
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

    // 7. The manifest, last, describing everything above.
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
        "warnings": report.warnings,
        "collected_with": "blackwall-svc --support-bundle",
    })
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
///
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
fn tail_lines(bytes: &[u8], max_bytes: u64, max_lines: usize) -> Vec<u8> {
    let mut start = bytes.len().saturating_sub(max_bytes as usize);
    // Never start in the middle of a UTF-8 sequence: the tail is text, not a byte stream.
    while start < bytes.len() && start > 0 && (bytes[start] & 0xC0) == 0x80 {
        start += 1;
    }
    let slice = &bytes[start..];
    let mut lines: Vec<&[u8]> = slice.split(|byte| *byte == b'\n').collect();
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
    out
}

fn collect_json_copy(
    source: &Path,
    directory: &Path,
    name: &str,
    label: &str,
    report: &mut BundleReport,
) {
    let bytes = match read_regular(source) {
        Ok(Some(bytes)) => bytes,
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
    /// Response latency in milliseconds.
    pub latency_ms: u64,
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

        // A service log with more lines than the cap.
        let log = data.join("svc.log");
        let mut text = String::new();
        for index in 0..(MAX_LOG_LINES + 50) {
            text.push_str(&format!("[svc] t={index}ms level=info msg=\"ready\"\n"));
        }
        std::fs::write(&log, text).expect("log");

        let mut doctor = DoctorEnv {
            platform: std::env::consts::OS.to_string(),
            elevated: false,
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
        assert_eq!(doctor["checks"].as_array().expect("checks").len(), 14);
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
}
