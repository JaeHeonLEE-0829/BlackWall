//! `blackwall-svc --recover` — the extracted-key file recovery assistant (CLI side).
//!
//! The platform-independent work lives in [`blackwall_core::recover`]; this module is the
//! glue the user (and the Windows smoke test) actually drives:
//!
//! ```text
//! blackwall-svc --recover "C:\ProgramData\BlackWall\Quarantine\<incident>" --dry-run
//! blackwall-svc --recover "…\<incident>" --recover-output C:\Recovered --json
//! ```
//!
//! * `--dry-run` answers "which file can be recovered with which candidate key" and writes
//!   nothing at all,
//! * the default is to write every *verified* file (a `BWLK` container whose digest
//!   matched) and to refuse `probable` matches unless `--accept-probable` is given,
//! * `--json` prints one machine-readable document. Its schema is versioned
//!   ([`RECOVER_SCHEMA_VERSION`]) because the dashboard reads it.
//!
//! Exit codes: `0` a file was (or, in a dry run, could be) recovered, `3` no candidate keys
//! were found, `4` nothing was recoverable, `5` the volume is too full to write safely
//! (nothing was written, or the batch stopped between files), `2` usage error.

use std::path::{Path, PathBuf};

use blackwall_core::recover::{
    apply_scan_guarded, load_candidates, now_ms, plan_space, scan_directory_resumable, AesMode,
    ApplyOptions, ApplyReport, ConflictOutcome, ConflictPolicy, KeyCandidate, KeySource,
    ProgressControl, ProgressEvent, ProgressPhase, RecoveryCheckpoint, RecoveryMethod,
    RecoveryScan, RecoveryStatus, ScanOptions,
};
use blackwall_core::robust;
use blackwall_core::space::{self, SpaceProbe};
use serde::Serialize;

use crate::space_probe::PlatformSpaceProbe;

#[cfg(test)]
use blackwall_core::recover::apply_scan_with_progress;

/// Version of the `--json` document below.
pub const RECOVER_SCHEMA_VERSION: u32 = 1;

/// Everything `--recover` needs from the command line.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RecoverRequest {
    /// Incident/quarantine directory holding `key_candidates.json`.
    pub incident_dir: PathBuf,
    /// Directory to scan for encrypted files (defaults to `incident_dir`).
    ///
    /// The two are separate on purpose: the key candidates live in the quarantine folder
    /// while the encrypted files are wherever the user's documents are.
    pub scan_dir: Option<PathBuf>,
    /// Report only; never write.
    pub dry_run: bool,
    /// Print the machine-readable document instead of the human report.
    pub json: bool,
    /// Write recovered files here (mirroring the incident directory).
    pub output_dir: Option<PathBuf>,
    /// Move the encrypted original here after a successful recovery.
    pub backup_dir: Option<PathBuf>,
    /// Also write `probable` matches (guessed layout, no digest to prove it).
    pub accept_probable: bool,
    /// Extra keys from `--recover-key <HEX>`, tried before the file's candidates.
    pub extra_keys: Vec<String>,
    /// Replace an existing target file instead of choosing a `.recovered` name.
    pub overwrite: bool,
    /// What to do when the plaintext's own name is already taken (`--on-conflict`).
    ///
    /// `None` keeps the historical answer: `--overwrite` replaces, everything else renames.
    pub on_conflict: Option<ConflictPolicy>,
    /// Act only on these encrypted files (`--recover-only`, repeatable).
    ///
    /// Empty means "every file the scan finds". The dashboard's wizard sends the files the
    /// user left ticked, so an unticked file is neither written nor listed.
    pub only: Vec<PathBuf>,
    /// Folder that holds the resume checkpoint (`--recover-checkpoint`).
    ///
    /// Defaults to the output folder for an apply pass (and to the scanned folder when the
    /// plaintext is written in place). A dry run never writes one.
    pub checkpoint: Option<PathBuf>,
    /// Trust a previous checkpoint so finished files are skipped (`--resume`).
    pub resume: bool,
    /// Print one JSON progress object per line on stderr (`--progress-jsonl`).
    pub progress_jsonl: bool,
    /// Stop the batch between files when this file exists (`--stop-file`).
    ///
    /// A file, not a signal, on purpose: the tray that pressed `[복구 중단]` is a different
    /// process from the one doing the work, and `TerminateProcess` would cut a file in
    /// half. The batch checks the path at every file boundary, so the stop lands in the gap
    /// where the checkpoint is consistent (KH-075).
    pub stop_file: Option<PathBuf>,
    /// Pretend the target volume has this many bytes free (`--space-available`).
    ///
    /// Diagnostics: a nearly-full disk cannot be produced in CI, and the refusal it earns is
    /// the code path that must not be wrong. `None` asks the OS.
    pub space_available: Option<u64>,
}

impl RecoverRequest {
    /// The conflict answer this request asks for (`--on-conflict`, else `--overwrite`, else
    /// rename).
    pub fn conflict_policy(&self) -> ConflictPolicy {
        self.on_conflict.unwrap_or(if self.overwrite {
            ConflictPolicy::Overwrite
        } else {
            ConflictPolicy::Rename
        })
    }
}

/// Exit codes, mirrored in `USAGE`.
pub const EXIT_OK: u8 = 0;
/// Usage error (the caller already validated the flags; kept for completeness).
pub const EXIT_USAGE: u8 = 2;
/// `key_candidates.json` was missing or empty.
pub const EXIT_NO_KEYS: u8 = 3;
/// Keys were available but no file could be recovered.
pub const EXIT_NOTHING: u8 = 4;
/// The volume does not have room for the batch; nothing was written (or the batch stopped
/// between files). Distinct from [`EXIT_NOTHING`] because the fix is "free space", not
/// "find a key".
pub const EXIT_NO_SPACE: u8 = 5;

/// Machine-readable output of one `--recover` run.
#[derive(Debug, Clone, Serialize)]
pub struct RecoverDocument {
    /// Schema version of this document.
    pub schema_version: u32,
    /// Incident directory the key candidates came from.
    pub incident_dir: String,
    /// Directory that was scanned for encrypted files.
    pub scan_dir: String,
    /// `true` when nothing was written.
    pub dry_run: bool,
    /// `key_candidates.json` that was read, when it existed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_candidates_path: Option<String>,
    /// Number of candidate keys tried.
    pub key_candidates: usize,
    /// Encrypted files examined.
    pub files_scanned: usize,
    /// Links (symbolic links, junctions, mount points) that were skipped instead of followed.
    ///
    /// A folder is not a closed world: one `mklink /J` inside it points at another disk or
    /// back at the folder itself. Zero here means every walked directory was really inside the
    /// scan root (hardening wave 7).
    pub skipped_links: usize,
    /// Files verified by digest.
    pub verified: usize,
    /// Files matched by a guessed layout only.
    pub probable: usize,
    /// Files no key could open.
    pub unmatched: usize,
    /// Files written by this run (empty in a dry run).
    pub written: usize,
    /// The conflict policy this run applied (`skip`, `rename`, `overwrite`).
    ///
    /// Echoed in the document so a machine reading the result can tell "12 files recovered"
    /// from "12 files recovered, 2 of them replacing the user's own copies" without
    /// re-deriving it from paths.
    pub on_conflict: &'static str,
    /// Files written under `name (recovered N).ext` because the own name was taken.
    pub renamed: usize,
    /// Files that replaced an existing file at the same name (`overwrite` only).
    pub overwritten: usize,
    /// Files left alone because the own name was taken and the policy says not to touch it.
    pub conflict_skipped: usize,
    /// Files a previous run had already recovered (proved by digest, not re-decrypted).
    pub already_done: usize,
    /// Files that needed no work at all: the count above plus the plaintexts found already
    /// on disk with the right digest.
    pub already_present: usize,
    /// Files that could not be read or written, with the reason in `warnings` and on the
    /// file entry itself. A non-zero value here does **not** mean the run failed: the other
    /// files were still recovered.
    pub failed: usize,
    /// Where the plaintext went, when it went somewhere.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_dir: Option<String>,
    /// Where encrypted originals were moved, when they were.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup_dir: Option<String>,
    /// `true` when a resume checkpoint was read and its entries were trusted.
    pub resumed: bool,
    /// The checkpoint file this run used, when it used one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub checkpoint_path: Option<String>,
    /// `true` when the batch stopped early (a checkpoint is still valid).
    pub stopped: bool,
    /// `true` when the batch never started (or stopped) because the volume is too full.
    ///
    /// Its own field, with its own exit code (5): the user has not lost anything, they have
    /// to free space — a different sentence from "nothing was recoverable".
    pub space_blocked: bool,
    /// The free-space plan: plaintext bytes, margin, what the volume has, and the verdict.
    ///
    /// Also present in a dry run, so the wizard can warn before `[복구]` is pressed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub space: Option<serde_json::Value>,
    /// Per-file scan results.
    pub files: Vec<FileEntry>,
    /// Problems met while walking or writing.
    pub warnings: Vec<String>,
}

/// One file, flattened for the UI.
#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct FileEntry {
    /// Encrypted file.
    pub path: String,
    /// Result of the match.
    pub status: &'static str,
    /// How the plaintext was produced.
    pub method: &'static str,
    /// Candidate key that worked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_index: Option<usize>,
    /// AES variant of that key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub key_variant: Option<String>,
    /// Block mode.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// Encrypted size.
    pub encrypted_bytes: u64,
    /// Plaintext size.
    pub plaintext_bytes: u64,
    /// SHA-256 of the plaintext (= of the written file after a successful apply).
    pub plaintext_sha256: String,
    /// Recognised plaintext signature.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plaintext_magic: Option<String>,
    /// Entropy before recovery.
    pub entropy_before: f64,
    /// Entropy after recovery.
    pub entropy_after: f64,
    /// Name the plaintext should have.
    pub suggested_name: String,
    /// Where the plaintext was written (empty in a dry run or when it was not written).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub output_path: Option<String>,
    /// Where the encrypted original was moved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup_path: Option<String>,
    /// Caveat about this file.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Why this file could not be read or written; `status` is `ERROR` when it is set.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Why this file was deliberately left alone, when it was left alone for a reason other
    /// than its match status (a taken name under `--on-conflict skip`, a link in the way).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub skip_reason: Option<String>,
    /// `true` when a previous run already wrote this plaintext and the checkpoint proved it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub already_recovered: bool,
    /// What happened to the target name: omitted when the plaintext landed under its own
    /// name, `renamed` / `overwritten` otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conflict: Option<&'static str>,
}

/// `true` when the user asked this batch to stop (`--stop-file`).
///
/// `Path::exists` is deliberately the whole test: the file may be created by another
/// process at any moment, and "the file is there" is the entire protocol. A path that
/// cannot be probed (a deleted folder) answers `false`, so a broken stop file never turns
/// into a failed batch.
fn stop_requested(stop_file: Option<&Path>) -> bool {
    stop_file.is_some_and(Path::exists)
}

/// Collects the candidate keys: `key_candidates.json` first, then `--recover-key` extras.
fn gather_keys(request: &RecoverRequest) -> (Vec<KeyCandidate>, Option<PathBuf>, Vec<String>) {
    let mut warnings = Vec::new();
    let loaded = match load_candidates(&request.incident_dir) {
        Ok(loaded) => loaded,
        Err(err) => {
            warnings.push(format!("key_candidates.json: {err}"));
            Default::default()
        }
    };
    let mut candidates = loaded.candidates;
    warnings.extend(loaded.warnings);

    for (position, hex) in request.extra_keys.iter().enumerate() {
        match KeyCandidate::from_hex(candidates.len(), hex, KeySource::CommandLine, None) {
            Some(candidate) => {
                if candidates
                    .iter()
                    .any(|existing| existing.hex == candidate.hex)
                {
                    warnings.push(format!("--recover-key #{position} is a duplicate, skipped"));
                    continue;
                }
                candidates.push(candidate);
            }
            None => warnings.push(format!(
                "--recover-key #{position} is not 16/24/32 bytes of hex, skipped"
            )),
        }
    }

    (candidates, loaded.path, warnings)
}

/// Runs one recovery request. Prints the human report or the JSON document.
pub fn run(request: &RecoverRequest) -> u8 {
    let (keys, key_path, mut warnings) = gather_keys(request);

    let scan_root = request
        .scan_dir
        .clone()
        .unwrap_or_else(|| request.incident_dir.clone());
    let scan_root_display = scan_root.display().to_string();

    // Where the resume checkpoint lives: an explicit folder, else the output folder, else
    // (with `--resume`) the scanned folder. An apply pass always keeps one, because the
    // batch that must be resumable is exactly the one that was interrupted. A dry run never
    // *writes* one — but it does read it, so `--resume --dry-run` previews what is left
    // instead of listing work that is already done.
    let checkpoint_dir = request
        .checkpoint
        .clone()
        .or_else(|| request.output_dir.clone())
        .or_else(|| request.resume.then(|| scan_root.clone()));

    // The `--json` document is the whole output: a machine parsing stdout must not have to
    // strip a banner first.
    if !request.json {
        println!("[recover] incident_dir={}", request.incident_dir.display());
        println!("[recover] scan_dir={scan_root_display}");
        match &key_path {
            Some(path) => println!("[recover] key_candidates={}", path.display()),
            None => println!("[recover] key_candidates=missing"),
        }
        println!(
            "[recover] mode={} keys={} output={} backup={} conflict={}",
            if request.dry_run {
                "dry-run"
            } else {
                "recover"
            },
            keys.len(),
            request
                .output_dir
                .as_ref()
                .map(|path| path.display().to_string())
                .unwrap_or_else(|| "in-place".to_string()),
            request
                .backup_dir
                .as_ref()
                .map(|path| path.display().to_string())
                .unwrap_or_else(|| "keep".to_string()),
            request.conflict_policy().name(),
        );
        if !request.dry_run {
            if let Some(dir) = &checkpoint_dir {
                println!(
                    "[recover] checkpoint={} resume={}",
                    RecoveryCheckpoint::path_in(dir).display(),
                    request.resume
                );
            }
        }
    }

    let previous = match (&checkpoint_dir, request.resume) {
        (Some(dir), true) => {
            let (loaded, notes) = RecoveryCheckpoint::load(&RecoveryCheckpoint::path_in(dir));
            for note in notes {
                push_unique(&mut warnings, note);
            }
            loaded
        }
        _ => None,
    };

    let scan = match scan_directory_resumable(
        &scan_root,
        &keys,
        &ScanOptions::default(),
        previous.as_ref(),
    ) {
        Ok(scan) => scan,
        Err(err) => {
            eprintln!(
                "[recover] cannot scan {scan_root_display}: {}\n\
                 [recover] hint: pass --recover-scan <DIR> pointing at the folder the encrypted files are in",
                robust::describe_io_error(&err)
            );
            return EXIT_USAGE;
        }
    };
    warnings.extend(scan.warnings.iter().cloned());
    let scan = restrict_to_selection(scan, &request.only, &mut warnings);

    let apply_options = ApplyOptions {
        output_dir: request.output_dir.clone(),
        accept_probable: request.accept_probable,
        backup_dir: request.backup_dir.clone(),
        overwrite: request.overwrite,
        on_conflict: request.on_conflict,
        checkpoint_dir: if request.dry_run {
            None
        } else {
            checkpoint_dir.clone()
        },
        resume: request.resume,
    };

    // `--space-available` replaces the OS answer (diagnostics and CI); everything else goes
    // through the platform probe.
    let probe: Box<dyn SpaceProbe> = match request.space_available {
        Some(bytes) => Box::new(space::FixedSpace(Some(bytes))),
        None => Box::new(PlatformSpaceProbe),
    };

    // The free-space plan, before anything is written and in both modes: a dry run puts it
    // in the document so the wizard can warn before `[복구]` is pressed, and an apply pass
    // measures the same thing before its first byte (the core gate then refuses to start).
    let plan = plan_space(
        &scan,
        &apply_options,
        previous.as_ref(),
        &space::SpacePolicy::default(),
        probe.as_ref(),
    );
    if plan.verdict.blocks() {
        push_unique(&mut warnings, plan.blocking_message());
    }
    if !request.json {
        println!("[recover] space: {}", plan.describe());
    }

    let applied = if request.dry_run {
        None
    } else {
        let mut notify = |event: &ProgressEvent| {
            // stderr only: stdout carries the one JSON document a caller parses.
            if request.progress_jsonl {
                eprintln!("{}", event.to_json(now_ms()));
            } else if !request.json && event.phase == ProgressPhase::File {
                eprintln!("[recover] progress {}", event.describe());
            }
            if stop_requested(request.stop_file.as_deref()) {
                if !request.json && event.phase != ProgressPhase::Started {
                    eprintln!("[recover] stopping as requested; continue with --resume");
                }
                return ProgressControl::Stop;
            }
            ProgressControl::Continue
        };
        Some(apply_scan_guarded(
            &scan,
            &keys,
            &apply_options,
            &space::SpacePolicy::default(),
            probe.as_ref(),
            &mut notify,
        ))
    };

    let mut document = build_document(
        request,
        &scan,
        key_path.as_ref(),
        &applied,
        &warnings,
        &scan_root_display,
    );
    // The plan is not the batch's opinion: it is what the volume said. It goes into the
    // document whether or not the batch ran (a dry run needs it most).
    document.space = Some(plan.to_json());
    document.space_blocked = applied.as_ref().is_some_and(|report| report.space_blocked);

    if request.json {
        match serde_json::to_string_pretty(&document) {
            Ok(text) => println!("{text}"),
            Err(err) => {
                eprintln!("[recover] cannot serialise the report: {err}");
                return EXIT_USAGE;
            }
        }
    } else {
        print_human(&document);
    }

    // A stop the user asked for is not a failure: the batch did exactly what it was told and
    // left a checkpoint the next run continues from. Exiting 4 ("nothing was recoverable")
    // here would make the wizard show an error over a correct, deliberate stop.
    if document.stopped {
        return EXIT_OK;
    }
    // A volume without room is its own answer: nothing was written, and the message says
    // what to do about it (free space, then run again — recovered files are skipped).
    if document.space_blocked {
        return EXIT_NO_SPACE;
    }
    // A batch whose files are already on disk (proved by digest) did its job; only then is a
    // missing candidate list not a failure worth exiting 3 for.
    if document.written > 0
        || document.already_done > 0
        || document.already_present > 0
        || (request.dry_run && document.verified + document.probable > 0)
    {
        return EXIT_OK;
    }
    if keys.is_empty() {
        return EXIT_NO_KEYS;
    }
    EXIT_NOTHING
}

#[allow(clippy::too_many_arguments)]
fn build_document(
    request: &RecoverRequest,
    scan: &RecoveryScan,
    key_path: Option<&PathBuf>,
    applied: &Option<ApplyReport>,
    warnings: &[String],
    scan_root: &str,
) -> RecoverDocument {
    let files = scan
        .files
        .iter()
        .map(|file| {
            let written = applied.as_ref().and_then(|report| {
                report
                    .recovered
                    .iter()
                    .find(|applied| applied.encrypted_path == file.path)
            });
            // A read or write failure belongs to the file, not only to the summary: the
            // wizard marks exactly the row the user has to do something about.
            let error = file.error.clone().or_else(|| {
                applied.as_ref().and_then(|report| {
                    report
                        .failed
                        .iter()
                        .find(|(path, _)| path == &file.path)
                        .map(|(_, reason)| reason.clone())
                })
            });
            let skip_reason = applied.as_ref().and_then(|report| {
                report
                    .skipped
                    .iter()
                    .find(|skip| skip.path == file.path)
                    .map(|skip| skip.reason.clone())
            });
            FileEntry {
                path: file.path.display().to_string(),
                status: if error.is_some() {
                    "ERROR"
                } else {
                    file.status.name()
                },
                method: file.method.name(),
                key_index: file.key_index,
                key_variant: file.key_variant.clone(),
                mode: file.mode.clone(),
                encrypted_bytes: file.encrypted_bytes,
                plaintext_bytes: file.plaintext_bytes,
                plaintext_sha256: file.plaintext_sha256.clone(),
                plaintext_magic: file.plaintext_magic.clone(),
                entropy_before: round(file.entropy_before),
                entropy_after: round(file.entropy_after),
                suggested_name: file.suggested_name.clone(),
                output_path: written.map(|applied| applied.output_path.display().to_string()),
                backup_path: written.and_then(|applied| {
                    applied
                        .backup_path
                        .as_ref()
                        .map(|path| path.display().to_string())
                }),
                note: file.note.clone(),
                error,
                skip_reason,
                already_recovered: file.already_recovered,
                conflict: written
                    .map(|applied| applied.conflict)
                    .filter(|outcome| outcome.is_notable())
                    .map(ConflictOutcome::name),
            }
        })
        .collect::<Vec<_>>();

    let mut unique_warnings: Vec<String> = Vec::new();
    for warning in warnings {
        push_unique(&mut unique_warnings, warning.clone());
    }
    if scan.already_recovered() > 0 {
        push_unique(
            &mut unique_warnings,
            format!(
                "{} file(s) were already recovered by a previous run and are not written again (digest re-verified)",
                scan.already_recovered()
            ),
        );
    }
    let mut warnings = unique_warnings;
    let mut failed = 0usize;
    if let Some(report) = applied {
        failed += report.failed.len();
        for (path, reason) in &report.failed {
            warnings.push(format!("{}: {reason}", path.display()));
        }
        for note in &report.notes {
            push_unique(&mut warnings, note.clone());
        }
        // A file left alone because its name was taken is a fact the caller must see: the
        // summary alone ("12 verified, 12 skipped") does not say which policy did it. Only
        // conflict skips are listed here — unmatched files are already explained by their
        // status, and a 4 000-file batch must not print 4 000 lines about them.
        for skip in &report.skipped {
            if skip.reason.contains("--on-conflict") {
                warnings.push(format!("{}: {}", skip.path.display(), skip.reason));
            }
        }
        for note in &report.checkpoint_warnings {
            push_unique(&mut warnings, note.clone());
        }
    }
    // A file the scan could not read is a failure too, but `apply_scan` already reported it,
    // so only count what the write pass did not see.
    for file in &scan.files {
        if file.error.is_some()
            && applied
                .as_ref()
                .is_none_or(|report| !report.failed.iter().any(|(path, _)| path == &file.path))
        {
            failed += 1;
        }
    }

    RecoverDocument {
        schema_version: RECOVER_SCHEMA_VERSION,
        incident_dir: request.incident_dir.display().to_string(),
        scan_dir: scan_root.to_string(),
        dry_run: request.dry_run,
        key_candidates_path: key_path.map(|path| path.display().to_string()),
        key_candidates: scan.key_candidates,
        files_scanned: scan.files_scanned,
        skipped_links: scan.skipped_links,
        verified: scan.verified(),
        probable: scan.probable(),
        unmatched: scan.unmatched(),
        written: applied.as_ref().map_or(0, |report| report.recovered.len()),
        on_conflict: request.conflict_policy().name(),
        renamed: applied.as_ref().map_or(0, |report| {
            report
                .recovered
                .iter()
                .filter(|file| file.conflict == ConflictOutcome::Renamed)
                .count()
        }),
        overwritten: applied.as_ref().map_or(0, |report| {
            report
                .recovered
                .iter()
                .filter(|file| file.conflict == ConflictOutcome::Overwritten)
                .count()
        }),
        conflict_skipped: applied.as_ref().map_or(0, |report| report.conflict_skipped),
        already_done: applied
            .as_ref()
            .map_or(scan.already_recovered(), |report| report.already_done.len()),
        already_present: applied
            .as_ref()
            .map_or(scan.already_recovered(), |report| report.already_present()),
        resumed: scan.already_recovered() > 0
            || applied
                .as_ref()
                .is_some_and(|report| !report.already_done.is_empty()),
        checkpoint_path: applied
            .as_ref()
            .and_then(|report| report.checkpoint_path.as_ref())
            .map(|path| path.display().to_string()),
        stopped: applied.as_ref().is_some_and(|report| report.stopped),
        space_blocked: false,
        space: None,
        failed,
        output_dir: request
            .output_dir
            .as_ref()
            .map(|path| path.display().to_string()),
        backup_dir: request
            .backup_dir
            .as_ref()
            .map(|path| path.display().to_string()),
        files,
        warnings,
    }
}

/// `skip_serializing_if` helper: a `false` flag is left out of the document.
fn is_false(value: &bool) -> bool {
    !*value
}

/// Adds a message once: a 4 000-file batch must not print the same warning 4 000 times.
fn push_unique(warnings: &mut Vec<String>, message: String) {
    if !warnings.contains(&message) {
        warnings.push(message);
    }
}

fn round(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

fn print_human(document: &RecoverDocument) {
    for file in &document.files {
        println!(
            "[recover] {} path={} key={} variant={} mode={} encrypted={}B plaintext={}B entropy={:.2}->{:.2} name={} sha256={}",
            file.status,
            file.path,
            file
                .key_index
                .map(|index| format!("key#{index}"))
                .unwrap_or_else(|| "key=-".to_string()),
            file.key_variant.as_deref().unwrap_or("-"),
            file.mode.as_deref().unwrap_or("-"),
            file.encrypted_bytes,
            file.plaintext_bytes,
            file.entropy_before,
            file.entropy_after,
            file.suggested_name,
            if file.plaintext_sha256.is_empty() {
                "-"
            } else {
                &file.plaintext_sha256
            }
        );
        if let Some(output) = &file.output_path {
            println!("[recover]   wrote={output}");
        }
        if let Some(conflict) = &file.conflict {
            println!(
                "[recover]   conflict={conflict}{}",
                if *conflict == "renamed" {
                    " (the plain name was taken, so a numbered neighbour was used)"
                } else {
                    " (an existing file at this name was replaced)"
                }
            );
        }
        if let Some(backup) = &file.backup_path {
            println!("[recover]   moved={backup}");
        }
        if let Some(note) = &file.note {
            println!("[recover]   note={note}");
        }
        if let Some(error) = &file.error {
            println!("[recover]   ERROR {error}");
        }
    }
    for warning in &document.warnings {
        println!("[recover] warning={warning}");
    }
    if document.skipped_links > 0 {
        println!(
            "[recover] {} link(s) inside the folder were not followed (symbolic links and \
             junctions can point anywhere, including back at the folder itself)",
            document.skipped_links
        );
    }
    println!(
        "[recover] summary: {} verified, {} probable, {} unmatched, {} written, {} already recovered, {} failed, {} files scanned{}",
        document.verified,
        document.probable,
        document.unmatched,
        document.written,
        document.already_done,
        document.failed,
        document.files_scanned,
        if document.dry_run { " (dry run)" } else { "" }
    );
    if document.already_done > 0 {
        println!(
            "[recover] {} file(s) were already recovered by a previous run and were left untouched (digest re-verified)",
            document.already_done
        );
    }
    if document.renamed > 0 {
        println!(
            "[recover] {} file(s) were written under a numbered neighbour name (the plain name \
             was taken); nothing that already existed was replaced",
            document.renamed
        );
    }
    if document.overwritten > 0 {
        println!(
            "[recover] {} file(s) replaced an existing file at the same name (--on-conflict {})",
            document.overwritten, document.on_conflict
        );
    }
    if document.conflict_skipped > 0 {
        println!(
            "[recover] {} file(s) were left alone because their name was taken (--on-conflict {})",
            document.conflict_skipped, document.on_conflict
        );
    }
    if document.stopped {
        println!(
            "[recover] the batch stopped early; run again with --resume to finish the remaining files"
        );
    }
    if document.failed > 0 {
        println!(
            "[recover] {} file(s) could not be read or written; the rest of the batch was still processed",
            document.failed
        );
    }
    if document.written == 0 && !document.dry_run && document.verified + document.probable > 0 {
        println!("[recover] nothing was written; re-run without --dry-run to write it");
    }
}

/// Keeps only the files the caller asked for (`--recover-only`).
///
/// The scan walks the whole directory, so the selection is applied afterwards: an unticked
/// file then disappears from `files[]` and from the apply pass that follows. Matching is
/// separator- and case-insensitive because the path the UI holds may have been through
/// `canonicalize()` (`\\?\C:\…`) or come back with `/` from a JSON round trip (KH-030).
fn restrict_to_selection(
    mut scan: RecoveryScan,
    only: &[PathBuf],
    warnings: &mut Vec<String>,
) -> RecoveryScan {
    if only.is_empty() {
        return scan;
    }
    let wanted: Vec<String> = only.iter().map(|path| normalise(path)).collect();
    scan.files
        .retain(|file| wanted.iter().any(|want| *want == normalise(&file.path)));
    scan.files.shrink_to_fit();

    let found = scan.files.len();
    if found == 0 {
        warnings.push(format!(
            "--recover-only matched none of the {scanned} scanned file(s)",
            scanned = scan.files_scanned
        ));
    } else if found < wanted.len() {
        warnings.push(format!(
            "--recover-only: {} of {} path(s) were not in the scan",
            wanted.len() - found,
            wanted.len()
        ));
    }
    scan
}

/// Comparison key for a path: lower case with `/` separators and the verbatim prefix gone.
fn normalise(path: &Path) -> String {
    let text = path.to_string_lossy();
    let text = text.strip_prefix(r"\\?\").unwrap_or(&text);
    text.replace('\\', "/").to_lowercase()
}

/// Small helper used by tests and the dashboard: does this status mean "safe to write"?
pub fn is_writable(status: RecoveryStatus) -> bool {
    matches!(status, RecoveryStatus::Verified)
}

/// Human label for a method, exposed for the dashboard's view model.
pub fn method_label(method: RecoveryMethod) -> &'static str {
    match method {
        RecoveryMethod::Container => "exact (container digest)",
        RecoveryMethod::RawCbc => "guessed CBC layout",
        RecoveryMethod::RawCtr => "guessed CTR layout",
        RecoveryMethod::None => "none",
    }
}

/// Mode label, exposed for the dashboard's view model.
pub fn mode_label(mode: AesMode) -> &'static str {
    mode.name()
}

#[cfg(test)]
mod tests {
    use super::*;
    use blackwall_core::recover::{
        encrypt_container, scan_directory, sha256_hex, CONTAINER_HEADER_LEN,
    };

    const KEY: [u8; 32] = [
        0x42, 0x6c, 0x61, 0x63, 0x6b, 0x57, 0x61, 0x6c, 0x6c, 0x53, 0x69, 0x6d, 0x4b, 0x65, 0x79,
        0x32, 0x36, 0x30, 0x2d, 0x64, 0x65, 0x74, 0x65, 0x72, 0x6d, 0x69, 0x6e, 0x69, 0x73, 0x74,
        0x69, 0x63,
    ];

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bw_svc_recover_{}_{}_{}",
            std::process::id(),
            name,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|duration| duration.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("temp dir");
        dir
    }

    /// Builds an incident directory with one verified-file candidate.
    fn incident(name: &str) -> (PathBuf, Vec<u8>) {
        let dir = temp_dir(name);
        let plaintext = {
            let mut bytes = b"PK\x03\x04".to_vec();
            bytes.extend(std::iter::repeat_n(b'A', 4_096));
            bytes
        };
        std::fs::write(
            dir.join("!00_bw_canary_01.docx.locked"),
            encrypt_container(&KEY, AesMode::Cbc, &[1u8; 16], &plaintext).expect("encrypt"),
        )
        .expect("write");
        let document = format!(
            r#"{{"schema_version":1,"pid":42,"candidate_count":1,"candidates":[{{"offset":1024,"variant":"AES-256","key_hex":"{}"}}]}}"#,
            KEY.iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        );
        std::fs::write(dir.join("key_candidates.json"), document).expect("write");
        (dir, plaintext)
    }

    #[test]
    fn a_korean_path_with_spaces_is_just_a_path() {
        // The user's account is `C:\Users\이재헌` and his document folder has a space in it
        // on many machines. Every path here goes through `PathBuf` and the Windows wide API,
        // never through a command line, so the test is about the whole batch (scan, output
        // mirroring, checkpoint, JSON) and not only about the parser (hardening wave 8).
        let (dir, plaintext) = incident("한글 경로 테스트");
        assert!(
            dir.to_string_lossy().contains("한글 경로 테스트"),
            "{}",
            dir.display()
        );
        let korean_name = dir.join("분기 보고서 2026.docx.locked");
        std::fs::write(
            &korean_name,
            encrypt_container(&KEY, AesMode::Cbc, &[2u8; 16], &plaintext).expect("encrypt"),
        )
        .expect("write");

        let output = dir.join("복구 결과");
        let request = RecoverRequest {
            incident_dir: dir.clone(),
            dry_run: false,
            json: true,
            output_dir: Some(output.clone()),
            checkpoint: Some(output.clone()),
            ..RecoverRequest::default()
        };
        assert_eq!(run(&request), EXIT_OK);

        for name in ["!00_bw_canary_01.docx", "분기 보고서 2026.docx"] {
            let written = output.join(name);
            assert!(written.is_file(), "{} is missing", written.display());
            assert_eq!(std::fs::read(&written).expect("read"), plaintext);
        }
        // The original stays, the checkpoint is a file in the Korean folder, and a resume
        // pass proves every file the way it would on any other path.
        assert!(dir.join("분기 보고서 2026.docx.locked").is_file());
        assert!(
            output
                .join(blackwall_core::recover::CHECKPOINT_FILE)
                .is_file(),
            "the checkpoint lives beside the recovered files"
        );
        let resume = RecoverRequest {
            incident_dir: dir.clone(),
            dry_run: false,
            json: true,
            output_dir: Some(output.clone()),
            checkpoint: Some(output.clone()),
            resume: true,
            ..RecoverRequest::default()
        };
        assert_eq!(run(&resume), EXIT_OK);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_dry_run_reports_without_writing() {
        let (dir, plaintext) = incident("dry");
        let request = RecoverRequest {
            incident_dir: dir.clone(),
            dry_run: true,
            ..RecoverRequest::default()
        };
        assert_eq!(run(&request), EXIT_OK);
        assert!(!dir.join("!00_bw_canary_01.docx").exists());
        assert!(dir.join("!00_bw_canary_01.docx.locked").is_file());

        let scan = scan_directory(
            &dir,
            &[KeyCandidate::from_hex(
                0,
                &blackwall_core::recover::hex_encode(&KEY),
                KeySource::KeyCandidatesFile,
                None,
            )
            .expect("candidate")],
            &ScanOptions::default(),
        )
        .expect("scan");
        assert_eq!(scan.verified(), 1);
        assert_eq!(scan.files[0].plaintext_sha256, sha256_hex(&plaintext));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_json_document_has_a_stable_shape() {
        let (dir, _) = incident("json");
        let request = RecoverRequest {
            incident_dir: dir.clone(),
            dry_run: false,
            json: true,
            output_dir: Some(dir.join("out")),
            ..RecoverRequest::default()
        };
        assert_eq!(run(&request), EXIT_OK);

        // Run again with the same request and check the produced document directly: the
        // first run already wrote the file, so build the document from a fresh scan.
        let keys = gather_keys(&request).0;
        let scan = scan_directory(&dir, &keys, &ScanOptions::default()).expect("scan");
        let document = build_document(
            &request,
            &scan,
            None,
            &None,
            &[],
            &dir.display().to_string(),
        );
        let json = serde_json::to_value(&document).expect("json");
        assert_eq!(json["schema_version"], RECOVER_SCHEMA_VERSION);
        assert_eq!(json["dry_run"], false);
        assert_eq!(json["verified"], 1);
        assert!(json["files"][0]["path"]
            .as_str()
            .unwrap_or_default()
            .ends_with(".locked"));
        assert_eq!(json["files"][0]["status"], "VERIFIED");
        assert_eq!(json["files"][0]["method"], "container");
        assert_eq!(json["files"][0]["key_index"], 0);
        assert_eq!(json["key_candidates"], 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn missing_key_candidates_exits_three() {
        let dir = temp_dir("nokeys");
        std::fs::write(
            dir.join("a.docx.locked"),
            encrypt_container(&KEY, AesMode::Cbc, &[2u8; 16], b"PK\x03\x04payload")
                .expect("encrypt"),
        )
        .expect("write");
        let request = RecoverRequest {
            incident_dir: dir.clone(),
            dry_run: true,
            ..RecoverRequest::default()
        };
        assert_eq!(run(&request), EXIT_NO_KEYS);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn nothing_recoverable_exits_four() {
        let dir = temp_dir("nothing");
        std::fs::write(dir.join("a.docx.locked"), b"not a container at all").expect("write");
        let document = format!(
            r#"{{"candidates":[{{"key_hex":"{}"}}]}}"#,
            blackwall_core::recover::hex_encode(&KEY)
        );
        std::fs::write(dir.join("key_candidates.json"), document).expect("write");
        let request = RecoverRequest {
            incident_dir: dir.clone(),
            dry_run: true,
            ..RecoverRequest::default()
        };
        assert_eq!(run(&request), EXIT_NOTHING);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn recover_writes_the_plaintext_and_moves_the_original_when_asked() {
        let (dir, plaintext) = incident("apply");
        let out = dir.join("out");
        let backup = dir.join("enc");
        let request = RecoverRequest {
            incident_dir: dir.clone(),
            output_dir: Some(out.clone()),
            backup_dir: Some(backup.clone()),
            ..RecoverRequest::default()
        };
        assert_eq!(run(&request), EXIT_OK);
        let written = out.join("!00_bw_canary_01.docx");
        assert_eq!(std::fs::read(&written).expect("read"), plaintext);
        assert!(backup.join("!00_bw_canary_01.docx.locked").is_file());
        assert!(!dir.join("!00_bw_canary_01.docx.locked").exists());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_full_volume_exits_five_and_writes_nothing() {
        // `--space-available` is how a full disk is rehearsed without filling one: the gate,
        // the message and the exit code are the same code path the user hits on a real C:.
        let (dir, _plaintext) = incident("space-short");
        let out = dir.join("out");
        let request = RecoverRequest {
            incident_dir: dir.clone(),
            output_dir: Some(out.clone()),
            space_available: Some(1024),
            ..RecoverRequest::default()
        };

        assert_eq!(run(&request), EXIT_NO_SPACE);
        assert!(
            !out.join("!00_bw_canary_01.docx").exists(),
            "nothing may be written when the volume is too full"
        );
        // The encrypted original is untouched as well.
        assert!(dir.join("!00_bw_canary_01.docx.locked").is_file());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_dry_run_on_a_full_volume_still_reports_successfully() {
        // The dry run writes nothing, so a shortfall is information for the wizard, not a
        // failure: exit 0, and the JSON document carries the numbers.
        let (dir, _plaintext) = incident("space-dry");
        let request = RecoverRequest {
            incident_dir: dir.clone(),
            dry_run: true,
            json: true,
            space_available: Some(0),
            ..RecoverRequest::default()
        };

        assert_eq!(run(&request), EXIT_OK);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_stop_file_ends_the_batch_between_files_and_leaves_it_resumable() {
        // This is the `[복구 중단]` button: the wizard writes the stop file, the batch sees it
        // at a file boundary, saves its checkpoint and stops — exit 0, not 4 (KH-075).
        let (dir, paths) = two_file_incident("stop-file");
        let out = dir.join("out");
        let flag = dir.join("recover_stop.flag");
        std::fs::write(&flag, b"stop").expect("flag");

        let request = RecoverRequest {
            incident_dir: dir.clone(),
            output_dir: Some(out.clone()),
            stop_file: Some(flag.clone()),
            json: true,
            ..RecoverRequest::default()
        };
        assert_eq!(
            run(&request),
            EXIT_OK,
            "a deliberate stop is a successful, resumable end of the batch"
        );
        assert!(
            !out.join("report.docx").exists() && !out.join("budget.xlsx").exists(),
            "a stop before the first boundary must not write a file"
        );
        let checkpoint_path = RecoveryCheckpoint::path_in(&out);
        let (checkpoint, warnings) = RecoveryCheckpoint::load(&checkpoint_path);
        let checkpoint = checkpoint.expect("the stop left a checkpoint");
        assert!(warnings.is_empty(), "{warnings:?}");
        assert_eq!(checkpoint.files_total, paths.len());
        assert_eq!(checkpoint.done_count(), 0);
        assert!(!checkpoint.complete);

        // "이어서 복구": the flag is gone (the tray removes it), `--resume` finishes the work.
        std::fs::remove_file(&flag).expect("remove flag");
        let resumed = RecoverRequest {
            incident_dir: dir.clone(),
            output_dir: Some(out.clone()),
            resume: true,
            json: true,
            ..RecoverRequest::default()
        };
        assert_eq!(run(&resumed), EXIT_OK);
        assert!(out.join("report.docx").is_file());
        assert!(out.join("budget.xlsx").is_file());
        let (done, _) = RecoveryCheckpoint::load(&checkpoint_path);
        let done = done.expect("checkpoint");
        assert!(done.complete, "the resumed batch ran to the end");
        assert_eq!(done.done_count(), 2);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_stop_file_is_only_a_hint_a_broken_path_cannot_fail_the_batch() {
        // A stop path inside a folder that does not exist (the user deleted the output
        // folder while the batch ran) must mean "carry on", never an error.
        let (dir, plaintext) = incident("stop-missing");
        let request = RecoverRequest {
            incident_dir: dir.clone(),
            output_dir: Some(dir.join("out")),
            stop_file: Some(dir.join("gone").join("recover_stop.flag")),
            ..RecoverRequest::default()
        };
        assert_eq!(run(&request), EXIT_OK);
        assert_eq!(
            std::fs::read(dir.join("out").join("!00_bw_canary_01.docx")).expect("read"),
            plaintext
        );
        assert!(!stop_requested(Some(&dir.join("gone").join("no.flag"))));
        assert!(!stop_requested(None));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn keys_and_files_can_live_in_different_directories() {
        // The realistic layout: key_candidates.json in the quarantine incident folder, the
        // encrypted documents in the folder they were encrypted in.
        let (incident_dir, plaintext) = incident("split");
        // Outside the incident folder: that is the point of `--recover-scan`.
        let documents = incident_dir.with_file_name(format!(
            "{}-documents",
            incident_dir
                .file_name()
                .map(|name| name.to_string_lossy().to_string())
                .unwrap_or_default()
        ));
        std::fs::create_dir_all(&documents).expect("documents");
        std::fs::rename(
            incident_dir.join("!00_bw_canary_01.docx.locked"),
            documents.join("!00_bw_canary_01.docx.locked"),
        )
        .expect("move");

        let request = RecoverRequest {
            incident_dir: incident_dir.clone(),
            scan_dir: Some(documents.clone()),
            output_dir: Some(incident_dir.join("out")),
            ..RecoverRequest::default()
        };
        assert_eq!(run(&request), EXIT_OK);
        assert_eq!(
            std::fs::read(incident_dir.join("out").join("!00_bw_canary_01.docx")).expect("read"),
            plaintext
        );

        // Without --recover-scan the incident folder has no encrypted file to find.
        let default_scan = RecoverRequest {
            incident_dir: incident_dir.clone(),
            dry_run: true,
            ..RecoverRequest::default()
        };
        assert_eq!(run(&default_scan), EXIT_NOTHING);
        std::fs::remove_dir_all(&incident_dir).ok();
    }

    #[test]
    fn extra_command_line_keys_are_tried_too() {
        let (dir, plaintext) = incident("extra");
        // Remove the file's own candidates: only the extra key can open it.
        std::fs::write(dir.join("key_candidates.json"), r#"{"candidates":[]}"#).expect("write");
        let request = RecoverRequest {
            incident_dir: dir.clone(),
            dry_run: true,
            extra_keys: vec!["zz".to_string(), blackwall_core::recover::hex_encode(&KEY)],
            ..RecoverRequest::default()
        };
        assert_eq!(run(&request), EXIT_OK);

        let (keys, _, warnings) = gather_keys(&request);
        assert_eq!(keys.len(), 1);
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("not 16/24/32 bytes"));

        let scan = scan_directory(&dir, &keys, &ScanOptions::default()).expect("scan");
        assert_eq!(scan.files[0].plaintext_sha256, sha256_hex(&plaintext));
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Two encrypted files and one key: the shape the wizard's tick boxes act on.
    fn two_file_incident(name: &str) -> (PathBuf, Vec<PathBuf>) {
        let dir = temp_dir(name);
        let mut written = Vec::new();
        for file in ["report.docx.locked", "budget.xlsx.locked"] {
            let path = dir.join(file);
            std::fs::write(
                &path,
                encrypt_container(&KEY, AesMode::Cbc, &[3u8; 16], b"PK\x03\x04payload")
                    .expect("encrypt"),
            )
            .expect("write");
            written.push(path);
        }
        std::fs::write(
            dir.join("key_candidates.json"),
            format!(
                r#"{{"candidates":[{{"key_hex":"{}"}}]}}"#,
                blackwall_core::recover::hex_encode(&KEY)
            ),
        )
        .expect("write");
        (dir, written)
    }

    #[test]
    fn only_the_selected_files_are_reported_and_written() {
        let (dir, files) = two_file_incident("only");
        let out = dir.join("out");
        let request = RecoverRequest {
            incident_dir: dir.clone(),
            output_dir: Some(out.clone()),
            only: vec![files[0].clone()],
            ..RecoverRequest::default()
        };
        assert_eq!(run(&request), EXIT_OK);

        let keys = gather_keys(&request).0;
        let scan = scan_directory(&dir, &keys, &ScanOptions::default()).expect("scan");
        let mut warnings = Vec::new();
        let scan = restrict_to_selection(scan, &request.only, &mut warnings);
        let document = build_document(
            &request,
            &scan,
            None,
            &None,
            &warnings,
            &dir.display().to_string(),
        );
        assert_eq!(document.files.len(), 1, "the unticked file is not listed");
        assert!(document.files[0].path.ends_with("report.docx.locked"));
        assert_eq!(document.verified, 1);
        assert!(
            warnings.is_empty(),
            "a selection that matched is not a warning: {warnings:?}"
        );

        // Only the ticked file reached the output directory.
        assert!(out.join("report.docx").is_file());
        assert!(!out.join("budget.xlsx").exists());
        // No backup directory was asked for, so the originals are untouched.
        assert!(files[1].is_file());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_selection_that_matches_nothing_warns_instead_of_recovering_everything() {
        let (dir, _files) = two_file_incident("only-miss");
        let request = RecoverRequest {
            incident_dir: dir.clone(),
            dry_run: true,
            only: vec![dir.join("does-not-exist.pdf.enc")],
            ..RecoverRequest::default()
        };
        let keys = gather_keys(&request).0;
        let scan = scan_directory(&dir, &keys, &ScanOptions::default()).expect("scan");
        assert_eq!(scan.files.len(), 2, "the scan itself still sees both files");

        let mut warnings = Vec::new();
        let scan = restrict_to_selection(scan, &request.only, &mut warnings);
        assert!(scan.files.is_empty());
        assert_eq!(scan.verified(), 0, "nothing is written by accident");
        assert_eq!(warnings.len(), 1);
        assert!(warnings[0].contains("matched none"), "{warnings:?}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_empty_selection_leaves_the_scan_untouched() {
        let (dir, _files) = two_file_incident("only-empty");
        let request = RecoverRequest {
            incident_dir: dir.clone(),
            dry_run: true,
            ..RecoverRequest::default()
        };
        let keys = gather_keys(&request).0;
        let scan = scan_directory(&dir, &keys, &ScanOptions::default()).expect("scan");
        assert_eq!(scan.files.len(), 2);
        let mut warnings = Vec::new();
        let scan = restrict_to_selection(scan, &request.only, &mut warnings);
        assert_eq!(scan.files.len(), 2);
        assert!(warnings.is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn labels_and_status_helpers_are_explicit() {
        assert!(is_writable(RecoveryStatus::Verified));
        assert!(!is_writable(RecoveryStatus::Probable));
        assert_eq!(
            method_label(RecoveryMethod::Container),
            "exact (container digest)"
        );
        assert_eq!(mode_label(AesMode::Ctr), "CTR");
        assert_eq!(CONTAINER_HEADER_LEN, 64);
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 1: damaged artifacts and partial batches
    // -----------------------------------------------------------------------------------

    #[test]
    fn an_empty_key_candidates_file_exits_three_with_a_reason() {
        let (dir, _plaintext) = incident("empty-keys");
        std::fs::write(dir.join("key_candidates.json"), b"").expect("write");
        let request = RecoverRequest {
            incident_dir: dir.clone(),
            dry_run: true,
            ..RecoverRequest::default()
        };
        assert_eq!(run(&request), EXIT_NO_KEYS);

        let (keys, path, warnings) = gather_keys(&request);
        assert!(keys.is_empty());
        assert!(path.is_some(), "the empty file still existed");
        assert!(
            warnings.iter().any(|warning| warning.contains("empty")),
            "{warnings:?}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_bom_in_key_candidates_does_not_stop_the_recovery() {
        let (dir, plaintext) = incident("bom-keys");
        let original = std::fs::read_to_string(dir.join("key_candidates.json")).expect("read");
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend_from_slice(original.as_bytes());
        std::fs::write(dir.join("key_candidates.json"), bytes).expect("write");

        let out = dir.join("out");
        let request = RecoverRequest {
            incident_dir: dir.clone(),
            output_dir: Some(out.clone()),
            ..RecoverRequest::default()
        };
        assert_eq!(run(&request), EXIT_OK);
        assert_eq!(
            std::fs::read(out.join("!00_bw_canary_01.docx")).expect("read"),
            plaintext
        );
        let (keys, _, warnings) = gather_keys(&request);
        assert_eq!(keys.len(), 1);
        assert!(warnings.iter().any(|warning| warning.contains("BOM")));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_truncated_key_candidates_file_is_salvaged_and_verified() {
        let (dir, _plaintext) = incident("truncated-keys");
        let original = std::fs::read_to_string(dir.join("key_candidates.json")).expect("read");
        // Cut the closing brackets: the key is intact, the document is not.
        let cut = original.trim_end().len() - 2;
        std::fs::write(dir.join("key_candidates.json"), &original.as_bytes()[..cut])
            .expect("write");

        let (keys, _, warnings) = gather_keys(&RecoverRequest {
            incident_dir: dir.clone(),
            ..RecoverRequest::default()
        });
        assert_eq!(keys.len(), 1, "the key was salvaged: {warnings:?}");
        assert!(warnings.iter().any(|warning| warning.contains("salvaged")));

        let out = dir.join("out");
        let request = RecoverRequest {
            incident_dir: dir.clone(),
            output_dir: Some(out.clone()),
            ..RecoverRequest::default()
        };
        assert_eq!(run(&request), EXIT_OK);
        assert!(out.join("!00_bw_canary_01.docx").is_file());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_failed_file_is_an_error_row_and_does_not_hide_the_others() {
        let (dir, files) = two_file_incident("partial");
        let request = RecoverRequest {
            incident_dir: dir.clone(),
            output_dir: Some(dir.join("out")),
            ..RecoverRequest::default()
        };
        let keys = gather_keys(&request).0;
        let mut scan = scan_directory(&dir, &keys, &ScanOptions::default()).expect("scan");
        assert_eq!(scan.verified(), 2);

        // The first file stands in for one another program holds open.
        let blocked = scan
            .files
            .iter()
            .position(|file| file.path.ends_with("report.docx.locked"))
            .expect("report row");
        scan.files[blocked].error = Some("the file is open in another program".to_string());
        let other = 1 - blocked;
        let applied = blackwall_core::recover::apply_scan(
            &scan,
            &keys,
            &blackwall_core::recover::ApplyOptions {
                output_dir: Some(dir.join("out")),
                ..Default::default()
            },
        );
        let document = build_document(
            &request,
            &scan,
            None,
            &Some(applied),
            &[],
            &dir.display().to_string(),
        );
        let json = serde_json::to_value(&document).expect("json");
        assert_eq!(json["written"], 1, "the readable file was still recovered");
        assert_eq!(json["failed"], 1);
        assert_eq!(json["files"][blocked]["status"], "ERROR");
        assert!(json["files"][blocked]["error"]
            .as_str()
            .unwrap_or_default()
            .contains("open in another program"));
        assert_eq!(json["files"][other]["status"], "VERIFIED");
        assert!(
            document.failed == 1,
            "a scan-time failure is counted without double counting"
        );

        // Both files exist on disk; only the readable one was written.
        assert!(files[0].is_file() && files[1].is_file());
        assert!(dir.join("out").join("budget.xlsx").is_file());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn korean_and_spaced_names_round_trip_through_the_cli() {
        let dir = temp_dir("korean-cli");
        let name = "[신고서] 2026년 예산(안) #1.xlsx.locked";
        std::fs::write(
            dir.join(name),
            encrypt_container(&KEY, AesMode::Cbc, &[4u8; 16], b"PK\x03\x04payload")
                .expect("encrypt"),
        )
        .expect("write");
        std::fs::write(
            dir.join("key_candidates.json"),
            format!(
                r#"{{"candidates":[{{"key_hex":"{}"}}]}}"#,
                blackwall_core::recover::hex_encode(&KEY)
            ),
        )
        .expect("write");

        let out = dir.join("복구 결과");
        let request = RecoverRequest {
            incident_dir: dir.clone(),
            output_dir: Some(out.clone()),
            ..RecoverRequest::default()
        };
        assert_eq!(run(&request), EXIT_OK);
        assert!(out.join("[신고서] 2026년 예산(안) #1.xlsx").is_file());
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Hardening wave 7: the CLI document must carry the link count, because the smoke test
    /// (and a user reading `--recover --json`) proves "nothing outside the folder was walked"
    /// with a number, not with a promise.
    #[cfg(unix)]
    #[test]
    fn the_document_reports_links_that_were_not_followed() {
        let dir = temp_dir("links-cli");
        let outside = temp_dir("links-cli-outside");
        std::fs::write(
            outside.join("not-ours.docx.locked"),
            b"a file that is not part of this incident",
        )
        .expect("write");
        std::os::unix::fs::symlink(&outside, dir.join("door")).expect("symlink");
        std::os::unix::fs::symlink(&dir, dir.join("loop")).expect("loop");

        let request = RecoverRequest {
            incident_dir: dir.clone(),
            dry_run: true,
            ..RecoverRequest::default()
        };
        let document = apply_document(&request);
        assert_eq!(document.skipped_links, 2);
        assert_eq!(document.files_scanned, 0, "nothing outside the folder");
        assert!(document
            .warnings
            .iter()
            .any(|warning| warning.contains("not followed")));
        let json = serde_json::to_value(&document).expect("json");
        assert_eq!(json["skipped_links"], 2);

        std::fs::remove_dir_all(&dir).ok();
        std::fs::remove_dir_all(&outside).ok();
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 3: resumable batches through the CLI
    // -----------------------------------------------------------------------------------

    /// Runs the apply pass and returns the document it would have printed.
    fn apply_document(request: &RecoverRequest) -> RecoverDocument {
        let (keys, key_path, mut warnings) = gather_keys(request);
        let scan_root = request
            .scan_dir
            .clone()
            .unwrap_or_else(|| request.incident_dir.clone());
        let checkpoint_dir = request
            .checkpoint
            .clone()
            .or_else(|| request.output_dir.clone())
            .or_else(|| request.resume.then(|| scan_root.clone()));
        let (previous, notes) = match (&checkpoint_dir, request.resume) {
            (Some(dir), true) => RecoveryCheckpoint::load(&RecoveryCheckpoint::path_in(dir)),
            _ => (None, Vec::new()),
        };
        for note in notes {
            push_unique(&mut warnings, note);
        }
        let scan = scan_directory_resumable(
            &scan_root,
            &keys,
            &ScanOptions::default(),
            previous.as_ref(),
        )
        .expect("scan");
        // The same merge `run` does: the walk's own warnings (unreadable folders, links that
        // were not followed) belong in the document.
        warnings.extend(scan.warnings.iter().cloned());
        let applied = apply_scan_with_progress(
            &scan,
            &keys,
            &ApplyOptions {
                output_dir: request.output_dir.clone(),
                accept_probable: request.accept_probable,
                backup_dir: request.backup_dir.clone(),
                overwrite: request.overwrite,
                on_conflict: request.on_conflict,
                checkpoint_dir,
                resume: request.resume,
            },
            &mut |_| ProgressControl::Continue,
        );
        build_document(
            request,
            &scan,
            key_path.as_ref(),
            &Some(applied),
            &warnings,
            &scan_root.display().to_string(),
        )
    }

    #[test]
    fn a_second_run_with_resume_writes_nothing_and_reports_the_finished_files() {
        let (dir, files) = two_file_incident("resume-twice");
        let out = dir.join("out");
        let request = RecoverRequest {
            incident_dir: dir.clone(),
            output_dir: Some(out.clone()),
            resume: true,
            ..RecoverRequest::default()
        };
        assert_eq!(run(&request), EXIT_OK);
        let checkpoint_path = RecoveryCheckpoint::path_in(&out);
        assert!(
            checkpoint_path.is_file(),
            "an apply pass leaves a resume record"
        );

        let document = apply_document(&request);
        assert_eq!(document.written, 0, "nothing is written twice");
        assert_eq!(document.already_done, 2);
        assert!(document.resumed);
        assert_eq!(
            document.checkpoint_path.as_deref(),
            Some(checkpoint_path.to_string_lossy().as_ref())
        );
        assert!(document.files.iter().all(|file| file.already_recovered));
        assert!(document
            .warnings
            .iter()
            .any(|warning| warning.contains("already recovered")));

        // The same request through `run` is a success, not "nothing recoverable".
        assert_eq!(run(&request), EXIT_OK);
        // And no duplicate copy appeared beside the plaintexts.
        for file in &files {
            let suggested = blackwall_core::recover::suggested_name(file);
            assert!(out.join(&suggested).is_file());
            assert!(!out
                .join(format!(
                    "{}{}",
                    suggested,
                    blackwall_core::recover::RECOVERED_SUFFIX
                ))
                .exists());
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_recovered_file_that_is_gone_is_written_again_on_resume() {
        let (dir, files) = two_file_incident("resume-gone");
        let out = dir.join("out");
        let request = RecoverRequest {
            incident_dir: dir.clone(),
            output_dir: Some(out.clone()),
            resume: true,
            ..RecoverRequest::default()
        };
        assert_eq!(run(&request), EXIT_OK);

        // The user deleted one recovered file: the checkpoint's proof fails and exactly that
        // file is redone.
        let gone = out.join(blackwall_core::recover::suggested_name(&files[0]));
        assert!(gone.is_file());
        std::fs::remove_file(&gone).expect("delete");

        let document = apply_document(&request);
        assert_eq!(document.written, 1);
        assert_eq!(document.already_done, 1);
        assert!(gone.is_file(), "the deleted file is back");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_dry_run_never_writes_a_checkpoint_but_reads_one_when_resuming() {
        let (dir, _files) = two_file_incident("resume-dry");
        let out = dir.join("out");
        let mut request = RecoverRequest {
            incident_dir: dir.clone(),
            output_dir: Some(out.clone()),
            resume: true,
            dry_run: true,
            ..RecoverRequest::default()
        };

        // Nothing to preview and nothing written, on a folder with no checkpoint at all.
        assert_eq!(run(&request), EXIT_OK);
        assert!(
            !out.exists() && !RecoveryCheckpoint::path_in(&out).exists(),
            "a dry run writes nothing at all"
        );

        // Once a real apply pass has recorded two files, the resumed *preview* reports them
        // as done (it reads the checkpoint) and still writes nothing.
        request.dry_run = false;
        let (keys, _path, mut warnings) = gather_keys(&request);
        let scan = scan_directory(&dir, &keys, &ScanOptions::default()).expect("scan");
        let applied = apply_scan_with_progress(
            &scan,
            &keys,
            &ApplyOptions {
                output_dir: Some(out.clone()),
                checkpoint_dir: Some(out.clone()),
                resume: true,
                ..ApplyOptions::default()
            },
            &mut |_| ProgressControl::Continue,
        );
        assert_eq!(applied.recovered.len(), 2);
        let document = build_document(
            &request,
            &scan,
            None,
            &Some(applied),
            &warnings,
            &dir.display().to_string(),
        );
        assert_eq!(document.written, 2);
        warnings.clear();

        request.dry_run = true;
        let (keys, _, notes) = gather_keys(&request);
        warnings.extend(notes);
        let (previous, checkpoint_notes) =
            RecoveryCheckpoint::load(&RecoveryCheckpoint::path_in(&out));
        warnings.extend(checkpoint_notes);
        let scan =
            scan_directory_resumable(&dir, &keys, &ScanOptions::default(), previous.as_ref())
                .expect("scan");
        assert_eq!(
            scan.already_recovered(),
            2,
            "the preview knows what is done"
        );
        let document = build_document(
            &request,
            &scan,
            None,
            &None,
            &warnings,
            &dir.display().to_string(),
        );
        assert_eq!(document.already_done, 2);
        assert!(document.resumed);
        assert_eq!(document.written, 0);
        assert!(document.files.iter().all(|file| file.already_recovered));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_corrupt_checkpoint_does_not_stop_the_batch() {
        let (dir, _files) = two_file_incident("resume-broken");
        let out = dir.join("out");
        std::fs::create_dir_all(&out).expect("out");
        std::fs::write(RecoveryCheckpoint::path_in(&out), b"{ truncated").expect("write");
        let request = RecoverRequest {
            incident_dir: dir.clone(),
            output_dir: Some(out.clone()),
            resume: true,
            ..RecoverRequest::default()
        };
        let document = apply_document(&request);
        assert_eq!(document.written, 2, "every file is rewritten");
        assert!(!document.failed > 0);
        assert!(document
            .warnings
            .iter()
            .any(|warning| warning.contains("could not be parsed")));
        assert_eq!(document.already_present, 0, "the first pass had work to do");

        // A second run finds the plaintexts already in place: it writes nothing, and that is
        // a success ("your files are there"), not "nothing was recoverable".
        assert_eq!(run(&request), EXIT_OK);
        std::fs::remove_dir_all(&dir).ok();
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 11: conflict handling in the document
    // -----------------------------------------------------------------------------------

    #[test]
    fn the_document_names_the_conflict_policy_and_counts_what_it_did() {
        let (dir, _files) = two_file_incident("conflict-doc");
        let out = dir.join("out");
        std::fs::create_dir_all(&out).expect("out");
        // One own name taken by the user's own newer copy, one free.
        std::fs::write(out.join("report.docx"), b"a newer draft the user owns").expect("write");

        let request = RecoverRequest {
            incident_dir: dir.clone(),
            output_dir: Some(out.clone()),
            ..RecoverRequest::default()
        };
        let document = apply_document(&request);

        assert_eq!(
            document.on_conflict, "rename",
            "the default is said out loud"
        );
        assert_eq!(document.written, 2);
        assert_eq!(document.renamed, 1, "one file needed a new name");
        assert_eq!(document.overwritten, 0);
        assert_eq!(document.conflict_skipped, 0);
        assert_eq!(
            std::fs::read(out.join("report.docx")).expect("read"),
            b"a newer draft the user owns",
            "the user's own file is untouched"
        );
        let renamed = document
            .files
            .iter()
            .find(|file| file.path.ends_with("report.docx.locked"))
            .expect("the renamed file is listed");
        assert_eq!(renamed.conflict, Some("renamed"));
        assert!(renamed
            .output_path
            .as_deref()
            .is_some_and(|path| path.ends_with("report (recovered 1).docx")));
        let plain = document
            .files
            .iter()
            .find(|file| file.path.ends_with("budget.xlsx.locked"))
            .expect("the plain file is listed");
        assert_eq!(plain.conflict, None, "a free name is not a conflict");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_document_reports_a_skip_and_exits_ok_when_nothing_was_written() {
        let (dir, _files) = two_file_incident("conflict-skip-doc");
        let out = dir.join("out");
        std::fs::create_dir_all(&out).expect("out");
        std::fs::write(out.join("report.docx"), b"a newer draft").expect("write");
        std::fs::write(out.join("budget.xlsx"), b"another newer draft").expect("write");

        let request = RecoverRequest {
            incident_dir: dir.clone(),
            output_dir: Some(out.clone()),
            on_conflict: Some(ConflictPolicy::Skip),
            ..RecoverRequest::default()
        };
        let document = apply_document(&request);
        assert_eq!(document.on_conflict, "skip");
        assert_eq!(document.written, 0);
        assert_eq!(document.conflict_skipped, 2);
        assert!(
            document
                .warnings
                .iter()
                .filter(|warning| warning.contains("--on-conflict skip"))
                .count()
                == 2,
            "each skip is in the warnings: {:?}",
            document.warnings
        );
        assert_eq!(
            std::fs::read(out.join("report.docx")).expect("read"),
            b"a newer draft"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_document_serialises_the_conflict_fields() {
        let (dir, _files) = two_file_incident("conflict-json");
        let out = dir.join("out");
        std::fs::create_dir_all(&out).expect("out");
        std::fs::write(out.join("report.docx"), b"a newer draft").expect("write");
        let request = RecoverRequest {
            incident_dir: dir.clone(),
            output_dir: Some(out.clone()),
            ..RecoverRequest::default()
        };
        let document = apply_document(&request);
        let json: serde_json::Value =
            serde_json::from_str(&serde_json::to_string(&document).expect("serialise"))
                .expect("json");
        assert_eq!(json["on_conflict"], "rename");
        assert_eq!(json["renamed"], 1);
        assert_eq!(json["overwritten"], 0);
        assert_eq!(json["conflict_skipped"], 0);
        let files = json["files"].as_array().expect("files");
        assert_eq!(
            files
                .iter()
                .filter(|file| file.get("conflict").is_some())
                .count(),
            1,
            "only the file that had to be renamed carries the field"
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}
