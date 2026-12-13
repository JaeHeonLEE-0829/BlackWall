//! Tab 2 — the extracted-key recovery wizard.
//!
//! The service extracts AES key candidates from a frozen process's memory and writes them to
//! `key_candidates.json` inside the incident folder (Phase 3 M3). This tab is the human end of
//! that pipeline:
//!
//! ```text
//! 사건 폴더  ──▶  blackwall-svc --recover <DIR> [--recover-scan <DIR>] --dry-run --json
//!                        │  files[{status: VERIFIED|PROBABLE|UNMATCHED, key_index, …}]
//!                        ▼
//!                  RecoverView  ── 미리보기 (체크박스) ──▶  선택 파일 복구 실행
//!                        │                                      │
//!                        └── key_candidates.json (키 미리보기)   └─ --recover-only <각 파일> --json
//! ```
//!
//! Two rules shape the view model:
//!
//! * **A dry run is the default.** The tab shows what *would* be written; the apply button is
//!   disabled until a preview exists, and it sends only the files the user left ticked.
//! * **The original `.locked` file is never moved or deleted by this tab.** The recovered
//!   plaintext goes to `%LOCALAPPDATA%\BlackWall\Recovered\<incident>` and the encrypted
//!   original stays where the ransomware left it, so a bad guess cannot destroy evidence.
//!
//! Everything is plain data: `render_text()` is what `--print-recover` prints and what the
//! unit tests assert, `draw()` only paints it.

#![cfg_attr(not(windows), allow(dead_code))]

use std::path::{Path, PathBuf};

use serde_json::Value;

use blackwall_core::recover::ConflictPolicy;

use super::incident::{bytes_label, INCIDENT_FILE};
use super::{ActionButton, Badge, DashboardAction, Tone};
use crate::model::image_name;

/// File the service writes the candidate keys into (`artifacts::KEY_CANDIDATES_FILE`).
pub const KEY_CANDIDATES_FILE: &str = "key_candidates.json";
/// Resume checkpoint the service keeps in the output folder (`recover::CHECKPOINT_FILE`).
pub const CHECKPOINT_FILE: &str = "recover_checkpoint.json";
/// Stop file the wizard creates when the user presses `[복구 중단]`.
///
/// The batch is a *child process*, so the wizard cannot call into it. A file is the smallest
/// protocol that works across the process boundary and across Windows/UNIX: the child checks
/// the path between files, saves its checkpoint and stops (`--stop-file`, KH-075).
pub const STOP_FLAG_FILE: &str = "recover_stop.flag";
/// Tab title.
pub const TITLE: &str = "추출 키 복구 위저드";

/// Where a wizard run stands, as far as the buttons and the header go.
///
/// The recovery tab has two long-running states (a preview and an apply pass) and one
/// interruption path, and each of them enables a different button. Keeping that as an enum
/// rather than three booleans is what lets the tests say "a stopped batch offers resume" and
/// mean exactly one thing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RecoverStage {
    /// Nothing has run yet.
    #[default]
    Idle,
    /// A dry run is in flight.
    Previewing,
    /// An apply pass is in flight.
    Applying,
    /// The user pressed `[복구 중단]`; the child has not finished the boundary yet.
    Stopping,
    /// The last run stopped early on request; the work that is left is resumable.
    Stopped,
    /// The last run produced a document.
    Finished,
    /// The last run failed (or the child produced nothing usable).
    Failed,
}

impl RecoverStage {
    /// Stable name for `--print-recover` and the tests.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::Previewing => "previewing",
            Self::Applying => "applying",
            Self::Stopping => "stopping",
            Self::Stopped => "stopped",
            Self::Finished => "finished",
            Self::Failed => "failed",
        }
    }

    /// `true` while a child process is (or should be) running.
    pub const fn running(self) -> bool {
        matches!(self, Self::Previewing | Self::Applying | Self::Stopping)
    }

    /// `true` when the stop button belongs on the bar.
    pub const fn can_stop(self) -> bool {
        matches!(self, Self::Previewing | Self::Applying)
    }
}

/// One `blackwall-svc --recover` invocation the wizard can make.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoverRequestModel {
    /// Incident/quarantine folder holding `key_candidates.json`.
    pub incident_dir: PathBuf,
    /// Folder holding the encrypted files (defaults to the incident folder).
    pub scan_dir: Option<PathBuf>,
    /// Report only; write nothing.
    pub dry_run: bool,
    /// Where the plaintext goes.
    pub output_dir: Option<PathBuf>,
    /// Act only on these encrypted files (empty = everything the scan finds).
    pub only: Vec<PathBuf>,
    /// Ask the service to skip files a previous run already finished (a dry run reads the
    /// checkpoint, but never writes one).
    pub resume: bool,
    /// File whose appearance stops the batch between files (`--stop-file`).
    pub stop_file: Option<PathBuf>,
    /// What to do when the plaintext's own name is already taken (`--on-conflict`).
    ///
    /// Carried on the request even for a dry run: the service echoes the policy it would
    /// use, which is how `--print-recover` and the Windows smoke test see that the choice on
    /// screen is the choice that reaches the child process.
    pub on_conflict: ConflictPolicy,
}

impl RecoverRequestModel {
    /// The argument vector for `blackwall-svc`.
    pub fn args(&self) -> Vec<String> {
        let mut args = vec![
            "--recover".to_string(),
            self.incident_dir.display().to_string(),
            "--json".to_string(),
        ];
        if self.dry_run {
            args.push("--dry-run".to_string());
        }
        if let Some(scan) = &self.scan_dir {
            args.push("--recover-scan".to_string());
            args.push(scan.display().to_string());
        }
        if let Some(output) = &self.output_dir {
            args.push("--recover-output".to_string());
            args.push(output.display().to_string());
        }
        for path in &self.only {
            args.push("--recover-only".to_string());
            args.push(path.display().to_string());
        }
        if self.resume {
            args.push("--resume".to_string());
        }
        if let Some(stop) = &self.stop_file {
            args.push("--stop-file".to_string());
            args.push(stop.display().to_string());
        }
        // Always explicit, even for the default: the flag in the argument vector is the
        // evidence that the radio button on screen reached the process that writes files.
        args.push("--on-conflict".to_string());
        args.push(self.on_conflict.name().to_string());
        args
    }

    /// Where the service keeps this run's resume checkpoint.
    ///
    /// The wizard polls this file while the child runs: it is the only live progress the
    /// tray can read without a streaming pipe, and it is written by the same process that
    /// does the work (so it cannot disagree with the result).
    pub fn checkpoint_path(&self) -> Option<PathBuf> {
        if self.dry_run {
            return None;
        }
        let output = self.output_dir.clone()?;
        Some(output.join(CHECKPOINT_FILE))
    }
}

/// One candidate AES key, as far as the wizard shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyRow {
    /// Position in `key_candidates.json`.
    pub index: usize,
    /// Variant name (`AES-256`).
    pub variant: String,
    /// Key length in bits (128/192/256).
    pub bits: usize,
    /// Expanded key-schedule length in bytes.
    pub schedule_bytes: usize,
    /// `4a9f…c812` — the ends of the key, never the whole secret in a screenshot.
    pub preview: String,
    /// How many of the listed files this key verifies.
    pub verified_files: usize,
}

impl KeyRow {
    /// `AES-256 라운드 키 (240B)` — the label above the key preview.
    pub fn title(&self) -> String {
        if self.schedule_bytes > 0 {
            format!("{} 라운드 키 ({}B)", self.variant, self.schedule_bytes)
        } else {
            format!("{} 키", self.variant)
        }
    }

    /// Confidence line: only a digest match counts as verified.
    pub fn confidence(&self) -> String {
        if self.verified_files > 0 {
            format!(
                "검증 {}건 (BWLK 컨테이너 다이제스트 일치)",
                self.verified_files
            )
        } else {
            "이 키로 검증된 파일 없음".to_string()
        }
    }
}

/// One encrypted file in the preview list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoverFileRow {
    /// Full path as the service reported it.
    pub path: String,
    /// File name (or the suggested plaintext name after an apply).
    pub name: String,
    /// Plaintext (or encrypted) size.
    pub bytes: u64,
    /// `1.4 MB`.
    pub size_label: String,
    /// `VERIFIED` / `PROBABLE` / `UNMATCHED`.
    pub status: String,
    /// Outcome pill (`복구 가능` / `추정` / `복구 불가`).
    pub badge: Badge,
    /// How the plaintext was produced, plus the recognised magic.
    pub detail: String,
    /// `true` when the user wants this file recovered.
    pub selected: bool,
    /// Candidate key that opened it, when one did.
    pub key_index: Option<usize>,
    /// Where the plaintext was written, after an apply.
    pub output_path: Option<String>,
}

impl RecoverFileRow {
    /// `true` when a digest proved the plaintext.
    pub fn verified(&self) -> bool {
        self.status == "VERIFIED"
    }
}

/// Live progress of an apply pass, read from the service's resume checkpoint.
///
/// The wizard cannot parse the child's stdout until it exits, so progress comes from the
/// checkpoint file the child rewrites after every finished file. That is what lets the
/// window show "12 / 40 …" while a large folder is being recovered, and it never blocks the
/// frame: the file is small and belongs to the app's own output folder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoverProgress {
    /// Files finished so far.
    pub done: usize,
    /// Files the batch was asked to handle.
    pub total: usize,
    /// `true` when the checkpoint says the batch ran to the end.
    pub complete: bool,
}

impl RecoverProgress {
    /// `30%` (0 when the total is unknown).
    pub fn percent(&self) -> usize {
        (self.done * 100)
            .checked_div(self.total)
            .unwrap_or(0)
            .min(100)
    }

    /// `진행 12/40 (30%)`.
    pub fn line(&self) -> String {
        format!("진행 {}/{} ({}%)", self.done, self.total, self.percent())
    }
}

/// Tab 2's view model.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoverView {
    /// Tab title.
    pub title: String,
    /// Incident folder input (the user can edit it in the window).
    pub incident_dir: String,
    /// Optional scan folder input.
    pub scan_dir: String,
    /// Where the plaintext will be written.
    pub output_dir: String,
    /// Where `scan_dir` came from (`사건 기록`, `문서 폴더`, `직접 입력`) — shown under the field.
    pub scan_note: String,
    /// `true` when `scan_dir` was filled by the wizard and may be replaced when the incident
    /// folder changes; `false` once the user typed one.
    pub scan_auto: bool,
    /// `true` once a run has produced a document.
    pub loaded: bool,
    /// The last run wrote nothing.
    pub dry_run: bool,
    /// The next run is an apply pass.
    pub applying: bool,
    /// One-line result header (`복구 가능 3건 · 손상 0건`).
    pub summary: String,
    /// Files the service examined.
    pub files_scanned: usize,
    /// Verified files.
    pub verified: usize,
    /// Probable files.
    pub probable: usize,
    /// Files no key could open.
    pub unmatched: usize,
    /// Files written by the last apply.
    pub written: usize,
    /// Files written under a new name because their own name was taken (`--on-conflict
    /// rename`, the default).
    pub renamed: usize,
    /// Files left alone because their own name was taken (`--on-conflict skip`).
    pub conflict_skipped: usize,
    /// Files whose plaintext was already on disk with the same bytes, so nothing was written.
    pub already_present: usize,
    /// What to do when the plaintext's own name is already taken.
    ///
    /// The user's choice, not the last run's: it is what the *next* run will do, and the radio
    /// buttons exist so it is never a hidden default.
    pub on_conflict: ConflictPolicy,
    /// The policy the service reported it actually ran with (the document's echo).
    ///
    /// Kept apart from [`Self::on_conflict`] so a run started with `skip` still says `skip`
    /// after the user has moved the radio to `overwrite` for the next one.
    pub applied_policy: Option<String>,
    /// Files that could not be read or written (each row says why).
    pub failed: usize,
    /// Candidate keys the service tried.
    pub key_candidates: usize,
    /// Candidate keys with a masked preview.
    pub keys: Vec<KeyRow>,
    /// Encrypted files.
    pub files: Vec<RecoverFileRow>,
    /// Caveats the service reported.
    pub warnings: Vec<String>,
    /// Failure of the last run, when it failed.
    pub error: Option<String>,
    /// How long the last run took (`0.4s`).
    pub elapsed: String,
    /// Files a previous run had already recovered (proved by digest).
    pub already_done: usize,
    /// Links (symbolic links, junctions, mount points) the scan refused to follow.
    ///
    /// Reported as a calm number rather than an alarm: skipping a link is the correct
    /// behaviour (it can point at another disk or back at the folder itself), and the user
    /// only needs to know that some files were deliberately left out (hardening wave 8).
    pub skipped_links: usize,
    /// `true` when the last run trusted (and re-verified) a resume checkpoint.
    pub resumed: bool,
    /// The checkpoint file the last run used.
    pub checkpoint: Option<String>,
    /// Live progress while an apply pass is running (read from the checkpoint).
    pub progress: Option<RecoverProgress>,
    /// Where the current run stands (drives the buttons and the header).
    pub stage: RecoverStage,
    /// The stop file this run watches, once one was requested.
    pub stop_file: Option<String>,
    /// `true` when the last run stopped early on the user's request.
    pub stopped: bool,
    /// Files the last run has not handled yet (from its document or the checkpoint).
    pub pending: usize,
    /// Buttons, in draw order.
    pub buttons: Vec<ActionButton>,
}

impl Default for RecoverView {
    fn default() -> Self {
        Self::new()
    }
}

impl RecoverView {
    /// An empty wizard, waiting for an incident folder.
    pub fn new() -> Self {
        let mut view = Self {
            title: TITLE.to_string(),
            incident_dir: String::new(),
            scan_dir: String::new(),
            output_dir: String::new(),
            scan_note: String::new(),
            scan_auto: true,
            loaded: false,
            dry_run: true,
            applying: false,
            summary: "사건 폴더를 지정하면 추출 키로 열 수 있는 파일을 확인합니다.".to_string(),
            files_scanned: 0,
            verified: 0,
            probable: 0,
            unmatched: 0,
            written: 0,
            renamed: 0,
            conflict_skipped: 0,
            already_present: 0,
            on_conflict: ConflictPolicy::Rename,
            applied_policy: None,
            failed: 0,
            key_candidates: 0,
            keys: Vec::new(),
            files: Vec::new(),
            warnings: Vec::new(),
            error: None,
            elapsed: String::new(),
            already_done: 0,
            skipped_links: 0,
            resumed: false,
            checkpoint: None,
            progress: None,
            stage: RecoverStage::Idle,
            stop_file: None,
            stopped: false,
            pending: 0,
            buttons: Vec::new(),
        };
        view.rebuild_buttons();
        view
    }

    /// Points the wizard at an incident folder (used by `[추출 키로 파일 복구 →]`).
    ///
    /// The target folder is filled here too: the quarantine folder holds the keys, not the
    /// encrypted documents, and asking a panicking user to type the path of their own
    /// documents is how the wizard ends up unused (see [`super::hint`]). A folder the user
    /// typed themselves is never replaced.
    pub fn set_incident(&mut self, dir: &str) {
        if self.incident_dir == dir {
            return;
        }
        self.incident_dir = dir.to_string();
        self.retarget();
    }

    /// Fills the target folder from `incident.json` or the user's known document folders.
    ///
    /// Called when the incident folder changes, and only when the field is empty or still
    /// holds the wizard's own suggestion.
    pub fn autofill_scan_dir(&mut self) {
        if !self.scan_dir.trim().is_empty() && !self.scan_auto {
            return;
        }
        let incident = self.incident_dir.trim();
        if incident.is_empty() {
            return;
        }
        let environment = super::hint::Environment::current();
        self.autofill_scan_dir_with(&environment);
    }

    /// [`Self::autofill_scan_dir`] with an injected environment (Linux unit tests).
    pub fn autofill_scan_dir_with(&mut self, environment: &super::hint::Environment) {
        let incident = self.incident_dir.trim();
        if incident.is_empty() || (!self.scan_dir.trim().is_empty() && !self.scan_auto) {
            return;
        }
        let roots = super::hint::scan_roots_from_incident(Path::new(incident));
        let hint = super::hint::scan_hint(&roots, environment);
        self.scan_note = hint.reason;
        self.scan_auto = true;
        if let Some(path) = hint.path {
            self.scan_dir = path.display().to_string();
        }
    }

    /// Forgets a previous run and recomputes the output folder from the current input.
    ///
    /// Called whenever the user edits a path in the window: showing yesterday's file list
    /// under a new folder name would invite pressing apply for the wrong incident.
    pub fn retarget(&mut self) {
        let incident = self.incident_dir.trim();
        self.output_dir = if incident.is_empty() {
            String::new()
        } else {
            default_output_dir(Path::new(incident))
                .display()
                .to_string()
        };
        self.loaded = false;
        self.applying = false;
        self.stage = RecoverStage::Idle;
        self.stopped = false;
        self.pending = 0;
        self.progress = None;
        self.files.clear();
        self.keys.clear();
        self.written = 0;
        self.renamed = 0;
        self.conflict_skipped = 0;
        self.already_present = 0;
        self.applied_policy = None;
        self.failed = 0;
        self.verified = 0;
        self.probable = 0;
        self.unmatched = 0;
        self.files_scanned = 0;
        self.skipped_links = 0;
        self.summary = "사건 폴더를 지정하면 추출 키로 열 수 있는 파일을 확인합니다.".to_string();
        self.error = None;
        self.autofill_scan_dir();
        self.rebuild_buttons();
    }

    /// Builder form of [`Self::set_incident`] (used by the headless runner).
    pub fn with_incident(mut self, dir: &str) -> Self {
        self.set_incident(dir);
        self
    }

    /// Builder form of the scan-folder override.
    pub fn with_scan_dir(mut self, dir: &str) -> Self {
        self.scan_dir = dir.to_string();
        self.scan_auto = false;
        self.scan_note = "사용자가 지정한 대상 폴더".to_string();
        self
    }

    /// Chooses what a taken name means for the next run (`--on-conflict`).
    ///
    /// Nothing is invalidated on purpose: a dry run writes nothing, so the preview the user
    /// is looking at stays valid, and pressing `[선택 파일 복구 실행]` afterwards simply uses
    /// the new answer.
    pub fn set_on_conflict(&mut self, policy: ConflictPolicy) {
        self.on_conflict = policy;
        self.rebuild_buttons();
    }

    /// Builder form of [`Self::set_on_conflict`].
    pub fn with_on_conflict(mut self, policy: ConflictPolicy) -> Self {
        self.set_on_conflict(policy);
        self
    }

    /// One sentence about the chosen collision policy (the hint under the radio group).
    pub fn conflict_hint(&self) -> String {
        match self.on_conflict {
            ConflictPolicy::Rename => {
                "기존 파일은 그대로 두고 `이름 (recovered 1).확장자`로 나란히 저장합니다."
                    .to_string()
            }
            ConflictPolicy::Skip => {
                "이름이 이미 있으면 그 파일은 건너뜁니다 (기존 파일을 건드리지 않음).".to_string()
            }
            ConflictPolicy::Overwrite => {
                "이름이 이미 있으면 기존 파일을 교체합니다 — 되돌릴 수 없습니다.".to_string()
            }
        }
    }

    /// Marks the next run as an apply pass (or back to a preview).
    pub fn set_applying(&mut self, applying: bool) {
        self.applying = applying;
        self.rebuild_buttons();
    }

    /// The request for the next run, or `None` when no incident folder is set.
    pub fn request(&self, apply: bool) -> Option<RecoverRequestModel> {
        let incident = self.incident_dir.trim();
        if incident.is_empty() {
            return None;
        }
        let incident_dir = PathBuf::from(incident);
        let scan_dir = {
            let scan = self.scan_dir.trim();
            if scan.is_empty() {
                None
            } else {
                Some(PathBuf::from(scan))
            }
        };
        let output_dir = {
            let output = self.output_dir.trim();
            if output.is_empty() {
                Some(default_output_dir(&incident_dir))
            } else {
                Some(PathBuf::from(output))
            }
        };
        let only = if apply {
            self.files
                .iter()
                .filter(|file| file.selected && file.verified())
                .map(|file| PathBuf::from(&file.path))
                .collect()
        } else {
            Vec::new()
        };
        Some(RecoverRequestModel {
            incident_dir,
            scan_dir,
            dry_run: !apply,
            output_dir,
            only,
            // Both passes offer to resume: after an interrupted batch the *preview* must
            // show what is left instead of listing work that is already on disk.
            resume: true,
            // Only an apply pass can be stopped: a preview writes nothing, and the stop file
            // would be a promise the dry run cannot keep.
            stop_file: if apply { self.stop_flag_path() } else { None },
            on_conflict: self.on_conflict,
        })
    }

    /// How many ticked files can actually be written.
    pub fn selected_verified(&self) -> usize {
        self.files
            .iter()
            .filter(|file| file.selected && file.verified())
            .count()
    }

    /// Folds one `--recover --json` document into the view.
    pub fn apply_document(&mut self, document: &Value, elapsed: String, applied: bool) {
        self.loaded = true;
        self.dry_run = !applied;
        self.elapsed = elapsed;
        self.error = None;

        // Keep the folder the user pointed at: the document echoes it, but on a copied
        // incident folder the typed path is the one that still exists.
        let local_dir = self.incident_dir.clone();
        if let Some(echoed) = text(document, "incident_dir") {
            self.incident_dir = echoed;
        }
        if let Some(scan) = text(document, "scan_dir") {
            // The service echoes the incident folder when no scan folder was given; only
            // show the field when it differs (the mockup has one path field, not two).
            self.scan_dir = if scan == self.incident_dir {
                String::new()
            } else {
                scan
            };
        }
        if let Some(output) = text(document, "output_dir") {
            self.output_dir = output;
        }

        self.files_scanned = number(document, "files_scanned");
        self.verified = number(document, "verified");
        self.probable = number(document, "probable");
        self.unmatched = number(document, "unmatched");
        self.written = number(document, "written");
        self.renamed = number(document, "renamed");
        self.conflict_skipped = number(document, "conflict_skipped");
        self.already_present = number(document, "already_present");
        // The policy the child actually ran with. `None` for documents written before the
        // flag existed (an older installed service), which is why the field is optional.
        self.applied_policy = text(document, "on_conflict").filter(|value| !value.is_empty());
        self.failed = number(document, "failed");
        self.key_candidates = number(document, "key_candidates");
        self.already_done = number(document, "already_done");
        self.skipped_links = number(document, "skipped_links");
        self.resumed = document
            .get("resumed")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        self.checkpoint = text(document, "checkpoint_path");
        self.progress = None;
        // A document can be the end of a batch the user stopped: it says `stopped: true`,
        // and the tab then offers resume instead of pretending the work is finished.
        self.stopped = document
            .get("stopped")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        self.stage = if self.stopped {
            RecoverStage::Stopped
        } else {
            RecoverStage::Finished
        };
        self.pending = self.remaining_count();

        let previous: Vec<(String, bool)> = self
            .files
            .iter()
            .map(|file| (file.path.clone(), file.selected))
            .collect();
        self.files = document
            .get("files")
            .and_then(Value::as_array)
            .map(|files| {
                files
                    .iter()
                    .map(|file| {
                        let path = text(file, "path").unwrap_or_default();
                        let error = text(file, "error").filter(|error| !error.is_empty());
                        let status = if error.is_some() {
                            "ERROR".to_string()
                        } else {
                            text(file, "status").unwrap_or_else(|| "UNMATCHED".to_string())
                        };
                        let verified = status == "VERIFIED";
                        let selected = previous
                            .iter()
                            .find(|(known, _)| *known == path)
                            .map(|(_, selected)| *selected)
                            .unwrap_or(verified);
                        RecoverFileRow {
                            name: text(file, "suggested_name")
                                .filter(|name| !name.is_empty())
                                .unwrap_or_else(|| image_name(&path)),
                            size_label: bytes_label(
                                number_raw(file, "plaintext_bytes")
                                    .max(number_raw(file, "encrypted_bytes")),
                            ),
                            bytes: number_raw(file, "plaintext_bytes")
                                .max(number_raw(file, "encrypted_bytes")),
                            badge: badge_for(&status),
                            detail: match &error {
                                Some(error) => format!("{error} — {}", file_detail(file)),
                                None => file_detail(file),
                            },
                            selected,
                            key_index: file
                                .get("key_index")
                                .and_then(Value::as_u64)
                                .map(|index| index as usize),
                            output_path: text(file, "output_path"),
                            status,
                            path,
                        }
                    })
                    .collect()
            })
            .unwrap_or_default();

        self.warnings = document
            .get("warnings")
            .and_then(Value::as_array)
            .map(|warnings| {
                warnings
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default();

        self.keys = self.read_keys(document, &local_dir);
        self.summary = self.summary_line_for_run();
        self.rebuild_buttons();
    }
    /// Folds one resume checkpoint into live progress (called while the child runs).
    ///
    /// A checkpoint that is missing, half-written (the service writes `tmp` → rename, so
    /// this should not happen) or from another schema is simply ignored: progress is
    /// decoration until the document arrives.
    pub fn apply_progress_document(&mut self, document: &Value) {
        if document
            .get("schema_version")
            .and_then(Value::as_u64)
            .is_none()
        {
            return;
        }
        let entries = document
            .get("entries")
            .and_then(Value::as_array)
            .map(|entries| entries.len())
            .unwrap_or(0);
        let total = number(document, "files_total").max(entries);
        let complete = document
            .get("complete")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let progress = RecoverProgress {
            done: entries,
            total,
            complete,
        };
        // Only ever move forward: a stale read must not make the bar jump backwards.
        if self
            .progress
            .as_ref()
            .is_some_and(|current| current.done > progress.done)
        {
            return;
        }
        self.summary = if complete {
            format!("복구 완료 — {} (결과를 정리하는 중)", progress.line())
        } else if self.stage == RecoverStage::Stopping {
            format!("중단하는 중 — {} (파일 경계에서 멈춥니다)", progress.line())
        } else {
            format!("복구 중 — {}", progress.line())
        };
        self.progress = Some(progress);
    }

    /// Live progress line for the footer, when a batch is running.
    pub fn progress_line(&self) -> Option<String> {
        self.progress.as_ref().map(RecoverProgress::line)
    }

    /// Where this wizard's stop file lives (`<출력 폴더>/recover_stop.flag`).
    ///
    /// The output folder is the one place both processes can write: the child creates it,
    /// the user's profile owns it, and it is never a network share (the default output is
    /// `%LOCALAPPDATA%\BlackWall\Recovered`). `None` before an incident is chosen — there is
    /// nowhere to put the file, so there is nothing to stop either.
    pub fn stop_flag_path(&self) -> Option<PathBuf> {
        let output = self.output_dir.trim();
        if output.is_empty() {
            return None;
        }
        Some(PathBuf::from(output).join(STOP_FLAG_FILE))
    }

    /// Marks a run as started (the child is running on a worker thread).
    pub fn mark_running(&mut self, apply: bool) {
        self.stage = if apply {
            RecoverStage::Applying
        } else {
            RecoverStage::Previewing
        };
        self.applying = apply;
        self.stopped = false;
        self.error = None;
        self.progress = None;
        self.pending = 0;
        self.rebuild_buttons();
    }

    /// `[복구 중단]`: creates the file the running batch polls between files.
    ///
    /// Returns the path it wrote so the caller can hand it to the job, which will kill the
    /// child if the batch does not reach a file boundary in time (a wedged child, a locked
    /// file, or an older `blackwall-svc` that does not know `--stop-file`).
    ///
    /// The file is *created*, never truncated in place of the batch: a write failure is
    /// swallowed on purpose — the caller's kill fallback is the answer, and an error dialog
    /// over a stop button would be worse than a stop that is two seconds late.
    pub fn request_stop(&mut self) -> Option<PathBuf> {
        if !self.stage.can_stop() {
            return None;
        }
        let path = self.stop_flag_path()?;
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(&path, b"stop requested\n");
        self.stop_file = Some(path.display().to_string());
        self.stage = RecoverStage::Stopping;
        self.summary = "중단하는 중 — 처리 중인 파일을 마치고 멈춥니다.".to_string();
        self.rebuild_buttons();
        Some(path)
    }

    /// Removes the stop file this wizard wrote (before the next run starts).
    ///
    /// A stop file that outlived its run would make the *next* batch stop at its first file
    /// boundary, which looks exactly like a broken wizard. A crash can leave one behind, so
    /// the well-known path is cleaned too.
    pub fn clear_stop_flag(&mut self) {
        if let Some(path) = self.stop_file.take() {
            let _ = std::fs::remove_file(path);
        }
        if let Some(path) = self.stop_flag_path() {
            let _ = std::fs::remove_file(path);
        }
    }

    /// How many files the batch has finished (document first, else the checkpoint).
    pub fn done_count(&self) -> usize {
        let from_document = self.written + self.already_done;
        let from_checkpoint = self
            .progress
            .as_ref()
            .map(|progress| progress.done)
            .unwrap_or(0);
        from_document.max(from_checkpoint)
    }

    /// How many files are still to do.
    ///
    /// A stopped batch that produced its document can answer exactly (`files_scanned` minus
    /// what it finished); a batch that had to be killed can only answer from the checkpoint
    /// it left behind.
    pub fn remaining_count(&self) -> usize {
        if self.files_scanned > 0 {
            return self
                .files_scanned
                .saturating_sub(self.written + self.already_done);
        }
        self.progress
            .as_ref()
            .map(|progress| progress.total.saturating_sub(progress.done))
            .unwrap_or(0)
    }

    /// Records a deliberate stop: what is done, what is left, and the resume button.
    pub fn mark_stopped(&mut self) {
        self.stage = RecoverStage::Stopped;
        self.stopped = true;
        self.applying = false;
        self.pending = self.remaining_count();
        self.summary = self.stop_summary();
        self.rebuild_buttons();
    }

    /// `중단됨 — 완료 12건 · 남은 28건 … 중단해도 이어서 복구할 수 있습니다.`
    pub fn stop_summary(&self) -> String {
        let done = self.done_count();
        let remaining = self.remaining_count();
        if remaining == 0 {
            format!("중단됨 — 완료 {done}건 · 남은 작업 없음 (원본 .locked 은 그대로입니다)")
        } else {
            format!(
                "중단됨 — 완료 {done}건 · 남은 {remaining}건 · [이어서 복구 (--resume)]로 계속할 수 있습니다"
            )
        }
    }

    /// `true` when the resume button belongs on the action bar.
    pub fn resume_available(&self) -> bool {
        self.stage == RecoverStage::Stopped
    }

    /// Reads a checkpoint file from disk (missing/huge/unparsable → `None`).
    ///
    /// The service writes `tmp` → rename after every file, so a reader either sees a whole
    /// checkpoint or the previous one; a 4 MiB cap keeps a corrupted or hostile file from
    /// being pulled into the UI thread.
    pub fn read_checkpoint(path: &Path) -> Option<Value> {
        let metadata = std::fs::metadata(path).ok()?;
        if metadata.len() > 4 * 1024 * 1024 {
            return None;
        }
        let text = std::fs::read_to_string(path).ok()?;
        serde_json::from_str(&text).ok()
    }

    /// Records a failed run.
    pub fn mark_failed(&mut self, error: String) {
        self.loaded = false;
        self.error = Some(error);
        self.stage = RecoverStage::Failed;
        self.stopped = false;
        self.applying = false;
        self.summary = "실행하지 못했습니다.".to_string();
        self.rebuild_buttons();
    }

    /// Builder form of [`Self::mark_failed`].
    pub fn failed(mut self, error: String) -> Self {
        self.mark_failed(error);
        self
    }

    /// One-line result header for the footer and the panel title.
    pub fn summary_line(&self) -> String {
        if let Some(error) = &self.error {
            return format!("복구 실행 실패: {error}");
        }
        if self.stage == RecoverStage::Stopping {
            return self.summary.clone();
        }
        if self.stopped {
            let mut line = self.stop_summary();
            if !self.elapsed.is_empty() {
                line.push_str(&format!(" ({})", self.elapsed));
            }
            return line;
        }
        if !self.loaded {
            return self.summary.clone();
        }
        let mut line = if self.dry_run {
            format!(
                "Dry-Run 미리보기 — 복구 가능 {}건 · 손상 {}건",
                self.verified + self.probable,
                self.unmatched
            )
        } else {
            format!(
                "복구 실행 — {}건 기록 · 검증 {}건",
                self.written, self.verified
            )
        };
        if !self.elapsed.is_empty() {
            line.push_str(&format!(" ({})", self.elapsed));
        }
        if self.failed > 0 {
            line.push_str(&format!(" · 실패 {}건", self.failed));
        }
        if self.already_done > 0 {
            // Said plainly: the user must be able to tell "nothing happened" from "nothing
            // needed to happen".
            line.push_str(&format!(
                " · 이전 실행에서 이미 복구됨 {}건",
                self.already_done
            ));
        }
        line.push_str(&self.conflict_tail());
        line
    }

    /// ` · 이름 바꿔 저장 2건 · 이름 충돌로 건너뜀 1건 · 이미 있음 1건`
    ///
    /// The three counts are separate facts and must not be folded into `written`: "복구 5건"
    /// with two of them replacing the user's own copies means something very different from
    /// five files landing under new names, and `skip` writes nothing at all.
    pub fn conflict_tail(&self) -> String {
        let mut tail = String::new();
        if self.renamed > 0 {
            tail.push_str(&format!(" · 이름 바꿔 저장 {}건", self.renamed));
        }
        if self.conflict_skipped > 0 {
            tail.push_str(&format!(
                " · 이름 충돌로 건너뜀 {}건",
                self.conflict_skipped
            ));
        }
        if self.already_present > 0 {
            tail.push_str(&format!(
                " · 이미 있음 {}건 (덮지 않음)",
                self.already_present
            ));
        }
        tail
    }

    /// Hint under the action bar (also what the mockup shows next to the buttons).
    pub fn hint_line(&self) -> Option<String> {
        if self.output_dir.is_empty() {
            return None;
        }
        Some(format!(
            "복구 위치: {} · 원본 .locked 유지 · SHA-256 무결성 자동 검증",
            self.output_dir
        ))
    }

    /// The calm one-liner about links the scan refused to follow.
    ///
    /// Wording matters: "건너뜀" plus the reason, never "위험" or "오류". A junction inside a
    /// document folder is normal (OneDrive, a second drive), and the user's next step is to
    /// know their files were not touched — not to worry.
    pub fn link_notice(&self) -> Option<String> {
        if self.skipped_links == 0 {
            return None;
        }
        Some(format!(
            "심볼릭 링크·정션 {}개는 안전하게 건너뜀 — 링크가 가리키는 다른 폴더의 파일은 \
             읽지도 쓰지도 않았습니다",
            self.skipped_links
        ))
    }

    /// Tab 2 as `--print-recover` prints it.
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("title={}\n", self.title));
        out.push_str(&format!("incident_dir={}\n", self.incident_dir));
        if !self.scan_dir.is_empty() {
            out.push_str(&format!("scan_dir={}\n", self.scan_dir));
        }
        if !self.scan_note.is_empty() {
            out.push_str(&format!("scan_note={}\n", super::one_line(&self.scan_note)));
        }
        out.push_str(&format!("scan_auto={}\n", self.scan_auto));
        if !self.output_dir.is_empty() {
            out.push_str(&format!("output_dir={}\n", self.output_dir));
        }
        out.push_str(&format!("loaded={}\n", self.loaded));
        out.push_str(&format!(
            "recover verified={} probable={} unmatched={} written={} failed={} files_scanned={} dry_run={} key_candidates={}\n",
            self.verified, self.probable, self.unmatched, self.written, self.failed,
            self.files_scanned, self.dry_run, self.key_candidates
        ));
        out.push_str(&format!(
            "recover already_done={} resumed={} checkpoint={}\n",
            self.already_done,
            self.resumed,
            super::one_line(self.checkpoint.as_deref().unwrap_or("-"))
        ));
        // The conflict policy appears twice on purpose: the choice on screen (`on_conflict`)
        // and the policy the service said it ran with (`on_conflict_applied`). They differ
        // only after the user changes the radio while looking at an older result — and a
        // report that hid that difference would let an apply pass use a policy nobody chose.
        out.push_str(&format!(
            "recover on_conflict={} label={} applied={} renamed={} conflict_skipped={} already_present={}\n",
            self.on_conflict.name(),
            super::one_line(conflict_label(self.on_conflict)),
            self.applied_policy.as_deref().unwrap_or("-"),
            self.renamed,
            self.conflict_skipped,
            self.already_present
        ));
        out.push_str(&format!("recover links skipped={}\n", self.skipped_links));
        if let Some(notice) = self.link_notice() {
            out.push_str(&format!("links_note={}\n", super::one_line(&notice)));
        }
        out.push_str(&format!(
            "progress={}\n",
            super::one_line(&self.progress_line().unwrap_or_else(|| "none".to_string()))
        ));
        out.push_str(&format!(
            "stage={} stopped={} resume_available={} pending={}\n",
            self.stage.name(),
            self.stopped,
            self.resume_available(),
            self.remaining_count()
        ));
        if let Some(stop) = &self.stop_file {
            out.push_str(&format!("stop_file={}\n", super::one_line(stop)));
        }
        out.push_str(&format!(
            "summary={}\n",
            super::one_line(&self.summary_line())
        ));
        for key in &self.keys {
            out.push_str(&format!(
                "key index={} variant={} bits={} schedule_bytes={} preview={} verified_files={}\n",
                key.index,
                key.variant,
                key.bits,
                key.schedule_bytes,
                key.preview,
                key.verified_files
            ));
        }
        for (index, file) in self.files.iter().enumerate() {
            out.push_str(&format!(
                "file index={index} status={} badge={} tone={} name={} bytes={} selected={}",
                file.status,
                file.badge.text,
                file.badge.tone.name(),
                super::one_line(&file.name),
                file.bytes,
                file.selected
            ));
            super::push_field(&mut out, "detail", Some(&file.detail));
            super::push_field(&mut out, "path", Some(&file.path));
            super::push_field(&mut out, "output_path", file.output_path.as_deref());
            out.push('\n');
        }
        if self.files.is_empty() {
            out.push_str("file none\n");
        }
        for warning in &self.warnings {
            out.push_str(&format!("warning={}\n", super::one_line(warning)));
        }
        for button in &self.buttons {
            out.push_str(&format!(
                "button id={} enabled={} label={}\n",
                button.id,
                button.enabled,
                super::one_line(&button.label)
            ));
        }
        super::push_field(&mut out, "error", self.error.as_deref());
        if out.ends_with(' ') {
            out.pop();
        }
        out
    }

    /// Reads the candidate keys next to the incident (`key_candidates.json`).
    fn read_keys(&self, document: &Value, local_dir: &str) -> Vec<KeyRow> {
        // The service reports the file it read; that path is the truth on Windows, but a test
        // (or a copied incident folder) may only have the local copy, so both are tried.
        let mut candidates: Vec<PathBuf> = text(document, "key_candidates_path")
            .map(PathBuf::from)
            .into_iter()
            .collect();
        for dir in [local_dir, self.incident_dir.as_str()] {
            if dir.trim().is_empty() {
                continue;
            }
            candidates.push(
                Path::new(dir)
                    .join(INCIDENT_FILE)
                    .with_file_name(KEY_CANDIDATES_FILE),
            );
        }
        let Some(raw) = candidates
            .iter()
            .filter_map(|path| std::fs::read_to_string(path).ok())
            .next()
        else {
            return Vec::new();
        };
        let Ok(document) = serde_json::from_str::<Value>(&raw) else {
            return Vec::new();
        };
        let candidates = document
            .get("candidates")
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default();
        candidates
            .iter()
            .enumerate()
            .map(|(index, candidate)| {
                let variant = text(candidate, "variant").unwrap_or_else(|| "AES".to_string());
                let bits = variant
                    .rsplit('-')
                    .next()
                    .and_then(|bits| bits.parse::<usize>().ok())
                    .or_else(|| Some(number(candidate, "key_len") * 8))
                    .unwrap_or(0usize);
                KeyRow {
                    index,
                    variant,
                    bits,
                    schedule_bytes: number(candidate, "schedule_len"),
                    preview: key_preview(text(candidate, "key_hex").as_deref().unwrap_or_default()),
                    verified_files: self
                        .files
                        .iter()
                        .filter(|file| file.verified() && file.key_index == Some(index))
                        .count(),
                }
            })
            .collect()
    }

    fn summary_line_for_run(&self) -> String {
        let mut tail = if self.failed > 0 {
            format!(" · 읽기/쓰기 실패 {}건 (해당 파일만 건너뜀)", self.failed)
        } else {
            String::new()
        };
        if self.already_done > 0 {
            tail.push_str(&format!(
                " · 이전 실행에서 이미 복구됨 {}건 (다시 쓰지 않음)",
                self.already_done
            ));
        }
        tail.push_str(&self.conflict_tail());
        if self.dry_run {
            format!(
                "복구 대상 암호화 파일 (Dry-Run 미리보기 완료 — 복구 가능 {}건 · 손상 {}건){tail}",
                self.verified + self.probable,
                self.unmatched
            )
        } else {
            format!(
                "복구 결과 — {}건 기록 · 원본 .locked 유지 · 검증 {}건{tail}",
                self.written, self.verified
            )
        }
    }

    fn rebuild_buttons(&mut self) {
        let has_incident = !self.incident_dir.trim().is_empty();
        let can_apply = self.loaded && self.selected_verified() > 0;
        let stage = self.stage;
        let mut buttons = Vec::with_capacity(4);

        // The stop button exists only while a batch runs: on every other screen a
        // `[복구 중단]` would be a button that cannot do anything.
        if stage.running() {
            let stopping = stage == RecoverStage::Stopping;
            buttons.push(ActionButton::new(
                "dashboard:recover_stop",
                if stopping {
                    "[중단하는 중…]".to_string()
                } else {
                    "[복구 중단]".to_string()
                },
                stage.can_stop(),
                DashboardAction::RecoverStop,
                Tone::Bad,
            ));
        }

        buttons.push(ActionButton::new(
            "dashboard:recover_preview",
            "[미리보기 (Dry-Run)]",
            has_incident && !stage.running(),
            DashboardAction::RecoverDryRun,
            Tone::Accent,
        ));

        if stage == RecoverStage::Stopped {
            // One press continues exactly the work the stop interrupted; `--resume` is
            // already in every request, so the button carries no hidden options.
            buttons.push(ActionButton::new(
                "dashboard:recover_resume",
                format!("[이어서 복구 (--resume)] 남은 {}건", self.remaining_count()),
                true,
                DashboardAction::RecoverResume,
                Tone::Good,
            ));
        } else {
            buttons.push(ActionButton::new(
                "dashboard:recover_apply",
                if stage == RecoverStage::Applying || stage == RecoverStage::Stopping {
                    "[복구 실행 중…]".to_string()
                } else {
                    format!("[선택 파일 복구 실행] {}건", self.selected_verified())
                },
                can_apply && !stage.running(),
                DashboardAction::RecoverApply,
                Tone::Good,
            ));
        }

        buttons.push(ActionButton::new(
            "dashboard:close",
            "[닫기]",
            true,
            DashboardAction::Close,
            Tone::Neutral,
        ));
        self.buttons = buttons;
    }
}

/// `이름 바꿔 저장 (안전)` — the Korean name of a collision policy.
///
/// The flag value comes from [`ConflictPolicy::name`] (one vocabulary shared with the service
/// CLI and the JSON document); only the wording the user reads is decided here.
pub fn conflict_label(policy: ConflictPolicy) -> &'static str {
    match policy {
        ConflictPolicy::Rename => "이름 바꿔 저장 (안전)",
        ConflictPolicy::Skip => "건너뛰기 (기존 파일 유지)",
        ConflictPolicy::Overwrite => "덮어쓰기 (기존 파일 교체)",
    }
}

/// The three choices in the order the radio group shows them: the safe one first.
pub const CONFLICT_CHOICES: [ConflictPolicy; 3] = [
    ConflictPolicy::Rename,
    ConflictPolicy::Skip,
    ConflictPolicy::Overwrite,
];

/// Outcome pill for one `--recover` status.
pub fn badge_for(status: &str) -> Badge {
    match status {
        "VERIFIED" => Badge::new("복구 가능", Tone::Good),
        "PROBABLE" => Badge::new("추정", Tone::Warn),
        "ERROR" => Badge::new("복구 실패", Tone::Bad),
        _ => Badge::new("복구 불가", Tone::Bad),
    }
}

/// `4a9f…c812` from a hex key: enough to tell two keys apart, not enough to leak one.
pub fn key_preview(hex: &str) -> String {
    let hex = hex.trim();
    if hex.len() <= 8 {
        return hex.to_string();
    }
    format!("{}…{}", &hex[..4], &hex[hex.len() - 4..])
}

/// Where recovered files go by default: the user's own profile, never ProgramData.
///
/// `%LOCALAPPDATA%\BlackWall\Recovered\<incident>` — a folder the unelevated tray may create,
/// next to the rest of what it writes (see [`crate::paths`]).
pub fn default_output_dir(incident: &Path) -> PathBuf {
    // Separator-agnostic on purpose: the folder name of a Windows path must still be found
    // when the unit tests run on Linux (KH-030).
    let name = super::file_safe(&image_name(&incident.to_string_lossy()));
    crate::paths::recovered_root().join(name)
}

fn file_detail(file: &Value) -> String {
    let method = match text(file, "method").as_deref() {
        Some("container") => "컨테이너 다이제스트 일치".to_string(),
        Some("raw_cbc") => "추정 CBC 레이아웃".to_string(),
        Some("raw_ctr") => "추정 CTR 레이아웃".to_string(),
        Some("none") | None => "키를 찾지 못함".to_string(),
        Some(other) => other.to_string(),
    };
    let mut detail = method;
    if let Some(magic) = text(file, "plaintext_magic") {
        if !magic.is_empty() {
            detail.push_str(&format!(" · 평문 {magic}"));
        }
    }
    if let Some(mode) = text(file, "mode") {
        detail.push_str(&format!(" · {mode}"));
    }
    if let Some(note) = text(file, "note") {
        detail.push_str(&format!(" · {note}"));
    }
    detail
}

fn text(document: &Value, key: &str) -> Option<String> {
    document
        .get(key)
        .and_then(Value::as_str)
        .map(str::to_string)
}

fn number(document: &Value, key: &str) -> usize {
    number_raw(document, key) as usize
}

fn number_raw(document: &Value, key: &str) -> u64 {
    document.get(key).and_then(Value::as_u64).unwrap_or(0)
}

/// Draws tab 2 (Windows only; the model above holds every rule).
#[cfg(windows)]
pub fn draw(ui: &mut eframe::egui::Ui, view: &mut RecoverView) {
    use eframe::egui::{self, Margin, RichText, Stroke};

    use crate::dashboard::{mix, rgb, theme, Tone};

    let panel =
        |ui: &mut eframe::egui::Ui, title: String, body: &mut dyn FnMut(&mut eframe::egui::Ui)| {
            egui::Frame::none()
                .fill(rgb(theme::PANEL))
                .stroke(Stroke::new(1.0_f32, rgb(theme::LINE)))
                .rounding(8.0)
                .inner_margin(Margin::same(12.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(title).size(13.0).color(rgb(theme::TEXT)));
                    ui.add_space(6.0);
                    body(ui);
                });
            ui.add_space(10.0);
        };

    // 1. Source: incident folder + the extracted key.
    panel(ui, "사건 폴더".to_string(), &mut |ui| {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("사건 폴더")
                    .size(12.0)
                    .color(rgb(theme::MUTED)),
            );
            ui.add(
                egui::TextEdit::singleline(&mut view.incident_dir)
                    .hint_text(r"C:\ProgramData\BlackWall\Quarantine\inc_…")
                    .desired_width(f32::INFINITY),
            );
        });
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("대상 폴더")
                    .size(12.0)
                    .color(rgb(theme::MUTED)),
            );
            let typed_before = view.scan_dir.clone();
            ui.add(
                egui::TextEdit::singleline(&mut view.scan_dir)
                    .hint_text("암호화 파일이 있는 폴더 (비우면 사건 폴더)")
                    .desired_width(f32::INFINITY),
            );
            if view.scan_dir != typed_before {
                // Typed by hand from here on: the wizard must not overwrite it next time
                // the incident folder changes.
                view.scan_auto = false;
                view.scan_note = "사용자가 지정한 대상 폴더".to_string();
            }
        });
        if !view.scan_note.is_empty() {
            ui.label(
                RichText::new(format!("↳ {}", view.scan_note))
                    .size(11.5)
                    .color(rgb(theme::MUTED)),
            );
        }

        // 1b. What a taken name means. A radio group, not a dropdown: three options that
        // differ in what can be destroyed all fit on one line, and "the safe one is already
        // chosen" is visible without opening anything.
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("이름 충돌 시")
                    .size(12.0)
                    .color(rgb(theme::MUTED)),
            );
            for policy in CONFLICT_CHOICES {
                // Changing the answer while a batch is running would only affect the *next*
                // run, so the control is held still until the child is gone.
                ui.add_enabled_ui(!view.stage.running(), |ui| {
                    ui.radio_value(&mut view.on_conflict, policy, conflict_label(policy));
                });
            }
        });
        let tone = match view.on_conflict {
            ConflictPolicy::Overwrite => Tone::Warn.rgb(),
            _ => theme::MUTED,
        };
        ui.label(
            RichText::new(view.conflict_hint())
                .size(11.5)
                .color(rgb(tone)),
        );
        if let Some(applied) = &view.applied_policy {
            // Only interesting when it differs from the radio: that is the case where the
            // numbers below belong to a different policy than the one now selected.
            if applied != view.on_conflict.name() {
                ui.label(
                    RichText::new(format!(
                        "↳ 마지막 실행은 `--on-conflict {applied}` 로 수행되었습니다"
                    ))
                    .size(11.5)
                    .color(rgb(theme::MUTED)),
                );
            }
        }

        ui.add_space(6.0);
        ui.label(
            RichText::new("추출된 AES 키 후보 (key_candidates.json)")
                .size(12.0)
                .color(rgb(theme::MUTED)),
        );
        if view.keys.is_empty() {
            ui.label(
                RichText::new("아직 읽지 않았습니다 — 미리보기를 실행하면 키 후보를 표시합니다.")
                    .size(12.0)
                    .color(rgb(theme::MUTED)),
            );
        }
        for key in &view.keys {
            egui::Frame::none()
                .fill(mix(theme::CARD, theme::GOOD, 0.10))
                .stroke(Stroke::new(1.0_f32, rgb(theme::GOOD)))
                .rounding(6.0)
                .inner_margin(Margin::same(8.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(
                        RichText::new(format!(
                            "[선택됨] {} · {} · {}",
                            key.title(),
                            key.preview,
                            key.confidence()
                        ))
                        .size(12.5)
                        .color(rgb(theme::GOOD)),
                    );
                });
            ui.add_space(4.0);
        }
    });

    // 2. The files.
    let title = if view.loaded {
        view.summary_line()
    } else {
        view.summary.clone()
    };
    panel(ui, title, &mut |ui| {
        // Live progress while the batch runs: the checkpoint is the only source that moves
        // before the child exits (see `RecoverView::apply_progress_document`).
        if let Some(progress) = &view.progress {
            let tone = if progress.complete {
                theme::GOOD
            } else {
                theme::ACCENT
            };
            ui.label(
                RichText::new(format!(
                    "{}{}",
                    progress.line(),
                    if progress.complete {
                        " — 결과를 정리하는 중"
                    } else {
                        " — 중단해도 이어서 복구할 수 있습니다"
                    }
                ))
                .size(12.5)
                .color(rgb(tone)),
            );
            ui.add(
                egui::ProgressBar::new(progress.percent() as f32 / 100.0)
                    .desired_width(ui.available_width()),
            );
            ui.add_space(6.0);
        }
        if view.files.is_empty() {
            let text = if view.loaded {
                "복구 가능한 암호화 파일이 없습니다."
            } else {
                "사건 폴더를 지정하고 [미리보기 (Dry-Run)]을 누르십시오."
            };
            ui.label(RichText::new(text).size(12.0).color(rgb(theme::MUTED)));
        }
        for file in &mut view.files {
            egui::Frame::none()
                .fill(rgb(theme::CARD))
                .stroke(Stroke::new(1.0_f32, rgb(theme::LINE)))
                .rounding(6.0)
                .inner_margin(Margin::same(8.0))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.checkbox(&mut file.selected, "");
                        ui.label(RichText::new(&file.name).size(13.0).color(rgb(theme::TEXT)));
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            super::badge(ui, &file.badge);
                        });
                    });
                    let mut detail = format!("{} · {}", file.size_label, file.detail);
                    if let Some(output) = &file.output_path {
                        detail.push_str(&format!(" · 기록됨: {output}"));
                    }
                    ui.label(RichText::new(detail).size(11.5).color(rgb(theme::MUTED)));
                });
            ui.add_space(6.0);
        }
        if let Some(notice) = view.link_notice() {
            // Neutral, not alarming: the scan did the right thing, and the user only needs
            // to know that a link's target was left alone (hardening wave 8).
            egui::Frame::none()
                .fill(mix(theme::CARD, theme::ACCENT, 0.08))
                .stroke(Stroke::new(1.0_f32, rgb(theme::LINE)))
                .rounding(6.0)
                .inner_margin(Margin::same(6.0))
                .show(ui, |ui| {
                    ui.label(RichText::new(&notice).size(11.5).color(rgb(theme::TEXT)));
                });
            ui.add_space(4.0);
        }
        for warning in &view.warnings {
            ui.label(
                RichText::new(format!("주의: {warning}"))
                    .size(11.5)
                    .color(rgb(Tone::Warn.rgb())),
            );
        }
        if let Some(error) = &view.error {
            ui.label(RichText::new(error).size(11.5).color(rgb(Tone::Bad.rgb())));
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn document() -> Value {
        serde_json::json!({
            "schema_version": 1,
            "incident_dir": "C:\\ProgramData\\BlackWall\\Quarantine\\inc_1_14820",
            "scan_dir": "C:\\Users\\me\\Documents",
            "dry_run": true,
            "key_candidates_path": "C:\\ProgramData\\BlackWall\\Quarantine\\inc_1_14820\\key_candidates.json",
            "key_candidates": 1,
            "files_scanned": 3,
            "verified": 2,
            "probable": 1,
            "unmatched": 0,
            "written": 0,
            "files": [
                {"path": "C:\\Users\\me\\Documents\\report_q4.docx.locked", "status": "VERIFIED",
                 "method": "container", "key_index": 0, "key_variant": "AES-256", "mode": "CBC",
                 "encrypted_bytes": 1468050, "plaintext_bytes": 1468006, "plaintext_sha256": "aa",
                 "plaintext_magic": "PK/DOCX", "suggested_name": "report_q4.docx"},
                {"path": "C:\\Users\\me\\Documents\\budget.xlsx.locked", "status": "VERIFIED",
                 "method": "container", "key_index": 0, "plaintext_bytes": 430080,
                 "suggested_name": "budget.xlsx"},
                {"path": "C:\\Users\\me\\Documents\\notes.pdf.enc", "status": "PROBABLE",
                 "method": "raw_cbc", "key_index": 0, "plaintext_bytes": 911360,
                 "suggested_name": "notes.pdf", "note": "형식 서명만 일치"}
            ],
            "warnings": []
        })
    }

    #[test]
    fn a_document_becomes_the_preview_list() {
        let mut view = RecoverView::new().with_incident("C:\\q\\inc_1_14820");
        view.apply_document(&document(), "0.4s".to_string(), false);

        assert!(view.loaded);
        assert!(view.dry_run);
        assert_eq!(view.files.len(), 3);
        assert_eq!(view.verified, 2);
        assert_eq!(view.probable, 1);
        assert_eq!(view.selected_verified(), 2, "verified files start ticked");

        let first = &view.files[0];
        assert_eq!(first.name, "report_q4.docx");
        assert_eq!(first.size_label, "1.4 MB");
        assert_eq!(first.badge.text, "복구 가능");
        assert_eq!(first.badge.tone, Tone::Good);
        assert!(first.detail.contains("컨테이너 다이제스트 일치"));
        assert!(first.detail.contains("PK/DOCX"));

        let probable = &view.files[2];
        assert_eq!(probable.badge.text, "추정");
        assert_eq!(probable.badge.tone, Tone::Warn);
        assert!(!probable.selected, "a guess is not ticked by default");
        assert!(probable.detail.contains("형식 서명만 일치"));
    }

    #[test]
    fn the_summary_and_the_text_dump_describe_the_run() {
        let mut view = RecoverView::new().with_incident("C:\\q\\inc_1_14820");
        view.apply_document(&document(), "0.4s".to_string(), false);
        assert_eq!(
            view.summary_line(),
            "Dry-Run 미리보기 — 복구 가능 3건 · 손상 0건 (0.4s)"
        );

        let text = view.render_text();
        assert!(text.contains("title=추출 키 복구 위저드"), "{text}");
        assert!(
            text.contains("recover verified=2 probable=1 unmatched=0 written=0"),
            "{text}"
        );
        assert!(
            text.contains("file index=0 status=VERIFIED badge=복구 가능 tone=good"),
            "{text}"
        );
        assert!(
            text.contains(
                "button id=dashboard:recover_apply enabled=true label=[선택 파일 복구 실행] 2건"
            ),
            "{text}"
        );
        assert!(
            text.contains("button id=dashboard:close enabled=true"),
            "{text}"
        );
        for line in text.lines() {
            assert!(line.contains('='), "unexpected line: {line}");
        }
    }

    #[test]
    fn links_that_were_skipped_are_reported_calmly_and_do_not_outlive_their_run() {
        let mut with_links = document();
        with_links["skipped_links"] = serde_json::json!(2);
        let mut view = RecoverView::new().with_incident("C:\\q\\inc_1_14820");
        view.apply_document(&with_links, String::new(), false);

        assert_eq!(view.skipped_links, 2);
        let notice = view.link_notice().expect("a notice");
        assert!(
            notice.contains("심볼릭 링크·정션 2개는 안전하게 건너뜀"),
            "{notice}"
        );
        assert!(notice.contains("읽지도 쓰지도 않았습니다"), "{notice}");
        assert!(!notice.contains("위험"), "a skipped link is not a danger");

        let text = view.render_text();
        assert!(text.contains("recover links skipped=2"), "{text}");
        assert!(
            text.contains("links_note=심볼릭 링크·정션 2개는 안전하게 건너뜀"),
            "{text}"
        );

        // The next run had no links: the notice disappears with the run it described.
        view.apply_document(&document(), String::new(), false);
        assert_eq!(view.skipped_links, 0);
        assert!(view.link_notice().is_none());
        assert!(view.render_text().contains("recover links skipped=0"));
        assert!(!view.render_text().contains("links_note="));

        // A fresh wizard says nothing at all.
        assert!(RecoverView::new().link_notice().is_none());
    }

    #[test]
    fn unticking_a_file_takes_it_out_of_the_apply_request() {
        let mut view = RecoverView::new().with_incident("C:\\q\\inc_1_14820");
        view.apply_document(&document(), String::new(), false);
        view.files[1].selected = false;

        let preview = view.request(false).expect("preview request");
        assert!(preview.dry_run);
        assert!(preview.only.is_empty(), "a preview looks at everything");

        let apply = view.request(true).expect("apply request");
        assert!(!apply.dry_run);
        assert_eq!(apply.only.len(), 1);
        assert!(apply.only[0]
            .display()
            .to_string()
            .ends_with("report_q4.docx.locked"));
        assert!(apply
            .output_dir
            .as_ref()
            .is_some_and(|dir| !dir.display().to_string().is_empty()));
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 12: the collision policy is a choice on screen, not a hidden default
    // -----------------------------------------------------------------------------------

    #[test]
    fn the_chosen_conflict_policy_reaches_the_argument_vector() {
        let mut view = RecoverView::new().with_incident(r"C:\q\inc_1");
        view.apply_document(&document(), String::new(), false);

        // Default: the safe answer, and it is written out rather than left implicit.
        let request = view.request(true).expect("request");
        assert_eq!(request.on_conflict, ConflictPolicy::Rename);
        assert!(request
            .args()
            .windows(2)
            .any(|pair| pair[0] == "--on-conflict" && pair[1] == "rename"));

        for policy in [ConflictPolicy::Skip, ConflictPolicy::Overwrite] {
            view.set_on_conflict(policy);
            let request = view.request(true).expect("request");
            assert_eq!(request.on_conflict, policy);
            let args = request.args();
            let at = args
                .iter()
                .position(|arg| arg == "--on-conflict")
                .expect("--on-conflict is always passed");
            assert_eq!(args[at + 1], policy.name());
        }
    }

    #[test]
    fn the_safe_policy_is_the_default_and_comes_first() {
        assert_eq!(ConflictPolicy::default(), ConflictPolicy::Rename);
        assert_eq!(CONFLICT_CHOICES[0], ConflictPolicy::Rename);
        assert_eq!(RecoverView::new().on_conflict, ConflictPolicy::Rename);
        // Three distinct labels: a radio group where two options read the same is a trap.
        let labels: Vec<&str> = CONFLICT_CHOICES
            .iter()
            .copied()
            .map(conflict_label)
            .collect();
        assert_eq!(labels.len(), 3);
        assert!(labels[0].contains("안전"), "{labels:?}");
        assert!(labels[2].contains("교체"), "{labels:?}");
        assert_ne!(labels[0], labels[1]);
        assert_ne!(labels[1], labels[2]);
    }

    #[test]
    fn renamed_skipped_and_already_present_are_three_separate_numbers() {
        // A document from an apply pass that had to rename two files, skip one because its
        // name was taken, and leave one alone because the identical plaintext was already on
        // disk. "복구 5건" would hide all of that.
        let mut document = document();
        document["dry_run"] = serde_json::json!(false);
        document["written"] = serde_json::json!(2);
        document["renamed"] = serde_json::json!(2);
        document["conflict_skipped"] = serde_json::json!(1);
        document["already_present"] = serde_json::json!(1);
        document["on_conflict"] = serde_json::json!("skip");

        let mut view = RecoverView::new().with_incident(r"C:\q\inc_1");
        view.apply_document(&document, "0.2s".to_string(), true);

        assert_eq!(view.renamed, 2);
        assert_eq!(view.conflict_skipped, 1);
        assert_eq!(view.already_present, 1);
        assert_eq!(view.applied_policy.as_deref(), Some("skip"));

        let tail = view.conflict_tail();
        assert!(tail.contains("이름 바꿔 저장 2건"), "{tail}");
        assert!(tail.contains("이름 충돌로 건너뜀 1건"), "{tail}");
        assert!(tail.contains("이미 있음 1건"), "{tail}");
        assert!(view.summary_line().contains("이름 바꿔 저장 2건"));

        let printed = view.render_text();
        assert!(
            printed.contains("recover on_conflict=rename label=")
                && printed.contains("applied=skip"),
            "the dump says both the choice and what ran: {printed}"
        );
        assert!(
            printed.contains("renamed=2 conflict_skipped=1 already_present=1"),
            "{printed}"
        );
    }

    #[test]
    fn changing_the_policy_keeps_the_preview_the_user_is_looking_at() {
        let mut view = RecoverView::new().with_incident(r"C:\q\inc_1");
        view.apply_document(&document(), String::new(), false);
        let files = view.files.len();
        assert!(view.loaded);

        view.set_on_conflict(ConflictPolicy::Overwrite);
        assert!(
            view.loaded,
            "a dry run wrote nothing, so the preview is still valid"
        );
        assert_eq!(view.files.len(), files);
        assert_eq!(view.selected_verified(), 2, "the ticks survive");
        assert!(view
            .buttons
            .iter()
            .any(|button| button.id == "dashboard:recover_apply" && button.enabled));
    }

    #[test]
    fn the_hint_warns_only_about_the_policy_that_can_destroy_data() {
        let mut view = RecoverView::new();
        view.set_on_conflict(ConflictPolicy::Rename);
        assert!(view.conflict_hint().contains("그대로 두고"));
        view.set_on_conflict(ConflictPolicy::Skip);
        assert!(view.conflict_hint().contains("건너뜁니다"));
        view.set_on_conflict(ConflictPolicy::Overwrite);
        assert!(view.conflict_hint().contains("되돌릴 수 없습니다"));
    }

    #[test]
    fn nothing_can_be_applied_before_a_preview() {
        let mut view = RecoverView::new().with_incident("C:\\q\\inc_1");
        assert!(
            view.request(true).is_some(),
            "the folder alone is enough to ask"
        );
        assert_eq!(view.selected_verified(), 0);
        let apply = view
            .buttons
            .iter()
            .find(|button| button.id == "dashboard:recover_apply")
            .expect("apply button");
        assert!(
            !apply.enabled,
            "the apply button waits for a preview: {apply:?}"
        );

        view.apply_document(&document(), String::new(), false);
        let apply = view
            .buttons
            .iter()
            .find(|button| button.id == "dashboard:recover_apply")
            .expect("apply button");
        assert!(apply.enabled);
    }

    #[test]
    fn an_empty_folder_cannot_be_run_at_all() {
        let view = RecoverView::new();
        assert!(view.request(false).is_none());
        let preview = view
            .buttons
            .iter()
            .find(|button| button.id == "dashboard:recover_preview")
            .expect("preview button");
        assert!(!preview.enabled);
        assert_eq!(
            view.hint_line(),
            None,
            "no output folder is advertised before an incident is known"
        );
    }

    #[test]
    fn choosing_an_incident_sets_the_local_output_folder() {
        let mut view = RecoverView::new();
        view.set_incident(r"C:\ProgramData\BlackWall\Quarantine\inc_1765500000000_14820");
        assert_eq!(
            view.output_dir
                .split(['\\', '/'])
                .next_back()
                .unwrap_or_default(),
            "inc_1765500000000_14820"
        );
        assert!(view.output_dir.contains("BlackWall"));
        assert!(view
            .hint_line()
            .unwrap_or_default()
            .contains("원본 .locked 유지"));

        // The same incident twice keeps whatever the user already typed elsewhere.
        view.scan_dir = r"C:\Users\me\Documents".to_string();
        view.set_incident(r"C:\ProgramData\BlackWall\Quarantine\inc_1765500000000_14820");
        assert_eq!(view.scan_dir, r"C:\Users\me\Documents");
    }

    #[test]
    fn editing_the_folder_forgets_the_previous_run() {
        let mut view = RecoverView::new().with_incident("C:\\q\\inc_1_14820");
        view.apply_document(&document(), String::new(), false);
        assert!(view.loaded && !view.files.is_empty());
        let old_output = view.output_dir.clone();

        view.incident_dir = "C:\\q\\inc_2_777".to_string();
        view.retarget();
        assert!(!view.loaded);
        assert!(view.files.is_empty(), "a stale file list must not survive");
        assert_eq!(view.verified, 0);
        assert_ne!(view.output_dir, old_output);
        assert!(view.output_dir.ends_with("inc_2_777"));
        assert!(
            !view
                .buttons
                .iter()
                .find(|button| button.id == "dashboard:recover_apply")
                .expect("apply")
                .enabled
        );

        view.incident_dir = String::new();
        view.retarget();
        assert_eq!(view.output_dir, "");
        assert!(view.hint_line().is_none());
    }

    #[test]
    fn an_apply_result_switches_the_header_to_written_files() {
        let mut view = RecoverView::new().with_incident("C:\\q\\inc_1_14820");
        let mut applied = document();
        applied["dry_run"] = serde_json::json!(false);
        applied["written"] = serde_json::json!(2);
        applied["output_dir"] =
            serde_json::json!("C:\\Users\\me\\AppData\\Local\\BlackWall\\Recovered\\inc_1_14820");
        applied["files"][0]["output_path"] = serde_json::json!("C:\\r\\report_q4.docx");

        view.apply_document(&applied, "1.1s".to_string(), true);
        assert!(!view.dry_run);
        assert_eq!(view.written, 2);
        assert!(
            view.summary_line().contains("2건 기록"),
            "{}",
            view.summary_line()
        );
        assert_eq!(
            view.files[0].output_path.as_deref(),
            Some("C:\\r\\report_q4.docx")
        );
        assert!(view.output_dir.contains("Recovered"));
    }

    #[test]
    fn a_failed_run_says_so_and_keeps_the_folder() {
        let mut view = RecoverView::new().with_incident("C:\\q\\inc_1");
        view.mark_failed("blackwall-svc exited 3: no key candidates".to_string());
        assert!(!view.loaded);
        assert!(view.summary_line().contains("no key candidates"));
        assert_eq!(view.incident_dir, "C:\\q\\inc_1");
        assert!(view.render_text().contains("error=blackwall-svc exited 3"));
    }

    #[test]
    fn keys_are_read_from_the_incident_folder_and_masked() {
        let dir = std::env::temp_dir().join(format!(
            "bw_tray_recover_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        std::fs::write(
            dir.join(KEY_CANDIDATES_FILE),
            r#"{"schema_version":1,"pid":1,"candidate_count":1,"candidates":[
                {"offset":1024,"variant":"AES-256","key_len":32,"schedule_len":240,
                 "key_hex":"4a9f00112233445566778899aabbc812"}]}"#,
        )
        .expect("write");

        let mut view = RecoverView::new().with_incident(&dir.display().to_string());
        view.apply_document(&document(), String::new(), false);
        assert_eq!(view.keys.len(), 1);
        let key = &view.keys[0];
        assert_eq!(key.variant, "AES-256");
        assert_eq!(key.bits, 256);
        assert_eq!(key.schedule_bytes, 240);
        assert_eq!(key.preview, "4a9f…c812");
        assert_eq!(key.title(), "AES-256 라운드 키 (240B)");
        assert!(key.confidence().contains("검증 2건"));
        assert!(view.render_text().contains("key index=0 variant=AES-256"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_missing_key_file_is_not_an_error() {
        let mut view = RecoverView::new().with_incident("C:\\definitely\\missing");
        view.apply_document(&document(), String::new(), false);
        assert!(view.keys.is_empty());
        assert!(view.loaded, "the file list still stands on its own");
    }

    #[test]
    fn key_previews_never_show_the_whole_key() {
        assert_eq!(key_preview("4a9f00112233445566778899aabbc812"), "4a9f…c812");
        assert_eq!(key_preview("abcd"), "abcd");
        assert_eq!(key_preview(""), "");
        assert!(!key_preview("4a9f00112233445566778899aabbc812").contains("0011"));
    }

    #[test]
    fn the_argument_vector_matches_the_documented_command() {
        let request = RecoverRequestModel {
            incident_dir: PathBuf::from(r"C:\q\inc_1"),
            scan_dir: Some(PathBuf::from(r"C:\Users\me\Documents")),
            dry_run: true,
            output_dir: Some(PathBuf::from(
                r"C:\Users\me\AppData\Local\BlackWall\Recovered\inc_1",
            )),
            only: Vec::new(),
            resume: false,
            // A dry run never watches a stop file; an apply pass does (see the wizard).
            stop_file: None,
            on_conflict: ConflictPolicy::Rename,
        };
        let args = request.args();
        assert_eq!(
            args,
            vec![
                "--recover",
                r"C:\q\inc_1",
                "--json",
                "--dry-run",
                "--recover-scan",
                r"C:\Users\me\Documents",
                "--recover-output",
                r"C:\Users\me\AppData\Local\BlackWall\Recovered\inc_1",
                "--on-conflict",
                "rename",
            ]
        );
        assert!(!args.iter().any(|arg| arg == "--recover-only"));
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 1: failed rows, the target-folder hint
    // -----------------------------------------------------------------------------------

    /// A document with one good row and one row the service could not even read.
    fn document_with_a_failure() -> Value {
        serde_json::json!({
            "schema_version": 1,
            "incident_dir": "C:\\q\\inc_1",
            "scan_dir": "C:\\Users\\me\\Documents",
            "dry_run": false,
            "key_candidates": 1,
            "files_scanned": 2,
            "verified": 1,
            "probable": 0,
            "unmatched": 0,
            "written": 1,
            "failed": 1,
            "output_dir": "C:\\Users\\me\\AppData\\Local\\BlackWall\\Recovered\\inc_1",
            "files": [
                {
                    "path": "C:\\Users\\me\\Documents\\a.docx.locked",
                    "status": "VERIFIED",
                    "method": "container",
                    "encrypted_bytes": 1400,
                    "plaintext_bytes": 1200,
                    "plaintext_sha256": "aa",
                    "entropy_before": 7.9,
                    "entropy_after": 4.1,
                    "suggested_name": "a.docx",
                    "output_path": "C:\\Recovered\\a.docx"
                },
                {
                    "path": "C:\\Users\\me\\Documents\\open.xlsx.locked",
                    "status": "ERROR",
                    "method": "none",
                    "encrypted_bytes": 0,
                    "plaintext_bytes": 0,
                    "plaintext_sha256": "",
                    "entropy_before": 0.0,
                    "entropy_after": 0.0,
                    "suggested_name": "open.xlsx",
                    "error": "the file is open in another program (sharing violation)"
                }
            ],
            "warnings": ["C:\\Users\\me\\Documents\\open.xlsx.locked: sharing violation"]
        })
    }

    #[test]
    fn a_file_that_could_not_be_read_is_an_error_row_with_its_reason() {
        let mut view = RecoverView::new().with_incident("C:\\q\\inc_1");
        view.apply_document(&document_with_a_failure(), "1.2s".to_string(), true);

        assert_eq!(view.failed, 1);
        assert_eq!(view.written, 1);
        let row = &view.files[1];
        assert_eq!(row.status, "ERROR");
        assert_eq!(row.badge.text, "복구 실패");
        assert_eq!(row.badge.tone, Tone::Bad);
        assert!(
            row.detail.contains("open in another program"),
            "{}",
            row.detail
        );
        assert!(!row.selected, "a failed file is never re-ticked for apply");

        let summary = view.summary_line();
        assert!(summary.contains("실패 1건"), "{summary}");
        assert!(summary.contains("1건 기록"), "{summary}");
        assert!(
            view.render_text().contains("failed=1"),
            "{}",
            view.render_text()
        );
    }

    #[test]
    fn the_target_folder_is_filled_from_the_environment_and_can_be_overridden() {
        let environment = super::super::hint::Environment::scripted(
            &[("USERPROFILE", r"C:\Users\me")],
            vec![PathBuf::from(r"C:\Users\me").join("Documents")],
            vec![(PathBuf::from(r"C:\Users\me").join("Documents"), 5)],
        );

        let mut view = RecoverView::new();
        view.set_incident(r"C:\ProgramData\BlackWall\Quarantine\inc_1");
        // The real environment has no user folders in a Linux test; ask explicitly.
        view.autofill_scan_dir_with(&environment);
        assert_eq!(
            view.scan_dir,
            PathBuf::from(r"C:\Users\me")
                .join("Documents")
                .display()
                .to_string()
        );
        assert!(view.scan_auto);
        assert!(view.scan_note.contains("자동 선택"), "{}", view.scan_note);
        assert!(
            view.request(false).expect("request").scan_dir.is_some(),
            "the run actually uses the suggested folder"
        );

        // The user types their own path: the wizard must not replace it afterwards.
        view.scan_dir = r"D:\Taxes".to_string();
        view.scan_auto = false;
        view.set_incident(r"C:\ProgramData\BlackWall\Quarantine\inc_2");
        assert_eq!(view.scan_dir, r"D:\Taxes");
        assert!(!view.scan_auto);
    }

    #[test]
    fn an_explicit_scan_dir_is_marked_as_the_users_choice() {
        let view = RecoverView::new()
            .with_incident(r"C:\q\inc_1")
            .with_scan_dir(r"C:\Users\me\Documents");
        assert!(!view.scan_auto);
        assert!(view.scan_note.contains("사용자"), "{}", view.scan_note);
        assert_eq!(
            view.request(false).expect("request").scan_dir,
            Some(PathBuf::from(r"C:\Users\me\Documents"))
        );
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 3: live progress and resume state
    // -----------------------------------------------------------------------------------

    #[test]
    fn both_passes_ask_to_resume_but_only_the_apply_pass_writes_a_checkpoint() {
        let mut view = RecoverView::new().with_incident(r"C:\q\inc_1");
        let dry = view.request(false).expect("dry request");
        assert!(dry.dry_run);
        assert!(
            dry.resume,
            "the preview must show what an interrupted batch already finished"
        );
        assert!(dry.args().contains(&"--resume".to_string()));
        assert!(
            dry.checkpoint_path().is_none(),
            "a dry run writes nothing to poll"
        );

        let apply = view.request(true).expect("apply request");
        assert!(apply.resume);
        assert!(apply.args().contains(&"--resume".to_string()));
        let checkpoint = apply.checkpoint_path().expect("checkpoint path");
        assert!(
            checkpoint.ends_with(CHECKPOINT_FILE),
            "{}",
            checkpoint.display()
        );

        // Turning the preview into an apply pass keeps the resume behaviour.
        view.set_applying(true);
        assert!(view.request(true).expect("apply").resume);
    }

    #[test]
    fn a_checkpoint_document_becomes_live_progress() {
        let mut view = RecoverView::new().with_incident(r"C:\q\inc_1");
        view.set_applying(true);
        let checkpoint = serde_json::json!({
            "schema_version": 1,
            "scan_dir": "C:\\Users\\me\\Documents",
            "fingerprint": "abc",
            "complete": false,
            "files_total": 40,
            "entries": [
                {"encrypted_path": "C:\\Users\\me\\Documents\\a.docx.locked", "encrypted_bytes": 10,
                 "output_path": "C:\\out\\a.docx", "plaintext_sha256": "00", "plaintext_bytes": 8},
                {"encrypted_path": "C:\\Users\\me\\Documents\\b.docx.locked", "encrypted_bytes": 10,
                 "output_path": "C:\\out\\b.docx", "plaintext_sha256": "00", "plaintext_bytes": 8}
            ]
        });
        view.apply_progress_document(&checkpoint);
        let progress = view.progress.clone().expect("progress");
        assert_eq!(progress.done, 2);
        assert_eq!(progress.total, 40);
        assert_eq!(progress.percent(), 5);
        assert!(!progress.complete);
        assert_eq!(view.progress_line().as_deref(), Some("진행 2/40 (5%)"));
        assert!(view.summary.contains("복구 중"), "{}", view.summary);
        assert!(view.render_text().contains("progress=진행 2/40"));

        // A stale read (fewer entries) never moves the bar backwards.
        let stale = serde_json::json!({"schema_version": 1, "files_total": 40, "entries": []});
        view.apply_progress_document(&stale);
        assert_eq!(view.progress.as_ref().expect("progress").done, 2);

        // A document that is not a checkpoint is ignored rather than panicking.
        view.apply_progress_document(&serde_json::json!({"hello": "world"}));
        assert_eq!(view.progress.as_ref().expect("progress").done, 2);
    }

    #[test]
    fn a_finished_document_reports_the_files_a_previous_run_recovered() {
        let mut view = RecoverView::new().with_incident(r"C:\q\inc_1");
        view.apply_progress_document(&serde_json::json!({
            "schema_version": 1, "files_total": 3, "complete": false,
            "entries": [{"encrypted_path": "a", "encrypted_bytes": 1, "output_path": "b",
                         "plaintext_sha256": "00"}]
        }));
        view.apply_document(
            &serde_json::json!({
                "schema_version": 1,
                "incident_dir": "C:\\q\\inc_1",
                "scan_dir": "C:\\Users\\me\\Documents",
                "dry_run": false,
                "key_candidates": 1,
                "files_scanned": 3,
                "verified": 3,
                "probable": 0,
                "unmatched": 0,
                "written": 1,
                "already_done": 2,
                "resumed": true,
                "checkpoint_path": "C:\\out\\recover_checkpoint.json",
                "failed": 0,
                "files": [
                    {"path": "C:\\d\\a.docx.locked", "status": "VERIFIED", "method": "container",
                     "suggested_name": "a.docx", "already_recovered": true},
                    {"path": "C:\\d\\b.docx.locked", "status": "VERIFIED", "method": "container",
                     "suggested_name": "b.docx", "already_recovered": true},
                    {"path": "C:\\d\\c.docx.locked", "status": "VERIFIED", "method": "container",
                     "suggested_name": "c.docx"}
                ],
                "warnings": []
            }),
            "0.4s".to_string(),
            true,
        );

        assert_eq!(view.already_done, 2);
        assert!(view.resumed);
        assert_eq!(
            view.checkpoint.as_deref(),
            Some("C:\\out\\recover_checkpoint.json")
        );
        assert!(view.progress.is_none(), "the run is over");
        assert!(
            view.summary_line().contains("이미 복구됨 2건"),
            "{}",
            view.summary_line()
        );
        let text = view.render_text();
        assert!(
            text.contains("recover already_done=2 resumed=true"),
            "{text}"
        );
        assert!(
            text.contains("checkpoint=C:\\out\\recover_checkpoint.json"),
            "{text}"
        );
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 4: `[복구 중단]` and `[이어서 복구 (--resume)]`
    // -----------------------------------------------------------------------------------

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bw_tray_cancel_{}_{}_{}",
            std::process::id(),
            name,
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
        ));
        std::fs::create_dir_all(&dir).expect("dir");
        dir
    }

    fn button<'a>(view: &'a RecoverView, id: &str) -> &'a ActionButton {
        view.buttons
            .iter()
            .find(|button| button.id == id)
            .unwrap_or_else(|| panic!("no {id} button: {:?}", view.buttons))
    }

    #[test]
    fn a_running_apply_offers_stop_and_takes_apply_away() {
        let dir = scratch("running");
        let mut view = RecoverView::new().with_incident(&dir.join("inc").display().to_string());
        view.output_dir = dir.join("out").display().to_string();
        view.apply_document(&document(), String::new(), false);
        view.set_applying(true);
        view.mark_running(true);

        assert_eq!(view.stage, RecoverStage::Applying);
        assert!(view.stage.running());
        let stop = button(&view, "dashboard:recover_stop");
        assert!(stop.enabled, "the stop button is live while the batch runs");
        assert_eq!(stop.label, "[복구 중단]");
        assert_eq!(stop.action, DashboardAction::RecoverStop);
        assert!(
            !button(&view, "dashboard:recover_apply").enabled,
            "a second apply pass must not start while one runs"
        );
        assert!(!button(&view, "dashboard:recover_preview").enabled);
        assert!(view.render_text().contains("stage=applying stopped=false"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn pressing_stop_writes_the_file_and_says_it_is_stopping() {
        let dir = scratch("stop");
        let mut view = RecoverView::new().with_incident(&dir.join("inc").display().to_string());
        view.output_dir = dir.join("out").display().to_string();
        view.mark_running(true);

        let flag = view.request_stop().expect("stop file path");
        assert!(
            flag.is_file(),
            "the batch polls this file: {}",
            flag.display()
        );
        assert!(flag.ends_with(STOP_FLAG_FILE));
        assert_eq!(view.stage, RecoverStage::Stopping);
        assert_eq!(
            view.stop_file.as_deref(),
            Some(flag.display().to_string().as_str())
        );
        let stop = button(&view, "dashboard:recover_stop");
        assert!(!stop.enabled, "a second press is meaningless");
        assert_eq!(stop.label, "[중단하는 중…]");
        assert!(
            view.summary_line().contains("중단하는 중"),
            "{}",
            view.summary_line()
        );
        assert!(view.render_text().contains("stop_file="));

        // Nothing to stop when nothing runs.
        assert!(view.request_stop().is_none());

        // The next run must not inherit the file: it would stop at its first boundary.
        view.clear_stop_flag();
        assert!(!flag.exists());
        assert!(view.stop_file.is_none());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_stopped_batch_says_what_is_done_and_offers_resume() {
        let dir = scratch("stopped");
        let mut view = RecoverView::new().with_incident(&dir.join("inc").display().to_string());
        view.output_dir = dir.join("out").display().to_string();
        view.mark_running(true);

        // The document the batch prints when it reaches a boundary and stops.
        let mut stopped = document();
        stopped["dry_run"] = serde_json::json!(false);
        stopped["written"] = serde_json::json!(0);
        stopped["already_done"] = serde_json::json!(0);
        stopped["stopped"] = serde_json::json!(true);
        stopped["files_scanned"] = serde_json::json!(3);
        view.apply_document(&stopped, "2.0s".to_string(), true);

        assert_eq!(view.stage, RecoverStage::Stopped);
        assert!(view.stopped);
        assert!(view.resume_available());
        assert!(!view.loaded || !view.dry_run);
        assert_eq!(view.remaining_count(), 3);
        let summary = view.summary_line();
        assert!(summary.contains("중단됨"), "{summary}");
        assert!(summary.contains("남은 3건"), "{summary}");

        let resume = button(&view, "dashboard:recover_resume");
        assert!(resume.enabled);
        assert_eq!(resume.action, DashboardAction::RecoverResume);
        assert!(
            resume.label.starts_with("[이어서 복구 (--resume)]"),
            "{}",
            resume.label
        );
        assert!(
            !view
                .buttons
                .iter()
                .any(|b| b.id == "dashboard:recover_apply"),
            "resume replaces the apply button after a stop"
        );

        let text = view.render_text();
        assert!(
            text.contains("stage=stopped stopped=true resume_available=true pending=3"),
            "{text}"
        );
        assert!(
            text.contains("button id=dashboard:recover_resume enabled=true"),
            "{text}"
        );

        // Resuming is exactly the same request with `--resume` (and a live stop file).
        let request = view.request(true).expect("resume request");
        assert!(request.resume);
        assert!(request.args().contains(&"--resume".to_string()));
        assert_eq!(request.stop_file, view.stop_flag_path());
        assert!(request.args().contains(&"--stop-file".to_string()));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_killed_batch_reports_a_stop_from_the_checkpoint_it_left() {
        let dir = scratch("killed");
        let mut view = RecoverView::new().with_incident(&dir.join("inc").display().to_string());
        view.output_dir = dir.join("out").display().to_string();
        view.mark_running(true);

        // The child had to be killed: no document arrives, only the checkpoint on disk.
        view.apply_progress_document(&serde_json::json!({
            "schema_version": 1,
            "complete": false,
            "files_total": 40,
            "entries": [
                {"encrypted_path": "a", "encrypted_bytes": 1, "output_path": "b", "plaintext_sha256": "00"},
                {"encrypted_path": "c", "encrypted_bytes": 1, "output_path": "d", "plaintext_sha256": "00"}
            ]
        }));
        view.mark_stopped();

        assert_eq!(view.stage, RecoverStage::Stopped);
        assert_eq!(view.done_count(), 2);
        assert_eq!(view.remaining_count(), 38);
        let summary = view.summary_line();
        assert!(summary.contains("완료 2건"), "{summary}");
        assert!(summary.contains("남은 38건"), "{summary}");
        assert!(button(&view, "dashboard:recover_resume").enabled);
        assert!(view
            .render_text()
            .contains("stage=stopped stopped=true resume_available=true pending=38"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_finished_run_is_not_a_stop_and_a_failed_one_offers_no_resume() {
        let dir = scratch("finished");
        let mut view = RecoverView::new().with_incident(&dir.join("inc").display().to_string());
        view.mark_running(true);
        let mut applied = document();
        applied["dry_run"] = serde_json::json!(false);
        applied["written"] = serde_json::json!(2);
        view.apply_document(&applied, "1.1s".to_string(), true);
        assert_eq!(view.stage, RecoverStage::Finished);
        assert!(!view.stopped);
        assert!(!view.resume_available());
        assert!(!view
            .buttons
            .iter()
            .any(|b| b.id == "dashboard:recover_resume"));
        assert!(!view
            .buttons
            .iter()
            .any(|b| b.id == "dashboard:recover_stop"));

        view.mark_failed("blackwall-svc exited 3".to_string());
        assert_eq!(view.stage, RecoverStage::Failed);
        assert!(!view.resume_available());
        assert!(view.render_text().contains("stage=failed"));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_stage_words_are_stable_for_the_smoke_dump() {
        assert_eq!(RecoverStage::Idle.name(), "idle");
        assert_eq!(RecoverStage::Previewing.name(), "previewing");
        assert_eq!(RecoverStage::Applying.name(), "applying");
        assert_eq!(RecoverStage::Stopping.name(), "stopping");
        assert_eq!(RecoverStage::Stopped.name(), "stopped");
        assert_eq!(RecoverStage::Finished.name(), "finished");
        assert_eq!(RecoverStage::Failed.name(), "failed");
        assert!(RecoverStage::Previewing.can_stop());
        assert!(RecoverStage::Applying.can_stop());
        assert!(!RecoverStage::Stopping.can_stop());
        assert!(!RecoverStage::Stopped.can_stop());
        assert!(RecoverStage::Stopping.running());
        assert!(!RecoverStage::Stopped.running());
    }
}
