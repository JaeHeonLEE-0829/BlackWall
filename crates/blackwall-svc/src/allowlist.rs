//! Persistent allowlist for the user's "false positive: resume" decision.
//!
//! When the user decides a freeze was a mistake, the tray sends
//! [`UserAction::FalsePositiveResume`](blackwall_core::ipc::UserAction::FalsePositiveResume)
//! with `add_to_whitelist = true`. The process is resumed, its WFP block is lifted, and the
//! executable is recorded here so the same binary is never frozen again:
//!
//! * an entry keeps the image path **and** the SHA-256 of the file at the moment of the
//!   decision, and a path match is only a *candidate*: the file on disk is hashed again and
//!   a different binary at the same path is **not** trusted ([`AllowlistMatch::HashMismatch`]),
//! * the file is rewritten atomically (write to `*.tmp`, then rename) so a crash can never
//!   leave a truncated allowlist behind,
//! * entries are de-duplicated by normalised path and the file is capped at
//!   [`MAX_ENTRIES`] (newest win), so a repeated `[오탐: 재개]` cannot grow the file without
//!   bound,
//! * a missing or unreadable file simply means "no allowlist entries yet" — an unreadable
//!   allowlist must never stop the service from protecting the machine.
//!
//! ## Why the digest is bound to the path (hardening wave 6)
//!
//! The first version matched **by path only**, and the hash was kept "for audit". That
//! makes the allowlist a hole a dropper can walk through: write `%LOCALAPPDATA%\Backup
//! Agent\agent.exe` over the file the user cleared (the folder is usually writable by the
//! user, and the attacker already runs as the user) and the new binary inherits the trust
//! the user gave the old one. Now a listed path with a recorded digest must still hash to
//! that digest; otherwise the decision is ignored, the process is scored like any other,
//! and the mismatch is counted ([`AllowlistStore::mismatch_count`]) and reported.
//!
//! ## Cost on the detection fast path
//!
//! Hashing is only reached when the path is on the allowlist *and* the entry carries a
//! digest — the ordinary event (not a canary, not allowlisted) never gets here. The digest
//! is cached per `(path, size, mtime)` for [`HASH_CACHE_TTL_MS`], so the steady-state cost
//! of one allowlisted program touching a protected folder is one `metadata()` call per
//! event and at most one read of the file every few seconds. Re-reading even when the
//! metadata is unchanged is deliberate: a same-size swap that restores the mtime is caught
//! within the TTL instead of being trusted forever (KH-083).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Largest number of entries the file may hold.
///
/// A user who answers hundreds of false positives a day for years would otherwise grow
/// `allowlist.json` (and every lookup over it) without bound. The oldest decisions are
/// dropped first; the user can always allow the program again.
pub const MAX_ENTRIES: usize = 512;

/// Largest `allowlist.json` a reader will load into memory.
///
/// [`MAX_ENTRIES`] decisions of a path and a digest are about a hundred kilobytes; four
/// mebibytes is forty times that, and small enough that the service can hold the file and its
/// parsed copy without touching the 25 MB idle budget. Before this ceiling the file was read
/// with `read_artifact_text` and no size check at all: an `allowlist.json` replaced by a huge
/// one was loaded whole by the service (at start-up, on every reload, and on every
/// `[오탐: 재개]` merge) and by `--doctor`. The document is the user's decisions, so an oversized
/// one is **refused, never truncated** — and it is moved aside before the next write (see
/// [`AllowlistStore::persist`]) instead of being overwritten (hardening wave 21).
pub const MAX_ALLOWLIST_BYTES: u64 = 4 * 1024 * 1024;

/// Largest number of digests kept in memory.
pub const MAX_HASH_CACHE: usize = 256;

/// How long a cached digest is trusted without reading the file again.
pub const HASH_CACHE_TTL_MS: u64 = 5_000;

/// One allowed executable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AllowlistEntry {
    /// Full path of the executable as the service saw it.
    pub image_path: String,
    /// SHA-256 of that file at the time of the decision, when readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    /// Free-form reason recorded with the decision.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// When the entry was added, Unix epoch milliseconds.
    pub added_at_ms: u64,
}

impl AllowlistEntry {
    /// Builds an entry for `image_path`.
    pub fn new(
        image_path: impl Into<String>,
        sha256: Option<String>,
        note: Option<String>,
        added_at_ms: u64,
    ) -> Self {
        Self {
            image_path: image_path.into(),
            sha256,
            note,
            added_at_ms,
        }
    }
}

/// What the allowlist says about one image.
///
/// Only [`AllowlistMatch::Allowed`], [`AllowlistMatch::Verified`] and
/// [`AllowlistMatch::Unverified`] may skip the detector; everything else is scored
/// normally.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AllowlistMatch {
    /// The path is not on the allowlist.
    NotListed,
    /// The path is listed and the entry has no digest (an older or hand-written entry).
    ///
    /// It still bypasses — the user's decision is the only evidence available — but the
    /// service reports it as unverified so a hand-written entry is visible.
    Allowed,
    /// The path is listed and the file still hashes to the recorded digest.
    Verified {
        /// The digest that matched.
        sha256: String,
    },
    /// The path is listed but **another binary** is there now.
    ///
    /// The bypass is void: the event is scored like any other process.
    HashMismatch {
        /// Digest recorded with the user's decision.
        expected: String,
        /// Digest of the file that is there now.
        actual: String,
    },
    /// The path is listed with a digest but the file could not be read (locked, deleted,
    /// permission denied). Not evidence of tampering — a running backup agent holds its
    /// own image — so the decision stands, at the cost of one warning.
    Unverified {
        /// Why the file could not be hashed.
        reason: String,
    },
}

impl AllowlistMatch {
    /// `true` when the match lets the process skip the detector.
    pub fn bypasses(&self) -> bool {
        !matches!(
            self,
            AllowlistMatch::NotListed | AllowlistMatch::HashMismatch { .. }
        )
    }

    /// `true` when another binary replaced an allowlisted path.
    pub fn is_mismatch(&self) -> bool {
        matches!(self, AllowlistMatch::HashMismatch { .. })
    }

    /// Short, greppable description (`allowlisted_verified`, `allowlist_hash_mismatch`, …).
    pub fn label(&self) -> &'static str {
        match self {
            AllowlistMatch::NotListed => "not_listed",
            AllowlistMatch::Allowed => "allowlisted_no_digest",
            AllowlistMatch::Verified { .. } => "allowlisted_verified",
            AllowlistMatch::HashMismatch { .. } => "allowlist_hash_mismatch",
            AllowlistMatch::Unverified { .. } => "allowlisted_unverified",
        }
    }
}

/// An `allowlist.json` too large to read that a write moved aside first.
///
/// The service keeps protecting and honours the decision the user just made, but what was in
/// that file is now a file rather than a memory: a support engineer can look at it, and nothing
/// had to be thrown away to record the new decision (hardening wave 21).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreservedAllowlist {
    /// The file that was too large to read.
    pub path: String,
    /// Where it went (`allowlist.json.oversize-<stamp>`), when the rename worked.
    pub preserved_to: Option<String>,
    /// Size on disk when it was refused.
    pub bytes: u64,
}

impl PreservedAllowlist {
    /// One line for the service log and the support bundle.
    pub fn summary(&self) -> String {
        format!(
            "path={} bytes={} preserved_to={}",
            self.path,
            self.bytes,
            self.preserved_to.as_deref().unwrap_or("-")
        )
    }
}

/// One recorded digest mismatch, kept so the service can log it exactly once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MismatchNotice {
    /// Path the user allowlisted.
    pub image_path: String,
    /// Digest the decision recorded.
    pub expected: String,
    /// Digest of the file that is there now.
    pub actual: String,
    /// When the mismatch was seen, Unix epoch milliseconds.
    pub at_ms: u64,
}

impl MismatchNotice {
    /// A one-line, log-safe description (digests abbreviated).
    pub fn summary(&self) -> String {
        format!(
            "{}: expected sha256 {}…, found {}… (the user's allowlist decision is not applied)",
            self.image_path,
            abbreviate(&self.expected),
            abbreviate(&self.actual)
        )
    }
}

fn abbreviate(digest: &str) -> String {
    digest.chars().take(16).collect()
}

// ---------------------------------------------------------------------------------------
// External edits (hardening wave 19)
// ---------------------------------------------------------------------------------------

/// What kind of unauthorized edit the file showed.
///
/// The two are not equally dangerous, which is why they are named apart:
///
/// * [`TamperKind::Modified`] — an approval the service recorded had its body changed. An
///   external writer who can edit `allowlist.json` can bind the user's decision to **another
///   binary** by writing that binary's digest, so the service puts its own body back.
/// * [`TamperKind::Added`] — a path the service never wrote. It is adopted (the user may have
///   added it through a tool or by hand) but it is **not** a decision this product made, and an
///   entry without a digest skips the detector for whatever is at that path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TamperKind {
    /// A path appeared in the file that this service did not write.
    Added,
    /// An existing approval's body was changed by somebody else.
    Modified,
}

impl TamperKind {
    /// Stable code used in logs, the ledger and `--doctor` (`added`, `modified`).
    pub const fn code(self) -> &'static str {
        match self {
            TamperKind::Added => "added",
            TamperKind::Modified => "modified",
        }
    }
}

/// One unauthorized edit of `allowlist.json`, as the service found it.
///
/// Written to `allowlist_tamper.json` next to the allowlist, so `--doctor` (a different
/// process, often run days later) can answer "was this file edited by something that is not
/// the service?" without the log — the log rotates, this record does not (it is bounded and
/// the newest [`MAX_TAMPER_RECORDS`] win).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TamperEvent {
    /// What happened.
    pub kind: TamperKind,
    /// Path whose entry was added or changed.
    pub image_path: String,
    /// Digest the service had recorded (and kept), when it had one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recorded_sha256: Option<String>,
    /// Digest the edited file carried instead, when it carried one.
    ///
    /// `None` on an addition is the important case: an allowlist entry **without** a digest
    /// bypasses the detector for any binary at that path, so "someone added a path with no
    /// digest" is a weaker decision than the ones the user makes in the tray.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub found_sha256: Option<String>,
    /// `true` when the service put its recorded decision back on disk.
    #[serde(default)]
    pub reverted: bool,
    /// When the edit was found, Unix epoch milliseconds.
    pub at_ms: u64,
}

impl TamperEvent {
    /// One-line, log-safe description (digests abbreviated).
    pub fn summary(&self) -> String {
        let recorded = self
            .recorded_sha256
            .as_deref()
            .map(abbreviate)
            .unwrap_or_else(|| "-".to_string());
        let found = self
            .found_sha256
            .as_deref()
            .map(abbreviate)
            .unwrap_or_else(|| "absent".to_string());
        format!(
            "kind={} path={} recorded={} found={} reverted={}",
            self.kind.code(),
            self.image_path,
            recorded,
            found,
            self.reverted
        )
    }

    /// `true` when the edited entry would skip the detector without a digest.
    pub fn is_digestless_addition(&self) -> bool {
        self.kind == TamperKind::Added && self.found_sha256.is_none()
    }
}

/// File name of the tamper ledger, beside `allowlist.json`.
pub const TAMPER_FILE: &str = "allowlist_tamper.json";
/// Newest records the ledger keeps (an attacker must not be able to grow it without bound).
pub const MAX_TAMPER_RECORDS: usize = 16;
/// Largest tamper ledger a reader will load.
///
/// Sixteen records of a path and two digests are about six kilobytes; a mebibyte is two orders
/// of magnitude of headroom. Before this ceiling the ledger was read with `read_artifact_text`
/// and no size check at all, so a file somebody replaced with a huge one was loaded into the
/// service's memory (once per tamper event) and into `--doctor`'s. The document is evidence,
/// so **an oversized one is refused, never truncated** — and it is preserved before the next
/// event writes beside it (KH-135's rule, applied to the ledger).
pub const MAX_TAMPER_BYTES: u64 = 1024 * 1024;
/// How long `--doctor` keeps reporting a past edit as a warning.
///
/// A hand edit from last month is history; one from last week is the thing the user is asking
/// about. The ledger keeps the record either way — only the `WARN` expires.
pub const TAMPER_WARN_WINDOW_MS: u64 = 7 * 24 * 60 * 60 * 1000;
/// Unauthorized edits held in memory for the logger before the oldest are dropped.
const MAX_PENDING_TAMPER: usize = 32;

/// The ledger document.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TamperLedger {
    /// Format version.
    #[serde(default)]
    pub version: u32,
    /// Newest last.
    #[serde(default)]
    pub events: Vec<TamperEvent>,
}

impl TamperLedger {
    /// When the newest edit was recorded.
    pub fn last_seen_ms(&self) -> Option<u64> {
        self.events.iter().map(|event| event.at_ms).max()
    }

    /// How many of the records are additions without a digest.
    pub fn digestless_additions(&self) -> usize {
        self.events
            .iter()
            .filter(|event| event.is_digestless_addition())
            .count()
    }
}

/// Where the tamper ledger for `allowlist_file` lives.
pub fn tamper_path(allowlist_file: &Path) -> PathBuf {
    allowlist_file.with_file_name(TAMPER_FILE)
}

/// Reads the ledger beside `allowlist_file`.
///
/// A missing ledger is an empty one (nothing was found yet); a damaged ledger is returned with
/// a note instead of being silently treated as empty, because "I cannot read the record" and
/// "there is no record" are different answers.
pub fn load_tamper_ledger(allowlist_file: &Path) -> (TamperLedger, Vec<String>) {
    let path = tamper_path(allowlist_file);
    if !path.exists() {
        return (TamperLedger::default(), Vec::new());
    }
    let artifact = match blackwall_core::robust::read_artifact_text_limited(&path, MAX_TAMPER_BYTES)
    {
        Ok(artifact) => artifact,
        Err(err) => {
            return (
                TamperLedger::default(),
                vec![format!(
                    "{}: {}",
                    path.display(),
                    blackwall_core::robust::describe_io_error(&err)
                )],
            )
        }
    };
    let mut notes = artifact.notes;
    match blackwall_core::robust::parse_json(&artifact.text)
        .map_err(|problem| problem.describe())
        .and_then(|value| {
            serde_json::from_value::<TamperLedger>(value).map_err(|err| err.to_string())
        }) {
        Ok(ledger) => (ledger, notes),
        Err(reason) => {
            notes.push(format!("{}: {reason}", path.display()));
            (TamperLedger::default(), notes)
        }
    }
}

/// Appends `events` to the ledger beside `allowlist_file`.
///
/// Read-modify-write under the same cross-process lock the allowlist uses, newest
/// [`MAX_TAMPER_RECORDS`] kept, atomic replace. Failure is reported, never fatal: the service
/// is in the middle of protecting the machine and the event is already in its log queue.
pub fn record_tamper_events(allowlist_file: &Path, events: &[TamperEvent]) -> Result<(), String> {
    if events.is_empty() {
        return Ok(());
    }
    let path = tamper_path(allowlist_file);
    let _lock =
        blackwall_core::atomic::FileLock::acquire(&path, TAMPER_LOCK_BUDGET).unwrap_or_default();
    let (existing, notes) = load_tamper_ledger(allowlist_file);
    let mut ledger = existing;
    // A ledger this build cannot read (damaged, or larger than the ceiling) is the record of an
    // earlier unauthorised edit. Writing a new event over it would destroy the only copy of
    // that record — so it is moved aside first, exactly as the doctor treats a corrupt
    // `allowlist.json`: a copy is kept, never deleted.
    if !notes.is_empty() {
        preserve_unreadable(&path);
    }
    ledger.version = 1;
    ledger.events.extend(events.iter().cloned());
    if ledger.events.len() > MAX_TAMPER_RECORDS {
        let excess = ledger.events.len() - MAX_TAMPER_RECORDS;
        ledger.events.drain(..excess);
    }
    let body = serde_json::to_vec_pretty(&ledger)
        .map_err(|err| format!("serialise tamper ledger: {err}"))?;
    blackwall_core::atomic::replace(&path, &body)
        .map_err(|err| format!("write {}: {err}", path.display()))
}

/// Renames `path` aside as `<file name>.<kind>-<stamp>`, returning where it went.
///
/// Best effort on purpose: the caller is about to write a fresh document and must not stop
/// protecting because a rename failed. The name is derived from the file's own name, so a
/// folder holding `allowlist.json` ends up with `allowlist.json.oversize-<stamp>` beside it and
/// nothing else is touched.
///
/// Hardening wave 22 moved the implementation to [`blackwall_core::robust::preserve_aside`],
/// so the three writers that needed this rule (`allowlist.json`, the tamper ledger and — new in
/// this wave — the crash ledger and the isolation marker) share one naming scheme and one set of
/// failure modes instead of three copies that could drift.
fn preserve_aside(path: &Path, kind: &str) -> Option<PathBuf> {
    blackwall_core::robust::preserve_aside(path, kind)
}

/// Renames an unreadable tamper ledger aside (`allowlist_tamper.json.corrupt-<stamp>`).
///
/// The ledger is read-modify-written, so the first event after a damaged read used to write a
/// new ledger **over** the damage — the one moment its bytes matter most (KH-143).
fn preserve_unreadable(path: &Path) {
    let _ = preserve_aside(path, "corrupt");
}
/// What the service can truthfully say about a digest mismatch, and what the user can do.
///
/// A hash mismatch has two equally plausible explanations — the program updated itself, or
/// something replaced it — and the service cannot tell them apart from a digest alone. What
/// it *can* do is put the evidence it does have on the screen (was the file signed, does its
/// folder look like a versioned install, how old is the approval) and give the two branches
/// different instructions. Nothing here weakens the protection: the freeze already happened,
/// the bypass stays off, and re-approving is a user action bound to the new digest (wave 9).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MismatchTriage {
    /// Path the user cleared.
    pub image_path: String,
    /// Digest recorded with the decision.
    pub expected: String,
    /// Digest of the file that is there now.
    pub actual: String,
    /// When the decision was recorded, when the allowlist still has it.
    pub approved_at_ms: Option<u64>,
    /// Age of the decision in whole days.
    pub approval_age_days: Option<u64>,
    /// Authenticode verdict: `signed`, `unsigned`, `unknown` or `unavailable`.
    pub signature: String,
    /// Folder component that looks like an application version (`120.0.6099.109`).
    pub version_folder: Option<String>,
    /// `true` when the evidence fits an application updating itself.
    pub likely_update: bool,
    /// The measurements behind [`MismatchTriage::likely_update`], in the user's words.
    pub evidence: Vec<String>,
    /// What to do when the change was an update.
    pub if_update: Vec<String>,
    /// What to do when it was not.
    pub if_not_update: Vec<String>,
}

impl MismatchTriage {
    /// Builds the explanation from what is on disk right now.
    pub fn build(
        image_path: impl Into<String>,
        expected: impl Into<String>,
        actual: impl Into<String>,
        entry: Option<&AllowlistEntry>,
        signature: &str,
        now_ms: u64,
    ) -> Self {
        let image_path = image_path.into();
        let approved_at_ms = entry.map(|entry| entry.added_at_ms);
        let approval_age_days =
            approved_at_ms.map(|at| now_ms.saturating_sub(at) / (24 * 60 * 60 * 1000));
        let version_folder = version_folder(&image_path);

        let signature_label = match signature {
            "signed" => "서명 있음 (Authenticode 유효)",
            "unsigned" => "서명 없음",
            "unknown" => "서명 확인 불가 (파일을 읽지 못했거나 서명이 손상됨)",
            _ => "이 플랫폼에서는 서명을 확인할 수 없음",
        };
        let mut evidence = vec![format!("현재 파일: {signature_label}")];
        if let Some(folder) = &version_folder {
            evidence.push(format!("버전 형식의 설치 폴더: {folder}"));
        }
        match approval_age_days {
            Some(days) => evidence.push(format!("이 승인은 약 {days}일 전에 기록되었습니다")),
            None => evidence.push("승인 시각을 읽을 수 없습니다".to_string()),
        }

        let likely_update = signature == "signed" && version_folder.is_some();
        let if_update = vec![
            "방금 그 프로그램이 스스로 업데이트했는지 확인하십시오 (업데이트 창, 최근 설치 시각)."
                .to_string(),
            "정품이라면 트레이의 [오탐: 재개]로 새 파일을 승인하십시오 — 승인은 경로가 아니라 \
             그 파일의 해시에 묶이므로, 다음에 또 바뀌면 다시 판단합니다."
                .to_string(),
        ];
        let if_not_update = vec![
            "재개하지 마십시오. 동결된 프로세스와 메모리 덤프는 그대로 보존됩니다.".to_string(),
            "`blackwall-svc --support-bundle C:\\Temp`로 기록을 보관하고, 사건 폴더의 \
             incident.json에서 이 안내를 다시 확인하십시오."
                .to_string(),
            format!(
                "그 경로의 낡은 승인을 지우려면 `blackwall-svc --allowlist-remove \"{image_path}\"`."
            ),
        ];

        Self {
            image_path,
            expected: expected.into(),
            actual: actual.into(),
            approved_at_ms,
            approval_age_days,
            signature: signature.to_string(),
            version_folder,
            likely_update,
            evidence,
            if_update,
            if_not_update,
        }
    }

    /// The one-line summary `incident.json` carries as `allowlist.note`.
    pub fn summary(&self) -> String {
        if self.likely_update {
            "허용 목록 경로의 바이너리가 바뀌어 차단했습니다 — 서명된 프로그램이 버전 폴더에서 \
             교체되었으므로 정상 업데이트일 수 있습니다. 정품이면 트레이에서 다시 승인하십시오."
                .to_string()
        } else {
            "허용 목록 경로의 바이너리가 바뀌어 차단했습니다 — 정상 업데이트일 수도, 교체일 수도 \
             있습니다. 방금 업데이트한 것이 아니라면 재개하지 말고 지원 번들을 보관하십시오."
                .to_string()
        }
    }
}

/// The path component that looks like an application version, when there is one.
///
/// Autoupdating Windows applications install into a versioned folder — Chrome into
/// `…\Chrome\Application\120.0.6099.109\`, Discord into `…\Discord\app-1.0.9034\` — so the
/// folder changing together with the file is evidence *for* an update and against nothing.
/// It is deliberately only evidence: a dropper can create `app-1.0.0` too, which is why the
/// branch still asks the user and never resumes on its own.
pub fn version_folder(path: &str) -> Option<String> {
    let normalized = path.replace('\\', "/");
    for component in normalized.split('/') {
        let candidate = component.trim();
        if candidate.is_empty() || candidate.len() > 40 {
            continue;
        }
        let core = candidate
            .strip_prefix("app-")
            .or_else(|| candidate.strip_prefix("App-"))
            .or_else(|| candidate.strip_prefix('v'))
            .unwrap_or(candidate);
        let dots = core.matches('.').count();
        let numeric = !core.is_empty()
            && core.len() >= 3
            && core.starts_with(|c: char| c.is_ascii_digit())
            && core.chars().all(|c| c.is_ascii_digit() || c == '.')
            && (1..=4).contains(&dots);
        if numeric {
            return Some(candidate.to_string());
        }
    }
    None
}

/// File format: a JSON object with a version and the entries, so a later schema change
/// can migrate instead of guessing.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct AllowlistFile {
    version: u32,
    entries: Vec<AllowlistEntry>,
}

/// Current on-disk format version.
const FORMAT_VERSION: u32 = 1;

/// One cached digest, valid while the file's size and mtime are unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
struct CachedDigest {
    size: u64,
    modified_ms: u64,
    /// `None` records a failed read, so a locked file is not re-tried on every event.
    sha256: Option<String>,
    checked_at_ms: u64,
}

/// In-memory allowlist, optionally backed by a JSON file.
#[derive(Debug)]
pub struct AllowlistStore {
    path: Option<PathBuf>,
    entries: RwLock<Vec<AllowlistEntry>>,
    /// Problem met while loading, kept for the start-up log.
    load_error: Option<String>,
    /// The file content this store last read or wrote (the base of the three-way merge).
    ///
    /// Without it a rewrite could only be "whatever is in memory now", which is how an
    /// approval the user had just removed came back (hardening wave 17).
    baseline: RwLock<Vec<AllowlistEntry>>,
    /// `(size, modified_ms)` of the file as this store last saw it; `None` = no file.
    stamp: Mutex<Option<(u64, u64)>>,
    /// When the file was last looked at, so the fast path does not `metadata()` per event.
    last_check_ms: AtomicU64,
    /// How many external edits this store has adopted (logs/tests).
    reloads: AtomicU64,
    /// Changes adopted from the file, as counts (`added`, `removed`).
    reloaded_entries: AtomicU64,
    /// Digest cache, bounded by [`MAX_HASH_CACHE`] (KH-003: no unbounded growth).
    hashes: Mutex<HashMap<String, CachedDigest>>,
    /// Files actually read for a digest (tests assert the cache avoids re-reads).
    hashed: AtomicU64,
    verified: AtomicU64,
    mismatches: AtomicU64,
    unverified: AtomicU64,
    /// The last mismatch, taken by the service so it is logged once.
    last_mismatch: Mutex<Option<MismatchNotice>>,
    /// Unauthorized edits waiting to be logged, bounded by [`MAX_PENDING_TAMPER`].
    pending_tamper: Mutex<Vec<TamperEvent>>,
    /// Reloads the fast path adopted, waiting to be logged, bounded by
    /// [`MAX_PENDING_RELOADS`].
    pending_reloads: Mutex<Vec<ReloadReport>>,
    /// How many unauthorized edits this store has recorded.
    tampers: AtomicU64,
    /// An allowlist too large to read that the last write moved aside.
    last_oversize: Mutex<Option<PreservedAllowlist>>,
}

impl AllowlistStore {
    /// Store that is never persisted (tests, platforms without a writable data folder).
    pub fn in_memory() -> Self {
        Self::with_path(None)
    }

    fn with_path(path: Option<PathBuf>) -> Self {
        Self {
            path,
            entries: RwLock::new(Vec::new()),
            load_error: None,
            baseline: RwLock::new(Vec::new()),
            stamp: Mutex::new(None),
            last_check_ms: AtomicU64::new(0),
            reloads: AtomicU64::new(0),
            reloaded_entries: AtomicU64::new(0),
            hashes: Mutex::new(HashMap::new()),
            hashed: AtomicU64::new(0),
            verified: AtomicU64::new(0),
            mismatches: AtomicU64::new(0),
            unverified: AtomicU64::new(0),
            last_mismatch: Mutex::new(None),
            pending_tamper: Mutex::new(Vec::new()),
            pending_reloads: Mutex::new(Vec::new()),
            tampers: AtomicU64::new(0),
            last_oversize: Mutex::new(None),
        }
    }

    /// Loads `path` (if any). A missing file is normal; a corrupt file is reported and
    /// treated as empty.
    pub fn load(path: Option<PathBuf>) -> Self {
        let mut store = Self::with_path(path);

        let Some(path) = store.path.clone() else {
            return store;
        };
        if !path.exists() {
            return store;
        }

        // A byte-order mark or UTF-16 encoding must not cost the user their allowlist: losing
        // it means their answered false-positive questions are asked again (a resumed backup
        // agent gets frozen a second time). The document is read through `robust`, and any
        // repair is recorded so the log still shows what the file looked like. A file above
        // [`MAX_ALLOWLIST_BYTES`] is not read at all (hardening wave 21).
        match read_file(&path) {
            Ok((entries, notes)) => {
                if let Ok(mut slot) = store.entries.write() {
                    *slot = entries;
                }
                if !notes.is_empty() {
                    store.load_error = Some(format!("{}: {}", path.display(), notes.join("; ")));
                }
            }
            Err(problem) => store.load_error = Some(problem.reason(&path)),
        }

        // What the file looked like at load time: the base a later rewrite merges against
        // (hardening wave 17). A damaged file still gets a stamp, so the store does not read
        // it again on every event.
        if let Ok(entries) = store.entries.read() {
            if let Ok(mut baseline) = store.baseline.write() {
                *baseline = entries.clone();
            }
        }
        if let Ok(mut stamp) = store.stamp.lock() {
            *stamp = read_stamp(&path);
        }
        store
    }

    /// Path this store persists to, when it has one.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Error met while loading, when the file was unreadable or malformed.
    pub fn load_error(&self) -> Option<&str> {
        self.load_error.as_deref()
    }

    /// Number of entries.
    pub fn len(&self) -> usize {
        self.entries.read().map(|e| e.len()).unwrap_or(0)
    }

    /// `true` when no executable is allowlisted.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Copy of the entries, in insertion order.
    pub fn entries(&self) -> Vec<AllowlistEntry> {
        self.entries
            .read()
            .map(|entries| entries.clone())
            .unwrap_or_default()
    }

    /// `true` when `image_path` is listed (path only, **no digest check**).
    ///
    /// Kept for audit/UI code that only asks "did the user ever clear this path?"; the
    /// detection fast path must use [`AllowlistStore::check`] instead.
    pub fn contains(&self, image_path: &Path) -> bool {
        let needle = normalise(image_path);
        if needle.is_empty() {
            return false;
        }
        self.entries
            .read()
            .map(|entries| {
                entries
                    .iter()
                    .any(|entry| normalise_str(&entry.image_path) == needle)
            })
            .unwrap_or(false)
    }

    /// The entry for `image_path` (normalised), when the user cleared it.
    ///
    /// Used by the mismatch explanation: the approval *date* is what separates "the app
    /// updated itself this morning" from "a file was replaced months after I approved it".
    pub fn entry_for(&self, image_path: &Path) -> Option<AllowlistEntry> {
        let needle = normalise(image_path);
        if needle.is_empty() {
            return None;
        }
        self.entries
            .read()
            .ok()?
            .iter()
            .find(|entry| normalise_str(&entry.image_path) == needle)
            .cloned()
    }

    /// Decides whether `image` may skip the detector, hashing it when the entry carries a
    /// digest.
    pub fn check(&self, image: &Path) -> AllowlistMatch {
        self.check_at(image, now_ms())
    }

    /// [`AllowlistStore::check`] with an explicit clock (tests, and callers that already
    /// have one).
    pub fn check_at(&self, image: &Path, now_ms: u64) -> AllowlistMatch {
        self.evaluate(image, now_ms, true)
    }

    /// The same verdict, **without** counting it as a detection or storing the mismatch notice.
    ///
    /// The response path asks the question the fast path has just answered, to put the reason
    /// into `incident.json`. Counting that second look would make [`Self::mismatch_count`] mean
    /// "events" for one caller and "checks" for another — a counter that lies is worse than
    /// no counter — and the digest is cached, so the quiet look costs no I/O.
    pub fn verdict_quietly(&self, image: &Path) -> AllowlistMatch {
        self.evaluate(image, now_ms(), false)
    }

    fn evaluate(&self, image: &Path, now_ms: u64, count: bool) -> AllowlistMatch {
        // Adopt an external edit before answering (hardening wave 17): a removal made in the
        // dashboard must stop the bypass on the next event, not at the next restart. Throttled
        // inside (`REFRESH_INTERVAL_MS`), so this is one `metadata()` per half second.
        //
        // The report is kept for the service's log. Whichever of the two readers of the file
        // gets there first adopts the edit, and the other then finds nothing changed: dropped
        // here, an edit this path adopted was never logged (`allowlist_reloaded`) although the
        // service had acted on it.
        if let Some(report) = self.refresh_if_changed(now_ms) {
            self.note_reload(report);
        }

        let needle = normalise(image);
        if needle.is_empty() {
            return AllowlistMatch::NotListed;
        }

        let entry = {
            let Ok(entries) = self.entries.read() else {
                return AllowlistMatch::NotListed;
            };
            entries
                .iter()
                .find(|entry| normalise_str(&entry.image_path) == needle)
                .cloned()
        };
        let Some(entry) = entry else {
            return AllowlistMatch::NotListed;
        };
        let Some(expected) = entry
            .sha256
            .as_deref()
            .map(str::trim)
            .filter(|digest| !digest.is_empty())
        else {
            return AllowlistMatch::Allowed;
        };
        let expected = expected.to_string();

        let metadata = match std::fs::metadata(image) {
            Ok(metadata) => metadata,
            Err(err) => {
                if count {
                    self.unverified.fetch_add(1, Ordering::Relaxed);
                }
                return AllowlistMatch::Unverified {
                    reason: blackwall_core::robust::describe_io_error(&err),
                };
            }
        };
        let size = metadata.len();
        let modified_ms = modified_ms(&metadata);

        match self.lookup_digest(&needle, size, modified_ms, now_ms) {
            Some(CachedDigest {
                sha256: Some(actual),
                ..
            }) => self.judge(&entry.image_path, &expected, &actual, now_ms, count),
            Some(CachedDigest { sha256: None, .. }) => {
                if count {
                    self.unverified.fetch_add(1, Ordering::Relaxed);
                }
                AllowlistMatch::Unverified {
                    reason: "the file could not be read when it was checked".to_string(),
                }
            }
            None => {
                let digest = crate::runtime::sha256_file(image);
                if digest.is_some() && count {
                    self.hashed.fetch_add(1, Ordering::Relaxed);
                }
                self.store_digest(&needle, size, modified_ms, digest.clone(), now_ms);
                match digest {
                    Some(actual) => {
                        self.judge(&entry.image_path, &expected, &actual, now_ms, count)
                    }
                    None => {
                        if count {
                            self.unverified.fetch_add(1, Ordering::Relaxed);
                        }
                        AllowlistMatch::Unverified {
                            reason: "the file could not be read".to_string(),
                        }
                    }
                }
            }
        }
    }

    fn judge(
        &self,
        image_path: &str,
        expected: &str,
        actual: &str,
        now_ms: u64,
        count: bool,
    ) -> AllowlistMatch {
        if hex_eq(expected, actual) {
            if count {
                self.verified.fetch_add(1, Ordering::Relaxed);
            }
            return AllowlistMatch::Verified {
                sha256: actual.to_string(),
            };
        }
        if count {
            self.mismatches.fetch_add(1, Ordering::Relaxed);
            let notice = MismatchNotice {
                image_path: image_path.to_string(),
                expected: expected.to_string(),
                actual: actual.to_string(),
                at_ms: now_ms,
            };
            if let Ok(mut slot) = self.last_mismatch.lock() {
                *slot = Some(notice);
            }
        }
        AllowlistMatch::HashMismatch {
            expected: expected.to_string(),
            actual: actual.to_string(),
        }
    }

    fn lookup_digest(
        &self,
        key: &str,
        size: u64,
        modified_ms: u64,
        now_ms: u64,
    ) -> Option<CachedDigest> {
        let cache = self.hashes.lock().ok()?;
        let cached = cache.get(key)?;
        if cached.size != size || cached.modified_ms != modified_ms {
            return None;
        }
        if now_ms.saturating_sub(cached.checked_at_ms) >= HASH_CACHE_TTL_MS {
            return None;
        }
        Some(cached.clone())
    }

    fn store_digest(
        &self,
        key: &str,
        size: u64,
        modified_ms: u64,
        sha256: Option<String>,
        now_ms: u64,
    ) {
        let Ok(mut cache) = self.hashes.lock() else {
            return;
        };
        if cache.len() >= MAX_HASH_CACHE && !cache.contains_key(key) {
            cache.retain(|_, value| now_ms.saturating_sub(value.checked_at_ms) < HASH_CACHE_TTL_MS);
            if cache.len() >= MAX_HASH_CACHE {
                // Still full of fresh entries: drop the least recently checked one.
                if let Some(oldest) = cache
                    .iter()
                    .min_by_key(|(_, value)| value.checked_at_ms)
                    .map(|(key, _)| key.clone())
                {
                    cache.remove(&oldest);
                }
            }
        }
        cache.insert(
            key.to_string(),
            CachedDigest {
                size,
                modified_ms,
                sha256,
                checked_at_ms: now_ms,
            },
        );
    }

    /// Number of digests actually read from disk (tests prove the cache works).
    pub fn hashed_files(&self) -> u64 {
        self.hashed.load(Ordering::Relaxed)
    }

    /// Number of checks that matched a recorded digest.
    pub fn verified_count(&self) -> u64 {
        self.verified.load(Ordering::Relaxed)
    }

    /// Number of checks that found a different binary at an allowlisted path.
    pub fn mismatch_count(&self) -> u64 {
        self.mismatches.load(Ordering::Relaxed)
    }

    /// Number of allowlisted paths that could not be hashed.
    pub fn unverified_count(&self) -> u64 {
        self.unverified.load(Ordering::Relaxed)
    }

    /// Takes the last mismatch so the caller can log it once.
    pub fn take_mismatch_notice(&self) -> Option<MismatchNotice> {
        self.last_mismatch
            .lock()
            .ok()
            .and_then(|mut slot| slot.take())
    }

    /// Takes the report of an oversized file that a write moved aside, once.
    pub fn take_oversize_notice(&self) -> Option<PreservedAllowlist> {
        self.last_oversize
            .lock()
            .ok()
            .and_then(|mut slot| slot.take())
    }

    /// Adds an entry (replacing an entry with the same path) and persists the file.
    ///
    /// Returns the number of entries after the change. A persistence failure is returned
    /// to the caller but the in-memory entry stays: the running session still honours the
    /// decision, and the caller logs that it will not survive a restart.
    pub fn add(&self, entry: AllowlistEntry) -> Result<usize, String> {
        let needle = normalise_str(&entry.image_path);
        let count = {
            let mut entries = self
                .entries
                .write()
                .map_err(|_| "allowlist lock poisoned".to_string())?;
            entries.retain(|existing| normalise_str(&existing.image_path) != needle);
            entries.push(entry);
            if entries.len() > MAX_ENTRIES {
                // Append order is decision order: the front is the oldest decision.
                let excess = entries.len() - MAX_ENTRIES;
                entries.drain(..excess);
            }
            entries.len()
        };
        self.persist()?;
        Ok(count)
    }

    /// Removes an entry by path, returning whether something was removed.
    pub fn remove(&self, image_path: &Path) -> Result<bool, String> {
        let needle = normalise(image_path);
        let removed = {
            let mut entries = self
                .entries
                .write()
                .map_err(|_| "allowlist lock poisoned".to_string())?;
            let before = entries.len();
            entries.retain(|existing| normalise_str(&existing.image_path) != needle);
            entries.len() != before
        };
        if removed {
            self.persist()?;
        }
        Ok(removed)
    }

    /// Writes the current entries atomically, merging with anybody else's change first.
    /// A store without a path is a no-op.
    ///
    /// The write is a three-way merge (see [`merge_entries`]) between the file this store last
    /// saw ([`Self::baseline`]), what it holds now ([`Self::entries`]) and what is on disk
    /// right now. Merging — instead of writing memory over the file — is what stops a removed
    /// approval from coming back: the running service keeps its entries in memory, and an
    /// elevated `blackwall-svc --allowlist-remove` drops one **from the file**; the next
    /// `[오탐: 재개]` used to rewrite the whole file from memory and undo the removal.
    ///
    /// The read-merge-write runs under the **kernel's own** exclusive lock on the file
    /// (`blackwall_core::atomic::FileLock`: `flock` on Unix, `LockFileEx` on Windows), so a
    /// writer that overlaps ours waits instead of racing. That is what closed
    /// `writers_that_overlap_keep_every_decision` (Windows runner, twice on 2026-12-14): the
    /// wave-17 directory lock was advisory in practice — a writer that spent its 1.5 s budget
    /// wrote anyway, and the staleness rule could hand a live writer's lock to a second one.
    ///
    /// The wait is still bounded, because a decision the user just made must not be dropped
    /// because another process is wedged. So the write keeps two guards of its own for the
    /// unlocked path, and both compare the file's **bytes**: two same-size bodies written
    /// inside one Windows timer tick carry the same `(len, mtime)` stamp, which is exactly how
    /// the old check missed the writer that slipped in.
    ///
    /// Those guards shorten the window; they do not close it, and this is measured rather than
    /// argued: with the lock forced to fail (2026-12-15), eight overlapping writers still lost
    /// decisions with both guards in place, because a writer can rename its body *after* our
    /// read-back and nothing we can read afterwards tells us it existed. Mutual exclusion is
    /// the only thing that makes "no decision is ever lost" a proof, so the lock is the fix and
    /// the guards are what is left when a holder is wedged.
    pub fn persist(&self) -> Result<(), String> {
        let Some(path) = self.path.as_ref() else {
            return Ok(());
        };

        let memory = self
            .entries
            .read()
            .map(|entries| entries.clone())
            .map_err(|_| "allowlist lock poisoned".to_string())?;
        let base = self
            .baseline
            .read()
            .map(|entries| entries.clone())
            .unwrap_or_default();

        let mut changes: Vec<TamperChange> = Vec::new();
        let mut written: Result<(), String> = Ok(());
        for attempt in 0..PERSIST_ATTEMPTS {
            // Per attempt, so a writer that could not have the lock inside its budget still
            // makes its decision durable instead of giving up. `None` means another writer held
            // it for the whole budget (or the folder refused a lock file); the merge and the
            // two guards below are what keep the decision then. The guard is dropped at the end
            // of the iteration, before the tamper ledger (which has a lock of its own) is
            // touched — waiting twice inside one critical section is what turned six
            // overlapping approvals into a queue on a slow disk.
            let _guard =
                blackwall_core::atomic::FileLock::acquire(path, LOCK_BUDGET).unwrap_or_default();
            // The body as it was before our read: **bytes**, not the `(len, mtime)` stamp.
            let before = std::fs::read(path).ok();
            // A file that cannot be read is not merged against (nothing to merge with): the
            // session's decisions are written as they are, which is what the store did before
            // this wave and what keeps a damaged file from silently emptying the allowlist.
            //
            // An **oversized** file is the one case where writing "as they are" would destroy
            // something we could not even look at, so it is moved aside first: the decision the
            // user just made is written beside the evidence, not on top of it (wave 21).
            let disk = if path.is_file() {
                match read_file(path) {
                    Ok((entries, _notes)) => Some(entries),
                    Err(problem) if problem.keeps_bytes() => {
                        let bytes = match &problem {
                            ReadProblem::TooLarge { bytes } => *bytes,
                            _ => 0,
                        };
                        let kept = preserve_aside(path, "oversize");
                        if let Ok(mut slot) = self.last_oversize.lock() {
                            *slot = Some(PreservedAllowlist {
                                path: path.display().to_string(),
                                preserved_to: kept
                                    .as_ref()
                                    .map(|target| target.display().to_string()),
                                bytes,
                            });
                        }
                        Some(Vec::new())
                    }
                    Err(_) => None,
                }
            } else {
                Some(Vec::new())
            };
            let (merged, found) = match disk {
                Some(disk) => reconcile_entries(&base, &memory, &disk),
                None => (memory.clone(), Vec::new()),
            };
            changes = found;
            // Guard 1: somebody wrote between our read and now — reachable only when the lock
            // was not ours. Merge again against the newer body, which costs one read.
            if std::fs::read(path).ok() != before {
                if attempt + 1 < PERSIST_ATTEMPTS {
                    std::thread::sleep(PERSIST_PAUSE);
                }
                continue;
            }
            let body = match serialise_file(&merged) {
                Ok(body) => body,
                Err(err) => {
                    written = Err(err);
                    break;
                }
            };
            if let Err(err) = blackwall_core::atomic::replace(path, &body) {
                written = Err(format!("write {}: {err}", path.display()));
                break;
            }
            // Guard 2: read our own write back. Our merge is a decision only while it is the
            // body on disk; if a writer that never saw it renamed its own merge in between, the
            // next pass merges on top of *that* (its entries are in the file, so nothing of
            // theirs is dropped) and writes again. When the attempts run out the write is
            // reported as a failure rather than as success: the caller keeps the decision in
            // memory and can say that it is not on disk, which is the truthful answer.
            if std::fs::read(path).ok().as_deref() != Some(body.as_slice()) {
                if attempt + 1 < PERSIST_ATTEMPTS {
                    std::thread::sleep(PERSIST_PAUSE);
                    continue;
                }
                written = Err(format!(
                    "{}: another writer replaced the file while this decision was being written",
                    path.display()
                ));
                break;
            }
            if let Ok(mut entries) = self.entries.write() {
                *entries = merged.clone();
            }
            if let Ok(mut baseline) = self.baseline.write() {
                *baseline = merged;
            }
            if let Ok(mut stamp) = self.stamp.lock() {
                *stamp = read_stamp(path);
            }
            break;
        }
        // An external edit found while writing is an event too (wave 19): a hand edit that
        // lands just before a user press would otherwise be merged in silently and only
        // surface at the next read.
        self.note_tamper(path, &changes, now_ms());
        written
    }

    /// Adopts an edit somebody else made to the file, if there is one.
    ///
    /// Returns a report when the file had changed since this store last looked at it (and it
    /// was therefore read), `None` when nothing needed doing. Called from the fast path, so it
    /// is throttled by [`REFRESH_INTERVAL_MS`] and a same-second edit is still caught: the
    /// stamp it compares is the file's size and mtime, not the clock.
    ///
    /// This is the other half of the wave-17 fix. Merging on write keeps a removal from being
    /// undone *when the service writes next*; refreshing makes the removal take effect **now**,
    /// in the running service, instead of at the next restart — a compromised binary the user
    /// removed must stop bypassing immediately, not after a reboot.
    pub fn refresh_if_changed(&self, now_ms: u64) -> Option<ReloadReport> {
        let path = self.path.as_ref()?;
        let last = self.last_check_ms.load(Ordering::Relaxed);
        if now_ms >= last && now_ms - last < REFRESH_INTERVAL_MS {
            return None;
        }
        self.last_check_ms.store(now_ms, Ordering::Relaxed);

        let current = read_stamp(path);
        let seen = self.stamp.lock().map(|stamp| *stamp).unwrap_or(current);
        if current == seen {
            return None;
        }

        let previous = self
            .entries
            .read()
            .map(|entries| entries.clone())
            .unwrap_or_default();
        let base = self
            .baseline
            .read()
            .map(|entries| entries.clone())
            .unwrap_or_default();

        let (disk, notes) = match current {
            None => (Vec::new(), Vec::new()),
            Some(_) => match read_file(path) {
                Ok((entries, notes)) => (entries, notes),
                Err(problem) => {
                    // A file that no longer parses does not empty the session's decisions;
                    // the stamp still moves so it is not re-read on every event, and the
                    // reason travels with the report.
                    if let Ok(mut stamp) = self.stamp.lock() {
                        *stamp = current;
                    }
                    return Some(ReloadReport {
                        entries: previous.len(),
                        added: 0,
                        removed: 0,
                        notes: Vec::new(),
                        error: Some(problem.reason(path)),
                        tampered: 0,
                        reverted: false,
                    });
                }
            },
        };

        let (merged, changes) = reconcile_entries(&base, &previous, &disk);
        // The recorded decisions are ours, so a body somebody else changed is put back on
        // disk before it can survive a restart: a hand-edited digest that the running
        // service ignores for one session would be read as the user's decision next time.
        // The repair re-reads under the cross-process lock, because another writer may have
        // added an entry between our read and this write.
        let mut reverted = false;
        let mut found = changes.clone();
        if !changes.is_empty() {
            let (restored, extra) = self.restore_recorded_decisions(path, now_ms, &changes);
            reverted = restored;
            found.extend(extra);
            self.note_tamper(path, &found, now_ms);
        }
        let merged = if reverted {
            match read_file(path) {
                Ok((entries, _)) => entries,
                Err(_) => merged,
            }
        } else {
            merged
        };
        let mut added = 0;
        let mut removed = 0;
        for entry in &merged {
            if !previous
                .iter()
                .any(|old| normalise_str(&old.image_path) == normalise_str(&entry.image_path))
            {
                added += 1;
            }
        }
        for entry in &previous {
            if !merged
                .iter()
                .any(|new| normalise_str(&new.image_path) == normalise_str(&entry.image_path))
            {
                removed += 1;
            }
        }

        if let Ok(mut entries) = self.entries.write() {
            *entries = merged.clone();
        }
        if let Ok(mut baseline) = self.baseline.write() {
            // `merged` is what the file holds now (a reverted body included), so it — not the
            // content that was read — is the base of the next merge.
            *baseline = merged.clone();
        }
        if let Ok(mut stamp) = self.stamp.lock() {
            *stamp = current;
        }
        self.reloads.fetch_add(1, Ordering::Relaxed);
        self.reloaded_entries
            .fetch_add((added + removed) as u64, Ordering::Relaxed);

        Some(ReloadReport {
            entries: merged.len(),
            added,
            removed,
            notes,
            error: None,
            tampered: found.len(),
            reverted,
        })
    }

    /// Writes this store's recorded decisions back over an externally edited file.
    ///
    /// The write is the same three-way reconcile as [`AllowlistStore::persist`], run on a
    /// **fresh** read inside the cross-process lock, so a legitimately added entry that
    /// appeared in the meantime is kept. Returns whether the file is back to this store's
    /// decisions, plus any edit that arrived between the two reads and is not in `already`
    /// (the caller reports all of them as one finding, once).
    fn restore_recorded_decisions(
        &self,
        path: &Path,
        _now_ms: u64,
        already: &[TamperChange],
    ) -> (bool, Vec<TamperChange>) {
        let _lock =
            blackwall_core::atomic::FileLock::acquire(path, LOCK_BUDGET).unwrap_or_default();
        let Ok((latest, _)) = read_file(path) else {
            // The file cannot be read at all: leave it exactly as it is (a damaged document is
            // the doctor's job, not this path's), and keep the in-memory decisions.
            return (false, Vec::new());
        };
        let Ok(memory) = self.entries.read().map(|entries| entries.clone()) else {
            return (false, Vec::new());
        };
        let base = self
            .baseline
            .read()
            .map(|entries| entries.clone())
            .unwrap_or_default();
        let (merged, more) = reconcile_entries(&base, &memory, &latest);
        let extra: Vec<TamperChange> = more
            .into_iter()
            .filter(|change| {
                !already.iter().any(|seen| {
                    seen.kind == change.kind && seen.entry.image_path == change.entry.image_path
                })
            })
            .collect();
        if merged == latest {
            return (false, extra);
        }
        match write_file(path, &merged) {
            Ok(()) => {
                if let Ok(mut stamp) = self.stamp.lock() {
                    *stamp = read_stamp(path);
                }
                (true, extra)
            }
            Err(_) => (false, extra),
        }
    }

    /// Queues tamper events for the logger and appends them to the tamper ledger.
    fn note_tamper(&self, path: &Path, changes: &[TamperChange], now_ms: u64) {
        if changes.is_empty() {
            return;
        }
        let events: Vec<TamperEvent> = changes.iter().map(|change| change.event(now_ms)).collect();
        self.tampers
            .fetch_add(events.len() as u64, Ordering::Relaxed);
        if let Ok(mut queue) = self.pending_tamper.lock() {
            queue.extend(events.iter().cloned());
            if queue.len() > MAX_PENDING_TAMPER {
                let excess = queue.len() - MAX_PENDING_TAMPER;
                queue.drain(..excess);
            }
        }
        // The ledger is what `--doctor` reads in another process; a failure to write it must
        // not stop the reload (the in-memory queue still carries the event).
        let _ = record_tamper_events(path, &events);
    }

    /// Takes the queued tamper events so the service can log each one exactly once.
    pub fn take_tamper_notices(&self) -> Vec<TamperEvent> {
        self.pending_tamper
            .lock()
            .map(|mut queue| std::mem::take(&mut *queue))
            .unwrap_or_default()
    }

    /// Queues a reload the fast path adopted, when it has something to say.
    ///
    /// The same rule as the service's log: a file that changed without adding or dropping an
    /// entry, and read cleanly, is adopted silently.
    fn note_reload(&self, report: ReloadReport) {
        if !report.changed() && report.error.is_none() {
            return;
        }
        if let Ok(mut queue) = self.pending_reloads.lock() {
            queue.push(report);
            if queue.len() > MAX_PENDING_RELOADS {
                let excess = queue.len() - MAX_PENDING_RELOADS;
                queue.drain(..excess);
            }
        }
    }

    /// Takes the reloads the fast path adopted, oldest first, so the service can log each one
    /// exactly once. A reload returned by [`Self::refresh_if_changed`] itself is never queued:
    /// its caller already holds the report.
    pub fn take_reload_notices(&self) -> Vec<ReloadReport> {
        self.pending_reloads
            .lock()
            .map(|mut queue| std::mem::take(&mut *queue))
            .unwrap_or_default()
    }

    /// Number of external edits this store has recorded.
    pub fn tamper_count(&self) -> u64 {
        self.tampers.load(Ordering::Relaxed)
    }

    /// How many times an external edit to the file has been adopted.
    pub fn reload_count(&self) -> u64 {
        self.reloads.load(Ordering::Relaxed)
    }

    /// How many entries were added or dropped by those adoptions.
    pub fn reloaded_entry_count(&self) -> u64 {
        self.reloaded_entries.load(Ordering::Relaxed)
    }
}

/// What one [`AllowlistStore::refresh_if_changed`] adopted from the file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReloadReport {
    /// Entries the store holds after the refresh.
    pub entries: usize,
    /// Paths this store learned from the file.
    pub added: usize,
    /// Paths the file no longer has, which this store therefore stopped trusting.
    pub removed: usize,
    /// Repairs the read made (`sanitize`, BOM, ...).
    pub notes: Vec<String>,
    /// Why the file could not be adopted, when it could not be read.
    pub error: Option<String>,
    /// Unauthorized edits found in this pass (see [`TamperEvent`]).
    pub tampered: usize,
    /// `true` when this store put its recorded decisions back on disk.
    pub reverted: bool,
}

impl ReloadReport {
    /// `true` when the file changed something (an add, a removal, or both).
    pub fn changed(&self) -> bool {
        self.added > 0 || self.removed > 0
    }
}

/// Upper bound on the fast path's reloads waiting for the service to log them.
///
/// The service drains the queue on every status read (the tray polls every two seconds), so
/// this is only reached when nothing reads the status at all; the oldest are dropped first.
pub const MAX_PENDING_RELOADS: usize = 16;

/// How often the fast path may look at the file's stamp.
///
/// One `metadata()` every half second is nothing next to the digest work an allowlisted path
/// already costs, and it is short enough that "I removed that entry" takes effect before the
/// user can press the button again.
pub const REFRESH_INTERVAL_MS: u64 = 500;

/// How long a writer waits for another process's allowlist lock.
///
/// The lock itself is the kernel's (see [`blackwall_core::atomic::FileLock`]), so this budget
/// only bounds a *wedged* holder: ordinary contention is a read and one small write, and the
/// wait is a real wait rather than a poll that ends in an unlocked write.
const LOCK_BUDGET: std::time::Duration = std::time::Duration::from_millis(1500);

/// How many times a write re-merges when the file changed around it.
///
/// The lock is bounded by design (a decision the user just made must not be dropped because
/// another process was slow), so a writer that could not have it verifies its own body instead:
/// it re-merges when the file changed under it, and again when its write is not what it reads
/// back. Five attempts is far more than the contention this file sees (a click, a removal, a
/// doctor run) and still bounded.
const PERSIST_ATTEMPTS: usize = 5;

/// Pause before re-merging, so two writers that collided do not collide again at once.
const PERSIST_PAUSE: std::time::Duration = std::time::Duration::from_millis(4);

/// How long the tamper ledger's own lock is waited for.
///
/// Shorter than the allowlist's budget on purpose: the ledger is a diagnostic record whose
/// event is already in the log and in the in-memory queue, so a busy ledger is worth giving up
/// on (the next read-modify-write still replaces the file atomically) — while a writer that
/// waits here must never be waiting inside the allowlist's critical section.
const TAMPER_LOCK_BUDGET: std::time::Duration = std::time::Duration::from_millis(400);

/// `(size, modified_ms)` of the file, or `None` when there is no regular file.
fn read_stamp(path: &Path) -> Option<(u64, u64)> {
    let metadata = std::fs::metadata(path).ok()?;
    if !metadata.is_file() {
        return None;
    }
    Some((metadata.len(), modified_ms(&metadata)))
}

/// Three-way reconcile of an allowlist file.
///
/// * `base`   — the file as this store last read or wrote it.
/// * `memory` — what this store holds now (base plus *our* adds, body changes and removals).
/// * `disk`   — the file as it is right now (base plus *somebody else's* edits).
///
/// Existence follows "a removal wins": a user who removed a decision is never overruled by a
/// memory that still lists it. A body follows **this service's recorded decision**, which is
/// the part hardening wave 19 added:
///
/// * `disk` unchanged from `base`, `memory` changed → **our** change (a re-decision in the tray)
///   is written. Before wave 19 the disk copy won, so re-approving a program that had updated
///   itself put the *old* digest back and the program was frozen again on its next write.
/// * `disk` changed from `base`, `memory` unchanged → an **external** edit. The body is kept
///   as recorded and the change is returned as a [`TamperChange`]: a hand-edited digest must
///   not re-bind the user's approval to another binary.
/// * both changed → `memory` wins, reported the same way.
/// * path not in `base` → somebody else's addition: adopted (a user may add an entry by hand
///   or through a tool) and reported.
fn reconcile_entries(
    base: &[AllowlistEntry],
    memory: &[AllowlistEntry],
    disk: &[AllowlistEntry],
) -> (Vec<AllowlistEntry>, Vec<TamperChange>) {
    let key = |entry: &AllowlistEntry| normalise_str(&entry.image_path);
    let base_keys: Vec<String> = base.iter().map(key).collect();

    let mut merged: Vec<AllowlistEntry> = Vec::with_capacity(disk.len() + 4);
    let mut changes: Vec<TamperChange> = Vec::new();

    for entry in disk {
        let entry_key = key(entry);
        let ours = find_entry(memory, &entry_key);
        let was = find_entry(base, &entry_key);

        match (was, ours) {
            // We removed this decision: the disk copy does not resurrect it. An edit that
            // rode along is still a fact worth keeping.
            (Some(recorded), None) => {
                if *entry != *recorded {
                    changes.push(TamperChange::modified(entry, Some(recorded)));
                }
            }
            // Known path: our body (when we changed it) wins over the file's.
            (Some(recorded), Some(ours)) => {
                if *entry != *recorded && *ours != *entry {
                    changes.push(TamperChange::modified(entry, Some(recorded)));
                }
                merged.push(ours.clone());
            }
            // A path this service never wrote: somebody else's addition.
            (None, Some(ours)) if *ours == *entry => merged.push(entry.clone()),
            (None, Some(ours)) => {
                changes.push(TamperChange::modified(entry, None));
                merged.push(ours.clone());
            }
            (None, None) => {
                changes.push(TamperChange::added(entry));
                merged.push(entry.clone());
            }
        }
    }
    for entry in memory {
        let entry_key = key(entry);
        // Ours to add: it was not in the base, and the disk does not already have it.
        if base_keys.iter().any(|old| old == &entry_key) {
            continue;
        }
        if merged.iter().any(|kept| key(kept) == entry_key) {
            continue;
        }
        merged.push(entry.clone());
    }

    if merged.len() > MAX_ENTRIES {
        let excess = merged.len() - MAX_ENTRIES;
        merged.drain(..excess);
    }
    (merged, changes)
}

/// The entry whose normalised path is `needle`.
fn find_entry<'a>(entries: &'a [AllowlistEntry], needle: &str) -> Option<&'a AllowlistEntry> {
    entries
        .iter()
        .find(|entry| normalise_str(&entry.image_path) == needle)
}

/// One unauthorized edit found by [`reconcile_entries`], before it becomes a [`TamperEvent`].
#[derive(Debug, Clone, PartialEq, Eq)]
struct TamperChange {
    kind: TamperKind,
    entry: AllowlistEntry,
    /// The body this service had recorded for the same path, when it had one.
    recorded: Option<AllowlistEntry>,
}

impl TamperChange {
    fn added(entry: &AllowlistEntry) -> Self {
        Self {
            kind: TamperKind::Added,
            entry: entry.clone(),
            recorded: None,
        }
    }

    fn modified(entry: &AllowlistEntry, recorded: Option<&AllowlistEntry>) -> Self {
        Self {
            kind: TamperKind::Modified,
            entry: entry.clone(),
            recorded: recorded.cloned(),
        }
    }

    fn event(&self, now_ms: u64) -> TamperEvent {
        TamperEvent {
            kind: self.kind,
            image_path: self.entry.image_path.clone(),
            recorded_sha256: self
                .recorded
                .as_ref()
                .and_then(|entry| entry.sha256.clone()),
            found_sha256: self.entry.sha256.clone(),
            reverted: self.kind == TamperKind::Modified,
            at_ms: now_ms,
        }
    }
}

/// Serialises `entries` and replaces `path` atomically (`<name>.<pid>-<n>.tmp` then rename).
///
/// The temporary lives beside the target, so the rename is on one volume: a half-written
/// allowlist is a file that no longer answers the user's questions, and rename cannot leave
/// one behind. Its name carries this writer's process id and a counter
/// ([`blackwall_core::atomic::replace`]) — the name used to be the fixed `<file>.json.tmp`,
/// which two writers share, and a shared temporary is a way to install a truncated file.
fn write_file(path: &Path, entries: &[AllowlistEntry]) -> Result<(), String> {
    let body = serialise_file(entries)?;
    blackwall_core::atomic::replace(path, &body)
        .map_err(|err| format!("write {}: {err}", path.display()))
}

/// The exact bytes [`write_file`] puts on disk.
///
/// Split out because a write that has to be **verified** (see
/// [`AllowlistStore::persist`]) compares the file against what it wrote, and re-serialising
/// afterwards would compare against a document that may have changed shape rather than the one
/// the file is holding.
fn serialise_file(entries: &[AllowlistEntry]) -> Result<Vec<u8>, String> {
    let document = AllowlistFile {
        version: FORMAT_VERSION,
        entries: entries.to_vec(),
    };
    serde_json::to_vec_pretty(&document).map_err(|err| format!("serialise allowlist: {err}"))
}

/// What `--allowlist-remove` did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemovalOutcome {
    /// The decision that was removed, when the path was listed.
    pub removed: Option<AllowlistEntry>,
    /// Entries left in the file.
    pub remaining: usize,
    /// Repairs `sanitize` had to make while reading (duplicates, empty paths).
    pub notes: Vec<String>,
    /// `false` when there was no file to begin with (nothing was written either).
    pub file_existed: bool,
}

impl RemovalOutcome {
    /// `true` when a decision is gone.
    pub fn removed_something(&self) -> bool {
        self.removed.is_some()
    }
}

/// Removes one path's decision **from the file**, atomically, without a running service.
///
/// This is the safe way to drop a stale or compromised entry: the alternative is a user (or a
/// script) editing `allowlist.json` by hand, and a hand edit that loses a bracket silently
/// re-arms every program the user ever cleared.
///
/// The rules that make it safe, in order:
///
/// 1. **Never rewrite what could not be read.** A damaged document is returned as an error and
///    the file is left exactly as it was — the removal would otherwise replace it with just
///    the entries this parser could salvage. The doctor is the repair path for a damaged file
///    (it renames it aside, keeping a copy).
/// 2. **A byte-order mark or UTF-16 copy is still the user's allowlist**, so it is read (that
///    is what PowerShell 5.1 writes) and written back as clean UTF-8.
/// 3. **Write once, atomically.** Either the entry is gone or the old file is untouched.
/// 4. **Matching is the same comparison the detection path uses** (case-insensitive, either
///    separator, `\\?\` prefix ignored), so "remove the entry that is blocking this program"
///    removes exactly the entry that was blocking it.
pub fn remove_from_file(path: &Path, image: &Path) -> Result<RemovalOutcome, String> {
    let needle = normalise(image);
    if needle.is_empty() {
        return Err("the path to remove is empty".to_string());
    }

    // Serialise against the running service (hardening wave 17). It rewrites the file after a
    // `[오탐: 재개]`, and a read-modify-write that overlaps ours would lose one of the two
    // changes — either the removal the user just made, or an approval they just gave.
    let _lock = blackwall_core::atomic::FileLock::acquire(path, LOCK_BUDGET).unwrap_or_default();

    let file_existed = path.is_file();
    let (entries, notes) = if file_existed {
        read_file(path).map_err(|problem| problem.reason(path))?
    } else {
        (Vec::new(), Vec::new())
    };

    let before = entries.len();
    let mut kept = Vec::with_capacity(before);
    let mut removed = None;
    for entry in entries {
        if removed.is_none() && normalise_str(&entry.image_path) == needle {
            removed = Some(entry);
        } else {
            kept.push(entry);
        }
    }

    if removed.is_none() {
        // The read may have repaired duplicates; writing that repair is still a change the
        // caller did not ask for, so an unlisted path leaves the file alone.
        return Ok(RemovalOutcome {
            removed: None,
            remaining: before,
            notes,
            file_existed,
        });
    }

    write_file(path, &kept)?;
    Ok(RemovalOutcome {
        removed,
        remaining: kept.len(),
        notes,
        file_existed,
    })
}

/// Reads and parses an allowlist file, repairing nothing on disk.
///
/// Returns the entries (after the same sanitising the store applies) and the notes describing
/// what had to be repaired.
/// Why an allowlist file could not be turned into decisions.
///
/// The distinction matters at the write sites: a **damaged** or **unreadable** file is left
/// exactly where it is (`--allowlist-remove` refuses, the running service keeps its own
/// decisions, the doctor is the repair path), while an **oversized** one is not read at all and
/// is therefore preserved before a write can replace it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum ReadProblem {
    /// Larger than [`MAX_ALLOWLIST_BYTES`]; not one byte of it was read.
    TooLarge {
        /// Size on disk, as `metadata()` reported it.
        bytes: u64,
    },
    /// The file could not be read at all (denied, a directory in the way, a vanished file).
    Io(String),
    /// The file was read but is not an allowlist document.
    Damaged(String),
}

impl ReadProblem {
    /// One sentence naming the file, suitable for a log line, a report or the tray.
    fn reason(&self, path: &Path) -> String {
        match self {
            ReadProblem::TooLarge { bytes } => format!(
                "{}: the file is {bytes} bytes, larger than the {MAX_ALLOWLIST_BYTES} byte limit \
                 this build reads; nothing of it was read and it is left untouched",
                path.display()
            ),
            ReadProblem::Io(detail) | ReadProblem::Damaged(detail) => {
                format!("{}: {detail}", path.display())
            }
        }
    }

    /// `true` when the file still holds bytes a write would destroy.
    fn keeps_bytes(&self) -> bool {
        matches!(self, ReadProblem::TooLarge { .. })
    }
}

/// Reads and parses an allowlist file, repairing nothing on disk.
///
/// Returns the entries (after the same sanitising the store applies) and the notes describing
/// what had to be repaired. The size ceiling is checked **before** the read: a file somebody
/// replaced with a huge one is refused with its size, not loaded into memory.
fn read_file(path: &Path) -> Result<(Vec<AllowlistEntry>, Vec<String>), ReadProblem> {
    let artifact = blackwall_core::robust::read_artifact_text_limited(path, MAX_ALLOWLIST_BYTES)
        .map_err(|err| {
            if err.kind() == std::io::ErrorKind::InvalidData {
                let bytes = std::fs::metadata(path).map(|data| data.len()).unwrap_or(0);
                ReadProblem::TooLarge { bytes }
            } else {
                ReadProblem::Io(blackwall_core::robust::describe_io_error(&err))
            }
        })?;
    let mut notes = Vec::new();
    if !artifact.notes.is_empty() {
        notes.push(format!(
            "read despite damage ({})",
            artifact.notes.join("; ")
        ));
    }
    let value = blackwall_core::robust::parse_json(&artifact.text)
        .map_err(|problem| ReadProblem::Damaged(problem.describe()))?;
    let file: AllowlistFile = serde_json::from_value(value)
        .map_err(|err| ReadProblem::Damaged(format!("not an allowlist document ({err})")))?;
    let (entries, mut sanitize_notes) = sanitize(file.entries);
    notes.append(&mut sanitize_notes);
    Ok((entries, notes))
}

/// Drops empty and duplicate entries, keeps the newest decision per path, and caps the
/// list. Returns the surviving entries and one note per repair.
fn sanitize(entries: Vec<AllowlistEntry>) -> (Vec<AllowlistEntry>, Vec<String>) {
    let mut notes = Vec::new();
    let total = entries.len();

    // Normalised path -> index of the entry that survives (highest `added_at_ms`, later on
    // ties).
    let mut keep: HashMap<String, usize> = HashMap::new();
    let mut empty = 0usize;
    for (index, entry) in entries.iter().enumerate() {
        let key = normalise_str(&entry.image_path);
        if key.is_empty() {
            empty += 1;
            continue;
        }
        match keep.get(&key).copied() {
            Some(existing) if entries[existing].added_at_ms > entry.added_at_ms => {}
            _ => {
                keep.insert(key, index);
            }
        }
    }
    if empty > 0 {
        notes.push(format!("dropped {empty} entries with an empty path"));
    }

    let mut indices: Vec<usize> = keep.values().copied().collect();
    indices.sort_unstable();
    let duplicates = total.saturating_sub(empty).saturating_sub(indices.len());
    if duplicates > 0 {
        notes.push(format!(
            "collapsed {duplicates} duplicate path(s) to the newest decision"
        ));
    }

    let mut kept: Vec<AllowlistEntry> = indices
        .into_iter()
        .map(|index| entries[index].clone())
        .collect();
    if kept.len() > MAX_ENTRIES {
        let excess = kept.len() - MAX_ENTRIES;
        // Oldest decisions go first; the append order is chronological, so drop the front.
        kept.drain(..excess);
        notes.push(format!(
            "kept the newest {MAX_ENTRIES} of {} entries",
            kept.len() + excess
        ));
    }

    (kept, notes)
}

/// Lower-cased, separator-normalised path string used for comparisons.
///
/// Windows paths reach the service in several shapes for one file — a verbatim prefix
/// (`\\?\C:\…`), forward slashes from a configuration file, a trailing dot or space that
/// Win32 ignores — and a mismatch here either re-freezes a program the user cleared or,
/// worse, leaves an allowlist entry that never matches. One normal form is used for the
/// file and for every entry (KH-083).
fn normalise(path: &Path) -> String {
    normalise_str(&path.to_string_lossy())
}

fn normalise_str(path: &str) -> String {
    let mut text = path.trim().to_string();
    if let Some(rest) = text.strip_prefix(r"\\?\UNC\") {
        text = format!(r"\\{rest}");
    } else if let Some(rest) = text.strip_prefix(r"\\?\") {
        text = rest.to_string();
    } else if let Some(rest) = text.strip_prefix(r"\\.\") {
        text = rest.to_string();
    }
    text = text.replace('/', "\\");

    let unc = text.starts_with(r"\\");
    let mut out = String::with_capacity(text.len());
    if unc {
        out.push_str(r"\\");
    }
    let body = if unc {
        text.trim_start_matches('\\')
    } else {
        text.as_str()
    };

    let mut first = true;
    for component in body.split('\\') {
        // `.` names the directory it sits in; Windows resolves it away before the file is
        // opened, so the service must not treat `C:\Tools\.\agent.exe` as another file.
        if component == "." {
            continue;
        }
        // `C:\Tools\\Agent.exe` names the same file as `C:\Tools\Agent.exe`.
        if component.is_empty() && !first {
            continue;
        }
        let trimmed = trim_component(component);
        if !first {
            out.push('\\');
        }
        out.push_str(trimmed);
        first = false;
    }
    out.to_lowercase()
}

/// Win32 ignores trailing dots and spaces of a component; `.` and `..` keep their meaning.
fn trim_component(component: &str) -> &str {
    if component.is_empty() || component.chars().all(|c| c == '.' || c == ' ') {
        return component;
    }
    component.trim_end_matches([' ', '.'])
}

fn hex_eq(left: &str, right: &str) -> bool {
    left.len() == right.len() && left.eq_ignore_ascii_case(right)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

fn modified_ms(metadata: &std::fs::Metadata) -> u64 {
    metadata
        .modified()
        .ok()
        .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bw_allow_{}_{}_{}",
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

    fn digest_of(bytes: &[u8]) -> String {
        use sha2::{Digest, Sha256};
        let mut hasher = Sha256::new();
        hasher.update(bytes);
        let digest = hasher.finalize();
        digest.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn image(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, bytes).expect("write image");
        path
    }

    /// The surviving entry for `path`, as the store compares it.
    fn entry_for(store: &AllowlistStore, path: &str) -> Option<AllowlistEntry> {
        let needle = normalise_str(path);
        store
            .entries()
            .into_iter()
            .find(|entry| normalise_str(&entry.image_path) == needle)
    }

    // ---------------------------------------------------------------- wave 9: triage

    #[test]
    fn a_versioned_install_folder_is_recognised_in_a_windows_path() {
        assert_eq!(
            version_folder(
                r"C:\Users\me\AppData\Local\Google\Chrome\Application\120.0.6099.109\chrome.exe"
            )
            .as_deref(),
            Some("120.0.6099.109")
        );
        assert_eq!(
            version_folder(r"C:\Users\me\AppData\Local\Discord\app-1.0.9034\Discord.exe")
                .as_deref(),
            Some("app-1.0.9034")
        );
        assert_eq!(
            version_folder(r"C:\Program Files\Backup\agent.exe"),
            None,
            "an ordinary install folder is not evidence either way"
        );
        assert_eq!(version_folder(""), None);
        assert_eq!(
            version_folder(r"C:\Apps\v2.1\tool.exe").as_deref(),
            Some("v2.1")
        );
    }

    #[test]
    fn a_signed_binary_in_a_version_folder_reads_as_an_update_but_stays_a_freeze() {
        let dir = temp_dir("triage_update");
        let path = dir.join("Chrome").join("120.0.6099.109").join("chrome.exe");
        let entry = AllowlistEntry::new(
            path.display().to_string(),
            Some("aa".repeat(32)),
            None,
            1_000,
        );
        let triage = MismatchTriage::build(
            path.display().to_string(),
            "aa".repeat(32),
            "bb".repeat(32),
            Some(&entry),
            "signed",
            1_000 + 3 * 24 * 60 * 60 * 1000,
        );
        assert!(triage.likely_update);
        assert_eq!(triage.version_folder.as_deref(), Some("120.0.6099.109"));
        assert_eq!(triage.approval_age_days, Some(3));
        assert!(
            triage.summary().contains("정상 업데이트일 수 있습니다"),
            "{}",
            triage.summary()
        );
        assert!(triage
            .if_update
            .iter()
            .any(|line| line.contains("[오탐: 재개]")));
        assert!(triage
            .if_not_update
            .iter()
            .any(|line| line.contains("--allowlist-remove")));
        assert!(
            triage
                .if_update
                .iter()
                .any(|line| line.contains("해시에 묶이")),
            "the re-approval explains why it is safe: {:?}",
            triage.if_update
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_unsigned_replacement_is_never_called_a_probable_update() {
        let triage = MismatchTriage::build(
            r"C:\Apps\1.2.3\thing.exe",
            "aa".repeat(32),
            "bb".repeat(32),
            None,
            "unsigned",
            1_000,
        );
        assert!(
            !triage.likely_update,
            "a version folder alone is not a signature"
        );
        assert!(triage.summary().contains("재개하지 말고"));
        assert!(
            triage
                .evidence
                .iter()
                .any(|line| line.contains("서명 없음")),
            "{:?}",
            triage.evidence
        );
        assert_eq!(triage.approved_at_ms, None, "no entry, no approval date");
    }

    #[test]
    fn the_store_answers_the_approval_date_for_one_path() {
        let dir = temp_dir("entry_for");
        let path = image(&dir, "agent.exe", b"bytes");
        let store = AllowlistStore::in_memory();
        store
            .add(AllowlistEntry::new(
                path.display().to_string(),
                Some(digest_of(b"bytes")),
                None,
                12_345,
            ))
            .expect("add");
        let entry = store.entry_for(&path).expect("entry");
        assert_eq!(entry.added_at_ms, 12_345);
        assert_eq!(store.entry_for(&dir.join("other.exe")), None);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn entries_persist_and_match_case_insensitively() {
        let dir = temp_dir("roundtrip");
        let path = dir.join("allowlist.json");
        let store = AllowlistStore::load(Some(path.clone()));
        assert!(store.is_empty());

        let count = store
            .add(AllowlistEntry::new(
                r"C:\Tools\Backup Agent\agent.exe",
                Some("ab".repeat(32)),
                Some("signed backup agent".to_string()),
                7,
            ))
            .expect("add");
        assert_eq!(count, 1);

        // Same file, other case: still matched (Windows paths are case-insensitive).
        assert!(store.contains(Path::new(r"c:\tools\backup agent\AGENT.EXE")));
        assert!(!store.contains(Path::new(r"C:\Tools\Other\agent.exe")));

        // Reload from disk: the decision survives a service restart.
        let reloaded = AllowlistStore::load(Some(path.clone()));
        assert_eq!(reloaded.len(), 1);
        assert!(reloaded.contains(Path::new(r"C:\Tools\Backup Agent\agent.exe")));
        assert_eq!(
            reloaded.entries()[0].note.as_deref(),
            Some("signed backup agent")
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn adding_the_same_path_replaces_the_entry() {
        let store = AllowlistStore::in_memory();
        store
            .add(AllowlistEntry::new("C:/x/a.exe", None, None, 1))
            .expect("first");
        store
            .add(AllowlistEntry::new(
                "C:/X/A.EXE",
                None,
                Some("second".into()),
                2,
            ))
            .expect("second");

        assert_eq!(store.len(), 1);
        assert_eq!(store.entries()[0].note.as_deref(), Some("second"));
    }

    #[test]
    fn removing_an_entry_takes_effect_immediately() {
        let store = AllowlistStore::in_memory();
        store
            .add(AllowlistEntry::new("C:/x/a.exe", None, None, 1))
            .expect("add");
        assert!(store.remove(Path::new("c:/X/a.exe")).expect("remove"));
        assert!(!store.contains(Path::new("C:/x/a.exe")));
        assert!(!store
            .remove(Path::new("C:/x/a.exe"))
            .expect("second remove"));
    }

    #[test]
    fn a_corrupt_file_is_reported_and_treated_as_empty() {
        let dir = temp_dir("corrupt");
        let path = dir.join("allowlist.json");
        std::fs::write(&path, b"{not json").expect("write");

        let store = AllowlistStore::load(Some(path.clone()));
        assert!(store.is_empty());
        assert!(store.load_error().is_some(), "the problem must be visible");

        // A fresh decision still saves over the broken file.
        store
            .add(AllowlistEntry::new("C:/x/a.exe", None, None, 3))
            .expect("add");
        let reloaded = AllowlistStore::load(Some(path));
        assert_eq!(reloaded.len(), 1);
        assert!(reloaded.load_error().is_none());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_bom_or_utf16_allowlist_is_still_the_users_allowlist() {
        // Both shapes come out of Windows tooling (`Out-File`, `Set-Content`), and losing the
        // entries here would ask the user the same false-positive question twice.
        let dir = temp_dir("bom");
        let path = dir.join("allowlist.json");
        let document =
            br#"{"version":1,"entries":[{"image_path":"C:/Apps/backup.exe","added_at_ms":7}]}"#;

        let mut bom = vec![0xEF, 0xBB, 0xBF];
        bom.extend_from_slice(document);
        std::fs::write(&path, bom).expect("write");
        let store = AllowlistStore::load(Some(path.clone()));
        assert_eq!(store.len(), 1, "the BOM did not cost the entry");
        assert!(store.contains(Path::new("c:/apps/BACKUP.exe")));
        assert!(
            store
                .load_error()
                .is_some_and(|error| error.contains("despite damage")),
            "the repair is reported: {:?}",
            store.load_error()
        );

        let text = String::from_utf8(document.to_vec()).expect("utf8");
        let mut utf16 = vec![0xFF, 0xFE];
        for unit in text.encode_utf16() {
            utf16.extend_from_slice(&unit.to_le_bytes());
        }
        std::fs::write(&path, utf16).expect("write");
        let store = AllowlistStore::load(Some(path));
        assert_eq!(store.len(), 1, "UTF-16 is decoded");
        assert!(store.contains(Path::new("C:/Apps/backup.exe")));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn empty_paths_are_never_matched() {
        let store = AllowlistStore::in_memory();
        store
            .add(AllowlistEntry::new("", None, None, 1))
            .expect("add");
        assert!(!store.contains(Path::new("")));
        assert!(!store.contains(Path::new("C:/x/a.exe")));
        assert_eq!(store.check(Path::new("")), AllowlistMatch::NotListed);
    }

    #[test]
    fn a_store_without_a_path_does_not_touch_the_disk() {
        let store = AllowlistStore::in_memory();
        assert!(store.path().is_none());
        store.persist().expect("persist is a no-op");
        assert_eq!(
            store.add(AllowlistEntry::new("C:/x/a.exe", None, None, 1)),
            Ok(1)
        );
    }

    // ---------------------------------------------------------------- hash binding

    #[test]
    fn a_swapped_binary_at_an_allowlisted_path_is_caught() {
        // The attack this Wave exists for: the user cleared `agent.exe`, a dropper writes
        // its own binary over the same path, and the path-only allowlist would have handed
        // it the user's trust.
        let dir = temp_dir("swap");
        let path = image(&dir, "agent.exe", b"the backup agent the user cleared");
        let store = AllowlistStore::in_memory();
        store
            .add(AllowlistEntry::new(
                path.display().to_string(),
                Some(digest_of(b"the backup agent the user cleared")),
                Some("user confirmed".to_string()),
                1,
            ))
            .expect("add");

        let first = store.check_at(&path, 1_000);
        assert!(
            matches!(first, AllowlistMatch::Verified { .. }),
            "{first:?}"
        );
        assert!(first.bypasses());

        // Same length, different bytes: a size check alone would not notice.
        std::fs::write(&path, b"RANSOMWARE PAYLOAD, same size!").expect("swap");
        let after = store.check_at(&path, 2_000);
        match &after {
            AllowlistMatch::HashMismatch { expected, actual } => {
                assert_eq!(expected, &digest_of(b"the backup agent the user cleared"));
                assert_eq!(actual, &digest_of(b"RANSOMWARE PAYLOAD, same size!"));
            }
            other => panic!("expected a hash mismatch, got {other:?}"),
        }
        assert!(!after.bypasses(), "a swapped binary must be scored");
        assert!(after.is_mismatch());
        assert_eq!(store.mismatch_count(), 1);

        let notice = store.take_mismatch_notice().expect("notice");
        assert!(notice.summary().contains("agent.exe"));
        assert!(store.take_mismatch_notice().is_none(), "reported once");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_digest_is_cached_until_the_file_changes() {
        let dir = temp_dir("cache");
        let path = image(&dir, "agent.exe", b"stable bytes");
        let store = AllowlistStore::in_memory();
        store
            .add(AllowlistEntry::new(
                path.display().to_string(),
                Some(digest_of(b"stable bytes")),
                None,
                1,
            ))
            .expect("add");

        // A burst of canary events from the same allowlisted program must not read the file
        // 10,000 times.
        for now in 1_000..1_010 {
            assert!(store.check_at(&path, now).bypasses());
        }
        assert_eq!(store.hashed_files(), 1, "one read, nine cache hits");
        assert_eq!(store.verified_count(), 10);

        // A new mtime invalidates the cache: the file is read again. The mtime is forced to a
        // fixed value when the filesystem's timestamp resolution is too coarse to notice the
        // rewrite (some Windows-adjacent filesystems tick once a second).
        let first_mtime = modified_ms(&std::fs::metadata(&path).expect("metadata"));
        std::fs::write(&path, b"stable bytes").expect("rewrite");
        let mut second_mtime = modified_ms(&std::fs::metadata(&path).expect("metadata"));
        if second_mtime == first_mtime {
            let file = std::fs::File::options()
                .write(true)
                .open(&path)
                .expect("open for mtime");
            file.set_modified(UNIX_EPOCH + std::time::Duration::from_secs(1_500_000_000))
                .expect("set mtime");
            second_mtime = modified_ms(&std::fs::metadata(&path).expect("metadata"));
        }
        assert_ne!(first_mtime, second_mtime, "the rewrite moved the mtime");
        assert!(store.check_at(&path, second_mtime + 10).bypasses());
        assert_eq!(store.hashed_files(), 2, "the changed file is re-read");

        // The TTL alone also forces a re-read, even when the metadata looks identical: a swap
        // that restores the size and the mtime is caught within five seconds.
        let before = store.hashed_files();
        store.check_at(&path, second_mtime + 10 + HASH_CACHE_TTL_MS);
        assert_eq!(store.hashed_files(), before + 1, "the TTL expired");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_entry_without_a_digest_still_bypasses_but_says_so() {
        let dir = temp_dir("nodigest");
        let path = image(&dir, "agent.exe", b"anything");
        let store = AllowlistStore::in_memory();
        store
            .add(AllowlistEntry::new(
                path.display().to_string(),
                None,
                None,
                1,
            ))
            .expect("add");

        let verdict = store.check_at(&path, 1);
        assert_eq!(verdict, AllowlistMatch::Allowed);
        assert!(verdict.bypasses());
        assert_eq!(verdict.label(), "allowlisted_no_digest");
        assert_eq!(store.hashed_files(), 0, "nothing to compare against");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_locked_or_missing_file_is_not_a_tamper_verdict() {
        let dir = temp_dir("locked");
        let path = image(&dir, "agent.exe", b"bytes");
        let store = AllowlistStore::in_memory();
        store
            .add(AllowlistEntry::new(
                path.display().to_string(),
                Some(digest_of(b"bytes")),
                None,
                1,
            ))
            .expect("add");
        std::fs::remove_file(&path).expect("remove the image");

        let verdict = store.check_at(&path, 1);
        assert!(
            matches!(verdict, AllowlistMatch::Unverified { .. }),
            "{verdict:?}"
        );
        assert!(
            verdict.bypasses(),
            "a running program that holds its own image must not be frozen"
        );
        assert_eq!(store.unverified_count(), 1);
        assert_eq!(store.mismatch_count(), 0);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_missing_file_is_not_read_at_all() {
        // The metadata call fails first, so a deleted allowlisted image costs one failed
        // `metadata()` per event — never a read attempt.
        let dir = temp_dir("failedcache");
        let store = AllowlistStore::in_memory();
        let missing = dir.join("gone.exe");
        store
            .add(AllowlistEntry::new(
                missing.display().to_string(),
                Some(digest_of(b"bytes")),
                None,
                1,
            ))
            .expect("add");

        assert!(store.check_at(&missing, 1).bypasses());
        assert!(store.check_at(&missing, 2).bypasses());
        assert_eq!(store.hashed_files(), 0, "no read was attempted");
        assert_eq!(store.unverified_count(), 2);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_digest_comparison_ignores_hex_case_and_whitespace() {
        let dir = temp_dir("case");
        let path = image(&dir, "agent.exe", b"bytes");
        let upper = digest_of(b"bytes").to_uppercase();
        let store = AllowlistStore::in_memory();
        store
            .add(AllowlistEntry::new(
                path.display().to_string(),
                Some(format!("  {upper}  ")),
                None,
                1,
            ))
            .expect("add");

        let verdict = store.check_at(&path, 1);
        assert!(
            matches!(verdict, AllowlistMatch::Verified { .. }),
            "{verdict:?}"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn one_path_has_one_normal_form() {
        // Every pair is the same file for Windows; the service must treat it as one entry.
        let pairs = [
            (r"\\?\C:\Tools\Agent.EXE", r"C:\tools\agent.exe"),
            ("C:/Tools/Agent.exe", r"C:\Tools\agent.exe"),
            (r"C:\Tools\Agent.exe  ", r"C:\Tools\agent.exe"),
            (r"C:\Tools\.\Agent.exe", r"C:\Tools\agent.exe"),
            (r"\\?\UNC\server\share\a.exe", r"\\server\share\a.exe"),
            (r"C:\Tools\\Agent.exe", r"C:\Tools\agent.exe"),
        ];
        for (left, right) in pairs {
            assert_eq!(normalise_str(left), normalise_str(right), "{left}");
        }
        // A different file stays different.
        assert_ne!(
            normalise_str(r"C:\Tools\agent.exe"),
            normalise_str(r"C:\Tools\other.exe")
        );
        // UNC shares keep their double separator.
        assert!(normalise_str(r"\\server\share\a.exe").starts_with(r"\\"));
    }

    #[test]
    fn a_verbatim_path_entry_matches_the_plain_path() {
        let dir = temp_dir("verbatim");
        let path = image(&dir, "agent.exe", b"bytes");
        let store = AllowlistStore::in_memory();
        // The service can see `\\?\C:\...` for a long path while the tray recorded `C:\...`.
        let recorded = format!(r"\\?\{}", path.display());
        store
            .add(AllowlistEntry::new(
                recorded,
                Some(digest_of(b"bytes")),
                None,
                1,
            ))
            .expect("add");

        assert!(store.check_at(&path, 1).bypasses());
        assert!(store.contains(&path));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_file_is_capped_at_the_newest_entries() {
        let store = AllowlistStore::in_memory();
        for index in 0..(MAX_ENTRIES + 3) {
            store
                .add(AllowlistEntry::new(
                    format!("C:/apps/app{index}.exe"),
                    None,
                    None,
                    index as u64,
                ))
                .expect("add");
        }
        assert_eq!(store.len(), MAX_ENTRIES);
        let entries = store.entries();
        assert!(!entries
            .iter()
            .any(|entry| entry.image_path == "C:/apps/app0.exe"));
        assert!(entries
            .iter()
            .any(|entry| entry.image_path == format!("C:/apps/app{}.exe", MAX_ENTRIES + 2)));
    }

    #[test]
    fn loading_a_hand_written_file_collapses_duplicates_and_empty_paths() {
        let dir = temp_dir("sanitize");
        let path = dir.join("allowlist.json");
        let body = r#"{"version":1,"entries":[
                {"image_path":"C:/Apps/backup.exe","sha256":"aa","added_at_ms":5},
                {"image_path":"","added_at_ms":6},
                {"image_path":"c:\\apps\\BACKUP.exe","note":"newer","added_at_ms":9}
            ]}"#;
        std::fs::write(&path, body).expect("write");

        let store = AllowlistStore::load(Some(path.clone()));
        assert_eq!(store.len(), 1, "one path, one entry");
        assert_eq!(store.entries()[0].note.as_deref(), Some("newer"));
        assert!(entry_for(&store, "c:/apps/backup.exe").is_some_and(|entry| entry.added_at_ms == 9));
        let error = store.load_error().unwrap_or_default();
        assert!(error.contains("empty path"), "{error}");
        assert!(error.contains("duplicate"), "{error}");

        std::fs::remove_dir_all(&dir).ok();
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 7: `--allowlist-remove` (drop one decision without hand-editing JSON)
    // -----------------------------------------------------------------------------------

    #[test]
    fn removing_a_path_takes_only_that_decision_and_keeps_the_rest() {
        let dir = temp_dir("remove-one");
        let path = dir.join("allowlist.json");
        let store = AllowlistStore::load(Some(path.clone()));
        for (name, digest) in [
            ("C:/Apps/backup.exe", "aa"),
            ("C:/Apps/compromised.exe", "bb"),
            ("C:/Apps/editor.exe", "cc"),
        ] {
            store
                .add(AllowlistEntry::new(name, Some(digest.to_string()), None, 7))
                .expect("add");
        }

        let outcome =
            remove_from_file(&path, Path::new("C:/Apps/compromised.exe")).expect("remove");
        assert!(outcome.removed_something());
        assert!(outcome.file_existed);
        assert_eq!(outcome.remaining, 2);
        let removed = outcome.removed.expect("entry");
        assert_eq!(removed.image_path, "C:/Apps/compromised.exe");
        assert_eq!(removed.sha256.as_deref(), Some("bb"));

        // The file on disk is the authority: reload it and look.
        let reloaded = AllowlistStore::load(Some(path.clone()));
        assert_eq!(reloaded.len(), 2);
        assert!(!reloaded.contains(Path::new("C:/Apps/compromised.exe")));
        assert!(reloaded.contains(Path::new("C:/Apps/backup.exe")));
        assert!(reloaded.contains(Path::new("C:/Apps/editor.exe")));
        assert_eq!(reloaded.load_error(), None);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_removal_matches_like_the_detection_path_does() {
        let dir = temp_dir("remove-normalise");
        let path = dir.join("allowlist.json");
        let store = AllowlistStore::load(Some(path.clone()));
        store
            .add(AllowlistEntry::new(r"C:\Apps\Agent.EXE", None, None, 1))
            .expect("add");

        // Other case, other separator: the same entry the fast path would match.
        let outcome = remove_from_file(&path, Path::new("c:/apps/agent.exe")).expect("remove");
        assert!(outcome.removed_something());
        assert_eq!(AllowlistStore::load(Some(path.clone())).len(), 0);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_path_that_is_not_listed_leaves_the_file_byte_for_byte() {
        let dir = temp_dir("remove-absent");
        let path = dir.join("allowlist.json");
        let store = AllowlistStore::load(Some(path.clone()));
        store
            .add(AllowlistEntry::new("C:/Apps/backup.exe", None, None, 1))
            .expect("add");
        let before = std::fs::read(&path).expect("read");

        let outcome = remove_from_file(&path, Path::new("C:/Apps/other.exe")).expect("remove");
        assert!(!outcome.removed_something());
        assert_eq!(outcome.remaining, 1);
        assert_eq!(std::fs::read(&path).expect("read"), before);

        // No file at all: still an answer, and no file is created.
        let missing = dir.join("absent.json");
        let outcome = remove_from_file(&missing, Path::new("C:/Apps/other.exe")).expect("remove");
        assert!(!outcome.removed_something());
        assert!(!outcome.file_existed);
        assert!(!missing.exists(), "a removal must not create an allowlist");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_bom_or_utf16_file_is_the_users_allowlist_and_is_rewritten_clean() {
        let dir = temp_dir("remove-bom");
        let path = dir.join("allowlist.json");
        let body = "{\"version\":1,\"entries\":[\
                    {\"image_path\":\"C:/Apps/backup.exe\",\"added_at_ms\":1},\
                    {\"image_path\":\"C:/Apps/gone.exe\",\"added_at_ms\":2}]}";
        let mut bytes = vec![0xEF, 0xBB, 0xBF];
        bytes.extend_from_slice(body.as_bytes());
        std::fs::write(&path, &bytes).expect("write");

        let outcome = remove_from_file(&path, Path::new("C:/Apps/gone.exe")).expect("remove");
        assert!(outcome.removed_something());
        assert_eq!(outcome.remaining, 1);

        // Clean UTF-8 now: no BOM, no leftover decision.
        let rewritten = std::fs::read(&path).expect("read");
        assert_ne!(&rewritten[..3], &[0xEF, 0xBB, 0xBF]);
        let reloaded = AllowlistStore::load(Some(path.clone()));
        assert_eq!(reloaded.len(), 1);
        assert!(reloaded.contains(Path::new("C:/Apps/backup.exe")));
        assert_eq!(reloaded.load_error(), None);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_damaged_file_is_refused_and_left_untouched() {
        let dir = temp_dir("remove-damaged");
        let path = dir.join("allowlist.json");
        let truncated = "{\"version\":1,\"entries\":[{\"image_path\":\"C:/Apps/backup.exe\"";
        std::fs::write(&path, truncated).expect("write");
        let before = std::fs::read(&path).expect("read");

        let err = remove_from_file(&path, Path::new("C:/Apps/backup.exe"))
            .expect_err("a damaged document must not be rewritten");
        assert!(err.contains("allowlist.json"), "{err}");
        assert_eq!(std::fs::read(&path).expect("read"), before);

        // An empty file is damage too, not "an allowlist with no entries".
        std::fs::write(&path, b"").expect("write empty");
        assert!(remove_from_file(&path, Path::new("C:/Apps/backup.exe")).is_err());
        assert_eq!(std::fs::read(&path).expect("read"), b"");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_empty_path_is_a_usage_error() {
        let dir = temp_dir("remove-empty");
        let path = dir.join("allowlist.json");
        assert!(remove_from_file(&path, Path::new("")).is_err());
        assert!(!path.exists());
        std::fs::remove_dir_all(&dir).ok();
    }

    // ------------------------------------------------------------------------------------
    // Hardening wave 17: the file has two writers, and the running service has to agree with
    // them. A removal made while the service runs must take effect now and must not be undone
    // by the next approval.
    // ------------------------------------------------------------------------------------

    /// An entry for a path with no digest, so the tests are about the *list*, not the hash.
    fn plain_entry(path: &Path, at_ms: u64) -> AllowlistEntry {
        AllowlistEntry::new(path.display().to_string(), None, None, at_ms)
    }

    fn listed_paths(path: &Path) -> Vec<String> {
        let (entries, _notes) = read_file(path).expect("read file");
        entries
            .into_iter()
            .map(|entry| normalise_str(&entry.image_path))
            .collect()
    }

    #[test]
    fn a_removal_made_while_the_service_runs_stops_the_bypass_without_a_restart() {
        let dir = temp_dir("reload");
        let list = dir.join("allowlist.json");
        let kept = image(&dir, "backup.exe", b"backup");
        let dropped = image(&dir, "compromised.exe", b"payload");
        write_file(&list, &[plain_entry(&kept, 1), plain_entry(&dropped, 2)]).expect("seed");

        let store = AllowlistStore::load(Some(list.clone()));
        assert_eq!(store.len(), 2);
        assert!(store.contains(&dropped), "both decisions are in force");

        // The user removes one from the dashboard: a different process, the file only.
        let outcome = remove_from_file(&list, &dropped).expect("remove");
        assert_eq!(outcome.remaining, 1);

        // The running service notices on its next look (one status read / one file event).
        let report = store
            .refresh_if_changed(10_000)
            .expect("the edit is noticed");
        assert!(report.changed(), "{report:?}");
        assert_eq!(report.removed, 1);
        assert_eq!(report.entries, 1);
        assert!(!report.error.is_some());
        assert!(
            !store.contains(&dropped),
            "the removed decision stops bypassing immediately"
        );
        assert!(store.contains(&kept), "the other decision is untouched");
        assert_eq!(store.reload_count(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_removal_from_another_process_is_not_resurrected_by_the_next_add() {
        let dir = temp_dir("no-resurrect");
        let list = dir.join("allowlist.json");
        let kept = image(&dir, "backup.exe", b"backup");
        let dropped = image(&dir, "compromised.exe", b"payload");
        let fresh = image(&dir, "editor.exe", b"editor");
        write_file(&list, &[plain_entry(&kept, 1), plain_entry(&dropped, 2)]).expect("seed");

        let store = AllowlistStore::load(Some(list.clone()));
        remove_from_file(&list, &dropped).expect("remove");

        // The next `[오탐: 재개]` writes the whole file from memory. Before wave 17 that put
        // the removed approval back on disk (and the user's removal was simply undone).
        store.add(plain_entry(&fresh, 3)).expect("add");

        let listed = listed_paths(&list);
        assert!(
            !listed.contains(&normalise_str(&dropped.display().to_string())),
            "the removed decision stays removed: {listed:?}"
        );
        assert!(listed.contains(&normalise_str(&kept.display().to_string())));
        assert!(listed.contains(&normalise_str(&fresh.display().to_string())));
        assert!(!store.contains(&dropped), "and it is gone from memory too");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_entry_added_by_another_process_survives_our_write() {
        let dir = temp_dir("keep-other");
        let list = dir.join("allowlist.json");
        let first = image(&dir, "first.exe", b"first");
        let second = image(&dir, "second.exe", b"second");
        let third = image(&dir, "third.exe", b"third");
        write_file(&list, &[plain_entry(&first, 1)]).expect("seed");

        // Two services on the same file: one has answered a false positive since the other
        // loaded it (the second copy is what an operator's second console run looks like).
        let mine = AllowlistStore::load(Some(list.clone()));
        let other = AllowlistStore::load(Some(list.clone()));
        other.add(plain_entry(&second, 2)).expect("other add");
        mine.add(plain_entry(&third, 3)).expect("my add");

        let listed = listed_paths(&list);
        for path in [&first, &second, &third] {
            assert!(
                listed.contains(&normalise_str(&path.display().to_string())),
                "{} survived: {listed:?}",
                path.display()
            );
        }
        assert_eq!(listed.len(), 3, "nothing was duplicated: {listed:?}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn writers_that_overlap_keep_every_decision() {
        let dir = temp_dir("overlap");
        let list = dir.join("allowlist.json");
        let mut images = Vec::new();
        for index in 0..6 {
            images.push(image(
                &dir,
                &format!("app{index}.exe"),
                format!("body{index}").as_bytes(),
            ));
        }
        write_file(&list, &[]).expect("seed");

        let mut handles = Vec::new();
        for (index, path) in images.iter().cloned().enumerate() {
            let list = list.clone();
            handles.push(std::thread::spawn(move || {
                let store = AllowlistStore::load(Some(list));
                store
                    .add(plain_entry(&path, 1_000 + index as u64))
                    .expect("add");
            }));
        }
        for handle in handles {
            handle.join().expect("writer");
        }

        let listed = listed_paths(&list);
        for path in &images {
            assert!(
                listed.contains(&normalise_str(&path.display().to_string())),
                "{} was lost by an overlapping writer: {listed:?}",
                path.display()
            );
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_storm_of_overlapping_writers_loses_no_decision() {
        // The deterministic form of the failure this wave closes. Six overlapping writers were
        // enough for the wave-17 directory lock to lose `app4.exe` twice on the Windows runner
        // (2026-12-14): the lock was advisory, the stamp was `(len, mtime)`, and two same-size
        // bodies in one timer tick looked identical. Here eight writers each re-read the file
        // while the others rename theirs — the read-modify-write window is crossed dozens of
        // times — and with the kernel's lock held across that window nothing may go missing.
        let dir = temp_dir("storm");
        let list = dir.join("allowlist.json");
        write_file(&list, &[]).expect("seed");

        const WRITERS: usize = 8;
        const PER_WRITER: usize = 6;
        let mut expected: Vec<PathBuf> = Vec::new();
        for writer in 0..WRITERS {
            for round in 0..PER_WRITER {
                expected.push(image(
                    &dir,
                    &format!("w{writer}-{round}.exe"),
                    format!("body {writer}-{round}").as_bytes(),
                ));
            }
        }

        let mut handles = Vec::new();
        for writer in 0..WRITERS {
            let list = list.clone();
            let mine: Vec<PathBuf> =
                expected[writer * PER_WRITER..(writer + 1) * PER_WRITER].to_vec();
            handles.push(std::thread::spawn(move || {
                // One store per decision, so every write starts from a *stale* base: that is
                // what makes each pass a read-modify-write across another writer's rename.
                for (round, path) in mine.iter().enumerate() {
                    let store = AllowlistStore::load(Some(list.clone()));
                    store
                        .add(plain_entry(path, 1_000 + round as u64))
                        .expect("add");
                }
            }));
        }
        for handle in handles {
            handle.join().expect("writer");
        }

        let listed = listed_paths(&list);
        let missing: Vec<&PathBuf> = expected
            .iter()
            .filter(|path| !listed.contains(&normalise_str(&path.display().to_string())))
            .collect();
        assert!(missing.is_empty(), "{} lost: {missing:?}", missing.len());
        assert_eq!(listed.len(), expected.len(), "and nothing was duplicated");
        let temporaries: Vec<String> = std::fs::read_dir(&dir)
            .expect("dir")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".tmp"))
            .collect();
        assert!(
            temporaries.is_empty(),
            "no temporary is left behind: {temporaries:?}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_removal_during_a_storm_of_adds_is_not_resurrected() {
        // The other half of the overlap: an add and a removal of the *same* path in flight at
        // once. Whichever order the two land in, the file must end up as one readable document
        // and the removal must not be undone by a merge that never saw it — the rule wave 19
        // chose ("a removal wins") holds under contention too.
        let dir = temp_dir("storm-remove");
        let list = dir.join("allowlist.json");
        let doomed = image(&dir, "doomed.exe", b"doomed");
        write_file(&list, &[plain_entry(&doomed, 1)]).expect("seed");

        let mut handles = Vec::new();
        {
            let list = list.clone();
            let target = doomed.clone();
            handles.push(std::thread::spawn(move || {
                remove_from_file(&list, &target).expect("remove");
            }));
        }
        for round in 0..4 {
            let list = list.clone();
            let path = image(&dir, &format!("fresh{round}.exe"), b"fresh");
            handles.push(std::thread::spawn(move || {
                let store = AllowlistStore::load(Some(list));
                store
                    .add(plain_entry(&path, 10 + round as u64))
                    .expect("add");
            }));
        }
        for handle in handles {
            handle.join().expect("writer");
        }

        let listed = listed_paths(&list);
        assert!(
            !listed.contains(&normalise_str(&doomed.display().to_string())),
            "the removal stands after the storm: {listed:?}"
        );
        assert_eq!(listed.len(), 4, "and every add is there: {listed:?}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_damaged_file_is_not_merged_against_so_the_session_keeps_its_decisions() {
        let dir = temp_dir("damaged-write");
        let list = dir.join("allowlist.json");
        let app = image(&dir, "app.exe", b"app");
        let store = AllowlistStore::load(Some(list.clone()));
        store.add(plain_entry(&app, 1)).expect("add");
        assert_eq!(store.len(), 1);

        // Somebody truncates the file by hand; the next write must not lose the decision the
        // session holds (the doctor is the repair path for the file itself).
        std::fs::write(&list, b"{\"version\":1,\"entries\":[{").expect("damage");
        let second = image(&dir, "second.exe", b"second");
        store.add(plain_entry(&second, 2)).expect("add again");

        let listed = listed_paths(&list);
        assert_eq!(listed.len(), 2, "{listed:?}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_refresh_is_throttled_and_only_speaks_when_the_file_changed() {
        let dir = temp_dir("throttle");
        let list = dir.join("allowlist.json");
        let app = image(&dir, "app.exe", b"app");
        write_file(&list, &[plain_entry(&app, 1)]).expect("seed");
        let store = AllowlistStore::load(Some(list.clone()));

        assert!(
            store.refresh_if_changed(10_000).is_none(),
            "an unchanged file is not read"
        );
        write_file(&list, &[plain_entry(&app, 1)]).expect("rewrite");
        // The file changed but nothing was added or dropped: the store adopts it silently.
        let report = store.refresh_if_changed(10_001);
        if let Some(report) = report {
            assert!(!report.changed(), "{report:?}");
        }
        assert_eq!(store.len(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_edit_the_fast_path_adopted_is_still_reported_once() {
        let dir = temp_dir("fast-path-report");
        let list = dir.join("allowlist.json");
        let app = image(&dir, "app.exe", b"app");
        write_file(&list, &[plain_entry(&app, 1)]).expect("seed");
        let store = AllowlistStore::load(Some(list.clone()));
        assert!(store.check_at(&app, 1_000).bypasses(), "listed at first");
        assert!(store.take_reload_notices().is_empty());

        // Another process removes the entry, and a file event reaches the detector before
        // anybody reads the status: the fast path adopts the removal.
        write_file(&list, &[]).expect("external removal");
        assert!(
            !store.check_at(&app, 10_000).bypasses(),
            "the removal takes effect on the next event"
        );
        assert_eq!(store.reload_count(), 1);

        // The status path looks next and finds nothing changed: without the queue the
        // removal would never be logged.
        assert!(store.refresh_if_changed(20_000).is_none());
        let notices = store.take_reload_notices();
        assert_eq!(notices.len(), 1, "{notices:?}");
        assert_eq!(notices[0].removed, 1, "{notices:?}");
        assert_eq!(notices[0].entries, 0, "{notices:?}");
        assert!(
            store.take_reload_notices().is_empty(),
            "each reload is reported exactly once"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_reload_the_caller_already_holds_is_not_queued_and_a_silent_one_never_is() {
        let dir = temp_dir("reload-queue");
        let list = dir.join("allowlist.json");
        let app = image(&dir, "app.exe", b"app");
        write_file(&list, &[plain_entry(&app, 1)]).expect("seed");
        let store = AllowlistStore::load(Some(list.clone()));

        // The status path adopts a removal itself: it holds the report, nothing is queued.
        write_file(&list, &[]).expect("external removal");
        let report = store.refresh_if_changed(10_000).expect("adopted");
        assert_eq!(report.removed, 1, "{report:?}");
        assert!(store.take_reload_notices().is_empty());

        // The queue is bounded, oldest first out.
        for round in 0..(MAX_PENDING_RELOADS as u64 + 3) {
            let entries = if round % 2 == 0 {
                vec![plain_entry(&app, 1)]
            } else {
                Vec::new()
            };
            write_file(&list, &entries).expect("external edit");
            let _ = store.check_at(&app, 20_000 + round * 1_000);
        }
        let notices = store.take_reload_notices();
        assert_eq!(notices.len(), MAX_PENDING_RELOADS, "{}", notices.len());
        assert!(notices.iter().all(ReloadReport::changed), "{notices:?}");
        std::fs::remove_dir_all(&dir).ok();
    }

    // ------------------------------------------------------------------------------------
    // Hardening wave 19: an edit this service did not make
    // ------------------------------------------------------------------------------------

    fn digest_entry(path: &Path, bytes: &[u8], at_ms: u64) -> AllowlistEntry {
        AllowlistEntry::new(
            path.display().to_string(),
            Some(digest_of(bytes)),
            None,
            at_ms,
        )
    }

    #[test]
    fn re_approving_the_same_path_replaces_the_recorded_digest() {
        let dir = temp_dir("reapprove");
        let list = dir.join("allowlist.json");
        let app = image(&dir, "app.exe", b"version 1");
        write_file(&list, &[digest_entry(&app, b"version 1", 1)]).expect("seed");
        let store = AllowlistStore::load(Some(list.clone()));

        // The program updates itself (wave 9's "if it was an update, approve it again"), so the
        // user presses [오탐: 재개] a second time for the same path with the new bytes.
        std::fs::write(&app, b"version 2").expect("update");
        store
            .add(AllowlistEntry::new(
                app.display().to_string(),
                Some(digest_of(b"version 2")),
                Some("updated itself".to_string()),
                2,
            ))
            .expect("re-approve");

        // Before wave 19 the file's copy won the merge, so the *old* digest was written back,
        // the re-approval vanished, and the program was frozen again on its next write.
        let (entries, _notes) = read_file(&list).expect("read");
        assert_eq!(entries.len(), 1, "one decision per path: {entries:?}");
        assert_eq!(
            entries[0].sha256.as_deref(),
            Some(digest_of(b"version 2").as_str()),
            "the new decision is on disk"
        );
        assert_eq!(
            store.entry_for(&app).map(|entry| entry.sha256),
            Some(Some(digest_of(b"version 2"))),
            "and the session holds it too"
        );
        assert!(matches!(
            store.check_at(&app, 10),
            AllowlistMatch::Verified { .. }
        ));
        // A re-decision is the user's own change, not tampering.
        assert!(store.take_tamper_notices().is_empty());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_external_digest_change_is_reported_and_put_back() {
        let dir = temp_dir("tamper-digest");
        let list = dir.join("allowlist.json");
        let app = image(&dir, "agent.exe", b"the program the user cleared");
        write_file(
            &list,
            &[digest_entry(&app, b"the program the user cleared", 1)],
        )
        .expect("seed");
        let store = AllowlistStore::load(Some(list.clone()));

        // A hand edit (or a tool) re-binds the approval to another binary by writing that
        // binary's digest into the entry.
        let pinned = digest_of(b"the dropper that replaced it");
        let mut edited = digest_entry(&app, b"the program the user cleared", 1);
        edited.sha256 = Some(pinned.clone());
        edited.note = Some("written by hand, a longer body so the stamp changes".to_string());
        write_file(&list, &[edited]).expect("tamper");

        let report = store
            .refresh_if_changed(10_000)
            .expect("the edit is noticed");
        assert_eq!(report.tampered, 1, "{report:?}");
        assert!(report.reverted, "the recorded decision goes back on disk");
        assert_eq!(
            store.entry_for(&app).map(|entry| entry.sha256),
            Some(Some(digest_of(b"the program the user cleared"))),
            "the session keeps the digest the user's decision was bound to"
        );
        let (entries, _notes) = read_file(&list).expect("read back");
        assert_eq!(
            entries[0].sha256.as_deref(),
            Some(digest_of(b"the program the user cleared").as_str()),
            "and so does the file, or the edit would win at the next start"
        );

        let events = store.take_tamper_notices();
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].kind, TamperKind::Modified);
        assert_eq!(events[0].found_sha256.as_deref(), Some(pinned.as_str()));
        assert!(events[0].reverted);
        assert!(
            store.take_tamper_notices().is_empty(),
            "reported exactly once"
        );

        // A different process (the doctor, days later) reads the same fact.
        let (ledger, notes) = load_tamper_ledger(&list);
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(ledger.events.len(), 1);
        assert_eq!(ledger.last_seen_ms(), Some(10_000));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_addition_this_service_did_not_write_is_adopted_and_reported() {
        let dir = temp_dir("tamper-added");
        let list = dir.join("allowlist.json");
        let owned = image(&dir, "backup.exe", b"backup");
        let planted = image(&dir, "helper.exe", b"payload");
        write_file(&list, &[plain_entry(&owned, 1)]).expect("seed");
        let store = AllowlistStore::load(Some(list.clone()));

        write_file(&list, &[plain_entry(&owned, 1), plain_entry(&planted, 9)])
            .expect("planted entry");

        let report = store
            .refresh_if_changed(10_000)
            .expect("the edit is noticed");
        assert_eq!(report.tampered, 1, "{report:?}");
        assert!(!report.reverted, "an addition is adopted, not undone");
        assert!(
            store.contains(&planted),
            "a hand-written entry has always been honoured (as `allowed_no_digest`)"
        );

        let events = store.take_tamper_notices();
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].kind, TamperKind::Added);
        assert!(
            events[0].is_digestless_addition(),
            "the dangerous shape: a path with no digest skips the detector for anything there"
        );
        assert_eq!(store.tamper_count(), 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_removal_from_another_process_is_a_user_action_not_a_tamper() {
        let dir = temp_dir("tamper-removal");
        let list = dir.join("allowlist.json");
        let kept = image(&dir, "backup.exe", b"backup");
        let dropped = image(&dir, "compromised.exe", b"payload");
        write_file(&list, &[plain_entry(&kept, 1), plain_entry(&dropped, 2)]).expect("seed");
        let store = AllowlistStore::load(Some(list.clone()));

        remove_from_file(&list, &dropped).expect("remove");
        let report = store
            .refresh_if_changed(10_000)
            .expect("the edit is noticed");

        assert_eq!(
            report.tampered, 0,
            "a removal is the documented user action"
        );
        assert!(store.take_tamper_notices().is_empty());
        assert_eq!(store.tamper_count(), 0);
        assert!(!tamper_path(&list).exists(), "nothing to report, no record");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_edit_that_lands_before_our_write_is_reported_too() {
        let dir = temp_dir("tamper-on-write");
        let list = dir.join("allowlist.json");
        let owned = image(&dir, "backup.exe", b"backup");
        let planted = image(&dir, "helper.exe", b"payload");
        let mine = image(&dir, "editor.exe", b"editor");
        write_file(&list, &[plain_entry(&owned, 1)]).expect("seed");
        let store = AllowlistStore::load(Some(list.clone()));

        // Somebody adds a path while this store holds the file in memory; the next approval
        // writes the whole file and would merge the addition in silently.
        write_file(&list, &[plain_entry(&owned, 1), plain_entry(&planted, 9)])
            .expect("planted entry");
        store.add(plain_entry(&mine, 10)).expect("add");

        let events = store.take_tamper_notices();
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].kind, TamperKind::Added);
        assert_eq!(
            events[0].image_path,
            planted.display().to_string(),
            "the added path is named"
        );
        let listed = listed_paths(&list);
        assert_eq!(listed.len(), 3, "nothing was lost by the merge: {listed:?}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_tamper_ledger_keeps_the_newest_records() {
        let dir = temp_dir("tamper-cap");
        let list = dir.join("allowlist.json");
        let events: Vec<TamperEvent> = (0..20u64)
            .map(|index| TamperEvent {
                kind: TamperKind::Added,
                image_path: format!("C:\\Apps\\planted{index}.exe"),
                recorded_sha256: None,
                found_sha256: None,
                reverted: false,
                at_ms: index,
            })
            .collect();
        record_tamper_events(&list, &events).expect("record");

        let (ledger, notes) = load_tamper_ledger(&list);
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(ledger.events.len(), MAX_TAMPER_RECORDS);
        assert_eq!(ledger.last_seen_ms(), Some(19), "the newest are kept");
        assert_eq!(ledger.digestless_additions(), MAX_TAMPER_RECORDS);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_damaged_tamper_ledger_is_reported_not_read_as_no_tamper() {
        let dir = temp_dir("tamper-damaged");
        let list = dir.join("allowlist.json");
        std::fs::write(tamper_path(&list), b"{ not json").expect("write");
        let (ledger, notes) = load_tamper_ledger(&list);
        assert!(ledger.events.is_empty());
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("allowlist_tamper.json"), "{notes:?}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_damaged_ledger_is_kept_before_the_next_event_writes_beside_it() {
        // The ledger is the *only* record of who edited `allowlist.json`; a damaged one was
        // silently replaced by the next event (hardening wave 20), which destroyed the
        // evidence at the moment it became interesting.
        let dir = temp_dir("tamper-preserved");
        let list = dir.join("allowlist.json");
        let damaged = b"{\"version\":1,\"events\":[{\"kind\":\"added\"".to_vec();
        std::fs::write(tamper_path(&list), &damaged).expect("write");

        let event = TamperEvent {
            kind: TamperKind::Added,
            image_path: r"C:\Apps\planted.exe".to_string(),
            recorded_sha256: None,
            found_sha256: None,
            reverted: false,
            at_ms: 42,
        };
        record_tamper_events(&list, &[event]).expect("record over a damaged ledger");

        let kept: Vec<PathBuf> = std::fs::read_dir(&dir)
            .expect("dir")
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| {
                path.file_name()
                    .map(|name| name.to_string_lossy().contains(".corrupt-"))
                    .unwrap_or(false)
            })
            .collect();
        assert_eq!(kept.len(), 1, "the damaged document is kept: {kept:?}");
        assert_eq!(
            std::fs::read(&kept[0]).expect("read"),
            damaged,
            "byte for byte"
        );

        let (ledger, notes) = load_tamper_ledger(&list);
        assert!(notes.is_empty(), "a valid ledger now: {notes:?}");
        assert_eq!(ledger.events.len(), 1);
        assert_eq!(ledger.events[0].at_ms, 42);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_oversized_ledger_is_refused_before_it_is_read_and_kept_too() {
        let dir = temp_dir("tamper-oversized");
        let list = dir.join("allowlist.json");
        std::fs::write(
            tamper_path(&list),
            vec![b'x'; (MAX_TAMPER_BYTES + 8) as usize],
        )
        .expect("write");
        let (ledger, notes) = load_tamper_ledger(&list);
        assert!(ledger.events.is_empty());
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(
            notes[0].contains("larger than the") || notes[0].contains("grew to"),
            "the note says it was refused for size, not parsed: {notes:?}"
        );

        let event = TamperEvent {
            kind: TamperKind::Modified,
            image_path: r"C:\Apps\swapped.exe".to_string(),
            recorded_sha256: Some("a".repeat(64)),
            found_sha256: Some("b".repeat(64)),
            reverted: true,
            at_ms: 7,
        };
        record_tamper_events(&list, &[event]).expect("record");
        let (ledger, notes) = load_tamper_ledger(&list);
        assert!(notes.is_empty(), "{notes:?}");
        assert_eq!(ledger.events.len(), 1);
        let kept = std::fs::read_dir(&dir)
            .expect("dir")
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|path| {
                path.file_name()
                    .map(|name| name.to_string_lossy().contains(".corrupt-"))
                    .unwrap_or(false)
            })
            .count();
        assert_eq!(kept, 1, "the oversized document is preserved, not deleted");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_rotation_keeps_the_newest_and_starts_from_a_damaged_head() {
        // A hand-edited ledger can hold more than the cap and in any order; the rotation must
        // keep the newest `MAX_TAMPER_RECORDS` and never grow the file without bound.
        let dir = temp_dir("tamper-rotate");
        let list = dir.join("allowlist.json");
        let mut ledger = TamperLedger {
            version: 1,
            events: (0..40u64)
                .map(|index| TamperEvent {
                    kind: TamperKind::Modified,
                    image_path: format!(r"C:\Apps\old{index}.exe"),
                    recorded_sha256: None,
                    found_sha256: None,
                    reverted: false,
                    at_ms: index,
                })
                .collect(),
        };
        std::fs::write(
            tamper_path(&list),
            serde_json::to_vec_pretty(&ledger).expect("json"),
        )
        .expect("write");

        let newest = TamperEvent {
            kind: TamperKind::Added,
            image_path: r"C:\Apps\newest.exe".to_string(),
            recorded_sha256: None,
            found_sha256: None,
            reverted: false,
            at_ms: 100,
        };
        record_tamper_events(&list, &[newest]).expect("record");
        ledger = load_tamper_ledger(&list).0;
        assert_eq!(ledger.events.len(), MAX_TAMPER_RECORDS);
        assert_eq!(ledger.events.last().expect("newest").at_ms, 100);
        assert_eq!(
            ledger.events.first().expect("oldest kept").at_ms,
            25,
            "41 events in, 16 kept: the oldest 25 are the ones that go"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 21: `allowlist.json` has a read ceiling, and an oversized one is kept
    // -----------------------------------------------------------------------------------

    #[test]
    fn an_oversized_allowlist_is_refused_before_it_is_read_and_kept_by_the_next_write() {
        let dir = temp_dir("allowlist-oversized");
        let path = dir.join("allowlist.json");
        let huge = vec![b'x'; (MAX_ALLOWLIST_BYTES + 8) as usize];
        std::fs::write(&path, &huge).expect("write");

        let store = AllowlistStore::load(Some(path.clone()));
        assert_eq!(store.len(), 0, "nothing of an oversized file is adopted");
        let error = store.load_error().unwrap_or_default();
        assert!(
            error.contains("larger than the") && error.contains("left untouched"),
            "the reason says it was refused for size, not parsed: {error}"
        );

        // A decision the user makes now must be recorded — and the file we could not read
        // must survive as a file, not be written over.
        let count = store
            .add(AllowlistEntry::new(
                r"C:\Apps\backup.exe",
                Some("aa".to_string()),
                None,
                7,
            ))
            .expect("add");
        assert_eq!(count, 1);

        let notice = store
            .take_oversize_notice()
            .expect("the write says what it kept");
        assert_eq!(notice.bytes, MAX_ALLOWLIST_BYTES + 8);
        let kept = notice
            .preserved_to
            .expect("the oversized file was moved aside");
        assert!(
            kept.contains("allowlist.json.oversize-"),
            "the copy is named after the file it came from: {kept}"
        );
        assert_eq!(
            std::fs::read(&kept).expect("read copy"),
            huge,
            "byte for byte"
        );

        let reloaded = AllowlistStore::load(Some(path.clone()));
        assert_eq!(reloaded.len(), 1, "the new decision is on disk");
        assert_eq!(reloaded.load_error(), None);
        assert!(store.take_oversize_notice().is_none(), "reported once");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_oversized_allowlist_is_never_rewritten_by_a_removal() {
        let dir = temp_dir("allowlist-outsized-remove");
        let path = dir.join("allowlist.json");
        let huge = vec![b'{'; (MAX_ALLOWLIST_BYTES + 8) as usize];
        std::fs::write(&path, &huge).expect("write");

        let error = remove_from_file(&path, Path::new(r"C:\Apps\backup.exe"))
            .expect_err("a file that cannot be read is not rewritten");
        assert!(error.contains("larger than the"), "{error}");
        assert_eq!(std::fs::read(&path).expect("read"), huge, "untouched");
        // The lock file is not litter: it is the thing the kernel locks, and it stays beside
        // the file it protects (removing it would race with the next writer). Everything else
        // must be untouched.
        let leftovers: Vec<String> = std::fs::read_dir(&dir)
            .expect("dir")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| !name.ends_with(".lock"))
            .collect();
        assert_eq!(
            leftovers,
            vec!["allowlist.json".to_string()],
            "nothing was moved aside for a read-only command"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_large_but_legitimate_allowlist_still_loads() {
        // The ceiling must be above anything the product itself would write: a full list of
        // long Windows paths is still a normal file.
        let dir = temp_dir("allowlist-large-ok");
        let path = dir.join("allowlist.json");
        let store = AllowlistStore::load(Some(path.clone()));
        // Sixty-four decisions of a long path are already an unusual allowlist; the point is
        // that the ceiling is not something a list the product writes can reach.
        for index in 0..64u64 {
            let folder = format!(r"C:\Program Files\Vendor{}", "x".repeat(180));
            store
                .add(AllowlistEntry::new(
                    format!(r"{folder}\app{index}.exe"),
                    Some(format!("{index:064x}")),
                    None,
                    index,
                ))
                .expect("add");
        }
        let bytes = std::fs::metadata(&path).expect("metadata").len();
        assert!(
            bytes < MAX_ALLOWLIST_BYTES / 4,
            "a full list is nowhere near the ceiling ({bytes} bytes)"
        );
        let reloaded = AllowlistStore::load(Some(path.clone()));
        assert_eq!(reloaded.len(), 64);
        assert_eq!(reloaded.load_error(), None);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn allowlist_normalizes_verbatim_mixed_case_and_forward_slashes() {
        let dir = temp_dir("allowlist-norm-edge");
        let path = dir.join("allowlist.json");
        let store = AllowlistStore::load(Some(path));
        store
            .add(AllowlistEntry::new(
                r"C:\Tools\MyApp.exe",
                None,
                Some("norm edge test".to_string()),
                100,
            ))
            .expect("add");

        assert!(store.contains(Path::new(r"\\?\c:/tools/myapp.exe")));
        assert!(store.contains(Path::new(r"C:\TOOLS\MYAPP.EXE")));
        assert!(store
            .check_at(Path::new(r"\\?\c:/tools/myapp.exe"), 200)
            .bypasses());
        assert!(store
            .check_at(Path::new(r"C:\TOOLS\MYAPP.EXE"), 201)
            .bypasses());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn allowlist_binary_swap_invalidates_bypass_and_counts_mismatch() {
        let dir = temp_dir("allowlist-swap-edge");
        let list_path = dir.join("allowlist.json");
        let exe_path = dir.join("bw_allow_edge_tool.exe");
        std::fs::write(&exe_path, b"original trusted binary bytes v1").expect("write v1");
        let original_sha = crate::runtime::sha256_file(&exe_path).expect("sha v1");

        let store = AllowlistStore::load(Some(list_path));
        store
            .add(AllowlistEntry::new(
                exe_path.display().to_string(),
                Some(original_sha.clone()),
                None,
                1_000,
            ))
            .expect("add");

        let ok_verdict = store.check_at(&exe_path, 1_100);
        assert!(matches!(ok_verdict, AllowlistMatch::Verified { .. }));
        assert!(ok_verdict.bypasses());
        assert_eq!(store.mismatch_count(), 0);

        std::fs::write(&exe_path, b"replaced different binary bytes v2").expect("write v2");
        let swapped_verdict = store.check_at(&exe_path, 1_100 + HASH_CACHE_TTL_MS + 10);
        match swapped_verdict {
            AllowlistMatch::HashMismatch { expected, actual } => {
                assert_eq!(expected, original_sha);
                assert_ne!(expected, actual);
            }
            other => panic!("expected HashMismatch after binary swap, got {other:?}"),
        }
        assert!(store.mismatch_count() >= 1);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn allowlist_external_reload_reports_added_and_removed_counts() {
        let dir = temp_dir("allowlist-reload-edge");
        let path = dir.join("allowlist.json");
        let store = AllowlistStore::load(Some(path.clone()));
        store
            .add(AllowlistEntry::new(r"C:\Apps\keep.exe", None, None, 10))
            .expect("add keep");

        // External addition of one entry.
        let added_doc = serde_json::json!({
            "schema_version": 1,
            "entries": [
                { "image_path": r"C:\Apps\keep.exe", "added_at_ms": 10 },
                { "image_path": r"C:\Apps\ext_added.exe", "added_at_ms": 20 }
            ]
        });
        std::fs::write(&path, serde_json::to_vec(&added_doc).expect("json")).expect("write added");
        let _ = store.check_at(Path::new(r"C:\Apps\other.exe"), 2_000);
        let reloads_after_add = store.take_reload_notices();
        assert!(
            reloads_after_add
                .iter()
                .any(|r| r.added >= 1 && r.entries == 2),
            "expected reload notice with added>=1, got {reloads_after_add:?}"
        );

        // External removal via remove_from_file.
        assert!(remove_from_file(&path, Path::new(r"C:\Apps\ext_added.exe"))
            .expect("remove")
            .removed_something());
        let _ = store.check_at(Path::new(r"C:\Apps\other.exe"), 4_000);
        let reloads_after_remove = store.take_reload_notices();
        assert!(
            reloads_after_remove
                .iter()
                .any(|r| r.removed >= 1 && r.entries == 1),
            "expected reload notice with removed>=1, got {reloads_after_remove:?}"
        );
        std::fs::remove_dir_all(&dir).ok();
    }
}
