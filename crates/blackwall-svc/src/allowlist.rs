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
    /// Digest cache, bounded by [`MAX_HASH_CACHE`] (KH-003: no unbounded growth).
    hashes: Mutex<HashMap<String, CachedDigest>>,
    /// Files actually read for a digest (tests assert the cache avoids re-reads).
    hashed: AtomicU64,
    verified: AtomicU64,
    mismatches: AtomicU64,
    unverified: AtomicU64,
    /// The last mismatch, taken by the service so it is logged once.
    last_mismatch: Mutex<Option<MismatchNotice>>,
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
            hashes: Mutex::new(HashMap::new()),
            hashed: AtomicU64::new(0),
            verified: AtomicU64::new(0),
            mismatches: AtomicU64::new(0),
            unverified: AtomicU64::new(0),
            last_mismatch: Mutex::new(None),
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
        // repair is recorded so the log still shows what the file looked like.
        match blackwall_core::robust::read_artifact_text(&path) {
            Ok(artifact) => {
                let parsed = blackwall_core::robust::parse_json(&artifact.text)
                    .map_err(|problem| problem.describe())
                    .and_then(|value| {
                        serde_json::from_value::<AllowlistFile>(value)
                            .map_err(|err| err.to_string())
                    });
                match parsed {
                    Ok(file) => {
                        // A file written by hand (or by a tool) can hold duplicates and empty
                        // paths; keep the newest decision per path and cap the size, but say
                        // what was dropped instead of doing it silently (KH-055).
                        let (entries, notes) = sanitize(file.entries);
                        if let Ok(mut slot) = store.entries.write() {
                            *slot = entries;
                        }
                        let mut problems: Vec<String> = Vec::new();
                        if !artifact.notes.is_empty() {
                            problems.push(format!(
                                "read despite damage ({})",
                                artifact.notes.join("; ")
                            ));
                        }
                        problems.extend(notes);
                        if !problems.is_empty() {
                            store.load_error =
                                Some(format!("{}: {}", path.display(), problems.join("; ")));
                        }
                    }
                    Err(reason) => store.load_error = Some(format!("{}: {reason}", path.display())),
                }
            }
            Err(err) => {
                store.load_error = Some(format!(
                    "{}: {}",
                    path.display(),
                    blackwall_core::robust::describe_io_error(&err)
                ))
            }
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

    /// Writes the current entries atomically. A store without a path is a no-op.
    pub fn persist(&self) -> Result<(), String> {
        let Some(path) = self.path.as_ref() else {
            return Ok(());
        };

        let entries = self
            .entries
            .read()
            .map(|entries| entries.clone())
            .map_err(|_| "allowlist lock poisoned".to_string())?;
        write_file(path, &entries)
    }
}

/// Serialises `entries` and replaces `path` atomically (`<name>.tmp` then rename).
///
/// The temporary lives beside the target, so the rename is on one volume: a half-written
/// allowlist is a file that no longer answers the user's questions, and rename cannot leave
/// one behind.
fn write_file(path: &Path, entries: &[AllowlistEntry]) -> Result<(), String> {
    let document = AllowlistFile {
        version: FORMAT_VERSION,
        entries: entries.to_vec(),
    };
    let body = serde_json::to_vec_pretty(&document)
        .map_err(|err| format!("serialise allowlist: {err}"))?;

    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)
                .map_err(|err| format!("create {}: {err}", parent.display()))?;
        }
    }
    let temporary = path.with_extension("json.tmp");
    std::fs::write(&temporary, body)
        .map_err(|err| format!("write {}: {err}", temporary.display()))?;
    std::fs::rename(&temporary, path).map_err(|err| format!("rename {}: {err}", path.display()))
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

    let file_existed = path.is_file();
    let (entries, notes) = if file_existed {
        read_file(path)?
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
fn read_file(path: &Path) -> Result<(Vec<AllowlistEntry>, Vec<String>), String> {
    let artifact = blackwall_core::robust::read_artifact_text(path).map_err(|err| {
        format!(
            "{}: {}",
            path.display(),
            blackwall_core::robust::describe_io_error(&err)
        )
    })?;
    let value = blackwall_core::robust::parse_json(&artifact.text)
        .map_err(|problem| format!("{}: {}", path.display(), problem.describe()))?;
    let file: AllowlistFile = serde_json::from_value(value)
        .map_err(|err| format!("{}: not an allowlist document ({err})", path.display()))?;
    let (entries, mut notes) = sanitize(file.entries);
    notes.extend(artifact.notes);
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
}
