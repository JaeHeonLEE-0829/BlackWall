//! Long-running hygiene: bounded logs, bounded quarantine, and a dump that fits on disk.
//!
//! BlackWall is meant to sit on a PC for years. Everything it writes — the service log, one
//! quarantine folder per incident with a memory dump inside, the `*.corrupt-<stamp>` copies
//! the doctor leaves behind, the plaintext the recovery wizard writes to
//! `%LOCALAPPDATA%\BlackWall\Recovered` — grows without a limit unless something stops it.
//! A defence tool that fills the user's disk is a defence tool that causes the outage it was
//! installed to prevent.
//!
//! The policy is deliberately conservative, because the worst failure here is not "the disk
//! filled up" but "a year of incidents disappeared the night before the user needed them":
//!
//! * **Nothing younger than [`RetentionPolicy::grace_ms`] is ever touched.** A run that
//!   prunes at start-up cannot delete the incident the service is writing right now.
//! * **The newest N incidents always survive**, whatever their age or size.
//! * **User-recovered plaintext is never deleted** (it is counted and reported instead).
//! * **`incident.json`, `key_candidates.json` and the dump inside a kept incident stay**;
//!   retention removes *whole* incident folders, never files inside one.
//!
//! Everything in this module is platform independent and file-level: planning is a pure
//! function over [`Entry`] values, so the Linux unit tests cover the age, count and byte
//! budgets without a Windows host, and `apply` is the only part that touches the disk.

use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Bytes in one MiB.
pub const MIB: u64 = 1024 * 1024;
/// Milliseconds in one day.
pub const DAY_MS: u64 = 24 * 60 * 60 * 1000;

/// The retention budget for one data directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RetentionPolicy {
    /// Rotate the log when it reaches this size.
    pub log_max_bytes: u64,
    /// How many rotated logs to keep beside the active one (`svc.log.1` … `svc.log.N`).
    pub log_keep: usize,
    /// Delete rotated logs older than this.
    pub log_max_age_days: u64,
    /// Upper bound on incident folders.
    pub incident_max_dirs: usize,
    /// Upper bound on the bytes those folders occupy.
    pub incident_max_bytes: u64,
    /// Delete incidents older than this (the newest `incident_min_keep` still survive).
    pub incident_max_age_days: u64,
    /// The newest this many incidents are never removed.
    pub incident_min_keep: usize,
    /// How many `*.corrupt-*` backups to keep.
    pub backup_keep: usize,
    /// Delete `*.corrupt-*` backups older than this.
    pub backup_max_age_days: u64,
    /// Nothing younger than this is touched (protects the run in progress).
    pub grace_ms: u64,
    /// Free space below which a dump is not attempted.
    pub disk_reserve_bytes: u64,
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        Self {
            log_max_bytes: 8 * MIB,
            log_keep: 3,
            log_max_age_days: 14,
            incident_max_dirs: 60,
            incident_max_bytes: 2 * 1024 * MIB,
            incident_max_age_days: 365,
            incident_min_keep: 5,
            backup_keep: 3,
            backup_max_age_days: 45,
            grace_ms: 60 * 60 * 1000,
            disk_reserve_bytes: 512 * MIB,
        }
    }
}

impl RetentionPolicy {
    /// `true` when `path` is too young to delete.
    pub fn within_grace(&self, modified_ms: Option<u64>, now_ms: u64) -> bool {
        match modified_ms {
            // An entry whose timestamp cannot be read is treated as new: refusing to delete
            // is always the safer half of this decision.
            None => true,
            Some(at) => now_ms.saturating_sub(at) < self.grace_ms,
        }
    }
}

/// One candidate for pruning, as read from the disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Full path.
    pub path: PathBuf,
    /// File or directory name (used for the `.corrupt-` and log-name tests).
    pub name: String,
    /// Bytes it occupies (recursive for a directory).
    pub bytes: u64,
    /// Last write time, Unix epoch milliseconds, when it could be read.
    pub modified_ms: Option<u64>,
    /// `true` for a directory (removed with `remove_dir_all`).
    pub is_dir: bool,
}

impl Entry {
    /// Builds an entry, reading the timestamps and (for a directory) the size.
    ///
    /// A **link** is refused (`ErrorKind::InvalidInput`) instead of described: the caller is
    /// deciding what to delete, and `remove_dir_all` on something that is not really a folder
    /// in this folder is how a retention pass reaches outside its own quarantine. The refusal
    /// is a `Result`, not a panic, so a walker can report it and keep going.
    pub fn read(path: PathBuf) -> io::Result<Self> {
        let meta = std::fs::symlink_metadata(&path)?;
        if let Some(kind) = crate::links::link_kind_of(&meta) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                crate::links::not_followed_warning(&path, kind),
            ));
        }
        let is_dir = meta.is_dir();
        let name = path
            .file_name()
            .map(|part| part.to_string_lossy().to_string())
            .unwrap_or_default();
        let bytes = if is_dir {
            directory_size(&path)
        } else {
            meta.len()
        };
        Ok(Self {
            path,
            name,
            bytes,
            modified_ms: meta.modified().ok().map(system_time_ms),
            is_dir,
        })
    }

    /// Age in milliseconds, when the timestamp is known.
    pub fn age_ms(&self, now_ms: u64) -> Option<u64> {
        self.modified_ms
            .map(|modified| now_ms.saturating_sub(modified))
    }
}

fn system_time_ms(time: SystemTime) -> u64 {
    time.duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

/// Recursive size of a directory, stopping early past `u64::MAX` (never: saturating).
///
/// Links are counted as zero bytes and never entered: a junction in the quarantine tree would
/// otherwise add the size of whatever disk it points at, and a `loop -> .` junction would make
/// this loop forever (hardening wave 7).
pub fn directory_size(path: &Path) -> u64 {
    let mut total = 0u64;
    let mut stack = vec![path.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            // `DirEntry::file_type` does not follow the entry; the reparse-point check needs
            // `symlink_metadata` (a junction reports itself as a directory).
            if entry
                .file_type()
                .map(|kind| kind.is_symlink())
                .unwrap_or(false)
                || crate::links::is_link(&path)
            {
                continue;
            }
            let Ok(meta) = entry.metadata() else { continue };
            if meta.is_dir() {
                stack.push(path);
            } else {
                total = total.saturating_add(meta.len());
            }
        }
    }
    total
}

/// One thing the policy wants removed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PruneItem {
    /// What to remove.
    pub path: PathBuf,
    /// Why: `age`, `count`, `bytes`, `backup_age`, `backup_count`.
    pub reason: &'static str,
    /// Bytes that will be freed (0 when unknown).
    pub bytes: u64,
    /// Directory (recursive removal) or single file.
    pub is_dir: bool,
}

/// A planned prune: everything decided, nothing done yet.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PrunePlan {
    /// Entries to remove, oldest first.
    pub removals: Vec<PruneItem>,
    /// Entries the policy considered and kept.
    pub kept: usize,
    /// Total bytes that removal frees.
    pub bytes_freed: u64,
}

impl PrunePlan {
    /// `true` when there is nothing to do.
    pub fn is_empty(&self) -> bool {
        self.removals.is_empty()
    }

    fn push(&mut self, item: PruneItem) {
        self.bytes_freed = self.bytes_freed.saturating_add(item.bytes);
        self.removals.push(item);
    }
}

/// Plans the removal of incident folders under a quarantine root.
///
/// `entries` are the incident folders (oldest or newest first — this sorts), and `in_use`
/// is the folder the service is writing right now (never removed even if it is ancient,
/// which can happen after the clock is corrected).
///
/// The comparison against `in_use` is by [`crate::links::path_key`], not by `PathBuf`
/// equality: the folder arrives here as `…\Quarantine\inc_1-42` from `read_dir` and as
/// `\\?\C:\…\inc_1-42` from anything that went through `robust::long_path`, and deleting
/// the incident a response is still writing into is the one mistake this pass must never
/// make. Comparing one spelling against another is how that mistake would happen.
pub fn plan_incidents(
    entries: &[Entry],
    now_ms: u64,
    policy: &RetentionPolicy,
    in_use: Option<&Path>,
) -> PrunePlan {
    let in_use_key = in_use.map(crate::links::path_key);
    let mut candidates: Vec<&Entry> = entries
        .iter()
        .filter(|entry| match &in_use_key {
            Some(key) => crate::links::path_key(&entry.path) != *key,
            None => true,
        })
        .collect();
    // Newest first: the budget is spent on the newest data.
    candidates.sort_by_key(|entry| std::cmp::Reverse(entry.modified_ms));

    let mut plan = PrunePlan::default();
    let mut running_bytes = 0u64;

    for (index, entry) in candidates.iter().enumerate() {
        // The newest few are untouchable, and so is anything from the last grace window.
        if index < policy.incident_min_keep || policy.within_grace(entry.modified_ms, now_ms) {
            running_bytes = running_bytes.saturating_add(entry.bytes);
            plan.kept += 1;
            continue;
        }

        let age_days = entry
            .age_ms(now_ms)
            .map(|age| age / DAY_MS)
            .unwrap_or(u64::MAX);

        let reason = if age_days > policy.incident_max_age_days {
            Some("age")
        } else if index + 1 > policy.incident_max_dirs {
            Some("count")
        } else if running_bytes.saturating_add(entry.bytes) > policy.incident_max_bytes {
            Some("bytes")
        } else {
            None
        };

        match reason {
            Some(reason) => plan.push(PruneItem {
                path: entry.path.clone(),
                reason,
                bytes: entry.bytes,
                is_dir: entry.is_dir,
            }),
            None => {
                running_bytes = running_bytes.saturating_add(entry.bytes);
                plan.kept += 1;
            }
        }
    }

    plan
}

/// Plans the removal of `*.corrupt-<stamp>` backups (and `-wal`/`-shm` companions).
pub fn plan_backups(entries: &[Entry], now_ms: u64, policy: &RetentionPolicy) -> PrunePlan {
    let mut candidates: Vec<&Entry> = entries.iter().collect();
    candidates.sort_by_key(|entry| std::cmp::Reverse(entry.modified_ms));

    let mut plan = PrunePlan::default();
    for (index, entry) in candidates.iter().enumerate() {
        if policy.within_grace(entry.modified_ms, now_ms) {
            plan.kept += 1;
            continue;
        }
        let age_days = entry
            .age_ms(now_ms)
            .map(|age| age / DAY_MS)
            .unwrap_or(u64::MAX);
        let reason = if index >= policy.backup_keep {
            Some("backup_count")
        } else if age_days > policy.backup_max_age_days {
            Some("backup_age")
        } else {
            None
        };
        match reason {
            Some(reason) => plan.push(PruneItem {
                path: entry.path.clone(),
                reason,
                bytes: entry.bytes,
                is_dir: entry.is_dir,
            }),
            None => plan.kept += 1,
        }
    }
    plan
}

/// What a prune actually did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ApplyReport {
    /// Entries removed.
    pub removed: usize,
    /// Bytes freed (as measured while planning).
    pub bytes_freed: u64,
    /// `(path, reason)` for every removal that failed.
    pub errors: Vec<String>,
    /// `true` when the caller asked the pass to stop and entries were left in place.
    ///
    /// Set only by [`apply_cancellable`]: a pass that was cut short because the service is
    /// stopping must say so, or "removed 12" reads as "there was nothing else to remove" and the
    /// next pass looks like it did no work.
    pub interrupted: bool,
}

impl ApplyReport {
    /// Merges another report into this one.
    pub fn merge(&mut self, other: ApplyReport) {
        self.removed += other.removed;
        self.bytes_freed = self.bytes_freed.saturating_add(other.bytes_freed);
        self.errors.extend(other.errors);
        self.interrupted |= other.interrupted;
    }

    /// Short `key=value` summary for the service log.
    pub fn summary(&self) -> String {
        format!(
            "removed={} bytes_freed={} errors={}",
            self.removed,
            self.bytes_freed,
            self.errors.len()
        )
    }
}

/// Removes everything the plan names. A failure on one entry never stops the rest.
pub fn apply(plan: &PrunePlan) -> ApplyReport {
    apply_cancellable(plan, &|| false)
}

/// [`apply`] that stops between entries when `cancel` says so.
///
/// The service runs this pass inside its detection loop (every six hours) and the SCM does not
/// wait for a cleanup: a `sc stop` that arrives while a year of quarantine is being emptied must
/// end the pass where it is, not after the last folder. Nothing already removed comes back, and
/// the report says the pass was cut short ([`ApplyReport::interrupted`]).
pub fn apply_cancellable(plan: &PrunePlan, cancel: &dyn Fn() -> bool) -> ApplyReport {
    let mut report = ApplyReport::default();
    for item in &plan.removals {
        if cancel() {
            report.interrupted = true;
            break;
        }
        // A plan built by an older binary (or edited by hand) could name a link; removing
        // through it is the one mistake this pass must not make.
        if let Ok(Some(kind)) = crate::links::link_at(&item.path) {
            report
                .errors
                .push(crate::links::not_followed_warning(&item.path, kind));
            continue;
        }
        let result = if item.is_dir {
            std::fs::remove_dir_all(&item.path)
        } else {
            std::fs::remove_file(&item.path)
        };
        match result {
            Ok(()) => {
                report.removed += 1;
                report.bytes_freed = report.bytes_freed.saturating_add(item.bytes);
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                // Already gone (another run, a user): not an error.
                report.removed += 1;
                report.bytes_freed = report.bytes_freed.saturating_add(item.bytes);
            }
            Err(err) => report.errors.push(format!(
                "{} ({}): {}",
                item.path.display(),
                item.reason,
                crate::robust::describe_io_error(&err)
            )),
        }
    }
    report
}

/// Reads the entries of `root` that were modified long enough ago to be considered, sorted
/// newest first. Unreadable entries are skipped (they are reported by `--doctor` instead).
pub fn read_entries(root: &Path) -> Vec<Entry> {
    let Ok(dir) = std::fs::read_dir(root) else {
        return Vec::new();
    };
    let mut entries: Vec<Entry> = Vec::new();
    for item in dir.flatten() {
        let path = item.path();
        let Ok(entry) = Entry::read(path) else {
            continue;
        };
        entries.push(entry);
    }
    entries.sort_by_key(|entry| std::cmp::Reverse(entry.modified_ms));
    entries
}

/// `true` when `name` is a doctor backup (`blackwall_intel.db.corrupt-1765…`, plus `-wal`).
pub fn is_corrupt_backup(name: &str) -> bool {
    name.to_ascii_lowercase().contains(".corrupt-")
}

/// What one rotation did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RotateOutcome {
    /// `true` when the active file was rotated.
    pub rotated: bool,
    /// `svc.log.1` … paths that were deleted because `keep` was exceeded.
    pub removed: Vec<PathBuf>,
    /// Size of the file before rotation.
    pub bytes: u64,
}

/// Rotates `path` to `path.1` when it has reached `max_bytes`, shifting `.1`…`(keep-1)` up.
///
/// Writes continue in a fresh file, so a log that is appended to for a year stays bounded
/// even when nobody rotates it by hand. Failures are returned instead of panicking: not
/// being able to rotate a log must never stop protection.
pub fn rotate_log(path: &Path, max_bytes: u64, keep: usize) -> io::Result<RotateOutcome> {
    let meta = match std::fs::metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(RotateOutcome::default()),
        Err(err) => return Err(err),
    };
    if meta.len() < max_bytes {
        return Ok(RotateOutcome {
            rotated: false,
            removed: Vec::new(),
            bytes: meta.len(),
        });
    }

    let mut outcome = RotateOutcome {
        rotated: true,
        removed: Vec::new(),
        bytes: meta.len(),
    };

    if keep == 0 {
        // Nothing is kept: the content is simply dropped.
        std::fs::remove_file(path)?;
        return Ok(outcome);
    }

    // `.keep` is the oldest slot and is discarded; the rest shift by one.
    let oldest = slot_path(path, keep);
    if oldest.exists() {
        std::fs::remove_file(&oldest)?;
        outcome.removed.push(oldest);
    }
    for slot in (1..keep).rev() {
        let from = slot_path(path, slot);
        if from.exists() {
            let to = slot_path(path, slot + 1);
            let _ = std::fs::remove_file(&to);
            std::fs::rename(&from, &to)?;
        }
    }
    std::fs::rename(path, slot_path(path, 1))?;
    Ok(outcome)
}

/// `path` with `.N` appended (`C:\logs\svc.log` → `C:\logs\svc.log.2`).
pub fn slot_path(path: &Path, slot: usize) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(format!(".{slot}"));
    PathBuf::from(name)
}

/// How much a data directory holds today, for `--doctor` and the log.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QuotaSummary {
    /// Incident folders in the quarantine root.
    pub incidents: usize,
    /// Bytes they occupy.
    pub incident_bytes: u64,
    /// Bytes of rotated plus active log files.
    pub log_bytes: u64,
    /// `*.corrupt-*` backups found in the data directory.
    pub backups: usize,
    /// Bytes of user-recovered plaintext (never pruned).
    pub recovered_bytes: u64,
    /// Free bytes on the volume, when the platform can say.
    pub free_bytes: Option<u64>,
}

impl QuotaSummary {
    /// `true` when the incident budget is already exceeded and the next run will prune.
    pub fn over_quota(&self, policy: &RetentionPolicy) -> bool {
        self.incidents > policy.incident_max_dirs || self.incident_bytes > policy.incident_max_bytes
    }

    /// `true` when the volume is closer to full than the dump reserve allows.
    pub fn disk_low(&self, policy: &RetentionPolicy) -> bool {
        matches!(self.free_bytes, Some(free) if free < policy.disk_reserve_bytes)
    }

    /// One line for the log and the doctor.
    pub fn describe(&self, policy: &RetentionPolicy) -> String {
        let free = match self.free_bytes {
            Some(bytes) => format!("{} MiB free", bytes / MIB),
            None => "free space unknown".to_string(),
        };
        format!(
            "incidents={}/{} ({} MiB/{} MiB) logs={} MiB backups={}/{} recovered={} MiB, {free}",
            self.incidents,
            policy.incident_max_dirs,
            self.incident_bytes / MIB,
            policy.incident_max_bytes / MIB,
            self.log_bytes / MIB,
            self.backups,
            policy.backup_keep,
            self.recovered_bytes / MIB
        )
    }
}

/// Largest dump that may be written with `free` bytes available.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DumpAllowance {
    /// Cap to hand to the dumper (0 when `skip`).
    pub cap: u64,
    /// `true` when there is not enough room to write a useful dump at all.
    pub skip: bool,
    /// Why the cap was reduced, for the incident record.
    pub note: Option<&'static str>,
}

/// Smallest dump worth writing: below this the file holds no key material anyway.
pub const MIN_DUMP_BYTES: u64 = MIB;

/// Clamps a dump to what the disk can take, keeping `reserve` for the rest of the system.
///
/// `free` is `None` when the platform cannot report it (the Linux tests), in which case the
/// requested cap is used unchanged: guessing is worse than trusting the caller.
pub fn dump_allowance(requested: u64, free: Option<u64>, reserve: u64) -> DumpAllowance {
    let Some(free) = free else {
        return DumpAllowance {
            cap: requested,
            skip: false,
            note: None,
        };
    };

    let available = free.saturating_sub(reserve);
    if available < MIN_DUMP_BYTES {
        return DumpAllowance {
            cap: 0,
            skip: true,
            note: Some("free disk space is below the BlackWall reserve"),
        };
    }
    if available < requested {
        return DumpAllowance {
            cap: available,
            skip: false,
            note: Some("dump capped to the free disk space above the BlackWall reserve"),
        };
    }
    DumpAllowance {
        cap: requested,
        skip: false,
        note: None,
    }
}

/// Current wall-clock milliseconds.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(name: &str, bytes: u64, age_days: u64, now_ms: u64) -> Entry {
        Entry {
            path: PathBuf::from(format!("/q/{name}")),
            name: name.to_string(),
            bytes,
            modified_ms: Some(now_ms.saturating_sub(age_days * DAY_MS)),
            is_dir: true,
        }
    }

    fn policy() -> RetentionPolicy {
        RetentionPolicy {
            incident_min_keep: 2,
            incident_max_dirs: 4,
            incident_max_bytes: 10 * MIB,
            incident_max_age_days: 30,
            backup_keep: 2,
            backup_max_age_days: 10,
            grace_ms: 0,
            ..RetentionPolicy::default()
        }
    }

    #[test]
    fn the_newest_incidents_always_survive() {
        let now = 1_000 * DAY_MS;
        // Every entry is ancient and huge: only the count rule may apply, and the newest two
        // are untouchable.
        let entries: Vec<Entry> = (1..=5)
            .map(|i| entry(&format!("d{i}"), MIB, 400, now))
            .collect();
        let plan = plan_incidents(&entries, now, &policy(), None);
        assert!(plan
            .removals
            .iter()
            .all(|item| item.path != *"/q/d1" && item.path != *"/q/d2"));
        assert_eq!(plan.removals.len(), 3);
        assert_eq!(plan.kept, 2);
    }

    #[test]
    fn a_recent_incident_is_never_deleted_even_when_the_count_is_over_budget() {
        let now = 1_000 * DAY_MS;
        let mut entries: Vec<Entry> = (1..=6)
            .map(|i| entry(&format!("d{i}"), MIB, 50, now))
            .collect();
        // The oldest one was touched a minute ago (a recovery run, a restore).
        entries.push(Entry {
            modified_ms: Some(now - 60_000),
            ..entry("hot", MIB, 0, now)
        });
        let plan = plan_incidents(&entries, now, &policy(), None);
        assert!(plan.removals.iter().all(|item| !item.path.ends_with("hot")));
    }

    #[test]
    fn the_incident_in_use_is_never_planned_for_removal() {
        let now = 1_000 * DAY_MS;
        let entries: Vec<Entry> = (1..=6)
            .map(|i| entry(&format!("d{i}"), MIB, 200, now))
            .collect();
        let plan = plan_incidents(&entries, now, &policy(), Some(Path::new("/q/d6")));
        assert!(plan.removals.iter().all(|item| !item.path.ends_with("d6")));
    }

    #[test]
    fn the_live_incident_is_recognised_under_every_spelling_of_its_path() {
        // Hardening wave 12. The active folder reaches the planner from `read_dir`
        // (`C:\ProgramData\…\inc_1-42`) while the caller that knows it is in use holds the
        // long-path form (`\\?\C:\ProgramData\…\Inc_1-42`) — same folder, three different
        // strings. Comparing `PathBuf`s would plan the live incident for deletion, and the
        // dump of the response still being written would disappear.
        let now = 1_000 * DAY_MS;
        let entries: Vec<Entry> = (1..=6)
            .map(|i| Entry {
                path: PathBuf::from(format!(
                    r"C:\ProgramData\BlackWall\Quarantine\inc_17000000000{i}-{i}"
                )),
                name: format!("inc_17000000000{i}-{i}"),
                bytes: MIB,
                modified_ms: Some(now - 400 * DAY_MS),
                is_dir: true,
            })
            .collect();
        let in_use = Path::new(r"\\?\c:\programdata\blackwall\quarantine\INC_170000000006-6");
        let policy = RetentionPolicy {
            incident_min_keep: 0,
            incident_max_dirs: 0,
            ..policy()
        };
        let plan = plan_incidents(&entries, now, &policy, Some(in_use));
        assert_eq!(
            plan.removals.len(),
            5,
            "every folder but the live one: {plan:?}"
        );
        assert!(
            plan.removals
                .iter()
                .all(|item| !item.path.to_string_lossy().ends_with("inc_170000000006-6")),
            "the folder the service is writing into was planned for removal: {plan:?}"
        );
    }

    #[test]
    fn age_and_byte_budgets_both_apply() {
        let now = 1_000 * DAY_MS;
        let entries = vec![
            entry("new", MIB, 1, now),
            entry("mid", MIB, 2, now),
            entry("old", MIB, 31, now),       // past the age limit
            entry("older", 20 * MIB, 3, now), // blows the byte budget
            entry("oldest", MIB, 4, now),
        ];
        let plan = plan_incidents(&entries, now, &policy(), None);
        let removed: Vec<String> = plan
            .removals
            .iter()
            .map(|item| {
                item.path
                    .file_name()
                    .map(|part| part.to_string_lossy().to_string())
                    .unwrap_or_default()
            })
            .collect();
        let removed: Vec<&str> = removed.iter().map(String::as_str).collect();
        assert!(removed.contains(&"old"), "age rule: {removed:?}");
        assert!(removed.contains(&"older"), "byte rule: {removed:?}");
        assert!(!removed.contains(&"new"));
        assert!(!removed.contains(&"mid"));
    }

    #[test]
    fn an_unknown_timestamp_counts_as_frame_new() {
        let now = 1_000 * DAY_MS;
        let mut entries: Vec<Entry> = (1..=4)
            .map(|i| entry(&format!("d{i}"), MIB, 200, now))
            .collect();
        entries.push(Entry {
            modified_ms: None,
            ..entry("unknown", MIB, 0, now)
        });
        let plan = plan_incidents(&entries, now, &policy(), None);
        assert!(plan
            .removals
            .iter()
            .all(|item| !item.path.ends_with("unknown")));
    }

    #[test]
    fn backups_keep_the_newest_few_and_drop_the_rest() {
        let now = 1_000 * DAY_MS;
        let entries = vec![
            Entry {
                path: PathBuf::from("/d/intel.db.corrupt-4"),
                name: "intel.db.corrupt-4".to_string(),
                bytes: 100,
                modified_ms: Some(now - DAY_MS),
                is_dir: false,
            },
            Entry {
                path: PathBuf::from("/d/intel.db.corrupt-3"),
                name: "intel.db.corrupt-3".to_string(),
                bytes: 100,
                modified_ms: Some(now - 2 * DAY_MS),
                is_dir: false,
            },
            Entry {
                path: PathBuf::from("/d/intel.db.corrupt-2"),
                name: "intel.db.corrupt-2".to_string(),
                bytes: 100,
                modified_ms: Some(now - 3 * DAY_MS),
                is_dir: false,
            },
            Entry {
                path: PathBuf::from("/d/intel.db.corrupt-1"),
                name: "intel.db.corrupt-1".to_string(),
                bytes: 100,
                modified_ms: Some(now - 40 * DAY_MS),
                is_dir: false,
            },
        ];
        let plan = plan_backups(&entries, now, &policy());
        let names: Vec<String> = plan
            .removals
            .iter()
            .map(|item| {
                item.path
                    .file_name()
                    .map(|part| part.to_string_lossy().to_string())
                    .unwrap_or_default()
            })
            .collect();
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        assert_eq!(names.len(), 2);
        assert!(names.contains(&"intel.db.corrupt-2"));
        assert!(names.contains(&"intel.db.corrupt-1"));
    }

    #[test]
    fn only_doctor_backups_are_recognised() {
        assert!(is_corrupt_backup("blackwall_intel.db.corrupt-1765"));
        assert!(is_corrupt_backup("allowlist.json.CORRUPT-1"));
        assert!(!is_corrupt_backup("incident.json"));
        assert!(!is_corrupt_backup("key_candidates.json"));
    }

    #[test]
    fn a_plan_is_applied_file_by_file_and_survives_a_missing_entry() {
        let root =
            std::env::temp_dir().join(format!("bw_retention_{}_{}", std::process::id(), now_ms()));
        let old = root.join("1700000000000-42");
        std::fs::create_dir_all(&old).expect("dir");
        std::fs::write(old.join("incident.json"), b"{}").expect("file");
        let plan = PrunePlan {
            removals: vec![
                PruneItem {
                    path: std::path::PathBuf::from("/definitely/not/here"),
                    reason: "age",
                    bytes: 0,
                    is_dir: true,
                },
                PruneItem {
                    path: old.clone(),
                    reason: "count",
                    bytes: 2,
                    is_dir: true,
                },
            ],
            kept: 0,
            bytes_freed: 2,
        };
        let report = apply(&plan);
        assert_eq!(report.removed, 2, "a missing folder is not a failure");
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert!(!old.exists());
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_pass_that_is_cancelled_stops_between_entries_and_says_so() {
        // Hardening wave 15: `sc stop` during a six-hourly cleanup. Two of three folders must
        // survive, the report must not claim a finished pass, and nothing already removed may
        // come back.
        let root =
            std::env::temp_dir().join(format!("bw_cancel_{}_{}", std::process::id(), now_ms()));
        std::fs::create_dir_all(&root).expect("dir");
        let mut removals = Vec::new();
        for index in 1..=3 {
            let folder = root.join(format!("inc_{index}"));
            std::fs::create_dir_all(&folder).expect("folder");
            std::fs::write(folder.join("incident.json"), b"{}").expect("file");
            removals.push(PruneItem {
                path: folder,
                reason: "age",
                bytes: 2,
                is_dir: true,
            });
        }
        let plan = PrunePlan {
            removals: removals.clone(),
            kept: 0,
            bytes_freed: 6,
        };

        // Cancel after the first folder was removed.
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let report = apply_cancellable(&plan, &|| {
            calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) >= 1
        });
        assert!(report.interrupted, "the report must say it was cut short");
        assert_eq!(report.removed, 1);
        assert!(!removals[0].path.exists(), "the first folder is gone");
        assert!(
            removals[1].path.exists(),
            "the rest is left for the next pass"
        );
        assert!(removals[2].path.exists());

        // A pass cancelled before it starts touches nothing at all.
        let untouched = apply_cancellable(&plan, &|| true);
        assert!(untouched.interrupted);
        assert_eq!(untouched.removed, 0);
        assert!(removals[1].path.exists());

        // And `apply` (no cancellation) is exactly the old behaviour.
        let finished = apply(&plan);
        assert!(!finished.interrupted);
        assert_eq!(finished.removed, 3, "the missing one counts as removed");
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn log_rotation_shifts_the_slots_and_keeps_the_newest() {
        let root =
            std::env::temp_dir().join(format!("bw_rotate_{}_{}", std::process::id(), now_ms()));
        std::fs::create_dir_all(&root).expect("dir");
        let log = root.join("svc.log");
        std::fs::write(&log, b"0123456789").expect("log");

        let first = rotate_log(&log, 5, 2).expect("rotate");
        assert!(first.rotated);
        assert!(!log.exists(), "the active file is renamed away");
        assert_eq!(
            std::fs::read_to_string(slot_path(&log, 1)).expect("slot 1"),
            "0123456789"
        );

        std::fs::write(&log, b"abcdef").expect("log2");
        let second = rotate_log(&log, 5, 2).expect("rotate 2");
        assert!(second.rotated);
        assert_eq!(
            std::fs::read_to_string(slot_path(&log, 1)).expect("slot 1"),
            "abcdef"
        );
        assert_eq!(
            std::fs::read_to_string(slot_path(&log, 2)).expect("slot 2"),
            "0123456789"
        );

        std::fs::write(&log, b"xyzxyz").expect("log3");
        let third = rotate_log(&log, 5, 2).expect("rotate 3");
        assert_eq!(third.removed.len(), 1, "the oldest slot is dropped");
        assert_eq!(
            std::fs::read_to_string(slot_path(&log, 2)).expect("slot 2"),
            "abcdef"
        );
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_year_of_rotations_never_exceeds_the_log_budget() {
        // The brief's "bounded disk usage" for the log half: the active file plus its slots
        // may never be more than `max_bytes * (keep + 1)`, however many times it rotates.
        // 50 full cycles is about six weeks of a busy service at this size, and the assertion
        // is on the sum of the real files on disk rather than on the policy numbers.
        let root = std::env::temp_dir().join(format!(
            "bw_rotate_budget_{}_{}",
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&root).expect("dir");
        let log = root.join("svc.log");
        let max = 1_000u64;
        let keep = 3usize;

        for round in 0..50 {
            std::fs::write(&log, vec![b'x'; max as usize]).expect("log");
            rotate_log(&log, max, keep).expect("rotate");
            let total: u64 = (0..=keep)
                .map(|slot| {
                    let path = if slot == 0 {
                        log.clone()
                    } else {
                        slot_path(&log, slot)
                    };
                    std::fs::metadata(&path).map(|meta| meta.len()).unwrap_or(0)
                })
                .sum();
            assert!(
                total <= max * (keep as u64 + 1),
                "round {round}: {total} bytes on disk, budget {}",
                max * (keep as u64 + 1)
            );
            let slots = (1..=keep + 1)
                .filter(|slot| slot_path(&log, *slot).exists())
                .count();
            assert!(
                slots <= keep,
                "round {round}: {slots} rotated slots, keep is {keep}"
            );
        }
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn a_small_or_missing_log_is_not_rotated() {
        let root = std::env::temp_dir().join(format!(
            "bw_rotate_small_{}_{}",
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&root).expect("dir");
        let log = root.join("svc.log");
        std::fs::write(&log, b"tiny").expect("log");
        let outcome = rotate_log(&log, 1024, 3).expect("rotate");
        assert!(!outcome.rotated);
        assert!(log.exists());

        let missing = rotate_log(&root.join("nope.log"), 1, 3).expect("rotate");
        assert!(!missing.rotated);
        std::fs::remove_dir_all(&root).ok();
    }

    #[test]
    fn dump_cap_follows_the_free_space() {
        let unlimited = dump_allowance(128 * MIB, None, 512 * MIB);
        assert_eq!(unlimited.cap, 128 * MIB);
        assert!(!unlimited.skip);

        let roomy = dump_allowance(128 * MIB, Some(4 * 1024 * MIB), 512 * MIB);
        assert_eq!(roomy.cap, 128 * MIB);
        assert!(roomy.note.is_none());

        let tight = dump_allowance(128 * MIB, Some(600 * MIB), 512 * MIB);
        assert_eq!(tight.cap, 88 * MIB);
        assert!(!tight.skip);
        assert!(tight.note.is_some());

        let full = dump_allowance(128 * MIB, Some(512 * MIB), 512 * MIB);
        assert!(full.skip);
        assert_eq!(full.cap, 0);
    }

    #[test]
    fn quota_summary_says_when_it_is_over_budget() {
        let summary = QuotaSummary {
            incidents: 61,
            incident_bytes: 3 * 1024 * MIB,
            log_bytes: 4 * MIB,
            backups: 1,
            recovered_bytes: 12 * MIB,
            free_bytes: Some(100 * MIB),
        };
        assert!(summary.over_quota(&RetentionPolicy::default()));
        assert!(summary.disk_low(&RetentionPolicy::default()));
        let text = summary.describe(&RetentionPolicy::default());
        assert!(text.contains("incidents=61/60"), "{text}");
        assert!(text.contains("recovered=12 MiB"), "{text}");

        let calm = QuotaSummary {
            incidents: 3,
            incident_bytes: MIB,
            free_bytes: Some(10 * 1024 * MIB),
            ..QuotaSummary::default()
        };
        assert!(!calm.over_quota(&RetentionPolicy::default()));
        assert!(!calm.disk_low(&RetentionPolicy::default()));
    }

    #[test]
    fn entries_measure_a_directory_recursively() {
        let root =
            std::env::temp_dir().join(format!("bw_entries_{}_{}", std::process::id(), now_ms()));
        let incident = root.join("1700000000000-1");
        std::fs::create_dir_all(incident.join("nested")).expect("dir");
        std::fs::write(incident.join("incident.json"), b"12345").expect("a");
        std::fs::write(incident.join("nested").join("dump.bin"), b"1234567890").expect("b");
        let entry = Entry::read(incident.clone()).expect("entry");
        assert!(entry.is_dir);
        assert_eq!(entry.bytes, 15);
        assert!(entry.modified_ms.is_some());
        std::fs::remove_dir_all(&root).ok();
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 7: pruning must never follow a link out of the quarantine
    // -----------------------------------------------------------------------------------

    #[cfg(unix)]
    #[test]
    fn a_link_is_never_an_entry_that_can_be_pruned() {
        let root = std::env::temp_dir().join(format!(
            "bw_links_entry_{}_{}",
            std::process::id(),
            now_ms()
        ));
        let outside = root.join("outside");
        std::fs::create_dir_all(&outside).expect("outside");
        std::fs::write(outside.join("keep-me.txt"), b"the user's file").expect("write");
        let link = root.join("1700000000000-42");
        std::os::unix::fs::symlink(&outside, &link).expect("symlink");

        // Read as an entry: refused, with a reason that names the link.
        let err = Entry::read(link.clone()).expect_err("a link is not a prune candidate");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
        assert!(err.to_string().contains("not followed"), "{err}");

        // And a plan that names it anyway is refused at removal time, so the target stays.
        let plan = PrunePlan {
            removals: vec![PruneItem {
                path: link.clone(),
                reason: "age",
                bytes: 0,
                is_dir: true,
            }],
            kept: 0,
            bytes_freed: 0,
        };
        let report = apply(&plan);
        assert_eq!(report.removed, 0);
        assert_eq!(report.errors.len(), 1, "{:?}", report.errors);
        assert!(outside.join("keep-me.txt").is_file(), "the target survived");
        assert!(link.exists(), "nothing was removed through the link either");

        std::fs::remove_dir_all(&root).ok();
    }

    #[cfg(unix)]
    #[test]
    fn directory_size_ignores_links_and_terminates_on_a_loop() {
        let root =
            std::env::temp_dir().join(format!("bw_links_size_{}_{}", std::process::id(), now_ms()));
        let incident = root.join("incident");
        std::fs::create_dir_all(&incident).expect("dir");
        std::fs::write(incident.join("incident.json"), b"12345").expect("a");

        let outside = root.join("outside");
        std::fs::create_dir_all(&outside).expect("outside");
        std::fs::write(outside.join("big.bin"), vec![0u8; 4 * 1024]).expect("big");

        assert_eq!(directory_size(&incident), 5, "before any link is added");

        std::os::unix::fs::symlink(&outside, incident.join("outside-link")).expect("symlink");
        std::os::unix::fs::symlink(&incident, incident.join("loop")).expect("loop");

        // 5 bytes, not 5 + 4 KiB, and no infinite walk out of the loop.
        assert_eq!(directory_size(&incident), 5);

        std::fs::remove_dir_all(&root).ok();
    }

    // -----------------------------------------------------------------------------------
    // Hardening wave 12: an artifact that refuses to be deleted is reported, not fatal
    // -----------------------------------------------------------------------------------

    /// One incident folder that cannot be removed must cost a log line, not the pass.
    ///
    /// The realistic version of this on a user's PC is not exotic: an antivirus holds a handle
    /// on the dump, a copy tool has the folder open, a read-only bit survived a restore. The
    /// retention pass runs unattended every six hours, so a single stubborn folder that threw
    /// `?` out of this loop would leave the rest of the quarantine to grow without bound —
    /// which is the failure `--prune-only` exists to prevent.
    ///
    /// The protection is per platform, because the way to make a folder undeletable differs:
    /// on Windows a read-only *file inside* blocks `remove_dir_all`; on POSIX a directory
    /// without write permission blocks the same thing.
    #[test]
    fn an_artifact_that_refuses_deletion_is_reported_and_the_rest_is_still_pruned() {
        let root = std::env::temp_dir().join(format!(
            "bw_prune_locked_{}_{}",
            std::process::id(),
            now_ms()
        ));
        std::fs::create_dir_all(&root).expect("root");
        let mut dirs = Vec::new();
        for i in 1..=3 {
            let dir = root.join(format!("160000000000{i}-{i}"));
            std::fs::create_dir_all(&dir).expect("incident");
            std::fs::write(dir.join("incident.json"), b"{}").expect("incident.json");
            std::fs::write(dir.join("fast_rw_dump.bin"), b"dump").expect("dump");
            dirs.push(dir);
        }

        // Make the first one undeletable, in the way this platform allows.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dirs[0], std::fs::Permissions::from_mode(0o555))
                .expect("chmod");
        }
        #[cfg(windows)]
        {
            let mut permissions = std::fs::metadata(dirs[0].join("fast_rw_dump.bin"))
                .expect("metadata")
                .permissions();
            permissions.set_readonly(true);
            std::fs::set_permissions(dirs[0].join("fast_rw_dump.bin"), permissions)
                .expect("readonly");
        }

        // `root` as administrator/system (CI containers sometimes are) ignores POSIX
        // permissions, and then there is nothing to refuse — the test would be lying. The
        // probe is the obstacle itself: on POSIX it asks whether this process can still create
        // a file inside the locked directory; on Windows it asks whether a read-only file in a
        // scratch folder can be deleted (a privileged account can, and so can a Rust build
        // that clears the attribute itself).
        #[cfg(unix)]
        let can_still_delete = {
            let probe = dirs[0].join("probe.tmp");
            std::fs::write(&probe, b"x")
                .and_then(|()| std::fs::remove_file(&probe))
                .is_ok()
        };
        #[cfg(windows)]
        let can_still_delete = {
            // The probe must perform the *same operation* the pass performs: `remove_dir_all`
            // on a folder holding a read-only file. Rust's implementation clears
            // FILE_ATTRIBUTE_READONLY on Windows, so the answer is usually "yes, it deletes
            // it" — and then there is no obstacle to test, which the assertion below says out
            // loud instead of pretending otherwise.
            let scratch = root.join("scratch");
            std::fs::create_dir_all(&scratch).expect("scratch");
            let probe = scratch.join("probe.tmp");
            std::fs::write(&probe, b"x").expect("probe");
            let mut permissions = std::fs::metadata(&probe).expect("probe").permissions();
            permissions.set_readonly(true);
            std::fs::set_permissions(&probe, permissions).expect("probe readonly");
            let outcome = std::fs::remove_dir_all(&scratch).is_ok();
            let _ = std::fs::remove_dir_all(&scratch);
            outcome
        };

        let entries: Vec<Entry> = dirs
            .iter()
            .map(|dir| Entry::read(dir.clone()).expect("entry"))
            .collect();
        let policy = RetentionPolicy {
            incident_min_keep: 0,
            incident_max_dirs: 0,
            grace_ms: 0,
            ..policy()
        };
        let plan = plan_incidents(&entries, now_ms(), &policy, None);
        assert_eq!(
            plan.removals.len(),
            3,
            "every folder is over budget: {plan:?}"
        );
        let report = apply(&plan);

        // Restore the permissions before asserting on the folder, so a failed assertion still
        // leaves a tree the next test run can clean up.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dirs[0], std::fs::Permissions::from_mode(0o755)).ok();
        }
        #[cfg(windows)]
        {
            // The folder may already be gone: Rust's `remove_dir_all` clears
            // FILE_ATTRIBUTE_READONLY on its way in (POSIX delete), so a successful pass
            // leaves nothing to restore. Only an artefact that survived has a permission to
            // put back.
            if let Ok(metadata) = std::fs::metadata(dirs[0].join("fast_rw_dump.bin")) {
                let mut permissions = metadata.permissions();
                // Restoring the attribute this test set, not making a file world-writable: the
                // `permissions_set_readonly_false` lint is about POSIX modes, and this branch
                // only compiles on Windows where `readonly(false)` means
                // FILE_ATTRIBUTE_READONLY = 0.
                #[allow(clippy::permissions_set_readonly_false)]
                permissions.set_readonly(false);
                std::fs::set_permissions(dirs[0].join("fast_rw_dump.bin"), permissions).ok();
            }
        }

        if can_still_delete {
            // Running with enough privilege to ignore the obstacle (root, SYSTEM): the pass is
            // allowed to succeed, and claiming otherwise would be a test that passes because
            // it did not exercise anything.
            assert_eq!(report.removed, 3, "{report:?}");
            assert!(report.errors.is_empty(), "{report:?}");
        } else {
            assert_eq!(report.removed, 2, "the other two still went: {report:?}");
            assert_eq!(report.errors.len(), 1, "{report:?}");
            assert!(
                report.errors[0].contains("1600000000001-1"),
                "the error names the folder: {report:?}"
            );
            assert!(
                dirs[0].join("fast_rw_dump.bin").is_file(),
                "the dump is still there"
            );
            assert!(!dirs[1].exists() && !dirs[2].exists());
        }

        std::fs::remove_dir_all(&root).ok();
    }
}
