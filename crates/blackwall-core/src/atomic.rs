//! Replacing a file on disk so a reader never sees half of it — and so **two writers** of
//! the same file cannot step on each other.
//!
//! Every state file BlackWall keeps (`allowlist.json`, `host-isolation.json`,
//! `crash_state.json`, the decoy registry, the recovery checkpoint, the degraded-intel
//! marker) is rewritten as a whole: serialise, write a temporary beside the target, rename
//! it into place. That is the right shape — a rename on one volume either happens or does
//! not, so a crash leaves the previous file rather than a truncated one — but until
//! hardening wave 17 the temporary had a **fixed name** (`<file>.json.tmp`).
//!
//! A fixed temporary is only safe while exactly one writer exists. Two of these files have
//! two: the running service rewrites `allowlist.json` when the user answers a false
//! positive while an elevated `blackwall-svc --allowlist-remove` is rewriting the same file,
//! and `host-isolation.json` is written both by the service and by the `--unisolate` escape
//! hatch. Interleaved, the second writer *truncates the first writer's temporary*, and the
//! first writer's rename then moves that shorter (or empty) body into place: a corrupt
//! allowlist is not a lost update but a lost **file**, and an empty allowlist silently
//! re-arms every program the user ever cleared.
//!
//! So this module owns two things:
//!
//! * [`replace`] / [`replace_durable`] — write to `<name>.<pid>-<n>.tmp`, then rename. The
//!   name carries the process id and a per-process counter, so no two writers ever share a
//!   temporary, and a rename failure (a scanner holding the target for a moment) is retried
//!   a few times before the error is reported.
//! * [`FileLock`] — the **OS's own** exclusive lock (`flock` on Unix, `LockFileEx` on
//!   Windows) on a file beside the target, so a read-modify-write of a decision file is
//!   serialised by the kernel instead of by the callers' good behaviour. It replaced the
//!   existence-of-a-directory lock of wave 17, which was advisory in practice: the caller gave
//!   up after its budget and wrote anyway, and the staleness rule could hand a live writer's
//!   lock to a second one (`writers_that_overlap_keep_every_decision`, twice on the Windows
//!   runner, 2026-12-14). Nothing is taken over here — the kernel drops the lock when the
//!   holder dies — and the wait is still bounded, because protection must not stop.
//!
//! Everything here is platform independent and unit tested on Linux; the two lock
//! implementations are compiled per target and both are exercised by the same tests.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Distinguishes two temporaries created by the same process.
static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// How many times a rename is retried before its error is reported.
///
/// A target that is open by a reader is briefly renameable-but-busy on Windows when the
/// reader did not share delete access; one antivirus scan is the realistic case. The retry is
/// short (tens of milliseconds) because the caller is usually the detection loop.
const RENAME_ATTEMPTS: usize = 4;
/// Pause between two rename attempts.
const RENAME_PAUSE: Duration = Duration::from_millis(15);

/// Appended to a file name to make one writer's temporary its own.
///
/// `<file name>.<pid>-<counter>.tmp` beside the target, so the rename stays on one volume (a
/// rename across volumes is a copy plus a rename underneath, which is exactly what this
/// avoids). The path length grows by a handful of bytes; the alternative — a hash — would
/// make a leftover invisible to anyone looking at the folder, and the first job of this name
/// is to be recognisable as "this writer's temporary".
pub fn temp_path_for(path: &Path) -> PathBuf {
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_else(|| "blackwall".to_string());
    let temporary = format!("{name}.{}-{counter}.tmp", std::process::id());
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(temporary),
        _ => PathBuf::from(temporary),
    }
}

/// Replaces `path` with `bytes`, atomically.
///
/// The previous content stays readable until the rename; a failure leaves the target
/// untouched and removes the temporary.
pub fn replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    replace_inner(path, bytes, false)
}

/// [`replace`] for a file whose survival across a power cut matters (the crash ledger, the
/// recovery checkpoint): the temporary is flushed to the volume before the rename.
pub fn replace_durable(path: &Path, bytes: &[u8]) -> io::Result<()> {
    replace_inner(path, bytes, true)
}

fn replace_inner(path: &Path, bytes: &[u8], durable: bool) -> io::Result<()> {
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::create_dir_all(parent)?;
    }

    let temporary = temp_path_for(path);
    let written = (|| -> io::Result<()> {
        let mut file = std::fs::File::create(&temporary)?;
        file.write_all(bytes)?;
        if durable {
            file.sync_all()?;
        }
        file.flush()
    })();
    if let Err(err) = written {
        let _ = std::fs::remove_file(&temporary);
        return Err(err);
    }

    let mut last = None;
    for attempt in 0..RENAME_ATTEMPTS {
        match std::fs::rename(&temporary, path) {
            Ok(()) => return Ok(()),
            Err(err) => {
                last = Some(err);
                if attempt + 1 < RENAME_ATTEMPTS {
                    std::thread::sleep(RENAME_PAUSE);
                }
            }
        }
    }
    // A temporary left behind holds a **complete** new body, so it is not dangerous — but it
    // is litter in the user's data folder next to the artifact they may be asked to send, so
    // it goes.
    let _ = std::fs::remove_file(&temporary);
    Err(last.unwrap_or_else(|| io::Error::other("rename did not run")))
}

/// A lock that is an **OS-level exclusive lock** on `<target>.lock`.
///
/// The lock is whatever the platform's filesystem gives us for free:
///
/// * Unix — `flock(fd, LOCK_EX | LOCK_NB)` on a file descriptor the lock owns. `flock` is
///   attached to the open file description, so two `open()` calls in the *same* process
///   conflict too (POSIX record locks would not — they are per process, which is why they are
///   not used here).
/// * Windows — `LockFileEx` on the file's own range, through a handle the lock owns.
/// * Anything else — `std` has no file lock there and says so with an error, which the caller
///   reports and works around with its own guards (see `AllowlistStore::persist`).
///
/// What this buys over the wave-17 directory lock, which it replaces:
///
/// * **The kernel is the arbiter.** The holder cannot be mistaken for a stale one: the lock
///   is released when the process exits, however it exits, so there is no staleness rule and
///   nothing can be taken over from a writer that is merely slow (`is_stale` on a directory
///   mtime, which Windows timer ticks make coarse, could).
/// * **Waiting is real waiting.** A second writer sleeps on the lock instead of spending a
///   budget and then writing unlocked, which is what lost a decision twice on the Windows
///   runner (`writers_that_overlap_keep_every_decision`, 2026-12-14).
///
/// The budget stays bounded on purpose: a decision file's lock must never stall protection,
/// so a caller that cannot get in says so (`Ok(None)`) and decides what to do next.
#[derive(Debug)]
pub struct FileLock {
    file: std::fs::File,
    path: PathBuf,
}

impl FileLock {
    /// The file this lock is.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Path of the lock file for `target`.
    ///
    /// The name is the one the directory lock used, so an upgrade does not leave a second
    /// lock beside the first (and old builds' leftovers are cleaned up below).
    pub fn path_for(target: &Path) -> PathBuf {
        let name = target
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "blackwall".to_string());
        let lock = format!("{name}.lock");
        match target.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.join(lock),
            _ => PathBuf::from(lock),
        }
    }

    /// Takes the lock, waiting at most `budget`.
    ///
    /// * `Ok(Some(lock))` — held; released when the value is dropped (or when the process
    ///   ends, however it ends).
    /// * `Ok(None)` — somebody else held it for the whole budget. The caller decides whether
    ///   to proceed with its own guards or to report the busy file; it is never blocked past
    ///   its own budget.
    /// * `Err(..)` — the lock file could not be opened at all (a read-only folder, a file in
    ///   the way). Same decision for the caller, with the reason.
    ///
    /// A critical section here is a read plus one small write, so the caller's budget is
    /// reached only by a writer that is wedged, not by ordinary contention.
    pub fn acquire(target: &Path, budget: Duration) -> io::Result<Option<Self>> {
        let path = Self::path_for(target);
        if let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        {
            std::fs::create_dir_all(parent)?;
        }
        let started = Instant::now();
        let mut pause = Duration::from_millis(1);
        loop {
            let file = open_lock_file(&path)?;
            if try_lock(&file)? {
                return Ok(Some(Self { file, path }));
            }
            drop(file);
            if started.elapsed() >= budget {
                return Ok(None);
            }
            std::thread::sleep(pause);
            // Backing off keeps six contending writers from spinning on one core while the
            // holder does its read-modify-write.
            pause = (pause * 2).min(MAX_LOCK_PAUSE);
        }
    }
}

impl Drop for FileLock {
    fn drop(&mut self) {
        // Closing the handle releases the lock on both platforms; the explicit unlock is
        // belt and braces, and a failure here is not worth a panic in a `Drop` (closing the
        // file releases it anyway).
        if let Err(err) = unlock(&self.file) {
            let _ = err;
        }
    }
}

/// Longest pause between two attempts at a busy lock.
const MAX_LOCK_PAUSE: Duration = Duration::from_millis(5);

/// Opens (creating it if needed) `path` without truncating it.
///
/// No truncation on purpose: a byte-range lock makes the file's own bytes unreadable and
/// unwritable on Windows, and `File::create` — which truncates — would then fail for every
/// waiter. The file is a token, never a document, so it is left empty.
///
/// A **directory** where the lock belongs is a leftover of the wave-17 `DirLock`, which only
/// ever held an empty directory there. It is removed rather than waited on: nobody holds it,
/// and an upgrade must not wedge every write to the file beside it.
fn open_lock_file(path: &Path) -> io::Result<std::fs::File> {
    if std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.is_dir()) {
        let _ = std::fs::remove_dir(path);
    }
    std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)
}

/// Takes the exclusive lock without waiting. `Ok(false)` means somebody else holds it.
///
/// `std::fs::File::try_lock` is the platform's own exclusive lock (`flock` on Unix,
/// `LockFileEx` on Windows) since Rust 1.89, so this crate keeps `#![forbid(unsafe_code)]` and
/// needs no locking dependency: the kernel is still the arbiter, and two handles on the same
/// file conflict even inside one process.
fn try_lock(file: &std::fs::File) -> io::Result<bool> {
    match file.try_lock() {
        Ok(()) => Ok(true),
        Err(std::fs::TryLockError::WouldBlock) => Ok(false),
        Err(std::fs::TryLockError::Error(err)) => Err(err),
    }
}

/// Releases the lock [`try_lock`] took.
///
/// Closing the file releases it too; the explicit unlock is what makes the release visible
/// before the guard's file handle is dropped.
fn unlock(file: &std::fs::File) -> io::Result<()> {
    file.unlock()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::sync::Arc;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "bw_atomic_{}_{}_{}",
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

    fn leftovers(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .expect("read dir")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".tmp"))
            .collect()
    }

    fn lock_files(dir: &Path) -> Vec<String> {
        std::fs::read_dir(dir)
            .expect("read dir")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .filter(|name| name.ends_with(".lock"))
            .collect()
    }

    #[test]
    fn two_writers_never_share_a_temporary_name() {
        let dir = temp_dir("unique");
        let target = dir.join("state.json");
        let first = temp_path_for(&target);
        let second = temp_path_for(&target);
        assert_ne!(first, second, "one temporary per call");
        assert_eq!(first.parent(), target.parent(), "same volume");
        assert!(first
            .file_name()
            .expect("name")
            .to_string_lossy()
            .contains(&std::process::id().to_string()));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_replaced_file_holds_exactly_the_new_bytes() {
        let dir = temp_dir("replace");
        let target = dir.join("state.json");
        replace(&target, b"first").expect("first write");
        assert_eq!(std::fs::read(&target).expect("read"), b"first");
        let body = vec![b'x'; 200_000];
        replace(&target, &body).expect("second write");
        assert_eq!(std::fs::read(&target).expect("read"), body);
        assert!(leftovers(&dir).is_empty(), "no temporary is left behind");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_parent_folder_is_created() {
        let dir = temp_dir("parents");
        let target = dir.join("a").join("b").join("state.json");
        replace(&target, b"{}").expect("write");
        assert!(target.is_file());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_failed_replacement_leaves_the_previous_file_and_no_temporary() {
        let dir = temp_dir("failed");
        let target = dir.join("state.json");
        replace(&target, b"good").expect("write");
        // A directory cannot be replaced by a file, whatever the volume: the failure is
        // reported and the artifact folder is left clean (a temporary holding a *rejected*
        // body would be litter an operator has to identify).
        let as_dir = dir.join("target-is-a-folder");
        std::fs::create_dir_all(as_dir.join("inside")).expect("target as dir");
        let err = replace(&as_dir, b"bad");
        assert!(err.is_err(), "a directory target cannot be replaced");
        assert_eq!(std::fs::read(&target).expect("read"), b"good");
        assert!(leftovers(&dir).is_empty(), "no temporary is left behind");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn concurrent_writers_never_expose_a_partial_file() {
        let dir = temp_dir("concurrent");
        let target = dir.join("state.json");
        let payloads: Vec<Vec<u8>> = (0..4u8)
            .map(|index| {
                let mut body = Vec::with_capacity(64 * 1024);
                body.extend_from_slice(&[b'0' + index; 3]);
                body.extend_from_slice(&vec![b'.'; 64 * 1024]);
                body.extend_from_slice(&[b'0' + index; 3]);
                body
            })
            .collect();
        replace(&target, &payloads[0]).expect("seed");

        let stop = Arc::new(AtomicBool::new(false));
        let mut handles = Vec::new();
        for (index, payload) in payloads.iter().cloned().enumerate() {
            let path = target.clone();
            let flag = stop.clone();
            let _ = index;
            handles.push(std::thread::spawn(move || {
                for _ in 0..40 {
                    if flag.load(Ordering::Relaxed) {
                        break;
                    }
                    replace(&path, &payload).expect("write");
                }
            }));
        }

        // A reader during the storm must only ever see one of the complete bodies.
        let reader_path = target.clone();
        let reader_flag = stop.clone();
        let known_for_reader = payloads.clone();
        let reader = std::thread::spawn(move || {
            let known = known_for_reader;
            let mut reads = 0u32;
            while !reader_flag.load(Ordering::Relaxed) {
                if let Ok(body) = std::fs::read(&reader_path) {
                    assert!(
                        known.iter().any(|candidate| candidate == &body),
                        "read a body of {} bytes that no writer wrote",
                        body.len()
                    );
                    reads += 1;
                }
            }
            reads
        });

        for handle in handles {
            handle.join().expect("writer");
        }
        stop.store(true, Ordering::Relaxed);
        let reads = reader.join().expect("reader");
        assert!(reads > 0, "the reader never saw the file");
        let final_body = std::fs::read(&target).expect("final read");
        assert!(payloads.iter().any(|candidate| candidate == &final_body));
        assert!(leftovers(&dir).is_empty(), "no temporary is left behind");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_second_writer_waits_for_the_first_lock() {
        let dir = temp_dir("lock");
        let target = dir.join("allowlist.json");
        let held = FileLock::acquire(&target, Duration::from_millis(50))
            .expect("lock")
            .expect("acquired");
        assert!(held.path().ends_with("allowlist.json.lock"));

        let started = Instant::now();
        let second = std::thread::spawn({
            let target = target.clone();
            move || FileLock::acquire(&target, Duration::from_millis(400))
        });
        std::thread::sleep(Duration::from_millis(80));
        drop(held);
        let acquired = second.join().expect("thread").expect("result");
        assert!(acquired.is_some(), "the lock was handed over");
        let waited = started.elapsed();
        assert!(
            waited >= Duration::from_millis(70),
            "the second writer waited for the first ({waited:?})"
        );
        drop(acquired);
        // The lock *file* stays: it is the thing being locked, and unlinking it would race
        // with the next opener. Only the name is left behind, never a lock somebody holds.
        assert_eq!(lock_files(&dir), vec!["allowlist.json.lock".to_string()]);
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_busy_lock_answers_within_the_budget_instead_of_blocking() {
        let dir = temp_dir("budget");
        let target = dir.join("allowlist.json");
        let _held = FileLock::acquire(&target, Duration::from_millis(10))
            .expect("lock")
            .expect("acquired");
        let started = Instant::now();
        let verdict = FileLock::acquire(&target, Duration::from_millis(60)).expect("result");
        assert!(verdict.is_none(), "a busy lock is reported, not waited out");
        assert!(started.elapsed() < Duration::from_secs(2));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_lock_dies_with_its_holder_so_it_is_never_stale() {
        let dir = temp_dir("released");
        let target = dir.join("allowlist.json");
        // Five rounds of hold-and-drop: the OS releases the lock on close, so the next
        // taker never inherits a lock it has to judge the age of (the wave-17 rule that
        // could steal one from a writer that was merely slow).
        for _ in 0..5 {
            let held = FileLock::acquire(&target, Duration::from_millis(100))
                .expect("lock")
                .expect("acquired");
            drop(held);
            let taken = FileLock::acquire(&target, Duration::from_millis(100))
                .expect("relock")
                .expect("reacquired");
            drop(taken);
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_directory_left_by_the_old_lock_does_not_wedge_the_file() {
        let dir = temp_dir("migration");
        let target = dir.join("allowlist.json");
        // What a killed wave-17 build could leave: an empty *directory* named `<target>.lock`.
        // Nobody holds it, so it must not block the write beside it.
        std::fs::create_dir_all(FileLock::path_for(&target)).expect("old lock");
        let taken = FileLock::acquire(&target, Duration::from_millis(200))
            .expect("result")
            .expect("a leftover directory is not a held lock");
        drop(taken);
        assert!(
            FileLock::path_for(&target).is_file(),
            "the lock file replaced it"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_unusable_lock_path_is_an_error_the_caller_can_ignore() {
        let dir = temp_dir("unusable");
        // A *file* where the folder holding the lock should be: the lock cannot exist there,
        // and the caller learns why instead of waiting out its budget.
        std::fs::write(dir.join("folder-is-a-file"), b"in the way").expect("blocker");
        let target = dir.join("folder-is-a-file").join("state.json");
        let verdict = FileLock::acquire(&target, Duration::from_millis(20));
        assert!(verdict.is_err(), "the reason is returned");
        std::fs::remove_dir_all(&dir).ok();
    }
}
