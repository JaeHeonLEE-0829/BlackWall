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
//! * [`DirLock`] — a lock that is the **existence of a directory**. `create_dir` is atomic
//!   across processes on every platform BlackWall ships on, and unlike a byte-range lock it
//!   needs no libc, no Win32 call and no file handle to keep open. A lock left behind by a
//!   killed process is taken over once it is older than the caller's staleness budget, and a
//!   caller that cannot get the lock inside its own budget is told so (`Ok(None)`) instead of
//!   being blocked forever: a read-modify-write of a decision file should be serialised, and
//!   protection must not stop because a lock directory is stuck.
//!
//! Everything here is platform independent and unit tested on Linux.

use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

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

/// A lock that is the existence of `<target>.lock` as a directory.
///
/// `create_dir` fails with [`io::ErrorKind::AlreadyExists`] for the second caller on every
/// platform, which is the whole mechanism. It works between two processes that share nothing
/// but a folder — the running service and an elevated `--allowlist-remove` — and it needs no
/// file handle, so a crash cannot leave a lock that is *held*; only one that is *stale*, and
/// staleness is what [`DirLock::acquire`]'s `stale_after` resolves.
#[derive(Debug)]
pub struct DirLock {
    path: PathBuf,
}

impl DirLock {
    /// The directory this lock is.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Path of the lock directory for `target`.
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
    /// * `Ok(Some(lock))` — held; released when the value is dropped.
    /// * `Ok(None)` — somebody else held it for the whole budget. The caller decides whether
    ///   to proceed unlocked (and its change may then race) or to report the busy file; it is
    ///   never blocked past its own budget.
    /// * `Err(..)` — the lock directory could not be created at all (a read-only folder, a
    ///   file in the way). Same decision for the caller, with the reason.
    ///
    /// `stale_after` is how old a lock directory may be before it is assumed abandoned. A
    /// critical section here is a read plus one small write, so seconds are already generous.
    pub fn acquire(
        target: &Path,
        budget: Duration,
        stale_after: Duration,
    ) -> io::Result<Option<Self>> {
        let path = Self::path_for(target);
        let started = Instant::now();
        loop {
            match std::fs::create_dir(&path) {
                Ok(()) => return Ok(Some(Self { path })),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {
                    // A *file* where the lock belongs is not somebody's lock: it is something
                    // an operator (or a backup tool) put there, and waiting would never end.
                    // Say so instead of spending the budget.
                    if let Ok(metadata) = std::fs::metadata(&path) {
                        if !metadata.is_dir() {
                            return Err(io::Error::other(format!(
                                "{} exists and is not a lock directory",
                                path.display()
                            )));
                        }
                    }
                    if Self::is_stale(&path, stale_after) {
                        // The holder died (or is wedged) and its lock is older than the
                        // budget allows: take it over rather than wait forever.
                        let _ = std::fs::remove_dir(&path);
                        continue;
                    }
                    if started.elapsed() >= budget {
                        return Ok(None);
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(err) => return Err(err),
            }
        }
    }

    fn is_stale(path: &Path, stale_after: Duration) -> bool {
        let Ok(metadata) = std::fs::metadata(path) else {
            // It disappeared between `create_dir` and here: the next `create_dir` wins.
            return true;
        };
        let Ok(modified) = metadata.modified() else {
            return false;
        };
        match SystemTime::now().duration_since(modified) {
            Ok(age) => age >= stale_after,
            // A timestamp in the future (a clock that stepped back): not evidence of
            // abandonment, so it is honoured rather than stolen.
            Err(_) => false,
        }
    }
}

impl Drop for DirLock {
    fn drop(&mut self) {
        // A lock that cannot be removed (permissions changed, folder deleted) is left for
        // the staleness rule; panicking in a `Drop` would take the service down instead.
        let _ = std::fs::remove_dir(&self.path);
    }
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
            .filter(|name| name.ends_with(".tmp") || name.ends_with(".lock"))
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
        let held = DirLock::acquire(&target, Duration::from_millis(50), Duration::from_secs(5))
            .expect("lock")
            .expect("acquired");
        assert!(held.path().ends_with("allowlist.json.lock"));

        let started = Instant::now();
        let second = std::thread::spawn({
            let target = target.clone();
            move || DirLock::acquire(&target, Duration::from_millis(400), Duration::from_secs(5))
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
        assert!(leftovers(&dir).is_empty(), "the lock directory is gone");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_busy_lock_answers_within_the_budget_instead_of_blocking() {
        let dir = temp_dir("budget");
        let target = dir.join("allowlist.json");
        let _held = DirLock::acquire(&target, Duration::from_millis(10), Duration::from_secs(5))
            .expect("lock")
            .expect("acquired");
        let started = Instant::now();
        let verdict = DirLock::acquire(&target, Duration::from_millis(60), Duration::from_secs(5))
            .expect("result");
        assert!(verdict.is_none(), "a busy lock is reported, not waited out");
        assert!(started.elapsed() < Duration::from_secs(2));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_abandoned_lock_is_taken_over() {
        let dir = temp_dir("stale");
        let target = dir.join("allowlist.json");
        let lock_path = DirLock::path_for(&target);
        std::fs::create_dir_all(&lock_path).expect("stale lock");
        // A zero staleness budget means "anything already there is abandoned".
        let taken = DirLock::acquire(&target, Duration::from_millis(60), Duration::ZERO)
            .expect("result")
            .expect("a stale lock is taken over");
        drop(taken);
        assert!(!lock_path.exists(), "the taken-over lock is released");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn an_uncreatable_lock_is_an_error_the_caller_can_ignore() {
        let dir = temp_dir("readonly");
        // A *file* where the lock directory should be: `create_dir` fails, and the caller
        // learns why instead of waiting.
        let target = dir.join("state.json");
        std::fs::write(DirLock::path_for(&target), b"in the way").expect("blocker");
        let verdict = DirLock::acquire(&target, Duration::from_millis(20), Duration::from_secs(5));
        assert!(verdict.is_err(), "the reason is returned");
        std::fs::remove_dir_all(&dir).ok();
    }
}
