//! Canary file watcher with PID correlation.
//!
//! `ReadDirectoryChangesW` reports *what* changed but never *who* changed it. Phase 1
//! therefore correlates the subject after the fact (KH-002), with three increasingly
//! permissive methods, all logged with the attribution that was used:
//!
//! 1. **`restart_manager`** — Restart Manager (`RmRegisterResources` / `RmGetList`) lists
//!    the processes that currently hold a handle on the canary. The simulator keeps its
//!    handle open between writes, so this is the exact answer when it succeeds.
//! 2. **`io_counter_delta`** — a background sampler records `GetProcessIoCounters` for
//!    every non-system process every 200 ms. Right after a canary write, the process whose
//!    `WriteTransferCount` grew the most (compared with a baseline taken shortly before
//!    the event) is the writer. The winner must clearly dominate the runner-up.
//! 3. **`recent_process`** — last resort: exactly one non-system process started in the
//!    last three minutes.
//!
//! When none of them can attribute the write the event is reported **without** a PID and
//! the runtime refuses to freeze anything: a wrong freeze is worse than a missed one
//! (KH-002, "재발 방지 주의사항").
//!
//! The watcher thread blocks in `ReadDirectoryChangesW`, so it costs no CPU while idle,
//! which matters for the `< 0.5%` idle budget.

use std::path::{Path, PathBuf};

use blackwall_core::traits::{FileEvent, FsWatcher, OsError};

/// Converts a Windows `FILETIME` (100 ns ticks since 1601-01-01) to Unix epoch milliseconds.
///
/// Timestamps before the Unix epoch saturate to `0`.
pub fn filetime_100ns_to_unix_ms(ticks: u64) -> u64 {
    const WINDOWS_TO_UNIX_EPOCH_100NS: u64 = 116_444_736_000_000_000;
    ticks.saturating_sub(WINDOWS_TO_UNIX_EPOCH_100NS) / 10_000
}

/// Directory notification buffer (64 KiB, the largest `ReadDirectoryChangesW` accepts).
pub const WATCH_BUFFER_BYTES: usize = 64 * 1024;
/// Interval of the I/O counter sampler.
///
/// One sample opens every process on the machine. The baseline a decision uses is the
/// oldest sample within 1.5 s, so sampling more often than this buys no accuracy; at
/// 200 ms the sampler alone cost ~3.5 % of a core on a host with ~300 processes.
pub const IO_SAMPLE_INTERVAL_MS: u64 = 500;
/// How many I/O snapshots are retained.
pub const IO_HISTORY_LEN: usize = 12;
/// Minimum write delta that can win the I/O correlation.
pub const IO_DELTA_MIN_BYTES: u64 = 4 * 1024;
/// How old a process may be for the "recent process" fallback.
pub const RECENT_PROCESS_WINDOW_MS: u64 = 180_000;
/// How many file notifications may wait for the detection loop.
///
/// `ReadDirectoryChangesW` can report a whole archive extraction or a `cargo build` in a
/// few hundred milliseconds. The pending queue is bounded so the process memory cannot be
/// driven by how fast something writes into a protected folder; when it is full the newest
/// notification is dropped and counted ([`PlatformFsWatcher::dropped_events`]). Dropping is
/// safe here: the first event about a decoy already scores +100, and the queue depth is far
/// beyond what one 10-second window can need (hardening wave 6, KH-084).
pub const WATCH_QUEUE_CAPACITY: usize = 4_096;
/// How many notifications one poll may hand to the runtime.
///
/// A single poll that processed a 10,000-event burst would also hold the shutdown/shutdown
/// checkpoint and the pipe server for the whole burst; the rest stays queued and is handled
/// on the next iteration (the loop ticks every few milliseconds).
pub const MAX_EVENTS_PER_POLL: usize = 1_024;

/// What one `ReadDirectoryChangesW` call gave us.
///
/// Three answers, and the product used to know only two of them. A synchronous call returns
/// **success with zero bytes when its buffer overflows** — the documented behaviour is that the
/// whole buffer is discarded — and it returns an error when the handle stops working (the folder
/// was deleted or its volume went away). The watcher treated both as "nothing happened": a
/// 50 ms sleep, no log, no counter, and the loop went straight back to waiting on a handle that
/// may be dead. On a machine where something renames files faster than the 64 KiB buffer drains
/// (an archive extraction, a compiler, an encryptor sweeping a folder) that is a *silent* loss of
/// exactly the notifications the canary detection is built on — and if the folder itself
/// disappears, canary watching is over for the life of the process with nothing in any log to
/// say so (hardening wave 22).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchCompletion {
    /// `n` bytes of notifications to parse.
    Notified(usize),
    /// The call succeeded and the buffer was discarded: changes were **lost**.
    Overflow,
    /// The call failed: the handle is no longer usable and the folder has to be opened again.
    Lost,
}

/// Classifies one completion. Pure, so every branch is a unit test rather than a hope.
pub fn classify_completion(result_ok: bool, bytes: u32) -> WatchCompletion {
    match (result_ok, bytes) {
        (false, _) => WatchCompletion::Lost,
        (true, 0) => WatchCompletion::Overflow,
        (true, length) => WatchCompletion::Notified(length as usize),
    }
}

/// First wait before the folder is opened again after it was lost.
pub const REARM_FIRST_DELAY_MS: u64 = 250;
/// Longest wait between two attempts (a share that has not come back yet is not a busy loop).
pub const REARM_MAX_DELAY_MS: u64 = 5_000;

/// How long to wait before the next attempt: 250 ms, doubling, capped at 5 s.
///
/// A folder that is gone stays gone (a deleted folder, a removed USB stick, a disconnected
/// network share), so retrying faster only burns CPU — and the idle budget is `< 0.5%`. Waiting
/// longer than five seconds is what would make the product look slow to notice the folder is
/// back, which someone is going to do by hand.
pub fn rearm_delay_ms(attempt: u32) -> u64 {
    let delay = REARM_FIRST_DELAY_MS.saturating_mul(1u64 << attempt.min(5));
    delay.min(REARM_MAX_DELAY_MS)
}

/// What the watcher has already said about the folder it reads.
///
/// Two things are worth a log line and nothing more: a folder that cannot be read (once per
/// episode — the retry loop runs for as long as the folder is away) and a discarded buffer
/// (once a minute — an encryptor can overflow it continuously, and 20 lines a second would
/// erase every other diagnostic from an 8 MiB rotating log).
#[derive(Debug, Default)]
pub struct WatchHealth {
    lost_since_ms: Option<u64>,
    last_overflow_ms: Option<u64>,
    overflows: u64,
}

impl WatchHealth {
    /// Shortest gap between two `watch_overflow` lines (one minute).
    pub const OVERFLOW_REPORT_GAP_MS: u64 = 60_000;

    /// Records that the folder was just lost; `true` when this is the first line of the episode.
    ///
    /// The timestamp is the *first* loss of the episode, because that is what `watch_rearmed`
    /// reports as the time the folder was away — an attempt that failed an hour into the outage
    /// does not restart the clock.
    pub fn note_lost(&mut self, now_ms: u64) -> bool {
        if self.lost_since_ms.is_some() {
            return false;
        }
        self.lost_since_ms = Some(now_ms);
        true
    }

    /// Records that the folder is readable again; `Some(away_ms)` when it had been lost.
    pub fn note_rearmed(&mut self, now_ms: u64) -> Option<u64> {
        self.lost_since_ms
            .take()
            .map(|since| now_ms.saturating_sub(since))
    }

    /// `true` while the folder is unreadable.
    pub fn is_lost(&self) -> bool {
        self.lost_since_ms.is_some()
    }

    /// Records a discarded buffer; `true` when this one is worth a log line.
    pub fn note_overflow(&mut self, now_ms: u64) -> bool {
        self.overflows = self.overflows.saturating_add(1);
        let due = self
            .last_overflow_ms
            .is_none_or(|last| now_ms.saturating_sub(last) >= Self::OVERFLOW_REPORT_GAP_MS);
        if due {
            self.last_overflow_ms = Some(now_ms);
        }
        due
    }

    /// How many buffers were discarded since start-up (reported with each line).
    pub fn overflows(&self) -> u64 {
        self.overflows
    }
}

/// Sleeps up to `delay_ms`, waking every 50 ms to look at `stop`.
///
/// `false` means a stop was requested and the caller should leave: a watcher waiting five
/// seconds for a folder that is not coming back must still be able to answer `sc stop` inside
/// its shutdown budget (KH-080).
pub fn sleep_interruptible(stop: &std::sync::atomic::AtomicBool, delay_ms: u64) -> bool {
    use std::sync::atomic::Ordering;
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(delay_ms);
    while std::time::Instant::now() < deadline {
        if stop.load(Ordering::SeqCst) {
            return false;
        }
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        std::thread::sleep(remaining.min(std::time::Duration::from_millis(50)));
    }
    !stop.load(Ordering::SeqCst)
}

/// Decides when weak PID evidence is strong enough to freeze a process.
///
/// `restart_manager` (the process holds a handle on the decoy right now) is accepted
/// immediately. `io_counter_delta` and `recent_process` only rank candidates, and an
/// innocent but busy process — a CI runner writing its logs, an indexer, a compiler — can
/// win that ranking by coincidence; one such poll is therefore withheld, and only a *second
/// poll* blaming the same PID is believed. A real encryptor sweeping a folder produces
/// exactly that repetition (KH-023).
///
/// "A second poll" means a second *scan round*, not a second event: the integrity scanner
/// reports one event per decoy, and the main loop stamps each with its own millisecond, so
/// four decoys examined 1 ms apart used to count as four polls and accepted the first guess
/// on the spot. Run 48991600439 froze the GitHub runner's `Runner.Worker.exe` exactly that
/// way (KH-064). Two counted polls must now be at least [`Self::MIN_POLL_GAP_MS`] apart,
/// which is shorter than the 500 ms integrity scan and far longer than a burst.
#[derive(Debug, Default)]
pub struct WeakAttributionGate {
    hits: std::collections::HashMap<u32, (u64, u32)>,
}

impl WeakAttributionGate {
    /// Number of separate polls required before weak evidence is accepted.
    pub const REQUIRED_POLLS: u32 = 2;
    /// Minimum time between two *counted* polls (a burst counts once).
    pub const MIN_POLL_GAP_MS: u64 = 400;

    /// Records one observation and reports whether it may be handed to the runtime.
    pub fn accept(&mut self, pid: u32, method: &str, now_ms: u64) -> bool {
        if is_conclusive_attribution(method) {
            self.hits.remove(&pid);
            return true;
        }

        // Count polls, not events: one poll blames the same PID for every decoy it looks
        // at, and the correlator's 2 s burst cache repeats that answer without asking the
        // OS again.
        let entry = self.hits.entry(pid).or_insert((now_ms, 1));
        if now_ms.saturating_sub(entry.0) >= Self::MIN_POLL_GAP_MS {
            entry.0 = now_ms;
            entry.1 = entry.1.saturating_add(1);
        }
        let polls = entry.1;
        if polls >= Self::REQUIRED_POLLS {
            self.hits.remove(&pid);
            return true;
        }
        false
    }

    /// Polls that blamed `pid` so far (tests and logging).
    pub fn polls_for(&self, pid: u32) -> u32 {
        self.hits.get(&pid).map(|(_, count)| *count).unwrap_or(0)
    }
}

/// `true` when `method` proves that the process touched the decoy right now.
///
/// Two answers are proof: the process still holds a handle on the decoy
/// (`restart_manager`), or the kernel said so itself (`etw_file`, Phase 2 — the exact PID
/// from a `Microsoft-Windows-Kernel-File` write within 50 ms). The I/O-counter and
/// recent-process rankings are guesses (KH-009, KH-023).
pub fn is_conclusive_attribution(method: &str) -> bool {
    matches!(method, "restart_manager" | "etw_file")
}

/// Appends at most `limit` events from `source` into `out`.
///
/// The pending queue is what absorbs a burst; one poll must not turn it into an unbounded
/// `Vec` on the detection thread (the shutdown checkpoint and the pipe server share that
/// thread). Platform independent so the bound is unit tested on Linux as well.
pub fn take_bounded(
    out: &mut Vec<FileEvent>,
    source: &mut dyn Iterator<Item = FileEvent>,
    limit: usize,
) -> usize {
    let mut taken = 0;
    while taken < limit {
        match source.next() {
            Some(event) => {
                out.push(event);
                taken += 1;
            }
            None => break,
        }
    }
    taken
}

/// File-system watcher used by the service.
#[derive(Debug)]
pub struct PlatformFsWatcher {
    directories: Vec<PathBuf>,
    #[cfg(windows)]
    receiver: Option<std::sync::mpsc::Receiver<FileEvent>>,
    /// Bounded on purpose: `try_send` from the watch thread never blocks the OS callback
    /// and never grows the queue past [`WATCH_QUEUE_CAPACITY`].
    #[cfg(windows)]
    sender: Option<std::sync::mpsc::SyncSender<FileEvent>>,
    /// Notifications dropped because the queue was full (logged, never silent).
    #[cfg(windows)]
    dropped: std::sync::Arc<std::sync::atomic::AtomicU64>,
    #[cfg(windows)]
    correlator: Option<std::sync::Arc<imp::Correlator>>,
    #[cfg(windows)]
    logger: Option<std::sync::Arc<crate::logging::Logger>>,
    /// Phase 2: exact kernel PIDs from `Microsoft-Windows-Kernel-File` (KH-027).
    #[cfg(windows)]
    etw: Option<std::sync::Arc<crate::etw::FileAttributor>>,
    #[cfg(windows)]
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// Canary files whose metadata is polled as a notification-independent backstop.
    #[cfg(windows)]
    canaries: Vec<PathBuf>,
    #[cfg(windows)]
    canary_state: std::collections::HashMap<PathBuf, Option<imp::CanaryMeta>>,
    #[cfg(windows)]
    last_integrity_scan: Option<std::time::Instant>,
    /// Withholds the first weak attribution for a PID (KH-023).
    #[cfg(windows)]
    gate: WeakAttributionGate,
    /// Decoy paths this process wrote itself (the self-heal), so the notification they raise
    /// is not blamed on a PID (KH-078).
    #[cfg(windows)]
    self_writes: crate::decoy_guard::SelfWriteWindow,
}

impl Default for PlatformFsWatcher {
    fn default() -> Self {
        Self::new()
    }
}

impl PlatformFsWatcher {
    /// Creates a watcher. The I/O sampler starts with the first watched directory.
    pub fn new() -> Self {
        #[cfg(windows)]
        {
            let (sender, receiver) = std::sync::mpsc::sync_channel(WATCH_QUEUE_CAPACITY);
            Self {
                directories: Vec::new(),
                receiver: Some(receiver),
                sender: Some(sender),
                dropped: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
                correlator: None,
                logger: None,
                etw: None,
                stop: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
                canaries: Vec::new(),
                canary_state: std::collections::HashMap::new(),
                last_integrity_scan: None,
                gate: WeakAttributionGate::default(),
                self_writes: crate::decoy_guard::SelfWriteWindow::new(),
            }
        }

        #[cfg(not(windows))]
        {
            Self {
                directories: Vec::new(),
            }
        }
    }

    /// Attaches the service logger (also used to log PID attribution).
    #[cfg(windows)]
    pub fn with_logger(mut self, logger: std::sync::Arc<crate::logging::Logger>) -> Self {
        self.logger = Some(logger);
        self
    }

    /// Shares the ETW attribution cache with the correlator.
    ///
    /// When the kernel already told us which process wrote the decoy, the correlator never
    /// falls back to I/O-counter or recent-process guesses (KH-002 → KH-027).
    #[cfg(windows)]
    pub fn with_etw_attributor(
        mut self,
        attributor: std::sync::Arc<crate::etw::FileAttributor>,
    ) -> Self {
        self.etw = Some(attributor);
        self
    }

    /// `true` when this platform can watch directories natively.
    pub const fn available() -> bool {
        cfg!(windows)
    }

    /// Notifications dropped because the pending queue was full.
    pub fn dropped_events(&self) -> u64 {
        #[cfg(windows)]
        {
            self.dropped.load(std::sync::atomic::Ordering::Relaxed)
        }
        #[cfg(not(windows))]
        {
            0
        }
    }

    /// `true` when more notifications are waiting than one poll takes.
    pub fn has_backlog(&self) -> bool {
        #[cfg(windows)]
        {
            self.receiver
                .as_ref()
                .map(|receiver| !receiver.try_iter().next().is_none())
                .unwrap_or(false)
        }
        #[cfg(not(windows))]
        {
            false
        }
    }

    /// Declares that this process wrote `paths` at `now_ms`.
    ///
    /// The decoy self-heal re-creates a file the user's folders lost; the notification the
    /// write produces must not be scored, and the I/O-delta attribution guess would otherwise
    /// name whichever process happened to be writing nearby. Call this *before* the next
    /// `poll_events`, which then drops those events and re-baselines instead (KH-078).
    pub fn note_self_write(&mut self, paths: &[PathBuf], now_ms: u64) {
        #[cfg(windows)]
        self.self_writes.note(paths, now_ms);
        #[cfg(not(windows))]
        {
            let _ = (paths, now_ms);
        }
    }
}

impl FsWatcher for PlatformFsWatcher {
    fn watch(&mut self, directory: &Path) -> Result<(), OsError> {
        #[cfg(windows)]
        {
            if self.directories.iter().any(|dir| dir == directory) {
                return Ok(());
            }
            imp::start_watching(self, directory)?;
            self.directories.push(directory.to_path_buf());
            for spec in blackwall_core::canary::default_set() {
                let path = directory.join(spec.file_name());
                if !self.canaries.iter().any(|known| known == &path) {
                    self.canary_state
                        .insert(path.clone(), imp::CanaryMeta::read(&path));
                    self.canaries.push(path);
                }
            }
            Ok(())
        }

        #[cfg(not(windows))]
        {
            let _ = directory;
            Err(OsError::new(
                "ReadDirectoryChangesW",
                "directory watching requires Windows",
            ))
        }
    }

    fn watched_directories(&self) -> &[PathBuf] {
        &self.directories
    }

    fn poll_events(&mut self, out: &mut Vec<FileEvent>) -> Result<usize, OsError> {
        #[cfg(windows)]
        {
            let mut drained: Vec<FileEvent> = Vec::new();
            {
                let Some(receiver) = self.receiver.as_ref() else {
                    return Ok(0);
                };
                // Bounded: the rest stays in the (bounded) channel for the next tick.
                take_bounded(&mut drained, &mut receiver.try_iter(), MAX_EVENTS_PER_POLL);
            }

            // The integrity poll must not report a change the notification already
            // delivered: a stale second report would be attributed again, and the
            // I/O-delta guess can blame an innocent writer (KH-023).
            for event in &drained {
                self.refresh_canary_baseline(&event.path);
                if let Some(old) = &event.old_path {
                    self.refresh_canary_baseline(old);
                }
            }

            // Our own decoy self-heal: the change is real, the evidence is not. Dropping it
            // here (rather than in the runtime) also keeps the I/O sampler from attributing
            // it to a bystander (KH-078).
            let now_self = imp::now_ms();
            let mut own_writes: Vec<PathBuf> = Vec::new();
            for event in &drained {
                if self.self_writes.covers(&event.path, now_self) {
                    own_writes.push(event.path.clone());
                }
            }
            if !own_writes.is_empty() {
                drained.retain(|event| !own_writes.contains(&event.path));
                for path in &own_writes {
                    self.refresh_canary_baseline(path);
                    if let Some(logger) = &self.logger {
                        logger.info(
                            "canary_self_write",
                            &[
                                ("path", path.display().to_string()),
                                ("action", "ignored".to_string()),
                            ],
                        );
                    }
                }
            }

            let mut count = drained.len();
            out.append(&mut drained);
            count += self.scan_canary_integrity(out);
            Ok(count)
        }

        #[cfg(not(windows))]
        {
            let _ = out;
            Ok(0)
        }
    }

    fn stop(&mut self) {
        #[cfg(windows)]
        {
            self.stop.store(true, std::sync::atomic::Ordering::SeqCst);
            if let Some(correlator) = &self.correlator {
                correlator.stop();
            }
            self.directories.clear();
        }
    }
}

#[cfg(windows)]
impl PlatformFsWatcher {
    /// Asks the gate whether this attribution may be handed to the runtime, and logs when
    /// it is withheld.
    fn confirm_weak_attribution(
        &mut self,
        path: &Path,
        pid: Option<u32>,
        method: &'static str,
        now_ms: u64,
    ) -> Option<u32> {
        let pid = pid?;
        if self.gate.accept(pid, method, now_ms) {
            return Some(pid);
        }

        if let Some(logger) = &self.logger {
            logger.warn(
                "canary_weak_attribution",
                &[
                    ("path", path.display().to_string()),
                    ("pid", pid.to_string()),
                    ("attribution", method.to_string()),
                    ("polls", self.gate.polls_for(pid).to_string()),
                    ("action", "withheld".to_string()),
                ],
            );
        }
        None
    }

    /// Re-reads the baseline of `path` when it is one of the polled decoys.
    fn refresh_canary_baseline(&mut self, path: &Path) {
        if self.canaries.iter().any(|known| known == path) {
            self.canary_state
                .insert(path.to_path_buf(), imp::CanaryMeta::read(path));
        }
    }

    fn ensure_correlator(&mut self) -> std::sync::Arc<imp::Correlator> {
        if let Some(correlator) = &self.correlator {
            return correlator.clone();
        }
        let correlator = imp::Correlator::start(self.logger.clone(), self.etw.clone());
        self.correlator = Some(correlator.clone());
        correlator
    }

    /// Metadata poll over the decoys.
    ///
    /// `ReadDirectoryChangesW` defers notifications for files that are still open (a
    /// ransomware sample keeps its handle), so a size/mtime change would only surface when
    /// the attacker closes the file — usually after the whole folder is encrypted. Four
    /// `metadata()` calls per protected folder per 500 ms are cheap enough to close that
    /// gap and give the response a head start (KH-011).
    fn scan_canary_integrity(&mut self, out: &mut Vec<FileEvent>) -> usize {
        use blackwall_core::traits::FileAction;

        const SCAN_INTERVAL: std::time::Duration = std::time::Duration::from_millis(500);

        if self.canaries.is_empty() {
            return 0;
        }
        if let Some(last) = self.last_integrity_scan {
            if last.elapsed() < SCAN_INTERVAL {
                return 0;
            }
        }
        self.last_integrity_scan = Some(std::time::Instant::now());

        let Some(correlator) = self.correlator.clone() else {
            return 0;
        };

        let now = imp::now_ms();
        let mut count = 0;

        // Cloned so the loop can call `&mut self` helpers (the list is 4 paths).
        let canaries = self.canaries.clone();
        for path in &canaries {
            let previous = self.canary_state.get(path).cloned().flatten();
            let current = imp::CanaryMeta::read(path);
            if previous == current {
                continue;
            }
            if self.self_writes.covers(path, now) {
                // The service wrote this decoy itself: take the new state as the baseline and
                // say nothing, instead of blaming the nearest writer (KH-078).
                self.canary_state.insert(path.clone(), current.clone());
                continue;
            }
            self.canary_state.insert(path.clone(), current.clone());

            let action = match (previous.is_some(), current.is_some()) {
                (false, true) => FileAction::Created,
                (true, false) => FileAction::Deleted,
                _ => FileAction::Modified,
            };

            let (pid, method) = correlator.attribute(path);
            let pid = self.confirm_weak_attribution(path, pid, method, now);
            if let Some(logger) = &self.logger {
                logger.info(
                    "canary_integrity_change",
                    &[
                        ("path", path.display().to_string()),
                        (
                            "action",
                            match action {
                                FileAction::Created => "created",
                                FileAction::Modified => "modified",
                                FileAction::Renamed => "renamed",
                                FileAction::Deleted => "deleted",
                            }
                            .to_string(),
                        ),
                        (
                            "size",
                            current
                                .as_ref()
                                .map(|meta| meta.size.to_string())
                                .unwrap_or_else(|| "-".to_string()),
                        ),
                        (
                            "pid",
                            pid.map(|pid| pid.to_string())
                                .unwrap_or_else(|| "-".to_string()),
                        ),
                        ("attribution", method.to_string()),
                    ],
                );
            }

            out.push(FileEvent {
                path: path.clone(),
                action,
                at_ms: now,
                pid: pid.map(blackwall_core::ProcessId),
                old_path: None,
            });
            count += 1;
        }

        count
    }
}

#[cfg(windows)]
mod imp {
    use std::collections::{HashMap, VecDeque};
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

    use blackwall_core::canary;
    use blackwall_core::traits::{FileAction, FileEvent, OsError, ProcessId};
    use windows::core::PCWSTR;
    use windows::Win32::Foundation::{CloseHandle, ERROR_MORE_DATA, FILETIME, HANDLE};
    use windows::Win32::Storage::FileSystem::{
        CreateFileW, ReadDirectoryChangesW, FILE_ACTION_ADDED, FILE_ACTION_MODIFIED,
        FILE_ACTION_REMOVED, FILE_ACTION_RENAMED_NEW_NAME, FILE_ACTION_RENAMED_OLD_NAME,
        FILE_FLAG_BACKUP_SEMANTICS, FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_CREATION,
        FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE,
        FILE_NOTIFY_CHANGE_SIZE, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        OPEN_EXISTING,
    };
    use windows::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows::Win32::System::Threading::{
        GetProcessIoCounters, GetProcessTimes, OpenProcess, QueryFullProcessImageNameW,
        IO_COUNTERS, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    /// Hands one notification to the bounded queue without ever blocking the watch thread.
    ///
    /// `try_send` instead of `send`: the OS callback must return quickly and the queue must
    /// not grow with the burst. A full queue drops the *newest* notification and counts it;
    /// the first canary event of an attack already scored +100, so a drop here cannot hide
    /// the attack (KH-084). `false` means the receiver is gone and the thread should end.
    fn offer(
        sender: &std::sync::mpsc::SyncSender<FileEvent>,
        dropped: &std::sync::atomic::AtomicU64,
        event: FileEvent,
    ) -> bool {
        match sender.try_send(event) {
            Ok(()) => true,
            Err(std::sync::mpsc::TrySendError::Full(_)) => {
                dropped.fetch_add(1, Ordering::Relaxed);
                true
            }
            Err(std::sync::mpsc::TrySendError::Disconnected(_)) => false,
        }
    }

    use crate::logging::Logger;

    use super::{
        IO_DELTA_MIN_BYTES, IO_HISTORY_LEN, IO_SAMPLE_INTERVAL_MS, RECENT_PROCESS_WINDOW_MS,
        WATCH_BUFFER_BYTES,
    };

    /// Executable names that are never the writer of a canary and would only slow the
    /// I/O sampler down.
    const SYSTEM_IMAGE_NAMES: &[&str] = &[
        "system",
        "registry",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "svchost.exe",
        "fontdrvhost.exe",
        "dwm.exe",
        "winlogon.exe",
        "spoolsv.exe",
        "searchindexer.exe",
        "msmpeng.exe",
        "securityhealthservice.exe",
        "explorer.exe",
        "wmiprvse.exe",
        "taskhostw.exe",
        "runtimebroker.exe",
        "shellexperiencehost.exe",
        "startmenuexperiencehost.exe",
        "ctfmon.exe",
        "sihost.exe",
        "dllhost.exe",
        "audiodg.exe",
        "backgroundtaskhost.exe",
        "textinputhost.exe",
        "systemsettings.exe",
        "onedrive.exe",
        "filecoauth.exe",
        "blackwall-svc.exe",
        "blackwall-tray.exe",
        "vgc.exe",
        "vgtray.exe",
        "searchapp.exe",
        "searchhost.exe",
        "prevhost.exe",
        "smartscreen.exe",
    ];

    /// Opens a directory for change notifications.
    ///
    /// Used twice: once before the thread starts (so the caller sees a folder it cannot watch)
    /// and again by the thread every time the folder comes back (hardening wave 22).
    fn open_directory(directory: &Path) -> Result<OwnedHandle, OsError> {
        let mut wide: Vec<u16> = directory.to_string_lossy().encode_utf16().collect();
        wide.push(0);
        // SAFETY: NUL-terminated path, no security attributes, no template handle.
        let handle = unsafe {
            CreateFileW(
                PCWSTR(wide.as_ptr()),
                FILE_LIST_DIRECTORY.0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                None,
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS,
                None,
            )
        }
        .map_err(|err| OsError::new("CreateFileW", format!("{}: {err}", directory.display())))?;
        Ok(OwnedHandle(handle))
    }

    struct OwnedHandle(HANDLE);

    // Ownership of a kernel handle is transferred into the watch thread; the handle is
    // process-wide, so moving it between threads is safe.
    unsafe impl Send for OwnedHandle {}

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            if !self.0.is_invalid() {
                // SAFETY: handle owned by this guard.
                unsafe {
                    let _ = CloseHandle(self.0);
                }
            }
        }
    }

    /// Metadata used by the canary integrity poll.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct CanaryMeta {
        pub size: u64,
        pub modified_ms: u128,
    }

    impl CanaryMeta {
        /// Reads size and last-write time, or `None` when the file is gone.
        pub fn read(path: &Path) -> Option<Self> {
            let metadata = std::fs::metadata(path).ok()?;
            let modified_ms = metadata
                .modified()
                .ok()
                .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                .map(|duration| duration.as_millis())
                .unwrap_or(0);
            Some(Self {
                size: metadata.len(),
                modified_ms,
            })
        }
    }

    #[derive(Debug, Clone)]
    struct IoSnapshot {
        at: Instant,
        writes: HashMap<u32, u64>,
    }

    /// Attributes a canary write to a process.
    #[derive(Debug)]
    pub struct Correlator {
        history: Mutex<VecDeque<IoSnapshot>>,
        /// Last successful attribution, reused for bursts of the same actor.
        recent: Mutex<Option<(Instant, u32, &'static str)>>,
        /// Phase 2: kernel-attributed writers, consulted before any heuristic.
        etw: Option<Arc<crate::etw::FileAttributor>>,
        stop: AtomicBool,
        self_pid: u32,
        logger: Option<Arc<Logger>>,
    }

    impl Correlator {
        /// Starts the background I/O sampler.
        pub fn start(
            logger: Option<Arc<Logger>>,
            etw: Option<Arc<crate::etw::FileAttributor>>,
        ) -> Arc<Self> {
            let correlator = Arc::new(Self {
                history: Mutex::new(VecDeque::with_capacity(IO_HISTORY_LEN)),
                recent: Mutex::new(None),
                etw,
                stop: AtomicBool::new(false),
                self_pid: std::process::id(),
                logger,
            });

            let worker = correlator.clone();
            std::thread::Builder::new()
                .name("bw-io-sampler".to_string())
                .spawn(move || {
                    while !worker.stop.load(Ordering::SeqCst) {
                        let snapshot = IoSnapshot {
                            at: Instant::now(),
                            writes: sample_writes(worker.self_pid),
                        };
                        if let Ok(mut history) = worker.history.lock() {
                            if history.len() >= IO_HISTORY_LEN {
                                history.pop_front();
                            }
                            history.push_back(snapshot);
                        }
                        std::thread::sleep(Duration::from_millis(IO_SAMPLE_INTERVAL_MS));
                    }
                })
                .ok();

            correlator
        }

        /// Stops the sampler thread.
        pub fn stop(&self) {
            self.stop.store(true, Ordering::SeqCst);
        }

        /// Returns the writer of `path`, if it can be attributed.
        ///
        /// Ransomware touches several decoys within milliseconds, so a successful
        /// attribution is reused for a short burst instead of paying the full
        /// Restart Manager round-trip for every notification.
        pub fn attribute(&self, path: &Path) -> (Option<u32>, &'static str) {
            const BURST_REUSE: Duration = Duration::from_millis(2_000);

            // Phase 2: ask the kernel first. The ETW cache holds an exact PID for writes it
            // saw within the last 50 ms, which is the whole point of KH-027.
            if let Some(attributor) = &self.etw {
                let now_ms = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|duration| duration.as_millis() as u64)
                    .unwrap_or(0);
                if let Some(pid) = attributor.lookup(path, now_ms) {
                    if pid != self.self_pid {
                        if let Ok(mut recent) = self.recent.lock() {
                            *recent = Some((Instant::now(), pid, "etw_file"));
                        }
                        return (Some(pid), "etw_file");
                    }
                }
            }

            if let Ok(recent) = self.recent.lock() {
                if let Some((at, pid, method)) = *recent {
                    if at.elapsed() <= BURST_REUSE {
                        return (Some(pid), method);
                    }
                }
            }

            let (pid, method) = self.attribute_slow(path);
            if let Some(pid) = pid {
                if super::is_conclusive_attribution(method) {
                    if let Ok(mut recent) = self.recent.lock() {
                        *recent = Some((Instant::now(), pid, method));
                    }
                }
            }
            (pid, method)
        }

        /// Bytes the writer must have transferred to produce a decoy of this size.
        ///
        /// The I/O-counter guess used to accept any 4 KiB of background traffic; a 12 KiB
        /// decoy rewritten by an unknown process then pointed at whichever busy process
        /// happened to write 8 KiB in the same window. Requiring the delta to cover the file
        /// is what makes the guess about *this* decoy (KH-064).
        fn expected_write_bytes(path: &Path) -> Option<u64> {
            std::fs::metadata(path).ok().map(|meta| meta.len())
        }

        fn attribute_slow(&self, path: &Path) -> (Option<u32>, &'static str) {
            for attempt in 0..2 {
                if let Some(pid) = restart_manager_owner(path, self.self_pid) {
                    return (Some(pid), "restart_manager");
                }
                if attempt == 0 {
                    std::thread::sleep(Duration::from_millis(40));
                }
            }

            if let Some(pid) = self.io_delta_owner(Self::expected_write_bytes(path)) {
                return (Some(pid), "io_counter_delta");
            }

            if let Some(pid) = self.recent_process() {
                return (Some(pid), "recent_process");
            }

            (None, "unattributed")
        }

        fn io_delta_owner(&self, expected_bytes: Option<u64>) -> Option<u32> {
            let current = sample_writes(self.self_pid);
            let baseline = {
                let history = self.history.lock().ok()?;
                let now = Instant::now();
                history
                    .iter()
                    .filter(|snapshot| {
                        let age = now.duration_since(snapshot.at).as_millis() as u64;
                        (IO_SAMPLE_INTERVAL_MS..=1_500).contains(&age)
                    })
                    .max_by_key(|snapshot| now.duration_since(snapshot.at))
                    .map(|snapshot| snapshot.writes.clone())
            }?;

            // A candidate must have moved at least the file's current size (when it can be
            // read): background traffic of a few kilobytes is not evidence about this decoy.
            let minimum = IO_DELTA_MIN_BYTES.max(expected_bytes.unwrap_or(0));
            let mut deltas: Vec<(u32, u64)> = current
                .iter()
                .filter_map(|(pid, writes)| {
                    let before = baseline.get(pid).copied().unwrap_or(0);
                    let delta = writes.saturating_sub(before);
                    (delta >= minimum).then_some((*pid, delta))
                })
                .collect();
            deltas.sort_by_key(|entry| std::cmp::Reverse(entry.1));
            deltas.truncate(5);

            if let Some(logger) = &self.logger {
                logger.info(
                    "io_delta_candidates",
                    &[(
                        "candidates",
                        deltas
                            .iter()
                            .map(|(pid, delta)| format!("{pid}:{delta}"))
                            .collect::<Vec<_>>()
                            .join(","),
                    )],
                );
            }

            match deltas.as_slice() {
                [] => None,
                [(pid, _)] => Some(*pid),
                [(pid, top), runner_up, ..] => {
                    if *top >= runner_up.1.saturating_mul(2) {
                        Some(*pid)
                    } else {
                        None
                    }
                }
            }
        }

        fn recent_process(&self) -> Option<u32> {
            let candidates = recent_non_system_processes(self.self_pid, RECENT_PROCESS_WINDOW_MS);
            if candidates.len() == 1 {
                return Some(candidates[0]);
            }
            if let Some(logger) = &self.logger {
                logger.info(
                    "recent_process_candidates",
                    &[(
                        "pids",
                        candidates
                            .iter()
                            .map(|pid| pid.to_string())
                            .collect::<Vec<_>>()
                            .join(","),
                    )],
                );
            }
            None
        }
    }

    /// Enumerates processes and returns their write transfer counters.
    fn sample_writes(self_pid: u32) -> HashMap<u32, u64> {
        let mut writes = HashMap::new();
        let entries = match snapshot_entries() {
            Ok(entries) => entries,
            Err(_) => return writes,
        };

        for entry in entries {
            if entry.pid <= 4
                || entry.pid == self_pid
                || SYSTEM_IMAGE_NAMES.contains(&entry.name.to_ascii_lowercase().as_str())
            {
                continue;
            }

            // SAFETY: plain Win32 call; the handle is closed by the guard.
            // LIMITED is all `GetProcessIoCounters` needs, and the only query right a
            // protected process (anti-cheat, PPL) hands out: the full right would hide the
            // very processes whose writes this sample is meant to compare.
            let Ok(handle) =
                (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, entry.pid) })
            else {
                continue;
            };
            let handle = OwnedHandle(handle);

            let mut counters = IO_COUNTERS::default();
            // SAFETY: valid out-parameter.
            if unsafe { GetProcessIoCounters(handle.0, &mut counters) }.is_ok() {
                writes.insert(entry.pid, counters.WriteTransferCount);
            }
        }

        writes
    }

    fn recent_non_system_processes(self_pid: u32, window_ms: u64) -> Vec<u32> {
        let Ok(entries) = snapshot_entries() else {
            return Vec::new();
        };
        let exclusions = crate::exclusions::ExclusionTable::for_this_process();
        let mut out = Vec::new();
        for entry in entries {
            if entry.pid <= 4 || entry.pid == self_pid {
                continue;
            }
            let Some((path, started_ms)) = describe_process(entry.pid) else {
                continue;
            };
            let lowered = path.to_string_lossy().to_ascii_lowercase();
            if lowered.is_empty()
                || lowered.split('\\').nth(1) == Some("windows")
                || exclusions.classify(&path).is_some()
            {
                continue;
            }
            if let Some(started_ms) = started_ms {
                let age = now_ms().saturating_sub(started_ms);
                if age <= window_ms {
                    out.push(entry.pid);
                }
            }
        }
        out
    }

    pub fn now_ms() -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_millis() as u64)
            .unwrap_or(0)
    }

    struct SnapshotEntry {
        pid: u32,
        name: String,
    }

    fn snapshot_entries() -> Result<Vec<SnapshotEntry>, OsError> {
        // SAFETY: documented call without pointers.
        let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) }
            .map_err(|err| OsError::new("CreateToolhelp32Snapshot", err.to_string()))?;
        let snapshot = OwnedHandle(snapshot);

        let mut entry = PROCESSENTRY32W {
            dwSize: size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };

        let mut entries = Vec::new();
        // SAFETY: `entry` is a live, correctly sized structure.
        if unsafe { Process32FirstW(snapshot.0, &mut entry) }.is_ok() {
            loop {
                entries.push(SnapshotEntry {
                    pid: entry.th32ProcessID,
                    name: wide_to_string(&entry.szExeFile),
                });
                // SAFETY: same structure, called until it fails.
                if unsafe { Process32NextW(snapshot.0, &mut entry) }.is_err() {
                    break;
                }
            }
        }
        Ok(entries)
    }

    fn describe_process(pid: u32) -> Option<(PathBuf, Option<u64>)> {
        // SAFETY: plain Win32 call; the handle is closed by the guard.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) }.ok()?;
        let handle = OwnedHandle(handle);

        let mut buffer = [0u16; 1024];
        let mut length = buffer.len() as u32;
        // SAFETY: buffer and length are valid for the call.
        let path = unsafe {
            QueryFullProcessImageNameW(
                handle.0,
                PROCESS_NAME_WIN32,
                windows::core::PWSTR(buffer.as_mut_ptr()),
                &mut length,
            )
        }
        .ok()
        .map(|()| PathBuf::from(String::from_utf16_lossy(&buffer[..length as usize])))?;

        let mut creation = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        // SAFETY: four valid out-parameters.
        let started =
            unsafe { GetProcessTimes(handle.0, &mut creation, &mut exit, &mut kernel, &mut user) }
                .ok()
                .map(|()| {
                    let ticks = (u64::from(creation.dwHighDateTime) << 32)
                        | u64::from(creation.dwLowDateTime);
                    super::filetime_100ns_to_unix_ms(ticks)
                });

        Some((path, started))
    }

    // ---------------------------------------------------------------- Restart Manager

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct RmUniqueProcess {
        dw_process_id: u32,
        process_start_time: [u32; 2],
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct RmProcessInfo {
        process: RmUniqueProcess,
        app_name: [u16; 256],
        service_name: [u16; 64],
        application_type: u32,
        app_status: u32,
        restartable: i32,
        display_name: [u16; 256],
    }

    impl Default for RmProcessInfo {
        fn default() -> Self {
            Self {
                process: RmUniqueProcess {
                    dw_process_id: 0,
                    process_start_time: [0, 0],
                },
                app_name: [0; 256],
                service_name: [0; 64],
                application_type: 0,
                app_status: 0,
                restartable: 0,
                display_name: [0; 256],
            }
        }
    }

    #[link(name = "RstrtMgr")]
    extern "system" {
        fn RmStartSession(
            session_handle: *mut u32,
            session_flags: u32,
            session_key: *mut u16,
        ) -> u32;
        fn RmRegisterResources(
            session_handle: u32,
            n_files: u32,
            file_names: *const *const u16,
            n_applications: u32,
            applications: *const c_void,
            n_services: u32,
            service_names: *const *const u16,
        ) -> u32;
        fn RmGetList(
            session_handle: u32,
            proc_info_needed: *mut u32,
            proc_info: *mut u32,
            affected_apps: *mut RmProcessInfo,
            reboot_reasons: *mut u32,
        ) -> u32;
        fn RmEndSession(session_handle: u32) -> u32;
    }

    /// Asks Restart Manager which process currently holds `path` open.
    fn restart_manager_owner(path: &Path, self_pid: u32) -> Option<u32> {
        let mut session = 0u32;
        let mut key = [0u16; 33];

        // SAFETY: all pointers reference live stack storage.
        let status = unsafe { RmStartSession(&mut session, 0, key.as_mut_ptr()) };
        if status != 0 {
            return None;
        }

        let owner = restart_manager_lookup(session, path, self_pid);

        // SAFETY: `session` came from RmStartSession.
        unsafe {
            let _ = RmEndSession(session);
        }
        owner
    }

    fn restart_manager_lookup(session: u32, path: &Path, self_pid: u32) -> Option<u32> {
        let mut wide: Vec<u16> = path.to_string_lossy().encode_utf16().collect();
        wide.push(0);
        let files = [wide.as_ptr()];

        // SAFETY: one NUL-terminated path, no application or service arrays.
        let status = unsafe {
            RmRegisterResources(
                session,
                1,
                files.as_ptr(),
                0,
                std::ptr::null(),
                0,
                std::ptr::null(),
            )
        };
        if status != 0 {
            return None;
        }

        let mut needed: u32 = 0;
        let mut count: u32 = 0;
        let mut reasons: u32 = 0;

        // SAFETY: count is 0, so no array is dereferenced; `needed` receives the size.
        let status = unsafe {
            RmGetList(
                session,
                &mut needed,
                &mut count,
                std::ptr::null_mut(),
                &mut reasons,
            )
        };
        if status != ERROR_MORE_DATA.0 || needed == 0 {
            return None;
        }

        let mut apps = vec![RmProcessInfo::default(); needed as usize];
        count = needed;
        // SAFETY: the vector holds `count` writable entries.
        let status = unsafe {
            RmGetList(
                session,
                &mut needed,
                &mut count,
                apps.as_mut_ptr(),
                &mut reasons,
            )
        };
        if status != 0 {
            return None;
        }

        apps.iter()
            .take(count as usize)
            .map(|info| info.process.dw_process_id)
            .find(|pid| *pid != 0 && *pid != self_pid)
    }

    // ---------------------------------------------------------------- watching

    pub fn start_watching(
        watcher: &mut super::PlatformFsWatcher,
        directory: &Path,
    ) -> Result<(), OsError> {
        let sender = watcher
            .sender
            .clone()
            .ok_or_else(|| OsError::new("watch", "watcher already stopped"))?;
        let dropped = watcher.dropped.clone();
        let correlator = watcher.ensure_correlator();
        let logger = watcher.logger.clone();
        let stop = watcher.stop.clone();

        // The first open happens here, on the caller's thread: a folder that cannot be watched
        // at all is an error the caller decides about (it is what makes the service start with
        // canary watching or without it). Every *later* open is the watch thread's own business.
        let handle = open_directory(directory)?;

        let watch_dir = directory.to_path_buf();
        std::thread::Builder::new()
            .name("bw-canary-watch".to_string())
            .spawn(move || {
                let mut slot: Option<OwnedHandle> = Some(handle);
                let mut buffer = vec![0u8; WATCH_BUFFER_BYTES];
                let filter = FILE_NOTIFY_CHANGE_FILE_NAME
                    | FILE_NOTIFY_CHANGE_DIR_NAME
                    | FILE_NOTIFY_CHANGE_SIZE
                    | FILE_NOTIFY_CHANGE_LAST_WRITE
                    | FILE_NOTIFY_CHANGE_CREATION;
                let mut health = super::WatchHealth::default();
                let mut weak_gate = super::WeakAttributionGate::default();
                let mut attempt = 0u32;

                if let Some(logger) = &logger {
                    logger.info(
                        "watch_started",
                        &[("directory", watch_dir.display().to_string())],
                    );
                }

                while !stop.load(Ordering::SeqCst) {
                    // Hardening wave 22: a lost folder is re-opened, with a backoff and one log
                    // line per episode. Before this the thread kept waiting on a dead handle
                    // for the rest of the process's life.
                    if slot.is_none() {
                        if attempt > 0
                            && !super::sleep_interruptible(
                                &stop,
                                super::rearm_delay_ms(attempt - 1),
                            )
                        {
                            break;
                        }
                        match open_directory(&watch_dir) {
                            Ok(fresh) => {
                                slot = Some(fresh);
                                attempt = 0;
                                if let Some(away_ms) = health.note_rearmed(now_ms()) {
                                    if let Some(logger) = &logger {
                                        logger.warn(
                                            "watch_rearmed",
                                            &[
                                                ("directory", watch_dir.display().to_string()),
                                                ("away_ms", away_ms.to_string()),
                                            ],
                                        );
                                    }
                                }
                            }
                            Err(err) => {
                                // Why the folder will not come back is a different fact from
                                // why the read failed ("the file does not exist" vs "access is
                                // denied" are two different answers for the user), and it is
                                // said once per episode: the retry loop below runs for as long
                                // as the folder is away.
                                attempt = attempt.saturating_add(1);
                                if attempt == 1 {
                                    if let Some(logger) = &logger {
                                        logger.warn(
                                            "watch_rearm_failed",
                                            &[
                                                ("directory", watch_dir.display().to_string()),
                                                ("detail", err.message.clone()),
                                                (
                                                    "detail2",
                                                    "the watcher keeps trying to open it again; \
                                                     nothing else needs to be done"
                                                        .to_string(),
                                                ),
                                            ],
                                        );
                                    }
                                }
                                continue;
                            }
                        }
                    }
                    let current = match slot.take() {
                        Some(current) => current,
                        None => continue,
                    };

                    let mut bytes: u32 = 0;
                    // SAFETY: buffer is valid for its full length and the handle is a
                    // directory opened with FILE_LIST_DIRECTORY.
                    let result = unsafe {
                        ReadDirectoryChangesW(
                            current.0,
                            buffer.as_mut_ptr() as *mut c_void,
                            buffer.len() as u32,
                            true,
                            filter,
                            Some(&mut bytes),
                            None,
                            None,
                        )
                    };

                    let completion = super::classify_completion(result.is_ok(), bytes);
                    let bytes = match completion {
                        super::WatchCompletion::Notified(length) => {
                            slot = Some(current);
                            length
                        }
                        super::WatchCompletion::Overflow => {
                            // The buffer was discarded: those changes are gone. The integrity
                            // poll still compares every decoy on its own schedule, so detection
                            // does not stop — the *attribution* for this window is what is lost,
                            // and that is exactly what the log line has to say.
                            slot = Some(current);
                            if health.note_overflow(now_ms()) {
                                if let Some(logger) = &logger {
                                    logger.warn(
                                        "watch_overflow",
                                        &[
                                            ("directory", watch_dir.display().to_string()),
                                            ("overflows", health.overflows().to_string()),
                                            (
                                                "detail",
                                                "the notification buffer overflowed and the \
                                                 system discarded it, so the changes in it \
                                                 were not seen; the canary integrity poll \
                                                 still compares every decoy"
                                                    .to_string(),
                                            ),
                                        ],
                                    );
                                }
                            }
                            continue;
                        }
                        super::WatchCompletion::Lost => {
                            // `current` is dropped here: the handle is unusable.
                            if health.note_lost(now_ms()) {
                                if let Some(logger) = &logger {
                                    logger.warn(
                                        "watch_lost",
                                        &[
                                            ("directory", watch_dir.display().to_string()),
                                            (
                                                "detail",
                                                "Reading this folder failed, so changes in it \
                                                 are no longer seen; the integrity poll still \
                                                 compares every decoy. The watcher re-opens \
                                                 the folder by itself when it is readable again"
                                                    .to_string(),
                                            ),
                                        ],
                                    );
                                }
                            }
                            continue;
                        }
                    };

                    let events = parse_notifications(&buffer[..bytes], &watch_dir);

                    for mut event in events {
                        if canary::is_canary_path(&event.path)
                            || event
                                .old_path
                                .as_deref()
                                .is_some_and(canary::is_canary_path)
                        {
                            let started = Instant::now();
                            let (raw_pid, method) = correlator.attribute(&event.path);
                            let pid = raw_pid.filter(|candidate| {
                                if weak_gate.accept(*candidate, method, event.at_ms) {
                                    true
                                } else {
                                    if let Some(logger) = &logger {
                                        logger.info(
                                            "canary_weak_attribution",
                                            &[
                                                ("path", event.path.display().to_string()),
                                                ("pid", candidate.to_string()),
                                                ("attribution", method.to_string()),
                                                ("action", "withheld".to_string()),
                                            ],
                                        );
                                    }
                                    false
                                }
                            });
                            event.pid = pid.map(ProcessId);
                            if let Some(logger) = &logger {
                                logger.info(
                                    "canary_event",
                                    &[
                                        ("path", event.path.display().to_string()),
                                        ("action", action_name(event.action).to_string()),
                                        (
                                            "pid",
                                            pid.map(|pid| pid.to_string())
                                                .unwrap_or_else(|| "-".to_string()),
                                        ),
                                        ("attribution", method.to_string()),
                                        ("correlate_ms", started.elapsed().as_millis().to_string()),
                                    ],
                                );
                            }
                        } else if let Some(logger) = &logger {
                            if logger.is_verbose() {
                                logger.info(
                                    "file_event",
                                    &[
                                        ("path", event.path.display().to_string()),
                                        ("action", action_name(event.action).to_string()),
                                    ],
                                );
                            }
                        }

                        if !offer(&sender, &dropped, event) {
                            return;
                        }
                    }
                }
            })
            .map_err(|err| OsError::new("spawn_watch_thread", err.to_string()))?;

        Ok(())
    }

    fn action_name(action: FileAction) -> &'static str {
        match action {
            FileAction::Created => "created",
            FileAction::Modified => "modified",
            FileAction::Renamed => "renamed",
            FileAction::Deleted => "deleted",
        }
    }

    /// Walks the `FILE_NOTIFY_INFORMATION` chain in one notification buffer.
    ///
    /// The record is read with explicit byte offsets: `FILE_NOTIFY_INFORMATION` ends in a
    /// flexible `WCHAR FileName[1]` array, so copying the struct by value would relocate
    /// that array and turn every file name into garbage (KH-011).
    fn parse_notifications(buffer: &[u8], directory: &Path) -> Vec<FileEvent> {
        /// `NextEntryOffset`, `Action`, `FileNameLength`.
        const HEADER_BYTES: usize = 12;

        let mut events = Vec::new();
        let mut offset = 0usize;
        let mut pending_old_path: Option<PathBuf> = None;
        let at_ms = now_ms();

        while offset + HEADER_BYTES <= buffer.len() {
            let next = u32::from_le_bytes(match buffer[offset..offset + 4].try_into() {
                Ok(bytes) => bytes,
                Err(_) => break,
            }) as usize;
            let action = u32::from_le_bytes(match buffer[offset + 4..offset + 8].try_into() {
                Ok(bytes) => bytes,
                Err(_) => break,
            });
            let name_bytes = u32::from_le_bytes(match buffer[offset + 8..offset + 12].try_into() {
                Ok(bytes) => bytes,
                Err(_) => break,
            }) as usize;

            let name_start = offset + HEADER_BYTES;
            let name_end = name_start.saturating_add(name_bytes);
            if name_end > buffer.len() {
                break;
            }

            let name = utf16_lossy(&buffer[name_start..name_end]);
            let path = directory.join(&name);

            if action == FILE_ACTION_ADDED.0 {
                events.push(FileEvent {
                    path,
                    action: FileAction::Created,
                    at_ms,
                    pid: None,
                    old_path: None,
                });
            } else if action == FILE_ACTION_REMOVED.0 {
                events.push(FileEvent {
                    path,
                    action: FileAction::Deleted,
                    at_ms,
                    pid: None,
                    old_path: None,
                });
            } else if action == FILE_ACTION_MODIFIED.0 {
                events.push(FileEvent {
                    path,
                    action: FileAction::Modified,
                    at_ms,
                    pid: None,
                    old_path: None,
                });
            } else if action == FILE_ACTION_RENAMED_OLD_NAME.0 {
                pending_old_path = Some(path);
            } else if action == FILE_ACTION_RENAMED_NEW_NAME.0 {
                events.push(FileEvent {
                    path,
                    action: FileAction::Renamed,
                    at_ms,
                    pid: None,
                    old_path: pending_old_path.take(),
                });
            }

            if next == 0 {
                break;
            }
            offset = offset.saturating_add(next);
        }

        events
    }

    /// Decodes the little-endian UTF-16 payload of one notification record.
    fn utf16_lossy(bytes: &[u8]) -> String {
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|pair| u16::from_le_bytes(*pair))
            .collect();
        String::from_utf16_lossy(&units)
    }

    fn wide_to_string(buffer: &[u16]) -> String {
        let end = buffer
            .iter()
            .position(|value| *value == 0)
            .unwrap_or(buffer.len());
        String::from_utf16_lossy(&buffer[..end])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_handle_based_or_kernel_attributions_are_conclusive() {
        assert!(is_conclusive_attribution("restart_manager"));
        assert!(is_conclusive_attribution("etw_file"));
        assert!(!is_conclusive_attribution("io_counter_delta"));
        assert!(!is_conclusive_attribution("recent_process"));
        assert!(!is_conclusive_attribution("unattributed"));
    }

    #[test]
    fn a_kernel_attribution_is_used_at_once() {
        let mut gate = WeakAttributionGate::default();
        assert!(gate.accept(4242, "etw_file", 1_000));
        assert_eq!(gate.polls_for(4242), 0);
    }

    #[test]
    fn a_handle_based_attribution_is_used_at_once() {
        let mut gate = WeakAttributionGate::default();
        assert!(gate.accept(4242, "restart_manager", 1_000));
        assert_eq!(gate.polls_for(4242), 0);
    }

    #[test]
    fn one_weak_poll_is_withheld_and_a_second_poll_is_believed() {
        let mut gate = WeakAttributionGate::default();
        assert!(!gate.accept(2368, "io_counter_delta", 1_000), "first poll");
        assert!(gate.accept(2368, "io_counter_delta", 2_000), "second poll");
        // The window starts over once the evidence was accepted.
        assert!(!gate.accept(2368, "io_counter_delta", 3_000));
        assert_eq!(gate.polls_for(2368), 1);
    }

    #[test]
    fn several_decoys_in_the_same_poll_count_as_one() {
        let mut gate = WeakAttributionGate::default();
        // One poll looks at four decoys and blames the same busy process for all of them.
        assert!(!gate.accept(2368, "io_counter_delta", 5_000));
        assert!(!gate.accept(2368, "io_counter_delta", 5_000));
        assert!(!gate.accept(2368, "io_counter_delta", 5_000));
        assert_eq!(gate.polls_for(2368), 1);
        // A later poll makes it a pattern.
        assert!(gate.accept(2368, "io_counter_delta", 5_500));
    }

    #[test]
    fn a_burst_of_events_one_millisecond_apart_is_a_single_poll() {
        // The integrity scanner reports one event per decoy and the main loop stamps each
        // with its own millisecond: this used to count as four polls and froze the runner's
        // `Runner.Worker.exe` (run 48991600439).
        let mut gate = WeakAttributionGate::default();
        assert!(!gate.accept(980, "io_counter_delta", 12_432));
        assert!(!gate.accept(980, "io_counter_delta", 12_433));
        assert!(!gate.accept(980, "io_counter_delta", 12_434));
        assert!(!gate.accept(980, "io_counter_delta", 12_435));
        assert_eq!(gate.polls_for(980), 1);
        // The next integrity scan (500 ms later) is a real second poll.
        assert!(gate.accept(980, "io_counter_delta", 12_932));
    }

    #[test]
    fn the_gate_keeps_pids_apart() {
        let mut gate = WeakAttributionGate::default();
        assert!(!gate.accept(11, "recent_process", 100));
        assert!(!gate.accept(22, "recent_process", 100));
        assert_eq!(gate.polls_for(11), 1);
        assert_eq!(gate.polls_for(22), 1);
        // Each PID needs its own second poll, a real interval apart.
        assert!(gate.accept(11, "recent_process", 600));
        assert!(gate.accept(22, "recent_process", 700));
    }

    // ---------------------------------------------------------------- burst bounds

    fn event(index: usize) -> FileEvent {
        FileEvent {
            path: PathBuf::from(format!("sandbox/file{index}.tmp")),
            action: blackwall_core::traits::FileAction::Modified,
            at_ms: index as u64,
            pid: None,
            old_path: None,
        }
    }

    #[test]
    fn one_poll_takes_at_most_its_share_of_a_burst() {
        // 10,000 notifications from an archive extraction: the first poll hands over the
        // cap, and every later poll picks up exactly where it left off.
        let backlog: Vec<FileEvent> = (0..10_000).map(event).collect();
        let mut source = backlog.into_iter();
        let mut out: Vec<FileEvent> = Vec::new();

        let mut polls = 0;
        loop {
            let taken = take_bounded(&mut out, &mut source, MAX_EVENTS_PER_POLL);
            polls += 1;
            if taken < MAX_EVENTS_PER_POLL {
                break;
            }
            assert!(out.len() <= MAX_EVENTS_PER_POLL * polls);
        }

        assert_eq!(out.len(), 10_000, "nothing is lost, only delayed");
        assert_eq!(polls, 10, "ten bounded polls instead of one unbounded Vec");
    }

    #[test]
    fn a_small_burst_is_taken_in_one_poll() {
        let backlog: Vec<FileEvent> = (0..3).map(event).collect();
        let mut source = backlog.into_iter();
        let mut out = Vec::new();
        assert_eq!(take_bounded(&mut out, &mut source, MAX_EVENTS_PER_POLL), 3);
        assert_eq!(out.len(), 3);
        assert_eq!(take_bounded(&mut out, &mut source, MAX_EVENTS_PER_POLL), 0);
    }

    #[test]
    fn the_pending_queue_is_bounded() {
        // The queue depth is the memory ceiling for a burst; keep it a deliberate number
        // rather than whatever the allocator happens to give.
        assert_eq!(WATCH_QUEUE_CAPACITY, 4_096);
        const { assert!(MAX_EVENTS_PER_POLL < WATCH_QUEUE_CAPACITY) };
    }

    // ------------------------------------------------------- hardening wave 22

    #[test]
    fn a_successful_call_with_no_bytes_is_a_lost_buffer_not_an_empty_folder() {
        // Documented behaviour of a synchronous `ReadDirectoryChangesW`: when the change buffer
        // overflows, the whole buffer is discarded and the call returns success with zero
        // bytes. The watcher used to `continue` on that — a silent loss of exactly the
        // notifications canary detection is built on.
        assert_eq!(
            classify_completion(true, 0),
            WatchCompletion::Overflow,
            "a discarded buffer is its own answer"
        );
        assert_eq!(classify_completion(true, 1), WatchCompletion::Notified(1));
        assert_eq!(
            classify_completion(true, WATCH_BUFFER_BYTES as u32),
            WatchCompletion::Notified(WATCH_BUFFER_BYTES)
        );
        // An error is the handle, not the folder: it has to be opened again.
        assert_eq!(classify_completion(false, 0), WatchCompletion::Lost);
        assert_eq!(classify_completion(false, 512), WatchCompletion::Lost);
    }

    #[test]
    fn a_lost_folder_is_one_log_line_per_episode_and_the_rearm_says_how_long() {
        let mut health = WatchHealth::default();
        assert!(!health.is_lost());
        assert!(health.note_lost(1_000), "first line of the episode");
        assert!(health.is_lost());
        // The retry loop runs for as long as the folder is away: it must not log each attempt.
        assert!(!health.note_lost(2_000));
        assert!(!health.note_lost(3_000));
        // Back: how long it was away, and the next loss is a new episode.
        assert_eq!(health.note_rearmed(9_500), Some(8_500));
        assert!(!health.is_lost());
        assert_eq!(health.note_rearmed(10_000), None, "nothing to rearm");
        assert!(health.note_lost(11_000));
    }

    #[test]
    fn a_buffer_that_keeps_overflowing_does_not_erase_the_log() {
        let mut health = WatchHealth::default();
        assert!(health.note_overflow(5_000), "the first one is news");
        assert!(!health.note_overflow(5_001));
        assert!(!health.note_overflow(60_000), "still inside the minute");
        assert_eq!(health.overflows(), 3, "every one is counted");
        assert!(
            health.note_overflow(65_000),
            "a minute later it is worth another line"
        );
        assert_eq!(health.overflows(), 4);
        // An encryptor sweeping a folder can overflow continuously: 20 lines a second would push
        // every other diagnostic out of an 8 MiB rotating log.
        for ms in 65_001..65_500u64 {
            assert!(!health.note_overflow(ms));
        }
    }

    #[test]
    fn the_rearm_wait_doubles_and_stops_at_five_seconds() {
        assert_eq!(rearm_delay_ms(0), 250);
        assert_eq!(rearm_delay_ms(1), 500);
        assert_eq!(rearm_delay_ms(2), 1_000);
        assert_eq!(rearm_delay_ms(3), 2_000);
        assert_eq!(rearm_delay_ms(4), 4_000);
        assert_eq!(rearm_delay_ms(5), 5_000);
        assert_eq!(rearm_delay_ms(99), 5_000, "no overflow, no surprise");
    }

    #[test]
    fn a_stop_request_interrupts_the_rearm_wait() {
        use std::sync::atomic::AtomicBool;

        // A folder that is not coming back must not make `sc stop` wait five seconds.
        let stop = AtomicBool::new(true);
        let started = std::time::Instant::now();
        assert!(!sleep_interruptible(&stop, 5_000));
        assert!(
            started.elapsed() < std::time::Duration::from_millis(500),
            "a stop is answered at once, not after the wait: {:?}",
            started.elapsed()
        );

        let running = AtomicBool::new(false);
        assert!(sleep_interruptible(&running, 0));
        assert!(sleep_interruptible(&running, 120));
    }

    #[test]
    fn filetime_100ns_to_unix_ms_converts_windows_epoch_to_unix_ms() {
        // 2026-01-01T00:00:00Z in Unix ms = 1_767_225_600_000
        let unix_ms = 1_767_225_600_000u64;
        let ticks = 116_444_736_000_000_000u64 + unix_ms * 10_000;
        assert_eq!(filetime_100ns_to_unix_ms(ticks), unix_ms);
        assert_eq!(filetime_100ns_to_unix_ms(0), 0);
        assert_eq!(filetime_100ns_to_unix_ms(116_444_736_000_000_000), 0);
    }
}
